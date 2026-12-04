//! relayd — unofficial iCloud Private Relay client (Rust rewrite).
//!
//! SOCKS5 front-end -> MASQUE CONNECT -> relay edge -> origin. Tokens and the
//! edge list come from tokens/bundle.json + servers.json (see RESEARCH.md).

use relayd::{config, daemon, goodconfig, masque, socks, tls, tokens};

use std::collections::BTreeSet;
use std::sync::Arc;

use anyhow::{anyhow, bail, Context, Result};
use clap::{Parser, Subcommand};
use tokio::sync::Mutex as AsyncMutex;

#[derive(Parser)]
#[command(name = "relayd", about = "Unofficial iCloud Private Relay client")]
struct Cli {
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// SOCKS5 proxy front-end; every CONNECT becomes one relay tunnel.
    Socks {
        /// listen address
        #[arg(long, default_value = "127.0.0.1:18083")]
        listen: String,
        #[arg(long, default_value = "servers.json")]
        config: String,
        #[arg(long, default_value = "tokens/bundle.json")]
        bundle: String,
        /// relay vendor: Fastly|CloudFlare|Akamai|Apple
        #[arg(long, default_value = "Fastly")]
        vendor: String,
        /// relay entry: apple (two-hop) or fastly|cloudflare|akamai (single-hop)
        #[arg(long)]
        entry: Option<String>,
        /// egress vendor, only with --entry apple
        #[arg(long)]
        exit: Option<String>,
        #[arg(long, default_value = "")]
        geohash: String,
        #[arg(long)]
        h3: bool,
        #[arg(short, long)]
        verbose: bool,
        /// re-read the token bundle every N seconds (0 = off)
        #[arg(long, default_value_t = 6 * 3600)]
        refresh: u64,
    },
    /// Open one CONNECT tunnel to origin, TLS-probe it, exit.
    Test {
        #[arg(default_value = "example.com:443")]
        origin: String,
        #[arg(long, default_value = "servers.json")]
        config: String,
        #[arg(long, default_value = "tokens/bundle.json")]
        bundle: String,
        #[arg(long, default_value = "Fastly")]
        vendor: String,
        #[arg(long)]
        entry: Option<String>,
        #[arg(long)]
        exit: Option<String>,
        #[arg(long, default_value = "")]
        geohash: String,
        #[arg(long)]
        h3: bool,
        #[arg(long)]
        verbose: bool,
    },
    /// Dump the parsed token bundle.
    Tokens {
        #[arg(long, default_value = "tokens/bundle.json")]
        bundle: String,
    },
    /// Single launchd job: SOCKS5 + policyblock mode watcher +
    /// periodic goodconfig install (replaces local.pb.envset +
    /// local.goodconfig).
    Daemon {
        #[arg(long, default_value = "127.0.0.1:18083")]
        listen: String,
        #[arg(long, default_value = "servers.json")]
        config: String,
        #[arg(long, default_value = "tokens/bundle.json")]
        bundle: String,
        #[arg(long, default_value = "CloudFlare")]
        vendor: String,
        #[arg(long)]
        entry: Option<String>,
        #[arg(long)]
        exit: Option<String>,
        #[arg(long, default_value = "")]
        geohash: String,
        #[arg(long, default_value = "tools/policyblock/mode")]
        mode_file: String,
        /// goodconfig install period, seconds
        #[arg(long, default_value_t = 1800)]
        interval: u64,
        /// GUI session uid that owns NSP
        #[arg(long, default_value_t = 501)]
        uid: u32,
        #[arg(short, long)]
        verbose: bool,
        /// token bundle refresh period, seconds (0 = off)
        #[arg(long, default_value_t = 6 * 3600)]
        refresh: u64,
    },
}

#[derive(Debug, Clone)]
struct Pair {
    o: masque::Options,
}

fn title_vendor(v: &str) -> String {
    match v.to_ascii_lowercase().as_str() {
        "fastly" => "Fastly".into(),
        "cloudflare" => "CloudFlare".into(),
        "akamai" => "Akamai".into(),
        "apple" => "Apple".into(),
        other => other.into(),
    }
}

/// Auto-select the exit vendor with the freshest (longest) token blob —
/// heuristic stand-in for Apple's fetchPreferredPath measurement.
fn auto_exit(bun: &tokens::Bundle) -> String {
    let blobs = bun.all();
    let mut best = ("fastly".to_string(), 0usize);
    for v in ["fastly", "cloudflare", "akamai"] {
        if let Ok(b) = tokens::best_for(&blobs, &title_vendor(v)) {
            if b.b64.len() > best.1 {
                best = (v.to_string(), b.b64.len());
            }
        }
    }
    best.0
}

fn scheme_for(b: &tokens::Blob) -> &'static str {
    // PAT blobs (0x00 0x02-led) use PrivateToken; RSABSSA (0x01-led) use
    // PrivacyToken.
    if b.lead == 0x00 {
        "PrivateToken"
    } else {
        "PrivacyToken"
    }
}

fn build_pool(
    servers: &mut Vec<config::Server>,
    bun: &tokens::Bundle,
    entry: &str,
    exit: Option<String>,
    geohash: &str,
    h3: bool,
) -> Result<Vec<masque::Options>> {
    let blobs = bun.all();
    // Footgun guard: bare `relayd socks` defaults to Fastly, but the
    // current bundle may not carry plain "Fastly" tokens. If the
    // requested (single-hop) vendor has no tokens, fall back to the
    // vendor with the freshest ones and say so.
    if entry.eq_ignore_ascii_case("fastly")
        || entry.eq_ignore_ascii_case("cloudflare")
        || entry.eq_ignore_ascii_case("akamai")
    {
        let want = title_vendor(&entry);
        if tokens::best_for(&blobs, &want).is_err() {
            let mut counts: Vec<(String, usize)> = Vec::new();
            let mut seen = std::collections::BTreeMap::new();
            for b in &blobs {
                *seen.entry(b.vendor.clone()).or_insert(0usize) += 1;
            }
            counts.extend(seen.into_iter());
            counts.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
            if let Some((alt, _)) = counts
                .into_iter()
                .find(|(v, _)| ["Fastly", "CloudFlare", "Akamai"].contains(&v.as_str()))
            {
                log::warn!("no tokens for {want:?}; falling back to {alt:?} (most tokens)");
                return build_pool_inner(servers, bun, &alt, exit, geohash, h3);
            }
        }
    }
    build_pool_inner(servers, bun, entry, exit, geohash, h3)
}

fn build_pool_inner(
    servers: &mut Vec<config::Server>,
    bun: &tokens::Bundle,
    entry: &str,
    exit: Option<String>,
    geohash: &str,
    h3: bool,
) -> Result<Vec<masque::Options>> {
    let blobs = bun.all();
    let entry = entry.to_string();
    let mut out = Vec::new();

    if entry.eq_ignore_ascii_case("apple") {
        let exit = exit.map(|e| e.to_ascii_lowercase()).unwrap_or_else(|| {
            let e = auto_exit(bun);
            log::info!("exit unspecified: auto-selected {e:?} (freshest exit token)");
            e
        });
        if !["fastly", "cloudflare", "akamai"].contains(&exit.as_str()) {
            bail!("--exit {exit:?} not one of fastly|cloudflare|akamai");
        }
        let apple = tokens::best_for(&blobs, "Apple")?;
        let ex = tokens::best_for(&blobs, &title_vendor(&exit))?;
        let edges = config::by_vendor(servers, "Apple");
        if edges.is_empty() {
            bail!("no Apple ingress entries in config");
        }
        for srv in edges {
            let host = config::host_port(srv)?;
            out.push(masque::Options {
                host,
                scheme: scheme_for(apple).to_string(),
                token_b64: apple.b64.clone(),
                scheme2: Some(scheme_for(ex).to_string()),
                token2_b64: Some(ex.b64.clone()),
                geohash: (!geohash.is_empty()).then(|| geohash.to_string()),
                // Apple ingress is h3/RPK-only; mask-h2 h2 fallback is dead.
                rpk: true,
                tls_pin: config::pin_spki(srv).ok().flatten(),
                quic: true,
                connect_udp: false, // requires a live PrivacyPass device PAT (§25); plain CONNECT works today
                // §25: CONNECT-UDP — egress edge+port live in :path.
                connect_target: Some(exit_edge_host(servers, &exit)),
                ..Default::default()
            });
        }
        log::info!(
            "pool: {} Apple ingress edge(s), exit={exit}; PAT keyID {} ({}), exit keyID {} ({})",
            out.len(),
            hex::encode(&apple.key_id[..4]),
            scheme_for(apple),
            hex::encode(&ex.key_id[..4]),
            scheme_for(ex)
        );
        return Ok(out);
    }

    if let Some(e) = exit {
        if !e.eq_ignore_ascii_case(&entry) {
            bail!(
                "--exit {e:?} only selectable with --entry apple (CDN entries are single-hop: exit == entry)"
            );
        }
    }
    let vendor = title_vendor(&entry);
    let edges = config::by_vendor(servers, &vendor);
    if edges.is_empty() {
        let names: BTreeSet<String> = servers.iter().filter_map(|s| s.vendor.clone()).collect();
        bail!("vendor {vendor:?} not in config (available: {})", {
            let v: Vec<String> = names.into_iter().collect();
            v.join(", ")
        });
    }
    let blob = tokens::best_for(&blobs, &vendor)?;
    for srv in edges {
        let host = config::host_port(srv)?;
        out.push(masque::Options {
            host,
            scheme: scheme_for(blob).to_string(),
            token_b64: blob.b64.clone(),
            geohash: (!geohash.is_empty()).then(|| geohash.to_string()),
            // Cloudflare cp* edges only complete RFC 7250 RPK handshakes
            rpk: vendor.eq_ignore_ascii_case("CloudFlare"),
            tls_pin: config::pin_spki(srv).ok().flatten(),
            quic: h3,
            ..Default::default()
        });
    }
    log::info!(
        "pool: {} edge(s) for vendor {vendor}; token keyID {} ({})",
        out.len(),
        hex::encode(&blob.key_id[..4]),
        scheme_for(blob)
    );
    Ok(out)
}

/// host:port of the exit vendor's first edge (for chained CONNECTs).
fn exit_edge_host(servers: &[config::Server], exit: &str) -> String {
    config::by_vendor(servers, &title_vendor(exit))
        .first()
        .and_then(|s| config::host_port(s).ok())
        .unwrap_or_else(|| "us-pst.exp.fastly-masque.net:2495".to_string())
}

fn load(bundle_path: &str) -> Result<tokens::Bundle> {
    tokens::Bundle::load(bundle_path).context("bundle")
}

async fn run_test(args: TestArgs) -> Result<()> {
    let mut servers = config::load(&args.config)?;
    let bun = load(&args.bundle)?;
    let entry = args
        .entry
        .clone()
        .unwrap_or_else(|| title_vendor(&args.vendor));
    let pool = build_pool(
        &mut servers,
        &bun,
        &entry,
        args.exit.clone(),
        &args.geohash,
        args.h3,
    )?;
    let mut last = None;
    let mut tunnel = None;
    for o in &pool {
        let r = if o.connect_target.is_some() {
            // chained: h3 CONNECT to the exit edge over the ingress, then the
            // egress h2 CONNECT to the origin rides inside (TLS to the egress
            // host first — its cert validates, §18/§19).
            masque::dial_chained(o, &args.origin).await
        } else {
            masque::dial(o, &args.origin).await
        };
        match r {
            Ok(t) => {
                tunnel = Some(t);
                break;
            }
            Err(e) => {
                if args.verbose {
                    log::info!("dial {} failed: {e}", o.host);
                }
                last = Some(e);
            }
        }
    }
    let mut tunnel = tunnel.ok_or_else(|| last.unwrap_or_else(|| anyhow!("empty relay pool")))?;
    log::info!("tunnel to {} established", args.origin);
    if args.origin.ends_with(":443") {
        let head = masque::probe_inner_tls(&mut tunnel, &args.origin).await?;
        println!("inner TLS OK; response head:");
        println!("{}", head.lines().take(12).collect::<Vec<_>>().join("\n"));
    } else {
        let host = masque::host_of(&args.origin);
        let get = format!("GET / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: relayd-probe/0.2\r\nConnection: close\r\n\r\n");
        log::info!("writing {} bytes into tunnel", get.len());
        tokio::io::AsyncWriteExt::write_all(&mut tunnel, get.as_bytes()).await?;
        log::info!("written; reading");
        let mut buf = vec![0u8; 4096];
        let n = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            tokio::io::AsyncReadExt::read(&mut tunnel, &mut buf),
        )
        .await
        .unwrap_or(Ok(0))?;
        println!("{:?}", String::from_utf8_lossy(&buf[..n]));
    }
    Ok(())
}

struct TestArgs {
    origin: String,
    config: String,
    bundle: String,
    vendor: String,
    entry: Option<String>,
    exit: Option<String>,
    geohash: String,
    h3: bool,
    verbose: bool,
}

async fn run_socks(args: SocksArgs) -> Result<()> {
    let mut servers = config::load(&args.config)?;
    let bun = load(&args.bundle)?;
    let entry = args
        .entry
        .clone()
        .unwrap_or_else(|| title_vendor(&args.vendor));
    let pool = build_pool(
        &mut servers,
        &bun,
        &entry,
        args.exit.clone(),
        &args.geohash,
        args.h3,
    )?;
    let handler = socks::Handler {
        verbose: args.verbose,
        pool: Arc::new(AsyncMutex::new(pool)),
    };
    if args.refresh > 0 {
        let bundle_path = args.bundle.clone();
        let pool = handler.pool.clone();
        let entry = entry.clone();
        let exit = args.exit.clone();
        let geohash = args.geohash.clone();
        let h3 = args.h3;
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(args.refresh));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                match (|| -> Result<Vec<masque::Options>> {
                    let mut servers = config::load("servers.json")?;
                    let bun = load(&bundle_path)?;
                    build_pool(&mut servers, &bun, &entry, exit.clone(), &geohash, h3)
                })() {
                    Ok(p) => {
                        let mut g = pool.lock().await;
                        *g = p;
                        log::info!("pool refreshed");
                    }
                    Err(e) => log::warn!("pool refresh failed: {e}"),
                }
            }
        });
    }
    let listener = TcpListener::bind(&args.listen).await?;
    log::info!("socks5 listening on {}", args.listen);
    socks::serve_tcp(listener, handler).await;
    Ok(())
}

struct SocksArgs {
    listen: String,
    config: String,
    bundle: String,
    vendor: String,
    entry: Option<String>,
    exit: Option<String>,
    geohash: String,
    h3: bool,
    verbose: bool,
    refresh: u64,
}

use tokio::net::TcpListener;

struct DaemonArgs {
    listen: String,
    config: String,
    bundle: String,
    vendor: String,
    entry: Option<String>,
    exit: Option<String>,
    geohash: String,
    mode_file: String,
    interval: u64,
    uid: u32,
    verbose: bool,
    refresh: u64,
}

async fn run_daemon(a: DaemonArgs) -> Result<()> {
    // policy loop on a blocking thread (file poll + launchctl calls)
    let dargs = daemon::Args {
        mode_file: a.mode_file.clone(),
        socks_listen: a.listen.clone(),
        interval: std::time::Duration::from_secs(a.interval),
        uid: a.uid,
    };
    std::thread::spawn(move || {
        if let Err(e) = daemon::run(dargs) {
            log::error!("daemon loop exited: {e}");
        }
    });
    // socks front-end in front (this returns on shutdown)
    run_socks(SocksArgs {
        listen: a.listen,
        config: a.config,
        bundle: a.bundle,
        vendor: a.vendor,
        entry: a.entry,
        exit: a.exit,
        geohash: a.geohash,
        h3: false,
        verbose: a.verbose,
        refresh: a.refresh,
    })
    .await
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Test {
            origin,
            config,
            bundle,
            vendor,
            entry,
            exit,
            geohash,
            h3,
            verbose,
        } => {
            run_test(TestArgs {
                origin,
                config,
                bundle,
                vendor,
                entry,
                exit,
                geohash,
                h3,
                verbose,
            })
            .await
        }
        Cmd::Socks {
            listen,
            config,
            bundle,
            vendor,
            entry,
            exit,
            geohash,
            h3,
            verbose,
            refresh,
        } => {
            run_socks(SocksArgs {
                listen,
                config,
                bundle,
                vendor,
                entry,
                exit,
                geohash,
                h3,
                verbose,
                refresh,
            })
            .await
        }
        Cmd::Daemon {
            listen,
            config,
            bundle,
            vendor,
            entry,
            exit,
            geohash,
            mode_file,
            interval,
            uid,
            verbose,
            refresh,
        } => {
            run_daemon(DaemonArgs {
                listen,
                config,
                bundle,
                vendor,
                entry,
                exit,
                geohash,
                mode_file,
                interval,
                uid,
                verbose,
                refresh,
            })
            .await
        }
        Cmd::Tokens { bundle } => {
            let b = tokens::Bundle::load(&bundle)?;
            let blobs = b.all();
            for t in &blobs {
                println!(
                    "{} keyID {} lead {:#04x} len {}",
                    t.vendor,
                    hex::encode(t.key_id),
                    t.lead,
                    t.b64.len()
                );
            }
            Ok(())
        }
    }
}
