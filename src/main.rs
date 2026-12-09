//! relayd — unofficial iCloud Private Relay client (Rust rewrite).
//!
//! SOCKS5 front-end -> MASQUE CONNECT -> relay edge -> origin. Tokens and the
//! edge list come from tokens/bundle.json + servers.json (see RESEARCH.md).

use relayd::{conf, config, daemon, masque, pins, recovery, socks, tokens};

use std::sync::Arc;

use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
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
    Socks(SocksArgs),
    /// Open one CONNECT tunnel to origin, TLS-probe it, exit.
    Test(TestArgs),
    /// Dump the parsed token bundle.
    Tokens {
        #[arg(long, default_value = "tokens/bundle.json")]
        bundle: String,
    },
    /// Single launchd job: SOCKS5 + policy watcher + goodconfig
    /// loop. Config: config.toml (listen, vendor, [policy].mode...).
    Daemon {
        #[arg(long, default_value = "config.toml")]
        conf: String,
        #[arg(short, long)]
        verbose: bool,
    },
}

fn title_vendor(v: &str) -> String {
    match v.to_ascii_lowercase().as_str() {
        "fastly" => "Fastly".into(),
        "cloudflare" => "CloudFlare".into(),
        "cloudflare_cp2" => "CloudFlare_cp2".into(),
        "cloudflare_cp10" => "CloudFlare_cp10".into(),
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
        if let Ok(b) = tokens::best_for(&blobs, &store_for(&title_vendor(v))) {
            if b.b64.len() > best.1 {
                best = (v.to_string(), b.b64.len());
            }
        }
    }
    best.0
}

/// Default store per vendor. Fastly also accepts the plain Fastly store on
/// verified TLS connections, selectable with --keychain-account.
fn store_for(vendor: &str) -> String {
    if vendor.eq_ignore_ascii_case("fastly") {
        "Fastly_OHTTP_Relay".to_string()
    } else {
        vendor.to_string()
    }
}

fn build_pool(
    servers: &[config::Server],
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
        let want = store_for(&title_vendor(&entry));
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
    servers: &[config::Server],
    bun: &tokens::Bundle,
    entry: &str,
    exit: Option<String>,
    geohash: &str,
    h3: bool,
) -> Result<Vec<masque::Options>> {
    let blobs = bun.all();
    let entry = entry.to_string();
    if entry.eq_ignore_ascii_case("apple") {
        let exit = exit.map(|e| e.to_ascii_lowercase()).unwrap_or_else(|| {
            let e = auto_exit(bun);
            log::info!("exit unspecified: auto-selected {e:?} (freshest exit token)");
            e
        });
        if !["fastly", "cloudflare", "akamai", "apple"].contains(&exit.as_str()) {
            bail!("--exit {exit:?} not one of fastly|cloudflare|akamai|apple");
        }
        let apple = tokens::best_for(&blobs, "Apple")?;
        // Apple→Apple-native: chain to Apple's own relay edge instead of a
        // CDN — the "let Apple choose" route (NSP's own default).
        let (exit_vendor, ex) = if exit == "apple" {
            // PAT-only hop-1: the apple-relay edge sits behind the ingress
            // next-hop selection; no second proxy-authorization.
            ("Apple_Relay".to_string(), apple)
        } else {
            let e = tokens::best_for(&blobs, &store_for(&title_vendor(&exit)))?;
            (title_vendor(&exit), e)
        };
        let mut out = masque::chained_edges(servers, &exit_vendor, exit == "apple", geohash, h3)?;
        for edge in &mut out {
            edge.scheme = apple.scheme().to_string();
            edge.token_b64.clone_from(&apple.b64);
            edge.scheme2 = Some(ex.scheme().to_string());
            edge.token2_b64 = Some(ex.b64.clone());
        }
        log::info!(
            "pool: {} Apple ingress edge(s), exit={exit}; PAT keyID {} ({}), exit keyID {} ({})",
            out.len(),
            hex::encode(&apple.key_id[..4]),
            apple.scheme(),
            hex::encode(&ex.key_id[..4]),
            ex.scheme()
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
    let mut out = masque::single_hop_edges(servers, &vendor, geohash, h3)?;
    let blob = tokens::best_for(&blobs, &store_for(&vendor))?;
    for edge in &mut out {
        edge.scheme = blob.scheme().to_string();
        edge.token_b64.clone_from(&blob.b64);
    }
    log::info!(
        "pool: {} edge(s) for vendor {vendor}; token keyID {} ({})",
        out.len(),
        hex::encode(&blob.key_id[..4]),
        blob.scheme()
    );
    Ok(out)
}

fn load(bundle_path: &str) -> Result<tokens::Bundle> {
    tokens::Bundle::load(bundle_path).context("bundle")
}

async fn run_test(mut args: TestArgs) -> Result<()> {
    // The explicit location wins over the daemon's configured location.
    if args.route.geohash.is_empty() {
        args.route.geohash = conf::Daemon::load("config.toml")
            .map(|config| config.geohash)
            .unwrap_or_default();
    }
    let mut pool = args.route.build().await?;
    let mut tunnel = pool.dial(&args.origin, args.verbose).await?;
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

#[derive(Args)]
struct TestArgs {
    #[arg(default_value = "example.com:443")]
    origin: String,
    #[command(flatten)]
    route: RouteArgs,
    #[arg(long)]
    verbose: bool,
}

#[derive(Args, Clone)]
struct RouteArgs {
    /// Relay server configuration
    #[arg(long, default_value = "servers.json")]
    config: String,
    /// Bundle path (defaults to tokens/keychain-bundle.json in Keychain mode)
    #[arg(long)]
    bundle: Option<String>,
    /// Relay vendor for a direct route
    #[arg(long, default_value = "Fastly")]
    vendor: String,
    /// Relay entry (Apple for two-hop, CDN vendor for single-hop)
    #[arg(long)]
    entry: Option<String>,
    /// Two-hop egress vendor (Cloudflare by default in Keychain mode)
    #[arg(long)]
    exit: Option<String>,
    #[arg(long, default_value = "")]
    geohash: String,
    /// Use HTTP/3 to the first relay
    #[arg(long)]
    h3: bool,
    #[command(flatten)]
    keychain: conf::Keychain,
}

fn configured_vendor(servers: &[config::Server], name: &str) -> String {
    config::by_vendor(servers, name)
        .first()
        .and_then(|row| row.vendor.clone())
        .unwrap_or_else(|| title_vendor(name))
}

impl RouteArgs {
    fn bundle_path(&self) -> &str {
        self.bundle.as_deref().unwrap_or(if self.keychain.enabled {
            "tokens/keychain-bundle.json"
        } else {
            "tokens/bundle.json"
        })
    }

    fn legacy_pool(&self) -> Result<Vec<masque::Options>> {
        let servers = config::load(&self.config)?;
        let bundle = load(self.bundle_path())?;
        let entry = self.entry.as_deref().unwrap_or(&self.vendor);
        build_pool(
            &servers,
            &bundle,
            entry,
            self.exit.clone(),
            &self.geohash,
            self.h3,
        )
    }

    async fn build(&self) -> Result<socks::Pool> {
        if !self.keychain.enabled {
            return Ok(socks::Pool::Bundle(self.legacy_pool()?));
        }
        if !cfg!(target_os = "macos") {
            bail!("Keychain recovery requires macOS");
        }

        let servers = config::load(&self.config)?;
        let vendor = configured_vendor(&servers, self.entry.as_deref().unwrap_or(&self.vendor));
        let (exit, account, egress_account) = if vendor.eq_ignore_ascii_case("Apple") {
            let requested = self.exit.as_deref().unwrap_or("CloudFlare");
            let exit = configured_vendor(
                &servers,
                if requested.eq_ignore_ascii_case("Apple") {
                    "Apple_Relay"
                } else {
                    requested
                },
            );
            let account = self
                .keychain
                .ingress_account
                .clone()
                .unwrap_or_else(|| "Apple".into());
            let egress_account = self.keychain.account.clone().unwrap_or_else(|| {
                if exit.eq_ignore_ascii_case("Apple_Relay")
                    || exit.eq_ignore_ascii_case("Apple_Native_Relay")
                {
                    account.clone()
                } else {
                    store_for(&exit)
                }
            });
            (Some(exit), account, Some(egress_account))
        } else {
            if self
                .exit
                .as_ref()
                .is_some_and(|exit| !exit.eq_ignore_ascii_case(&vendor))
            {
                bail!("a separate egress requires --entry apple");
            }
            if self.keychain.ingress_account.is_some() {
                bail!("--keychain-ingress-account requires --entry apple");
            }
            let account = self
                .keychain
                .account
                .clone()
                .unwrap_or_else(|| store_for(&vendor));
            (None, account, None)
        };

        Ok(socks::Pool::Keychain(
            recovery::KeychainPool::new(recovery::Settings {
                config: self.config.clone(),
                bundle: self.bundle_path().to_string(),
                exporter: self
                    .keychain
                    .exporter
                    .clone()
                    .unwrap_or_else(|| "tools/keychain_export.py".into()),
                account,
                egress_account,
                vendor,
                exit,
                geohash: self.geohash.clone(),
                h3: self.h3,
                allow_ui: self.keychain.allow_ui,
            })
            .await?,
        ))
    }
}

async fn run_socks(args: SocksArgs) -> Result<()> {
    if args.keychain_export_interval.is_some() && !args.route.keychain.enabled {
        bail!("scheduled Keychain exports require Keychain mode");
    }
    let pool = args.route.build().await?;
    let scheduled_export = match (&pool, args.keychain_export_interval) {
        (socks::Pool::Keychain(pool), Some(seconds)) if seconds > 0 => {
            let period = std::time::Duration::from_secs(seconds);
            let first = tokio::time::Instant::now()
                .checked_add(period)
                .context("Keychain export interval is too large")?;
            Some((pool.exporter(), first, period))
        }
        _ => None,
    };
    let listener = TcpListener::bind(&args.listen).await?;
    let handler = socks::Handler {
        verbose: args.verbose,
        pool: Arc::new(AsyncMutex::new(pool)),
    };
    if let Some((exporter, first, period)) = scheduled_export {
        let pool = handler.pool.clone();
        log::info!(
            "scheduled Keychain export every {} seconds",
            period.as_secs()
        );
        tokio::spawn(async move {
            let mut tick = tokio::time::interval_at(first, period);
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tick.tick().await;
                match exporter.scheduled().await {
                    Ok(true) => {
                        if let socks::Pool::Keychain(pool) = &mut *pool.lock().await {
                            match pool.reload_tokens() {
                                Ok(()) => log::info!("scheduled Keychain bundle loaded"),
                                Err(e) => {
                                    log::warn!("scheduled Keychain bundle reload failed: {e:#}")
                                }
                            }
                        }
                    }
                    Ok(false) => log::debug!(
                        "scheduled Keychain export skipped while another export was active"
                    ),
                    Err(e) => log::warn!("scheduled Keychain export failed: {e:#}"),
                }
            }
        });
    }
    if args.pins_refresh > 0 {
        let route = args.route.clone();
        let pool = handler.pool.clone();
        let listen = args.listen.clone();
        let servers_path = route.config.clone();
        let period = std::time::Duration::from_secs(args.pins_refresh);
        log::info!(
            "pins refresh: signed-config pin check every {}s via {listen}",
            period.as_secs()
        );
        tokio::spawn(async move {
            // first check immediately at startup (closes the TOFU
            // window of a stale servers.json), then on the cadence;
            // failures retry after a short backoff.
            let backoff = std::time::Duration::from_secs(60);
            let mut next = tokio::time::Instant::now();
            loop {
                tokio::time::sleep_until(next).await;
                let listen = listen.clone();
                let servers_path = servers_path.clone();
                let res = tokio::task::spawn_blocking(move || {
                    pins::fetch_and_apply(&listen, &servers_path)
                })
                .await
                .context("pins refresh task")
                .and_then(|r| r);
                match res {
                    Ok(report) => {
                        if report.changed() > 0 {
                            log::info!(
                                "pins refresh: {} rotation(s), {} new edge(s) adopted ({} edges verified)",
                                report.rotations,
                                report.added,
                                report.edges
                            );
                            let mut p = pool.lock().await;
                            match &mut *p {
                                socks::Pool::Keychain(kp) => match kp.reload() {
                                    Ok(()) => log::info!("pins refresh: keychain pool reloaded"),
                                    Err(e) => {
                                        log::warn!("pins refresh: keychain reload failed: {e:#}")
                                    }
                                },
                                socks::Pool::Bundle(edges) => match route.legacy_pool() {
                                    Ok(new) => {
                                        *edges = new;
                                        log::info!("pins refresh: bundle pool rebuilt");
                                    }
                                    Err(e) => {
                                        log::warn!("pins refresh: pool rebuild failed: {e:#}")
                                    }
                                },
                            }
                        } else {
                            log::debug!(
                                "pins refresh: no change ({} edges verified)",
                                report.edges
                            );
                        }
                        next = tokio::time::Instant::now() + period;
                    }
                    Err(e) => {
                        log::warn!("pins refresh failed: {e:#}; retrying in {backoff:?}");
                        next = tokio::time::Instant::now() + backoff;
                    }
                }
            }
        });
    }
    if args.refresh > 0 {
        let route = args.route;
        let pool = handler.pool.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(args.refresh));
            tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            loop {
                tick.tick().await;
                let mut pool = pool.lock().await;
                let refreshed = match &mut *pool {
                    socks::Pool::Keychain(pool) => pool.reload(),
                    socks::Pool::Bundle(edges) => route.legacy_pool().map(|new| *edges = new),
                };
                match refreshed {
                    Ok(()) => log::info!("pool refreshed"),
                    Err(e) => log::warn!("pool refresh failed: {e}"),
                }
            }
        });
    }
    log::info!("socks5 listening on {}", args.listen);
    socks::serve_tcp(listener, handler).await;
    Ok(())
}

#[derive(Args)]
struct SocksArgs {
    /// Listen address
    #[arg(long, default_value = "127.0.0.1:18083")]
    listen: String,
    #[command(flatten)]
    route: RouteArgs,
    #[arg(short, long)]
    verbose: bool,
    /// Re-read the bundle file every N seconds (0 = off)
    #[arg(long, default_value_t = 6 * 3600)]
    refresh: u64,
    /// Refresh relay-edge TLS pins from the signed config every N
    /// seconds (0 = off): fetch via the own listener, verify the
    /// wrapper signature, adopt rotated pin_tls SPKIs into
    /// servers.json and the live pool
    #[arg(long, default_value_t = 6 * 3600)]
    pins_refresh: u64,
    /// Re-export and load the Keychain cache every N seconds (0 = off)
    #[arg(long, requires = "keychain")]
    keychain_export_interval: Option<u64>,
}

use tokio::net::TcpListener;

struct DaemonArgs {
    conf: String,
    verbose: bool,
}

async fn run_daemon(a: DaemonArgs) -> Result<()> {
    let c = conf::Daemon::load(&a.conf)?;
    if c.keychain_export_interval.is_some() && !c.keychain.enabled {
        bail!("keychain_export_interval requires [keychain] enabled = true");
    }
    log::info!("config: {} ([policy].mode = {:?})", a.conf, c.policy.mode);
    // Standalone Keychain mode can run under launchd without taking over
    // networkserviceproxy. Explicit legacy policy modes preserve their behavior.
    if c.policy.mode == "unmanaged" || (c.policy.mode.is_empty() && c.keychain.enabled) {
        log::info!("daemon: native relay policy is unmanaged");
    } else {
        let dargs = daemon::Args {
            conf_file: a.conf,
            socks_listen: c.listen.clone(),
            gc_proxy: c.goodconfig.proxy.clone(),
            interval: std::time::Duration::from_secs(c.interval),
            uid: c.uid,
            geohash: c.geohash.clone(),
        };
        std::thread::spawn(move || {
            if let Err(e) = daemon::run(dargs) {
                log::error!("daemon loop exited: {e:#}");
            }
        });
    }
    run_socks(SocksArgs {
        listen: c.listen,
        route: RouteArgs {
            config: c.config,
            bundle: c.bundle,
            vendor: c.vendor,
            entry: c.entry,
            exit: c.exit,
            geohash: c.geohash,
            h3: c.h3,
            keychain: c.keychain,
        },
        verbose: a.verbose,
        refresh: c.refresh,
        pins_refresh: c.pins_refresh,
        keychain_export_interval: c.keychain_export_interval,
    })
    .await
}

#[tokio::main]
async fn main() -> Result<()> {
    env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("info")).init();
    let cli = Cli::parse();
    match cli.cmd {
        Cmd::Test(args) => run_test(args).await,
        Cmd::Socks(args) => run_socks(args).await,
        Cmd::Daemon { conf, verbose } => run_daemon(DaemonArgs { conf, verbose }).await,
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
