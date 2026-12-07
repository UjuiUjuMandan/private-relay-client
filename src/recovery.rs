//! Keychain credential pools, scheduled export and per-hop CONNECT recovery.

use std::collections::{HashMap, HashSet};
use std::io::ErrorKind;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{anyhow, bail, Context, Result};
use tokio::process::Command;
use tokio::sync::Mutex;

use crate::{config, masque, tokens};
use masque::Hop;

const MAX_ATTEMPTS: usize = 4;
const EXPORT_COOLDOWN: Duration = Duration::from_secs(60);
const EXPORT_TIMEOUT: Duration = Duration::from_secs(45);
const DIAL_TIMEOUT: Duration = Duration::from_secs(40);

type Credentials = HashMap<String, Vec<tokens::Blob>>;
type Rejected = HashMap<String, HashMap<[u8; 32], i64>>;

pub struct Settings {
    pub config: String,
    pub bundle: String,
    pub exporter: PathBuf,
    pub account: String,
    pub egress_account: Option<String>,
    pub vendor: String,
    pub exit: Option<String>,
    pub geohash: String,
    pub h3: bool,
    pub allow_ui: bool,
}

impl Settings {
    fn accounts(&self) -> impl Iterator<Item = &str> {
        std::iter::once(self.account.as_str()).chain(
            self.egress_account
                .as_deref()
                .filter(|name| *name != self.account),
        )
    }

    fn account_for(&self, hop: Hop) -> Option<&str> {
        match hop {
            Hop::Direct | Hop::Ingress => Some(&self.account),
            Hop::Egress => self.egress_account.as_deref(),
        }
    }
}

pub struct KeychainPool {
    exporter: KeychainExporter,
    edges: Vec<masque::Options>,
    credentials: Credentials,
    rejected: Rejected,
}

/// A single writer for a pool's bundle. The scheduled job holds the writer
/// lock while the subprocess runs and releases it before taking the SOCKS pool lock.
#[derive(Clone)]
pub struct KeychainExporter {
    settings: Arc<Settings>,
    last_attempt: Arc<Mutex<HashMap<String, Instant>>>,
}

impl KeychainExporter {
    fn new(settings: Settings) -> Self {
        Self {
            settings: Arc::new(settings),
            last_attempt: Arc::new(Mutex::new(HashMap::new())),
        }
    }

    /// Return false if a startup or recovery export is already in progress.
    pub async fn scheduled(&self) -> Result<bool> {
        let Ok(mut last) = self.last_attempt.try_lock() else {
            return Ok(false);
        };
        let accounts: Vec<_> = self.settings.accounts().collect();
        self.run(&accounts, "scheduled", &mut last).await?;
        Ok(true)
    }

    async fn on_demand(&self, accounts: &[String], reason: &str) -> Result<()> {
        let mut last = self.last_attempt.lock().await;
        let due: Vec<_> = accounts
            .iter()
            .map(String::as_str)
            .filter(|account| {
                last.get(*account)
                    .is_none_or(|when| when.elapsed() >= EXPORT_COOLDOWN)
            })
            .collect();
        if due.is_empty() {
            bail!("Keychain export is backing off for {accounts:?} (60 seconds per account)");
        }
        self.run(&due, reason, &mut last).await
    }

    async fn run(
        &self,
        accounts: &[&str],
        reason: &str,
        last: &mut HashMap<String, Instant>,
    ) -> Result<()> {
        let start = Instant::now();
        for account in accounts {
            last.insert((*account).to_string(), start);
        }
        log::info!(
            "Keychain {reason} export started accounts={accounts:?} helper={:?} bundle={:?} ui={}",
            self.settings.exporter,
            self.settings.bundle,
            self.settings.allow_ui
        );

        let mut command = Command::new("python3");
        command.arg(&self.settings.exporter);
        for account in accounts {
            command.arg("--account").arg(account);
        }
        if self.settings.egress_account.is_some() {
            command.arg("--merge");
        }
        command
            .arg("--out")
            .arg(&self.settings.bundle)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .kill_on_drop(true);
        if self.settings.allow_ui {
            command.arg("--allow-ui");
        }

        let status = tokio::time::timeout(EXPORT_TIMEOUT, command.status())
            .await
            .with_context(|| {
                format!("Keychain {reason} export or authorization timed out for {accounts:?}")
            })?
            .with_context(|| {
                format!(
                    "could not run Keychain exporter {:?} with python3",
                    self.settings.exporter
                )
            })?;
        if !status.success() {
            bail!("Keychain {reason} export failed for {accounts:?} ({status}); see the Keychain diagnostic above");
        }
        log::info!(
            "Keychain {reason} export completed accounts={accounts:?} elapsed_ms={}",
            start.elapsed().as_millis()
        );
        Ok(())
    }
}

impl KeychainPool {
    pub async fn new(settings: Settings) -> Result<Self> {
        let edges = load_edges(&settings)?;
        let credentials = match load_tokens(&settings) {
            Ok(tokens) => tokens,
            Err(error)
                if error
                    .downcast_ref::<std::io::Error>()
                    .is_some_and(|e| e.kind() == ErrorKind::NotFound) =>
            {
                HashMap::new()
            }
            Err(error) => return Err(error),
        };
        for edge in &edges {
            log::info!("Keychain relay route {}", edge.describe_route());
        }
        let mut pool = Self {
            exporter: KeychainExporter::new(settings),
            edges,
            credentials: HashMap::new(),
            rejected: HashMap::new(),
        };
        pool.apply_tokens(credentials);
        if !pool.missing_accounts().is_empty() {
            pool.export("startup").await?;
            pool.check_ready()?;
        }
        Ok(pool)
    }

    pub fn reload(&mut self) -> Result<()> {
        let edges = load_edges(&self.exporter.settings)?;
        self.reload_tokens()?;
        self.edges = edges;
        Ok(())
    }

    pub fn exporter(&self) -> KeychainExporter {
        self.exporter.clone()
    }

    pub fn reload_tokens(&mut self) -> Result<()> {
        let credentials = load_tokens(&self.exporter.settings)?;
        self.apply_tokens(credentials);
        Ok(())
    }

    fn apply_tokens(&mut self, credentials: Credentials) {
        let previous = std::mem::replace(&mut self.credentials, credentials);
        let now = unix_now();
        self.rejected.retain(|_, entries| {
            entries.retain(|_, expiry| *expiry > now);
            !entries.is_empty()
        });
        for account in self.exporter.settings.accounts() {
            let old: HashSet<_> = previous
                .get(account)
                .into_iter()
                .flatten()
                .map(|token| token.fingerprint)
                .collect();
            let available = self.credentials.get(account).map_or(0, Vec::len);
            let mut usable = 0;
            let mut new = 0;
            let mut earliest = None;
            for token in self.available_tokens(account) {
                usable += 1;
                new += usize::from(!old.contains(&token.fingerprint));
                earliest = earliest.into_iter().chain(token.expires).min();
            }
            log::info!(
                "Keychain bundle account={account:?} current={available} usable={usable} newly_usable={new} earliest_expiry_in_seconds={:?}",
                earliest.map(|expiry| expiry - now)
            );
        }
    }

    fn available_tokens<'a>(&'a self, account: &str) -> impl Iterator<Item = &'a tokens::Blob> {
        let now = unix_now();
        let rejected = self.rejected.get(account);
        self.credentials
            .get(account)
            .into_iter()
            .flatten()
            .filter(move |token| {
                token.expires.is_some_and(|expiry| expiry > now)
                    && !rejected.is_some_and(|entries| entries.contains_key(&token.fingerprint))
            })
    }

    fn next_token(&self, account: &str) -> Option<&tokens::Blob> {
        self.available_tokens(account).next()
    }

    fn missing_accounts(&self) -> Vec<String> {
        self.exporter
            .settings
            .accounts()
            .filter(|name| self.next_token(name).is_none())
            .map(str::to_string)
            .collect()
    }

    fn check_ready(&self) -> Result<()> {
        let missing = self.missing_accounts();
        if !missing.is_empty() {
            bail!("Keychain cache yielded no untried current tokens for {missing:?}; check the account and export diagnostics");
        }
        Ok(())
    }

    async fn export(&mut self, reason: &str) -> Result<()> {
        let missing = self.missing_accounts();
        if let Err(error) = self.exporter.on_demand(&missing, reason).await {
            // A scheduled export may have published while we waited for the
            // writer lock, before its task could acquire the pool lock.
            if self.reload_tokens().is_ok() && self.missing_accounts().is_empty() {
                return Ok(());
            }
            return Err(error);
        }
        self.reload_tokens()
    }

    pub async fn dial(&mut self, origin: &str, verbose: bool) -> Result<masque::Tunnel> {
        self.connect_with(|edges| async move {
            tokio::time::timeout(DIAL_TIMEOUT, dial_edges(&edges, origin, verbose, true))
                .await
                .context("relay connection timed out")?
        })
        .await
    }

    async fn connect_with<T, F: std::future::Future<Output = Result<T>>>(
        &mut self,
        mut dial: impl FnMut(Vec<masque::Options>) -> F,
    ) -> Result<T> {
        let mut reloaded = false;
        let mut exported = false;
        let mut last_rejection = None;
        for _ in 0..MAX_ATTEMPTS {
            if !self.missing_accounts().is_empty() && !reloaded {
                // A manual or periodic file update may already contain new tokens.
                if let Err(error) = self.reload() {
                    log::warn!("relay pool reload before Keychain refresh failed: {error:#}");
                }
                reloaded = true;
            }
            if !self.missing_accounts().is_empty() && !exported {
                self.export("recovery")
                    .await
                    .context("no untried current tokens for one or more relay hops")?;
                exported = true;
            }
            let settings = &self.exporter.settings;
            let primary = self.next_token(&settings.account).with_context(|| {
                format!(
                    "no untried current token for relay account {:?}",
                    settings.account
                )
            })?;
            let secondary = match &settings.egress_account {
                Some(name) => Some(self.next_token(name).with_context(|| {
                    format!("no untried current token for egress account {name:?}")
                })?),
                None => None,
            };
            let mut edges = self.edges.clone();
            for edge in &mut edges {
                edge.token_b64.clone_from(&primary.b64);
                edge.scheme = primary.scheme().to_string();
                if let Some(token) = secondary {
                    edge.token2_b64 = Some(token.b64.clone());
                    edge.scheme2 = Some(token.scheme().to_string());
                }
            }

            match dial(edges).await {
                Err(error) => {
                    let Some(hop) = masque::rejected_hop(&error) else {
                        return Err(error);
                    };
                    let account = settings
                        .account_for(hop)
                        .context("unexpected egress rejection for a direct route")?
                        .to_string();
                    let token = if hop == Hop::Egress {
                        secondary.unwrap_or(primary)
                    } else {
                        primary
                    };
                    let (fingerprint, expiry) = (
                        token.fingerprint,
                        token.expires.expect("next_token checks expiry"),
                    );
                    self.rejected
                        .entry(account.clone())
                        .or_default()
                        .insert(fingerprint, expiry);
                    log::info!(
                        "relay CONNECT 401 hop={hop} account={account:?}; retired token, remaining={}",
                        self.available_tokens(&account).count()
                    );
                    last_rejection = Some(error);
                }
                Ok(tunnel) => {
                    if last_rejection.is_some() {
                        log::info!("relay CONNECT recovered after token rotation");
                    }
                    return Ok(tunnel);
                }
            }
        }
        Err(last_rejection.expect("each attempt returned a 401"))
            .context("relay token retry limit reached for this request")
    }
}

fn unix_now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as i64
}

fn load_edges(settings: &Settings) -> Result<Vec<masque::Options>> {
    let servers = config::load(&settings.config)?;
    let mut edges = if let Some(exit) = &settings.exit {
        let native = exit.eq_ignore_ascii_case("Apple_Relay")
            || exit.eq_ignore_ascii_case("Apple_Native_Relay");
        masque::chained_edges(&servers, exit, native, &settings.geohash, settings.h3)?
    } else {
        masque::single_hop_edges(&servers, &settings.vendor, &settings.geohash, settings.h3)?
    };
    for edge in &mut edges {
        edge.authenticate_relays()?;
    }
    Ok(edges)
}

fn load_tokens(settings: &Settings) -> Result<Credentials> {
    let bundle = tokens::Bundle::load(&settings.bundle)?;
    let now = unix_now();
    let mut credentials = Credentials::new();
    for token in bundle.all() {
        let account = settings
            .accounts()
            .find(|name| name.eq_ignore_ascii_case(&token.vendor));
        if let Some(name) = account.filter(|_| token.expires.is_some_and(|expiry| expiry > now)) {
            credentials.entry(name.to_string()).or_default().push(token);
        }
    }
    for tokens in credentials.values_mut() {
        // Keep the longest-format preference used by the existing client.
        // Within a format, keep the bundle order (newer batches first).
        tokens.sort_by_key(|token| std::cmp::Reverse(token.b64.len()));
        let mut seen = HashSet::new();
        tokens.retain(|token| seen.insert(token.fingerprint));
    }
    Ok(credentials)
}

pub(crate) async fn dial_edges(
    edges: &[masque::Options],
    origin: &str,
    verbose: bool,
    prefer_auth_error: bool,
) -> Result<masque::Tunnel> {
    let mut last = None;
    let mut rejected = None;
    for edge in edges {
        let result = if edge.connect_target.is_some() {
            masque::dial_chained(edge, origin).await
        } else {
            masque::dial(edge, origin).await
        };
        match result {
            Ok(tunnel) => return Ok(tunnel),
            Err(error) => {
                if verbose {
                    log::info!("dial {} failed: {error:#}", edge.describe_route());
                }
                if prefer_auth_error && masque::is_token_rejection(&error) {
                    rejected = Some(error);
                } else {
                    last = Some(error);
                }
            }
        }
    }
    Err(rejected
        .or(last)
        .unwrap_or_else(|| anyhow!("empty relay pool")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::future::ready;

    fn blobs(account: &str, ids: &[u8]) -> Vec<tokens::Blob> {
        ids.iter()
            .map(|&id| tokens::Blob {
                vendor: account.into(),
                b64: id.to_string(),
                key_id: [0; 8],
                lead: 1,
                expires: Some(unix_now() + 3600),
                fingerprint: [id; 32],
            })
            .collect()
    }

    fn pool(ids: &[u8], egress: Option<&[u8]>) -> KeychainPool {
        let mut credentials = HashMap::from([("CloudFlare".into(), blobs("CloudFlare", ids))]);
        if let Some(ids) = egress {
            credentials.insert("Fastly".into(), blobs("Fastly", ids));
        }
        KeychainPool {
            exporter: KeychainExporter::new(Settings {
                config: String::new(),
                bundle: String::new(),
                exporter: PathBuf::new(),
                account: "CloudFlare".into(),
                egress_account: egress.map(|_| "Fastly".into()),
                vendor: "CloudFlare".into(),
                exit: egress.map(|_| "Fastly".into()),
                geohash: String::new(),
                h3: false,
                allow_ui: false,
            }),
            edges: vec![masque::Options::default()],
            credentials,
            rejected: HashMap::new(),
        }
    }

    fn rejection() -> anyhow::Error {
        masque::ConnectRejection { status: 401 }.into()
    }

    #[tokio::test]
    async fn auth_rejection_retires_duplicate_bytes_and_uses_next_cached_token() {
        let mut pool = pool(&[1, 1, 2], None);
        let mut attempted = Vec::new();
        let token = pool
            .connect_with(|edges| {
                let token = edges[0].token_b64.clone();
                attempted.push(token.clone());
                ready(if token == "1" {
                    Err(rejection())
                } else {
                    Ok(token)
                })
            })
            .await
            .unwrap();
        assert_eq!(token, "2");
        assert_eq!(attempted, ["1", "2"]);
        assert_eq!(pool.next_token("CloudFlare").unwrap().b64, "2");
        assert!(pool.exporter.last_attempt.lock().await.is_empty());
    }

    #[tokio::test]
    async fn chained_rejection_rotates_only_the_account_for_that_hop() {
        let mut pool = pool(&[1, 2], Some(&[3, 4]));
        let mut seen = Vec::new();
        pool.connect_with(|edges| {
            seen.push((
                edges[0].token_b64.clone(),
                edges[0].token2_b64.clone().unwrap(),
            ));
            ready(match seen.len() {
                1 => Err(rejection().context(Hop::Ingress)),
                2 => Err(rejection().context(Hop::Egress)),
                _ => Ok(()),
            })
        })
        .await
        .unwrap();
        assert_eq!(
            seen,
            [
                ("1".into(), "3".into()),
                ("2".into(), "3".into()),
                ("2".into(), "4".into())
            ]
        );
        assert!(pool.exporter.last_attempt.lock().await.is_empty());
    }

    #[tokio::test]
    async fn transport_and_other_http_errors_leave_credentials_alone() {
        for error in [
            anyhow!("DNS failure"),
            anyhow!("TLS failure").context(Hop::Egress),
            anyhow!("timeout"),
            masque::ConnectRejection { status: 403 }.into(),
            masque::ConnectRejection { status: 500 }.into(),
        ] {
            let mut pool = pool(&[1, 2], None);
            let mut error = Some(error);
            assert!(pool
                .connect_with(|_| ready(Err::<(), _>(error.take().unwrap())))
                .await
                .is_err());
            assert!(pool.rejected.is_empty());
            assert!(pool.exporter.last_attempt.lock().await.is_empty());
        }
    }

    #[tokio::test]
    async fn bounds_retries_per_request() {
        let mut pool = pool(&[1, 2, 3, 4, 5], None);
        let error = pool
            .connect_with(|_| ready(Err::<(), _>(rejection())))
            .await
            .unwrap_err();
        assert!(error.to_string().contains("retry limit"));
        assert_eq!(pool.rejected["CloudFlare"].len(), MAX_ATTEMPTS);
        assert_eq!(pool.next_token("CloudFlare").unwrap().b64, "5");
    }

    #[tokio::test]
    async fn skips_expired_and_previously_rejected_tokens_during_backoff() {
        let mut pool = pool(&[1, 2], None);
        pool.credentials.get_mut("CloudFlare").unwrap()[0].expires = Some(unix_now());
        pool.rejected.insert(
            "CloudFlare".into(),
            HashMap::from([([2; 32], unix_now() + 3600)]),
        );
        pool.exporter
            .last_attempt
            .lock()
            .await
            .insert("CloudFlare".into(), Instant::now());
        let error = pool
            .connect_with(|_| ready(Ok::<_, anyhow::Error>(())))
            .await
            .unwrap_err();
        assert!(format!("{error:#}").contains("backing off"));
    }

    #[tokio::test]
    async fn scheduled_export_skips_a_writer_already_in_progress() {
        let exporter = pool(&[1], None).exporter();
        let in_progress = exporter.last_attempt.lock().await;
        assert!(!exporter.scheduled().await.unwrap());
        assert!(in_progress.is_empty());
    }
}
