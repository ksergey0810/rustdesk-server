use std::{
    collections::HashMap,
    net::IpAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::{Duration, Instant},
};

use hbb_common::log;
use once_cell::sync::Lazy;
use reqwest::Client;
use serde_derive::Deserialize;

const DEFAULT_SERVER_URL: &str = "http://127.0.0.1:8005";
const DEFAULT_TTL_SECS: u64 = 300;
const DEFAULT_GRACE_SECS: u64 = 900;
const DEFAULT_TIMEOUT_SECS: u64 = 2;
const CACHE_PRUNE_THRESHOLD: usize = 4096;
const CACHE_PRUNE_EXTRA_SECS: u64 = 300;
const ERROR_BACKOFF_SECS: u64 = 10;
const DEFAULT_STATS_INTERVAL_SECS: u64 = 60;

#[derive(Clone, Debug)]
pub struct Config {
    pub server_url: String,
    pub api_token: String,
    pub enforce: bool,
    pub fail_open: bool,
    pub ttl: Duration,
    pub grace: Duration,
    pub timeout: Duration,
    pub bind_uuid_pk: bool,
    pub kick_on_revoke: bool,
    pub stats_interval: Duration,
}

impl Config {
    pub fn from_env() -> Self {
        let server_url = env_string("LICENSE_SERVER_URL", DEFAULT_SERVER_URL)
            .trim_end_matches('/')
            .to_owned();
        let ttl = env_u64("LICENSE_TTL", DEFAULT_TTL_SECS).max(1);
        let grace = env_u64("LICENSE_GRACE", DEFAULT_GRACE_SECS);
        let timeout = env_u64("LICENSE_TIMEOUT", DEFAULT_TIMEOUT_SECS).max(1);
        let config = Self {
            server_url,
            api_token: env_string("LICENSE_API_TOKEN", ""),
            enforce: env_bool("LICENSE_ENFORCE", false),
            fail_open: env_bool("LICENSE_FAIL_OPEN", false),
            ttl: Duration::from_secs(ttl),
            grace: Duration::from_secs(grace),
            timeout: Duration::from_secs(timeout),
            bind_uuid_pk: env_bool("LICENSE_BIND_UUID_PK", false),
            kick_on_revoke: env_bool("LICENSE_KICK_ON_REVOKE", false),
            stats_interval: Duration::from_secs(env_u64(
                "LICENSE_STATS_INTERVAL",
                DEFAULT_STATS_INTERVAL_SECS,
            )),
        };
        if config.enforce && config.api_token.is_empty() {
            log::warn!("LICENSE_API_TOKEN is empty: license server will reject checks");
        }
        config
    }
}

static CONFIG: Lazy<Config> = Lazy::new(Config::from_env);

pub fn config() -> &'static Config {
    &CONFIG
}

static ALLOWED: AtomicU64 = AtomicU64::new(0);
static DENIED: AtomicU64 = AtomicU64::new(0);
static ERRORS: AtomicU64 = AtomicU64::new(0);
static CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
static HTTP_REQUESTS: AtomicU64 = AtomicU64::new(0);
static HTTP_ERRORS: AtomicU64 = AtomicU64::new(0);
static LATENCY_TOTAL_MS: AtomicU64 = AtomicU64::new(0);
static LATENCY_MAX_MS: AtomicU64 = AtomicU64::new(0);
static BACKOFF_SKIPS: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, Debug, Default)]
pub struct Stats {
    pub allowed: u64,
    pub denied: u64,
    pub errors: u64,
    pub cache_hits: u64,
    pub cache_misses: u64,
    pub http_requests: u64,
    pub http_errors: u64,
    pub latency_total_ms: u64,
    pub latency_max_ms: u64,
    pub backoff_skips: u64,
}

impl Stats {
    pub fn cache_lookups(&self) -> u64 {
        self.cache_hits + self.cache_misses
    }

    pub fn cache_hit_rate(&self) -> f64 {
        let lookups = self.cache_lookups();
        if lookups == 0 {
            0.0
        } else {
            self.cache_hits as f64 * 100.0 / lookups as f64
        }
    }

    pub fn latency_avg_ms(&self) -> f64 {
        if self.http_requests == 0 {
            0.0
        } else {
            self.latency_total_ms as f64 / self.http_requests as f64
        }
    }
}

pub fn stats() -> Stats {
    Stats {
        allowed: ALLOWED.load(Ordering::Relaxed),
        denied: DENIED.load(Ordering::Relaxed),
        errors: ERRORS.load(Ordering::Relaxed),
        cache_hits: CACHE_HITS.load(Ordering::Relaxed),
        cache_misses: CACHE_MISSES.load(Ordering::Relaxed),
        http_requests: HTTP_REQUESTS.load(Ordering::Relaxed),
        http_errors: HTTP_ERRORS.load(Ordering::Relaxed),
        latency_total_ms: LATENCY_TOTAL_MS.load(Ordering::Relaxed),
        latency_max_ms: LATENCY_MAX_MS.load(Ordering::Relaxed),
        backoff_skips: BACKOFF_SKIPS.load(Ordering::Relaxed),
    }
}

fn record_latency(started: Instant) -> u64 {
    let elapsed_ms = started.elapsed().as_millis() as u64;
    HTTP_REQUESTS.fetch_add(1, Ordering::Relaxed);
    LATENCY_TOTAL_MS.fetch_add(elapsed_ms, Ordering::Relaxed);
    LATENCY_MAX_MS.fetch_max(elapsed_ms, Ordering::Relaxed);
    elapsed_ms
}

static METRICS_STARTED: AtomicU64 = AtomicU64::new(0);

pub fn start_metrics_reporter() {
    let interval_secs = config().stats_interval.as_secs();
    if interval_secs == 0 {
        return;
    }
    if METRICS_STARTED.swap(1, Ordering::SeqCst) != 0 {
        return;
    }
    hbb_common::tokio::spawn(async move {
        let mut ticker =
            hbb_common::tokio::time::interval(Duration::from_secs(interval_secs));
        ticker.tick().await;
        loop {
            ticker.tick().await;
            let s = stats();
            log::info!(
                "license stats: allowed={} denied={} http_requests={} http_errors={} avg_latency_ms={:.1} max_latency_ms={} cache_hits={} cache_misses={} cache_hit_rate={:.1}% backoff_skips={}",
                s.allowed,
                s.denied,
                s.http_requests,
                s.http_errors,
                s.latency_avg_ms(),
                s.latency_max_ms,
                s.cache_hits,
                s.cache_misses,
                s.cache_hit_rate(),
                s.backoff_skips,
            );
        }
    });
}

#[derive(Clone, Copy, Debug)]
struct CacheEntry {
    allowed: bool,
    checked_at: Instant,
}

#[derive(Default)]
struct Cache {
    entries: HashMap<String, CacheEntry>,
}

impl Cache {
    fn get(&self, id: &str) -> Option<CacheEntry> {
        self.entries.get(id).copied()
    }

    fn is_fresh(&self, entry: CacheEntry, cfg: &Config, now: Instant) -> bool {
        now.saturating_duration_since(entry.checked_at) < cfg.ttl
    }

    fn put(&mut self, id: &str, allowed: bool, now: Instant) {
        self.entries.insert(
            id.to_owned(),
            CacheEntry {
                allowed,
                checked_at: now,
            },
        );
    }

    fn prune(&mut self, cfg: &Config, now: Instant) {
        if self.entries.len() <= CACHE_PRUNE_THRESHOLD {
            return;
        }
        let max_age = cfg.ttl + cfg.grace + Duration::from_secs(CACHE_PRUNE_EXTRA_SECS);
        self.entries
            .retain(|_, entry| now.saturating_duration_since(entry.checked_at) <= max_age);
    }
}

static CACHE: Lazy<Mutex<Cache>> = Lazy::new(|| Mutex::new(Cache::default()));

static REGISTERED_IPS: Lazy<Mutex<HashMap<IpAddr, (String, Instant)>>> =
    Lazy::new(|| Mutex::new(HashMap::new()));

static LAST_ERROR_AT: Lazy<Mutex<Option<Instant>>> = Lazy::new(|| Mutex::new(None));

fn lock_cache() -> std::sync::MutexGuard<'static, Cache> {
    CACHE
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn error_backoff_active() -> bool {
    LAST_ERROR_AT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .map(|at| at.elapsed() < Duration::from_secs(ERROR_BACKOFF_SECS))
        .unwrap_or(false)
}

fn note_error() {
    *LAST_ERROR_AT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Instant::now());
}

fn clear_error() {
    *LAST_ERROR_AT
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
}

pub fn remember_peer(id: &str, ip: IpAddr) {
    let cfg = config();
    let now = Instant::now();
    let mut ips = REGISTERED_IPS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    if ips.len() > CACHE_PRUNE_THRESHOLD {
        let max_age = cfg.ttl + cfg.grace + Duration::from_secs(CACHE_PRUNE_EXTRA_SECS);
        ips.retain(|_, (_, checked_at)| now.saturating_duration_since(*checked_at) <= max_age);
    }
    ips.insert(ip, (id.to_owned(), now));
}

pub fn is_peer_ip_known(ip: IpAddr) -> bool {
    let cfg = config();
    let now = Instant::now();
    let ips = REGISTERED_IPS
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    ips.get(&ip)
        .map(|(_, checked_at)| now.saturating_duration_since(*checked_at) <= cfg.ttl + cfg.grace)
        .unwrap_or(false)
}

pub fn is_source_allowed(ip: IpAddr) -> bool {
    !config().enforce || is_peer_ip_known(ip)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lookup {
    Fresh(bool),
    Fetched(bool),
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Reason {
    CacheAllow,
    CacheDeny,
    ServerAllow,
    ServerDeny,
    StaleGrace,
    FailOpen,
    FailClosed,
}

#[derive(Clone, Copy, Debug)]
struct Decision {
    allowed: bool,
    reason: Reason,
}

fn decide(cached: Option<CacheEntry>, lookup: Lookup, cfg: &Config, now: Instant) -> Decision {
    match lookup {
        Lookup::Fresh(allowed) => Decision {
            allowed,
            reason: if allowed {
                Reason::CacheAllow
            } else {
                Reason::CacheDeny
            },
        },
        Lookup::Fetched(allowed) => Decision {
            allowed,
            reason: if allowed {
                Reason::ServerAllow
            } else {
                Reason::ServerDeny
            },
        },
        Lookup::Unavailable => {
            if let Some(entry) = cached {
                let age = now.saturating_duration_since(entry.checked_at);
                if entry.allowed && age <= cfg.ttl + cfg.grace {
                    return Decision {
                        allowed: true,
                        reason: Reason::StaleGrace,
                    };
                }
            }
            Decision {
                allowed: cfg.fail_open,
                reason: if cfg.fail_open {
                    Reason::FailOpen
                } else {
                    Reason::FailClosed
                },
            }
        }
    }
}

#[derive(Deserialize)]
struct CheckDeviceResponse {
    valid: bool,
}

static CLIENT: Lazy<Option<Client>> = Lazy::new(|| {
    let cfg = config();
    match Client::builder().timeout(cfg.timeout).build() {
        Ok(client) => Some(client),
        Err(err) => {
            log::error!("failed to create license HTTP client: {}", err);
            None
        }
    }
});

async fn fetch_with(client: &Client, id: &str, cfg: &Config) -> Result<bool, String> {
    let base = format!("{}/api/check_device", cfg.server_url.trim_end_matches('/'));
    let url = reqwest::Url::parse_with_params(base.as_str(), &[("id", id)])
        .map_err(|err| format!("invalid license server URL: {err}"))?;
    let mut request = client.get(url);
    if !cfg.api_token.is_empty() {
        request = request.bearer_auth(&cfg.api_token);
    }
    let response = request
        .send()
        .await
        .map_err(|err| format!("request failed: {err}"))?;
    let status = response.status();
    if !status.is_success() {
        return Err(format!("license server returned HTTP {status}"));
    }
    let payload: CheckDeviceResponse = response
        .json()
        .await
        .map_err(|err| format!("invalid license server response: {err}"))?;
    Ok(payload.valid)
}

pub async fn is_licensed(id: &str) -> bool {
    let cfg = config();
    let now = Instant::now();

    let (cached, fresh) = {
        let cache = lock_cache();
        let cached = cache.get(id);
        let fresh = cached
            .map(|entry| cache.is_fresh(entry, cfg, now))
            .unwrap_or(false);
        (cached, fresh)
    };

    let lookup = if let Some(entry) = cached.filter(|_| fresh) {
        CACHE_HITS.fetch_add(1, Ordering::Relaxed);
        Lookup::Fresh(entry.allowed)
    } else if error_backoff_active() {
        CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
        BACKOFF_SKIPS.fetch_add(1, Ordering::Relaxed);
        Lookup::Unavailable
    } else {
        CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
        match CLIENT.as_ref() {
            Some(client) => {
                let started = Instant::now();
                match fetch_with(client, id, cfg).await {
                    Ok(allowed) => {
                        let latency_ms = record_latency(started);
                        log::debug!(
                            "license http: id={} allowed={} latency_ms={}",
                            id,
                            allowed,
                            latency_ms
                        );
                        clear_error();
                        let checked_at = Instant::now();
                        let mut cache = lock_cache();
                        cache.put(id, allowed, checked_at);
                        cache.prune(cfg, checked_at);
                        Lookup::Fetched(allowed)
                    }
                    Err(err) => {
                        let latency_ms = record_latency(started);
                        note_error();
                        HTTP_ERRORS.fetch_add(1, Ordering::Relaxed);
                        ERRORS.fetch_add(1, Ordering::Relaxed);
                        log::warn!(
                            "license check failed for id={} latency_ms={}: {}",
                            id,
                            latency_ms,
                            err
                        );
                        Lookup::Unavailable
                    }
                }
            }
            None => {
                note_error();
                ERRORS.fetch_add(1, Ordering::Relaxed);
                log::warn!("license HTTP client is not available");
                Lookup::Unavailable
            }
        }
    };

    let decision = decide(cached, lookup, cfg, Instant::now());
    if decision.allowed {
        ALLOWED.fetch_add(1, Ordering::Relaxed);
    } else {
        DENIED.fetch_add(1, Ordering::Relaxed);
    }

    if cfg.enforce {
        log::info!(
            "license check: id={} allowed={} reason={:?}",
            id,
            decision.allowed,
            decision.reason
        );
        decision.allowed
    } else {
        log::info!(
            "license check (log-only): id={} would_allow={} reason={:?}",
            id,
            decision.allowed,
            decision.reason
        );
        true
    }
}

fn raw_env(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .filter(|value| !value.is_empty())
        .or_else(|| {
            let hyphenated = name.to_uppercase().replace('_', "-");
            std::env::var(hyphenated)
                .ok()
                .filter(|value| !value.is_empty())
        })
}

fn env_string(name: &str, default: &str) -> String {
    raw_env(name).unwrap_or_else(|| default.to_owned())
}

fn env_bool(name: &str, default: bool) -> bool {
    match raw_env(name).map(|value| value.to_ascii_lowercase()) {
        Some(value) => match value.as_str() {
            "1" | "true" | "yes" | "on" => true,
            "0" | "false" | "no" | "off" => false,
            _ => default,
        },
        None => default,
    }
}

fn env_u64(name: &str, default: u64) -> u64 {
    raw_env(name)
        .and_then(|value| value.parse::<u64>().ok())
        .unwrap_or(default)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    fn test_config() -> Config {
        Config {
            server_url: "http://127.0.0.1:1".to_owned(),
            api_token: "test-token".to_owned(),
            enforce: true,
            fail_open: false,
            ttl: Duration::from_secs(300),
            grace: Duration::from_secs(900),
            timeout: Duration::from_secs(2),
            bind_uuid_pk: false,
            kick_on_revoke: false,
            stats_interval: Duration::from_secs(60),
        }
    }

    fn entry(allowed: bool, now: Instant, age: Duration) -> CacheEntry {
        CacheEntry {
            allowed,
            checked_at: now.checked_sub(age).unwrap_or(now),
        }
    }

    #[test]
    fn fresh_cache_hit() {
        let cfg = test_config();
        let now = Instant::now();
        let decision = decide(
            Some(entry(true, now, Duration::from_secs(10))),
            Lookup::Fresh(true),
            &cfg,
            now,
        );
        assert!(decision.allowed);
        assert_eq!(decision.reason, Reason::CacheAllow);
    }

    #[test]
    fn server_deny_is_enforced() {
        let cfg = test_config();
        let now = Instant::now();
        let decision = decide(None, Lookup::Fetched(false), &cfg, now);
        assert!(!decision.allowed);
        assert_eq!(decision.reason, Reason::ServerDeny);
    }

    #[test]
    fn stale_positive_within_grace_is_allowed() {
        let cfg = test_config();
        let now = Instant::now();
        let decision = decide(
            Some(entry(true, now, Duration::from_secs(600))),
            Lookup::Unavailable,
            &cfg,
            now,
        );
        assert!(decision.allowed);
        assert_eq!(decision.reason, Reason::StaleGrace);
    }

    #[test]
    fn stale_positive_beyond_grace_fails_closed() {
        let cfg = test_config();
        let now = Instant::now();
        let decision = decide(
            Some(entry(true, now, Duration::from_secs(1300))),
            Lookup::Unavailable,
            &cfg,
            now,
        );
        assert!(!decision.allowed);
        assert_eq!(decision.reason, Reason::FailClosed);
    }

    #[test]
    fn unavailable_with_fail_open_is_allowed() {
        let mut cfg = test_config();
        cfg.fail_open = true;
        let now = Instant::now();
        let decision = decide(None, Lookup::Unavailable, &cfg, now);
        assert!(decision.allowed);
        assert_eq!(decision.reason, Reason::FailOpen);
    }

    #[test]
    fn stale_negative_is_not_graced() {
        let cfg = test_config();
        let now = Instant::now();
        let decision = decide(
            Some(entry(false, now, Duration::from_secs(10))),
            Lookup::Unavailable,
            &cfg,
            now,
        );
        assert!(!decision.allowed);
        assert_eq!(decision.reason, Reason::FailClosed);
    }

    #[test]
    fn cache_freshness_respects_ttl() {
        let cfg = test_config();
        let now = Instant::now();
        let cache = Cache::default();
        assert!(cache.is_fresh(entry(true, now, Duration::from_secs(299)), &cfg, now));
        assert!(!cache.is_fresh(entry(true, now, Duration::from_secs(301)), &cfg, now));
    }

    #[test]
    fn registered_ip_is_known() {
        let known: IpAddr = "203.0.113.10".parse().unwrap();
        let unknown: IpAddr = "203.0.113.11".parse().unwrap();
        remember_peer("id-1", known);
        assert!(is_peer_ip_known(known));
        assert!(!is_peer_ip_known(unknown));
    }

    #[test]
    fn stats_rates() {
        let stats = Stats {
            allowed: 2,
            denied: 3,
            cache_hits: 3,
            cache_misses: 1,
            http_requests: 2,
            latency_total_ms: 10,
            latency_max_ms: 7,
            ..Default::default()
        };
        assert_eq!(stats.cache_lookups(), 4);
        assert!((stats.cache_hit_rate() - 75.0).abs() < f64::EPSILON);
        assert!((stats.latency_avg_ms() - 5.0).abs() < f64::EPSILON);
    }

    fn spawn_server(status: &'static str, body: &'static str) -> String {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind test server");
        let addr = listener.local_addr().expect("test server addr");
        thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buffer = [0u8; 2048];
                let _ = stream.read(&mut buffer);
                let response = format!(
                    "HTTP/1.1 {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    body.len(),
                    body
                );
                let _ = stream.write_all(response.as_bytes());
            }
        });
        format!("http://{}", addr)
    }

    fn block_on<F: std::future::Future>(future: F) -> F::Output {
        hbb_common::tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("build test runtime")
            .block_on(future)
    }

    #[test]
    fn fetch_allows_valid_response() {
        let mut cfg = test_config();
        cfg.server_url = spawn_server("200 OK", r#"{"valid":true}"#);
        let allowed = block_on(async {
            let client = Client::builder()
                .timeout(cfg.timeout)
                .build()
                .expect("build client");
            fetch_with(&client, "device-1", &cfg).await.expect("fetch")
        });
        assert!(allowed);
    }

    #[test]
    fn fetch_rejects_http_error() {
        let mut cfg = test_config();
        cfg.server_url = spawn_server("401 Unauthorized", r#"{"detail":"no"}"#);
        let error = block_on(async {
            let client = Client::builder()
                .timeout(cfg.timeout)
                .build()
                .expect("build client");
            fetch_with(&client, "device-1", &cfg)
                .await
                .expect_err("must fail")
        });
        assert!(error.contains("401"));
    }
}
