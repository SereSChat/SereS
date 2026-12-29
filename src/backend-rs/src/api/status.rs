//! Status page of the admin panel: checks every few minutes whether the parts
//! of SereS work (web app, chat server, database, Windows app updates, Apple
//! push for the iOS app, web push, calls, mail) and keeps a week of results.
//!
//! The checks only look: they load a page, ask the TURN server for our address
//! (STUN), greet the mail server and open a connection to Apple. Nothing is
//! sent to users. Runs only in the admin container.

use crate::database::Db;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
use tokio::net::{TcpStream, UdpSocket, lookup_host};

/// How often the checks run on their own.
pub const EVERY: Duration = Duration::from_secs(5 * 60);
/// Results older than this are dropped.
const KEEP_SECONDS: i64 = 7 * 24 * 3600;
const META_KEY: &str = "status_history";
const TIMEOUT: Duration = Duration::from_secs(10);
/// Slower answers count as "slow" (warn), not as down.
const SLOW_MS: u64 = 3000;

/// The services in the order the page shows them.
pub const SERVICES: &[&str] = &[
    "web", "server", "database", "windows", "ios", "web_push", "turn", "mail",
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Ok,
    Warn,
    Down,
    /// Not set up on this server; does not count for the uptime.
    Off,
}

impl State {
    fn rank(self) -> u8 {
        match self {
            State::Off => 0,
            State::Ok => 1,
            State::Warn => 2,
            State::Down => 3,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Check {
    pub state: State,
    pub detail: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ms: Option<u64>,
}

impl Check {
    fn new(state: State, detail: impl Into<String>, ms: Option<u64>) -> Self {
        Check {
            state,
            detail: detail.into(),
            ms,
        }
    }
}

/// One run of all checks. Only the latest run keeps its details.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Run {
    /// Unix seconds.
    at: i64,
    /// Service -> state.
    states: BTreeMap<String, State>,
}

#[derive(Default, Serialize, Deserialize)]
struct History {
    runs: Vec<Run>,
    #[serde(default)]
    latest: BTreeMap<String, Check>,
    #[serde(default)]
    latest_at: Option<i64>,
}

fn history() -> &'static Mutex<Option<History>> {
    static HISTORY: OnceLock<Mutex<Option<History>>> = OnceLock::new();
    HISTORY.get_or_init(|| Mutex::new(None))
}

/// Only one run at a time (the timer and "check now").
fn running() -> &'static tokio::sync::Mutex<()> {
    static RUNNING: OnceLock<tokio::sync::Mutex<()>> = OnceLock::new();
    RUNNING.get_or_init(|| tokio::sync::Mutex::new(()))
}

fn client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .user_agent(concat!("SereS-Status/", env!("CARGO_PKG_VERSION")))
            .connect_timeout(TIMEOUT)
            .timeout(TIMEOUT)
            .redirect(reqwest::redirect::Policy::limited(3))
            .build()
            .unwrap_or_default()
    })
}

fn setting(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn ms_since(start: Instant) -> u64 {
    start.elapsed().as_millis().min(u128::from(u64::MAX)) as u64
}

fn timed(state: State, ms: u64) -> State {
    if state == State::Ok && ms > SLOW_MS {
        State::Warn
    } else {
        state
    }
}

/// The chat server on this machine (both containers share the host network).
fn local_url() -> String {
    let port = setting("PORT")
        .and_then(|v| v.parse::<u16>().ok())
        .unwrap_or(2222);
    let host = setting("HOST").unwrap_or_else(|| "127.0.0.1".into());
    let host = match host.as_str() {
        "0.0.0.0" | "" => "127.0.0.1".to_owned(),
        "::" | "[::]" => "[::1]".to_owned(),
        h if h.contains(':') && !h.starts_with('[') => format!("[{h}]"),
        h => h.to_owned(),
    };
    format!("http://{host}:{port}")
}

fn public_url() -> Option<String> {
    setting("PUBLIC_URL").map(|u| u.trim_end_matches('/').to_owned())
}

async fn get(url: &str) -> (Result<reqwest::Response, String>, u64) {
    let start = Instant::now();
    let result = client()
        .get(url)
        .send()
        .await
        .map_err(|e| short_error(&e.without_url().to_string()));
    (result, ms_since(start))
}

fn short_error(text: &str) -> String {
    let text = text.trim();
    let mut short: String = text.chars().take(160).collect();
    if short.len() < text.len() {
        short.push('…');
    }
    short
}

// ------------------------------------------------------------------ checks

async fn check_web() -> Check {
    let (url, only_local) = match public_url() {
        Some(url) => (format!("{url}/"), false),
        None => (format!("{}/", local_url()), true),
    };
    match get(&url).await {
        (Ok(r), ms) if r.status().is_success() => {
            if only_local {
                Check::new(
                    State::Warn,
                    "PUBLIC_URL fehlt, nur auf dem Server geprüft",
                    Some(ms),
                )
            } else {
                Check::new(timed(State::Ok, ms), "Seite lädt", Some(ms))
            }
        }
        (Ok(r), ms) => Check::new(State::Down, format!("Antwort {}", r.status()), Some(ms)),
        (Err(e), ms) => Check::new(State::Down, format!("Nicht erreichbar: {e}"), Some(ms)),
    }
}

async fn check_server() -> Check {
    // Needs a sign-in, so "401" is the normal answer of a running server.
    match get(&format!("{}/api/me", local_url())).await {
        (Ok(r), ms) if !r.status().is_server_error() => {
            Check::new(timed(State::Ok, ms), "API antwortet", Some(ms))
        }
        (Ok(r), ms) => Check::new(State::Down, format!("Antwort {}", r.status()), Some(ms)),
        (Err(e), ms) => Check::new(State::Down, format!("Läuft nicht: {e}"), Some(ms)),
    }
}

async fn check_database(db: &Db) -> Check {
    let start = Instant::now();
    let result = crate::database::query_scalar::<i64>("SELECT 1")
        .fetch_one(db)
        .await;
    let ms = ms_since(start);
    let kind = if db.is_mysql() { "MariaDB" } else { "SQLite" };
    match result {
        Ok(_) if ms > 500 => Check::new(State::Warn, format!("{kind}, langsam"), Some(ms)),
        Ok(_) => Check::new(State::Ok, kind, Some(ms)),
        Err(e) => Check::new(
            State::Down,
            format!("{kind}: {}", short_error(&e.to_string())),
            Some(ms),
        ),
    }
}

/// The Windows app asks `/desktop/version.json` for updates.
async fn check_windows(db: &Db) -> Check {
    let base = public_url().unwrap_or_else(local_url);
    let (result, ms) = get(&format!("{base}/desktop/version.json")).await;
    let response = match result {
        Ok(r) if r.status() == reqwest::StatusCode::NOT_FOUND => {
            return Check::new(State::Off, "Keine version.json auf dem Server", Some(ms));
        }
        Ok(r) if !r.status().is_success() => {
            return Check::new(State::Down, format!("Antwort {}", r.status()), Some(ms));
        }
        Ok(r) => r,
        Err(e) => return Check::new(State::Down, format!("Nicht erreichbar: {e}"), Some(ms)),
    };
    let Some(data) = response
        .bytes()
        .await
        .ok()
        .and_then(|body| serde_json::from_slice::<Value>(&body).ok())
    else {
        return Check::new(State::Down, "version.json ist kein gültiges JSON", Some(ms));
    };
    let offered = data
        .get("version")
        .and_then(Value::as_str)
        .map(str::to_owned);
    let store = super::desktop::store_status(db).await;
    let store_version = store["effective_version"].as_str().map(str::to_owned);
    let mut detail = match (&offered, &store_version) {
        (Some(v), Some(s)) if v != s => format!("Update-Datei {v}, Store {s}"),
        (Some(v), _) => format!("Version {v}"),
        (None, Some(s)) => format!("Store {s}"),
        (None, None) => "Update-Datei da".to_owned(),
    };
    if let Some(error) = store["error"].as_str().filter(|e| !e.is_empty()) {
        detail.push_str(&format!(" · Store-Abfrage: {}", short_error(error)));
        return Check::new(State::Warn, detail, Some(ms));
    }
    Check::new(timed(State::Ok, ms), detail, Some(ms))
}

/// The iOS app gets messages and calls through Apple's push service.
async fn check_ios(db: &Db) -> Check {
    let devices = count(db, "SELECT COUNT(*) FROM apns_tokens").await;
    match super::apns::key_status() {
        None => {
            return Check::new(
                State::Off,
                "Apple-Push nicht eingerichtet (APNS_KEY_P8)",
                None,
            );
        }
        Some(false) => {
            return Check::new(
                State::Down,
                "APNs-Schlüssel ungültig oder unvollständig (APNS_KEY_P8, APNS_KEY_ID, APNS_TEAM_ID)",
                None,
            );
        }
        Some(true) => {}
    }
    // Any HTTP answer means Apple is reachable; nothing is sent.
    match get("https://api.push.apple.com/").await {
        (Ok(_), ms) => Check::new(
            timed(State::Ok, ms),
            format!("Apple erreichbar · {devices} Gerät(e)"),
            Some(ms),
        ),
        (Err(e), ms) => Check::new(
            State::Down,
            format!("Apple nicht erreichbar: {e}"),
            Some(ms),
        ),
    }
}

async fn check_web_push(db: &Db) -> Check {
    if count(db, "SELECT COUNT(*) FROM meta WHERE key='vapid_private'").await == 0 {
        return Check::new(State::Off, "Kein Push-Schlüssel", None);
    }
    let browsers = count(db, "SELECT COUNT(*) FROM push_subscriptions").await;
    Check::new(State::Ok, format!("{browsers} Browser angemeldet"), None)
}

/// One TURN address from TURN_URLS, e.g. `turn:turn.example.com:3478?transport=udp`.
#[derive(Clone, Debug, PartialEq, Eq)]
struct TurnTarget {
    host: String,
    port: u16,
    tcp: bool,
    tls: bool,
}

fn parse_turn_url(url: &str) -> Option<TurnTarget> {
    let (scheme, rest) = url.trim().split_once(':')?;
    let tls = match scheme.to_ascii_lowercase().as_str() {
        "turn" | "stun" => false,
        "turns" | "stuns" => true,
        _ => return None,
    };
    let (address, query) = rest.split_once('?').unwrap_or((rest, ""));
    let address = address.trim_start_matches("//");
    let (host, port) = if let Some(v6) = address.strip_prefix('[') {
        let (host, after) = v6.split_once(']')?;
        let port = after.strip_prefix(':').map(str::parse::<u16>);
        (host.to_owned(), port)
    } else {
        match address.rsplit_once(':') {
            Some((host, port)) => (host.to_owned(), Some(port.parse::<u16>())),
            None => (address.to_owned(), None),
        }
    };
    if host.is_empty() {
        return None;
    }
    let port = match port {
        Some(Ok(port)) => port,
        Some(Err(_)) => return None,
        None if tls => 5349,
        None => 3478,
    };
    let tcp = tls || query.to_ascii_lowercase().contains("transport=tcp");
    Some(TurnTarget {
        host,
        port,
        tcp,
        tls,
    })
}

/// STUN binding request (RFC 5389): answered without a password.
fn stun_request() -> ([u8; 20], [u8; 12]) {
    let mut id = [0_u8; 12];
    rand::fill(&mut id);
    let mut packet = [0_u8; 20];
    packet[0..2].copy_from_slice(&1_u16.to_be_bytes());
    packet[4..8].copy_from_slice(&0x2112_A442_u32.to_be_bytes());
    packet[8..20].copy_from_slice(&id);
    (packet, id)
}

fn is_stun_answer(packet: &[u8], id: &[u8; 12]) -> bool {
    packet.len() >= 20
        && (packet[0] == 0x01 && (packet[1] == 0x01 || packet[1] == 0x11))
        && packet[4..8] == 0x2112_A442_u32.to_be_bytes()
        && packet[8..20] == id[..]
}

async fn probe_turn(target: &TurnTarget) -> Result<u64, String> {
    let start = Instant::now();
    let address: SocketAddr =
        tokio::time::timeout(TIMEOUT, lookup_host((target.host.as_str(), target.port)))
            .await
            .map_err(|_| "Adresse nicht gefunden".to_owned())?
            .map_err(|_| "Adresse nicht gefunden".to_owned())?
            .next()
            .ok_or_else(|| "Adresse nicht gefunden".to_owned())?;
    let (request, id) = stun_request();
    if target.tcp {
        let mut stream = tokio::time::timeout(TIMEOUT, TcpStream::connect(address))
            .await
            .map_err(|_| "keine Antwort".to_owned())?
            .map_err(|e| e.to_string())?;
        if target.tls {
            // A TLS port that accepts connections is enough here.
            return Ok(ms_since(start));
        }
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        stream
            .write_all(&request)
            .await
            .map_err(|e| e.to_string())?;
        let mut answer = [0_u8; 512];
        let n = tokio::time::timeout(TIMEOUT, stream.read(&mut answer))
            .await
            .map_err(|_| "keine Antwort".to_owned())?
            .map_err(|e| e.to_string())?;
        return if is_stun_answer(&answer[..n], &id) {
            Ok(ms_since(start))
        } else {
            Err("falsche Antwort".into())
        };
    }
    let bind = if address.is_ipv6() {
        "[::]:0"
    } else {
        "0.0.0.0:0"
    };
    let socket = UdpSocket::bind(bind).await.map_err(|e| e.to_string())?;
    socket.connect(address).await.map_err(|e| e.to_string())?;
    let mut answer = [0_u8; 512];
    // UDP can drop a packet: ask up to three times.
    for _ in 0..3 {
        socket.send(&request).await.map_err(|e| e.to_string())?;
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_secs(3), socket.recv(&mut answer)).await
            && is_stun_answer(&answer[..n], &id)
        {
            return Ok(ms_since(start));
        }
    }
    Err("keine Antwort".into())
}

async fn check_turn() -> Check {
    let urls: Vec<String> = setting("TURN_URLS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_owned)
        .collect();
    if urls.is_empty() || setting("TURN_SECRET").is_none() {
        return Check::new(
            State::Off,
            "TURN_URLS/TURN_SECRET fehlen, Anrufe nur ohne Relay",
            None,
        );
    }
    let targets: Vec<TurnTarget> = urls.iter().filter_map(|u| parse_turn_url(u)).collect();
    if targets.is_empty() {
        return Check::new(State::Down, "TURN_URLS ungültig", None);
    }
    // All addresses at once; the answers keep the order of TURN_URLS.
    let mut tasks = tokio::task::JoinSet::new();
    for (i, target) in targets.iter().enumerate() {
        let target = target.clone();
        tasks.spawn(async move { (i, probe_turn(&target).await) });
    }
    let mut results: Vec<Result<u64, String>> = targets
        .iter()
        .map(|_| Err("abgebrochen".to_owned()))
        .collect();
    while let Some(Ok((i, result))) = tasks.join_next().await {
        results[i] = result;
    }
    let ok: Vec<u64> = results
        .iter()
        .filter_map(|r| r.as_ref().ok().copied())
        .collect();
    let failed: Vec<String> = targets
        .iter()
        .zip(&results)
        .filter_map(|(t, r)| {
            r.as_ref().err().map(|e| {
                let kind = if t.tls {
                    "TLS"
                } else if t.tcp {
                    "TCP"
                } else {
                    "UDP"
                };
                format!("{}:{} {kind}: {e}", t.host, t.port)
            })
        })
        .collect();
    let ms = ok.iter().copied().max();
    if failed.is_empty() {
        Check::new(
            timed(State::Ok, ms.unwrap_or(0)),
            format!("{} Adresse(n) antworten", ok.len()),
            ms,
        )
    } else if ok.is_empty() {
        Check::new(State::Down, failed.join(" · "), ms)
    } else {
        Check::new(State::Warn, failed.join(" · "), ms)
    }
}

async fn check_mail() -> Check {
    if !super::password_reset::mail_configured() {
        return Check::new(
            State::Off,
            "Kein Mailserver (SMTP_HOST), Codes und Links gehen nicht raus",
            None,
        );
    }
    let start = Instant::now();
    let result = tokio::task::spawn_blocking(super::password_reset::check_mail_server).await;
    let ms = ms_since(start);
    match result {
        Ok(Ok(true)) => Check::new(timed(State::Ok, ms), "Mailserver antwortet", Some(ms)),
        Ok(Ok(false)) => Check::new(
            State::Warn,
            "MAIL_DEBUG=1: Mails werden nur ins Log geschrieben",
            None,
        ),
        Ok(Err(e)) => Check::new(
            State::Down,
            format!("Mailserver: {}", short_error(&e.to_string())),
            Some(ms),
        ),
        Err(_) => Check::new(State::Down, "Prüfung abgebrochen", Some(ms)),
    }
}

async fn count(db: &Db, sql: &str) -> i64 {
    crate::database::query_scalar::<i64>(sql)
        .fetch_one(db)
        .await
        .unwrap_or(0)
}

// ------------------------------------------------------------- running

async fn run_checks(db: &Db) -> BTreeMap<String, Check> {
    let (web, server, database, windows, ios, web_push, turn, mail) = tokio::join!(
        check_web(),
        check_server(),
        check_database(db),
        check_windows(db),
        check_ios(db),
        check_web_push(db),
        check_turn(),
        check_mail(),
    );
    [
        ("web", web),
        ("server", server),
        ("database", database),
        ("windows", windows),
        ("ios", ios),
        ("web_push", web_push),
        ("turn", turn),
        ("mail", mail),
    ]
    .into_iter()
    .map(|(k, v)| (k.to_owned(), v))
    .collect()
}

async fn load(db: &Db) -> History {
    crate::database::query_scalar::<String>("SELECT value FROM meta WHERE key=?")
        .bind(META_KEY)
        .fetch_optional(db)
        .await
        .ok()
        .flatten()
        .and_then(|text| serde_json::from_str(&text).ok())
        .unwrap_or_default()
}

async fn save(db: &Db, text: String) {
    if let Err(error) = crate::database::query(
        "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
    )
    .bind(META_KEY)
    .bind(text)
    .execute(db)
    .await
    {
        tracing::warn!(%error, "could not save the status checks");
    }
}

async fn ensure_loaded(db: &Db) {
    let loaded = history().lock().map(|h| h.is_some()).unwrap_or(true);
    if !loaded {
        let saved = load(db).await;
        if let Ok(mut h) = history().lock()
            && h.is_none()
        {
            *h = Some(saved);
        }
    }
}

/// Runs all checks now and records them.
pub async fn check_now(db: &Db) {
    let _guard = running().lock().await;
    ensure_loaded(db).await;
    let checks = run_checks(db).await;
    let now = chrono::Utc::now().timestamp();
    let text = {
        let Ok(mut guard) = history().lock() else {
            return;
        };
        let h = guard.get_or_insert_with(History::default);
        h.runs.push(Run {
            at: now,
            states: checks.iter().map(|(k, v)| (k.clone(), v.state)).collect(),
        });
        h.runs.retain(|r| r.at > now - KEEP_SECONDS);
        h.latest = checks;
        h.latest_at = Some(now);
        serde_json::to_string(&*h).ok()
    };
    if let Some(text) = text {
        save(db, text).await;
    }
}

/// Starts the checks in the admin container: right away, then every 5 minutes.
pub fn start(db: Db) {
    tokio::spawn(async move {
        let mut ticker = tokio::time::interval(EVERY);
        ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            ticker.tick().await;
            check_now(&db).await;
        }
    });
}

/// Bars of the last 24 hours (48 half hours) and the uptime of a service.
fn summary(runs: &[Run], service: &str, now: i64) -> Value {
    const BUCKET: i64 = 30 * 60;
    const BUCKETS: i64 = 48;
    let mut bars: Vec<Option<State>> = vec![None; BUCKETS as usize];
    let (mut up_day, mut all_day, mut up_week, mut all_week) = (0_u32, 0_u32, 0_u32, 0_u32);
    for run in runs {
        let Some(&state) = run.states.get(service) else {
            continue;
        };
        let age = now - run.at;
        if state != State::Off {
            all_week += 1;
            up_week += u32::from(state != State::Down);
            if age < 24 * 3600 {
                all_day += 1;
                up_day += u32::from(state != State::Down);
            }
        }
        if (0..BUCKET * BUCKETS).contains(&age) {
            let slot = (BUCKETS - 1 - age / BUCKET) as usize;
            let bar = &mut bars[slot];
            if bar.is_none_or(|b| state.rank() > b.rank()) {
                *bar = Some(state);
            }
        }
    }
    let percent = |up: u32, all: u32| {
        (all > 0).then(|| (f64::from(up) * 1000.0 / f64::from(all)).round() / 10.0)
    };
    json!({
        "bars": bars,
        "uptime_24h": percent(up_day, all_day),
        "uptime_7d": percent(up_week, all_week),
    })
}

/// What the status page shows.
pub async fn report(db: &Db) -> Value {
    ensure_loaded(db).await;
    let now = chrono::Utc::now().timestamp();
    let Ok(guard) = history().lock() else {
        return json!({ "services": [] });
    };
    let empty = History::default();
    let h = guard.as_ref().unwrap_or(&empty);
    let services: Vec<Value> = SERVICES
        .iter()
        .map(|id| {
            let mut entry = summary(&h.runs, id, now);
            let latest = h.latest.get(*id);
            entry["id"] = json!(id);
            entry["state"] = json!(latest.map(|c| c.state));
            entry["detail"] = json!(latest.map(|c| c.detail.clone()));
            entry["ms"] = json!(latest.and_then(|c| c.ms));
            entry
        })
        .collect();
    let checked_at = h
        .latest_at
        .and_then(|t| chrono::DateTime::from_timestamp(t, 0))
        .map(|t| t.to_rfc3339_opts(chrono::SecondsFormat::Secs, true));
    json!({
        "checked_at": checked_at,
        "every_minutes": EVERY.as_secs() / 60,
        "services": services,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_turn_addresses() {
        assert_eq!(
            parse_turn_url("turn:turn.example.com:3478?transport=udp"),
            Some(TurnTarget {
                host: "turn.example.com".into(),
                port: 3478,
                tcp: false,
                tls: false
            })
        );
        assert_eq!(
            parse_turn_url("turn:turn.example.com?transport=tcp"),
            Some(TurnTarget {
                host: "turn.example.com".into(),
                port: 3478,
                tcp: true,
                tls: false
            })
        );
        assert_eq!(
            parse_turn_url("turns:[2001:db8::1]"),
            Some(TurnTarget {
                host: "2001:db8::1".into(),
                port: 5349,
                tcp: true,
                tls: true
            })
        );
        assert_eq!(parse_turn_url("http://example.com"), None);
        assert_eq!(parse_turn_url("turn::abc"), None);
    }

    #[test]
    fn stun_answer_must_match_the_request() {
        let (request, id) = stun_request();
        assert_eq!(&request[0..2], &[0, 1]);
        let mut answer = request;
        answer[0] = 0x01;
        answer[1] = 0x01;
        assert!(is_stun_answer(&answer, &id));
        answer[19] ^= 1;
        assert!(!is_stun_answer(&answer, &id));
        assert!(!is_stun_answer(&request, &id));
    }

    #[test]
    fn bars_take_the_worst_state_and_uptime_skips_off() {
        let now = 1_000_000;
        let run = |ago: i64, state: State| Run {
            at: now - ago,
            states: [("web".to_owned(), state), ("mail".to_owned(), State::Off)]
                .into_iter()
                .collect(),
        };
        let runs = vec![
            run(60, State::Ok),
            run(120, State::Down),
            run(2 * 3600, State::Ok),
            run(3 * 24 * 3600, State::Ok),
        ];
        let web = summary(&runs, "web", now);
        assert_eq!(web["bars"][47], json!("down"));
        assert_eq!(web["bars"][43], json!("ok"));
        assert_eq!(web["bars"][0], Value::Null);
        assert_eq!(web["uptime_24h"], json!(66.7));
        assert_eq!(web["uptime_7d"], json!(75.0));
        let mail = summary(&runs, "mail", now);
        assert_eq!(mail["uptime_24h"], Value::Null);
        assert_eq!(mail["bars"][47], json!("off"));
    }

    #[tokio::test]
    async fn stun_over_udp_reaches_a_local_server() {
        let server = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let port = server.local_addr().unwrap().port();
        tokio::spawn(async move {
            let mut buf = [0_u8; 64];
            let (n, from) = server.recv_from(&mut buf).await.unwrap();
            let mut answer = buf;
            answer[0] = 0x01;
            answer[1] = 0x01;
            server.send_to(&answer[..n], from).await.unwrap();
        });
        let target = TurnTarget {
            host: "127.0.0.1".into(),
            port,
            tcp: false,
            tls: false,
        };
        assert!(probe_turn(&target).await.is_ok());
    }
}
