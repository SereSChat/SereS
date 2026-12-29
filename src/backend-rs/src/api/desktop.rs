//! `/desktop/version.json`: the required version of the Windows apps.
//!
//! The file in `src/public/desktop/version.json` is served as it is, with one
//! addition: the server asks the Microsoft Store which version of the Store
//! app is live (public catalogue, the same one the Store app uses) and puts it
//! into `msstore.version`. Store installs that are older are then locked until
//! they update from the Store, without anyone raising the number by hand.
//!
//! - Product: the `productid` in `msstore.url`; package name: `msstore.identity`.
//! - Checked right after every start of the chat server, then every 30
//!   minutes (5 after a failed check), in the background (a request never
//!   waits for the Store). The admin panel shows the result and can check at
//!   once ("Jetzt im Store abfragen"); the chat server takes that result from
//!   the database within 30 seconds. The last result is kept in the database
//!   (`meta`, key `msstore_check`), so it applies right after a restart.
//! - Only ever raises the number from the file, never lowers it (a stale
//!   catalogue answer can't lock newer installs).
//! - `SERES_MSSTORE_CHECK=0` turns the check off.
//! - `SERES_MSSTORE_VERSION=2.0.0` (in `.env`) sets the Store version by hand
//!   instead; it wins over the file and the automatic check.
//!
//! The native app 2.0.0 (Store build) locked itself on any other Store
//! version, also an older one. For it (user agent
//! `SereS-Desktop/<version> (…; native)`) `msstore.version` is never lower
//! than its own version, so only a really newer Store version locks it.

use std::{
    path::PathBuf,
    sync::{Mutex, OnceLock},
    time::Duration,
};

use axum::{
    Router,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::Value;

use crate::{database::Db, state::AppState};

const CHECK_EVERY: Duration = Duration::from_secs(30 * 60);
const RETRY_AFTER_ERROR: Duration = Duration::from_secs(5 * 60);
const CATALOG: &str = "https://displaycatalog.mp.microsoft.com/v7.0/products";
/// "Microsoft Root Certificate Authority 2011", from
/// <https://www.microsoft.com/pki/certs/MicRooCerAut2011_2011_03_22.crt>.
/// Microsoft signs some of its update and Store hosts with it, and it is not
/// among the web's usual root certificates that reqwest brings along. Trusted
/// only for the Store check.
const MICROSOFT_ROOT: &[u8] = include_bytes!("../../certs/microsoft-root-2011.pem");

pub fn router() -> Router<AppState> {
    Router::new().route("/desktop/version.json", get(version_file))
}

fn public_dir() -> PathBuf {
    std::env::var_os("SERES_PUBLIC_DIR")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../public"))
}

fn check_enabled() -> bool {
    std::env::var("SERES_MSSTORE_CHECK")
        .map(|v| v.trim() != "0")
        .unwrap_or(true)
}

/// `SERES_MSSTORE_VERSION` from the environment, if it is a version number.
fn manual_store_version() -> Option<String> {
    let value = std::env::var("SERES_MSSTORE_VERSION").ok()?;
    let value = value.trim();
    let ok = !value.is_empty()
        && value.len() <= 20
        && value
            .split('.')
            .all(|p| !p.is_empty() && p.parse::<u64>().is_ok());
    ok.then(|| value.to_string())
}

async fn version_file(headers: HeaderMap) -> Response {
    let path = public_dir().join("desktop").join("version.json");
    let Ok(text) = tokio::fs::read_to_string(&path).await else {
        return StatusCode::NOT_FOUND.into_response();
    };
    let body = match serde_json::from_str::<Value>(&text) {
        Ok(mut data) => {
            let mut pending = None;
            if let Some(manual) = manual_store_version() {
                if let Some(store) = data.get_mut("msstore").and_then(Value::as_object_mut) {
                    store.insert("version".into(), Value::String(manual));
                }
            } else if check_enabled()
                && let Some((product, identity)) = store_product(&data)
                && let Some(check) = known_check(&product, &identity)
            {
                let now = chrono::Utc::now();
                if let Some(live) = check.released(now) {
                    apply_store_version(&mut data, &live);
                }
                if let (Some(latest), Some(at)) = (check.version.clone(), check.releases_at(now)) {
                    pending = Some((latest, at));
                }
            }
            if let Some(own) = headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .and_then(native_app_version)
            {
                apply_store_version(&mut data, &own);
            }
            if let Some((latest, at)) = pending {
                apply_pending(&mut data, &latest, &at);
            }
            serde_json::to_string_pretty(&data).unwrap_or(text)
        }
        // Not ours to fix here: serve the file as it is.
        Err(_) => text,
    };
    let mut response = body.into_response();
    let headers = response.headers_mut();
    headers.insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json; charset=utf-8"),
    );
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

/// Store product id (from `msstore.url`) and package identity name.
fn store_product(data: &Value) -> Option<(String, String)> {
    let store = data.get("msstore")?;
    let identity = store.get("identity")?.as_str()?.trim();
    let link = store.get("url")?.as_str()?;
    let product = url::Url::parse(link)
        .ok()?
        .query_pairs()
        .find(|(k, _)| k.eq_ignore_ascii_case("productid"))
        .map(|(_, v)| v.to_string())
        .or_else(|| {
            // https://apps.microsoft.com/detail/9P0ZWNGKB4MD
            link.rsplit('/')
                .next()
                .map(|s| s.split('?').next().unwrap_or("").to_string())
        })?;
    let valid = |s: &str| {
        !s.is_empty()
            && s.len() <= 64
            && s.chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-')
    };
    (valid(&product) && valid(identity)).then(|| (product, identity.to_string()))
}

/// Puts the live Store version into `msstore.version` if it is newer.
fn apply_store_version(data: &mut Value, live: &str) {
    let Some(store) = data.get_mut("msstore").and_then(Value::as_object_mut) else {
        return;
    };
    let current = store
        .get("version")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    if current.is_empty() || newer(live, &current) {
        store.insert("version".into(), Value::String(live.to_string()));
    }
}

/// The version of the native app from its user agent
/// (`SereS-Desktop/2.0.0 (Windows NT 10.0; native)` → `2.0.0`).
fn native_app_version(user_agent: &str) -> Option<String> {
    let rest = user_agent.strip_prefix("SereS-Desktop/")?;
    if !rest.ends_with("; native)") {
        return None;
    }
    let version = rest.split_whitespace().next()?;
    let ok = !version.is_empty()
        && version.len() <= 20
        && version
            .split('.')
            .all(|p| !p.is_empty() && p.parse::<u64>().is_ok());
    ok.then(|| version.to_string())
}

fn parts(version: &str) -> Vec<u64> {
    version
        .trim()
        .split('.')
        .map(|p| p.parse().unwrap_or(0))
        .collect()
}

/// `a` is a higher version than `b` (missing parts count as 0).
fn newer(a: &str, b: &str) -> bool {
    let (a, b) = (parts(a), parts(b));
    let len = a.len().max(b.len());
    for i in 0..len {
        let (x, y) = (
            a.get(i).copied().unwrap_or(0),
            b.get(i).copied().unwrap_or(0),
        );
        if x != y {
            return x > y;
        }
    }
    false
}

/// The highest package version of `identity` in the catalogue answer, as the
/// app version ("2.0.0.0" → "2.0.0"; MSIX needs four parts, the apps use three).
fn version_from_catalog(catalog: &Value, identity: &str) -> Option<String> {
    let prefix = format!("{identity}_");
    let mut best: Option<String> = None;
    let mut stack = vec![catalog];
    while let Some(value) = stack.pop() {
        match value {
            Value::Object(map) => {
                if let Some(Value::String(name)) = map.get("PackageFullName")
                    && let Some(rest) = name.strip_prefix(&prefix)
                {
                    let version = rest.split('_').next().unwrap_or("");
                    let ok = version.split('.').count() == 4
                        && version.split('.').all(|p| p.parse::<u64>().is_ok());
                    if ok && best.as_deref().is_none_or(|b| newer(version, b)) {
                        best = Some(version.to_string());
                    }
                }
                stack.extend(map.values());
            }
            Value::Array(items) => stack.extend(items),
            _ => {}
        }
    }
    best.map(|v| v.strip_suffix(".0").map(str::to_string).unwrap_or(v))
}

/// The result of the last Store check. Kept in memory for `version.json`
/// and in the database (`meta`, key `msstore_check`), so the admin panel's
/// "check now" (its own container) reaches the chat server, and a restarted
/// server knows the last version before its first own check is done.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StoreCheck {
    /// `<product>/<identity>` the check was for.
    pub key: String,
    /// Last version found (kept when a later check fails).
    pub version: Option<String>,
    /// When the Store was last asked (RFC 3339, UTC).
    pub checked_at: Option<String>,
    /// Why the last check failed; `None` when it worked.
    pub error: Option<String>,
    /// When `version` was first seen in the catalogue. The catalogue shows a
    /// new version before the Store offers it on every device, so it only
    /// counts after the grace period (`SERES_MSSTORE_GRACE_HOURS`).
    #[serde(default)]
    pub seen_at: Option<String>,
    /// The version that counted before `version` showed up.
    #[serde(default)]
    pub previous: Option<String>,
}

impl StoreCheck {
    /// The version that apps must have now: `version` once its grace period
    /// is over, before that the one that counted before.
    fn released(&self, now: chrono::DateTime<chrono::Utc>) -> Option<String> {
        let seen = self
            .seen_at
            .as_deref()
            .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok());
        let waited = match seen {
            Some(at) => now
                .signed_duration_since(at.with_timezone(&chrono::Utc))
                .to_std()
                .is_ok_and(|age| age >= grace_period()),
            // Saved before there was a grace period: counts.
            None => true,
        };
        if waited {
            self.version.clone()
        } else {
            self.previous.clone()
        }
    }

    /// When `version` starts to count (RFC 3339), if it doesn't yet.
    fn releases_at(&self, now: chrono::DateTime<chrono::Utc>) -> Option<String> {
        let at = chrono::DateTime::parse_from_rfc3339(self.seen_at.as_deref()?).ok()?;
        let grace = chrono::Duration::from_std(grace_period()).ok()?;
        let release = at.with_timezone(&chrono::Utc) + grace;
        (release > now).then(|| release.format("%Y-%m-%dT%H:%M:%SZ").to_string())
    }
}

/// `SERES_MSSTORE_GRACE_HOURS` (default 1, 0 = none): how long a new Store
/// version waits before it locks older installs.
fn grace_period() -> Duration {
    let hours = std::env::var("SERES_MSSTORE_GRACE_HOURS")
        .ok()
        .and_then(|v| v.trim().parse::<f64>().ok())
        .filter(|h| h.is_finite() && *h >= 0.0 && *h <= 24.0 * 60.0)
        .unwrap_or(1.0);
    Duration::from_secs_f64(hours * 3600.0)
}

const META_KEY: &str = "msstore_check";
/// How often the chat server looks in the database for a check that the
/// admin panel made.
const SYNC_EVERY: Duration = Duration::from_secs(30);

fn memory() -> &'static Mutex<Option<StoreCheck>> {
    static MEMORY: OnceLock<Mutex<Option<StoreCheck>>> = OnceLock::new();
    MEMORY.get_or_init(|| Mutex::new(None))
}

fn remember(check: &StoreCheck) {
    if let Ok(mut m) = memory().lock() {
        *m = Some(check.clone());
    }
}

/// The last known Store check for this product (never waits for the Store).
fn known_check(product: &str, identity: &str) -> Option<StoreCheck> {
    let key = format!("{product}/{identity}");
    let m = memory().lock().ok()?;
    m.as_ref().filter(|c| c.key == key).cloned()
}

/// A new Store version still in its grace period: the app shows "A new
/// version is available" with "Later" (`latest`) until `required_at`.
fn apply_pending(data: &mut Value, latest: &str, required_at: &str) {
    let Some(store) = data.get_mut("msstore").and_then(Value::as_object_mut) else {
        return;
    };
    let current = store.get("version").and_then(Value::as_str).unwrap_or("");
    if newer(latest, current) {
        store.insert("latest".into(), Value::String(latest.to_string()));
        store.insert("required_at".into(), Value::String(required_at.to_string()));
    }
}

async fn read_version_file() -> Option<Value> {
    let path = public_dir().join("desktop").join("version.json");
    let text = tokio::fs::read_to_string(&path).await.ok()?;
    serde_json::from_str(&text).ok()
}

async fn load_check(db: &Db) -> Option<StoreCheck> {
    let text = crate::database::query_scalar::<String>("SELECT value FROM meta WHERE key=?")
        .bind(META_KEY)
        .fetch_optional(db)
        .await
        .ok()??;
    serde_json::from_str(&text).ok()
}

async fn save_check(db: &Db, check: &StoreCheck) {
    let Ok(text) = serde_json::to_string(check) else {
        return;
    };
    if let Err(error) = crate::database::query(
        "INSERT INTO meta(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value",
    )
    .bind(META_KEY)
    .bind(text)
    .execute(db)
    .await
    {
        tracing::warn!(%error, "could not save the Microsoft Store check");
    }
}

/// Asks the Store now and saves the result (memory and database).
pub async fn check_store(db: &Db, product: &str, identity: &str) -> StoreCheck {
    let key = format!("{product}/{identity}");
    let previous = load_check(db).await.filter(|c| c.key == key);
    let now = chrono::Utc::now();
    let mut check = previous.unwrap_or_else(|| StoreCheck {
        key,
        ..StoreCheck::default()
    });
    check.checked_at = Some(crate::api::auth::now_iso());
    check.error = None;
    match fetch_store_version(product, identity).await {
        Ok(Some(version)) => {
            if check.version.as_deref() != Some(version.as_str()) {
                tracing::info!(version, "live Microsoft Store version");
            }
            note_version(&mut check, version, now);
        }
        Ok(None) => {
            let reason = format!("package {identity} not found in the Store catalogue");
            tracing::warn!(reason, "Microsoft Store version check failed");
            check.error = Some(reason);
        }
        Err(reason) => {
            tracing::warn!(reason, "Microsoft Store version check failed");
            check.error = Some(reason);
        }
    }
    save_check(db, &check).await;
    remember(&check);
    check
}

/// Takes a version found in the catalogue. A new one starts its grace
/// period; the very first one found counts at once (nothing to wait for).
fn note_version(check: &mut StoreCheck, version: String, now: chrono::DateTime<chrono::Utc>) {
    if check.version.as_deref() == Some(version.as_str()) {
        return;
    }
    let first = check.version.is_none();
    check.previous = check.released(now);
    check.version = Some(version);
    check.seen_at = if first {
        None
    } else {
        Some(now.format("%Y-%m-%dT%H:%M:%SZ").to_string())
    };
}

/// "Sofort freigeben" in the admin panel: the new version counts now.
pub async fn release_now(db: &Db) -> Result<Value, &'static str> {
    let Some(mut check) = load_check(db).await else {
        return Err("store_nothing_pending");
    };
    if check.releases_at(chrono::Utc::now()).is_none() {
        return Err("store_nothing_pending");
    }
    check.seen_at = None;
    save_check(db, &check).await;
    remember(&check);
    Ok(store_status(db).await)
}

/// A check is due when there is none for this product yet, or the last one
/// is older than 30 minutes (5 minutes after a failed one).
fn check_due(check: Option<&StoreCheck>, key: &str, now: chrono::DateTime<chrono::Utc>) -> bool {
    let Some(check) = check.filter(|c| c.key == key) else {
        return true;
    };
    let Some(at) = check
        .checked_at
        .as_deref()
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
    else {
        return true;
    };
    let wait = if check.error.is_some() {
        RETRY_AFTER_ERROR
    } else {
        CHECK_EVERY
    };
    let age = now.signed_duration_since(at.with_timezone(&chrono::Utc));
    age.to_std().is_ok_and(|age| age >= wait)
}

/// Runs in the chat server: asks the Store right after every start, then
/// every 30 minutes, and picks up checks made from the admin panel.
pub fn start(db: Db) {
    tokio::spawn(async move {
        let mut first = true;
        loop {
            let saved = load_check(&db).await;
            if let Some(saved) = &saved {
                remember(saved);
            }
            if check_enabled()
                && let Some(data) = read_version_file().await
                && let Some((product, identity)) = store_product(&data)
            {
                let key = format!("{product}/{identity}");
                if first || check_due(saved.as_ref(), &key, chrono::Utc::now()) {
                    check_store(&db, &product, &identity).await;
                }
            }
            first = false;
            tokio::time::sleep(SYNC_EVERY).await;
        }
    });
}

/// What the admin panel shows about the Store version.
pub async fn store_status(db: &Db) -> Value {
    let data = read_version_file().await;
    let product = data.as_ref().and_then(store_product);
    let file_version = data.as_ref().and_then(|d| {
        d.get("msstore")?
            .get("version")?
            .as_str()
            .map(str::to_string)
    });
    let key = product.as_ref().map(|(p, i)| format!("{p}/{i}"));
    let check = load_check(db)
        .await
        .filter(|c| key.as_deref() == Some(c.key.as_str()));
    let manual = manual_store_version();
    let now = chrono::Utc::now();
    let newest = check.as_ref().and_then(|c| c.version.clone());
    let live = check.as_ref().and_then(|c| c.released(now));
    let releases_at = check.as_ref().and_then(|c| c.releases_at(now));
    let effective = match (&manual, &file_version, &live) {
        (Some(m), _, _) => Some(m.clone()),
        (None, Some(f), Some(l)) if newer(l, f) => Some(l.clone()),
        (None, Some(f), _) if !f.is_empty() => Some(f.clone()),
        (None, _, l) => l.clone(),
    };
    serde_json::json!({
        "enabled": check_enabled(),
        "configured": product.is_some(),
        "product": product.as_ref().map(|(p, _)| p),
        "identity": product.as_ref().map(|(_, i)| i),
        "file_version": file_version,
        "manual_version": manual,
        "store_version": newest,
        "live_version": live,
        "releases_at": releases_at,
        "grace_hours": grace_period().as_secs_f64() / 3600.0,
        "checked_at": check.as_ref().and_then(|c| c.checked_at.clone()),
        "error": check.as_ref().and_then(|c| c.error.clone()),
        "effective_version": effective,
        "check_every_minutes": CHECK_EVERY.as_secs() / 60,
        "sync_seconds": SYNC_EVERY.as_secs(),
    })
}

/// "Check now" from the admin panel. `Err` when there is nothing to check.
pub async fn check_store_now(db: &Db) -> Result<Value, &'static str> {
    if !check_enabled() {
        return Err("store_check_off");
    }
    let Some((product, identity)) = read_version_file().await.as_ref().and_then(store_product)
    else {
        return Err("store_not_configured");
    };
    check_store(db, &product, &identity).await;
    Ok(store_status(db).await)
}

fn store_client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(concat!("SereS-Server/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .add_root_certificate(reqwest::Certificate::from_pem(MICROSOFT_ROOT)?)
        .build()
}

/// The error with everything that caused it. reqwest itself only says "error
/// sending request"; the reason (DNS, certificate, timeout) is underneath.
fn error_text(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        let cause_text = cause.to_string();
        if !text.contains(&cause_text) {
            text.push_str(": ");
            text.push_str(&cause_text);
        }
        source = cause.source();
    }
    text
}

async fn fetch_store_version(product: &str, identity: &str) -> Result<Option<String>, String> {
    let client = store_client().map_err(|e| error_text(&e))?;
    let response = client
        .get(CATALOG)
        .query(&[
            ("bigIds", product),
            ("market", "US"),
            ("languages", "en-US,neutral"),
        ])
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| error_text(&e.without_url()))?;
    let bytes = response
        .bytes()
        .await
        .map_err(|e| error_text(&e.without_url()))?;
    if bytes.len() > 4 * 1024 * 1024 {
        return Err("catalogue answer too large".into());
    }
    let catalog: Value = serde_json::from_slice(&bytes).map_err(|e| e.to_string())?;
    Ok(version_from_catalog(&catalog, identity))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn store_client_accepts_the_microsoft_root() {
        assert!(store_client().is_ok());
    }

    #[tokio::test]
    async fn store_errors_name_the_cause() {
        // Bind and drop: nothing listens on this port any more.
        let port = std::net::TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .port();
        let error = store_client()
            .unwrap()
            .get(format!("https://127.0.0.1:{port}/"))
            .send()
            .await
            .unwrap_err()
            .without_url();
        let text = error_text(&error);
        assert!(text.to_lowercase().contains("refused"), "{text}");
        assert!(!text.contains("127.0.0.1:"), "{text}");
    }

    #[test]
    fn finds_the_highest_package_version() {
        let catalog = json!({"Products": [{"DisplaySkuAvailabilities": [{"Sku": {"Properties": {"Packages": [
            {"PackageFullName": "FyralSMP.SereSChat_1.6.1.0_x64__abcd1234"},
            {"PackageFullName": "FyralSMP.SereSChat_2.0.0.0_x64__abcd1234"},
            {"PackageFullName": "FyralSMP.SereSChatBeta_9.0.0.0_x64__abcd1234"},
            {"PackageFullName": "Other.App_7.0.0.0_x64__abcd1234"}
        ]}}}]}]});
        assert_eq!(
            version_from_catalog(&catalog, "FyralSMP.SereSChat").as_deref(),
            Some("2.0.0")
        );
        assert_eq!(version_from_catalog(&json!({}), "FyralSMP.SereSChat"), None);
    }

    #[test]
    fn keeps_the_fourth_part_when_it_is_used() {
        let catalog = json!({"Packages": [{"PackageFullName": "A.B_2.0.1.3_x64__x"}]});
        assert_eq!(
            version_from_catalog(&catalog, "A.B").as_deref(),
            Some("2.0.1.3")
        );
    }

    #[test]
    fn store_version_is_only_ever_raised() {
        let mut data = json!({"msstore": {"version": "1.6.1"}});
        apply_store_version(&mut data, "2.0.0");
        assert_eq!(data["msstore"]["version"], "2.0.0");
        apply_store_version(&mut data, "1.9.0");
        assert_eq!(data["msstore"]["version"], "2.0.0");
        let mut empty = json!({"msstore": {}});
        apply_store_version(&mut empty, "2.0.0");
        assert_eq!(empty["msstore"]["version"], "2.0.0");
        let mut none = json!({"version": "1.0.0"});
        apply_store_version(&mut none, "2.0.0");
        assert!(none.get("msstore").is_none());
    }

    #[test]
    fn product_and_identity_come_from_the_file() {
        let data = json!({"msstore": {"identity": "FyralSMP.SereSChat",
            "url": "ms-windows-store://pdp/?productid=9P0ZWNGKB4MD"}});
        assert_eq!(
            store_product(&data),
            Some(("9P0ZWNGKB4MD".into(), "FyralSMP.SereSChat".into()))
        );
        let web = json!({"msstore": {"identity": "A.B",
            "url": "https://apps.microsoft.com/detail/9P0ZWNGKB4MD?hl=de"}});
        assert_eq!(
            store_product(&web),
            Some(("9P0ZWNGKB4MD".into(), "A.B".into()))
        );
        let bad = json!({"msstore": {"identity": "A.B&x=1",
            "url": "ms-windows-store://pdp/?productid=9P0ZWNGKB4MD"}});
        assert_eq!(store_product(&bad), None);
        assert_eq!(store_product(&json!({"msstore": {"url": "x"}})), None);
    }

    #[test]
    fn native_app_is_never_sent_to_an_older_store_version() {
        assert_eq!(
            native_app_version("SereS-Desktop/2.0.0 (Windows NT 10.0; native)").as_deref(),
            Some("2.0.0")
        );
        assert_eq!(native_app_version("SereS-Desktop/1.6.1"), None);
        assert_eq!(
            native_app_version("Mozilla/5.0 (Windows NT 10.0; native)"),
            None
        );
        assert_eq!(
            native_app_version("SereS-Desktop/x.y (Windows NT 10.0; native)"),
            None
        );
        let mut data = json!({"msstore": {"version": "1.6.1"}});
        apply_store_version(&mut data, "2.0.0");
        assert_eq!(data["msstore"]["version"], "2.0.0");
    }

    #[test]
    fn version_order() {
        assert!(newer("2.0.0", "1.6.1"));
        assert!(newer("1.10.0", "1.9.9"));
        assert!(!newer("2.0.0", "2.0.0.0"));
        assert!(!newer("1.6.1", "2.0.0"));
    }

    #[test]
    fn a_new_store_version_waits_for_the_grace_period() {
        let now = chrono::DateTime::parse_from_rfc3339("2026-12-10T12:00:00Z")
            .unwrap()
            .with_timezone(&chrono::Utc);
        let mut check = StoreCheck {
            key: "P/A.B".into(),
            ..StoreCheck::default()
        };
        // The first version found counts at once.
        note_version(&mut check, "2.2.0".into(), now);
        assert_eq!(check.released(now).as_deref(), Some("2.2.0"));
        assert_eq!(check.releases_at(now), None);
        // A newer one waits (default: 1 hour).
        note_version(&mut check, "2.3.0".into(), now);
        assert_eq!(check.released(now).as_deref(), Some("2.2.0"));
        assert_eq!(
            check.releases_at(now).as_deref(),
            Some("2026-12-10T13:00:00Z")
        );
        let later = now + chrono::Duration::minutes(61);
        assert_eq!(check.released(later).as_deref(), Some("2.3.0"));
        assert_eq!(check.releases_at(later), None);
        // Seen again: the grace period doesn't start over.
        note_version(&mut check, "2.3.0".into(), later);
        assert_eq!(check.released(later).as_deref(), Some("2.3.0"));

        let mut data = json!({"msstore": {"version": "2.2.0"}});
        apply_pending(&mut data, "2.3.0", "2026-12-10T13:00:00Z");
        assert_eq!(data["msstore"]["latest"], "2.3.0");
        assert_eq!(data["msstore"]["required_at"], "2026-12-10T13:00:00Z");
        let mut same = json!({"msstore": {"version": "2.3.0"}});
        apply_pending(&mut same, "2.3.0", "2026-12-10T13:00:00Z");
        assert!(same["msstore"].get("latest").is_none());
    }
}
