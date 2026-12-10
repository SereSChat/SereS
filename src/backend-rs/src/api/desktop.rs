//! `/desktop/version.json`: the required version of the Windows apps.
//!
//! The file in `src/public/desktop/version.json` is served as it is, with one
//! addition: the server asks the Microsoft Store which version of the Store
//! app is live (public catalogue, the same one the Store app uses) and puts it
//! into `msstore.version`. Store installs that are older are then locked until
//! they update from the Store, without anyone raising the number by hand.
//!
//! - Product: the `productid` in `msstore.url`; package name: `msstore.identity`.
//! - Checked at most every 30 minutes, in the background (a request never
//!   waits for the Store).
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
    time::{Duration, Instant},
};

use axum::{
    Router,
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::get,
};
use serde_json::Value;

use crate::state::AppState;

const CHECK_EVERY: Duration = Duration::from_secs(30 * 60);
const RETRY_AFTER_ERROR: Duration = Duration::from_secs(5 * 60);
const CATALOG: &str = "https://displaycatalog.mp.microsoft.com/v7.0/products";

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
            if let Some(manual) = manual_store_version() {
                if let Some(store) = data.get_mut("msstore").and_then(Value::as_object_mut) {
                    store.insert("version".into(), Value::String(manual));
                }
            } else if check_enabled()
                && let Some((product, identity)) = store_product(&data)
                && let Some(live) = live_store_version(&product, &identity)
            {
                apply_store_version(&mut data, &live);
            }
            if let Some(own) = headers
                .get(header::USER_AGENT)
                .and_then(|v| v.to_str().ok())
                .and_then(native_app_version)
            {
                apply_store_version(&mut data, &own);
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

struct StoreCache {
    key: String,
    version: Option<String>,
    next_check: Option<Instant>,
    checking: bool,
}

fn cache() -> &'static Mutex<StoreCache> {
    static CACHE: OnceLock<Mutex<StoreCache>> = OnceLock::new();
    CACHE.get_or_init(|| {
        Mutex::new(StoreCache {
            key: String::new(),
            version: None,
            next_check: None,
            checking: false,
        })
    })
}

/// The last known live version; starts a background check when it is due.
fn live_store_version(product: &str, identity: &str) -> Option<String> {
    let key = format!("{product}/{identity}");
    let mut c = cache().lock().ok()?;
    if c.key != key {
        c.key = key.clone();
        c.version = None;
        c.next_check = None;
    }
    let due = c.next_check.is_none_or(|t| Instant::now() >= t);
    if due && !c.checking {
        c.checking = true;
        let (product, identity) = (product.to_string(), identity.to_string());
        tokio::spawn(async move {
            let found = fetch_store_version(&product, &identity).await;
            if let Ok(mut c) = cache().lock() {
                c.checking = false;
                if c.key != key {
                    return;
                }
                match found {
                    Ok(version) => {
                        if version.is_some() && version != c.version {
                            tracing::info!(?version, "live Microsoft Store version");
                        }
                        if version.is_some() {
                            c.version = version;
                        }
                        c.next_check = Some(Instant::now() + CHECK_EVERY);
                    }
                    Err(reason) => {
                        tracing::warn!(reason, "Microsoft Store version check failed");
                        c.next_check = Some(Instant::now() + RETRY_AFTER_ERROR);
                    }
                }
            }
        });
    }
    c.version.clone()
}

async fn fetch_store_version(product: &str, identity: &str) -> Result<Option<String>, String> {
    let client = reqwest::Client::builder()
        .user_agent(concat!("SereS-Server/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(20))
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| e.to_string())?;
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
        .map_err(|e| e.to_string())?;
    let bytes = response.bytes().await.map_err(|e| e.to_string())?;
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
}
