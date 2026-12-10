//! Required updates, like the old desktop app.
//!
//! The server's `/desktop/version.json` gets a `native` part for this app:
//!
//! ```json
//! { "version": "1.6.1", "windows": { … },
//!   "native": { "version": "2.0.0",
//!               "windows": { "url": "https://github.com/…/SereS-Setup-2.0.0.exe", "sha256": "…" } } }
//! ```
//!
//! If `native.version` is set and newer than this app's version, the app is
//! locked until the new installer is downloaded, its SHA-256 checked and it
//! is started. Without the `native` part (or the file) nothing is locked, so
//! the old app's version numbers never affect this one.
//!
//! The Microsoft Store build (`--features store`) never downloads anything:
//! it follows `msstore.version` (the server fills in the version that is live
//! in the Store) and opens `msstore.url` in the Store app.
//!
//! Grace period: the Store's catalogue shows a new version before the Store
//! offers it on every PC. The server therefore keeps `msstore.version` at the
//! old version for a while (default 1 h, `SERES_MSSTORE_GRACE_HOURS`) and sends the new one as `latest`,
//! with `required_at` (when it becomes required). Meanwhile the app only
//! shows "A new version is available" with "Later"; after `required_at` the
//! server raises `version` and the app is locked as before.

use std::{io::Read, time::Duration};

use serde::Deserialize;
use sha2::{Digest, Sha256};

pub const VERSION: &str = env!("CARGO_PKG_VERSION");

#[derive(Debug, Clone, Deserialize)]
pub struct Download {
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize)]
pub struct Release {
    pub version: String,
    #[serde(default)]
    pub windows: Option<Download>,
    /// Store build: the Store page to open instead of a download.
    #[serde(default, rename = "url")]
    pub store_url: Option<String>,
    /// A newer version that is offered but not required yet.
    #[serde(default)]
    pub latest: Option<String>,
    /// When `latest` becomes required (RFC 3339).
    #[serde(default)]
    pub required_at: Option<String>,
}

/// What the server's version file means for this app.
#[derive(Debug, Clone)]
pub enum Found {
    /// Locked until updated.
    Required(Release),
    /// A popup with "Later"; `release.version` is the offered version.
    Offered(Release),
}

#[derive(Deserialize)]
struct VersionFile {
    #[serde(default)]
    native: Option<Release>,
    #[serde(default)]
    msstore: Option<Release>,
}

/// Opens the Store's update list when no product link is set.
const STORE_FALLBACK: &str = "ms-windows-store://downloadsandupdates";

fn client() -> reqwest::Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .user_agent(crate::api::USER_AGENT)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(600))
        .build()
}

/// What the server's version file means for this version.
#[cfg(test)]
fn required(file: &str, current: &str) -> Option<Release> {
    match found(file, current)? {
        Found::Required(release) => Some(release),
        Found::Offered(_) => None,
    }
}

pub fn found(file: &str, current: &str) -> Option<Found> {
    found_for(file, current, cfg!(feature = "store"))
}

#[cfg(test)]
fn required_for(file: &str, current: &str, store: bool) -> Option<Release> {
    match found_for(file, current, store)? {
        Found::Required(release) => Some(release),
        Found::Offered(_) => None,
    }
}

fn found_for(file: &str, current: &str, store: bool) -> Option<Found> {
    let parsed: VersionFile = serde_json::from_str(file).ok()?;
    let release = if store {
        parsed.msstore?
    } else {
        parsed.native?
    };
    let wanted = release.version.trim();
    // Only a newer version locks the app, never an older one (for example
    // the Store build while the Store still has the old app).
    if !wanted.is_empty() && newer(wanted, current) {
        return Some(Found::Required(release));
    }
    let latest = release.latest.as_deref().map(str::trim).unwrap_or("");
    if !latest.is_empty() && newer(latest, current) {
        let mut offered = release.clone();
        offered.version = latest.to_string();
        return Some(Found::Offered(offered));
    }
    None
}

/// `a` is a higher version than `b` ("2.0.1" > "2.0.0"; missing parts are 0).
pub fn newer(a: &str, b: &str) -> bool {
    let parts = |v: &str| -> Vec<u64> {
        v.trim()
            .split('.')
            .map(|p| p.trim().parse().unwrap_or(0))
            .collect()
    };
    let (a, b) = (parts(a), parts(b));
    for i in 0..a.len().max(b.len()) {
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

/// `Ok(None)`: nothing to do (same version, or no version for this app).
pub fn check(server: &str) -> Result<Option<Found>, String> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let response = client()
        .map_err(|e| e.to_string())?
        .get(format!("{server}/desktop/version.json?t={secs}"))
        .timeout(Duration::from_secs(10))
        .send()
        .map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Ok(None);
    }
    let text = response.text().map_err(|e| e.to_string())?;
    Ok(found(&text, VERSION))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// The Store link of the Store build (only Store links are opened).
fn store_link(release: &Release) -> Result<String, String> {
    let link = release
        .store_url
        .as_deref()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .unwrap_or(STORE_FALLBACK);
    let ok =
        link.starts_with("ms-windows-store://") || link.starts_with("https://apps.microsoft.com/");
    if !ok || link.chars().any(|c| c.is_whitespace() || c == '"') {
        return Err("Invalid Store link".into());
    }
    Ok(link.to_string())
}

/// Downloads the installer, checks it and starts it; the app then quits.
/// Store build: opens the app's page in the Store instead.
pub fn download_and_install(release: &Release, progress: &dyn Fn(u8)) -> Result<(), String> {
    if cfg!(feature = "store") {
        crate::platform::open_url(&store_link(release)?);
        return Ok(());
    }
    let download = release
        .windows
        .as_ref()
        .ok_or_else(|| "No installer for Windows".to_string())?;
    let url = url::Url::parse(&download.url).map_err(|_| "Invalid download link".to_string())?;
    if url.scheme() != "https" {
        return Err("Invalid download link".into());
    }
    let mut response = client()
        .map_err(|e| e.to_string())?
        .get(url)
        .send()
        .map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("HTTP {}", response.status().as_u16()));
    }
    let total = response.content_length().unwrap_or(0);
    let mut data = Vec::with_capacity(total as usize);
    let mut buf = [0u8; 64 * 1024];
    loop {
        let n = response.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        data.extend_from_slice(&buf[..n]);
        if let Some(percent) = (data.len() as u64 * 100).checked_div(total) {
            progress(percent.min(100) as u8);
        }
    }
    let digest = hex(&Sha256::digest(&data));
    if !digest.eq_ignore_ascii_case(download.sha256.trim()) {
        return Err("The download is damaged (SHA-256 does not match)".into());
    }
    let path = std::env::temp_dir().join(format!("SereS-Setup-{}.exe", release.version.trim()));
    std::fs::write(&path, &data).map_err(|e| e.to_string())?;
    // Silent: the installer closes this app, replaces it and starts the new version.
    std::process::Command::new(&path)
        .arg("/S")
        .spawn()
        .map_err(|e| e.to_string())?;
    std::process::exit(0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_native_version_counts() {
        let old_only = r#"{"version":"1.6.1","windows":{"url":"https://x/a.exe","sha256":"00"}}"#;
        assert!(required(old_only, "2.0.0").is_none());
        let same = r#"{"version":"1.6.1","native":{"version":"2.0.0"}}"#;
        assert!(required(same, "2.0.0").is_none());
        let newer =
            r#"{"native":{"version":"2.0.1","windows":{"url":"https://x/b.exe","sha256":"ab"}}}"#;
        assert_eq!(required(newer, "2.0.0").unwrap().version, "2.0.1");
        assert!(required("not json", "2.0.0").is_none());
    }

    #[test]
    fn an_older_version_never_locks() {
        let older = r#"{"native":{"version":"1.6.1"},"msstore":{"version":"1.6.1"}}"#;
        assert!(required_for(older, "2.0.0", false).is_none());
        assert!(required_for(older, "2.0.0", true).is_none());
        assert!(newer("2.0.10", "2.0.9"));
        assert!(!newer("2.0.0", "2.0.0.0"));
    }

    #[test]
    fn store_build_follows_the_store_version() {
        let file = r#"{"version":"2.0.0","native":{"version":"2.0.1"},
            "msstore":{"version":"2.0.0","url":"ms-windows-store://pdp/?productid=9P0ZWNGKB4MD"}}"#;
        assert!(required_for(file, "2.0.0", true).is_none());
        assert_eq!(required_for(file, "2.0.0", false).unwrap().version, "2.0.1");
        let newer = file.replace(r#""version":"2.0.0","url""#, r#""version":"2.1.0","url""#);
        let release = required_for(&newer, "2.0.0", true).unwrap();
        assert_eq!(release.version, "2.1.0");
        assert_eq!(
            store_link(&release).unwrap(),
            "ms-windows-store://pdp/?productid=9P0ZWNGKB4MD"
        );
        assert!(required_for(r#"{"native":{"version":"3.0.0"}}"#, "2.0.0", true).is_none());
    }

    #[test]
    fn only_store_links_are_opened() {
        let mut release = Release {
            version: "2.1.0".into(),
            windows: None,
            store_url: Some("https://evil.example/x".into()),
            latest: None,
            required_at: None,
        };
        assert!(store_link(&release).is_err());
        release.store_url = None;
        assert_eq!(store_link(&release).unwrap(), STORE_FALLBACK);
    }

    #[test]
    fn a_new_store_version_is_offered_before_it_is_required() {
        let file = r#"{"msstore":{"version":"2.2.0","latest":"2.3.0","required_at":"2026-12-11T12:00:00Z","url":"ms-windows-store://pdp/?productid=X"}}"#;
        match found_for(file, "2.2.0", true) {
            Some(Found::Offered(r)) => {
                assert_eq!(r.version, "2.3.0");
                assert_eq!(r.required_at.as_deref(), Some("2026-12-11T12:00:00Z"));
            }
            other => panic!("expected an offer, got {other:?}"),
        }
        assert!(required_for(file, "2.2.0", true).is_none());
        // Older app: still locked by `version`.
        assert!(matches!(
            found_for(file, "2.1.0", true),
            Some(Found::Required(_))
        ));
        // Already up to date.
        assert!(found_for(file, "2.3.0", true).is_none());
        // The installer build doesn't follow the Store part.
        assert!(found_for(file, "2.2.0", false).is_none());
    }
}
