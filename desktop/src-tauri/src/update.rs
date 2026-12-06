//! Required updates.
//!
//! The SereS server publishes `/desktop/version.json`:
//!
//! ```json
//! { "version": "1.6.1",
//!   "windows": { "url": "https://github.com/…/SereS_1.6.1_x64-setup.exe", "sha256": "…" } }
//! ```
//!
//! If the app's version is not exactly that version, the app is locked on a
//! local update page until the new installer is downloaded and installed.
//! The installer is only started if its SHA-256 matches the value from the
//! server (fetched over https, the same server the app trusts for everything else).
//! The Microsoft Store build (`--features store`) gets its updates from the
//! Store: it uses `msstore.version` (if set, because the Store review can take
//! a few days) and sends the user to `msstore.url` instead of downloading.
//!
//! A server without this file (for example a self-hosted one) never locks the app.

use std::{
    sync::{
        atomic::{AtomicU64, Ordering},
        Mutex,
    },
    time::Duration,
};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
#[cfg(windows)]
use tauri::Runtime;
use tauri::{AppHandle, Manager, State};
use url::Url;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Download {
    pub url: String,
    pub sha256: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct Release {
    pub version: String,
    #[serde(default)]
    pub notes: Option<String>,
    #[serde(default)]
    pub windows: Option<Download>,
    #[serde(default)]
    pub msstore: Option<StoreRelease>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
pub struct StoreRelease {
    /// The version available in the Store; falls back to `version`.
    #[serde(default)]
    pub version: Option<String>,
    /// For example `ms-windows-store://pdp/?productid=9N…`.
    #[serde(default)]
    pub url: Option<String>,
}

/// Opens the Store's update page when no product link is set.
const STORE_FALLBACK: &str = "ms-windows-store://downloadsandupdates";

impl Release {
    /// The version this build must have.
    pub fn wanted(&self, store: bool) -> &str {
        let store_version = self
            .msstore
            .as_ref()
            .and_then(|s| s.version.as_deref())
            .filter(|v| !v.trim().is_empty());
        match store_version {
            Some(version) if store => version.trim(),
            _ => self.version.trim(),
        }
    }

    pub fn store_link(&self) -> Result<Url, String> {
        let link = self
            .msstore
            .as_ref()
            .and_then(|s| s.url.as_deref())
            .unwrap_or(STORE_FALLBACK);
        let url = Url::parse(link).map_err(|_| "Ungültiger Store-Link".to_string())?;
        if url.scheme() != "ms-windows-store" && !link.starts_with("https://apps.microsoft.com/") {
            return Err("Ungültiger Store-Link".into());
        }
        Ok(url)
    }
}

/// What the app knows about updates; shared with the update page.
#[derive(Default)]
pub struct Updates {
    /// Set when the app must update before it can be used.
    pub required: Mutex<Option<Release>>,
    downloaded: AtomicU64,
    total: AtomicU64,
    /// Language of the SereS account ("en", "de", "fr"), for the update page.
    pub lang: Mutex<String>,
}

/// Only languages the update page knows; everything else becomes English.
pub fn clean_lang(lang: &str) -> String {
    let lang = lang.trim().to_ascii_lowercase();
    let short = lang.split(['-', '_']).next().unwrap_or("");
    match short {
        "de" | "fr" => short.to_string(),
        _ => "en".to_string(),
    }
}

impl Updates {
    pub fn is_required(&self) -> bool {
        self.required.lock().map(|r| r.is_some()).unwrap_or(false)
    }
}

fn client() -> reqwest::Result<reqwest::Client> {
    reqwest::Client::builder()
        .user_agent(concat!("SereS-Desktop/", env!("CARGO_PKG_VERSION")))
        .connect_timeout(Duration::from_secs(10))
        .build()
}

/// Asks the server for the current version. `Ok(None)`: nothing to do
/// (same version, or the server publishes no version file).
pub async fn check(server: &str, current: &str) -> Result<Option<Release>, String> {
    let url = format!("{server}/desktop/version.json?t={}", now_secs());
    let response = client()
        .map_err(|e| e.to_string())?
        .get(url)
        .timeout(Duration::from_secs(10))
        .send()
        .await
        .map_err(|e| e.to_string())?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    let response = response.error_for_status().map_err(|e| e.to_string())?;
    let body = response.bytes().await.map_err(|e| e.to_string())?;
    let text = String::from_utf8_lossy(&body);
    // Editors on Windows sometimes save a byte order mark in front.
    let release: Release = serde_json::from_str(text.trim_start_matches('\u{feff}'))
        .map_err(|e| format!("invalid version.json: {e}"))?;
    Ok(needs_update(current, &release, cfg!(feature = "store")).then_some(release))
}

/// Exactly the server's version is allowed, nothing older and nothing newer.
pub fn needs_update(current: &str, release: &Release, store: bool) -> bool {
    let wanted = release.wanted(store);
    !wanted.is_empty() && wanted != current.trim()
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// SHA-256 of the downloaded installer, as lowercase hex.
#[cfg_attr(not(windows), allow(dead_code))]
fn sha256_hex(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Checks the download address and the expected checksum before anything is downloaded.
pub fn validate(download: &Download) -> Result<Url, String> {
    let url = Url::parse(&download.url).map_err(|_| "Ungültige Download-Adresse".to_string())?;
    if url.scheme() != "https" {
        return Err("Download nur über https erlaubt".into());
    }
    let sum = download.sha256.trim();
    if sum.len() != 64 || !sum.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("Prüfsumme fehlt oder ist ungültig".into());
    }
    Ok(url)
}

// ---------------------------------------------------------------- commands

#[derive(Serialize)]
pub struct UpdateInfo {
    current: String,
    /// Store build: the update comes from the Microsoft Store.
    store: bool,
    release: Option<Release>,
    lang: String,
}

#[tauri::command]
pub fn update_info(app: AppHandle, updates: State<'_, Updates>) -> UpdateInfo {
    UpdateInfo {
        current: app.package_info().version.to_string(),
        store: cfg!(feature = "store"),
        release: updates.required.lock().ok().and_then(|r| r.clone()),
        lang: updates
            .lang
            .lock()
            .map(|l| clean_lang(&l))
            .unwrap_or_else(|_| "en".into()),
    }
}

#[derive(Serialize)]
pub struct Progress {
    downloaded: u64,
    total: u64,
}

#[tauri::command]
pub fn update_progress(updates: State<'_, Updates>) -> Progress {
    Progress {
        downloaded: updates.downloaded.load(Ordering::Relaxed),
        total: updates.total.load(Ordering::Relaxed),
    }
}

/// Downloads the new installer, checks it and starts it. The app then quits;
/// the installer replaces it and starts the new version.
#[tauri::command]
pub async fn install_update(app: AppHandle) -> Result<(), String> {
    let result = install(&app).await;
    if let Err(error) = &result {
        crate::log_update(&app, &format!("install failed: {error}"));
    }
    result
}

async fn install(app: &AppHandle) -> Result<(), String> {
    let app = app.clone();
    let release = app
        .state::<Updates>()
        .required
        .lock()
        .map_err(|e| e.to_string())?
        .clone()
        .ok_or("Kein Update nötig")?;
    if cfg!(feature = "store") {
        use tauri_plugin_opener::OpenerExt;
        let link = release.store_link()?;
        return app
            .opener()
            .open_url(link.as_str(), None::<&str>)
            .map_err(|e| e.to_string());
    }
    let download = release
        .windows
        .clone()
        .ok_or("Für Windows ist noch kein Download eingetragen")?;
    let url = validate(&download)?;

    run_installer(app, &release, &download, url).await
}

/// Other systems: open the download in the browser.
#[cfg(not(windows))]
async fn run_installer(
    app: AppHandle,
    _release: &Release,
    _download: &Download,
    url: Url,
) -> Result<(), String> {
    use tauri_plugin_opener::OpenerExt;
    app.opener()
        .open_url(url.as_str(), None::<&str>)
        .map_err(|e| e.to_string())
}

#[cfg(windows)]
async fn run_installer(
    app: AppHandle,
    release: &Release,
    download: &Download,
    url: Url,
) -> Result<(), String> {
    let bytes = fetch(&app, url).await?;
    let actual = sha256_hex(&bytes);
    if !actual.eq_ignore_ascii_case(download.sha256.trim()) {
        return Err(
            "Die heruntergeladene Datei ist beschädigt (Prüfsumme falsch). Bitte erneut versuchen."
                .into(),
        );
    }
    let file = std::env::temp_dir().join(format!("SereS-Setup-{}.exe", sanitize(&release.version)));
    std::fs::write(&file, &bytes).map_err(|e| e.to_string())?;
    // /P = passive (only a progress bar), /UPDATE = keep settings, /R = start SereS afterwards.
    std::process::Command::new(&file)
        .args(["/P", "/UPDATE", "/R"])
        .spawn()
        .map_err(|e| format!("Installer konnte nicht starten: {e}"))?;
    app.exit(0);
    Ok(())
}

#[cfg(windows)]
async fn fetch<R: Runtime>(app: &AppHandle<R>, url: Url) -> Result<Vec<u8>, String> {
    let updates = app.state::<Updates>();
    let mut response = client()
        .map_err(|e| e.to_string())?
        .get(url)
        .send()
        .await
        .and_then(|r| r.error_for_status())
        .map_err(|e| format!("Download fehlgeschlagen: {e}"))?;
    let total = response.content_length().unwrap_or(0);
    updates.total.store(total, Ordering::Relaxed);
    updates.downloaded.store(0, Ordering::Relaxed);
    let mut bytes = Vec::with_capacity(total as usize);
    while let Some(chunk) = response
        .chunk()
        .await
        .map_err(|e| format!("Download fehlgeschlagen: {e}"))?
    {
        bytes.extend_from_slice(&chunk);
        updates
            .downloaded
            .store(bytes.len() as u64, Ordering::Relaxed);
    }
    Ok(bytes)
}

#[cfg(windows)]
fn sanitize(version: &str) -> String {
    version
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn release(version: &str) -> Release {
        Release {
            version: version.into(),
            notes: None,
            windows: None,
            msstore: None,
        }
    }

    #[test]
    fn only_the_exact_version_is_allowed() {
        assert!(!needs_update("1.6.0", &release("1.6.0"), false));
        assert!(needs_update("1.6.0", &release("1.6.1"), false));
        assert!(needs_update("1.6.1", &release("1.6.0"), false));
        assert!(!needs_update("1.6.0", &release(""), false));
    }

    #[test]
    fn store_build_follows_the_store_version() {
        let mut r = release("1.7.0");
        // No Store entry yet: the Store build follows the normal version.
        assert!(needs_update("1.6.0", &r, true));
        r.msstore = Some(StoreRelease {
            version: Some("1.6.0".into()),
            url: None,
        });
        assert!(!needs_update("1.6.0", &r, true));
        assert!(needs_update("1.6.0", &r, false));
        assert_eq!(r.store_link().unwrap().as_str(), STORE_FALLBACK);
        r.msstore = Some(StoreRelease {
            version: None,
            url: Some("https://evil.example/x".into()),
        });
        assert!(r.store_link().is_err());
    }

    #[test]
    fn languages() {
        assert_eq!(clean_lang("de"), "de");
        assert_eq!(clean_lang("fr-FR"), "fr");
        assert_eq!(clean_lang(""), "en");
        assert_eq!(clean_lang("es"), "en");
    }

    #[test]
    fn parses_the_server_file() {
        let json =
            r#"{"version":"1.7.0","windows":{"url":"https://example.com/a.exe","sha256":"00"}}"#;
        let parsed: Release = serde_json::from_str(json).unwrap();
        assert_eq!(parsed.version, "1.7.0");
        assert_eq!(parsed.windows.unwrap().url, "https://example.com/a.exe");
    }

    #[test]
    fn downloads_must_be_https_with_a_checksum() {
        let good = Download {
            url: "https://example.com/a.exe".into(),
            sha256: sha256_hex(b"x"),
        };
        assert!(validate(&good).is_ok());
        let insecure = Download {
            url: format!("{}://example.com/a.exe", "http"),
            ..good.clone()
        };
        assert!(validate(&insecure).is_err());
        let no_sum = Download {
            sha256: "abc".into(),
            ..good
        };
        assert!(validate(&no_sum).is_err());
    }
}
