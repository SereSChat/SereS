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
//! If `native.version` is set and differs from this app's version, the app is
//! locked until the new installer is downloaded, its SHA-256 checked and it
//! is started. Without the `native` part (or the file) nothing is locked, so
//! the old app's version numbers never affect this one.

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
}

#[derive(Deserialize)]
struct VersionFile {
    #[serde(default)]
    native: Option<Release>,
}

fn client() -> reqwest::Result<reqwest::blocking::Client> {
    reqwest::blocking::Client::builder()
        .user_agent(crate::api::USER_AGENT)
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(600))
        .build()
}

/// What the server's version file means for this version.
pub fn required(file: &str, current: &str) -> Option<Release> {
    let parsed: VersionFile = serde_json::from_str(file).ok()?;
    let release = parsed.native?;
    let wanted = release.version.trim();
    if wanted.is_empty() || wanted == current {
        return None;
    }
    Some(release)
}

/// `Ok(None)`: nothing to do (same version, or no version for this app).
pub fn check(server: &str) -> Result<Option<Release>, String> {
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
    Ok(required(&text, VERSION))
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Downloads the installer, checks it and starts it; the app then quits.
pub fn download_and_install(release: &Release, progress: &dyn Fn(u8)) -> Result<(), String> {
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
}
