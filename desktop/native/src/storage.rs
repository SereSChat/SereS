//! What the app keeps on this computer.
//!
//! - `settings.json`: server address, language, options (nothing secret).
//! - `session.bin`: the unlocked account keys and the login cookie. On Windows
//!   it is encrypted with DPAPI (only this Windows user can open it), like the
//!   browser keeps its passwords. Elsewhere (development) it is a file only the
//!   user can read.
//! - `trust-<user>.bin`: the remembered contact keys (trust on first use),
//!   protected the same way.

use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
};

use serde::{de::DeserializeOwned, Deserialize, Serialize};

use crate::crypto::StoredIdentity;

/// The SereS server. The app always uses it (no server choice any more).
pub const DEFAULT_SERVER: &str = "https://beta.seres-chat.com";

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct Settings {
    pub server: String,
    /// "de", "en" or "fr"; empty: the account's or the system's language.
    pub lang: String,
    pub notifications: bool,
    /// Show the message text in notifications (off: only who wrote).
    pub notification_text: bool,
    pub autostart: bool,
    /// Closing the window keeps the app running in the background.
    pub close_to_tray: bool,
    pub dark: bool,
    /// Make a preview of links in own messages (sent along encrypted).
    pub link_previews: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            server: DEFAULT_SERVER.into(),
            lang: String::new(),
            notifications: true,
            notification_text: true,
            autostart: false,
            close_to_tray: true,
            dark: true,
            link_previews: true,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct StoredSession {
    pub server: String,
    pub identity: StoredIdentity,
    pub cookies: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PinKeyRecord {
    pub fp: String,
    pub pub_ecdh: String,
    pub pub_sign: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PinHistoryEntry {
    pub fp: String,
    pub pub_ecdh: String,
    pub pub_sign: String,
    pub until: String,
}

/// Remembered contact keys: the same data the web client keeps in localStorage.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Trust {
    pub pins: BTreeMap<String, String>,
    pub pin_keys: BTreeMap<String, PinKeyRecord>,
    pub pin_history: BTreeMap<String, Vec<PinHistoryEntry>>,
    pub verified: BTreeMap<String, String>,
}

#[derive(Clone)]
pub struct Storage {
    dir: PathBuf,
}

impl Storage {
    pub fn open() -> Self {
        let dir = directories::ProjectDirs::from("com", "seres-chat", "SereS Native")
            .map(|d| d.data_local_dir().to_path_buf())
            .unwrap_or_else(|| std::env::temp_dir().join("seres-native"));
        Self::at(dir)
    }

    pub fn at(dir: PathBuf) -> Self {
        let _ = fs::create_dir_all(&dir);
        Self { dir }
    }

    pub fn dir(&self) -> &Path {
        &self.dir
    }

    pub fn load_settings(&self) -> Settings {
        fs::read(self.dir.join("settings.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default()
    }

    pub fn save_settings(&self, settings: &Settings) {
        if let Ok(data) = serde_json::to_vec_pretty(settings) {
            let _ = write_atomic(&self.dir.join("settings.json"), &data);
        }
    }

    fn load_protected<T: DeserializeOwned>(&self, name: &str) -> Option<T> {
        let data = fs::read(self.dir.join(name)).ok()?;
        let plain = protect::unprotect(&data)?;
        serde_json::from_slice(&plain).ok()
    }

    fn save_protected<T: Serialize>(&self, name: &str, value: &T) -> bool {
        let Ok(plain) = serde_json::to_vec(value) else {
            return false;
        };
        let plain = zeroize::Zeroizing::new(plain);
        match protect::protect(&plain) {
            Some(data) => write_atomic(&self.dir.join(name), &data).is_ok(),
            None => false,
        }
    }

    pub fn load_session(&self) -> Option<StoredSession> {
        self.load_protected("session.bin")
    }

    pub fn save_session(&self, session: &StoredSession) -> bool {
        self.save_protected("session.bin", session)
    }

    /// The Matrix login (homeserver, tokens, the key of its database).
    pub fn load_matrix(&self) -> Option<serde_json::Value> {
        self.load_protected("matrix.bin")
    }

    pub fn save_matrix(&self, session: &serde_json::Value) -> bool {
        self.save_protected("matrix.bin", session)
    }

    pub fn clear_matrix(&self) {
        let _ = fs::remove_file(self.dir.join("matrix.bin"));
        let _ = fs::remove_dir_all(self.dir.join("matrix"));
    }

    pub fn clear_session(&self) {
        let _ = fs::remove_file(self.dir.join("session.bin"));
    }

    fn trust_name(user_id: &str) -> String {
        let safe: String = user_id
            .chars()
            .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
            .take(64)
            .collect();
        format!("trust-{safe}.bin")
    }

    pub fn load_trust(&self, user_id: &str) -> Trust {
        self.load_protected(&Self::trust_name(user_id))
            .unwrap_or_default()
    }

    pub fn save_trust(&self, user_id: &str, trust: &Trust) {
        self.save_protected(&Self::trust_name(user_id), trust);
    }

    pub fn log_path(&self) -> PathBuf {
        self.dir.join("seres.log")
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> std::io::Result<()> {
    let tmp = path.with_extension("tmp");
    fs::write(&tmp, data)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600));
    }
    fs::rename(&tmp, path)
}

#[cfg(windows)]
mod protect {
    //! DPAPI: encrypted with a key of the logged-in Windows user.
    use windows::Win32::{
        Foundation::{LocalFree, HLOCAL},
        Security::Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };

    const ENTROPY: &[u8] = b"seres-native-v1";

    fn blob(data: &[u8]) -> CRYPT_INTEGER_BLOB {
        CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        }
    }

    unsafe fn take(out: CRYPT_INTEGER_BLOB) -> Vec<u8> {
        let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(out.pbData as _)));
        bytes
    }

    pub fn protect(plain: &[u8]) -> Option<Vec<u8>> {
        let input = blob(plain);
        let entropy = blob(ENTROPY);
        let mut out = CRYPT_INTEGER_BLOB::default();
        unsafe {
            CryptProtectData(
                &input,
                windows::core::PCWSTR::null(),
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
            .ok()?;
            Some(take(out))
        }
    }

    pub fn unprotect(data: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        let input = blob(data);
        let entropy = blob(ENTROPY);
        let mut out = CRYPT_INTEGER_BLOB::default();
        unsafe {
            CryptUnprotectData(
                &input,
                None,
                Some(&entropy),
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
            .ok()?;
            Some(zeroize::Zeroizing::new(take(out)))
        }
    }
}

#[cfg(not(windows))]
mod protect {
    //! Development builds on Linux/macOS: the file is only readable by the user.
    pub fn protect(plain: &[u8]) -> Option<Vec<u8>> {
        Some(plain.to_vec())
    }

    pub fn unprotect(data: &[u8]) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        Some(zeroize::Zeroizing::new(data.to_vec()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_and_trust_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let storage = Storage::at(dir.path().to_path_buf());
        assert_eq!(storage.load_settings().server, DEFAULT_SERVER);
        let settings = Settings {
            server: "https://chat.example.org".into(),
            ..Default::default()
        };
        storage.save_settings(&settings);
        assert_eq!(storage.load_settings().server, "https://chat.example.org");
        let mut trust = Trust::default();
        trust.pins.insert("u1".into(), "fp".into());
        storage.save_trust("u1/../x", &trust);
        assert_eq!(storage.load_trust("u1/../x").pins["u1"], "fp");
    }
}
