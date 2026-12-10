//! Taking over from the old SereS app (web view, `desktop/src-tauri`).
//!
//! The old app updates itself to this one: its required update downloads this
//! app's installer, which removes the old app (its data folder stays). On the
//! first login here, the old app's login cookie is read from its WebView2
//! profile (`%LOCALAPPDATA%\com.seres-chat.desktop\EBWebView`). With it this
//! app can, in the name of the old app:
//!
//! - allow its own new login if the old app was the main device (otherwise the
//!   login would wait for a device that no longer exists),
//! - hand the main-device role over to itself,
//! - log the old app out, so it no longer shows up as a device.
//!
//! The keys are not taken over: the login here still needs the password, which
//! unlocks them from the server like on any new device.
//!
//! WebView2 keeps cookies like Chromium: in the SQLite file
//! `Default\Network\Cookies`, encrypted with AES-256-GCM ("v10"), the key in
//! `Local State` protected with DPAPI. Anything unexpected simply means "no
//! old login" and the normal login goes on.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// Name of the login cookie (backend `SESSION_COOKIE`).
pub const SESSION_COOKIE: &str = "sessioncookie";

/// The AES key from WebView2's `Local State`, still DPAPI-protected.
pub fn encrypted_key(local_state: &str) -> Option<Vec<u8>> {
    let json: serde_json::Value = serde_json::from_str(local_state).ok()?;
    let b64 = json["os_crypt"]["encrypted_key"].as_str()?;
    let raw = B64.decode(b64).ok()?;
    raw.strip_prefix(b"DPAPI").map(<[u8]>::to_vec)
}

/// Decrypts one cookie value (`encrypted_value` column).
pub fn decrypt_value(key: &[u8], host: &str, encrypted: &[u8]) -> Option<String> {
    let body = encrypted.strip_prefix(b"v10")?;
    if key.len() != 32 || body.len() < 12 + 16 {
        return None;
    }
    let (nonce, data) = body.split_at(12);
    let plain = crate::crypto::aes_decrypt(key, nonce, &[], data).ok()?;
    // Newer Chromium versions put SHA-256(host) in front of the value.
    let digest = Sha256::digest(host.as_bytes());
    let value = match plain.strip_prefix(&digest[..]) {
        Some(rest) => rest,
        None => &plain[..],
    };
    let text = std::str::from_utf8(value).ok()?;
    is_token(text).then(|| text.to_string())
}

/// A session token as the server makes it (two UUIDs, hex, joined by a dot).
fn is_token(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 200
        && value.chars().all(|c| c.is_ascii_alphanumeric() || c == '.')
}

/// The host part of a server address (`https://seres-chat.com` → `seres-chat.com`).
pub fn host_of(server: &str) -> Option<String> {
    url::Url::parse(server)
        .ok()?
        .host_str()
        .map(|h| h.to_ascii_lowercase())
}

/// Hosts the old app may have used: this app's server first, then the old
/// app's default (`seres-chat.com`) and the beta server.
pub fn candidate_hosts(server: &str) -> Vec<String> {
    let mut hosts: Vec<String> = host_of(server).into_iter().collect();
    for known in ["seres-chat.com", "beta.seres-chat.com"] {
        if !hosts.iter().any(|h| h == known) {
            hosts.push(known.to_string());
        }
    }
    hosts
}

/// The old app's login cookie for this server, if the old app left one.
/// (If it belongs to another address of the same server, the server simply
/// refuses it and the normal login goes on.)
pub fn old_session(server: &str) -> Option<Zeroizing<String>> {
    imp::old_session(&candidate_hosts(server)).map(Zeroizing::new)
}

/// After a successful takeover: remove the old app's web data (it holds the
/// old login and the web client's local data, both useless now).
pub fn forget_old_app() {
    imp::forget_old_app();
}

#[cfg(windows)]
mod imp {
    use std::path::PathBuf;

    use windows::Win32::{
        Foundation::{LocalFree, HLOCAL},
        Security::Cryptography::{
            CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
    };
    use zeroize::Zeroizing;

    /// Tauri's data folder of the old app (identifier `com.seres-chat.desktop`).
    fn old_dir() -> Option<PathBuf> {
        let local = std::env::var_os("LOCALAPPDATA")?;
        Some(PathBuf::from(local).join("com.seres-chat.desktop"))
    }

    fn unprotect(data: &[u8]) -> Option<Zeroizing<Vec<u8>>> {
        let input = CRYPT_INTEGER_BLOB {
            cbData: data.len() as u32,
            pbData: data.as_ptr() as *mut u8,
        };
        let mut out = CRYPT_INTEGER_BLOB::default();
        unsafe {
            CryptUnprotectData(
                &input,
                None,
                None,
                None,
                None,
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
            .ok()?;
            let bytes = std::slice::from_raw_parts(out.pbData, out.cbData as usize).to_vec();
            let _ = LocalFree(Some(HLOCAL(out.pbData as _)));
            Some(Zeroizing::new(bytes))
        }
    }

    pub fn old_session(hosts: &[String]) -> Option<String> {
        let profile = old_dir()?.join("EBWebView");
        let local_state = std::fs::read_to_string(profile.join("Local State")).ok()?;
        let key = unprotect(&super::encrypted_key(&local_state)?)?;
        let db = [
            profile.join("Default").join("Network").join("Cookies"),
            profile.join("Default").join("Cookies"),
        ]
        .into_iter()
        .find(|p| p.is_file())?;
        // Read a copy: the file may still be locked or have a journal.
        let copy = std::env::temp_dir().join(format!("seres-old-cookies-{}", std::process::id()));
        std::fs::copy(&db, &copy).ok()?;
        let found = hosts.iter().find_map(|host| read_cookie(&copy, host, &key));
        let _ = std::fs::remove_file(&copy);
        found
    }

    fn read_cookie(db: &std::path::Path, host: &str, key: &[u8]) -> Option<String> {
        use rusqlite::{Connection, OpenFlags};
        let conn = Connection::open_with_flags(db, OpenFlags::SQLITE_OPEN_READ_ONLY).ok()?;
        let mut stmt = conn
            .prepare(
                "SELECT host_key, value, encrypted_value FROM cookies WHERE name=?1 AND (host_key=?2 OR host_key=?3)",
            )
            .ok()?;
        let dotted = format!(".{host}");
        let rows = stmt
            .query_map(
                rusqlite::params![super::SESSION_COOKIE, host, dotted],
                |row| {
                    Ok((
                        row.get::<_, String>(0)?,
                        row.get::<_, String>(1)?,
                        row.get::<_, Vec<u8>>(2)?,
                    ))
                },
            )
            .ok()?;
        for (host_key, value, encrypted) in rows.flatten() {
            if !value.is_empty() && super::is_token(&value) {
                return Some(value);
            }
            if let Some(token) = super::decrypt_value(key, &host_key, &encrypted) {
                return Some(token);
            }
        }
        None
    }

    pub fn forget_old_app() {
        if let Some(dir) = old_dir() {
            let _ = std::fs::remove_dir_all(dir.join("EBWebView"));
        }
    }

    #[cfg(test)]
    mod tests {
        use sha2::{Digest, Sha256};

        #[test]
        fn reads_the_cookie_from_a_chromium_database() {
            let dir = tempfile::tempdir().unwrap();
            let db = dir.path().join("Cookies");
            let key: [u8; 32] = Sha256::digest(b"test key").into();
            let nonce = &Sha256::digest(b"nonce")[..12];
            let mut plain = Sha256::digest(b"seres-chat.com").to_vec();
            plain.extend_from_slice(b"abc123.def456");
            let mut enc = b"v10".to_vec();
            enc.extend_from_slice(nonce);
            enc.extend(crate::crypto::aes_encrypt(&key, nonce, &[], &plain).unwrap());
            let conn = rusqlite::Connection::open(&db).unwrap();
            conn.execute_batch(
                "CREATE TABLE cookies(host_key TEXT, name TEXT, value TEXT, encrypted_value BLOB);",
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cookies VALUES('other.example','sessioncookie','',x'00')",
                [],
            )
            .unwrap();
            conn.execute(
                "INSERT INTO cookies VALUES('seres-chat.com','sessioncookie','',?1)",
                [enc],
            )
            .unwrap();
            drop(conn);
            assert_eq!(
                super::read_cookie(&db, "seres-chat.com", &key).as_deref(),
                Some("abc123.def456")
            );
            assert_eq!(super::read_cookie(&db, "example.org", &key), None);
        }
    }
}

#[cfg(not(windows))]
mod imp {
    /// Only Windows had the old app.
    pub fn old_session(_hosts: &[String]) -> Option<String> {
        None
    }

    pub fn forget_old_app() {}
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_key(seed: &[u8]) -> [u8; 32] {
        Sha256::digest(seed).into()
    }

    fn encrypt(key: &[u8; 32], plain: &[u8]) -> Vec<u8> {
        let nonce = &Sha256::digest(b"nonce")[..12];
        let mut out = b"v10".to_vec();
        out.extend_from_slice(nonce);
        out.extend(crate::crypto::aes_encrypt(key, nonce, &[], plain).unwrap());
        out
    }

    #[test]
    fn local_state_key_needs_the_dpapi_prefix() {
        let raw = [b"DPAPI".as_slice(), &[1, 2, 3]].concat();
        let json = format!(
            r#"{{"os_crypt":{{"encrypted_key":"{}"}}}}"#,
            B64.encode(&raw)
        );
        assert_eq!(encrypted_key(&json), Some(vec![1, 2, 3]));
        let json = format!(
            r#"{{"os_crypt":{{"encrypted_key":"{}"}}}}"#,
            B64.encode([1, 2, 3])
        );
        assert_eq!(encrypted_key(&json), None);
        assert_eq!(encrypted_key("{}"), None);
    }

    #[test]
    fn decrypts_old_and_new_chromium_values() {
        let key = test_key(b"test key");
        // Older format: only the value.
        let enc = encrypt(&key, b"0123abcd.4567ef");
        assert_eq!(
            decrypt_value(&key, "seres-chat.com", &enc).as_deref(),
            Some("0123abcd.4567ef")
        );
        // Newer format: SHA-256 of the host in front.
        let mut plain = Sha256::digest(b"seres-chat.com").to_vec();
        plain.extend_from_slice(b"0123abcd.4567ef");
        let enc = encrypt(&key, &plain);
        assert_eq!(
            decrypt_value(&key, "seres-chat.com", &enc).as_deref(),
            Some("0123abcd.4567ef")
        );
    }

    #[test]
    fn rejects_wrong_key_other_format_and_odd_values() {
        let key = test_key(b"test key");
        let enc = encrypt(&key, b"0123abcd.4567ef");
        assert_eq!(
            decrypt_value(&test_key(b"other key"), "seres-chat.com", &enc),
            None
        );
        let mut v20 = enc.clone();
        v20[1] = b'2';
        assert_eq!(decrypt_value(&key, "seres-chat.com", &v20), None);
        let enc = encrypt(&key, b"token; with spaces");
        assert_eq!(decrypt_value(&key, "seres-chat.com", &enc), None);
    }

    #[test]
    fn looks_at_the_old_default_server_too() {
        assert_eq!(
            candidate_hosts("https://beta.seres-chat.com"),
            vec!["beta.seres-chat.com", "seres-chat.com"]
        );
        assert_eq!(
            candidate_hosts("https://chat.example.org"),
            vec!["chat.example.org", "seres-chat.com", "beta.seres-chat.com"]
        );
    }

    #[test]
    fn host_of_server() {
        assert_eq!(
            host_of("https://seres-chat.com").as_deref(),
            Some("seres-chat.com")
        );
        assert_eq!(
            host_of("http://127.0.0.1:5055").as_deref(),
            Some("127.0.0.1")
        );
        assert_eq!(host_of("nonsense"), None);
    }
}
