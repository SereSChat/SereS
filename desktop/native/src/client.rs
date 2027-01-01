//! The logged-in account: login, keys, trust on first use, decrypting and
//! sending. Runs on the background thread (see `worker.rs`); every call may
//! block on the network.

use std::collections::HashMap;

use chrono::{DateTime, Utc};
use serde::Deserialize;
use serde_json::{json, Value};
use zeroize::Zeroizing;

use crate::{
    api::{enc, Api, ApiError, ApiResult},
    crypto::{self, Envelope, Identity, LinkKeyPair, PublicKeys, SealedIdentity, SharedKey},
    i18n::{t, tf},
    models::{ChatSummary, Content, DeviceInfo, Me, Member, Message, OldKeys, Receipts, UserRef},
    storage::{PinHistoryEntry, PinKeyRecord, Storage, StoredSession, Trust},
};

#[path = "client_extra.rs"]
mod extra;
pub use extra::{first_url, url_host, Scheduled, Social, TwofaStatus};

pub const MESSAGE_LIMIT: usize = 4000;
pub const MAX_FILE_SIZE: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShownKind {
    Text,
    Legacy,
    System,
    Deleted,
    Error,
}

/// A message as it is shown: decrypted content, or why it can't be shown.
#[derive(Debug, Clone)]
pub struct Shown {
    pub kind: ShownKind,
    pub text: String,
    pub content: Option<Content>,
}

impl Shown {
    fn new(kind: ShownKind, text: impl Into<String>) -> Self {
        Self {
            kind,
            text: text.into(),
            content: None,
        }
    }
}

#[derive(Debug, Clone, Deserialize)]
struct KnownKeys {
    id: String,
    #[serde(default)]
    pub_ecdh: Option<String>,
    #[serde(default)]
    pub_sign: Option<String>,
    #[serde(default)]
    previous_keys: Vec<OldKeys>,
}

/// What the login needs next.
#[derive(Debug, Clone)]
pub enum LoginStep {
    Done,
    TwoFactor {
        token: String,
        methods: Vec<String>,
        backup_codes: bool,
    },
    /// Another device is the main device: it has to allow this login.
    WaitForMain,
}

#[derive(Debug, Clone)]
pub enum ApprovalState {
    Waiting { main: Option<String> },
    Approved,
    Refused,
}

#[derive(Debug, Clone)]
pub struct LinkSas {
    pub main_nonce: String,
    pub main_pub: String,
    pub check: String,
    pub binding: String,
    pub revealed: bool,
}

pub struct LinkStart {
    pub token: String,
    pub code: String,
    pub check: Option<String>,
    pub qr: String,
    pub url: String,
    pub expires_in: u64,
    pair: LinkKeyPair,
    device_nonce: String,
    pub sas: Option<LinkSas>,
}

pub enum LinkState {
    Waiting,
    Challenged(String),
    Done,
    Denied,
    Expired,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkVerification {
    QrVerified,
    SasPending {
        sas_commit: String,
        main_nonce: String,
        main_pub: String,
    },
    SasReady {
        check: String,
        binding: String,
    },
}

/// A device waiting to be linked (found by its code or link URI).
#[derive(Debug, Clone)]
pub struct LinkRequest {
    pub id: String,
    pub public: String,
    pub user_agent: Option<String>,
    pub verification: LinkVerification,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedLinkInput {
    Token { token: String, expected_k: String },
    Code(String),
}

/// Parses a scanned/pasted device-link URI (`/?link=...#k=...`,
/// `seres://link?link=...&k=...`, `?link=...&k=...`) or a manual 8-char code.
/// Token links must include a valid base64url `k` commitment; rejecting links
/// without `k` prevents stripping `#k=` to bypass QR verification.
pub fn parse_link_input(input: &str) -> Result<ParsedLinkInput, String> {
    let trimmed = input.trim();
    if trimmed.contains("link=") {
        let mut token: Option<String> = None;
        let mut k: Option<String> = None;
        let (before_frag, frag) = match trimmed.split_once('#') {
            Some((a, b)) => (a, Some(b)),
            None => (trimmed, None),
        };
        let query = match before_frag.split_once('?') {
            Some((_, q)) => q,
            None => before_frag,
        };
        for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
            match key.as_ref() {
                "link" if !value.is_empty() => token = Some(value.into_owned()),
                "k" if k.is_none() => k = Some(value.into_owned()),
                _ => {}
            }
        }
        if let Some(fragment) = frag {
            for (key, value) in url::form_urlencoded::parse(fragment.as_bytes()) {
                match key.as_ref() {
                    "k" => k = Some(value.into_owned()),
                    "link" if token.is_none() && !value.is_empty() => {
                        token = Some(value.into_owned())
                    }
                    _ => {}
                }
            }
        }
        let Some(token) = token.filter(|t| !t.is_empty()) else {
            return Err(t("link.missingKey"));
        };
        let Some(expected_k) = k.filter(|v| crypto::is_valid_link_param(v)) else {
            return Err(t("link.missingKey"));
        };
        Ok(ParsedLinkInput::Token { token, expected_k })
    } else {
        let cleaned: String = trimmed
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && *c != '-')
            .collect::<String>()
            .to_ascii_uppercase();
        Ok(ParsedLinkInput::Code(cleaned))
    }
}

pub struct ChatPage {
    pub messages: Vec<Message>,
    pub receipts: Option<Receipts>,
    pub typing: Vec<UserRef>,
}

pub struct ChatDetails {
    pub chat: ChatSummary,
    /// Members whose key differs from the one remembered here.
    pub changed: Vec<Member>,
    /// Members without keys (never logged in since E2EE).
    pub missing: Vec<Member>,
}

pub struct Client {
    pub api: Api,
    pub storage: Storage,
    me: Option<Me>,
    identity: Option<Identity>,
    trust: Trust,
    user_keys: HashMap<String, KnownKeys>,
    shown: HashMap<String, Shown>,
    pending_wrap: Option<Zeroizing<[u8; 32]>>,
    /// Password proof of the pending login (to store the post-quantum key).
    pending_auth: Option<Zeroizing<String>>,
    pending_name: String,
    /// The old app's login, when it is known without reading its files (tests).
    old_app_token: Option<Zeroizing<String>>,
}

pub fn parse_time(value: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(value)
        .ok()
        .map(|d| d.with_timezone(&Utc))
        .or_else(|| {
            chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%d %H:%M:%S")
                .ok()
                .map(|n| n.and_utc())
        })
}

fn now_iso() -> String {
    Utc::now().to_rfc3339_opts(chrono::SecondsFormat::Millis, true)
}

impl Client {
    pub fn new(api: Api, storage: Storage) -> Self {
        Self {
            api,
            storage,
            me: None,
            identity: None,
            trust: Trust::default(),
            user_keys: HashMap::new(),
            shown: HashMap::new(),
            pending_wrap: None,
            pending_auth: None,
            pending_name: String::new(),
            old_app_token: None,
        }
    }

    /// Uses this login as the old app's instead of reading it from its files.
    pub fn set_old_app_session(&mut self, token: Option<String>) {
        self.old_app_token = token.map(Zeroizing::new);
    }

    pub fn me(&self) -> Option<&Me> {
        self.me.as_ref()
    }

    pub fn identity(&self) -> Option<&Identity> {
        self.identity.as_ref()
    }

    fn forget(&mut self) {
        self.me = None;
        self.identity = None;
        self.trust = Trust::default();
        self.user_keys.clear();
        self.shown.clear();
        self.pending_wrap = None;
        self.pending_auth = None;
    }

    fn save_session(&self) {
        if let Some(identity) = &self.identity {
            self.storage.save_session(&StoredSession {
                server: self.api.base(),
                identity: identity.to_stored(),
                cookies: self.api.cookies(),
            });
        }
    }

    fn become_ready(&mut self, mut me: Me, identity: Identity) {
        // Tell the server this device holds the account's ML-KEM key, so
        // others wrap post-quantum once all devices of the account can read it.
        if let Some(kem) = identity.kem() {
            if !me.kem_ready && me.pub_kem.as_deref() == Some(kem.public.as_str()) {
                let body = json!({ "pub_kem": kem.public, "kem_sig": kem.sig });
                if self.api.post("/api/keys/kem", &body).is_ok() {
                    me.kem_ready = true;
                }
            }
        }
        self.trust = self.storage.load_trust(&me.id);
        self.me = Some(me);
        self.identity = Some(identity);
        self.pin_own_keys();
        self.save_session();
    }

    /// Publishes the ML-KEM key after a password login (a new key or a new
    /// enc_private needs the password proof). False when it was not stored.
    fn publish_kem(
        &mut self,
        identity: &Identity,
        me: &mut Me,
        enc_private: Option<&str>,
        auth_hash: Option<&str>,
    ) -> bool {
        let Some(kem) = identity.kem() else {
            return false;
        };
        let changed = me.pub_kem.as_deref() != Some(kem.public.as_str());
        let mut body = json!({ "pub_kem": kem.public, "kem_sig": kem.sig });
        if changed || enc_private.is_some() {
            let Some(auth) = auth_hash else {
                return false;
            };
            body["auth_hash"] = json!(auth);
        }
        if let Some(enc) = enc_private {
            body["enc_private"] = json!(enc);
        }
        if self.api.post("/api/keys/kem", &body).is_err() {
            return false;
        }
        me.pub_kem = Some(kem.public.clone());
        me.kem_ready = true;
        if let Some(enc) = enc_private {
            me.enc_private = enc.to_string();
        }
        true
    }

    /// At start: is there a stored login and do its keys still belong to the account?
    /// `Err` with status 0 means offline (keep everything, try again).
    pub fn restore(&mut self) -> ApiResult<bool> {
        let Some(stored) = self.storage.load_session() else {
            return Ok(false);
        };
        if stored.server != self.api.base() {
            return Ok(false);
        }
        let Ok(identity) = crypto::Identity::from_stored(&stored.identity) else {
            self.storage.clear_session();
            return Ok(false);
        };
        self.api.set_cookies(stored.cookies.clone());
        match self.api.get("/api/me") {
            Ok(data) => {
                let me: Me = serde_json::from_value(data["user"].clone())
                    .map_err(|_| ApiError::other(t("common.requestFailed")))?;
                if me.id != identity.user_id
                    || me.pub_ecdh != identity.pub_ecdh
                    || me.pub_sign != identity.pub_sign
                {
                    // The keys changed on another device (password reset by e-mail).
                    self.logout_local();
                    return Err(ApiError::other(t("login.reloginKeys")));
                }
                self.become_ready(me, identity);
                Ok(true)
            }
            Err(e) if e.status == 401 || e.status == 403 => {
                self.logout_local();
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    // ------------------------------------------------------------- login

    pub fn login(&mut self, nameomail: &str, password: &str) -> Result<LoginStep, String> {
        let pre = self
            .api
            .post("/api/prelogin", &json!({ "nameomail": nameomail }))
            .map_err(|e| e.message)?;
        if pre["legacy"].as_bool() == Some(true) {
            return Err(t("native.legacyBlocked"));
        }
        let salt = pre["kdf_salt"].as_str().unwrap_or_default();
        let iterations = pre["kdf_iterations"].as_u64().unwrap_or(0) as u32;
        let keys = crypto::derive_account_keys(password, salt, iterations)
            .map_err(|_| t("login.failed"))?;
        let res = self.api.post(
            "/api/login",
            &json!({ "nameomail": nameomail, "auth_hash": keys.auth_hash }),
        );
        let data = match res {
            Ok(data) => data,
            Err(e) if e.status == 429 => return Err(e.message),
            Err(e) if e.is_offline() => return Err(e.message),
            Err(_) => return Err(t("login.failedCredentials")),
        };
        self.pending_name = nameomail.to_string();
        self.pending_wrap = Some(keys.wrap_key);
        self.pending_auth = Some(Zeroizing::new(keys.auth_hash.clone()));
        if let Some(two) = data.get("two_factor").filter(|v| v.is_object()) {
            return Ok(LoginStep::TwoFactor {
                token: two["token"].as_str().unwrap_or_default().to_string(),
                methods: two["methods"]
                    .as_array()
                    .map(|a| {
                        a.iter()
                            .filter_map(|m| m.as_str().map(str::to_string))
                            .collect()
                    })
                    .unwrap_or_default(),
                backup_codes: two["backup_codes"].as_bool().unwrap_or(false),
            });
        }
        self.after_login(&data)
    }

    /// Forgot the password: a backup code opens the keys, which are then
    /// locked with the new password. All chats stay readable.
    pub fn reset_with_code(
        &mut self,
        nameomail: &str,
        code: &str,
        password: &str,
    ) -> Result<LoginStep, String> {
        let (slot, code) = crypto::normalize_code(code).ok_or_else(|| t("recover.invalidCode"))?;
        let failed = |e: crate::api::ApiError| {
            if e.status == 429 || e.is_offline() {
                e.message
            } else {
                t("recover.failed")
            }
        };
        let pre = self
            .api
            .post(
                "/api/recovery/prelogin",
                &json!({ "nameomail": nameomail, "slot": slot }),
            )
            .map_err(failed)?;
        let code_keys =
            crypto::derive_code_keys(&code, pre["kdf_salt"].as_str().unwrap_or_default())
                .map_err(|_| t("recover.failed"))?;
        let check =
            json!({ "nameomail": nameomail, "slot": slot, "auth_hash": code_keys.auth_hash });
        let unlocked = self
            .api
            .post("/api/recovery/unlock", &check)
            .map_err(failed)?;
        let enc_private = crypto::rewrap_private_keys(
            unlocked["enc_private"].as_str().unwrap_or_default(),
            &*code_keys.wrap_key,
            unlocked["pub_ecdh"].as_str().unwrap_or_default(),
            unlocked["pub_sign"].as_str().unwrap_or_default(),
            |identity| {
                let salt = crypto::new_salt();
                let keys =
                    crypto::derive_account_keys(password, &salt, crypto::DEFAULT_ITERATIONS)?;
                let sealed = crypto::encrypt_private_keys(identity, &*keys.wrap_key)?;
                Ok((sealed, (salt, keys)))
            },
        )
        .map_err(|_| t("recover.failed"))?;
        let (enc_private, (salt, keys)) = enc_private;
        let mut body = check;
        body["new_auth_hash"] = json!(keys.auth_hash);
        body["kdf_salt"] = json!(salt);
        body["kdf_iterations"] = json!(crypto::DEFAULT_ITERATIONS);
        body["enc_private"] = json!(enc_private);
        let data = self
            .api
            .post("/api/recovery/reset", &body)
            .map_err(failed)?;
        self.pending_name = nameomail.to_string();
        self.pending_wrap = Some(keys.wrap_key);
        self.pending_auth = Some(Zeroizing::new(keys.auth_hash.clone()));
        self.after_login(&data)
    }

    /// Forgot the password and no backup code: the server mails a link.
    /// Returns the text to show.
    pub fn request_reset_mail(&self, nameomail: &str) -> String {
        let body = json!({ "nameomail": nameomail, "lang": crate::i18n::lang().code() });
        match self.api.post("/api/password_reset/request", &body) {
            Ok(_) => t("recover.mailSent"),
            Err(e) if e.status == 503 => t("recover.mailDisabled"),
            Err(e) => e.message,
        }
    }

    /// Asks the server to mail a code that confirms the e-mail address.
    /// `false`: this server needs no code, register right away.
    pub fn request_email_code(&self, username: &str, email: &str) -> Result<bool, String> {
        let data = self
            .api
            .post(
                "/api/register/email_code",
                &json!({
                    "username": username,
                    "email": email,
                    "lang": crate::i18n::lang().code(),
                }),
            )
            .map_err(|e| {
                // Older servers don't know the code step: register without it.
                if e.status == 404 || e.status == 405 {
                    String::new()
                } else if e.message.starts_with("HTTP") {
                    t("login.registerFailed")
                } else {
                    e.message
                }
            });
        match data {
            Ok(data) => Ok(data["required"].as_bool() != Some(false)),
            Err(e) if e.is_empty() => Ok(false),
            Err(e) => Err(e),
        }
    }

    /// Creates an account with new keys. Returns the backup codes to show once.
    pub fn register(
        &mut self,
        username: &str,
        email: &str,
        password: &str,
        email_code: Option<&str>,
    ) -> Result<Vec<String>, String> {
        let salt = crypto::new_salt();
        let keys = crypto::derive_account_keys(password, &salt, crypto::DEFAULT_ITERATIONS)
            .map_err(|e| e.to_string())?;
        let (bundle, identity) =
            crypto::create_key_bundle(&*keys.wrap_key).map_err(|e| e.to_string())?;
        let (codes, stored) =
            crypto::create_recovery_codes(&identity).map_err(|e| e.to_string())?;
        let data = self
            .api
            .post(
                "/api/register",
                &json!({
                    "username": username,
                    "email": email,
                    "auth_hash": keys.auth_hash,
                    "kdf_salt": salt,
                    "kdf_iterations": crypto::DEFAULT_ITERATIONS,
                    "keys": bundle,
                    "recovery_codes": stored,
                    "email_code": email_code,
                }),
            )
            .map_err(|e| {
                if e.data["email_code_invalid"].as_bool() == Some(true)
                    || e.data["email_code_required"].as_bool() == Some(true)
                {
                    t("verify.wrong")
                } else if e.message.starts_with("HTTP") {
                    t("login.registerFailed")
                } else {
                    e.message
                }
            })?;
        self.pending_name = username.to_string();
        self.pending_wrap = Some(keys.wrap_key);
        self.pending_auth = Some(Zeroizing::new(keys.auth_hash.clone()));
        self.unlock_with_pending(&data)?;
        Ok(if data["recovery_codes_saved"].as_bool() == Some(true) {
            codes
        } else {
            Vec::new()
        })
    }

    fn after_login(&mut self, data: &Value) -> Result<LoginStep, String> {
        if data["approval_required"].as_bool() == Some(true) {
            // Replacing the old app, which was the main device: it allows
            // this login itself and hands its role over.
            if self.take_over_from_old_app() {
                self.finish_approved_login()?;
                return Ok(LoginStep::Done);
            }
            return Ok(LoginStep::WaitForMain);
        }
        self.unlock_with_pending(data)?;
        self.retire_old_app();
        Ok(LoginStep::Done)
    }

    /// An `Api` that speaks as the old app (see `legacy.rs`), if it left a login.
    fn old_app_api(&self) -> Option<Api> {
        let token = match &self.old_app_token {
            Some(token) => token.clone(),
            None => crate::legacy::old_session(&self.api.base())?,
        };
        let own = self
            .api
            .cookies()
            .get(crate::legacy::SESSION_COOKIE)
            .cloned();
        if own.as_deref() == Some(token.as_str()) {
            return None;
        }
        let old = Api::new(&self.api.base());
        let mut cookies = std::collections::BTreeMap::new();
        cookies.insert(crate::legacy::SESSION_COOKIE.to_string(), token.to_string());
        old.set_cookies(cookies);
        Some(old)
    }

    /// The old app allows this login and makes this app the main device.
    fn take_over_from_old_app(&mut self) -> bool {
        let Some(old) = self.old_app_api() else {
            return false;
        };
        let Some(own) = self
            .api
            .cookies()
            .get(crate::legacy::SESSION_COOKIE)
            .cloned()
        else {
            return false;
        };
        let id: String = <sha2::Sha256 as sha2::Digest>::digest(own.as_bytes())
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        if old
            .post("/api/devices/approve", &json!({ "id": id, "allow": true }))
            .is_err()
        {
            crate::log::warn("takeover: the old app could not allow this login");
            return false;
        }
        if old.post("/api/devices/main", &json!({ "id": id })).is_err() {
            crate::log::warn("takeover: main device not handed over");
        }
        Self::log_out_old(&old);
        true
    }

    /// Logs the old app out after a normal login, so it leaves the device list.
    fn retire_old_app(&self) {
        if let Some(old) = self.old_app_api() {
            Self::log_out_old(&old);
        }
    }

    fn log_out_old(old: &Api) {
        match old.try_post("/api/logout", &json!({})) {
            Ok((status, _)) if status < 300 => {
                crate::log::info("takeover: old app logged out");
                crate::legacy::forget_old_app();
            }
            _ => crate::log::warn("takeover: old app could not be logged out"),
        }
    }

    fn unlock_with_pending(&mut self, data: &Value) -> Result<(), String> {
        let mut me: Me =
            serde_json::from_value(data["user"].clone()).map_err(|_| t("login.unlockFailed"))?;
        if me.enc_private.is_empty() {
            me.enc_private = data["enc_private"].as_str().unwrap_or_default().to_string();
        }
        let wrap = self
            .pending_wrap
            .take()
            .ok_or_else(|| t("login.unlockFailed"))?;
        let auth = self.pending_auth.take();
        // The ML-KEM key this device had, in case an older app stored the
        // keys without it (password change).
        let previous = self
            .storage
            .load_session()
            .and_then(|s| Identity::from_stored(&s.identity).ok());
        match crypto::unlock_identity_with_kem(
            &me.id,
            &me.enc_private,
            &*wrap,
            &me.pub_ecdh,
            &me.pub_sign,
            me.pub_kem.as_deref(),
            previous.as_ref(),
        ) {
            Ok((mut identity, updated)) => {
                if !self.publish_kem(
                    &identity,
                    &mut me,
                    updated.as_deref(),
                    auth.as_deref().map(|a| a.as_str()),
                ) {
                    // Not stored on the server: this device stays classic.
                    identity.drop_kem();
                }
                self.become_ready(me, identity);
                Ok(())
            }
            Err(_) => {
                let _ = self.api.try_post("/api/logout", &json!({}));
                self.api.clear_cookies();
                Err(t("login.unlockFailed"))
            }
        }
    }

    pub fn second_factor_totp(&mut self, token: &str, code: &str) -> Result<LoginStep, String> {
        let code: String = code.chars().filter(|c| !c.is_whitespace()).collect();
        self.second_factor(token, json!({ "method": "totp", "code": code }))
    }

    pub fn second_factor_backup(&mut self, token: &str, code: &str) -> Result<LoginStep, String> {
        let (slot, code) = crypto::normalize_code(code).ok_or_else(|| t("recover.invalidCode"))?;
        let pre = self
            .api
            .post(
                "/api/recovery/prelogin",
                &json!({ "nameomail": self.pending_name, "slot": slot }),
            )
            .map_err(|e| e.message)?;
        let keys = crypto::derive_code_keys(&code, pre["kdf_salt"].as_str().unwrap_or_default())
            .map_err(|_| t("twofa.wrong"))?;
        self.second_factor(
            token,
            json!({ "method": "backup", "slot": slot, "auth_hash": keys.auth_hash }),
        )
    }

    /// Second step of the login with a passkey. Blocks while the Windows
    /// dialog is open.
    pub fn second_factor_passkey(&mut self, token: &str) -> Result<LoginStep, String> {
        let data = self
            .api
            .post("/api/login/2fa/options", &json!({ "token": token }))
            .map_err(|_| t("twofa.expired"))?;
        let credential = crate::passkey::get(&data["options"], &self.api.base())?;
        self.second_factor(
            token,
            json!({ "method": "passkey", "credential": credential }),
        )
    }

    fn second_factor(&mut self, token: &str, mut body: Value) -> Result<LoginStep, String> {
        body["token"] = json!(token);
        match self.api.post("/api/login/2fa", &body) {
            Ok(data) => self.after_login(&data),
            Err(e) if e.status == 401 => Err(t("twofa.expired")),
            Err(e) if e.status == 429 || e.is_offline() => Err(e.message),
            Err(_) => Err(t("twofa.wrong")),
        }
    }

    pub fn approval_status(&mut self) -> ApprovalState {
        match self.api.try_get("/api/devices/approval") {
            Ok((401, _)) => ApprovalState::Refused,
            Ok((200, data)) if data["approved"].as_bool() == Some(true) => ApprovalState::Approved,
            Ok((_, data)) => ApprovalState::Waiting {
                main: data["main"]["user_agent"].as_str().map(device_name),
            },
            Err(_) => ApprovalState::Waiting { main: None },
        }
    }

    /// After the main device allowed the login: unlock with the password's key.
    pub fn finish_approved_login(&mut self) -> Result<(), String> {
        let data = self.api.get("/api/me").map_err(|e| e.message)?;
        self.unlock_with_pending(&data)?;
        self.retire_old_app();
        Ok(())
    }

    pub fn cancel_login(&mut self) {
        self.pending_wrap = None;
        self.pending_auth = None;
        let _ = self.api.try_post("/api/logout", &json!({}));
        self.api.clear_cookies();
    }

    // ----------------------------------------------------------- linking

    pub fn link_start(&mut self) -> Result<LinkStart, String> {
        let pair = LinkKeyPair::generate().map_err(|e| e.to_string())?;
        let device_nonce = crypto::new_link_nonce();
        let sas_commit = crypto::link_sas_commit(&pair.public, &device_nonce);
        let data = self
            .api
            .post(
                "/api/link/start",
                &json!({ "pub": pair.public, "sas_commit": sas_commit }),
            )
            .map_err(|e| e.message)?;
        let token = data["token"].as_str().unwrap_or_default().to_string();
        let code = data["code"]
            .as_str()
            .map(str::to_string)
            .or_else(|| data["code"].as_u64().map(|c| c.to_string()))
            .unwrap_or_default();
        let hash = crypto::link_pub_hash(&pair.public);
        let base = self.api.base();
        Ok(LinkStart {
            qr: format!("seres://link?link={}&k={hash}", enc(&token)),
            url: format!("{base}/?link={}#k={hash}", enc(&token)),
            code: if code.len() == 8 {
                format!("{}-{}", &code[..4], &code[4..])
            } else {
                code
            },
            check: None,
            expires_in: data["expires_in"].as_u64().unwrap_or(600),
            token,
            pair,
            device_nonce,
            sas: None,
        })
    }

    pub fn link_status(&mut self, link: &mut LinkStart) -> Result<LinkState, String> {
        let (status, data) = self
            .api
            .try_post("/api/link/status", &json!({ "token": link.token }))
            .map_err(|e| e.message)?;
        if status == 410 {
            return Ok(LinkState::Expired);
        }
        if status != 200 {
            return Ok(LinkState::Waiting);
        }
        match data["state"].as_str() {
            Some("denied") => Ok(LinkState::Denied),
            Some("challenged") => {
                let main_nonce = data["main_nonce"].as_str().unwrap_or_default();
                let main_pub = data["main_pub"].as_str().unwrap_or_default();
                if !crypto::is_valid_link_param(main_nonce) || main_pub.is_empty() {
                    return Err(t("link.tampered"));
                }
                if let Some(sas) = &link.sas {
                    if !crypto::ct_eq(main_nonce, &sas.main_nonce)
                        || !crypto::ct_eq(main_pub, &sas.main_pub)
                    {
                        return Err(t("link.tampered"));
                    }
                } else {
                    // Latch the first challenge before revealing device_nonce so a
                    // failed reveal cannot let a malicious server grind a second
                    // main_nonce or downgrade to v2.
                    let check = crypto::link_sas_code(
                        &link.pair.public,
                        &link.device_nonce,
                        main_pub,
                        main_nonce,
                    );
                    let binding =
                        crypto::link_sas_binding(main_pub, main_nonce, &link.device_nonce);
                    link.check = Some(check.clone());
                    link.sas = Some(LinkSas {
                        main_nonce: main_nonce.to_string(),
                        main_pub: main_pub.to_string(),
                        check,
                        binding,
                        revealed: false,
                    });
                }
                let sas = link.sas.as_mut().expect("sas latched above");
                if !sas.revealed {
                    self.api
                        .post(
                            "/api/link/reveal",
                            &json!({ "token": link.token, "nonce": link.device_nonce }),
                        )
                        .map_err(|e| e.message)?;
                    sas.revealed = true;
                }
                Ok(LinkState::Challenged(sas.check.clone()))
            }
            Some("revealed") => match &mut link.sas {
                Some(sas) if !sas.revealed => {
                    sas.revealed = true;
                    Ok(LinkState::Challenged(sas.check.clone()))
                }
                _ => Ok(LinkState::Waiting),
            },
            Some("approved") => {
                let result = (|| {
                    let me: Me = serde_json::from_value(data["user"].clone()).ok()?;
                    let sealed: SealedIdentity =
                        serde_json::from_value(data["sealed"].clone()).ok()?;
                    // On the SAS manual-code path, verify the approving account's
                    // signing key matches the one committed in the challenge to
                    // prevent cross-account substitution.
                    let binding = match &link.sas {
                        Some(sas) => {
                            if !crypto::ct_eq(&me.pub_sign, &sas.main_pub) {
                                return None;
                            }
                            Some(sas.binding.as_str())
                        }
                        None => None,
                    };
                    let identity = crypto::open_sealed_identity(
                        &me.id,
                        &link.pair,
                        &sealed,
                        &me.pub_ecdh,
                        &me.pub_sign,
                        binding,
                    )
                    .ok()?;
                    Some((me, identity))
                })();
                match result {
                    Some((me, identity)) => {
                        self.become_ready(me, identity);
                        Ok(LinkState::Done)
                    }
                    None => {
                        let _ = self.api.try_post("/api/logout", &json!({}));
                        self.api.clear_cookies();
                        Err(t("link.failed"))
                    }
                }
            }
            _ => Ok(LinkState::Waiting),
        }
    }

    // ---------------------------------------------------- main device

    pub fn devices(&mut self) -> ApiResult<(Vec<DeviceInfo>, bool)> {
        let data = self.api.get("/api/devices")?;
        let devices: Vec<DeviceInfo> =
            serde_json::from_value(data["devices"].clone()).unwrap_or_default();
        Ok((devices, data["is_main"].as_bool().unwrap_or(false)))
    }

    pub fn approve_device(&mut self, id: &str, allow: bool) -> ApiResult<()> {
        self.api
            .post("/api/devices/approve", &json!({ "id": id, "allow": allow }))
            .map(|_| ())
    }

    pub fn log_out_device(&mut self, id: &str) -> ApiResult<()> {
        self.api
            .post("/api/devices/logout", &json!({ "id": id }))
            .map(|_| ())
    }

    pub fn make_main(&mut self, id: &str) -> ApiResult<()> {
        self.api
            .post("/api/devices/main", &json!({ "id": id }))
            .map(|_| ())
    }

    pub fn find_link(&mut self, input: &str) -> ApiResult<LinkRequest> {
        let parsed = parse_link_input(input).map_err(ApiError::other)?;
        let (body, expected_k) = match parsed {
            ParsedLinkInput::Token { token, expected_k } => {
                (json!({ "token": token }), Some(expected_k))
            }
            ParsedLinkInput::Code(code) => (json!({ "code": code }), None),
        };
        let data = self.api.post("/api/link/find", &body)?;
        let id = data["id"].as_str().unwrap_or_default().to_string();
        let public = data["pub"].as_str().unwrap_or_default().to_string();
        let user_agent = data["user_agent"].as_str().map(str::to_string);

        if let Some(expected_k) = expected_k {
            if !crypto::ct_eq(&crypto::link_pub_hash(&public), &expected_k) {
                let _ = self.api.try_post("/api/link/deny", &json!({ "id": id }));
                return Err(ApiError::other(t("link.tampered")));
            }
            Ok(LinkRequest {
                id,
                public,
                user_agent,
                verification: LinkVerification::QrVerified,
            })
        } else {
            let sas_commit = data["sas_commit"].as_str().unwrap_or_default();
            if !crypto::is_valid_link_param(sas_commit) {
                return Err(ApiError::other(t("link.unsupportedLegacy")));
            }
            let identity = self
                .identity
                .as_ref()
                .ok_or_else(|| ApiError::other(t("login.unlockFailed")))?;
            let main_nonce = crypto::new_link_nonce();
            let main_pub = identity.pub_sign.clone();
            self.api.post(
                "/api/link/challenge",
                &json!({
                    "id": id,
                    "main_nonce": main_nonce,
                    "main_pub": main_pub,
                }),
            )?;
            Ok(LinkRequest {
                id,
                public,
                user_agent,
                verification: LinkVerification::SasPending {
                    sas_commit: sas_commit.to_string(),
                    main_nonce,
                    main_pub,
                },
            })
        }
    }

    /// Polls `/api/link/challenge/status` while `req` is in `SasPending`.
    /// Returns `Ok(true)` once the device's nonce is revealed and verified
    /// against `sas_commit`, `Ok(false)` while still waiting.
    pub fn poll_link_challenge(&self, req: &mut LinkRequest) -> Result<bool, String> {
        let LinkVerification::SasPending {
            sas_commit,
            main_nonce,
            main_pub,
        } = &req.verification
        else {
            return Ok(false);
        };
        let (status, data) = self
            .api
            .try_post("/api/link/challenge/status", &json!({ "id": req.id }))
            .map_err(|e| e.message)?;
        if status == 410 {
            return Err(t("link.expired"));
        }
        if (400..500).contains(&status) {
            let msg = data["message"]
                .as_str()
                .filter(|s| !s.is_empty())
                .map(str::to_string)
                .unwrap_or_else(|| t("common.requestFailed"));
            return Err(msg);
        }
        if status != 200 {
            return Ok(false);
        }
        match data["state"].as_str() {
            Some("revealed") => {
                let device_nonce = data["device_nonce"].as_str().unwrap_or_default();
                if !crypto::is_valid_link_param(device_nonce) {
                    let _ = self
                        .api
                        .try_post("/api/link/deny", &json!({ "id": req.id }));
                    return Err(t("link.tampered"));
                }
                let expected = crypto::link_sas_commit(&req.public, device_nonce);
                if !crypto::ct_eq(&expected, sas_commit) {
                    let _ = self
                        .api
                        .try_post("/api/link/deny", &json!({ "id": req.id }));
                    return Err(t("link.tampered"));
                }
                let check = crypto::link_sas_code(&req.public, device_nonce, main_pub, main_nonce);
                let binding = crypto::link_sas_binding(main_pub, main_nonce, device_nonce);
                req.verification = LinkVerification::SasReady { check, binding };
                Ok(true)
            }
            _ => Ok(false),
        }
    }

    pub fn approve_link(&mut self, request: &LinkRequest) -> Result<(), String> {
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| t("login.unlockFailed"))?;
        // Refuse approval while the SAS reveal is still pending so unverified
        // manual-code requests can never be sealed.
        let binding = match &request.verification {
            LinkVerification::QrVerified => None,
            LinkVerification::SasReady { binding, .. } => Some(binding.as_str()),
            LinkVerification::SasPending { .. } => return Err(t("link.verifying")),
        };
        let sealed =
            crypto::seal_identity(identity, &request.public, binding).map_err(|e| e.to_string())?;
        self.api
            .post(
                "/api/link/approve",
                &json!({ "id": request.id, "sealed": sealed }),
            )
            .map(|_| ())
            .map_err(|e| e.message)
    }

    pub fn deny_link(&mut self, request: &LinkRequest) {
        let _ = self
            .api
            .try_post("/api/link/deny", &json!({ "id": request.id }));
    }

    pub fn logout(&mut self) -> Result<(), String> {
        if let Ok((409, data)) = self.api.try_post("/api/logout", &json!({})) {
            return Err(data["message"]
                .as_str()
                .map(str::to_string)
                .unwrap_or_else(|| t("devices.handoverText")));
        }
        self.logout_local();
        Ok(())
    }

    pub fn logout_local(&mut self) {
        self.api.clear_cookies();
        self.storage.clear_session();
        self.forget();
    }

    // ------------------------------------------------------------ keys

    fn save_trust(&self) {
        if let Some(me) = &self.me {
            self.storage.save_trust(&me.id, &self.trust);
        }
    }

    fn append_pin_history(
        history: &mut Vec<PinHistoryEntry>,
        old: &PinKeyRecord,
        transition: &str,
        server_history: &[OldKeys],
    ) {
        if history.iter().any(|e| e.fp == old.fp) {
            return;
        }
        let mut until = transition.to_string();
        if let Some(matched) = server_history
            .iter()
            .find(|k| k.pub_ecdh == old.pub_ecdh && k.pub_sign == old.pub_sign)
        {
            if let (Some(m), Some(tr)) = (parse_time(&matched.until), parse_time(transition)) {
                if m <= tr {
                    until = matched.until.clone();
                }
            }
        }
        history.push(PinHistoryEntry {
            fp: old.fp.clone(),
            pub_ecdh: old.pub_ecdh.clone(),
            pub_sign: old.pub_sign.clone(),
            until,
        });
    }

    /// Pins the own keys too, so own messages from before a reset stay readable.
    fn pin_own_keys(&mut self) {
        let (Some(me), Some(identity)) = (&self.me, &self.identity) else {
            return;
        };
        let id = me.id.clone();
        let fp = identity.fingerprint();
        let record = PinKeyRecord {
            fp: fp.clone(),
            pub_ecdh: identity.pub_ecdh.clone(),
            pub_sign: identity.pub_sign.clone(),
        };
        if let Some(old) = self.trust.pin_keys.get(&id).cloned() {
            if old.fp != fp {
                let history = self.trust.pin_history.entry(id.clone()).or_default();
                Self::append_pin_history(history, &old, &now_iso(), &[]);
            }
        }
        self.trust.pin_keys.insert(id, record);
        self.save_trust();
    }

    fn remember_keys(&mut self, members: Vec<KnownKeys>) {
        let mut changed = false;
        let own = self
            .identity
            .as_ref()
            .map(|i| (i.user_id.clone(), i.pub_ecdh.clone(), i.pub_sign.clone()));
        for member in members {
            if let Some((id, ecdh, sign)) = &own {
                // My own entry only with the keys this device unlocked.
                if &member.id == id
                    && (member.pub_ecdh.as_ref() != Some(ecdh)
                        || member.pub_sign.as_ref() != Some(sign))
                {
                    continue;
                }
            }
            if let Some(known) = self.user_keys.get(&member.id) {
                if known.pub_ecdh != member.pub_ecdh || known.pub_sign != member.pub_sign {
                    changed = true;
                }
            }
            self.user_keys.insert(member.id.clone(), member);
        }
        if changed {
            self.shown.retain(|_, s| s.kind != ShownKind::Error);
        }
    }

    fn remember_members(&mut self, members: &[Member]) {
        self.remember_keys(
            members
                .iter()
                .map(|m| KnownKeys {
                    id: m.id.clone(),
                    pub_ecdh: m.pub_ecdh.clone(),
                    pub_sign: m.pub_sign.clone(),
                    previous_keys: m.previous_keys.clone(),
                })
                .collect(),
        );
    }

    fn ensure_user_keys(&mut self, ids: &[String]) -> ApiResult<()> {
        let mut missing: Vec<&String> = ids
            .iter()
            .filter(|id| !id.is_empty() && !self.user_keys.contains_key(*id))
            .collect();
        missing.sort();
        missing.dedup();
        if missing.is_empty() {
            return Ok(());
        }
        let list = missing
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(",");
        let data = self
            .api
            .get(&format!("/api/users/keys?ids={}", enc(&list)))?;
        let users: Vec<KnownKeys> =
            serde_json::from_value(data["users"].clone()).unwrap_or_default();
        self.remember_keys(users);
        Ok(())
    }

    /// The sender's keys valid when the message was written (see the web client's keysAt).
    fn keys_at(
        &mut self,
        user: &KnownKeys,
        created_at: &str,
    ) -> Result<Option<PublicKeys>, String> {
        let created = parse_time(created_at);
        let history = self
            .trust
            .pin_history
            .get(&user.id)
            .cloned()
            .unwrap_or_default();
        let mut untrusted = false;
        for old in &user.previous_keys {
            let (Some(c), Some(until)) = (created, parse_time(&old.until)) else {
                continue;
            };
            if c > until {
                continue;
            }
            let fp = crypto::fingerprint(&old.pub_ecdh, &old.pub_sign);
            let local = history
                .iter()
                .find(|e| e.fp == fp && e.pub_ecdh == old.pub_ecdh && e.pub_sign == old.pub_sign);
            match local.and_then(|e| parse_time(&e.until)) {
                Some(local_until) if until <= local_until => {
                    return Ok(Some(PublicKeys {
                        id: user.id.clone(),
                        pub_ecdh: old.pub_ecdh.clone(),
                        pub_sign: old.pub_sign.clone(),
                        ..Default::default()
                    }));
                }
                _ => untrusted = true,
            }
        }
        if untrusted {
            return Err(t("msg.untrustedHistoricalKey"));
        }
        let (Some(ecdh), Some(sign)) = (&user.pub_ecdh, &user.pub_sign) else {
            return Ok(None);
        };
        let own_id = self.me.as_ref().map(|m| m.id.clone()).unwrap_or_default();
        if user.id != own_id {
            let fp = crypto::fingerprint(ecdh, sign);
            match self.trust.pins.get(&user.id) {
                Some(pinned) if *pinned != fp => return Err(t("msg.keyChanged")),
                Some(_) => {}
                None => {
                    self.trust.pins.insert(user.id.clone(), fp.clone());
                    self.trust.pin_keys.insert(
                        user.id.clone(),
                        PinKeyRecord {
                            fp,
                            pub_ecdh: ecdh.clone(),
                            pub_sign: sign.clone(),
                        },
                    );
                    self.save_trust();
                }
            }
        }
        Ok(Some(PublicKeys {
            id: user.id.clone(),
            pub_ecdh: ecdh.clone(),
            pub_sign: sign.clone(),
            ..Default::default()
        }))
    }

    /// Trust on first use: remember new contacts' keys, report changed ones.
    fn check_pins(&mut self, members: &[Member]) -> (Vec<Member>, Vec<Member>) {
        let own = self.me.as_ref().map(|m| m.id.clone()).unwrap_or_default();
        let mut changed = Vec::new();
        let mut missing = Vec::new();
        let mut dirty = false;
        for member in members.iter().filter(|m| m.id != own) {
            let (Some(ecdh), Some(sign)) = (&member.pub_ecdh, &member.pub_sign) else {
                missing.push(member.clone());
                continue;
            };
            let fp = crypto::fingerprint(ecdh, sign);
            let record = PinKeyRecord {
                fp: fp.clone(),
                pub_ecdh: ecdh.clone(),
                pub_sign: sign.clone(),
            };
            match self.trust.pins.get(&member.id) {
                None => {
                    self.trust.pins.insert(member.id.clone(), fp);
                    self.trust.pin_keys.insert(member.id.clone(), record);
                    dirty = true;
                }
                Some(pinned) if *pinned != fp => changed.push(member.clone()),
                Some(_) => {
                    if self.trust.pin_keys.get(&member.id).map(|r| &r.fp) != Some(&fp) {
                        self.trust.pin_keys.insert(member.id.clone(), record);
                        dirty = true;
                    }
                }
            }
        }
        if dirty {
            self.save_trust();
        }
        (changed, missing)
    }

    /// The user accepted the new security code of these members.
    pub fn accept_new_keys(&mut self, members: &[Member]) {
        let transition = now_iso();
        for member in members {
            let (Some(ecdh), Some(sign)) = (&member.pub_ecdh, &member.pub_sign) else {
                continue;
            };
            let fp = crypto::fingerprint(ecdh, sign);
            let server_history = if member.previous_keys.is_empty() {
                self.user_keys
                    .get(&member.id)
                    .map(|k| k.previous_keys.clone())
                    .unwrap_or_default()
            } else {
                member.previous_keys.clone()
            };
            if let Some(old_fp) = self.trust.pins.get(&member.id).cloned() {
                if old_fp != fp {
                    let old = self
                        .trust
                        .pin_keys
                        .get(&member.id)
                        .filter(|r| r.fp == old_fp)
                        .cloned()
                        .or_else(|| {
                            server_history
                                .iter()
                                .find(|k| crypto::fingerprint(&k.pub_ecdh, &k.pub_sign) == old_fp)
                                .map(|k| PinKeyRecord {
                                    fp: old_fp.clone(),
                                    pub_ecdh: k.pub_ecdh.clone(),
                                    pub_sign: k.pub_sign.clone(),
                                })
                        });
                    if let Some(old) = old {
                        let history = self.trust.pin_history.entry(member.id.clone()).or_default();
                        Self::append_pin_history(history, &old, &transition, &server_history);
                    }
                }
            }
            self.trust.pins.insert(member.id.clone(), fp.clone());
            self.trust.pin_keys.insert(
                member.id.clone(),
                PinKeyRecord {
                    fp,
                    pub_ecdh: ecdh.clone(),
                    pub_sign: sign.clone(),
                },
            );
            self.trust.verified.remove(&member.id);
            self.user_keys.insert(
                member.id.clone(),
                KnownKeys {
                    id: member.id.clone(),
                    pub_ecdh: Some(ecdh.clone()),
                    pub_sign: Some(sign.clone()),
                    previous_keys: member.previous_keys.clone(),
                },
            );
        }
        self.save_trust();
        self.shown.clear();
    }

    pub fn is_verified(&self, user_id: &str, fp: &str) -> bool {
        self.trust.verified.get(user_id).map(String::as_str) == Some(fp)
    }

    pub fn toggle_verified(&mut self, user_id: &str, fp: &str) {
        if self.is_verified(user_id, fp) {
            self.trust.verified.remove(user_id);
        } else {
            self.trust.verified.insert(user_id.into(), fp.into());
        }
        self.save_trust();
    }

    // ------------------------------------------------------------ chats

    pub fn chats(&mut self) -> ApiResult<Vec<ChatSummary>> {
        let data = self.api.get("/api/chats")?;
        let chats: Vec<ChatSummary> = match &data["chats"] {
            Value::Array(items) => items
                .iter()
                .filter_map(|c| serde_json::from_value(c.clone()).ok())
                .collect(),
            _ => Vec::new(),
        };
        Ok(chats)
    }

    pub fn friends(&mut self) -> ApiResult<Vec<UserRef>> {
        let data = self.api.get("/api/friends")?;
        Ok(serde_json::from_value(data["friends"].clone()).unwrap_or_default())
    }

    /// Opens (or finds) the direct chat with a friend.
    pub fn open_dm(&mut self, username: &str) -> ApiResult<String> {
        let data = self
            .api
            .post("/api/chats", &json!({ "type": "dm", "username": username }))?;
        Ok(data["chat_id"].as_str().unwrap_or_default().to_string())
    }

    pub fn chat_details(&mut self, chat_id: &str) -> ApiResult<ChatDetails> {
        let data = self.api.get(&format!("/api/chats/{}", enc(chat_id)))?;
        let chat: ChatSummary = serde_json::from_value(data["chat"].clone())
            .map_err(|_| ApiError::other(t("common.requestFailed")))?;
        self.remember_members(&chat.members);
        let (changed, missing) = self.check_pins(&chat.members);
        Ok(ChatDetails {
            chat,
            changed,
            missing,
        })
    }

    pub fn messages(&mut self, chat_id: &str, query: &str) -> ApiResult<ChatPage> {
        let data = self
            .api
            .get(&format!("/api/chats/{}/messages?{query}", enc(chat_id)))?;
        let messages: Vec<Message> = match &data["messages"] {
            Value::Array(items) => items
                .iter()
                .filter_map(|m| serde_json::from_value(m.clone()).ok())
                .collect(),
            _ => Vec::new(),
        };
        Ok(ChatPage {
            messages,
            receipts: serde_json::from_value(data["receipts"].clone()).ok(),
            typing: serde_json::from_value(data["typing"].clone()).unwrap_or_default(),
        })
    }

    pub fn mark_read(&mut self, chat_id: &str, seq: i64) {
        let _ = self.api.try_post(
            &format!("/api/chats/{}/read", enc(chat_id)),
            &json!({ "seq": seq }),
        );
    }

    pub fn typing(&mut self, chat_id: &str) {
        let _ = self
            .api
            .try_post(&format!("/api/chats/{}/typing", enc(chat_id)), &json!({}));
    }

    // -------------------------------------------------------- decrypting

    pub fn system_text(payload: &Option<Value>) -> String {
        let Some(p) = payload else {
            return String::new();
        };
        let get = |k: &str| p[k].as_str().unwrap_or_default().to_string();
        let event = get("event");
        let (actor, target, name) = (get("actor"), get("target"), get("name"));
        let params = [
            ("actor", actor.as_str()),
            ("target", target.as_str()),
            ("name", name.as_str()),
        ];
        match event.as_str() {
            "disappearing" => match p["seconds"].as_i64().filter(|s| *s > 0) {
                Some(s) => tf(
                    "system.disappearingOn",
                    &[("actor", &actor), ("time", &duration_label(s))],
                ),
                None => tf("system.disappearingOff", &[("actor", &actor)]),
            },
            "call" => match p["seconds"].as_i64() {
                Some(s) => format!(
                    "📞 {}",
                    tf(
                        "system.call",
                        &[("actor", &actor), ("time", &call_length(s))]
                    )
                ),
                None => format!("📞 {}", tf("system.callMissed", &[("actor", &actor)])),
            },
            "" => String::new(),
            other => {
                let key = format!("system.{other}");
                let text = tf(&key, &params);
                if text == key {
                    String::new()
                } else {
                    text
                }
            }
        }
    }

    fn before_my_reset(&self, message: &Message) -> bool {
        let Some(me) = &self.me else { return false };
        let Some(last) = self
            .user_keys
            .get(&me.id)
            .and_then(|k| k.previous_keys.last())
        else {
            return false;
        };
        match (parse_time(&last.until), parse_time(&message.created_at)) {
            (Some(until), Some(created)) => created <= until,
            _ => false,
        }
    }

    /// Decrypts and verifies a message (cached per revision).
    pub fn show(&mut self, chat_id: &str, message: &Message) -> Shown {
        let shares = message.all_shares();
        let cache_key = format!(
            "{}:{}:{}",
            message.id,
            message.rev,
            shares
                .iter()
                .map(|s| s.k.as_str())
                .collect::<Vec<_>>()
                .join(",")
        );
        if let Some(cached) = self.shown.get(&cache_key) {
            return cached.clone();
        }
        let shown = if message.deleted {
            Shown::new(ShownKind::Deleted, t("msg.deleted"))
        } else if message.kind == "system" {
            Shown::new(ShownKind::System, Self::system_text(&message.payload))
        } else if message.kind == "legacy" {
            Shown::new(
                ShownKind::Legacy,
                message
                    .payload
                    .as_ref()
                    .and_then(|p| p["text"].as_str())
                    .unwrap_or_default(),
            )
        } else {
            match self.sender_keys(message) {
                Err(SenderError::Untrusted(text)) => {
                    let own = self.me.as_ref().map(|m| m.id.as_str());
                    if message.sender_id.as_deref() == own
                        && shares.is_empty()
                        && self.before_my_reset(message)
                    {
                        Shown::new(ShownKind::Error, t("history.notShared"))
                    } else {
                        Shown::new(ShownKind::Error, text)
                    }
                }
                // Network problem: not cached, the next refresh tries again.
                Err(SenderError::Network) => {
                    return Shown::new(ShownKind::Error, t("msg.decryptError"))
                }
                Ok(sender) => self.decrypt(chat_id, message, sender, &shares),
            }
        };
        self.shown.insert(cache_key, shown.clone());
        shown
    }

    fn sender_keys(&mut self, message: &Message) -> Result<Option<PublicKeys>, SenderError> {
        let Some(sender_id) = message.sender_id.clone() else {
            return Ok(None);
        };
        self.ensure_user_keys(std::slice::from_ref(&sender_id))
            .map_err(|_| SenderError::Network)?;
        let Some(known) = self.user_keys.get(&sender_id).cloned() else {
            return Ok(None);
        };
        self.keys_at(&known, &message.created_at)
            .map_err(SenderError::Untrusted)
    }

    fn decrypt(
        &self,
        chat_id: &str,
        message: &Message,
        sender: Option<PublicKeys>,
        shares: &[SharedKey],
    ) -> Shown {
        let plain = (|| {
            let identity = self.identity.as_ref()?;
            let sender = sender.as_ref()?;
            let envelope: Envelope = serde_json::from_value(message.payload.clone()?).ok()?;
            crypto::decrypt_message(identity, chat_id, &message.id, sender, &envelope, shares).ok()
        })();
        match plain {
            Some(plain) => {
                let content: Content = serde_json::from_slice(&plain).unwrap_or_default();
                Shown {
                    kind: ShownKind::Text,
                    text: content.text.clone().unwrap_or_default(),
                    content: Some(content),
                }
            }
            None if shares.is_empty() && self.before_my_reset(message) => {
                Shown::new(ShownKind::Error, t("history.notShared"))
            }
            None => Shown::new(ShownKind::Error, t("msg.decryptError")),
        }
    }

    /// One line for the chat list or a notification.
    pub fn preview_text(&self, chat: &ChatSummary, shown: Option<&Shown>) -> String {
        let (Some(message), Some(shown)) = (&chat.last_message, shown) else {
            return if chat.is_group() {
                tf(
                    "list.members",
                    &[("count", &chat.member_count.unwrap_or(0).to_string())],
                )
            } else {
                t("list.noMessages")
            };
        };
        if shown.kind == ShownKind::System {
            return shown.text.clone();
        }
        let own = self.me.as_ref().map(|m| m.id.as_str());
        let prefix = if message.sender_id.as_deref() == own && own.is_some() {
            format!("{} ", t("list.you").trim_end())
        } else if chat.is_group() {
            message
                .sender_name()
                .map(|n| format!("{n}: "))
                .unwrap_or_default()
        } else {
            String::new()
        };
        if shown.kind == ShownKind::Deleted {
            return format!("{prefix}🗑 {}", t("list.deleted"));
        }
        format!("{prefix}{}", content_preview(shown))
    }

    // -------------------------------------------------------------- send

    /// Encrypts content for the chat's current members and sends it (or
    /// replaces an own message). Encrypts again once if the members changed.
    pub fn send(
        &mut self,
        chat_id: &str,
        content: &Content,
        files: &[String],
        edit_id: Option<&str>,
    ) -> Result<String, String> {
        let body = serde_json::to_vec(content).map_err(|e| e.to_string())?;
        for attempt in 0..2 {
            let details = self.chat_details(chat_id).map_err(|e| e.message)?;
            if !details.changed.is_empty() {
                return Err(t("msg.keyChanged"));
            }
            if !details.missing.is_empty() {
                return Err(t("msg.missingKeys"));
            }
            let members: Vec<PublicKeys> = details
                .chat
                .members
                .iter()
                .filter_map(|m| {
                    Some(PublicKeys {
                        id: m.id.clone(),
                        pub_ecdh: m.pub_ecdh.clone()?,
                        pub_sign: m.pub_sign.clone()?,
                        pub_kem: m.pub_kem.clone(),
                        kem_sig: m.kem_sig.clone(),
                    })
                })
                .collect();
            let identity = self
                .identity
                .as_ref()
                .ok_or_else(|| t("login.unlockFailed"))?;
            let message_id = edit_id
                .map(str::to_string)
                .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
            let envelope = crypto::encrypt_message(identity, chat_id, &message_id, &body, &members)
                .map_err(|e| e.to_string())?;
            let base = format!("/api/chats/{}", enc(chat_id));
            let result = match edit_id {
                Some(id) => self.api.post(
                    &format!("{base}/messages/{}/edit", enc(id)),
                    &json!({ "payload": envelope }),
                ),
                None => self.api.post(
                    &format!("{base}/messages"),
                    &json!({ "id": message_id, "payload": envelope, "silent": content.is_silent_kind(), "files": files }),
                ),
            };
            match result {
                Ok(_) => return Ok(message_id),
                Err(e) if e.status == 409 && attempt == 0 => continue,
                Err(e) => return Err(e.message),
            }
        }
        Err(t("common.requestFailed"))
    }

    pub fn delete_message(&mut self, chat_id: &str, message_id: &str) -> ApiResult<()> {
        self.api
            .post(
                &format!(
                    "/api/chats/{}/messages/{}/delete",
                    enc(chat_id),
                    enc(message_id)
                ),
                &json!({}),
            )
            .map(|_| ())
    }

    /// Encrypts and uploads a file; returns what goes into the message.
    pub fn upload_file(
        &mut self,
        chat_id: &str,
        name: &str,
        data: &[u8],
    ) -> Result<crate::models::FileRef, String> {
        if data.len() > MAX_FILE_SIZE {
            return Err(tf("file.tooLarge", &[("name", name)]));
        }
        let encrypted = crypto::encrypt_file(data).map_err(|e| e.to_string())?;
        let res = self
            .api
            .upload(
                &format!("/api/chats/{}/files", enc(chat_id)),
                encrypted.data,
            )
            .map_err(|e| e.message)?;
        let id = res["file_id"].as_str().unwrap_or_default().to_string();
        let mime = mime_for(name);
        let kind = if mime.starts_with("image/") {
            "image"
        } else if mime.starts_with("video/") {
            "video"
        } else if mime.starts_with("audio/") {
            "audio"
        } else {
            "file"
        };
        Ok(crate::models::FileRef {
            id,
            key: encrypted.key,
            iv: encrypted.iv,
            name: name.to_string(),
            mime: mime.to_string(),
            size: data.len() as i64,
            kind: kind.into(),
            ..Default::default()
        })
    }

    pub fn download_file(
        &mut self,
        chat_id: &str,
        file: &crate::models::FileRef,
    ) -> Result<Vec<u8>, String> {
        let data = self
            .api
            .download(&format!(
                "/api/chats/{}/files/{}",
                enc(chat_id),
                enc(&file.id)
            ))
            .map_err(|e| e.message)?;
        crypto::decrypt_file(&data, &file.key, &file.iv).map_err(|_| t("file.missing"))
    }

    pub fn safety_number(&self, member: &Member) -> Option<String> {
        let own = self.identity.as_ref()?.fingerprint();
        let theirs = crypto::fingerprint(member.pub_ecdh.as_ref()?, member.pub_sign.as_ref()?);
        Some(crypto::safety_number(&own, &theirs))
    }
}

enum SenderError {
    Untrusted(String),
    Network,
}

pub fn content_preview(shown: &Shown) -> String {
    let text = shown.text.replace('\n', " ");
    if shown.kind == ShownKind::Legacy {
        let badge = format!("⚠ [{}]", t("msg.notEncrypted"));
        return if text.is_empty() {
            badge
        } else {
            format!("{badge} {text}")
        };
    }
    let Some(content) = &shown.content else {
        return text;
    };
    if let Some(poll) = &content.poll {
        return format!("📊 {}", poll["question"].as_str().unwrap_or_default());
    }
    if content.location.is_some() {
        let key = if content.live.is_some() {
            "location.live"
        } else {
            "location.title"
        };
        return format!("📍 {}", t(key));
    }
    let Some(file) = &content.file else {
        return text;
    };
    let label = match file.kind.as_str() {
        "image" => format!("📷 {}", t("file.photo")),
        "video" => format!("🎬 {}", t("file.video")),
        "voice" => format!(
            "🎤 {}",
            tf(
                "file.voice",
                &[(
                    "duration",
                    &call_length(file.duration.unwrap_or(0.0) as i64)
                )]
            )
        ),
        "audio" => format!("🎵 {}", file.name),
        _ => format!("📎 {}", file.name),
    };
    if text.is_empty() {
        label
    } else {
        format!("{label} · {text}")
    }
}

pub fn call_length(seconds: i64) -> String {
    let s = seconds.max(0);
    if s >= 3600 {
        format!("{}:{:02}:{:02}", s / 3600, (s % 3600) / 60, s % 60)
    } else {
        format!("{}:{:02}", s / 60, s % 60)
    }
}

pub fn duration_label(seconds: i64) -> String {
    match seconds {
        s if s % 86400 == 0 => format!("{} d", s / 86400),
        s if s % 3600 == 0 => format!("{} h", s / 3600),
        s => format!("{} min", s / 60),
    }
}

pub fn mime_for(name: &str) -> &'static str {
    let ext = name.rsplit('.').next().unwrap_or("").to_ascii_lowercase();
    match ext.as_str() {
        "png" => "image/png",
        "jpg" | "jpeg" => "image/jpeg",
        "gif" => "image/gif",
        "webp" => "image/webp",
        "mp4" => "video/mp4",
        "webm" => "video/webm",
        "mov" => "video/quicktime",
        "mp3" => "audio/mpeg",
        "ogg" => "audio/ogg",
        "wav" => "audio/wav",
        "m4a" => "audio/mp4",
        "pdf" => "application/pdf",
        "txt" => "text/plain",
        "zip" => "application/zip",
        _ => "application/octet-stream",
    }
}

/// Like the web client's SeresDevices.describe, short.
pub fn device_name(user_agent: &str) -> String {
    let ua = user_agent;
    if ua.contains("SereS-Desktop") {
        return "Windows · SereS Desktop".into();
    }
    if !ua.contains("Mozilla/") {
        let ios = (ua.contains("CFNetwork") || ua.contains("Darwin"))
            && !["Macintosh", "x86_64", "MacBook", "iMac"]
                .iter()
                .any(|m| ua.contains(m));
        let android = ["okhttp", "Dalvik", "Android"]
            .iter()
            .any(|m| ua.contains(m));
        if ios || android {
            return if ua.contains("okhttp") || ua.contains("Dalvik") {
                "Android · SereS App".into()
            } else {
                "iPhone · SereS App".into()
            };
        }
    }
    let os = if ua.contains("iPhone") {
        "iPhone"
    } else if ua.contains("iPad") {
        "iPad"
    } else if ua.contains("Android") {
        "Android"
    } else if ua.contains("Windows") {
        "Windows"
    } else if ua.contains("CrOS") {
        "ChromeOS"
    } else if ua.contains("Mac OS X") || ua.contains("Macintosh") {
        "macOS"
    } else if ua.contains("Linux") {
        "Linux"
    } else {
        "?"
    };
    let browser = if ua.contains("Edg/") {
        "Edge"
    } else if ua.contains("OPR/") {
        "Opera"
    } else if ua.contains("Firefox/") || ua.contains("FxiOS/") {
        "Firefox"
    } else if ua.contains("Chrome/") || ua.contains("CriOS/") {
        "Chrome"
    } else if ua.contains("Safari/") {
        "Safari"
    } else {
        "?"
    };
    format!("{os} · {browser}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn devices_are_described() {
        assert_eq!(
            device_name("SereS/12 CFNetwork/1568.100.1 Darwin/24.0.0"),
            "iPhone · SereS App"
        );
        assert_eq!(device_name("okhttp/4.12.0"), "Android · SereS App");
        assert_eq!(
            device_name(crate::api::USER_AGENT),
            "Windows · SereS Desktop"
        );
        assert_eq!(
            device_name("Mozilla/5.0 (Windows NT 10.0; Win64; x64) Chrome/120 Safari/537"),
            "Windows · Chrome"
        );
    }

    #[test]
    fn parses_link_inputs() {
        let k = crypto::new_link_nonce();
        let web_url = format!("https://seres.example/?link=tok%2F1#k={k}");
        assert_eq!(
            parse_link_input(&web_url).unwrap(),
            ParsedLinkInput::Token {
                token: "tok/1".into(),
                expected_k: k.clone(),
            }
        );

        let qr_uri = format!("seres://link?link=tok%2B2&k={k}");
        assert_eq!(
            parse_link_input(&qr_uri).unwrap(),
            ParsedLinkInput::Token {
                token: "tok+2".into(),
                expected_k: k,
            }
        );

        assert!(parse_link_input("https://seres.example/?link=tok").is_err());
        assert!(parse_link_input("seres://link?link=tok&k=").is_err());
        assert!(parse_link_input("https://seres.example/?link=tok#k=short").is_err());
        assert!(parse_link_input("https://seres.example/?link=#k=").is_err());

        assert_eq!(
            parse_link_input("abcd-efgh").unwrap(),
            ParsedLinkInput::Code("ABCDEFGH".into())
        );
        assert_eq!(
            parse_link_input("  ABCD EFGH  ").unwrap(),
            ParsedLinkInput::Code("ABCDEFGH".into())
        );
    }

    #[test]
    fn times_and_lengths() {
        assert!(parse_time("2026-12-08T21:07:16.123Z").is_some());
        assert!(parse_time("2026-12-08T21:07:16+00:00").is_some());
        assert_eq!(call_length(65), "1:05");
        assert_eq!(call_length(3725), "1:02:05");
    }

    fn spawn_mock_http(
        responses: Vec<(u16, String)>,
    ) -> (
        String,
        std::sync::Arc<std::sync::Mutex<Vec<String>>>,
        std::thread::JoinHandle<()>,
    ) {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::sync::{Arc, Mutex};

        let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock http");
        let addr = listener.local_addr().unwrap();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let seen_bg = Arc::clone(&seen);
        let handle = std::thread::spawn(move || {
            for (status, body) in responses {
                let (mut stream, _) = listener.accept().expect("accept");
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let path = req
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("")
                    .to_string();
                seen_bg.lock().unwrap().push(path);
                let reply = format!(
                    "HTTP/1.1 {status} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = stream.write_all(reply.as_bytes());
                let _ = stream.flush();
            }
        });
        (format!("http://127.0.0.1:{}", addr.port()), seen, handle)
    }

    #[test]
    fn sas_challenge_latches_before_reveal_and_rejects_mutation() {
        let main_pub = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWFGjZ/PLQe08SCkBfIisgW/2c3Gj97mMYsvotMXbhwkB2OBnhXkcToH8khlHfNnbpasvEdGVKWjC8CBE5iWmgw==";
        let nonce1 = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
        let nonce2 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

        let (base, seen, handle) = spawn_mock_http(vec![
            (
                200,
                json!({ "token": "tok-1", "code": "ABCD1234", "expires_in": 600 }).to_string(),
            ),
            (
                200,
                json!({ "state": "challenged", "main_nonce": nonce1, "main_pub": main_pub })
                    .to_string(),
            ),
            (500, json!({ "message": "server error" }).to_string()),
            (
                200,
                json!({ "state": "challenged", "main_nonce": nonce2, "main_pub": main_pub })
                    .to_string(),
            ),
            (200, json!({ "state": "revealed" }).to_string()),
        ]);

        let dir = tempfile::tempdir().unwrap();
        let mut client = Client::new(Api::new(&base), Storage::at(dir.path().to_path_buf()));
        let mut link = client.link_start().expect("link_start");

        // 1. First challenge latches link.sas BEFORE /api/link/reveal fails with 500.
        assert!(client.link_status(&mut link).is_err());
        let latched = link
            .sas
            .as_ref()
            .expect("sas must be latched before reveal");
        assert_eq!(latched.main_nonce, nonce1);
        assert!(!latched.revealed);
        let expected_check = latched.check.clone();

        // 2. Second challenge with mutated main_nonce is rejected without calling /api/link/reveal again.
        let err = client
            .link_status(&mut link)
            .err()
            .expect("mutated nonce must error");
        assert_eq!(err, t("link.tampered"));

        // 3. Recovery: if server committed reveal before dropping the 200, state='revealed' exposes the latched code.
        match client.link_status(&mut link).expect("revealed recovery") {
            LinkState::Challenged(code) => assert_eq!(code, expected_check),
            _ => panic!("expected Challenged with latched check code"),
        }
        assert!(link.sas.as_ref().unwrap().revealed);

        handle.join().unwrap();
        let paths = seen.lock().unwrap();
        assert_eq!(
            paths
                .iter()
                .filter(|p| p.as_str() == "/api/link/reveal")
                .count(),
            1,
            "reveal must only be attempted once"
        );
    }

    #[test]
    fn poll_link_challenge_fails_fast_on_4xx() {
        let (base, _seen, handle) = spawn_mock_http(vec![
            (403, json!({ "message": "Not allowed" }).to_string()),
            (404, json!({}).to_string()),
        ]);

        let dir = tempfile::tempdir().unwrap();
        let client = Client::new(Api::new(&base), Storage::at(dir.path().to_path_buf()));
        let mut req = LinkRequest {
            id: "req-1".into(),
            public: "pub".into(),
            user_agent: None,
            verification: LinkVerification::SasPending {
                sas_commit: "mdyw6bYQYA3UUiMdQ_yNJ9x_GuznAgKrCCX4uBjvdcw".into(),
                main_nonce: "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8".into(),
                main_pub: "main-pub".into(),
            },
        };

        assert_eq!(
            client.poll_link_challenge(&mut req).unwrap_err(),
            "Not allowed"
        );
        assert_eq!(
            client.poll_link_challenge(&mut req).unwrap_err(),
            t("common.requestFailed")
        );
        handle.join().unwrap();
    }
}
