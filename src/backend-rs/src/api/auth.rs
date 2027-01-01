use super::{ApiError, ApiResult, b64_field, error, json_ok, json_response, str_field};
use crate::database::Row as SqliteRow;
use crate::state::AppState;
use argon2::{
    Algorithm, Argon2, Params, Version,
    password_hash::{PasswordHasher, PasswordVerifier, phc::PasswordHash},
};
use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::Response,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::SocketAddr,
    sync::{
        Condvar, Mutex, OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};
use uuid::Uuid;

/// Approved sessions end only after this many days without any use: every
/// request moves the expiry forward, so a device in use stays signed in
/// (losing the main device's session would mean resetting the account),
/// while abandoned devices still age out and get cleaned up. The login
/// cookie lives as long (400 days is the browser maximum) and is sent again
/// with every `/api/me`.
pub(crate) const SESSION_DAYS: i64 = 400;

/// Expiry of an approved session used right now.
pub(crate) fn session_expiry() -> String {
    iso_after(SESSION_DAYS * 24 * 60 * 60)
}
const DEFAULT_KDF_ITERATIONS: i64 = 600_000;
const MIN_KDF_ITERATIONS: i64 = 100_000;
const MAX_KDF_ITERATIONS: i64 = 5_000_000;
const SESSION_COOKIE: &str = "sessioncookie";
const CONSENT_COOKIE: &str = "cookie_consent";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/prelogin", post(prelogin))
        .route("/api/register", post(register))
        .route("/api/login", post(login))
        .route("/api/login/setup", post(login_setup))
        .route("/api/logout", post(logout))
        .route("/api/cookie_consent", post(cookie_consent))
        .route("/api/auth_cookie", get(auth_cookie).post(auth_cookie))
        .route("/api/me", get(me))
        .route("/api/change_password", post(change_password))
        .merge(super::password_reset::router())
        .merge(super::email_verify::router())
}

fn api_bad_request(message: impl Into<String>) -> Response {
    error(message, StatusCode::BAD_REQUEST)
}

pub(crate) async fn current_user(state: &AppState, headers: &HeaderMap) -> Option<SqliteRow> {
    let token = cookie_value(headers, SESSION_COOKIE)?;
    let token_hash = hash_token(&token);
    let row = crate::database::query(
        "SELECT u.*, s.last_seen AS session_seen, s.kem_ready AS session_kem_ready FROM user_sessions s JOIN users u ON u.id=s.user_id WHERE s.token_hash=? AND s.expires_at>? AND s.approved=1 AND u.banned_at IS NULL",
    )
    .bind(&token_hash)
    .bind(now_iso())
    .fetch_optional(&state.db)
    .await
    .ok()??;
    // The device was used just now (for the device list and to skip push
    // notifications while SereS is open on it).
    let session_seen: Option<String> = row.try_get("session_seen").ok().flatten();
    if session_seen
        .as_deref()
        .is_none_or(|old| seconds_between(old, &now_iso()) >= 20.0)
    {
        // Sessions from before the device list have no user agent yet ("Computer · ?").
        let user_agent = headers
            .get(header::USER_AGENT)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.chars().take(300).collect::<String>());
        // Using the device also keeps its session alive (sliding expiry).
        let _ = crate::database::query(
            "UPDATE user_sessions SET last_seen=?, expires_at=?, user_agent=COALESCE(NULLIF(user_agent,''),?) WHERE token_hash=?",
        )
            .bind(now_iso())
            .bind(session_expiry())
            .bind(user_agent)
            .bind(&token_hash)
            .execute(&state.db)
            .await;
    }
    let last_seen: Option<String> = row.try_get("last_seen").ok().flatten();
    let user_id: String = row.try_get("id").ok()?;
    let now = now_iso();
    if last_seen
        .as_deref()
        .is_none_or(|old| seconds_between(old, &now) >= 20.0)
    {
        let _ = crate::database::query("UPDATE users SET last_seen=? WHERE id=?")
            .bind(now)
            .bind(user_id)
            .execute(&state.db)
            .await;
    }
    Some(row)
}

pub(crate) async fn require_user(state: &AppState, headers: &HeaderMap) -> ApiResult<SqliteRow> {
    current_user(state, headers)
        .await
        .ok_or_else(|| ApiError::new("Not logged in", StatusCode::UNAUTHORIZED))
}

/// Hash of the session cookie of this request: identifies the device.
pub(crate) fn session_hash(headers: &HeaderMap) -> Option<String> {
    cookie_value(headers, SESSION_COOKIE).map(|token| hash_token(&token))
}

pub(crate) fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    headers.get_all(header::COOKIE).iter().find_map(|header| {
        header.to_str().ok()?.split(';').find_map(|part| {
            let (key, value) = part.trim().split_once('=')?;
            (key == name).then(|| value.to_owned())
        })
    })
}

pub(crate) fn hash_token(token: &str) -> String {
    Sha256::digest(token.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

pub(crate) fn now_iso() -> String {
    chrono::Utc::now().format("%Y-%m-%dT%H:%M:%SZ").to_string()
}
pub(crate) fn iso_after(seconds: i64) -> String {
    (chrono::Utc::now() + chrono::Duration::seconds(seconds))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

fn seconds_between(a: &str, b: &str) -> f64 {
    let parse = |s: &str| {
        chrono::DateTime::parse_from_str(
            &format!("{}+00:00", s.trim_end_matches('Z')),
            "%Y-%m-%dT%H:%M:%S%:z",
        )
        .ok()
    };
    match (parse(a), parse(b)) {
        (Some(a), Some(b)) => (b - a).num_milliseconds() as f64 / 1000.0,
        _ => f64::INFINITY,
    }
}

const MAX_CONCURRENT_ARGON2: usize = 4;

struct ArgonSemaphore {
    permits: Mutex<usize>,
    available: Condvar,
}

struct ArgonPermit<'a> {
    sem: &'a ArgonSemaphore,
}

impl ArgonSemaphore {
    const fn new(permits: usize) -> Self {
        Self {
            permits: Mutex::new(permits),
            available: Condvar::new(),
        }
    }

    fn acquire(&self) -> ArgonPermit<'_> {
        let mut count = self
            .permits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        while *count == 0 {
            count = self
                .available
                .wait(count)
                .unwrap_or_else(|poisoned| poisoned.into_inner());
        }
        *count -= 1;
        ArgonPermit { sem: self }
    }
}

impl Drop for ArgonPermit<'_> {
    fn drop(&mut self) {
        let mut count = self
            .sem
            .permits
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *count += 1;
        self.sem.available.notify_one();
    }
}

static ARGON_SEMAPHORE: ArgonSemaphore = ArgonSemaphore::new(MAX_CONCURRENT_ARGON2);

fn password_hasher() -> Argon2<'static> {
    let params = Params::new(65_536, 4, 4, None).expect("valid Argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

/// Runs CPU-heavy work (Argon2) without stalling the async worker it is called
/// from: other requests on that worker move to another thread meanwhile.
fn cpu_bound<T>(work: impl FnOnce() -> T) -> T {
    match tokio::runtime::Handle::try_current() {
        Ok(handle) if handle.runtime_flavor() == tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(work)
        }
        _ => work(),
    }
}

fn hash_password_now(password: &str) -> ApiResult<String> {
    password_hasher()
        .hash_password(password.as_bytes())
        .map(|h| h.to_string())
        .map_err(|_| {
            ApiError::new(
                "Could not hash credential",
                StatusCode::INTERNAL_SERVER_ERROR,
            )
        })
}

pub(crate) fn hash_password(password: &str) -> ApiResult<String> {
    cpu_bound(|| {
        let _permit = ARGON_SEMAPHORE.acquire();
        hash_password_now(password)
    })
}

/// Hashes several credentials using a globally bounded worker pool, returning
/// results in input order.
pub(crate) fn hash_passwords(passwords: &[&str]) -> Vec<ApiResult<String>> {
    if passwords.is_empty() {
        return Vec::new();
    }
    cpu_bound(|| {
        let next = AtomicUsize::new(0);
        let results: Vec<Mutex<Option<ApiResult<String>>>> =
            (0..passwords.len()).map(|_| Mutex::new(None)).collect();
        let workers = passwords.len().min(MAX_CONCURRENT_ARGON2);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    loop {
                        let idx = next.fetch_add(1, Ordering::Relaxed);
                        if idx >= passwords.len() {
                            break;
                        }
                        let hashed = {
                            let _permit = ARGON_SEMAPHORE.acquire();
                            hash_password_now(passwords[idx])
                        };
                        let mut slot = results[idx]
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        *slot = Some(hashed);
                    }
                });
            }
        });
        results
            .into_iter()
            .map(|slot| {
                slot.into_inner().ok().flatten().unwrap_or_else(|| {
                    Err(ApiError::new(
                        "Could not hash credential",
                        StatusCode::INTERNAL_SERVER_ERROR,
                    ))
                })
            })
            .collect()
    })
}

pub(crate) fn verify_password(stored: Option<&str>, candidate: &str) -> bool {
    static DUMMY: OnceLock<String> = OnceLock::new();
    let hash = stored.unwrap_or_else(|| {
        DUMMY.get_or_init(|| hash_password("constant-time-invalid-user-check").unwrap_or_default())
    });
    let valid = PasswordHash::new(hash).ok().is_some_and(|parsed| {
        cpu_bound(|| {
            let _permit = ARGON_SEMAPHORE.acquire();
            password_hasher()
                .verify_password(candidate.as_bytes(), &parsed)
                .is_ok()
        })
    });
    stored.is_some() && valid
}

pub(crate) fn username_valid(value: &str) -> bool {
    (3..=20).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

pub(crate) fn parse_email_address(value: &str) -> Option<lettre::Address> {
    if value.is_empty()
        || value.len() > 254
        || value.chars().any(|c| {
            c.is_whitespace() || c.is_control() || matches!(c, '<' | '>' | ',' | '"' | '\'' | '\\')
        })
    {
        return None;
    }
    let (_, domain) = value.split_once('@')?;
    if !domain.contains('.') || domain.starts_with('.') || domain.ends_with('.') {
        return None;
    }
    value.parse::<lettre::Address>().ok()
}

pub(crate) fn email_valid(value: &str) -> bool {
    parse_email_address(value).is_some()
}

fn user_display(row: &SqliteRow) -> String {
    row.try_get::<Option<String>, _>("display_name")
        .ok()
        .flatten()
        .filter(|s| !s.is_empty())
        .or_else(|| row.try_get("username").ok())
        .unwrap_or_default()
}

fn public_user(row: &SqliteRow) -> Value {
    json!({ "id": row.try_get::<String,_>("id").unwrap_or_default(),
        "username": row.try_get::<String,_>("username").unwrap_or_default(),
        "display_name": user_display(row) })
}

fn own_user(row: &SqliteRow) -> Value {
    let mut user = public_user(row).as_object().cloned().unwrap_or_default();
    for column in [
        "email",
        "pub_ecdh",
        "pub_sign",
        "enc_private",
        "pub_kem",
        "kem_sig",
    ] {
        user.insert(
            column.into(),
            row.try_get::<Option<String>, _>(column)
                .ok()
                .flatten()
                .map(Value::String)
                .unwrap_or(Value::Null),
        );
    }
    user.insert(
        "status".into(),
        row.try_get::<Option<String>, _>("status_text")
            .ok()
            .flatten()
            .map(Value::String)
            .unwrap_or(Value::Null),
    );
    user.insert(
        "kem_ready".into(),
        Value::Bool(row.try_get::<i64, _>("session_kem_ready").unwrap_or(0) != 0),
    );
    user.insert(
        "show_last_seen".into(),
        Value::Bool(row.try_get::<i64, _>("show_last_seen").unwrap_or(1) != 0),
    );
    user.insert(
        "friend_requests_from".into(),
        Value::String(
            super::social::friend_requests_name(
                row.try_get::<i64, _>("friend_requests_from").unwrap_or(0),
            )
            .into(),
        ),
    );
    Value::Object(user)
}

pub(crate) fn validate_kdf(body: &Value) -> ApiResult<(String, i64)> {
    let salt = b64_field(body, "kdf_salt", 64)?.to_owned();
    let iterations = body
        .get("kdf_iterations")
        .and_then(Value::as_i64)
        .filter(|i| (MIN_KDF_ITERATIONS..=MAX_KDF_ITERATIONS).contains(i))
        .ok_or_else(|| ApiError::new("Invalid kdf_iterations", StatusCode::BAD_REQUEST))?;
    Ok((salt, iterations))
}

pub(crate) fn validate_keys(body: &Value) -> ApiResult<(String, String, String)> {
    let keys = body
        .get("keys")
        .filter(|v| v.is_object())
        .ok_or_else(|| ApiError::new("Missing encryption keys", StatusCode::BAD_REQUEST))?;
    Ok((
        b64_field(keys, "pub_ecdh", 512)?.to_owned(),
        b64_field(keys, "pub_sign", 512)?.to_owned(),
        str_field(keys, "enc_private", 8192)?.to_owned(),
    ))
}

fn login_cookie(response: &mut Response, token: &str, headers: &HeaderMap, persistent: bool) {
    let secure = super::is_https(headers);
    let mut cookie = format!("{SESSION_COOKIE}={token}; HttpOnly; SameSite=Strict; Path=/");
    if persistent {
        cookie.push_str(&format!("; Max-Age={}", SESSION_DAYS * 24 * 3600));
    }
    if secure {
        cookie.push_str("; Secure");
    }
    if let Ok(value) = HeaderValue::from_str(&cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
    let clear_username = if secure {
        "username=; Max-Age=0; Path=/; Secure"
    } else {
        "username=; Max-Age=0; Path=/"
    };
    if let Ok(value) = HeaderValue::from_str(clear_username) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn consent_cookie(response: &mut Response, accepted: bool, headers: &HeaderMap) {
    let value = if accepted { "accepted" } else { "denied" };
    let mut raw = format!(
        "{CONSENT_COOKIE}={value}; Max-Age={}; SameSite=Lax; Path=/",
        365 * 24 * 3600
    );
    if super::is_https(headers) {
        raw.push_str("; Secure");
    }
    if let Ok(cookie) = HeaderValue::from_str(&raw) {
        response.headers_mut().append(header::SET_COOKIE, cookie);
    }
}

pub(crate) async fn prelogin_hmac(state: &AppState, identifier: &str) -> ApiResult<[u8; 32]> {
    let secret =
        crate::database::query_scalar::<String>("SELECT value FROM meta WHERE key='server_secret'")
            .fetch_one(&state.db)
            .await
            .map_err(|_| {
                ApiError::new("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR)
            })?;
    let mut mac = <hmac::Hmac<sha2::Sha256> as hmac::KeyInit>::new_from_slice(secret.as_bytes())
        .map_err(|_| ApiError::new("Internal error", StatusCode::INTERNAL_SERVER_ERROR))?;
    hmac::Mac::update(&mut mac, identifier.to_lowercase().as_bytes());
    let digest = hmac::Mac::finalize(mac).into_bytes();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

pub(crate) async fn fake_salt(state: &AppState, identifier: &str) -> ApiResult<String> {
    let digest = prelogin_hmac(state, identifier).await?;
    Ok(STANDARD.encode(&digest[..16]))
}

async fn prelogin(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let name = match str_field(&body, "nameomail", 254) {
        Ok(v) => v.trim(),
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    if state.rate_limited(
        format!("prelogin:{}", super::client_ip(&headers, peer)),
        60,
        60,
    ) {
        return error(
            "Too many attempts, please wait a minute",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let user = crate::database::query(
        "SELECT * FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE LIMIT 1",
    )
    .bind(name)
    .bind(name)
    .fetch_optional(&state.db)
    .await;
    let user = match user {
        Ok(u) => u,
        Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
    };
    let Some(user) = user else {
        return match prelogin_hmac(&state, name).await {
            Ok(digest) => {
                // Derive the salt and the "legacy" flag deterministically from the
                // server secret, so an unknown account is indistinguishable from a
                // real one: a "legacy":true response no longer proves an account
                // exists (previously the unknown path always returned "legacy":false).
                let salt = STANDARD.encode(&digest[..16]);
                let legacy = digest[16] & 1 == 1;
                json_ok(
                    json!({"kdf_salt":salt,"kdf_iterations":DEFAULT_KDF_ITERATIONS,"legacy":legacy}),
                )
            }
            Err(e) => axum::response::IntoResponse::into_response(e),
        };
    };
    let legacy = user.try_get::<i64, _>("auth_version").unwrap_or(0) == 0;
    let existing = user.try_get::<Option<String>, _>("kdf_salt").ok().flatten();
    let user_id: String = user.try_get("id").unwrap_or_default();
    if legacy && existing.is_none() {
        let salt = STANDARD.encode(rand::random::<[u8; 16]>());
        let _ = crate::database::query("UPDATE users SET kdf_salt=?,kdf_iterations=? WHERE id=?")
            .bind(&salt)
            .bind(DEFAULT_KDF_ITERATIONS)
            .bind(&user_id)
            .execute(&state.db)
            .await;
        return json_ok(
            json!({"kdf_salt":salt,"kdf_iterations":DEFAULT_KDF_ITERATIONS,"legacy":true}),
        );
    }
    json_ok(
        json!({"kdf_salt":existing,"kdf_iterations":user.try_get::<Option<i64>,_>("kdf_iterations").ok().flatten().unwrap_or(DEFAULT_KDF_ITERATIONS),"legacy":legacy}),
    )
}

async fn register(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let username = match str_field(&body, "username", 64) {
        Ok(v) => v.trim(),
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let email = match str_field(&body, "email", 254) {
        Ok(v) => v.trim(),
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let auth_hash = match b64_field(&body, "auth_hash", 128) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let (kdf_salt, kdf_iterations) = match validate_kdf(&body) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let (pub_ecdh, pub_sign, enc_private) = match validate_keys(&body) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    if state.rate_limited(
        format!("register:{}", super::client_ip(&headers, peer)),
        10,
        3600,
    ) {
        return error(
            "Too many registrations, please try again later",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    if !username_valid(username) {
        return api_bad_request("Username must be 3-20 characters: letters, numbers, '_' or '-'");
    }
    if !email_valid(email) {
        return api_bad_request("Email is invalid");
    }
    let duplicate = crate::database::query(
        "SELECT 1 FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",
    )
    .bind(username)
    .bind(email)
    .fetch_optional(&state.db)
    .await;
    match duplicate {
        Ok(Some(_)) => return api_bad_request("Username already taken or email already in use"),
        Ok(None) => {}
        Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
    }
    // The e-mail address must be confirmed with the mailed code (when the
    // server can send e-mail). Checked before the slow password hashing.
    let email_verified = super::email_verify::verification_required();
    if email_verified {
        let check = super::email_verify::check_code(
            &state,
            email,
            body.get("email_code").and_then(Value::as_str),
        )
        .await;
        if let Some(response) = super::email_verify::code_response(check) {
            return response;
        }
    }
    // Backup codes may come with the registration, so the account, its codes and
    // the first session are created in one round trip.
    let codes = match body.get("recovery_codes") {
        None | Some(Value::Null) => Vec::new(),
        Some(codes) => match super::auth_extra::validate_recovery_codes(Some(codes)) {
            Ok(v) => v,
            Err(e) => return axum::response::IntoResponse::into_response(e),
        },
    };
    // The password and all codes are hashed at the same time.
    let mut inputs = vec![auth_hash];
    inputs.extend(codes.iter().map(|(_, _, hash, _)| hash.as_str()));
    let mut hashes = Vec::with_capacity(inputs.len());
    for hashed in hash_passwords(&inputs) {
        match hashed {
            Ok(v) => hashes.push(v),
            Err(e) => return axum::response::IntoResponse::into_response(e),
        }
    }
    let mut hashes = hashes.into_iter();
    let hashed = hashes.next().unwrap_or_default();
    let user_id = Uuid::new_v4().to_string();
    let created = now_iso();
    let mut tx = match state.db.begin_write().await {
        Ok(v) => v,
        Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
    };
    let result=crate::database::query("INSERT INTO users(id,email,username,passwd,auth_version,kdf_salt,kdf_iterations,pub_ecdh,pub_sign,enc_private,created_at,email_verified_at) VALUES(?,?,?,?,1,?,?,?,?,?,?,?)")
        .bind(&user_id).bind(email).bind(username).bind(hashed).bind(kdf_salt).bind(kdf_iterations).bind(pub_ecdh).bind(pub_sign).bind(enc_private).bind(&created).bind(email_verified.then(|| created.clone())).execute(&mut *tx).await;
    match result {
        Ok(_) => {}
        Err(sqlx::Error::Database(e))
            if e.is_unique_violation()
                || matches!(
                    e.message(),
                    "Email already in use" | "Username already in use"
                ) =>
        {
            return api_bad_request("Username already taken or email already in use");
        }
        Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
    }
    if email_verified && super::email_verify::consume(&mut *tx, email).await.is_err() {
        return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR);
    }
    let codes_saved = !codes.is_empty();
    for ((slot, salt, _, enc), code_hash) in codes.into_iter().zip(hashes) {
        if crate::database::query("INSERT INTO recovery_codes(user_id,slot,kdf_salt,auth_hash,enc_private,created_at) VALUES(?,?,?,?,?,?)")
            .bind(&user_id).bind(slot).bind(salt).bind(code_hash).bind(enc).bind(&created)
            .execute(&mut *tx).await.is_err()
        {
            return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
    if tx.commit().await.is_err() {
        return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR);
    }
    // A new account has no second factor yet, so its session can start now.
    session_response(
        &state,
        &user_id,
        &headers,
        json!({"message":"User created successfully!","recovery_codes_saved":codes_saved}),
    )
    .await
}

async fn login(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let name = match str_field(&body, "nameomail", 254) {
        Ok(v) => v.trim(),
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let auth_hash = match b64_field(&body, "auth_hash", 128) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    // Per account the tight limit counts per address, so a stranger guessing
    // can't lock the owner out; a looser limit per account catches attempts
    // spread over many addresses.
    let ip = super::client_ip(&headers, peer);
    let account = name.to_lowercase();
    if state.rate_limited(format!("login-ip:{ip}"), 60, 60)
        || state.rate_limited(format!("login-account:{account}:{ip}"), 10, 300)
        || state.rate_limited(format!("login-account:{account}"), 100, 3600)
    {
        return error(
            "Too many login attempts, please wait a few minutes",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let user = crate::database::query(
        "SELECT * FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE LIMIT 1",
    )
    .bind(name)
    .bind(name)
    .fetch_optional(&state.db)
    .await;
    let user = match user {
        Ok(Some(u)) => u,
        Ok(None) => {
            let _ = verify_password(None, auth_hash);
            return api_bad_request("Login not succesfull");
        }
        Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
    };
    let id: String = user.try_get("id").unwrap_or_default();
    let is_legacy = user.try_get::<i64, _>("auth_version").unwrap_or(0) == 0;
    let pending_upgrade = if is_legacy {
        let legacy = body.get("passwd").and_then(Value::as_str);
        let pass = user.try_get::<Option<String>, _>("passwd").ok().flatten();
        if !legacy.is_some_and(|v| verify_password(pass.as_deref(), v)) {
            return api_bad_request("Login not succesfull");
        }
        let (ecdh, sign, enc) = match validate_keys(&body) {
            Ok(v) => v,
            Err(e) => return axum::response::IntoResponse::into_response(e),
        };
        if user
            .try_get::<Option<String>, _>("kdf_salt")
            .ok()
            .flatten()
            .is_none()
        {
            return api_bad_request("Please retry the login");
        }
        let hashed = match hash_password(auth_hash) {
            Ok(v) => v,
            Err(e) => return axum::response::IntoResponse::into_response(e),
        };
        Some((hashed, ecdh, sign, enc))
    } else {
        let pass = user.try_get::<Option<String>, _>("passwd").ok().flatten();
        if !verify_password(pass.as_deref(), auth_hash) {
            return api_bad_request("Login not succesfull");
        }
        None
    };
    // Account an administrator created with a temporary password: no session
    // yet, the owner first chooses their own password (POST /api/login/setup).
    if pending_upgrade.is_none()
        && let Some(until) = user
            .try_get::<Option<String>, _>("password_setup_until")
            .ok()
            .flatten()
    {
        return setup_required(&state, &user, &id, &until).await;
    }
    let totp = user
        .try_get::<Option<String>, _>("totp_secret")
        .ok()
        .flatten()
        .is_some();
    let passkeys =
        match crate::database::query_scalar::<i64>("SELECT COUNT(*) FROM passkeys WHERE user_id=?")
            .bind(&id)
            .fetch_one(&state.db)
            .await
        {
            Ok(count) => count > 0,
            Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
        };
    if totp || passkeys {
        let token = Uuid::new_v4().simple().to_string() + &Uuid::new_v4().simple().to_string();
        let token_hash = hash_token(&token);
        let nonce = Uuid::new_v4().simple().to_string();
        let challenge = if let Some((hashed, ecdh, sign, enc)) = pending_upgrade {
            json!({
                "nonce": nonce,
                "upgrade": {
                    "passwd": hashed,
                    "pub_ecdh": ecdh,
                    "pub_sign": sign,
                    "enc_private": enc
                }
            })
            .to_string()
        } else {
            nonce
        };
        let now = now_iso();
        let mut tx = match state.db.begin().await {
            Ok(v) => v,
            Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
        };
        if crate::database::query("DELETE FROM twofa_challenges WHERE expires_at<?")
            .bind(&now)
            .execute(&mut *tx)
            .await
            .is_err()
            || crate::database::query("INSERT INTO twofa_challenges(token_hash,user_id,purpose,challenge,attempts,expires_at) VALUES(?,?,'login',?,0,?)")
                .bind(token_hash)
                .bind(&id)
                .bind(challenge)
                .bind(iso_after(300))
                .execute(&mut *tx)
                .await
                .is_err()
            || tx.commit().await.is_err()
        {
            return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR);
        }
        let mut methods = Vec::new();
        if passkeys {
            methods.push("passkey");
        }
        if totp {
            methods.push("totp");
        }
        return json_ok(json!({
            "two_factor": {
                "token": token,
                "methods": methods,
                "backup_codes": has_backup_codes(&state, &id).await
            }
        }));
    }
    if let Some((hashed, ecdh, sign, enc)) = pending_upgrade {
        match crate::database::query(
            "UPDATE users SET passwd=?,auth_version=1,pub_ecdh=?,pub_sign=?,enc_private=?,pub_kem=NULL,kem_sig=NULL WHERE id=? AND auth_version=0",
        )
        .bind(hashed)
        .bind(ecdh)
        .bind(sign)
        .bind(enc)
        .bind(&id)
        .execute(&state.db)
        .await
        {
            Ok(r) if r.rows_affected() == 1 => {}
            Ok(_) => return api_bad_request("Please retry the login"),
            Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
    login_response(&state, &id, &headers).await
}

/// Minutes the owner has to choose a password after signing in with the
/// temporary one.
const SETUP_SECONDS: i64 = 15 * 60;

fn still_valid(until: &str) -> bool {
    chrono::DateTime::parse_from_rfc3339(until)
        .is_ok_and(|t| t.with_timezone(&chrono::Utc) > chrono::Utc::now())
}

async fn setup_required(state: &AppState, user: &SqliteRow, id: &str, until: &str) -> Response {
    if !still_valid(until) {
        return api_bad_request("Login not succesfull");
    }
    if user
        .try_get::<Option<String>, _>("banned_at")
        .ok()
        .flatten()
        .is_some()
    {
        return error("This account has been suspended", StatusCode::FORBIDDEN);
    }
    let token = Uuid::new_v4().simple().to_string() + &Uuid::new_v4().simple().to_string();
    let now = now_iso();
    let mut tx = match state.db.begin().await {
        Ok(v) => v,
        Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
    };
    if crate::database::query("DELETE FROM twofa_challenges WHERE expires_at<? OR (user_id=? AND purpose='setup')")
        .bind(&now)
        .bind(id)
        .execute(&mut *tx)
        .await
        .is_err()
        || crate::database::query("INSERT INTO twofa_challenges(token_hash,user_id,purpose,challenge,attempts,expires_at) VALUES(?,?,'setup',NULL,0,?)")
            .bind(hash_token(&token))
            .bind(id)
            .bind(iso_after(SETUP_SECONDS))
            .execute(&mut *tx)
            .await
            .is_err()
        || tx.commit().await.is_err()
    {
        return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR);
    }
    // 403 with a message, so apps that don't know this step show the reason.
    json_response(
        StatusCode::FORBIDDEN,
        json!({
            "success": false,
            "code": "password_setup",
            "message": "Please choose your own password first. Sign in once on the website to do this.",
            "setup_token": token,
        }),
    )
}

/// First sign-in of an account an administrator created: the owner's own
/// password (only its hash, like at registration) and the keys made from it
/// replace the temporary password. Starts the session.
async fn login_setup(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let token = match str_field(&body, "token", 128) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let auth_hash = match b64_field(&body, "auth_hash", 128) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let (kdf_salt, kdf_iterations) = match validate_kdf(&body) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let (pub_ecdh, pub_sign, enc_private) = match validate_keys(&body) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    if state.rate_limited(
        format!("login-setup:{}", super::client_ip(&headers, peer)),
        20,
        600,
    ) {
        return error(
            "Too many attempts, please wait a few minutes",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let hashed = match hash_password(auth_hash) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let expired = || {
        error(
            "This step has expired, please sign in again",
            StatusCode::UNAUTHORIZED,
        )
    };
    let now = now_iso();
    let mut tx = match state.db.begin_write().await {
        Ok(v) => v,
        Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
    };
    // One use only.
    let user_id = match crate::database::query_scalar::<String>(
        "DELETE FROM twofa_challenges WHERE token_hash=? AND purpose='setup' AND expires_at>? RETURNING user_id",
    )
    .bind(hash_token(token))
    .bind(&now)
    .fetch_optional(&mut *tx)
    .await
    {
        Ok(Some(id)) => id,
        Ok(None) => return expired(),
        Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
    };
    let updated = crate::database::query(
        "UPDATE users SET passwd=?1,auth_version=1,kdf_salt=?2,kdf_iterations=?3,pub_ecdh=?4,pub_sign=?5,enc_private=?6,pub_kem=NULL,kem_sig=NULL,password_setup_until=NULL
         WHERE id=?7 AND password_setup_until IS NOT NULL AND password_setup_until>?8 AND banned_at IS NULL",
    )
    .bind(hashed)
    .bind(kdf_salt)
    .bind(kdf_iterations)
    .bind(pub_ecdh)
    .bind(pub_sign)
    .bind(enc_private)
    .bind(&user_id)
    .bind(&now)
    .execute(&mut *tx)
    .await;
    match updated {
        Ok(r) if r.rows_affected() == 1 => {}
        Ok(_) => {
            let _ = tx.rollback().await;
            return expired();
        }
        Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
    }
    if tx.commit().await.is_err() {
        return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR);
    }
    session_response(
        &state,
        &user_id,
        &headers,
        json!({"message":"Password set"}),
    )
    .await
}

/// The password check value the web app derives from a password (see
/// deriveAccountKeys in crypto.ts): PBKDF2-SHA256, then HKDF "seres-auth-v1".
/// Only used for accounts an administrator creates with a temporary password.
pub(crate) fn client_auth_hash(password: &str, salt_b64: &str, iterations: u32) -> Option<String> {
    let salt = STANDARD.decode(salt_b64).ok()?;
    let iterations = std::num::NonZeroU32::new(iterations)?;
    let mut master = [0u8; 32];
    cpu_bound(|| {
        let _permit = ARGON_SEMAPHORE.acquire();
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            iterations,
            &salt,
            password.as_bytes(),
            &mut master,
        );
    });
    struct Len32;
    impl ring::hkdf::KeyType for Len32 {
        fn len(&self) -> usize {
            32
        }
    }
    let prk = ring::hkdf::Salt::new(ring::hkdf::HKDF_SHA256, &[]).extract(&master);
    let mut out = [0u8; 32];
    prk.expand(&[b"seres-auth-v1"], Len32)
        .ok()?
        .fill(&mut out)
        .ok()?;
    Some(STANDARD.encode(out))
}

/// New random KDF salt and the default number of iterations.
pub(crate) fn new_kdf_salt() -> (String, i64) {
    (
        STANDARD.encode(rand::random::<[u8; 16]>()),
        DEFAULT_KDF_ITERATIONS,
    )
}

async fn has_backup_codes(state: &AppState, user_id: &str) -> bool {
    crate::database::query("SELECT 1 FROM recovery_codes WHERE user_id=? AND used_at IS NULL")
        .bind(user_id)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .is_some()
}

pub(crate) async fn login_response(
    state: &AppState,
    user_id: &str,
    headers: &HeaderMap,
) -> Response {
    session_response(
        state,
        user_id,
        headers,
        json!({"message":"Login succesfull!"}),
    )
    .await
}

/// Starts a session for `user_id`; `extra` fields are merged into the reply.
/// While any device is logged in, the new one waits until the main device
/// allows it (see devices.rs).
async fn session_response(
    state: &AppState,
    user_id: &str,
    headers: &HeaderMap,
    extra: Value,
) -> Response {
    create_session(state, user_id, headers, extra, false).await
}

/// Like `session_response`; `trusted` skips the approval (a device the main
/// device linked itself).
pub(crate) async fn create_session(
    state: &AppState,
    user_id: &str,
    headers: &HeaderMap,
    extra: Value,
    trusted: bool,
) -> Response {
    let user = match crate::database::query("SELECT * FROM users WHERE id=?")
        .bind(user_id)
        .fetch_optional(&state.db)
        .await
    {
        Ok(Some(v)) => v,
        _ => return error("Account not found", StatusCode::INTERNAL_SERVER_ERROR),
    };
    // An administrator suspended this account (admin panel).
    if user
        .try_get::<Option<String>, _>("banned_at")
        .ok()
        .flatten()
        .is_some()
    {
        return error("This account has been suspended", StatusCode::FORBIDDEN);
    }
    let token = format!("{}.{}", Uuid::new_v4().simple(), Uuid::new_v4().simple());
    let created = now_iso();
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.chars().take(300).collect::<String>());
    let main = if trusted {
        None
    } else {
        match super::devices::main_for_new_login(&state.db, user_id).await {
            Ok(main) => main,
            Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
        }
    };
    let approved = main.is_none();
    let expires = if approved {
        session_expiry()
    } else {
        iso_after(super::devices::PENDING_SECONDS)
    };
    if crate::database::query(
        "INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,last_seen,user_agent,approved) VALUES(?,?,?,?,?,?,?)",
    )
    .bind(hash_token(&token))
    .bind(user_id)
    .bind(expires)
    .bind(&created)
    .bind(&created)
    .bind(&user_agent)
    .bind(i64::from(approved))
    .execute(&state.db)
    .await
    .is_err()
    {
        return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR);
    }
    if approved {
        super::devices::adopt_main_if_alone(&state.db, user_id).await;
    } else if let Some(main) = main {
        super::push::login_waiting(state.db.clone(), user_id.to_owned(), main, user_agent);
    }
    let mut reply = if approved {
        json!({
            "success": true,
            "user": own_user(&user),
            "enc_private": user.try_get::<Option<String>, _>("enc_private").ok().flatten(),
        })
    } else {
        json!({
            "success": true,
            "approval_required": true,
        })
    };
    if let (Some(reply), Value::Object(extra)) = (reply.as_object_mut(), extra) {
        reply.extend(extra);
    }
    let mut response = json_response(StatusCode::OK, reply);
    // The login cookie is strictly necessary and always kept for the session's
    // lifetime: a browser-session cookie would vanish with the browser while
    // the session stays the main device on the server, locking the user out.
    login_cookie(&mut response, &token, headers, true);
    response
}

async fn logout(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if let Some(token) = cookie_value(&headers, SESSION_COOKIE) {
        let token_hash = hash_token(&token);
        let now = now_iso();
        let mut tx = match state.db.begin_write().await {
            Ok(v) => v,
            Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
        };
        let active_user = crate::database::query_scalar::<String>(
            "SELECT user_id FROM user_sessions WHERE token_hash=? AND expires_at>? AND approved=1",
        )
        .bind(&token_hash)
        .bind(&now)
        .fetch_optional(&mut *tx)
        .await;
        match active_user {
            Ok(Some(user_id)) => {
                let main = crate::database::query_scalar::<Option<String>>(
                    "SELECT main_session FROM users WHERE id=?",
                )
                .bind(&user_id)
                .fetch_optional(&mut *tx)
                .await
                .ok()
                .flatten()
                .flatten();
                if main.as_deref() == Some(token_hash.as_str()) {
                    let has_other_approved = crate::database::query(
                        "SELECT 1 FROM user_sessions WHERE user_id=? AND token_hash!=? AND approved=1 AND expires_at>? LIMIT 1",
                    )
                    .bind(&user_id)
                    .bind(&token_hash)
                    .bind(&now)
                    .fetch_optional(&mut *tx)
                    .await;
                    match has_other_approved {
                        Ok(Some(_)) => {
                            let _ = tx.rollback().await;
                            return error(
                                "Choose another main device before logging out",
                                StatusCode::CONFLICT,
                            );
                        }
                        Ok(None) => {}
                        Err(_) => {
                            return error(
                                "Database unavailable",
                                StatusCode::INTERNAL_SERVER_ERROR,
                            );
                        }
                    }
                    let _ = crate::database::query(
                        "UPDATE users SET main_session=NULL WHERE id=? AND main_session=?",
                    )
                    .bind(&user_id)
                    .bind(&token_hash)
                    .execute(&mut *tx)
                    .await;
                }
            }
            Ok(None) => {}
            Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
        }
        if crate::database::query("DELETE FROM user_sessions WHERE token_hash=?")
            .bind(&token_hash)
            .execute(&mut *tx)
            .await
            .is_err()
            || tx.commit().await.is_err()
        {
            return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
    let mut response = json_response(
        StatusCode::OK,
        json!({"message":"Logout succesfull!","success":true}),
    );
    clear_login_cookies(&mut response, &headers);
    response
}

/// Removes the login cookies from the browser (logout, deleted account).
pub(crate) fn clear_login_cookies(response: &mut Response, headers: &HeaderMap) {
    let secure_suffix = if super::is_https(headers) {
        "; Secure"
    } else {
        ""
    };
    for name in [SESSION_COOKIE, "username"] {
        if let Ok(value) =
            HeaderValue::from_str(&format!("{name}=; Max-Age=0; Path=/{secure_suffix}"))
        {
            response.headers_mut().append(header::SET_COOKIE, value);
        }
    }
}

async fn cookie_consent(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let accepted = body
        .get("accepted")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let mut response = json_response(StatusCode::OK, json!({"success":true,"accepted":accepted}));
    consent_cookie(&mut response, accepted, &headers);
    if let (Some(token), Some(_)) = (
        cookie_value(&headers, SESSION_COOKIE),
        current_user(&state, &headers).await,
    ) {
        login_cookie(&mut response, &token, &headers, true);
    }
    response
}

async fn auth_cookie(State(state): State<AppState>, headers: HeaderMap) -> Response {
    if current_user(&state, &headers).await.is_none() {
        return api_bad_request("Cookie invalid");
    }
    json_response(
        StatusCode::OK,
        json!({"message":"Cookie valid","success":true}),
    )
}

pub(crate) async fn me(State(state): State<AppState>, headers: HeaderMap) -> Response {
    match require_user(&state, &headers).await {
        Ok(user) => {
            let mut response = json_ok(json!({"user":own_user(&user)}));
            // Renew the cookie so the browser and the apps never drop it.
            if let Some(token) = cookie_value(&headers, SESSION_COOKIE) {
                login_cookie(&mut response, &token, &headers, true);
            }
            response
        }
        Err(e) => axum::response::IntoResponse::into_response(e),
    }
}

async fn change_password(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let user = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let old_hash = match b64_field(&body, "old_auth_hash", 128) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let new_hash = match b64_field(&body, "auth_hash", 128) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let (salt, iterations) = match validate_kdf(&body) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let enc = match str_field(&body, "enc_private", 8192) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let user_id: String = user.try_get("id").unwrap_or_default();
    let current_hash = hash_token(&cookie_value(&headers, SESSION_COOKIE).unwrap_or_default());
    if let Some(main) = super::devices::main_session(&state.db, &user_id).await
        && main != current_hash
    {
        return error(
            "Only your main device can change your password",
            StatusCode::FORBIDDEN,
        );
    }
    if state.rate_limited(format!("change-password:{user_id}"), 5, 300) {
        return error(
            "Too many attempts, please wait a few minutes",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let stored = user.try_get::<Option<String>, _>("passwd").ok().flatten();
    if !verify_password(stored.as_deref(), old_hash) {
        return api_bad_request("Current password is wrong");
    }
    let hashed = match hash_password(new_hash) {
        Ok(v) => v,
        Err(e) => return axum::response::IntoResponse::into_response(e),
    };
    let mut tx = match state.db.begin_write().await {
        Ok(v) => v,
        Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
    };
    let active_main = crate::database::query_scalar::<String>(
        "SELECT u.main_session FROM users u JOIN user_sessions s ON s.token_hash=u.main_session
         WHERE u.id=? AND s.expires_at>? AND s.approved=1",
    )
    .bind(&user_id)
    .bind(now_iso())
    .fetch_optional(&mut *tx)
    .await;
    match active_main {
        Ok(Some(main)) if main != current_hash => {
            let _ = tx.rollback().await;
            return error(
                "Only your main device can change your password",
                StatusCode::FORBIDDEN,
            );
        }
        Ok(_) => {}
        Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
    }
    if crate::database::query("UPDATE users SET passwd=?,kdf_salt=?,kdf_iterations=?,enc_private=? WHERE id=?")
        .bind(hashed)
        .bind(salt)
        .bind(iterations)
        .bind(enc)
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .is_err()
        // Only the main device gets here (checked above): it logs out the others.
        || crate::database::query("DELETE FROM user_sessions WHERE user_id=? AND token_hash!=?")
            .bind(&user_id)
            .bind(current_hash)
            .execute(&mut *tx)
            .await
            .is_err()
        // Device links approved before the change can't be collected any more.
        || crate::database::query("DELETE FROM device_links WHERE user_id=?")
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .is_err()
        || crate::database::query("DELETE FROM password_resets WHERE user_id=?")
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .is_err()
        || crate::database::query("DELETE FROM twofa_challenges WHERE user_id=?")
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .is_err()
        || tx.commit().await.is_err()
    {
        return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR);
    }
    json_response(
        StatusCode::OK,
        json!({"message":"Password changed","success":true}),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    async fn test_state() -> (AppState, std::path::PathBuf) {
        let path = std::env::temp_dir().join(format!("seres-auth-test-{}.db", Uuid::new_v4()));
        let pool = crate::db::connect(&path).await.unwrap();
        (AppState::new(pool), path)
    }

    async fn response_json(response: Response) -> Value {
        let body = axum::body::to_bytes(response.into_body(), 16_384)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[tokio::test]
    async fn register_needs_the_mailed_email_code() {
        use super::super::email_verify::tests::{REQUIRED, sent_code};
        REQUIRED.with(|v| v.set(true));
        let (state, path) = test_state().await;
        let peer = ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4000)));
        let email = format!("{}@Example.com", Uuid::new_v4().simple());
        let body = |code: Option<&str>| {
            json!({
                "username": "codeuser", "email": email, "auth_hash": "aGFzaA==",
                "kdf_salt": "c2FsdHNhbHRzYWx0c2FsdA==", "kdf_iterations": 600000,
                "keys": {"pub_ecdh": "ZWNkaA==", "pub_sign": "c2lnbg==", "enc_private": "secret"},
                "email_code": code,
            })
        };
        let register_with = |code: Option<String>| {
            let state = state.clone();
            let body = body(code.as_deref());
            async move {
                response_json(register(State(state), peer, HeaderMap::new(), Json(body)).await)
                    .await
            }
        };

        // No code asked for yet, or none sent along: no account.
        let res = register_with(None).await;
        assert_eq!(res["email_code_required"], true);
        let res = register_with(Some("ABCDEFGHJK".into())).await;
        assert_eq!(res["email_code_invalid"], true);

        let asked = super::super::email_verify::tests::request_for_test(&state, &email).await;
        assert_eq!(asked["required"], true);
        let code = sent_code(&email).unwrap();
        assert_eq!(code.len(), 10);

        // A wrong code counts as an attempt; the right one (any case, with a dash) works.
        let res = register_with(Some("ZZZZZZZZZZ".into())).await;
        assert_eq!(res["email_code_invalid"], true);
        let typed = format!("{}-{}", &code[..5], &code[5..]).to_lowercase();
        let res = register_with(Some(typed.clone())).await;
        assert_eq!(res["success"], true, "{res}");
        let verified: Option<String> = crate::database::query_scalar(
            "SELECT email_verified_at FROM users WHERE username='codeuser'",
        )
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert!(verified.is_some());
        // The code is used up.
        let left: i64 = crate::database::query_scalar("SELECT COUNT(*) FROM email_codes")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(left, 0);
        // Asking again for a taken address is refused before any mail.
        let again = super::super::email_verify::tests::request_for_test(&state, &email).await;
        assert_eq!(again["success"], false);

        REQUIRED.with(|v| v.set(false));
        state.db.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn email_code_is_gone_after_five_wrong_tries() {
        use super::super::email_verify::{
            CodeCheck, check_code,
            tests::{REQUIRED, request_for_test, sent_code},
        };
        REQUIRED.with(|v| v.set(true));
        let (state, path) = test_state().await;
        let email = format!("{}@example.com", Uuid::new_v4().simple());
        request_for_test(&state, &email).await;
        let code = sent_code(&email).unwrap();
        for _ in 0..5 {
            assert!(matches!(
                check_code(&state, &email, Some("WRONGWRONG")).await,
                CodeCheck::Wrong
            ));
        }
        assert!(matches!(
            check_code(&state, &email, Some(&code)).await,
            CodeCheck::Wrong
        ));
        REQUIRED.with(|v| v.set(false));
        state.db.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn unapproved_session_omits_sensitive_fields_and_blocks_me() {
        let (state, path) = test_state().await;
        let user_id = Uuid::new_v4().to_string();
        crate::database::query("INSERT INTO users(id,email,username,passwd,auth_version,pub_ecdh,pub_sign,enc_private,status_text) VALUES(?,?,?,?,1,?,?,?,?)")
            .bind(&user_id)
            .bind("alice@example.com")
            .bind("alice")
            .bind("hash")
            .bind("ecdh-pub")
            .bind("sign-pub")
            .bind("secret-enc-private")
            .bind("private status")
            .execute(&state.db)
            .await
            .unwrap();
        let main_hash = hash_token("main-token");
        crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,?,?,?,1)")
            .bind(&main_hash)
            .bind(&user_id)
            .bind(iso_after(3600))
            .bind(now_iso())
            .execute(&state.db)
            .await
            .unwrap();
        crate::database::query("UPDATE users SET main_session=? WHERE id=?")
            .bind(&main_hash)
            .bind(&user_id)
            .execute(&state.db)
            .await
            .unwrap();

        let resp = create_session(
            &state,
            &user_id,
            &HeaderMap::new(),
            json!({"message": "Login succesfull!"}),
            false,
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let set_cookie = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with("sessioncookie="))
            .unwrap()
            .to_owned();
        let session_cookie_pair = set_cookie.split(';').next().unwrap().to_owned();
        let body = response_json(resp).await;
        assert_eq!(body["success"], true);
        assert_eq!(body["approval_required"], true);
        assert!(body.get("enc_private").is_none());
        assert!(body.get("user").is_none());

        let mut cookie_headers = HeaderMap::new();
        cookie_headers.insert(header::COOKIE, session_cookie_pair.parse().unwrap());
        assert!(require_user(&state, &cookie_headers).await.is_err());

        let trusted_resp = create_session(
            &state,
            &user_id,
            &HeaderMap::new(),
            json!({"state": "approved"}),
            true,
        )
        .await;
        let trusted_body = response_json(trusted_resp).await;
        assert_eq!(trusted_body["enc_private"], "secret-enc-private");
        assert_eq!(trusted_body["user"]["email"], "alice@example.com");
        assert!(trusted_body.get("approval_required").is_none());

        state.db.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn login_returns_two_factor_methods_as_array() {
        let (state, path) = test_state().await;
        let user_id = Uuid::new_v4().to_string();
        let auth_hash = STANDARD.encode([7u8; 32]);
        let pw_hash = hash_password(&auth_hash).unwrap();
        crate::database::query("INSERT INTO users(id,email,username,passwd,auth_version,totp_secret) VALUES(?,?,?,?,1,?)")
            .bind(&user_id)
            .bind("bob@example.com")
            .bind("bob")
            .bind(pw_hash)
            .bind("JBSWY3DPEHPK3PXP")
            .execute(&state.db)
            .await
            .unwrap();
        crate::database::query("INSERT INTO passkeys(id,user_id,public_key,sign_count,name,created_at) VALUES(?,?,?,0,?,?)")
            .bind("pk-1")
            .bind(&user_id)
            .bind("{}")
            .bind("Key")
            .bind(now_iso())
            .execute(&state.db)
            .await
            .unwrap();

        let peer: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let resp = login(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"nameomail": "bob", "auth_hash": auth_hash})),
        )
        .await;
        let body = response_json(resp).await;
        assert_eq!(body["two_factor"]["methods"], json!(["passkey", "totp"]));

        crate::database::query("DELETE FROM passkeys WHERE user_id=?")
            .bind(&user_id)
            .execute(&state.db)
            .await
            .unwrap();
        let resp = login(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"nameomail": "bob", "auth_hash": auth_hash})),
        )
        .await;
        let body = response_json(resp).await;
        assert_eq!(body["two_factor"]["methods"], json!(["totp"]));

        state.db.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn server_auth_hash_matches_the_web_app() {
        // Same input in the browser (WebCrypto PBKDF2 + HKDF, crypto.ts):
        // the password "a".."p", built here so it is no hard-coded secret.
        let input: String = (0u8..16).map(|i| char::from(b'a' + i)).collect();
        let salt = "AAECAwQFBgcICQoLDA0ODw==";
        assert_eq!(
            client_auth_hash(&input, salt, 100_000).as_deref(),
            Some("1ZM7+XR16CIFMMu1kxgJlZqsbQfhy6DkhDd5KuVPR/c=")
        );
    }

    #[tokio::test]
    async fn temporary_password_only_allows_choosing_a_new_one() {
        let (state, path) = test_state().await;
        let peer: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let salt = "AAECAwQFBgcICQoLDA0ODw==";
        let temp = client_auth_hash(&Uuid::new_v4().to_string(), salt, 100_000).unwrap();
        crate::database::query("INSERT INTO users(id,email,username,passwd,auth_version,kdf_salt,kdf_iterations,password_setup_until) VALUES('u1','new@example.com','newbie',?,1,?,100000,?)")
            .bind(hash_password(&temp).unwrap())
            .bind(salt)
            .bind(iso_after(3600))
            .execute(&state.db)
            .await
            .unwrap();
        let try_login = |hash: String| {
            let state = state.clone();
            async move {
                login(
                    State(state),
                    ConnectInfo(peer),
                    HeaderMap::new(),
                    Json(json!({"nameomail": "newbie", "auth_hash": hash})),
                )
                .await
            }
        };
        // Wrong password: the normal failure, nothing about the setup.
        let resp = try_login(STANDARD.encode([1u8; 32])).await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        let body = response_json(resp).await;
        assert!(body.get("setup_token").is_none());
        // Right temporary password: no session, only the setup step.
        let resp = try_login(temp.clone()).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        assert!(resp.headers().get(header::SET_COOKIE).is_none());
        let body = response_json(resp).await;
        assert_eq!(body["code"], "password_setup");
        let token = body["setup_token"].as_str().unwrap().to_owned();
        let new_hash = STANDARD.encode([9u8; 32]);
        let setup = |token: String| {
            let state = state.clone();
            let new_hash = new_hash.clone();
            async move {
                login_setup(
                    State(state),
                    ConnectInfo(peer),
                    HeaderMap::new(),
                    Json(json!({
                        "token": token,
                        "auth_hash": new_hash,
                        "kdf_salt": STANDARD.encode([3u8; 16]),
                        "kdf_iterations": 600_000,
                        "keys": {"pub_ecdh": "AAAA", "pub_sign": "BBBB", "enc_private": "secret"}
                    })),
                )
                .await
            }
        };
        // A made-up token does nothing.
        assert_eq!(
            setup("x".repeat(64)).await.status(),
            StatusCode::UNAUTHORIZED
        );
        let resp = setup(token.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().get(header::SET_COOKIE).is_some());
        // One use only, and the temporary password is gone.
        assert_eq!(setup(token).await.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            try_login(temp.clone()).await.status(),
            StatusCode::BAD_REQUEST
        );
        let resp = try_login(new_hash.clone()).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let flag = crate::database::query_scalar::<Option<String>>(
            "SELECT password_setup_until FROM users WHERE id='u1'",
        )
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert!(flag.is_none());

        // An expired temporary password does not work at all.
        crate::database::query("INSERT INTO users(id,email,username,passwd,auth_version,kdf_salt,kdf_iterations,password_setup_until) VALUES('u2','old@example.com','late',?,1,?,100000,?)")
            .bind(hash_password(&temp).unwrap())
            .bind(salt)
            .bind(iso_after(-60))
            .execute(&state.db)
            .await
            .unwrap();
        let resp = login(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"nameomail": "late", "auth_hash": temp})),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);
        assert!(response_json(resp).await.get("setup_token").is_none());
        state.db.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn cookies_include_secure_only_on_https() {
        let mut http_resp = json_ok(json!({}));
        consent_cookie(&mut http_resp, true, &HeaderMap::new());
        let http_cookie = http_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(!http_cookie.contains("; Secure"));

        let mut https_headers = HeaderMap::new();
        https_headers.insert("x-forwarded-proto", "https".parse().unwrap());
        let mut https_resp = json_ok(json!({}));
        consent_cookie(&mut https_resp, true, &https_headers);
        let https_cookie = https_resp
            .headers()
            .get(header::SET_COOKIE)
            .unwrap()
            .to_str()
            .unwrap();
        assert!(https_cookie.contains("; Secure"));
    }

    #[test]
    fn argon2_semaphore_bounds_concurrency_and_hash_passwords_preserves_order() {
        let active = AtomicUsize::new(0);
        let max_active = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..8 {
                scope.spawn(|| {
                    let _permit = ARGON_SEMAPHORE.acquire();
                    let cur = active.fetch_add(1, Ordering::SeqCst) + 1;
                    max_active.fetch_max(cur, Ordering::SeqCst);
                    std::thread::sleep(std::time::Duration::from_millis(15));
                    active.fetch_sub(1, Ordering::SeqCst);
                });
            }
        });
        assert!(max_active.load(Ordering::SeqCst) <= MAX_CONCURRENT_ARGON2);

        let inputs = ["alpha-pw", "beta-pw", "gamma-pw", "delta-pw", "epsilon-pw"];
        let hashed = hash_passwords(&inputs);
        assert_eq!(hashed.len(), inputs.len());
        for (plain, result) in inputs.iter().zip(hashed.iter()) {
            let h = result.as_ref().unwrap();
            assert!(verify_password(Some(h), plain));
            assert!(!verify_password(Some(h), "wrong-pw"));
        }
    }

    #[tokio::test]
    async fn change_password_clears_pending_resets_and_twofa_challenges() {
        let (state, path) = test_state().await;
        let user_id = Uuid::new_v4().to_string();
        let old_auth = STANDARD.encode([1u8; 32]);
        let new_auth = STANDARD.encode([2u8; 32]);
        let pw_hash = hash_password(&old_auth).unwrap();
        crate::database::query(
            "INSERT INTO users(id,email,username,passwd,auth_version) VALUES(?,?,?,?,1)",
        )
        .bind(&user_id)
        .bind("carol@example.com")
        .bind("carol")
        .bind(pw_hash)
        .execute(&state.db)
        .await
        .unwrap();
        let session_token = "sess-token-1";
        crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,?,?,?,1)")
            .bind(hash_token(session_token))
            .bind(&user_id)
            .bind(iso_after(3600))
            .bind(now_iso())
            .execute(&state.db)
            .await
            .unwrap();
        crate::database::query(
            "INSERT INTO password_resets(token_hash,user_id,created_at,expires_at) VALUES(?,?,?,?)",
        )
        .bind("reset-1")
        .bind(&user_id)
        .bind(now_iso())
        .bind(iso_after(3600))
        .execute(&state.db)
        .await
        .unwrap();
        crate::database::query("INSERT INTO twofa_challenges(token_hash,user_id,purpose,challenge,attempts,expires_at) VALUES(?,?,'login','c',0,?)")
            .bind("chal-1")
            .bind(&user_id)
            .bind(iso_after(300))
            .execute(&state.db)
            .await
            .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("{SESSION_COOKIE}={session_token}").parse().unwrap(),
        );
        let resp = change_password(
            State(state.clone()),
            headers,
            Json(json!({
                "old_auth_hash": old_auth,
                "auth_hash": new_auth,
                "kdf_salt": STANDARD.encode([3u8; 16]),
                "kdf_iterations": 600_000,
                "enc_private": "{}"
            })),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let resets: i64 =
            crate::database::query_scalar("SELECT COUNT(*) FROM password_resets WHERE user_id=?")
                .bind(&user_id)
                .fetch_one(&state.db)
                .await
                .unwrap();
        let challenges: i64 =
            crate::database::query_scalar("SELECT COUNT(*) FROM twofa_challenges WHERE user_id=?")
                .bind(&user_id)
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(resets, 0);
        assert_eq!(challenges, 0);

        state.db.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn cookie_value_supports_multiple_cookie_headers() {
        let mut headers = HeaderMap::new();
        headers.append(header::COOKIE, "first=one".parse().unwrap());
        headers.append(
            header::COOKIE,
            "second=two; sessioncookie=tok-abc".parse().unwrap(),
        );
        assert_eq!(
            cookie_value(&headers, SESSION_COOKIE).as_deref(),
            Some("tok-abc")
        );
    }

    #[test]
    fn email_valid_rejects_header_injection_and_quotes() {
        assert!(email_valid("alice+tag@example.com"));
        assert!(!email_valid("Alice <alice@example.com>"));
        assert!(!email_valid("Alice<alice@example.com>"));
        assert!(!email_valid("a@b.com,c@d.com"));
        assert!(!email_valid("\"alice\"@example.com"));
        assert!(!email_valid("alice\r\n@example.com"));
    }

    #[tokio::test]
    async fn approved_sessions_slide_and_me_renews_the_cookie() {
        let (state, path) = test_state().await;
        let user_id = Uuid::new_v4().to_string();
        crate::database::query(
            "INSERT INTO users(id,email,username,passwd,auth_version) VALUES(?,?,?,?,1)",
        )
        .bind(&user_id)
        .bind("forever@example.com")
        .bind("foreveruser")
        .bind("hash")
        .execute(&state.db)
        .await
        .unwrap();

        let resp = create_session(&state, &user_id, &HeaderMap::new(), json!({}), false).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let login_cookie = resp
            .headers()
            .get_all(header::SET_COOKIE)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .find(|v| v.starts_with(SESSION_COOKIE))
            .unwrap()
            .to_owned();
        assert!(login_cookie.contains(&format!("Max-Age={}", SESSION_DAYS * 24 * 3600)));
        let expires_at: String = crate::database::query_scalar(
            "SELECT expires_at FROM user_sessions WHERE user_id=? AND approved=1",
        )
        .bind(&user_id)
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert!(expires_at > iso_after((SESSION_DAYS - 1) * 24 * 60 * 60));
        assert!(expires_at <= session_expiry());

        let token = login_cookie
            .split(';')
            .next()
            .unwrap()
            .trim_start_matches(&format!("{SESSION_COOKIE}="))
            .to_owned();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{SESSION_COOKIE}={token}")).unwrap(),
        );
        // A device last used a while ago: using it moves the expiry forward.
        crate::database::query(
            "UPDATE user_sessions SET last_seen=?, expires_at=? WHERE user_id=? AND approved=1",
        )
        .bind(iso_after(-60))
        .bind(iso_after(10 * 24 * 60 * 60))
        .bind(&user_id)
        .execute(&state.db)
        .await
        .unwrap();
        let resp = me(State(state.clone()), headers).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let slid: String = crate::database::query_scalar(
            "SELECT expires_at FROM user_sessions WHERE user_id=? AND approved=1",
        )
        .bind(&user_id)
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert!(slid > iso_after((SESSION_DAYS - 1) * 24 * 60 * 60));
        assert!(
            resp.headers()
                .get_all(header::SET_COOKIE)
                .iter()
                .filter_map(|v| v.to_str().ok())
                .any(|v| v.starts_with(&format!("{SESSION_COOKIE}={token};"))
                    && v.contains("Max-Age="))
        );

        state.db.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn login_waits_when_the_main_device_is_gone_but_others_are_logged_in() {
        let (state, path) = test_state().await;
        let user_id = Uuid::new_v4().to_string();
        crate::database::query("INSERT INTO users(id,email,username,passwd,auth_version,created_at) VALUES(?,?,?,?,1,?)")
            .bind(&user_id).bind("gone@example.test").bind("maingone").bind("hash").bind(now_iso())
            .execute(&state.db).await.unwrap();
        for (session, seen) in [("older", iso_after(-7200)), ("newer", iso_after(-60))] {
            crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,last_seen,approved) VALUES(?,?,?,?,?,1)")
                .bind(session).bind(&user_id).bind(iso_after(86400)).bind(iso_after(-9000)).bind(seen)
                .execute(&state.db).await.unwrap();
        }

        let resp = create_session(&state, &user_id, &HeaderMap::new(), json!({}), false).await;
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(body["approval_required"], true);
        assert!(body.get("user").is_none() && body.get("enc_private").is_none());
        // The device used last allows it now.
        assert_eq!(
            super::super::devices::main_session(&state.db, &user_id)
                .await
                .as_deref(),
            Some("newer")
        );

        // Nobody logged in any more: the login starts at once and becomes main.
        crate::database::query("DELETE FROM user_sessions WHERE user_id=?")
            .bind(&user_id)
            .execute(&state.db)
            .await
            .unwrap();
        let resp = create_session(&state, &user_id, &HeaderMap::new(), json!({}), false).await;
        let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap();
        let body: Value = serde_json::from_slice(&bytes).unwrap();
        assert!(body.get("approval_required").is_none());
        assert!(
            super::super::devices::main_session(&state.db, &user_id)
                .await
                .is_some()
        );
        state.db.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn create_session_gives_pending_15_min_expiry() {
        let (state, path) = test_state().await;
        let user_id = Uuid::new_v4().to_string();
        crate::database::query(
            "INSERT INTO users(id,email,username,passwd,auth_version) VALUES(?,?,?,?,1)",
        )
        .bind(&user_id)
        .bind("pend@example.com")
        .bind("penduser")
        .bind("hash")
        .execute(&state.db)
        .await
        .unwrap();
        let main_hash = hash_token("main-tok");
        crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,?,?,?,1)")
            .bind(&main_hash)
            .bind(&user_id)
            .bind(iso_after(3600))
            .bind(now_iso())
            .execute(&state.db)
            .await
            .unwrap();
        crate::database::query("UPDATE users SET main_session=? WHERE id=?")
            .bind(&main_hash)
            .bind(&user_id)
            .execute(&state.db)
            .await
            .unwrap();

        let resp = create_session(&state, &user_id, &HeaderMap::new(), json!({}), false).await;
        assert_eq!(resp.status(), StatusCode::OK);
        let expires_at: String = crate::database::query_scalar(
            "SELECT expires_at FROM user_sessions WHERE user_id=? AND approved=0",
        )
        .bind(&user_id)
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert!(
            expires_at <= iso_after(16 * 60),
            "pending session expires_at {expires_at} should be ~15 mins, not {SESSION_DAYS} days"
        );

        state.db.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn login_defers_legacy_upgrade_until_after_twofa_and_prunes_expired_challenges() {
        let (state, path) = test_state().await;
        let user_id = Uuid::new_v4().to_string();
        // A fresh test password per run (no hard-coded credential).
        let legacy_pw = format!("legacy-{}", Uuid::new_v4().simple());
        let legacy_hash = hash_password(&legacy_pw).unwrap();
        let new_auth = STANDARD.encode([8u8; 32]);
        let secret = "JBSWY3DPEHPK3PXP";
        crate::database::query("INSERT INTO users(id,email,username,passwd,auth_version,kdf_salt,kdf_iterations,totp_secret) VALUES(?,?,?,?,0,?,?,?)")
            .bind(&user_id)
            .bind("leg@example.com")
            .bind("leguser")
            .bind(&legacy_hash)
            .bind(STANDARD.encode([2u8; 16]))
            .bind(600_000_i64)
            .bind(secret)
            .execute(&state.db)
            .await
            .unwrap();
        crate::database::query("INSERT INTO twofa_challenges(token_hash,user_id,purpose,challenge,attempts,expires_at) VALUES(?,'other','login','c',0,'2000-01-01T00:00:00Z')")
            .bind("expired-login-chal")
            .execute(&state.db)
            .await
            .unwrap();

        let peer: SocketAddr = "127.0.0.1:9000".parse().unwrap();
        let resp = login(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({
                "nameomail": "leguser",
                "passwd": legacy_pw,
                "auth_hash": new_auth,
                "keys": {
                    "pub_ecdh": STANDARD.encode([1u8; 32]),
                    "pub_sign": STANDARD.encode([2u8; 32]),
                    "enc_private": "upgraded-enc"
                }
            })),
        )
        .await;
        assert_eq!(resp.status(), StatusCode::OK);
        let body = response_json(resp).await;
        assert!(body.get("two_factor").is_some());

        let row = crate::database::query(
            "SELECT auth_version, passwd, enc_private FROM users WHERE id=?",
        )
        .bind(&user_id)
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert_eq!(row.try_get::<i64, _>("auth_version").unwrap(), 0);
        assert_eq!(row.try_get::<String, _>("passwd").unwrap(), legacy_hash);
        assert!(
            row.try_get::<Option<String>, _>("enc_private")
                .unwrap()
                .is_none()
        );

        let expired_left: i64 = crate::database::query_scalar(
            "SELECT COUNT(*) FROM twofa_challenges WHERE token_hash='expired-login-chal'",
        )
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert_eq!(expired_left, 0);

        // Complete TOTP 2FA via /api/login/2fa and verify deferred upgrade completes.
        let twofa_token = body["two_factor"]["token"].as_str().unwrap().to_owned();
        let totp_code = {
            use hmac::{Hmac, KeyInit, Mac};
            let decoded = data_encoding::BASE32_NOPAD
                .decode(secret.as_bytes())
                .unwrap();
            let step = chrono::Utc::now().timestamp() / 30;
            let mut mac = Hmac::<sha1::Sha1>::new_from_slice(&decoded).unwrap();
            mac.update(&(step as u64).to_be_bytes());
            let digest = mac.finalize().into_bytes();
            let off = (digest[19] & 15) as usize;
            let val = ((u32::from(digest[off] & 127) << 24)
                | (u32::from(digest[off + 1]) << 16)
                | (u32::from(digest[off + 2]) << 8)
                | u32::from(digest[off + 3]))
                % 1_000_000;
            format!("{val:06}")
        };
        let app = super::super::router().with_state(state.clone());
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let server = tokio::spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .await
            .unwrap();
        });
        let client = reqwest::Client::new();
        let res = client
            .post(format!("http://{addr}/api/login/2fa"))
            .header("host", format!("localhost:{}", addr.port()))
            .header(reqwest::header::CONTENT_TYPE, "application/json")
            .body(
                serde_json::to_vec(&json!({
                    "token": twofa_token,
                    "method": "totp",
                    "code": totp_code
                }))
                .unwrap(),
            )
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), reqwest::StatusCode::OK);
        server.abort();

        let upgraded =
            crate::database::query("SELECT auth_version, enc_private FROM users WHERE id=?")
                .bind(&user_id)
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(upgraded.try_get::<i64, _>("auth_version").unwrap(), 1);
        assert_eq!(
            upgraded
                .try_get::<Option<String>, _>("enc_private")
                .unwrap()
                .as_deref(),
            Some("upgraded-enc")
        );

        state.db.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn non_main_cannot_change_password_and_change_password_clears_device_links() {
        let (state, path) = test_state().await;
        let user_id = Uuid::new_v4().to_string();
        let old_auth = STANDARD.encode([1u8; 32]);
        let new_auth = STANDARD.encode([2u8; 32]);
        let pw_hash = hash_password(&old_auth).unwrap();
        crate::database::query(
            "INSERT INTO users(id,email,username,passwd,auth_version) VALUES(?,?,?,?,1)",
        )
        .bind(&user_id)
        .bind("maincheck@example.com")
        .bind("maincheck")
        .bind(pw_hash)
        .execute(&state.db)
        .await
        .unwrap();
        let main_tok = "main-tok-1";
        let other_tok = "other-tok-2";
        for tok in [main_tok, other_tok] {
            crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,?,?,?,1)")
                .bind(hash_token(tok))
                .bind(&user_id)
                .bind(iso_after(3600))
                .bind(now_iso())
                .execute(&state.db)
                .await
                .unwrap();
        }
        crate::database::query("UPDATE users SET main_session=? WHERE id=?")
            .bind(hash_token(main_tok))
            .bind(&user_id)
            .execute(&state.db)
            .await
            .unwrap();
        crate::database::query("INSERT INTO device_links(token_hash,code,pub,created_at,expires_at,user_id,state) VALUES('dl1','CODE1234','pub',?,?,'u','approved')")
            .bind(now_iso())
            .bind(iso_after(600))
            .execute(&state.db)
            .await
            .unwrap();
        crate::database::query("UPDATE device_links SET user_id=? WHERE token_hash='dl1'")
            .bind(&user_id)
            .execute(&state.db)
            .await
            .unwrap();

        let payload = json!({
            "old_auth_hash": old_auth,
            "auth_hash": new_auth,
            "kdf_salt": STANDARD.encode([3u8; 16]),
            "kdf_iterations": 600_000,
            "enc_private": "{}"
        });

        let mut other_headers = HeaderMap::new();
        other_headers.insert(
            header::COOKIE,
            format!("{SESSION_COOKIE}={other_tok}").parse().unwrap(),
        );
        let resp =
            change_password(State(state.clone()), other_headers, Json(payload.clone())).await;
        assert_eq!(resp.status(), StatusCode::FORBIDDEN);
        let main_exists: i64 =
            crate::database::query_scalar("SELECT COUNT(*) FROM user_sessions WHERE token_hash=?")
                .bind(hash_token(main_tok))
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(main_exists, 1);

        let mut main_headers = HeaderMap::new();
        main_headers.insert(
            header::COOKIE,
            format!("{SESSION_COOKIE}={main_tok}").parse().unwrap(),
        );
        let ok_resp = change_password(State(state.clone()), main_headers, Json(payload)).await;
        assert_eq!(ok_resp.status(), StatusCode::OK);
        let links_left: i64 =
            crate::database::query_scalar("SELECT COUNT(*) FROM device_links WHERE user_id=?")
                .bind(&user_id)
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(links_left, 0);

        state.db.close().await;
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn logout_returns_conflict_for_main_while_other_approved_sessions_exist() {
        let (state, path) = test_state().await;
        let user_id = Uuid::new_v4().to_string();
        crate::database::query(
            "INSERT INTO users(id,email,username,passwd,auth_version) VALUES(?,?,?,?,1)",
        )
        .bind(&user_id)
        .bind("logout@example.com")
        .bind("logoutuser")
        .bind("hash")
        .execute(&state.db)
        .await
        .unwrap();
        let main_tok = "main-logout-1";
        let other_tok = "other-logout-2";
        for tok in [main_tok, other_tok] {
            crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,?,?,?,1)")
                .bind(hash_token(tok))
                .bind(&user_id)
                .bind(iso_after(3600))
                .bind(now_iso())
                .execute(&state.db)
                .await
                .unwrap();
        }
        crate::database::query("UPDATE users SET main_session=? WHERE id=?")
            .bind(hash_token(main_tok))
            .bind(&user_id)
            .execute(&state.db)
            .await
            .unwrap();

        let mut main_headers = HeaderMap::new();
        main_headers.insert(
            header::COOKIE,
            format!("{SESSION_COOKIE}={main_tok}").parse().unwrap(),
        );
        let conflict = logout(State(state.clone()), main_headers.clone()).await;
        assert_eq!(conflict.status(), StatusCode::CONFLICT);
        let main_exists: i64 =
            crate::database::query_scalar("SELECT COUNT(*) FROM user_sessions WHERE token_hash=?")
                .bind(hash_token(main_tok))
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(main_exists, 1);

        let mut other_headers = HeaderMap::new();
        other_headers.insert(
            header::COOKIE,
            format!("{SESSION_COOKIE}={other_tok}").parse().unwrap(),
        );
        assert_eq!(
            logout(State(state.clone()), other_headers).await.status(),
            StatusCode::OK
        );
        assert_eq!(
            logout(State(state.clone()), main_headers).await.status(),
            StatusCode::OK
        );

        state.db.close().await;
        let _ = std::fs::remove_file(path);
    }
}
