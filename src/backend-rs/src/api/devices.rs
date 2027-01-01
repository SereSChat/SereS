//! Devices of an account and the main device.
//!
//! Every login is a device (a session). One of them is the main device: a new
//! login waits until the main device allows it, or the main device links the
//! new device directly with a QR code, a link or a short code. When the main
//! device is lost, a reset with a backup code (or by e-mail) logs out every
//! device and the next login becomes the main device.
//!
//! Linking: the new device creates a key pair and shows its public key in the
//! QR code / link. The main device encrypts the account's private keys for it
//! (end-to-end; the server only passes the sealed box on) and the new device
//! gets a session once it picks the box up.

use super::auth::{create_session, hash_token, now_iso, require_user, session_hash};
use super::{ApiError, ApiResult, b64_field, json_ok, str_field};
use crate::database::Db as SqlitePool;
use crate::state::AppState;
use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode, header},
    response::Response,
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde_json::{Value, json};
use std::net::SocketAddr;

/// A new login waits this long for the main device.
pub(crate) const PENDING_SECONDS: i64 = 15 * 60;
/// A QR code / link / code can be used this long.
const LINK_SECONDS: i64 = 10 * 60;
/// Base64 length of the sealed contact trust store (stays under the 2 MB body limit).
const MAX_LINK_TRUST_CT: usize = 1_500_000;
const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub fn router() -> Router<AppState> {
    Router::new()
        .route("/api/devices", get(list))
        .route("/api/devices/main", post(set_main))
        .route("/api/devices/logout", post(log_out_device))
        .route("/api/devices/approve", post(approve))
        .route("/api/devices/approval", get(approval_status))
        .route("/api/link/start", post(link_start))
        .route("/api/link/status", post(link_status))
        .route("/api/link/find", post(link_find))
        .route("/api/link/challenge", post(link_challenge))
        .route("/api/link/challenge/status", post(link_challenge_status))
        .route("/api/link/reveal", post(link_reveal))
        .route("/api/link/approve", post(link_approve))
        .route("/api/link/deny", post(link_deny))
        .route("/api/link/offer", post(link_offer))
        .route("/api/link/offer/status", post(link_offer_status))
        .route("/api/link/offer/cancel", post(link_offer_cancel))
        .route("/api/link/claim", post(link_claim))
}

fn iso_ago(seconds: i64) -> String {
    (chrono::Utc::now() - chrono::Duration::seconds(seconds))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string()
}

fn db_error() -> ApiError {
    ApiError::new("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR)
}

/// The main device's session, if the account has one that is still logged in.
pub(crate) async fn main_session(pool: &SqlitePool, user_id: &str) -> Option<String> {
    crate::database::query_scalar::<String>(
        "SELECT u.main_session FROM users u JOIN user_sessions s ON s.token_hash=u.main_session
         WHERE u.id=? AND s.expires_at>? AND s.approved=1",
    )
    .bind(user_id)
    .bind(now_iso())
    .fetch_optional(pool)
    .await
    .ok()
    .flatten()
}

/// Without a main device, the only logged-in device becomes it. With several
/// devices the user picks one (POST /api/devices/main).
pub(crate) async fn adopt_main_if_alone(pool: &SqlitePool, user_id: &str) {
    if main_session(pool, user_id).await.is_some() {
        return;
    }
    let sessions: Vec<String> = crate::database::query_scalar(
        "SELECT token_hash FROM user_sessions WHERE user_id=? AND expires_at>? AND approved=1",
    )
    .bind(user_id)
    .bind(now_iso())
    .fetch_all(pool)
    .await
    .unwrap_or_default();
    if let [only] = sessions.as_slice() {
        let _ = crate::database::query("UPDATE users SET main_session=? WHERE id=?")
            .bind(only)
            .bind(user_id)
            .execute(pool)
            .await;
    }
}

/// The device that must allow a new login; `None` only when nobody is logged in.
/// If the account lost its main device while others stayed logged in, the one
/// used last takes over: otherwise the password alone would let anyone in, and
/// the new device could even make itself the main device. Errors are passed on,
/// so a login never skips the approval because the database didn't answer.
pub(crate) async fn main_for_new_login(
    pool: &SqlitePool,
    user_id: &str,
) -> Result<Option<String>, crate::database::Error> {
    let now = now_iso();
    let mut tx = pool.begin_write().await?;
    let main = crate::database::query_scalar::<String>(
        "SELECT u.main_session FROM users u JOIN user_sessions s ON s.token_hash=u.main_session
         WHERE u.id=? AND s.expires_at>? AND s.approved=1",
    )
    .bind(user_id)
    .bind(&now)
    .fetch_optional(&mut *tx)
    .await?;
    if main.is_some() {
        return Ok(main);
    }
    let latest = crate::database::query_scalar::<String>(
        "SELECT token_hash FROM user_sessions WHERE user_id=? AND expires_at>? AND approved=1
         ORDER BY COALESCE(last_seen,created_at) DESC LIMIT 1",
    )
    .bind(user_id)
    .bind(&now)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some(latest) = &latest {
        crate::database::query("UPDATE users SET main_session=? WHERE id=?")
            .bind(latest)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
    }
    Ok(latest)
}

async fn forget_old_requests(pool: &SqlitePool) {
    let _ = crate::database::query("DELETE FROM user_sessions WHERE approved=0 AND created_at<?")
        .bind(iso_ago(PENDING_SECONDS))
        .execute(pool)
        .await;
    let _ = crate::database::query("DELETE FROM device_links WHERE expires_at<?")
        .bind(now_iso())
        .execute(pool)
        .await;
}

struct Me {
    id: String,
    session: String,
    main: Option<String>,
}

impl Me {
    fn is_main(&self) -> bool {
        self.main.as_deref() == Some(self.session.as_str())
    }
}

async fn me(state: &AppState, headers: &HeaderMap) -> ApiResult<Me> {
    let user = require_user(state, headers).await?;
    let id: String = user.try_get("id").unwrap_or_default();
    let session = session_hash(headers)
        .ok_or_else(|| ApiError::new("Not logged in", StatusCode::UNAUTHORIZED))?;
    adopt_main_if_alone(&state.db, &id).await;
    let main = main_session(&state.db, &id).await;
    Ok(Me { id, session, main })
}

fn main_only() -> ApiError {
    ApiError::new("Only your main device can do this", StatusCode::FORBIDDEN)
}

/// All devices of the account, the waiting ones included.
async fn list(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    forget_old_requests(&state.db).await;
    let me = me(&state, &headers).await?;
    let rows = crate::database::query(
        "SELECT token_hash,user_agent,created_at,last_seen,approved FROM user_sessions
         WHERE user_id=? AND expires_at>? ORDER BY approved, last_seen DESC",
    )
    .bind(&me.id)
    .bind(now_iso())
    .fetch_all(&state.db)
    .await
    .map_err(|_| db_error())?;
    let devices: Vec<Value> = rows
        .iter()
        .map(|row| {
            let id: String = row.try_get("token_hash").unwrap_or_default();
            json!({
                "id": id,
                "user_agent": row.try_get::<Option<String>, _>("user_agent").ok().flatten(),
                "created_at": row.try_get::<String, _>("created_at").unwrap_or_default(),
                "last_seen": row.try_get::<Option<String>, _>("last_seen").ok().flatten(),
                "approved": row.try_get::<i64, _>("approved").unwrap_or(1) == 1,
                "current": id == me.session,
                "main": me.main.as_deref() == Some(id.as_str()),
            })
        })
        .collect();
    Ok(json_ok(json!({
        "devices": devices,
        "has_main": me.main.is_some(),
        "is_main": me.is_main(),
    })))
}

/// Picks the main device. The first choice logs out every other device; later
/// only the main device can hand its role to another device.
async fn set_main(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let user = require_user(&state, &headers).await?;
    let user_id: String = user.try_get("id").unwrap_or_default();
    let session = session_hash(&headers)
        .ok_or_else(|| ApiError::new("Not logged in", StatusCode::UNAUTHORIZED))?;
    let target = str_field(&body, "id", 128)?;
    let now = now_iso();

    let mut tx = state.db.begin_write().await.map_err(|_| db_error())?;

    let caller_active = crate::database::query(
        "SELECT 1 FROM user_sessions WHERE token_hash=? AND user_id=? AND approved=1 AND expires_at>?",
    )
    .bind(&session)
    .bind(&user_id)
    .bind(&now)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| db_error())?;
    if caller_active.is_none() {
        return Err(ApiError::new("Not logged in", StatusCode::UNAUTHORIZED));
    }

    let mut current_main = crate::database::query_scalar::<String>(
        "SELECT u.main_session FROM users u JOIN user_sessions s ON s.token_hash=u.main_session
         WHERE u.id=? AND s.expires_at>? AND s.approved=1",
    )
    .bind(&user_id)
    .bind(&now)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| db_error())?;

    if current_main.is_none() {
        let sessions: Vec<String> = crate::database::query_scalar(
            "SELECT token_hash FROM user_sessions WHERE user_id=? AND expires_at>? AND approved=1",
        )
        .bind(&user_id)
        .bind(&now)
        .fetch_all(&mut *tx)
        .await
        .map_err(|_| db_error())?;
        if let [only] = sessions.as_slice() {
            crate::database::query("UPDATE users SET main_session=? WHERE id=?")
                .bind(only)
                .bind(&user_id)
                .execute(&mut *tx)
                .await
                .map_err(|_| db_error())?;
            current_main = Some(only.clone());
        }
    }

    let first_choice = current_main.is_none();
    if !first_choice && current_main.as_deref() != Some(session.as_str()) {
        return Err(main_only());
    }

    let exists = crate::database::query(
        "SELECT 1 FROM user_sessions WHERE token_hash=? AND user_id=? AND approved=1 AND expires_at>?",
    )
    .bind(target)
    .bind(&user_id)
    .bind(&now)
    .fetch_optional(&mut *tx)
    .await
    .map_err(|_| db_error())?;
    if exists.is_none() {
        return Err(ApiError::new("Device not found", StatusCode::NOT_FOUND));
    }

    let updated = if let Some(prev) = &current_main {
        crate::database::query("UPDATE users SET main_session=? WHERE id=? AND main_session=?")
            .bind(target)
            .bind(&user_id)
            .bind(prev)
            .execute(&mut *tx)
            .await
            .map_err(|_| db_error())?
    } else {
        crate::database::query("UPDATE users SET main_session=? WHERE id=?")
            .bind(target)
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .map_err(|_| db_error())?
    };
    if updated.rows_affected() != 1 {
        return Err(main_only());
    }
    // Links approved by the previous main device can't be collected any more,
    // and its QR codes for phones (shown or scanned) end with its role.
    crate::database::query("DELETE FROM device_links WHERE user_id=?")
        .bind(&user_id)
        .execute(&mut *tx)
        .await
        .map_err(|_| db_error())?;

    if first_choice {
        crate::database::query("DELETE FROM user_sessions WHERE user_id=? AND token_hash!=?")
            .bind(&user_id)
            .bind(target)
            .execute(&mut *tx)
            .await
            .map_err(|_| db_error())?;
        crate::database::query("DELETE FROM device_links WHERE user_id=?")
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .map_err(|_| db_error())?;
    }
    tx.commit().await.map_err(|_| db_error())?;
    Ok(json_ok(
        json!({"logged_out": first_choice && target != session}),
    ))
}

/// The main device logs out another device. The main device itself first
/// hands its role to another device.
async fn log_out_device(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let me = me(&state, &headers).await?;
    if !me.is_main() {
        return Err(main_only());
    }
    let target = str_field(&body, "id", 128)?;
    if target == me.session {
        return Err(ApiError::new(
            "Choose another main device first",
            StatusCode::CONFLICT,
        ));
    }
    crate::database::query("DELETE FROM user_sessions WHERE token_hash=? AND user_id=?")
        .bind(target)
        .bind(&me.id)
        .execute(&state.db)
        .await
        .map_err(|_| db_error())?;
    Ok(json_ok(json!({})))
}

/// The main device allows or refuses a new login.
async fn approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let me = me(&state, &headers).await?;
    if !me.is_main() {
        return Err(main_only());
    }
    let target = str_field(&body, "id", 128)?;
    let allow = body.get("allow").and_then(Value::as_bool) == Some(true);
    let now = now_iso();
    let cutoff = iso_ago(PENDING_SECONDS);
    let done = if allow {
        let extended = super::auth::session_expiry();
        crate::database::query(
            "UPDATE user_sessions SET approved=1, expires_at=? WHERE token_hash=? AND user_id=? AND approved=0 AND created_at>=? AND expires_at>?",
        )
        .bind(&extended)
        .bind(target)
        .bind(&me.id)
        .bind(&cutoff)
        .bind(&now)
        .execute(&state.db)
        .await
        .map_err(|_| db_error())?
    } else {
        crate::database::query(
            "DELETE FROM user_sessions WHERE token_hash=? AND user_id=? AND approved=0",
        )
        .bind(target)
        .bind(&me.id)
        .execute(&state.db)
        .await
        .map_err(|_| db_error())?
    };
    if done.rows_affected() == 0 {
        return Err(ApiError::new(
            "This login is no longer waiting",
            StatusCode::NOT_FOUND,
        ));
    }
    Ok(json_ok(json!({})))
}

/// Asked by a new login while it waits for the main device.
async fn approval_status(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    forget_old_requests(&state.db).await;
    let gone = || {
        ApiError::new(
            "This login was refused or has expired",
            StatusCode::UNAUTHORIZED,
        )
    };
    let session = session_hash(&headers).ok_or_else(gone)?;
    let row = crate::database::query(
        "SELECT user_id,approved FROM user_sessions WHERE token_hash=? AND expires_at>?",
    )
    .bind(&session)
    .bind(now_iso())
    .fetch_optional(&state.db)
    .await
    .map_err(|_| db_error())?
    .ok_or_else(gone)?;
    let user_id: String = row.try_get("user_id").unwrap_or_default();
    let main = match main_session(&state.db, &user_id).await {
        Some(main) => crate::database::query(
            "SELECT user_agent,last_seen FROM user_sessions WHERE token_hash=?",
        )
        .bind(main)
        .fetch_optional(&state.db)
        .await
        .ok()
        .flatten()
        .map(|row| {
            json!({
                "user_agent": row.try_get::<Option<String>, _>("user_agent").ok().flatten(),
                "last_seen": row.try_get::<Option<String>, _>("last_seen").ok().flatten(),
            })
        }),
        None => None,
    };
    Ok(json_ok(json!({
        "approved": row.try_get::<i64, _>("approved").unwrap_or(0) == 1,
        "main": main,
    })))
}

// ------------------------------------------------------------------ linking

fn user_agent(headers: &HeaderMap) -> Option<String> {
    headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.chars().take(300).collect())
}

fn new_code() -> String {
    (0..8)
        .map(|_| CODE_ALPHABET[usize::from(rand::random::<u8>()) % CODE_ALPHABET.len()] as char)
        .collect()
}

fn too_many_attempts() -> ApiError {
    ApiError::new(
        "Too many attempts, please try again later",
        StatusCode::TOO_MANY_REQUESTS,
    )
}

/// Validates an unpadded base64url-encoded 32-byte value (exactly 43 chars of `[A-Za-z0-9_-]`).
fn is_b64url_32(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn b64url_32_field<'a>(body: &'a Value, name: &str) -> ApiResult<&'a str> {
    let value = str_field(body, name, 43)?;
    if !is_b64url_32(value) {
        return Err(ApiError::new(
            format!("Invalid encoding of '{name}'"),
            StatusCode::BAD_REQUEST,
        ));
    }
    Ok(value)
}

fn opt_b64url_32_field<'a>(body: &'a Value, name: &str) -> ApiResult<Option<&'a str>> {
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(s)) if is_b64url_32(s) => Ok(Some(s.as_str())),
        Some(_) => Err(ApiError::new(
            format!("Invalid encoding of '{name}'"),
            StatusCode::BAD_REQUEST,
        )),
    }
}

/// A new device asks to be linked: it gets a secret token (for the QR code and
/// the link) and a short code to type in on the main device.
async fn link_start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let ip = super::client_ip(&headers, peer);
    if state.rate_limited(format!("link-start:{ip}"), 10, 600) {
        return Err(too_many_attempts());
    }
    let public = b64_field(&body, "pub", 200)?;
    let sas_commit = opt_b64url_32_field(&body, "sas_commit")?;
    forget_old_requests(&state.db).await;
    let token = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    let expires = (chrono::Utc::now() + chrono::Duration::seconds(LINK_SECONDS))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    // A code that is already taken is drawn again.
    for _ in 0..5 {
        let code = new_code();
        let inserted = crate::database::query(
            "INSERT OR IGNORE INTO device_links(token_hash,code,pub,user_agent,created_at,expires_at,sas_commit) VALUES(?,?,?,?,?,?,?)",
        )
        .bind(hash_token(&token))
        .bind(&code)
        .bind(public)
        .bind(user_agent(&headers))
        .bind(now_iso())
        .bind(&expires)
        .bind(sas_commit)
        .execute(&state.db)
        .await
        .map_err(|_| db_error())?;
        if inserted.rows_affected() == 1 {
            return Ok(json_ok(
                json!({"token": token, "code": code, "expires_in": LINK_SECONDS}),
            ));
        }
    }
    Err(db_error())
}

/// Asked by the new device: once the main device sent the sealed keys, the new
/// device gets them and its session (only once).
async fn link_status(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let ip = super::client_ip(&headers, peer);
    if state.rate_limited(format!("link-status:{ip}"), 60, 60) {
        return Err(too_many_attempts());
    }
    let token = str_field(&body, "token", 256)?;
    let gone = || ApiError::new("This code has expired", StatusCode::GONE);
    let row =
        crate::database::query("SELECT * FROM device_links WHERE token_hash=? AND expires_at>?")
            .bind(hash_token(token))
            .bind(now_iso())
            .fetch_optional(&state.db)
            .await
            .map_err(|_| db_error())?
            .ok_or_else(gone)?;
    let link_state: String = row.try_get("state").unwrap_or_default();
    match link_state.as_str() {
        "approved" => {
            // Taken exactly once, even if two requests arrive together.
            let taken = crate::database::query(
                "DELETE FROM device_links WHERE token_hash=? AND state='approved'",
            )
            .bind(hash_token(token))
            .execute(&state.db)
            .await
            .map_err(|_| db_error())?;
            if taken.rows_affected() == 0 {
                return Err(gone());
            }
            let user_id: String = row.try_get("user_id").unwrap_or_default();
            let sealed: Value = row
                .try_get::<Option<String>, _>("sealed")
                .ok()
                .flatten()
                .and_then(|v| serde_json::from_str(&v).ok())
                .unwrap_or(Value::Null);
            Ok(create_session(
                &state,
                &user_id,
                &headers,
                json!({"state": "approved", "sealed": sealed}),
                true,
            )
            .await)
        }
        "denied" => {
            let _ = crate::database::query("DELETE FROM device_links WHERE token_hash=?")
                .bind(hash_token(token))
                .execute(&state.db)
                .await;
            Ok(json_ok(json!({"state": "denied"})))
        }
        "challenged" => Ok(json_ok(json!({
            "state": "challenged",
            "main_nonce": row.try_get::<Option<String>, _>("main_nonce").ok().flatten(),
            "main_pub": row.try_get::<Option<String>, _>("main_pub").ok().flatten(),
        }))),
        "revealed" => Ok(json_ok(json!({"state": "revealed"}))),
        _ => Ok(json_ok(json!({"state": "waiting"}))),
    }
}

/// The main device looks up a link by the token from the QR code / link or by
/// the short code, to show what it is about to allow.
async fn link_find(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let me = me(&state, &headers).await?;
    if !me.is_main() {
        return Err(main_only());
    }
    if state.rate_limited(format!("link-find:{}", me.id), 20, 600) {
        return Err(too_many_attempts());
    }
    let row = if body.get("token").is_some_and(|v| !v.is_null()) {
        let token = str_field(&body, "token", 256)?;
        crate::database::query(
            "SELECT * FROM device_links WHERE token_hash=? AND expires_at>? AND state='waiting' AND (user_id IS NULL OR user_id=?)",
        )
        .bind(hash_token(token))
    } else {
        let code: String = str_field(&body, "code", 20)?
            .chars()
            .filter(char::is_ascii_alphanumeric)
            .map(|c| c.to_ascii_uppercase())
            .collect();
        crate::database::query(
            "SELECT * FROM device_links WHERE code=? AND expires_at>? AND state='waiting' AND (user_id IS NULL OR user_id=?)",
        )
        .bind(code)
    }
    .bind(now_iso())
    // A QR code shown by a main device belongs to its account only.
    .bind(&me.id)
    .fetch_optional(&state.db)
    .await
    .map_err(|_| db_error())?
    .ok_or_else(|| ApiError::new("This code is wrong or has expired", StatusCode::NOT_FOUND))?;
    Ok(json_ok(json!({
        "id": row.try_get::<String, _>("token_hash").unwrap_or_default(),
        "pub": row.try_get::<String, _>("pub").unwrap_or_default(),
        "user_agent": row.try_get::<Option<String>, _>("user_agent").ok().flatten(),
        "created_at": row.try_get::<String, _>("created_at").unwrap_or_default(),
        "sas_commit": row.try_get::<Option<String>, _>("sas_commit").ok().flatten(),
    })))
}

/// The main device posts its fresh nonce and ephemeral public key after reading
/// the new device's commitment. Single-use (`main_nonce IS NULL`) so the main
/// device cannot be induced to grind or replay challenges.
async fn link_challenge(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let me = me(&state, &headers).await?;
    if !me.is_main() {
        return Err(main_only());
    }
    if state.rate_limited(format!("link-challenge:{}", me.id), 20, 600) {
        return Err(too_many_attempts());
    }
    let id = str_field(&body, "id", 128)?;
    let main_nonce = b64url_32_field(&body, "main_nonce")?;
    let main_pub = b64_field(&body, "main_pub", 200)?;
    let done = crate::database::query(
        "UPDATE device_links SET main_nonce=?, main_pub=?, user_id=?, state='challenged' WHERE token_hash=? AND state='waiting' AND sas_commit IS NOT NULL AND main_nonce IS NULL AND expires_at>? AND (user_id IS NULL OR user_id=?)",
    )
    .bind(main_nonce)
    .bind(main_pub)
    .bind(&me.id)
    .bind(id)
    .bind(now_iso())
    .bind(&me.id)
    .execute(&state.db)
    .await
    .map_err(|_| db_error())?;
    if done.rows_affected() == 0 {
        return Err(ApiError::new(
            "This code is wrong or has expired",
            StatusCode::NOT_FOUND,
        ));
    }
    Ok(json_ok(json!({})))
}

/// Asked by the main device while waiting for the new device to reveal its
/// committed SAS nonce.
async fn link_challenge_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let me = me(&state, &headers).await?;
    if !me.is_main() {
        return Err(main_only());
    }
    if state.rate_limited(format!("link-challenge-status:{}", me.id), 120, 60) {
        return Err(too_many_attempts());
    }
    let id = str_field(&body, "id", 128)?;
    let row = crate::database::query(
        "SELECT state, device_nonce FROM device_links WHERE token_hash=? AND user_id=? AND expires_at>? AND state IN ('challenged','revealed')",
    )
    .bind(id)
    .bind(&me.id)
    .bind(now_iso())
    .fetch_optional(&state.db)
    .await
    .map_err(|_| db_error())?
    .ok_or_else(|| ApiError::new("This code has expired", StatusCode::GONE))?;
    let link_state: String = row.try_get("state").unwrap_or_default();
    if link_state == "revealed" {
        return Ok(json_ok(json!({
            "state": "revealed",
            "device_nonce": row.try_get::<Option<String>, _>("device_nonce").ok().flatten(),
        })));
    }
    Ok(json_ok(json!({"state": "challenged"})))
}

/// The new device reveals the nonce matching its earlier `sas_commit` once the
/// main device has posted its challenge. Single-use (`device_nonce IS NULL`).
async fn link_reveal(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let ip = super::client_ip(&headers, peer);
    if state.rate_limited(format!("link-reveal:{ip}"), 20, 600) {
        return Err(too_many_attempts());
    }
    let token = str_field(&body, "token", 256)?;
    let nonce = b64url_32_field(&body, "nonce")?;
    let done = crate::database::query(
        "UPDATE device_links SET device_nonce=?, state='revealed' WHERE token_hash=? AND state='challenged' AND device_nonce IS NULL AND expires_at>?",
    )
    .bind(nonce)
    .bind(hash_token(token))
    .bind(now_iso())
    .execute(&state.db)
    .await
    .map_err(|_| db_error())?;
    if done.rows_affected() == 0 {
        return Err(ApiError::new(
            "This code is wrong or has expired",
            StatusCode::NOT_FOUND,
        ));
    }
    Ok(json_ok(json!({})))
}

async fn link_approve(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let me = me(&state, &headers).await?;
    if !me.is_main() {
        return Err(main_only());
    }
    if state.rate_limited(format!("link-approve:{}", me.id), 20, 600) {
        return Err(too_many_attempts());
    }
    let id = str_field(&body, "id", 128)?;
    let bad = || ApiError::new("Invalid keys", StatusCode::BAD_REQUEST);
    let sealed = body.get("sealed").ok_or_else(bad)?;
    let epub = b64_field(sealed, "epub", 200).map_err(|_| bad())?;
    let iv = b64_field(sealed, "iv", 40).map_err(|_| bad())?;
    let ct = b64_field(sealed, "ct", 8000).map_err(|_| bad())?;
    let mut sanitized_sealed = json!({
        "epub": epub,
        "iv": iv,
        "ct": ct,
    });
    // Optional (web to web): the main device's contact trust store, sealed and
    // signed for the new device. The server only passes it on.
    if let Some(trust) = sealed.get("trust").filter(|v| !v.is_null()) {
        let trust_iv = b64_field(trust, "iv", 40).map_err(|_| bad())?;
        let trust_ct = b64_field(trust, "ct", MAX_LINK_TRUST_CT).map_err(|_| bad())?;
        sanitized_sealed["trust"] = json!({"iv": trust_iv, "ct": trust_ct});
    }
    // Rejects 'challenged' so approval cannot bypass the new device's nonce reveal.
    // A QR code shown by the main device belongs to its account only.
    let done = crate::database::query(
        "UPDATE device_links SET state='approved', user_id=?, sealed=? WHERE token_hash=? AND state IN ('waiting','revealed') AND expires_at>? AND (user_id IS NULL OR user_id=?)",
    )
    .bind(&me.id)
    .bind(sanitized_sealed.to_string())
    .bind(id)
    .bind(now_iso())
    .bind(&me.id)
    .execute(&state.db)
    .await
    .map_err(|_| db_error())?;
    if done.rows_affected() == 0 {
        return Err(ApiError::new(
            "This code is wrong or has expired",
            StatusCode::NOT_FOUND,
        ));
    }
    Ok(json_ok(json!({})))
}

async fn link_deny(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let me = me(&state, &headers).await?;
    if !me.is_main() {
        return Err(main_only());
    }
    if state.rate_limited(format!("link-deny:{}", me.id), 30, 600) {
        return Err(too_many_attempts());
    }
    let id = str_field(&body, "id", 128)?;
    let _ = crate::database::query(
        "UPDATE device_links SET state='denied' WHERE token_hash=? AND state IN ('waiting','challenged','revealed') AND (user_id IS NULL OR user_id=?)",
    )
    .bind(id)
    .bind(&me.id)
    .execute(&state.db)
    .await;
    Ok(json_ok(json!({})))
}

// The other way round: the main device shows a QR code and the new device
// (a phone with a camera) scans it. The QR code only holds a one-time offer;
// the new device answers it with its own public key and gets a fresh secret
// token for picking up the keys, so a photo of the QR code is not enough to
// get a session. The main device then compares the check number and seals the
// keys exactly as in the usual way (link_approve).

/// The main device asks for a QR code that a new device can scan.
async fn link_offer(State(state): State<AppState>, headers: HeaderMap) -> ApiResult<Response> {
    let me = me(&state, &headers).await?;
    if !me.is_main() {
        return Err(main_only());
    }
    if state.rate_limited(format!("link-offer:{}", me.id), 20, 600) {
        return Err(ApiError::new(
            "Too many attempts, please try again later",
            StatusCode::TOO_MANY_REQUESTS,
        ));
    }
    forget_old_requests(&state.db).await;
    let offer = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    let expires = (chrono::Utc::now() + chrono::Duration::seconds(LINK_SECONDS))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    for _ in 0..5 {
        let code = new_code();
        let inserted = crate::database::query(
            "INSERT OR IGNORE INTO device_links(token_hash,code,pub,created_at,expires_at,user_id,state) VALUES(?,?,'',?,?,?,'offer')",
        )
        .bind(hash_token(&offer))
        .bind(&code)
        .bind(now_iso())
        .bind(&expires)
        .bind(&me.id)
        .execute(&state.db)
        .await
        .map_err(|_| db_error())?;
        if inserted.rows_affected() == 1 {
            return Ok(json_ok(
                json!({"offer": offer, "code": code, "expires_in": LINK_SECONDS}),
            ));
        }
    }
    Err(db_error())
}

/// Asked by the main device while it shows the QR code: has a device scanned it?
async fn link_offer_status(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let me = me(&state, &headers).await?;
    if !me.is_main() {
        return Err(main_only());
    }
    // Asked every 2 s while the QR code is shown (10 minutes at most).
    if state.rate_limited(format!("link-offer-status:{}", me.id), 120, 60) {
        return Err(ApiError::new(
            "Too many attempts, please try again later",
            StatusCode::TOO_MANY_REQUESTS,
        ));
    }
    let code = str_field(&body, "code", 20)?;
    let row = crate::database::query(
        "SELECT * FROM device_links WHERE code=? AND user_id=? AND expires_at>? AND state IN ('offer','waiting')",
    )
    .bind(code)
    .bind(&me.id)
    .bind(now_iso())
    .fetch_optional(&state.db)
    .await
    .map_err(|_| db_error())?
    .ok_or_else(|| ApiError::new("This code has expired", StatusCode::GONE))?;
    let link_state: String = row.try_get("state").unwrap_or_default();
    if link_state == "offer" {
        return Ok(json_ok(json!({"state": "waiting"})));
    }
    Ok(json_ok(json!({
        "state": "scanned",
        "id": row.try_get::<String, _>("token_hash").unwrap_or_default(),
        "pub": row.try_get::<String, _>("pub").unwrap_or_default(),
        "user_agent": row.try_get::<Option<String>, _>("user_agent").ok().flatten(),
        "created_at": row.try_get::<String, _>("created_at").unwrap_or_default(),
        "sas_commit": row.try_get::<Option<String>, _>("sas_commit").ok().flatten(),
        "claim_mac": row.try_get::<Option<String>, _>("claim_mac").ok().flatten(),
    })))
}

/// The main device closed the QR code before anyone scanned it.
async fn link_offer_cancel(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let me = me(&state, &headers).await?;
    if !me.is_main() {
        return Err(main_only());
    }
    if state.rate_limited(format!("link-offer-cancel:{}", me.id), 30, 600) {
        return Err(too_many_attempts());
    }
    let code = str_field(&body, "code", 20)?;
    let _ = crate::database::query(
        "DELETE FROM device_links WHERE code=? AND user_id=? AND state='offer'",
    )
    .bind(code)
    .bind(&me.id)
    .execute(&state.db)
    .await;
    Ok(json_ok(json!({})))
}

/// The new device scanned the main device's QR code: it sends its public key
/// and gets its own secret token for /api/link/status (only once per QR code).
async fn link_claim(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> ApiResult<Response> {
    let ip = super::client_ip(&headers, peer);
    if state.rate_limited(format!("link-start:{ip}"), 10, 600) {
        return Err(too_many_attempts());
    }
    let offer = str_field(&body, "offer", 256)?;
    let public = b64_field(&body, "pub", 200)?;
    let sas_commit = opt_b64url_32_field(&body, "sas_commit")?;
    let claim_mac = opt_b64url_32_field(&body, "claim_mac")?;
    let token = URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>());
    let row = crate::database::query(
        "SELECT code,expires_at FROM device_links WHERE token_hash=? AND state='offer' AND expires_at>?",
    )
    .bind(hash_token(offer))
    .bind(now_iso())
    .fetch_optional(&state.db)
    .await
    .map_err(|_| db_error())?;
    let wrong = || ApiError::new("This code is wrong or has expired", StatusCode::NOT_FOUND);
    let row = row.ok_or_else(wrong)?;
    let taken = crate::database::query(
        "UPDATE device_links SET token_hash=?, pub=?, user_agent=?, created_at=?, sas_commit=?, claim_mac=?, state='waiting' WHERE token_hash=? AND state='offer' AND expires_at>?",
    )
    .bind(hash_token(&token))
    .bind(public)
    .bind(user_agent(&headers))
    .bind(now_iso())
    .bind(sas_commit)
    .bind(claim_mac)
    .bind(hash_token(offer))
    .bind(now_iso())
    .execute(&state.db)
    .await
    .map_err(|_| db_error())?;
    if taken.rows_affected() == 0 {
        return Err(wrong());
    }
    let code: String = row.try_get("code").unwrap_or_default();
    let expires: String = row.try_get("expires_at").unwrap_or_default();
    let left = chrono::DateTime::parse_from_rfc3339(&expires)
        .map(|t| (t.with_timezone(&chrono::Utc) - chrono::Utc::now()).num_seconds())
        .unwrap_or(LINK_SECONDS)
        .clamp(0, LINK_SECONDS);
    Ok(json_ok(
        json!({"token": token, "code": code, "expires_in": left}),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::to_bytes;

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        async fn new() -> (Self, AppState) {
            let dir = std::env::temp_dir().join(format!("seres-devices-{}", uuid::Uuid::new_v4()));
            let pool = crate::db::connect(&dir.join("users.db")).await.unwrap();
            (Self(dir), AppState::new(pool))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[tokio::test]
    async fn post_link_status_handles_states_and_rate_limits_by_ip() {
        let (_fix, state) = Fixture::new().await;
        crate::database::query(
            "INSERT INTO users(id,username,enc_private) VALUES('u1','alice','enc')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        let peer: SocketAddr = "198.51.100.10:1234".parse().unwrap();

        // Missing token -> 400
        let err = link_status(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({})),
        )
        .await
        .unwrap_err();
        let resp = axum::response::IntoResponse::into_response(err);
        assert_eq!(resp.status(), StatusCode::BAD_REQUEST);

        // Waiting -> 200 waiting
        let tok_wait = "waiting-token-1";
        crate::database::query("INSERT INTO device_links(token_hash,code,pub,created_at,expires_at,state) VALUES(?,'CODE1111','pub','now','2999-01-01T00:00:00Z','waiting')")
            .bind(hash_token(tok_wait))
            .execute(&state.db)
            .await
            .unwrap();
        let resp = link_status(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": tok_wait})),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["state"], "waiting");

        // Denied -> 200 denied, second call -> 410 Gone
        let tok_deny = "denied-token-1";
        crate::database::query("INSERT INTO device_links(token_hash,code,pub,created_at,expires_at,state) VALUES(?,'CODE2222','pub','now','2999-01-01T00:00:00Z','denied')")
            .bind(hash_token(tok_deny))
            .execute(&state.db)
            .await
            .unwrap();
        let resp = link_status(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": tok_deny})),
        )
        .await
        .unwrap();
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["state"], "denied");
        let err = link_status(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": tok_deny})),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::GONE
        );

        // Approved -> 200 approved with sealed + session cookie, consumed once
        let tok_ok = "approved-token-1";
        crate::database::query("INSERT INTO device_links(token_hash,code,pub,created_at,expires_at,user_id,sealed,state) VALUES(?,'CODE3333','pub','now','2999-01-01T00:00:00Z','u1',?,'approved')")
            .bind(hash_token(tok_ok))
            .bind(json!({"epub": "e", "iv": "i", "ct": "c"}).to_string())
            .execute(&state.db)
            .await
            .unwrap();
        let resp = link_status(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": tok_ok})),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        assert!(resp.headers().contains_key(header::SET_COOKIE));
        let body: Value =
            serde_json::from_slice(&to_bytes(resp.into_body(), usize::MAX).await.unwrap()).unwrap();
        assert_eq!(body["state"], "approved");
        assert_eq!(body["sealed"]["epub"], "e");

        let err = link_status(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": tok_ok})),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::GONE
        );

        // Rate limit: 60 per 60s per IP (6 calls already consumed above)
        for _ in 0..54 {
            let _ = link_status(
                State(state.clone()),
                ConnectInfo(peer),
                HeaderMap::new(),
                Json(json!({"token": tok_wait})),
            )
            .await;
        }
        let err = link_status(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": tok_wait})),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }

    async fn body_json(resp: Response) -> Value {
        serde_json::from_slice(&to_bytes(resp.into_body(), 1 << 20).await.unwrap()).unwrap()
    }

    #[tokio::test]
    async fn offer_qr_is_claimed_once_and_only_its_account_approves_it() {
        let (_fix, state) = Fixture::new().await;
        for (id, name, tok) in [("u1", "alice", "main-offer"), ("u2", "bob", "main-other")] {
            crate::database::query("INSERT INTO users(id,username,enc_private) VALUES(?,?,'enc')")
                .bind(id)
                .bind(name)
                .execute(&state.db)
                .await
                .unwrap();
            crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,?,'2999-01-01T00:00:00Z',?,1)")
                .bind(hash_token(tok))
                .bind(id)
                .bind(now_iso())
                .execute(&state.db)
                .await
                .unwrap();
            crate::database::query("UPDATE users SET main_session=? WHERE id=?")
                .bind(hash_token(tok))
                .bind(id)
                .execute(&state.db)
                .await
                .unwrap();
        }
        let cookie = |tok: &str| {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::COOKIE,
                format!("sessioncookie={tok}").parse().unwrap(),
            );
            headers
        };
        let peer: SocketAddr = "198.51.100.20:1234".parse().unwrap();

        // Without a login there is no QR code.
        let err = link_offer(State(state.clone()), HeaderMap::new())
            .await
            .unwrap_err();
        let resp = axum::response::IntoResponse::into_response(err);
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED);

        let offer = body_json(
            link_offer(State(state.clone()), cookie("main-offer"))
                .await
                .unwrap(),
        )
        .await;
        let offer_token = offer["offer"].as_str().unwrap().to_string();
        let code = offer["code"].as_str().unwrap().to_string();

        // Not scanned yet; the other account does not see it.
        let status = body_json(
            link_offer_status(
                State(state.clone()),
                cookie("main-offer"),
                Json(json!({"code": code})),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status["state"], "waiting");
        let err = link_offer_status(
            State(state.clone()),
            cookie("main-other"),
            Json(json!({"code": code})),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::GONE
        );

        // The QR code itself does not pick up anything.
        let resp = link_status(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": offer_token})),
        )
        .await
        .unwrap();
        assert_eq!(body_json(resp).await["state"], "waiting");

        // The phone scans it and gets its own token, only once.
        let claimed = body_json(
            link_claim(
                State(state.clone()),
                ConnectInfo(peer),
                HeaderMap::new(),
                Json(json!({"offer": offer_token, "pub": "cGhvbmUta2V5"})),
            )
            .await
            .unwrap(),
        )
        .await;
        let phone_token = claimed["token"].as_str().unwrap().to_string();
        assert_ne!(phone_token, offer_token);
        assert_eq!(claimed["code"], code.as_str());
        let err = link_claim(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"offer": offer_token, "pub": "b3RoZXIta2V5"})),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::NOT_FOUND
        );
        let resp = link_status(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": offer_token})),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(resp).status(),
            StatusCode::GONE
        );

        // The main device sees the phone's key.
        let status = body_json(
            link_offer_status(
                State(state.clone()),
                cookie("main-offer"),
                Json(json!({"code": code})),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(status["state"], "scanned");
        assert_eq!(status["pub"], "cGhvbmUta2V5");
        let id = status["id"].as_str().unwrap().to_string();

        let sealed = json!({"id": id, "sealed": {"epub": "e", "iv": "i", "ct": "c"}});
        // Another account's main device can't look it up or refuse it either.
        for query in [json!({"code": code}), json!({"token": phone_token})] {
            let err = link_find(State(state.clone()), cookie("main-other"), Json(query))
                .await
                .unwrap_err();
            assert_eq!(
                axum::response::IntoResponse::into_response(err).status(),
                StatusCode::NOT_FOUND
            );
        }
        link_deny(
            State(state.clone()),
            cookie("main-other"),
            Json(json!({"id": id})),
        )
        .await
        .unwrap();
        let still: String =
            crate::database::query_scalar("SELECT state FROM device_links WHERE token_hash=?")
                .bind(&id)
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(still, "waiting");
        // The own main device finds it by its code.
        let found = body_json(
            link_find(
                State(state.clone()),
                cookie("main-offer"),
                Json(json!({"code": code})),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(found["id"], id.as_str());

        // Another account's main device can't approve it.
        let err = link_approve(
            State(state.clone()),
            cookie("main-other"),
            Json(sealed.clone()),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::NOT_FOUND
        );
        link_approve(State(state.clone()), cookie("main-offer"), Json(sealed))
            .await
            .unwrap();
        let resp = link_status(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": phone_token})),
        )
        .await
        .unwrap();
        let data = body_json(resp).await;
        assert_eq!(data["state"], "approved");
        assert_eq!(data["sealed"]["ct"], "c");
    }

    #[tokio::test]
    async fn offer_can_be_cancelled_before_scanning() {
        let (_fix, state) = Fixture::new().await;
        crate::database::query(
            "INSERT INTO users(id,username,enc_private) VALUES('u1','alice','enc')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,'u1','2999-01-01T00:00:00Z',?,1)")
            .bind(hash_token("main-cancel"))
            .bind(now_iso())
            .execute(&state.db)
            .await
            .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(header::COOKIE, "sessioncookie=main-cancel".parse().unwrap());
        let offer = body_json(
            link_offer(State(state.clone()), headers.clone())
                .await
                .unwrap(),
        )
        .await;
        let code = offer["code"].as_str().unwrap().to_string();
        link_offer_cancel(State(state.clone()), headers, Json(json!({"code": code})))
            .await
            .unwrap();
        let peer: SocketAddr = "198.51.100.21:1234".parse().unwrap();
        let err = link_claim(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"offer": offer["offer"], "pub": "cGhvbmUta2V5"})),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::NOT_FOUND
        );
    }

    #[tokio::test]
    async fn link_approve_persists_only_epub_iv_ct() {
        let (_fix, state) = Fixture::new().await;
        crate::database::query(
            "INSERT INTO users(id,username,enc_private) VALUES('u1','alice','enc')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        let main_tok = "main-tok-link";
        crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,'u1','2999-01-01T00:00:00Z',?,1)")
            .bind(hash_token(main_tok))
            .bind(now_iso())
            .execute(&state.db)
            .await
            .unwrap();
        crate::database::query("UPDATE users SET main_session=? WHERE id='u1'")
            .bind(hash_token(main_tok))
            .execute(&state.db)
            .await
            .unwrap();
        crate::database::query("INSERT INTO device_links(token_hash,code,pub,created_at,expires_at,state) VALUES('dl-hash','CODE9999','pub',?,'2999-01-01T00:00:00Z','waiting')")
            .bind(now_iso())
            .execute(&state.db)
            .await
            .unwrap();

        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("sessioncookie={main_tok}").parse().unwrap(),
        );
        let resp = link_approve(
            State(state.clone()),
            headers,
            Json(json!({
                "id": "dl-hash",
                "sealed": {
                    "epub": "epub-val",
                    "iv": "iv-val",
                    "ct": "ct-val",
                    "extra": "should-be-stripped",
                    "sig": "also-stripped"
                }
            })),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let raw_sealed: String = crate::database::query_scalar(
            "SELECT sealed FROM device_links WHERE token_hash='dl-hash'",
        )
        .fetch_one(&state.db)
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&raw_sealed).unwrap();
        assert_eq!(
            parsed,
            json!({"epub": "epub-val", "iv": "iv-val", "ct": "ct-val"})
        );
    }

    #[tokio::test]
    async fn approve_passes_on_sealed_trust_store_and_rejects_bad_one() {
        let (_fix, state) = Fixture::new().await;
        crate::database::query(
            "INSERT INTO users(id,username,enc_private) VALUES('u1','alice','enc')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        let main_tok = "main-trust-session";
        crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,'u1','2999-01-01T00:00:00Z',?,1)")
            .bind(hash_token(main_tok))
            .bind(now_iso())
            .execute(&state.db)
            .await
            .unwrap();
        crate::database::query("UPDATE users SET main_session=? WHERE id='u1'")
            .bind(hash_token(main_tok))
            .execute(&state.db)
            .await
            .unwrap();
        for id in ["dl-trust-ok", "dl-trust-bad"] {
            crate::database::query("INSERT INTO device_links(token_hash,code,pub,created_at,expires_at,state) VALUES(?,?,'pub',?,'2999-01-01T00:00:00Z','waiting')")
                .bind(id)
                .bind(id.to_uppercase())
                .bind(now_iso())
                .execute(&state.db)
                .await
                .unwrap();
        }
        let headers = || {
            let mut headers = HeaderMap::new();
            headers.insert(
                header::COOKIE,
                format!("sessioncookie={main_tok}").parse().unwrap(),
            );
            headers
        };
        let resp = link_approve(
            State(state.clone()),
            headers(),
            Json(json!({
                "id": "dl-trust-ok",
                "sealed": {
                    "epub": "e", "iv": "i", "ct": "c",
                    "trust": {"iv": "ti", "ct": "tc", "extra": "stripped"}
                }
            })),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let raw: String = crate::database::query_scalar(
            "SELECT sealed FROM device_links WHERE token_hash='dl-trust-ok'",
        )
        .fetch_one(&state.db)
        .await
        .unwrap();
        let parsed: Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(
            parsed,
            json!({"epub": "e", "iv": "i", "ct": "c", "trust": {"iv": "ti", "ct": "tc"}})
        );

        let err = link_approve(
            State(state.clone()),
            headers(),
            Json(json!({
                "id": "dl-trust-bad",
                "sealed": {"epub": "e", "iv": "i", "ct": "c", "trust": {"iv": "ti"}}
            })),
        )
        .await
        .unwrap_err();
        assert_eq!(
            axum::response::IntoResponse::into_response(err).status(),
            StatusCode::BAD_REQUEST
        );
    }

    #[tokio::test]
    async fn set_main_clears_device_links_and_approve_validates_pending_window_and_extends_expiry()
    {
        let (_fix, state) = Fixture::new().await;
        crate::database::query(
            "INSERT INTO users(id,username,enc_private) VALUES('u1','alice','enc')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        let s1 = "sess-1";
        let s2 = "sess-2";
        for tok in [s1, s2] {
            crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,'u1','2999-01-01T00:00:00Z',?,1)")
                .bind(hash_token(tok))
                .bind(now_iso())
                .execute(&state.db)
                .await
                .unwrap();
        }
        crate::database::query("INSERT INTO device_links(token_hash,code,pub,created_at,expires_at,user_id,state) VALUES('dl-u1','CODE7777','pub',?,'2999-01-01T00:00:00Z','u1','waiting')")
            .bind(now_iso())
            .execute(&state.db)
            .await
            .unwrap();

        let mut h1 = HeaderMap::new();
        h1.insert(
            header::COOKIE,
            format!("sessioncookie={s1}").parse().unwrap(),
        );
        let resp = set_main(
            State(state.clone()),
            h1.clone(),
            Json(json!({"id": hash_token(s1)})),
        )
        .await
        .unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let links_left: i64 =
            crate::database::query_scalar("SELECT COUNT(*) FROM device_links WHERE user_id='u1'")
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(links_left, 0);

        // Fresh pending session within 15-min window -> approved and extended to SESSION_DAYS.
        let pend_ok = hash_token("pend-ok");
        let short_exp = (chrono::Utc::now() + chrono::Duration::minutes(10))
            .format("%Y-%m-%dT%H:%M:%SZ")
            .to_string();
        crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,'u1',?,?,0)")
            .bind(&pend_ok)
            .bind(&short_exp)
            .bind(now_iso())
            .execute(&state.db)
            .await
            .unwrap();
        let approve_ok = approve(
            State(state.clone()),
            h1.clone(),
            Json(json!({"id": pend_ok, "allow": true})),
        )
        .await
        .unwrap();
        assert_eq!(approve_ok.status(), StatusCode::OK);
        let extended_exp: String = crate::database::query_scalar(
            "SELECT expires_at FROM user_sessions WHERE token_hash=?",
        )
        .bind(&pend_ok)
        .fetch_one(&state.db)
        .await
        .unwrap();
        let almost =
            super::super::auth::iso_after((super::super::auth::SESSION_DAYS - 1) * 24 * 60 * 60);
        assert!(
            extended_exp > almost,
            "approved session expires_at {extended_exp} should be extended to ~{} days",
            super::super::auth::SESSION_DAYS
        );

        // Expired pending session (created >15m ago) -> rejected.
        let pend_old = hash_token("pend-old");
        crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,'u1','2999-01-01T00:00:00Z',?,0)")
            .bind(&pend_old)
            .bind(iso_ago(PENDING_SECONDS + 60))
            .execute(&state.db)
            .await
            .unwrap();
        let approve_old = approve(
            State(state.clone()),
            h1,
            Json(json!({"id": pend_old, "allow": true})),
        )
        .await;
        assert!(approve_old.is_err());

        // Concurrent set_main first-choice race on a separate user leaves exactly 1 main_session.
        crate::database::query(
            "INSERT INTO users(id,username,enc_private) VALUES('u2','bob','enc')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        let b1 = "bob-s1";
        let b2 = "bob-s2";
        for tok in [b1, b2] {
            crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,'u2','2999-01-01T00:00:00Z',?,1)")
                .bind(hash_token(tok))
                .bind(now_iso())
                .execute(&state.db)
                .await
                .unwrap();
        }
        let mut hb1 = HeaderMap::new();
        hb1.insert(
            header::COOKIE,
            format!("sessioncookie={b1}").parse().unwrap(),
        );
        let mut hb2 = HeaderMap::new();
        hb2.insert(
            header::COOKIE,
            format!("sessioncookie={b2}").parse().unwrap(),
        );
        let (r1, r2) = tokio::join!(
            set_main(
                State(state.clone()),
                hb1,
                Json(json!({"id": hash_token(b1)}))
            ),
            set_main(
                State(state.clone()),
                hb2,
                Json(json!({"id": hash_token(b2)}))
            ),
        );
        assert_ne!(
            r1.is_ok(),
            r2.is_ok(),
            "exactly one concurrent first-choice set_main may win"
        );
        let remaining_bob: i64 =
            crate::database::query_scalar("SELECT COUNT(*) FROM user_sessions WHERE user_id='u2'")
                .fetch_one(&state.db)
                .await
                .unwrap();
        assert_eq!(remaining_bob, 1);
    }

    async fn seed_main_user(state: &AppState, user_id: &str, username: &str, tok: &str) {
        crate::database::query("INSERT INTO users(id,username,enc_private) VALUES(?,?,'enc')")
            .bind(user_id)
            .bind(username)
            .execute(&state.db)
            .await
            .unwrap();
        crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,?,'2999-01-01T00:00:00Z',?,1)")
            .bind(hash_token(tok))
            .bind(user_id)
            .bind(now_iso())
            .execute(&state.db)
            .await
            .unwrap();
        crate::database::query("UPDATE users SET main_session=? WHERE id=?")
            .bind(hash_token(tok))
            .bind(user_id)
            .execute(&state.db)
            .await
            .unwrap();
    }

    fn cookie_header(tok: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            format!("sessioncookie={tok}").parse().unwrap(),
        );
        headers
    }

    fn b64url_32(byte: u8) -> String {
        URL_SAFE_NO_PAD.encode([byte; 32])
    }

    fn err_status(err: ApiError) -> StatusCode {
        axum::response::IntoResponse::into_response(err).status()
    }

    #[tokio::test]
    async fn sas_commit_reveal_full_flow_and_edge_cases() {
        let (_fix, state) = Fixture::new().await;
        seed_main_user(&state, "u1", "alice", "alice-main").await;
        seed_main_user(&state, "u2", "bob", "bob-main").await;
        let peer: SocketAddr = "198.51.100.30:1234".parse().unwrap();
        let alice = cookie_header("alice-main");
        let bob = cookie_header("bob-main");

        let sas_commit = b64url_32(0x11);
        let main_nonce = b64url_32(0x22);
        let device_nonce = b64url_32(0x33);
        let main_pub = URL_SAFE_NO_PAD.encode([0x44u8; 65]);
        let dev_pub = URL_SAFE_NO_PAD.encode([0x55u8; 65]);

        // Malformed sas_commit rejected on start.
        let err = link_start(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"pub": dev_pub, "sas_commit": "too-short"})),
        )
        .await
        .unwrap_err();
        assert_eq!(err_status(err), StatusCode::BAD_REQUEST);

        // Start with valid sas_commit -> find returns it.
        let started = body_json(
            link_start(
                State(state.clone()),
                ConnectInfo(peer),
                HeaderMap::new(),
                Json(json!({"pub": dev_pub, "sas_commit": sas_commit})),
            )
            .await
            .unwrap(),
        )
        .await;
        let dev_tok = started["token"].as_str().unwrap().to_string();
        let code = started["code"].as_str().unwrap().to_string();

        // Malformed non-string token rejected on find.
        let err = link_find(
            State(state.clone()),
            alice.clone(),
            Json(json!({"token": 12345})),
        )
        .await
        .unwrap_err();
        assert_eq!(err_status(err), StatusCode::BAD_REQUEST);

        let found = body_json(
            link_find(
                State(state.clone()),
                alice.clone(),
                Json(json!({"code": code})),
            )
            .await
            .unwrap(),
        )
        .await;
        let id = found["id"].as_str().unwrap().to_string();
        assert_eq!(found["sas_commit"], sas_commit.as_str());

        // Cannot reveal before challenge.
        let err = link_reveal(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": dev_tok, "nonce": device_nonce})),
        )
        .await
        .unwrap_err();
        assert_eq!(err_status(err), StatusCode::NOT_FOUND);

        // Malformed main_nonce rejected on challenge.
        let err = link_challenge(
            State(state.clone()),
            alice.clone(),
            Json(json!({"id": id, "main_nonce": "bad+char+with+plus+sign+that+is+43+chars+aa", "main_pub": main_pub})),
        )
        .await
        .unwrap_err();
        assert_eq!(err_status(err), StatusCode::BAD_REQUEST);

        // Challenge succeeds once.
        link_challenge(
            State(state.clone()),
            alice.clone(),
            Json(json!({"id": id, "main_nonce": main_nonce, "main_pub": main_pub})),
        )
        .await
        .unwrap();

        // Cannot challenge a second time (single-use main_nonce).
        let err = link_challenge(
            State(state.clone()),
            alice.clone(),
            Json(json!({"id": id, "main_nonce": b64url_32(0x99), "main_pub": main_pub})),
        )
        .await
        .unwrap_err();
        assert_eq!(err_status(err), StatusCode::NOT_FOUND);

        // Cross-account isolation on challenge_status, approve, and deny.
        let err = link_challenge_status(State(state.clone()), bob.clone(), Json(json!({"id": id})))
            .await
            .unwrap_err();
        assert_eq!(err_status(err), StatusCode::GONE);
        let err = link_approve(
            State(state.clone()),
            bob.clone(),
            Json(json!({"id": id, "sealed": {"epub": "e", "iv": "i", "ct": "c"}})),
        )
        .await
        .unwrap_err();
        assert_eq!(err_status(err), StatusCode::NOT_FOUND);
        link_deny(State(state.clone()), bob, Json(json!({"id": id})))
            .await
            .unwrap();

        // Cannot approve while still in 'challenged' state (before reveal).
        let err = link_approve(
            State(state.clone()),
            alice.clone(),
            Json(json!({"id": id, "sealed": {"epub": "e", "iv": "i", "ct": "c"}})),
        )
        .await
        .unwrap_err();
        assert_eq!(err_status(err), StatusCode::NOT_FOUND);

        // New device polls status -> sees challenged + main_nonce + main_pub.
        let st = body_json(
            link_status(
                State(state.clone()),
                ConnectInfo(peer),
                HeaderMap::new(),
                Json(json!({"token": dev_tok})),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(st["state"], "challenged");
        assert_eq!(st["main_nonce"], main_nonce.as_str());
        assert_eq!(st["main_pub"], main_pub.as_str());

        // Main device polls challenge_status -> still challenged.
        let cs = body_json(
            link_challenge_status(State(state.clone()), alice.clone(), Json(json!({"id": id})))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(cs["state"], "challenged");
        assert!(cs.get("device_nonce").is_none());

        // Reveal succeeds once; second reveal rejected.
        link_reveal(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": dev_tok, "nonce": device_nonce})),
        )
        .await
        .unwrap();
        let err = link_reveal(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": dev_tok, "nonce": b64url_32(0x77)})),
        )
        .await
        .unwrap_err();
        assert_eq!(err_status(err), StatusCode::NOT_FOUND);

        // New device status -> revealed; main challenge_status -> revealed + device_nonce.
        let st = body_json(
            link_status(
                State(state.clone()),
                ConnectInfo(peer),
                HeaderMap::new(),
                Json(json!({"token": dev_tok})),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(st["state"], "revealed");
        let cs = body_json(
            link_challenge_status(State(state.clone()), alice.clone(), Json(json!({"id": id})))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(cs["state"], "revealed");
        assert_eq!(cs["device_nonce"], device_nonce.as_str());

        // Non-base64 sealed rejected with 400.
        let err = link_approve(
            State(state.clone()),
            alice.clone(),
            Json(json!({"id": id, "sealed": {"epub": "not base64!", "iv": "i", "ct": "c"}})),
        )
        .await
        .unwrap_err();
        assert_eq!(err_status(err), StatusCode::BAD_REQUEST);

        // Valid approve succeeds after reveal; status returns approved + session.
        link_approve(
            State(state.clone()),
            alice,
            Json(json!({"id": id, "sealed": {"epub": "ZXY", "iv": "aXY", "ct": "Y3Q"}})),
        )
        .await
        .unwrap();
        let resp = link_status(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": dev_tok})),
        )
        .await
        .unwrap();
        assert!(resp.headers().contains_key(header::SET_COOKIE));
        let st = body_json(resp).await;
        assert_eq!(st["state"], "approved");
        assert_eq!(st["sealed"]["ct"], "Y3Q");
    }

    #[tokio::test]
    async fn sas_challenge_requires_commit_and_deny_works_in_challenged_and_revealed() {
        let (_fix, state) = Fixture::new().await;
        seed_main_user(&state, "u1", "alice", "alice-sas-2").await;
        let peer: SocketAddr = "198.51.100.31:1234".parse().unwrap();
        let alice = cookie_header("alice-sas-2");
        let dev_pub = URL_SAFE_NO_PAD.encode([0x12u8; 65]);
        let main_pub = URL_SAFE_NO_PAD.encode([0x34u8; 65]);

        // Legacy start without sas_commit cannot be challenged.
        let legacy = body_json(
            link_start(
                State(state.clone()),
                ConnectInfo(peer),
                HeaderMap::new(),
                Json(json!({"pub": dev_pub})),
            )
            .await
            .unwrap(),
        )
        .await;
        let legacy_found = body_json(
            link_find(
                State(state.clone()),
                alice.clone(),
                Json(json!({"code": legacy["code"]})),
            )
            .await
            .unwrap(),
        )
        .await;
        assert!(legacy_found["sas_commit"].is_null());
        let err = link_challenge(
            State(state.clone()),
            alice.clone(),
            Json(
                json!({"id": legacy_found["id"], "main_nonce": b64url_32(1), "main_pub": main_pub}),
            ),
        )
        .await
        .unwrap_err();
        assert_eq!(err_status(err), StatusCode::NOT_FOUND);

        // Deny works from 'challenged'.
        let s1 = body_json(
            link_start(
                State(state.clone()),
                ConnectInfo(peer),
                HeaderMap::new(),
                Json(json!({"pub": dev_pub, "sas_commit": b64url_32(2)})),
            )
            .await
            .unwrap(),
        )
        .await;
        let f1 = body_json(
            link_find(
                State(state.clone()),
                alice.clone(),
                Json(json!({"code": s1["code"]})),
            )
            .await
            .unwrap(),
        )
        .await;
        link_challenge(
            State(state.clone()),
            alice.clone(),
            Json(json!({"id": f1["id"], "main_nonce": b64url_32(3), "main_pub": main_pub})),
        )
        .await
        .unwrap();
        link_deny(
            State(state.clone()),
            alice.clone(),
            Json(json!({"id": f1["id"]})),
        )
        .await
        .unwrap();
        let st1 = body_json(
            link_status(
                State(state.clone()),
                ConnectInfo(peer),
                HeaderMap::new(),
                Json(json!({"token": s1["token"]})),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(st1["state"], "denied");

        // Deny works from 'revealed'.
        let s2 = body_json(
            link_start(
                State(state.clone()),
                ConnectInfo(peer),
                HeaderMap::new(),
                Json(json!({"pub": dev_pub, "sas_commit": b64url_32(4)})),
            )
            .await
            .unwrap(),
        )
        .await;
        let f2 = body_json(
            link_find(
                State(state.clone()),
                alice.clone(),
                Json(json!({"code": s2["code"]})),
            )
            .await
            .unwrap(),
        )
        .await;
        link_challenge(
            State(state.clone()),
            alice.clone(),
            Json(json!({"id": f2["id"], "main_nonce": b64url_32(5), "main_pub": main_pub})),
        )
        .await
        .unwrap();
        link_reveal(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"token": s2["token"], "nonce": b64url_32(6)})),
        )
        .await
        .unwrap();
        link_deny(State(state.clone()), alice, Json(json!({"id": f2["id"]})))
            .await
            .unwrap();
        let st2 = body_json(
            link_status(
                State(state.clone()),
                ConnectInfo(peer),
                HeaderMap::new(),
                Json(json!({"token": s2["token"]})),
            )
            .await
            .unwrap(),
        )
        .await;
        assert_eq!(st2["state"], "denied");
    }

    #[tokio::test]
    async fn claim_persists_sas_commit_and_claim_mac_for_offer_status() {
        let (_fix, state) = Fixture::new().await;
        seed_main_user(&state, "u1", "alice", "alice-claim-mac").await;
        let peer: SocketAddr = "198.51.100.32:1234".parse().unwrap();
        let alice = cookie_header("alice-claim-mac");

        let offer = body_json(
            link_offer(State(state.clone()), alice.clone())
                .await
                .unwrap(),
        )
        .await;
        let offer_tok = offer["offer"].as_str().unwrap();
        let code = offer["code"].as_str().unwrap();
        let sas_commit = b64url_32(0xaa);
        let claim_mac = b64url_32(0xbb);

        // Malformed claim_mac rejected.
        let err = link_claim(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({"offer": offer_tok, "pub": "cGhvbmUta2V5", "claim_mac": "bad"})),
        )
        .await
        .unwrap_err();
        assert_eq!(err_status(err), StatusCode::BAD_REQUEST);

        link_claim(
            State(state.clone()),
            ConnectInfo(peer),
            HeaderMap::new(),
            Json(json!({
                "offer": offer_tok,
                "pub": "cGhvbmUta2V5",
                "sas_commit": sas_commit,
                "claim_mac": claim_mac,
            })),
        )
        .await
        .unwrap();

        let status = body_json(
            link_offer_status(State(state.clone()), alice, Json(json!({"code": code})))
                .await
                .unwrap(),
        )
        .await;
        assert_eq!(status["state"], "scanned");
        assert_eq!(status["sas_commit"], sas_commit.as_str());
        assert_eq!(status["claim_mac"], claim_mac.as_str());
    }
}
