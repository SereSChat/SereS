//! Admin panel API. Runs only in the separate admin container
//! (`SERES_MODE=admin`, see deploy/setup-admin.sh), never on the chat server.
//!
//! Sign-in is Microsoft Entra ID (OpenID Connect, authorization code flow with
//! PKCE, confidential client) and only for accounts of one organization
//! (`ADMIN_ENTRA_TENANT_ID`, a tenant GUID; "common" and friends are refused).
//! Even inside the organization, only listed accounts (`ADMIN_ALLOWED_OIDS`)
//! or holders of an app role (`ADMIN_REQUIRED_ROLE`) get in; without either
//! the panel stays locked. The ID token's signature is checked against
//! Microsoft's published keys, plus issuer, audience, tenant, expiry and nonce.
//!
//! Admin sessions: random token in an HttpOnly, SameSite=Strict cookie
//! (`__Host-` prefix on HTTPS), stored only as a hash, 2 hours at most and
//! 30 minutes idle. Changes need a CSRF header. Deleting and 2FA resets need a
//! sign-in from the last 15 minutes. Every action is written to an audit log.

use super::{error, json_ok, json_response};
use crate::api::auth::{cookie_value, hash_token, iso_after, now_iso};
use crate::state::AppState;
use axum::{
    Json, Router,
    extract::{ConnectInfo, Path, Query, State},
    http::{HeaderMap, HeaderValue, StatusCode, header},
    response::{IntoResponse, Response},
    routing::{get, post},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    net::{IpAddr, SocketAddr},
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};
use subtle::ConstantTimeEq;

const SESSION_MAX_SECONDS: i64 = 2 * 3600;
const SESSION_IDLE_SECONDS: i64 = 30 * 60;
const FRESH_LOGIN_SECONDS: i64 = 15 * 60;
const LOGIN_STATE_SECONDS: i64 = 10 * 60;
/// Every failed sign-in ends here, whatever the reason (wrong account, not an
/// admin, expired, blocked IP, ...): the page only says "not authorized". The
/// reason is in the audit log and the server log.
const DENIED: &str = "/?error=unauthorized";
const PAGE_SIZE: i64 = 50;

fn started() -> &'static Instant {
    static STARTED: OnceLock<Instant> = OnceLock::new();
    STARTED.get_or_init(Instant::now)
}

pub fn router() -> Router<AppState> {
    started();
    Router::new()
        .route("/api/admin/auth/login", get(login_start))
        .route("/api/admin/auth/callback", get(login_callback))
        .route("/api/admin/session", get(session_info))
        .route("/api/admin/logout", post(logout))
        .route(
            "/api/admin/sessions/revoke_all",
            post(revoke_all_admin_sessions),
        )
        .route("/api/admin/stats", get(stats))
        .route("/api/admin/users", get(list_users))
        .route("/api/admin/users/{id}", get(user_detail))
        .route("/api/admin/users/{id}/logout_all", post(user_logout_all))
        .route(
            "/api/admin/users/{id}/sessions/{session}/delete",
            post(user_logout_one),
        )
        .route("/api/admin/users/{id}/ban", post(user_ban))
        .route("/api/admin/users/{id}/unban", post(user_unban))
        .route("/api/admin/users/{id}/reset_2fa", post(user_reset_2fa))
        .route("/api/admin/users/{id}/send_reset", post(user_send_reset))
        .route(
            "/api/admin/users/{id}/reset_profile",
            post(user_reset_profile),
        )
        .route("/api/admin/users/{id}/delete", post(user_delete))
        .route("/api/admin/groups", get(list_groups))
        .route("/api/admin/groups/{id}", get(group_detail))
        .route("/api/admin/groups/{id}/delete", post(group_delete))
        .route("/api/admin/audit", get(audit_log))
        .route("/api/admin/stats/history", get(stats_history))
        .route("/api/admin/users/{id}/email", post(user_set_email))
        .route(
            "/api/admin/users/{id}/display_name",
            post(user_set_display_name),
        )
        .route("/api/admin/users/{id}/export", get(user_export))
        .route("/api/admin/system", get(system_info))
        .route("/api/admin/system/cleanup", post(system_cleanup))
        .route("/api/admin/status", get(status_info))
        .route("/api/admin/status/check", post(status_check))
        .route("/api/admin/store", get(store_info))
        .route("/api/admin/store/check", post(store_check))
        .route("/api/admin/store/release", post(store_release))
        .route("/api/admin/admin_sessions", get(list_admin_sessions))
        .route(
            "/api/admin/admin_sessions/{id}/delete",
            post(delete_admin_session),
        )
        .route("/api/admin/users/create", post(user_create))
        .route(
            "/api/admin/users/{id}/temp_password",
            post(user_temp_password),
        )
        .route("/api/admin/moderation/reports", get(list_reports))
        .route(
            "/api/admin/moderation/reports/{id}/update",
            post(update_report),
        )
        .route(
            "/api/admin/moderation/reports/{id}/delete",
            post(delete_report),
        )
}

/// Stricter headers than the chat server: the admin page loads nothing from
/// other sites and can never be shown inside a frame (no clickjacking).
pub async fn admin_headers(
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> Response {
    let mut response = next.run(request).await;
    let headers = response.headers_mut();
    headers.insert(
        "Content-Security-Policy",
        HeaderValue::from_static(
            "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'",
        ),
    );
    headers.insert("X-Frame-Options", HeaderValue::from_static("DENY"));
    headers.insert(
        "Cross-Origin-Opener-Policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "Cross-Origin-Resource-Policy",
        HeaderValue::from_static("same-origin"),
    );
    headers.insert(
        "Permissions-Policy",
        HeaderValue::from_static("camera=(), microphone=(), geolocation=(), display-capture=()"),
    );
    response
}

// ---------------------------------------------------------------- settings

#[derive(Clone, Debug)]
pub(crate) struct EntraConfig {
    tenant: String,
    client_id: String,
    client_secret: String,
    /// Origin of the admin panel, e.g. https://admin.example.com
    origin: String,
    https: bool,
    allowed_oids: Vec<String>,
    required_role: Option<String>,
    allowed_ips: Vec<IpAddr>,
}

impl EntraConfig {
    fn redirect_uri(&self) -> String {
        format!("{}/api/admin/auth/callback", self.origin)
    }
    fn authority(&self) -> String {
        format!("https://login.microsoftonline.com/{}", self.tenant)
    }
    fn issuer(&self) -> String {
        format!("https://login.microsoftonline.com/{}/v2.0", self.tenant)
    }
}

fn setting(name: &str) -> Option<String> {
    std::env::var(name)
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| !v.is_empty())
}

fn guid(value: &str) -> Option<String> {
    uuid::Uuid::parse_str(value)
        .ok()
        .map(|id| id.hyphenated().to_string())
}

/// The admin panel's settings, or why it is locked.
pub(crate) fn config() -> Result<EntraConfig, &'static str> {
    config_from(&setting)
}

fn config_from(get: &dyn Fn(&str) -> Option<String>) -> Result<EntraConfig, &'static str> {
    let tenant = get("ADMIN_ENTRA_TENANT_ID")
        .and_then(|v| guid(&v))
        .ok_or("ADMIN_ENTRA_TENANT_ID must be the tenant ID (a GUID) of your organization")?;
    let client_id = get("ADMIN_ENTRA_CLIENT_ID")
        .and_then(|v| guid(&v))
        .ok_or("ADMIN_ENTRA_CLIENT_ID must be the application (client) ID (a GUID)")?;
    let client_secret =
        get("ADMIN_ENTRA_CLIENT_SECRET").ok_or("ADMIN_ENTRA_CLIENT_SECRET is missing")?;
    let public = get("ADMIN_PUBLIC_URL").ok_or("ADMIN_PUBLIC_URL is missing")?;
    let url = url::Url::parse(&public).map_err(|_| "ADMIN_PUBLIC_URL is not a valid URL")?;
    let local = matches!(url.host(), Some(url::Host::Domain("localhost")))
        || matches!(url.host(), Some(url::Host::Ipv4(ip)) if ip.is_loopback())
        || matches!(url.host(), Some(url::Host::Ipv6(ip)) if ip.is_loopback());
    let https = url.scheme() == "https";
    if !https && !(url.scheme() == "http" && local) {
        return Err("ADMIN_PUBLIC_URL must use https:// (http:// only for localhost)");
    }
    let allowed_oids: Vec<String> = get("ADMIN_ALLOWED_OIDS")
        .unwrap_or_default()
        .split(',')
        .filter_map(|v| guid(v.trim()))
        .collect();
    let required_role = get("ADMIN_REQUIRED_ROLE");
    if allowed_oids.is_empty() && required_role.is_none() {
        return Err("Set ADMIN_ALLOWED_OIDS and/or ADMIN_REQUIRED_ROLE");
    }
    let mut allowed_ips = Vec::new();
    for item in get("ADMIN_ALLOWED_IPS").unwrap_or_default().split(',') {
        let item = item.trim();
        if item.is_empty() {
            continue;
        }
        allowed_ips.push(
            item.parse::<IpAddr>()
                .map_err(|_| "ADMIN_ALLOWED_IPS contains an invalid address")?,
        );
    }
    Ok(EntraConfig {
        tenant,
        client_id,
        client_secret,
        origin: url.origin().ascii_serialization(),
        https,
        allowed_oids,
        required_role,
        allowed_ips,
    })
}

// ---------------------------------------------------------------- helpers

fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

fn eq(a: &str, b: &str) -> bool {
    a.len() == b.len() && bool::from(a.as_bytes().ct_eq(b.as_bytes()))
}

fn flow_cookie_name(cfg: &EntraConfig) -> &'static str {
    // __Host-: only this exact origin can set it (no cookie from a sibling
    // subdomain to slip a foreign sign-in into the admin's browser).
    if cfg.https {
        "__Host-seres_admin_flow"
    } else {
        "seres_admin_flow"
    }
}

fn session_cookie_name(cfg: &EntraConfig) -> &'static str {
    if cfg.https {
        "__Host-seres_admin"
    } else {
        "seres_admin"
    }
}

fn cookie(
    name: &str,
    value: &str,
    path: &str,
    same_site: &str,
    max_age: i64,
    https: bool,
) -> String {
    let mut raw =
        format!("{name}={value}; HttpOnly; SameSite={same_site}; Path={path}; Max-Age={max_age}");
    if https {
        raw.push_str("; Secure");
    }
    raw
}

fn redirect(location: &str) -> Response {
    let mut response = StatusCode::SEE_OTHER.into_response();
    if let Ok(value) = HeaderValue::from_str(location) {
        response.headers_mut().insert(header::LOCATION, value);
    }
    response
}

fn add_cookie(response: &mut Response, raw: &str) {
    if let Ok(value) = HeaderValue::from_str(raw) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn fail(message: &str, code: &str, status: StatusCode) -> Response {
    json_response(
        status,
        json!({"success": false, "message": message, "code": code}),
    )
}

fn db_error() -> Response {
    error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR)
}

fn ip_allowed(cfg: &EntraConfig, ip: IpAddr) -> bool {
    // ::ffff:1.2.3.4 (IPv4 on an IPv6 socket) counts as 1.2.3.4.
    let ip = ip.to_canonical();
    cfg.allowed_ips.is_empty() || cfg.allowed_ips.iter().any(|a| a.to_canonical() == ip)
}

fn seconds_since(iso: &str) -> i64 {
    chrono::DateTime::parse_from_rfc3339(iso)
        .map(|t| (chrono::Utc::now() - t.with_timezone(&chrono::Utc)).num_seconds())
        .unwrap_or(i64::MAX)
}

/// Escapes LIKE wildcards in a search text.
fn like_pattern(q: &str) -> String {
    let mut out = String::from("%");
    for c in q.chars().take(100) {
        if matches!(c, '%' | '_' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('%');
    out
}

#[derive(Clone, Debug)]
struct Admin {
    token_hash: String,
    oid: String,
    name: String,
    created_at: String,
    ip: IpAddr,
}

impl Admin {
    fn fresh(&self) -> bool {
        seconds_since(&self.created_at) <= FRESH_LOGIN_SECONDS
    }
}

async fn audit(
    state: &AppState,
    admin: Option<&Admin>,
    ip: IpAddr,
    action: &str,
    target: Option<&str>,
    detail: Option<&str>,
) {
    let _ = crate::database::query(
        "INSERT INTO admin_audit(at,admin_oid,admin_name,action,target,detail,ip) VALUES(?,?,?,?,?,?,?)",
    )
    .bind(now_iso())
    .bind(admin.map(|a| a.oid.clone()))
    .bind(admin.map(|a| a.name.clone()))
    .bind(action)
    .bind(target)
    .bind(detail.map(|d| d.chars().take(500).collect::<String>()))
    .bind(ip.to_string())
    .execute(&state.db)
    .await;
    tracing::info!(
        action,
        target,
        admin = admin.map(|a| a.oid.as_str()),
        "admin audit"
    );
}

/// The signed-in admin of this request. `write` also checks the CSRF header.
async fn require_admin(
    state: &AppState,
    headers: &HeaderMap,
    peer: SocketAddr,
    write: bool,
) -> Result<Admin, Response> {
    let cfg = config().map_err(|_| {
        fail(
            "Admin panel is not configured",
            "not_configured",
            StatusCode::SERVICE_UNAVAILABLE,
        )
    })?;
    require_admin_with(state, headers, peer, write, &cfg).await
}

async fn require_admin_with(
    state: &AppState,
    headers: &HeaderMap,
    peer: SocketAddr,
    write: bool,
    cfg: &EntraConfig,
) -> Result<Admin, Response> {
    let ip = super::client_ip(headers, peer);
    if !ip_allowed(cfg, ip) {
        return Err(fail("Access denied", "ip", StatusCode::FORBIDDEN));
    }
    let unauthorized = || fail("Not signed in", "login", StatusCode::UNAUTHORIZED);
    let token = cookie_value(headers, session_cookie_name(cfg)).ok_or_else(unauthorized)?;
    let token_hash = hash_token(&token);
    let row =
        crate::database::query("SELECT * FROM admin_sessions WHERE token_hash=? AND expires_at>?")
            .bind(&token_hash)
            .bind(now_iso())
            .fetch_optional(&state.db)
            .await
            .map_err(|_| db_error())?
            .ok_or_else(unauthorized)?;
    let last_seen: String = row.try_get("last_seen").unwrap_or_default();
    let oid: String = row.try_get("oid").unwrap_or_default();
    // Idle too long, or the account is no longer allowed: sign in again.
    let still_allowed = cfg.allowed_oids.is_empty() || cfg.allowed_oids.contains(&oid);
    if seconds_since(&last_seen) > SESSION_IDLE_SECONDS || !still_allowed {
        let _ = crate::database::query("DELETE FROM admin_sessions WHERE token_hash=?")
            .bind(&token_hash)
            .execute(&state.db)
            .await;
        return Err(unauthorized());
    }
    if write {
        // Changes only from the admin page itself.
        let origin = headers
            .get(header::ORIGIN)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !eq(origin, &cfg.origin) {
            return Err(fail("Invalid request", "origin", StatusCode::FORBIDDEN));
        }
        let csrf: String = row.try_get("csrf").unwrap_or_default();
        let sent = headers
            .get("x-admin-csrf")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("");
        if !eq(sent, &csrf) {
            return Err(fail("Invalid request", "csrf", StatusCode::FORBIDDEN));
        }
    }
    if seconds_since(&last_seen) >= 20 {
        let _ = crate::database::query("UPDATE admin_sessions SET last_seen=? WHERE token_hash=?")
            .bind(now_iso())
            .bind(&token_hash)
            .execute(&state.db)
            .await;
    }
    Ok(Admin {
        token_hash,
        oid,
        name: row
            .try_get::<Option<String>, _>("name")
            .ok()
            .flatten()
            .unwrap_or_default(),
        created_at: row.try_get("created_at").unwrap_or_default(),
        ip,
    })
}

fn need_fresh(admin: &Admin) -> Result<(), Response> {
    if admin.fresh() {
        Ok(())
    } else {
        Err(fail(
            "Please sign in again to confirm this action",
            "reauth",
            StatusCode::UNAUTHORIZED,
        ))
    }
}

macro_rules! admin_or_return {
    ($state:expr, $headers:expr, $peer:expr, $write:expr) => {
        match require_admin(&$state, &$headers, $peer, $write).await {
            Ok(admin) => admin,
            Err(response) => return response,
        }
    };
}

// ---------------------------------------------------------------- sign-in

async fn login_start(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let cfg = match config() {
        Ok(cfg) => cfg,
        Err(_) => return redirect(DENIED),
    };
    let ip = super::client_ip(&headers, peer);
    if !ip_allowed(&cfg, ip) {
        return redirect(DENIED);
    }
    if state.rate_limited(format!("admin-login:{ip}"), 20, 600) {
        return redirect(DENIED);
    }
    let flow_state = random_token();
    let nonce = random_token();
    let verifier = random_token();
    let now = now_iso();
    let _ = crate::database::query("DELETE FROM admin_login_states WHERE expires_at<?")
        .bind(&now)
        .execute(&state.db)
        .await;
    if crate::database::query(
        "INSERT INTO admin_login_states(state_hash,nonce,verifier,created_at,expires_at) VALUES(?,?,?,?,?)",
    )
    .bind(hash_token(&flow_state))
    .bind(&nonce)
    .bind(&verifier)
    .bind(&now)
    .bind(iso_after(LOGIN_STATE_SECONDS))
    .execute(&state.db)
    .await
    .is_err()
    {
        return redirect(DENIED);
    }
    let mut url = match url::Url::parse(&format!("{}/oauth2/v2.0/authorize", cfg.authority())) {
        Ok(url) => url,
        Err(_) => return redirect(DENIED),
    };
    url.query_pairs_mut()
        .append_pair("client_id", &cfg.client_id)
        .append_pair("response_type", "code")
        .append_pair("redirect_uri", &cfg.redirect_uri())
        .append_pair("response_mode", "query")
        .append_pair("scope", "openid profile")
        .append_pair("state", &flow_state)
        .append_pair("nonce", &nonce)
        .append_pair("code_challenge", &pkce_challenge(&verifier))
        .append_pair("code_challenge_method", "S256")
        // Always ask for the password (and MFA) again, no silent sign-in.
        .append_pair("prompt", "login");
    let mut response = redirect(url.as_str());
    // Ties the answer from Microsoft to this browser (no login CSRF). Lax so
    // it comes along on the redirect back from login.microsoftonline.com.
    add_cookie(
        &mut response,
        &cookie(
            flow_cookie_name(&cfg),
            &flow_state,
            "/",
            "Lax",
            LOGIN_STATE_SECONDS,
            cfg.https,
        ),
    );
    response
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

async fn login_callback(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let cfg = match config() {
        Ok(cfg) => cfg,
        Err(_) => return redirect(DENIED),
    };
    callback_with(&state, peer, &headers, query, &cfg).await
}

async fn callback_with(
    state: &AppState,
    peer: SocketAddr,
    headers: &HeaderMap,
    query: CallbackQuery,
    cfg: &EntraConfig,
) -> Response {
    let ip = super::client_ip(headers, peer);
    if !ip_allowed(cfg, ip) {
        return redirect(DENIED);
    }
    if state.rate_limited(format!("admin-callback:{ip}"), 20, 600) {
        return redirect(DENIED);
    }
    let clear_flow = cookie(flow_cookie_name(cfg), "", "/", "Lax", 0, cfg.https);
    let done = |location: &str| {
        let mut response = redirect(location);
        add_cookie(&mut response, &clear_flow);
        response
    };
    let (Some(code), Some(flow_state)) = (query.code.as_deref(), query.state.as_deref()) else {
        let reason = if query.error.is_some() {
            "denied"
        } else {
            "invalid"
        };
        audit(state, None, ip, "login_failed", None, Some(reason)).await;
        return done(DENIED);
    };
    let cookie_state = cookie_value(headers, flow_cookie_name(cfg)).unwrap_or_default();
    if code.is_empty()
        || code.len() > 4096
        || flow_state.is_empty()
        || flow_state.len() > 128
        || !eq(&cookie_state, flow_state)
    {
        audit(
            state,
            None,
            ip,
            "login_failed",
            None,
            Some("state mismatch"),
        )
        .await;
        return done(DENIED);
    }
    // One use only.
    let row = crate::database::query(
        "DELETE FROM admin_login_states WHERE state_hash=? AND expires_at>? RETURNING nonce,verifier",
    )
    .bind(hash_token(flow_state))
    .bind(now_iso())
    .fetch_optional(&state.db)
    .await;
    let Ok(Some(row)) = row else {
        audit(
            state,
            None,
            ip,
            "login_failed",
            None,
            Some("unknown or expired state"),
        )
        .await;
        return done(DENIED);
    };
    let nonce: String = row.try_get("nonce").unwrap_or_default();
    let verifier: String = row.try_get("verifier").unwrap_or_default();
    let id_token = match exchange_code(cfg, code, &verifier).await {
        Ok(token) => token,
        Err(reason) => {
            audit(state, None, ip, "login_failed", None, Some(reason)).await;
            return done(DENIED);
        }
    };
    let claims = match verify_id_token(cfg, &id_token, &nonce).await {
        Ok(claims) => claims,
        Err(reason) => {
            audit(state, None, ip, "login_failed", None, Some(reason)).await;
            return done(DENIED);
        }
    };
    let oid = claims["oid"].as_str().unwrap_or_default().to_owned();
    let name = claims["name"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(200)
        .collect::<String>();
    let upn = claims["preferred_username"]
        .as_str()
        .unwrap_or_default()
        .chars()
        .take(200)
        .collect::<String>();
    if !authorized(cfg, &claims) {
        audit(
            state,
            None,
            ip,
            "login_denied",
            Some(&oid),
            Some(&format!("{name} <{upn}> is not an admin")),
        )
        .await;
        return done(DENIED);
    }
    let token = random_token();
    let csrf = random_token();
    let now = now_iso();
    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|v| v.to_str().ok())
        .map(|v| v.chars().take(300).collect::<String>());
    let _ = crate::database::query("DELETE FROM admin_sessions WHERE expires_at<?")
        .bind(&now)
        .execute(&state.db)
        .await;
    if crate::database::query(
        "INSERT INTO admin_sessions(token_hash,csrf,oid,name,upn,ip,user_agent,created_at,expires_at,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?)",
    )
    .bind(hash_token(&token))
    .bind(&csrf)
    .bind(&oid)
    .bind(&name)
    .bind(&upn)
    .bind(ip.to_string())
    .bind(user_agent)
    .bind(&now)
    .bind(iso_after(SESSION_MAX_SECONDS))
    .bind(&now)
    .execute(&state.db)
    .await
    .is_err()
    {
        return done(DENIED);
    }
    let admin = Admin {
        token_hash: hash_token(&token),
        oid: oid.clone(),
        name: name.clone(),
        created_at: now,
        ip,
    };
    audit(state, Some(&admin), ip, "login", None, Some(&upn)).await;
    let mut response = done("/");
    add_cookie(
        &mut response,
        &cookie(
            session_cookie_name(cfg),
            &token,
            "/",
            "Strict",
            SESSION_MAX_SECONDS,
            cfg.https,
        ),
    );
    response
}

fn http_client() -> &'static reqwest::Client {
    static CLIENT: OnceLock<reqwest::Client> = OnceLock::new();
    CLIENT.get_or_init(|| {
        reqwest::Client::builder()
            .timeout(Duration::from_secs(10))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .unwrap_or_default()
    })
}

async fn read_json(response: reqwest::Response) -> Result<Value, &'static str> {
    if response
        .content_length()
        .is_some_and(|len| len > 256 * 1024)
    {
        return Err("response too large");
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|_| "could not read response")?;
    if bytes.len() > 256 * 1024 {
        return Err("response too large");
    }
    serde_json::from_slice(&bytes).map_err(|_| "invalid JSON from Microsoft")
}

async fn exchange_code(
    cfg: &EntraConfig,
    code: &str,
    verifier: &str,
) -> Result<String, &'static str> {
    let body = url::form_urlencoded::Serializer::new(String::new())
        .append_pair("client_id", &cfg.client_id)
        .append_pair("client_secret", &cfg.client_secret)
        .append_pair("grant_type", "authorization_code")
        .append_pair("code", code)
        .append_pair("redirect_uri", &cfg.redirect_uri())
        .append_pair("code_verifier", verifier)
        .append_pair("scope", "openid profile")
        .finish();
    let response = http_client()
        .post(format!("{}/oauth2/v2.0/token", cfg.authority()))
        .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded")
        .body(body)
        .send()
        .await
        .map_err(|_| "token endpoint unreachable")?;
    let ok = response.status().is_success();
    let value = read_json(response).await?;
    if !ok {
        tracing::warn!(error = ?value.get("error"), "admin sign-in: token request refused");
        return Err("token request refused");
    }
    value["id_token"]
        .as_str()
        .map(str::to_owned)
        .ok_or("no id_token in response")
}

#[derive(Clone)]
struct Jwk {
    kid: String,
    n: Vec<u8>,
    e: Vec<u8>,
}

struct KeyCache {
    tenant: String,
    fetched: Instant,
    keys: Vec<Jwk>,
}

fn key_cache() -> &'static Mutex<Option<KeyCache>> {
    static CACHE: OnceLock<Mutex<Option<KeyCache>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn parse_jwks(value: &Value) -> Vec<Jwk> {
    value["keys"]
        .as_array()
        .map(|keys| {
            keys.iter()
                .filter(|k| k["kty"] == "RSA" && k.get("use").is_none_or(|u| u == "sig"))
                .filter_map(|k| {
                    Some(Jwk {
                        kid: k["kid"].as_str()?.to_owned(),
                        n: URL_SAFE_NO_PAD.decode(k["n"].as_str()?).ok()?,
                        e: URL_SAFE_NO_PAD.decode(k["e"].as_str()?).ok()?,
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

/// Microsoft's signing key `kid`, from a cache refreshed hourly (or when an
/// unknown key shows up, at most every 5 minutes).
async fn signing_key(cfg: &EntraConfig, kid: &str) -> Result<Jwk, &'static str> {
    let cached = {
        let cache = key_cache().lock().unwrap_or_else(|p| p.into_inner());
        cache.as_ref().filter(|c| c.tenant == cfg.tenant).map(|c| {
            (
                c.fetched.elapsed(),
                c.keys.iter().find(|k| k.kid == kid).cloned(),
            )
        })
    };
    match cached {
        Some((age, Some(key))) if age < Duration::from_secs(3600) => return Ok(key),
        Some((age, None)) if age < Duration::from_secs(300) => return Err("unknown signing key"),
        _ => {}
    }
    let response = http_client()
        .get(format!("{}/discovery/v2.0/keys", cfg.authority()))
        .send()
        .await
        .map_err(|_| "key endpoint unreachable")?;
    if !response.status().is_success() {
        return Err("key endpoint failed");
    }
    let keys = parse_jwks(&read_json(response).await?);
    let found = keys.iter().find(|k| k.kid == kid).cloned();
    *key_cache().lock().unwrap_or_else(|p| p.into_inner()) = Some(KeyCache {
        tenant: cfg.tenant.clone(),
        fetched: Instant::now(),
        keys,
    });
    found.ok_or("unknown signing key")
}

struct JwtParts {
    header: Value,
    claims: Value,
    signed: String,
    signature: Vec<u8>,
}

fn split_jwt(token: &str) -> Result<JwtParts, &'static str> {
    if token.len() > 16 * 1024 {
        return Err("token too large");
    }
    let mut parts = token.split('.');
    let (Some(h), Some(c), Some(s), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("malformed token");
    };
    let decode = |part: &str| URL_SAFE_NO_PAD.decode(part).map_err(|_| "malformed token");
    let header: Value = serde_json::from_slice(&decode(h)?).map_err(|_| "malformed token")?;
    let claims: Value = serde_json::from_slice(&decode(c)?).map_err(|_| "malformed token")?;
    Ok(JwtParts {
        header,
        claims,
        signed: format!("{h}.{c}"),
        signature: decode(s)?,
    })
}

fn verify_signature(parts: &JwtParts, key: &Jwk) -> Result<(), &'static str> {
    ring::signature::RsaPublicKeyComponents {
        n: &key.n,
        e: &key.e,
    }
    .verify(
        &ring::signature::RSA_PKCS1_2048_8192_SHA256,
        parts.signed.as_bytes(),
        &parts.signature,
    )
    .map_err(|_| "bad signature")
}

async fn verify_id_token(
    cfg: &EntraConfig,
    token: &str,
    nonce: &str,
) -> Result<Value, &'static str> {
    let parts = split_jwt(token)?;
    // Only RS256: no "none", no HMAC with a public key as secret.
    if parts.header["alg"] != "RS256" {
        return Err("unexpected token algorithm");
    }
    let kid = parts.header["kid"].as_str().ok_or("token without key id")?;
    let key = signing_key(cfg, kid).await?;
    verify_signature(&parts, &key)?;
    check_claims(cfg, &parts.claims, nonce, chrono::Utc::now().timestamp())?;
    Ok(parts.claims)
}

/// Checks the ID token's content (the signature is checked before).
fn check_claims(
    cfg: &EntraConfig,
    claims: &Value,
    nonce: &str,
    now: i64,
) -> Result<(), &'static str> {
    const SKEW: i64 = 120;
    if claims["iss"].as_str() != Some(cfg.issuer().as_str()) {
        return Err("wrong issuer");
    }
    let audience_ok = match &claims["aud"] {
        Value::String(aud) => aud == &cfg.client_id,
        Value::Array(list) => list.len() == 1 && list[0] == cfg.client_id.as_str(),
        _ => false,
    };
    if !audience_ok {
        return Err("wrong audience");
    }
    if claims["tid"].as_str().and_then(guid).as_deref() != Some(cfg.tenant.as_str()) {
        return Err("account from another organization");
    }
    // Guests (accounts from other organizations invited into this one) carry
    // their home organization in "idp". Only the organization's own accounts.
    if let Some(idp) = claims["idp"].as_str()
        && idp != cfg.issuer()
        && idp != format!("https://sts.windows.net/{}/", cfg.tenant)
    {
        return Err("guest account");
    }
    let exp = claims["exp"].as_i64().ok_or("no expiry")?;
    if exp + SKEW < now {
        return Err("token expired");
    }
    if claims["nbf"].as_i64().is_some_and(|nbf| nbf - SKEW > now)
        || claims["iat"]
            .as_i64()
            .is_none_or(|iat| iat - SKEW > now || now - iat > 3600)
    {
        return Err("token not valid now");
    }
    if !claims["nonce"].as_str().is_some_and(|n| eq(n, nonce)) {
        return Err("wrong nonce");
    }
    if claims["oid"].as_str().and_then(guid).is_none() {
        return Err("no object id");
    }
    Ok(())
}

fn authorized(cfg: &EntraConfig, claims: &Value) -> bool {
    let oid = claims["oid"].as_str().and_then(guid).unwrap_or_default();
    let listed = cfg.allowed_oids.is_empty() || cfg.allowed_oids.contains(&oid);
    let has_role = match &cfg.required_role {
        None => true,
        Some(role) => claims["roles"]
            .as_array()
            .is_some_and(|roles| roles.iter().any(|r| r.as_str() == Some(role.as_str()))),
    };
    listed && has_role
}

async fn session_info(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    // Why it is not configured is only in the server log, not for visitors.
    if config().is_err() {
        return json_ok(json!({"configured": false, "logged_in": false}));
    }
    match require_admin(&state, &headers, peer, false).await {
        Ok(admin) => {
            let row = crate::database::query(
                "SELECT csrf,upn,expires_at FROM admin_sessions WHERE token_hash=?",
            )
            .bind(&admin.token_hash)
            .fetch_optional(&state.db)
            .await
            .ok()
            .flatten();
            let Some(row) = row else { return db_error() };
            json_ok(json!({
                "configured": true,
                "logged_in": true,
                "name": admin.name,
                "upn": row.try_get::<Option<String>, _>("upn").ok().flatten(),
                "oid": admin.oid,
                "csrf": row.try_get::<String, _>("csrf").unwrap_or_default(),
                "expires_at": row.try_get::<String, _>("expires_at").unwrap_or_default(),
                "fresh": admin.fresh(),
            }))
        }
        Err(_) => json_ok(json!({"configured": true, "logged_in": false})),
    }
}

async fn logout(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    let _ = crate::database::query("DELETE FROM admin_sessions WHERE token_hash=?")
        .bind(&admin.token_hash)
        .execute(&state.db)
        .await;
    audit(&state, Some(&admin), admin.ip, "logout", None, None).await;
    let mut response = json_ok(json!({}));
    if let Ok(cfg) = config() {
        add_cookie(
            &mut response,
            &cookie(session_cookie_name(&cfg), "", "/", "Strict", 0, cfg.https),
        );
    }
    response
}

async fn revoke_all_admin_sessions(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    if let Err(response) = need_fresh(&admin) {
        return response;
    }
    let _ = crate::database::query("DELETE FROM admin_sessions")
        .execute(&state.db)
        .await;
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "revoke_admin_sessions",
        None,
        None,
    )
    .await;
    json_ok(json!({}))
}

// ---------------------------------------------------------------- overview

async fn count(state: &AppState, sql: &str, binds: &[&str]) -> i64 {
    let mut query = crate::database::query_scalar::<i64>(sql);
    for bind in binds {
        query = query.bind(*bind);
    }
    query.fetch_one(&state.db).await.unwrap_or(0)
}

async fn stats(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let _admin = admin_or_return!(state, headers, peer, false);
    let now = now_iso();
    let day = iso_after(-24 * 3600);
    let week = iso_after(-7 * 24 * 3600);
    let online = iso_after(-120);
    json_ok(json!({
        "users": count(&state, "SELECT COUNT(*) FROM users", &[]).await,
        "banned": count(&state, "SELECT COUNT(*) FROM users WHERE banned_at IS NOT NULL", &[]).await,
        "new_week": count(&state, "SELECT COUNT(*) FROM users WHERE created_at>?", &[&week]).await,
        "active_day": count(&state, "SELECT COUNT(*) FROM users WHERE last_seen>?", &[&day]).await,
        "online": count(&state, "SELECT COUNT(*) FROM users WHERE last_seen>?", &[&online]).await,
        "sessions": count(&state, "SELECT COUNT(*) FROM user_sessions WHERE expires_at>? AND approved=1", &[&now]).await,
        "dms": count(&state, "SELECT COUNT(*) FROM chats WHERE type='dm'", &[]).await,
        "groups": count(&state, "SELECT COUNT(*) FROM chats WHERE type='group'", &[]).await,
        "messages": count(&state, "SELECT COUNT(*) FROM messages WHERE deleted=0 AND kind!='system'", &[]).await,
        "messages_day": count(&state, "SELECT COUNT(*) FROM messages WHERE created_at>? AND kind!='system'", &[&day]).await,
        "files": count(&state, "SELECT COUNT(*) FROM files", &[]).await,
        "file_bytes": count(&state, "SELECT COALESCE(SUM(size),0) FROM files", &[]).await,
        "calls_day": count(&state, "SELECT COUNT(*) FROM calls WHERE started_at>?", &[&day]).await,
        "reports_open": count(&state, "SELECT COUNT(*) FROM reports WHERE status='open'", &[]).await,
    }))
}

#[derive(Deserialize)]
struct ListQuery {
    q: Option<String>,
    page: Option<i64>,
    filter: Option<String>,
    sort: Option<String>,
}

fn user_summary(row: &crate::database::Row) -> Value {
    let opt = |name: &str| row.try_get::<Option<String>, _>(name).ok().flatten();
    json!({
        "id": row.try_get::<String, _>("id").unwrap_or_default(),
        "username": opt("username"),
        "email": opt("email"),
        "display_name": opt("display_name"),
        "created_at": opt("created_at"),
        "last_seen": opt("last_seen"),
        "banned_at": opt("banned_at"),
        "ban_reason": opt("ban_reason"),
        "sessions": row.try_get::<i64, _>("sessions").unwrap_or(0),
        "twofa": row.try_get::<i64, _>("twofa").unwrap_or(0) != 0,
        "setup_until": opt("password_setup_until"),
    })
}

async fn list_users(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    let _admin = admin_or_return!(state, headers, peer, false);
    let pattern = like_pattern(query.q.as_deref().unwrap_or("").trim());
    // Filters: all, banned, online (last 2 minutes), twofa, nofa, new (7 days),
    // reported (open reports).
    let filter_code: i64 = match query.filter.as_deref() {
        Some("banned") => 1,
        Some("online") => 2,
        Some("twofa") => 3,
        Some("nofa") => 4,
        Some("new") => 5,
        Some("reported") => 6,
        _ => 0,
    };
    let page = query.page.unwrap_or(0).clamp(0, 100_000);
    let filter = "(username LIKE ?1 ESCAPE '\\' OR email LIKE ?1 ESCAPE '\\' OR display_name LIKE ?1 ESCAPE '\\' OR id=?2)
        AND (?3=0
          OR (?3=1 AND banned_at IS NOT NULL)
          OR (?3=2 AND last_seen>?4)
          OR (?3=3 AND (totp_secret IS NOT NULL OR EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id=users.id)))
          OR (?3=4 AND totp_secret IS NULL AND NOT EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id=users.id))
          OR (?3=5 AND created_at>?5)
          OR (?3=6 AND EXISTS (SELECT 1 FROM reports r WHERE r.reported_id=users.id AND r.status='open')))";
    let order = match query.sort.as_deref() {
        Some("last_seen") => "COALESCE(users.last_seen,'') DESC",
        Some("username") => "users.username",
        Some("oldest") => "COALESCE(users.created_at,'')",
        _ => "COALESCE(users.created_at,'') DESC",
    };
    let q = query.q.as_deref().unwrap_or("").trim().to_owned();
    let online = iso_after(-120);
    let week = iso_after(-7 * 24 * 3600);
    let total =
        crate::database::query_scalar::<i64>(&format!("SELECT COUNT(*) FROM users WHERE {filter}"))
            .bind(&pattern)
            .bind(&q)
            .bind(filter_code)
            .bind(&online)
            .bind(&week)
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);
    let rows = crate::database::query(&format!(
        "SELECT users.*, (SELECT COUNT(*) FROM user_sessions s WHERE s.user_id=users.id AND s.expires_at>?6) AS sessions,
                CASE WHEN totp_secret IS NOT NULL OR EXISTS (SELECT 1 FROM passkeys p WHERE p.user_id=users.id) THEN 1 ELSE 0 END AS twofa
         FROM users WHERE {filter} ORDER BY {order}, users.username LIMIT ?7 OFFSET ?8"
    ))
    .bind(&pattern)
    .bind(&q)
    .bind(filter_code)
    .bind(&online)
    .bind(&week)
    .bind(now_iso())
    .bind(PAGE_SIZE)
    .bind(page * PAGE_SIZE)
    .fetch_all(&state.db)
    .await;
    match rows {
        Ok(rows) => json_ok(json!({
            "total": total,
            "page_size": PAGE_SIZE,
            "users": rows.iter().map(user_summary).collect::<Vec<_>>(),
        })),
        Err(_) => db_error(),
    }
}

async fn user_detail(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let _admin = admin_or_return!(state, headers, peer, false);
    let now = now_iso();
    let user = match crate::database::query(
        "SELECT u.*, (SELECT COUNT(*) FROM user_sessions s WHERE s.user_id=u.id AND s.expires_at>?) AS sessions FROM users u WHERE u.id=?",
    )
    .bind(&now)
    .bind(&id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return error("User not found", StatusCode::NOT_FOUND),
        Err(_) => return db_error(),
    };
    let main: Option<String> = user.try_get("main_session").ok().flatten();
    let sessions = crate::database::query(
        "SELECT token_hash,user_agent,created_at,last_seen,expires_at,approved FROM user_sessions WHERE user_id=? AND expires_at>? ORDER BY COALESCE(last_seen,created_at) DESC",
    )
    .bind(&id)
    .bind(&now)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .iter()
    .map(|s| {
        let hash: String = s.try_get("token_hash").unwrap_or_default();
        json!({
            "id": hash,
            "user_agent": s.try_get::<Option<String>, _>("user_agent").ok().flatten(),
            "created_at": s.try_get::<Option<String>, _>("created_at").ok().flatten(),
            "last_seen": s.try_get::<Option<String>, _>("last_seen").ok().flatten(),
            "expires_at": s.try_get::<Option<String>, _>("expires_at").ok().flatten(),
            "approved": s.try_get::<i64, _>("approved").unwrap_or(1) != 0,
            "main": main.as_deref() == Some(hash.as_str()),
        })
    })
    .collect::<Vec<_>>();
    let groups = crate::database::query(
        "SELECT c.id,c.name,m.role,(SELECT COUNT(*) FROM chat_members x WHERE x.chat_id=c.id) AS members
         FROM chat_members m JOIN chats c ON c.id=m.chat_id WHERE m.user_id=? AND c.type='group' ORDER BY c.name",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .iter()
    .map(|g| {
        json!({
            "id": g.try_get::<String, _>("id").unwrap_or_default(),
            "name": g.try_get::<Option<String>, _>("name").ok().flatten(),
            "role": g.try_get::<String, _>("role").unwrap_or_default(),
            "members": g.try_get::<i64, _>("members").unwrap_or(0),
        })
    })
    .collect::<Vec<_>>();
    let mut summary = user_summary(&user);
    let extra = json!({
        "status_text": user.try_get::<Option<String>, _>("status_text").ok().flatten(),
        "totp": user.try_get::<Option<String>, _>("totp_secret").ok().flatten().is_some(),
        "passkeys": count(&state, "SELECT COUNT(*) FROM passkeys WHERE user_id=?", &[&id]).await,
        "recovery_codes": count(&state, "SELECT COUNT(*) FROM recovery_codes WHERE user_id=? AND used_at IS NULL", &[&id]).await,
        "avatar": count(&state, "SELECT COUNT(*) FROM user_avatars WHERE user_id=?", &[&id]).await > 0,
        "friends": count(&state, "SELECT COUNT(*) FROM friendships WHERE user_a=? OR user_b=?", &[&id, &id]).await,
        "dms": count(&state, "SELECT COUNT(*) FROM chat_members m JOIN chats c ON c.id=m.chat_id WHERE m.user_id=? AND c.type='dm'", &[&id]).await,
        "messages": count(&state, "SELECT COUNT(*) FROM messages WHERE sender_id=? AND deleted=0", &[&id]).await,
        "file_bytes": count(&state, "SELECT COALESCE(SUM(size),0) FROM files WHERE uploader_id=?", &[&id]).await,
        "reports": count(&state, "SELECT COUNT(*) FROM reports WHERE reported_id=?", &[&id]).await,
        "reports_open": count(&state, "SELECT COUNT(*) FROM reports WHERE reported_id=? AND status='open'", &[&id]).await,
        "devices": sessions,
        "groups": groups,
    });
    if let (Some(base), Value::Object(extra)) = (summary.as_object_mut(), extra) {
        base.extend(extra);
    }
    json_ok(json!({"user": summary}))
}

async fn user_name(state: &AppState, id: &str) -> Result<String, Response> {
    match crate::database::query_scalar::<Option<String>>("SELECT username FROM users WHERE id=?")
        .bind(id)
        .fetch_optional(&state.db)
        .await
    {
        Ok(Some(name)) => Ok(name.unwrap_or_else(|| id.to_owned())),
        Ok(None) => Err(error("User not found", StatusCode::NOT_FOUND)),
        Err(_) => Err(db_error()),
    }
}

/// Signs the account out everywhere: sessions, pending device approvals,
/// push registrations.
async fn sign_out_everywhere(
    tx: &mut crate::database::Tx,
    user_id: &str,
) -> Result<(), sqlx::Error> {
    for sql in [
        "DELETE FROM user_sessions WHERE user_id=?",
        "DELETE FROM push_subscriptions WHERE user_id=?",
        "DELETE FROM apns_tokens WHERE user_id=?",
        "DELETE FROM device_links WHERE user_id=?",
        "DELETE FROM twofa_challenges WHERE user_id=?",
        "UPDATE users SET main_session=NULL WHERE id=?",
    ] {
        crate::database::query(sql)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
    }
    Ok(())
}

async fn user_logout_all(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    let name = match user_name(&state, &id).await {
        Ok(name) => name,
        Err(response) => return response,
    };
    let Ok(mut tx) = state.db.begin_write().await else {
        return db_error();
    };
    if sign_out_everywhere(&mut tx, &id).await.is_err() || tx.commit().await.is_err() {
        return db_error();
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "user_logout_all",
        Some(&name),
        None,
    )
    .await;
    json_ok(json!({}))
}

async fn user_logout_one(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path((id, session)): Path<(String, String)>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    let name = match user_name(&state, &id).await {
        Ok(name) => name,
        Err(response) => return response,
    };
    let Ok(mut tx) = state.db.begin_write().await else {
        return db_error();
    };
    let result = async {
        crate::database::query("DELETE FROM user_sessions WHERE user_id=? AND token_hash=?")
            .bind(&id)
            .bind(&session)
            .execute(&mut *tx)
            .await?;
        for sql in [
            "DELETE FROM push_subscriptions WHERE user_id=? AND session_hash=?",
            "DELETE FROM apns_tokens WHERE user_id=? AND session_hash=?",
        ] {
            crate::database::query(sql)
                .bind(&id)
                .bind(&session)
                .execute(&mut *tx)
                .await?;
        }
        crate::database::query("UPDATE users SET main_session=NULL WHERE id=? AND main_session=?")
            .bind(&id)
            .bind(&session)
            .execute(&mut *tx)
            .await?;
        Ok::<_, sqlx::Error>(())
    }
    .await;
    if result.is_err() || tx.commit().await.is_err() {
        return db_error();
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "user_logout_device",
        Some(&name),
        None,
    )
    .await;
    json_ok(json!({}))
}

async fn user_ban(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    let name = match user_name(&state, &id).await {
        Ok(name) => name,
        Err(response) => return response,
    };
    let reason: String = body["reason"]
        .as_str()
        .unwrap_or("")
        .trim()
        .chars()
        .take(500)
        .collect();
    let Ok(mut tx) = state.db.begin_write().await else {
        return db_error();
    };
    let banned = crate::database::query("UPDATE users SET banned_at=?, ban_reason=? WHERE id=?")
        .bind(now_iso())
        .bind(&reason)
        .bind(&id)
        .execute(&mut *tx)
        .await;
    if banned.is_err()
        || sign_out_everywhere(&mut tx, &id).await.is_err()
        || tx.commit().await.is_err()
    {
        return db_error();
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "user_ban",
        Some(&name),
        Some(&reason),
    )
    .await;
    json_ok(json!({}))
}

async fn user_unban(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    let name = match user_name(&state, &id).await {
        Ok(name) => name,
        Err(response) => return response,
    };
    if crate::database::query("UPDATE users SET banned_at=NULL, ban_reason=NULL WHERE id=?")
        .bind(&id)
        .execute(&state.db)
        .await
        .is_err()
    {
        return db_error();
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "user_unban",
        Some(&name),
        None,
    )
    .await;
    json_ok(json!({}))
}

async fn user_reset_2fa(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    if let Err(response) = need_fresh(&admin) {
        return response;
    }
    let name = match user_name(&state, &id).await {
        Ok(name) => name,
        Err(response) => return response,
    };
    let Ok(mut tx) = state.db.begin_write().await else {
        return db_error();
    };
    let result = async {
        crate::database::query(
            "UPDATE users SET totp_secret=NULL, totp_pending=NULL, totp_last_step=0 WHERE id=?",
        )
        .bind(&id)
        .execute(&mut *tx)
        .await?;
        for sql in [
            "DELETE FROM passkeys WHERE user_id=?",
            "DELETE FROM twofa_challenges WHERE user_id=?",
        ] {
            crate::database::query(sql)
                .bind(&id)
                .execute(&mut *tx)
                .await?;
        }
        Ok::<_, sqlx::Error>(())
    }
    .await;
    if result.is_err() || tx.commit().await.is_err() {
        return db_error();
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "user_reset_2fa",
        Some(&name),
        None,
    )
    .await;
    json_ok(json!({}))
}

/// E-mails the user a password reset link (the same link as "Forgot
/// password?" on the login page, valid for 60 minutes).
async fn user_send_reset(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    if let Err(response) = need_fresh(&admin) {
        return response;
    }
    let url = match crate::api::password_reset::admin_reset_settings() {
        Ok(url) => url,
        Err(reason) => return fail(reason, "mail", StatusCode::SERVICE_UNAVAILABLE),
    };
    if state.rate_limited(format!("admin-reset:{id}"), 3, 3600) {
        return fail(
            "Too many reset e-mails for this user, try again later",
            "rate",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let user = match crate::database::query("SELECT * FROM users WHERE id=?")
        .bind(&id)
        .fetch_optional(&state.db)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return error("User not found", StatusCode::NOT_FOUND),
        Err(_) => return db_error(),
    };
    let lang = body["lang"]
        .as_str()
        .filter(|v| matches!(*v, "de" | "en" | "fr"))
        .unwrap_or("de");
    match crate::api::password_reset::send_reset_link(&state, &user, lang, &url).await {
        Ok(true) => {}
        Ok(false) => {
            return fail(
                "This account has no valid e-mail address",
                "no_email",
                StatusCode::BAD_REQUEST,
            );
        }
        Err(_) => return db_error(),
    }
    let name: String = user
        .try_get::<Option<String>, _>("username")
        .ok()
        .flatten()
        .unwrap_or_else(|| id.clone());
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "user_send_reset",
        Some(&name),
        None,
    )
    .await;
    json_ok(json!({}))
}

async fn user_reset_profile(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    let name = match user_name(&state, &id).await {
        Ok(name) => name,
        Err(response) => return response,
    };
    let Ok(mut tx) = state.db.begin_write().await else {
        return db_error();
    };
    let result = async {
        crate::database::query("UPDATE users SET display_name=NULL, status_text=NULL WHERE id=?")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        crate::database::query("DELETE FROM user_avatars WHERE user_id=?")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        Ok::<_, sqlx::Error>(())
    }
    .await;
    if result.is_err() || tx.commit().await.is_err() {
        return db_error();
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "user_reset_profile",
        Some(&name),
        None,
    )
    .await;
    json_ok(json!({}))
}

/// Deletes an account and its data. Messages the user sent stay with the
/// other chat members (end-to-end encrypted), as the privacy policy says;
/// chats nobody is left in are removed completely.
pub(crate) async fn delete_user_data(
    tx: &mut crate::database::Tx,
    user_id: &str,
    display: &str,
) -> Result<(), sqlx::Error> {
    let chats = crate::database::query(
        "SELECT m.chat_id, m.role, c.type, c.owner_id FROM chat_members m JOIN chats c ON c.id=m.chat_id WHERE m.user_id=?",
    )
    .bind(user_id)
    .fetch_all(&mut *tx)
    .await?;
    for chat in chats {
        let chat_id: String = chat.try_get("chat_id")?;
        let is_group = chat.try_get::<String, _>("type")? == "group";
        let was_owner = chat.try_get::<String, _>("role")? == "owner"
            || chat.try_get::<Option<String>, _>("owner_id")?.as_deref() == Some(user_id);
        crate::api::calls::remove_user_from_chat_calls(tx, &chat_id, user_id).await?;
        crate::database::query("DELETE FROM chat_members WHERE chat_id=? AND user_id=?")
            .bind(&chat_id)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
        let remaining: Vec<String> = crate::database::query_scalar(
            "SELECT user_id FROM chat_members WHERE chat_id=? ORDER BY CASE WHEN role='owner' THEN 0 WHEN role='admin' THEN 1 ELSE 2 END, joined_at, user_id",
        )
        .bind(&chat_id)
        .fetch_all(&mut *tx)
        .await?;
        if remaining.is_empty() {
            crate::api::chats::purge_chat(tx, &chat_id).await?;
            continue;
        }
        if is_group {
            if was_owner {
                crate::database::query("UPDATE chats SET owner_id=? WHERE id=?")
                    .bind(&remaining[0])
                    .bind(&chat_id)
                    .execute(&mut *tx)
                    .await?;
                crate::database::query(
                    "UPDATE chat_members SET role='owner' WHERE chat_id=? AND user_id=?",
                )
                .bind(&chat_id)
                .bind(&remaining[0])
                .execute(&mut *tx)
                .await?;
            }
            crate::api::chats::system_message(tx, &chat_id, "left", json!({"actor": display}))
                .await?;
        }
    }
    for sql in [
        "DELETE FROM user_sessions WHERE user_id=?",
        "DELETE FROM push_subscriptions WHERE user_id=?",
        "DELETE FROM apns_tokens WHERE user_id=?",
        "DELETE FROM apns_call_ends WHERE user_id=?",
        "DELETE FROM device_links WHERE user_id=?",
        "DELETE FROM twofa_challenges WHERE user_id=?",
        "DELETE FROM passkeys WHERE user_id=?",
        "DELETE FROM password_resets WHERE user_id=?",
        "DELETE FROM recovery_codes WHERE user_id=?",
        "DELETE FROM user_key_history WHERE user_id=?",
        "DELETE FROM user_avatars WHERE user_id=?",
        "DELETE FROM user_settings WHERE user_id=?",
        "DELETE FROM friend_invites WHERE user_id=?",
        "DELETE FROM friend_requests WHERE from_id=?1 OR to_id=?1",
        "DELETE FROM friendships WHERE user_a=?1 OR user_b=?1",
        "DELETE FROM blocks WHERE blocker_id=?1 OR blocked_id=?1",
        "DELETE FROM muted_users WHERE user_id=?1 OR muted_id=?1",
        "DELETE FROM scheduled_messages WHERE sender_id=?",
        "DELETE FROM group_bans WHERE user_id=?",
        "DELETE FROM receipts WHERE user_id=?",
        "DELETE FROM message_key_shares WHERE recipient_id=?",
        "DELETE FROM call_participants WHERE user_id=?",
        "DELETE FROM users WHERE id=?",
    ] {
        crate::database::query(sql)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
    }
    Ok(())
}

async fn user_delete(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    if let Err(response) = need_fresh(&admin) {
        return response;
    }
    let row = match crate::database::query("SELECT username, COALESCE(NULLIF(display_name,''),username) AS display FROM users WHERE id=?")
        .bind(&id)
        .fetch_optional(&state.db)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return error("User not found", StatusCode::NOT_FOUND),
        Err(_) => return db_error(),
    };
    let name: String = row
        .try_get::<Option<String>, _>("username")
        .ok()
        .flatten()
        .unwrap_or_else(|| id.clone());
    let display: String = row
        .try_get::<Option<String>, _>("display")
        .ok()
        .flatten()
        .unwrap_or_else(|| name.clone());
    // Typed confirmation, so a stray click can't delete anybody.
    if body["confirm"].as_str() != Some(name.as_str()) {
        return fail(
            "Type the username to confirm",
            "confirm",
            StatusCode::BAD_REQUEST,
        );
    }
    let Ok(mut tx) = state.db.begin_write().await else {
        return db_error();
    };
    if let Err(err) = delete_user_data(&mut tx, &id, &display).await {
        tracing::error!(%err, "admin: deleting user failed");
        return db_error();
    }
    if tx.commit().await.is_err() {
        return db_error();
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "user_delete",
        Some(&name),
        Some(&id),
    )
    .await;
    json_ok(json!({}))
}

// ---------------------------------------------------------------- groups

async fn list_groups(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    let _admin = admin_or_return!(state, headers, peer, false);
    let pattern = like_pattern(query.q.as_deref().unwrap_or("").trim());
    let page = query.page.unwrap_or(0).clamp(0, 100_000);
    let total = crate::database::query_scalar::<i64>(
        "SELECT COUNT(*) FROM chats c LEFT JOIN users o ON o.id=c.owner_id WHERE c.type='group' AND (COALESCE(c.name,'') LIKE ?1 ESCAPE '\\' OR COALESCE(o.username,'') LIKE ?1 ESCAPE '\\')",
    )
    .bind(&pattern)
    .fetch_one(&state.db)
    .await
    .unwrap_or(0);
    let rows = crate::database::query(
        "SELECT c.id,c.name,c.created_at,c.last_activity,o.username AS owner,
                (SELECT COUNT(*) FROM chat_members m WHERE m.chat_id=c.id) AS members
         FROM chats c LEFT JOIN users o ON o.id=c.owner_id
         WHERE c.type='group' AND (COALESCE(c.name,'') LIKE ?1 ESCAPE '\\' OR COALESCE(o.username,'') LIKE ?1 ESCAPE '\\')
         ORDER BY c.last_activity DESC LIMIT ?2 OFFSET ?3",
    )
    .bind(&pattern)
    .bind(PAGE_SIZE)
    .bind(page * PAGE_SIZE)
    .fetch_all(&state.db)
    .await;
    let Ok(rows) = rows else { return db_error() };
    let groups: Vec<Value> = rows
        .iter()
        .map(|r| {
            json!({
                "id": r.try_get::<String, _>("id").unwrap_or_default(),
                "name": r.try_get::<Option<String>, _>("name").ok().flatten(),
                "owner": r.try_get::<Option<String>, _>("owner").ok().flatten(),
                "members": r.try_get::<i64, _>("members").unwrap_or(0),
                "created_at": r.try_get::<Option<String>, _>("created_at").ok().flatten(),
                "last_activity": r.try_get::<Option<String>, _>("last_activity").ok().flatten(),
            })
        })
        .collect();
    json_ok(json!({"total": total, "page_size": PAGE_SIZE, "groups": groups}))
}

async fn group_detail(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let _admin = admin_or_return!(state, headers, peer, false);
    let group = match crate::database::query(
        "SELECT c.*,o.username AS owner FROM chats c LEFT JOIN users o ON o.id=c.owner_id WHERE c.id=? AND c.type='group'",
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return error("Group not found", StatusCode::NOT_FOUND),
        Err(_) => return db_error(),
    };
    let members: Vec<Value> = crate::database::query(
        "SELECT u.id,u.username,u.display_name,m.role,m.joined_at FROM chat_members m JOIN users u ON u.id=m.user_id WHERE m.chat_id=? ORDER BY CASE m.role WHEN 'owner' THEN 0 WHEN 'admin' THEN 1 ELSE 2 END, u.username",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .iter()
    .map(|m| {
        json!({
            "id": m.try_get::<String, _>("id").unwrap_or_default(),
            "username": m.try_get::<Option<String>, _>("username").ok().flatten(),
            "display_name": m.try_get::<Option<String>, _>("display_name").ok().flatten(),
            "role": m.try_get::<String, _>("role").unwrap_or_default(),
            "joined_at": m.try_get::<Option<String>, _>("joined_at").ok().flatten(),
        })
    })
    .collect();
    json_ok(json!({"group": {
        "id": id,
        "name": group.try_get::<Option<String>, _>("name").ok().flatten(),
        "owner": group.try_get::<Option<String>, _>("owner").ok().flatten(),
        "created_at": group.try_get::<Option<String>, _>("created_at").ok().flatten(),
        "last_activity": group.try_get::<Option<String>, _>("last_activity").ok().flatten(),
        "invite_link": group.try_get::<Option<String>, _>("invite_token").ok().flatten().is_some(),
        "messages": count(&state, "SELECT COUNT(*) FROM messages WHERE chat_id=? AND deleted=0 AND kind!='system'", &[&id]).await,
        "file_bytes": count(&state, "SELECT COALESCE(SUM(size),0) FROM files WHERE chat_id=?", &[&id]).await,
        "members": members,
    }}))
}

async fn group_delete(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    if let Err(response) = need_fresh(&admin) {
        return response;
    }
    let name = match crate::database::query_scalar::<Option<String>>(
        "SELECT name FROM chats WHERE id=? AND type='group'",
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(name)) => name.unwrap_or_default(),
        Ok(None) => return error("Group not found", StatusCode::NOT_FOUND),
        Err(_) => return db_error(),
    };
    if body["confirm"].as_str() != Some(name.as_str()) {
        return fail(
            "Type the group name to confirm",
            "confirm",
            StatusCode::BAD_REQUEST,
        );
    }
    let Ok(mut tx) = state.db.begin_write().await else {
        return db_error();
    };
    if crate::api::chats::purge_chat(&mut tx, &id).await.is_err() || tx.commit().await.is_err() {
        return db_error();
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "group_delete",
        Some(&name),
        Some(&id),
    )
    .await;
    json_ok(json!({}))
}

// ---------------------------------------------------------------- audit log

async fn audit_log(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    let _admin = admin_or_return!(state, headers, peer, false);
    let page = query.page.unwrap_or(0).clamp(0, 100_000);
    let pattern = like_pattern(query.q.as_deref().unwrap_or("").trim());
    let action = query.filter.clone().unwrap_or_default();
    let filter = "(COALESCE(admin_name,'') LIKE ?1 ESCAPE '\\' OR COALESCE(target,'') LIKE ?1 ESCAPE '\\' OR COALESCE(detail,'') LIKE ?1 ESCAPE '\\' OR COALESCE(ip,'') LIKE ?1 ESCAPE '\\') AND (?2='' OR action=?2)";
    let total = crate::database::query_scalar::<i64>(&format!(
        "SELECT COUNT(*) FROM admin_audit WHERE {filter}"
    ))
    .bind(&pattern)
    .bind(&action)
    .fetch_one(&state.db)
    .await
    .unwrap_or(0);
    let rows = crate::database::query(&format!(
        "SELECT * FROM admin_audit WHERE {filter} ORDER BY id DESC LIMIT ?3 OFFSET ?4"
    ))
    .bind(&pattern)
    .bind(&action)
    .bind(PAGE_SIZE)
    .bind(page * PAGE_SIZE)
    .fetch_all(&state.db)
    .await;
    let Ok(rows) = rows else { return db_error() };
    let entries: Vec<Value> = rows
        .iter()
        .map(|r| {
            let opt = |name: &str| r.try_get::<Option<String>, _>(name).ok().flatten();
            json!({
                "at": opt("at"),
                "admin": opt("admin_name"),
                "admin_oid": opt("admin_oid"),
                "action": opt("action"),
                "target": opt("target"),
                "detail": opt("detail"),
                "ip": opt("ip"),
            })
        })
        .collect();
    json_ok(json!({"total": total, "page_size": PAGE_SIZE, "entries": entries}))
}

// ---------------------------------------------------------------- more tools

/// Sign-ups, messages and active users per day for the last 14 days.
async fn stats_history(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let _admin = admin_or_return!(state, headers, peer, false);
    let since = (chrono::Utc::now() - chrono::Duration::days(13))
        .format("%Y-%m-%dT00:00:00Z")
        .to_string();
    let per_day = |sql: &'static str| {
        let since = since.clone();
        let state = state.clone();
        async move {
            let rows = crate::database::query(sql)
                .bind(since)
                .fetch_all(&state.db)
                .await
                .unwrap_or_default();
            rows.iter()
                .map(|r| {
                    (
                        r.try_get::<String, _>("day").unwrap_or_default(),
                        r.try_get::<i64, _>("n").unwrap_or(0),
                    )
                })
                .collect::<std::collections::HashMap<_, _>>()
        }
    };
    let signups = per_day("SELECT SUBSTR(created_at,1,10) AS day, COUNT(*) AS n FROM users WHERE created_at>=? GROUP BY SUBSTR(created_at,1,10)").await;
    let messages = per_day("SELECT SUBSTR(created_at,1,10) AS day, COUNT(*) AS n FROM messages WHERE created_at>=? AND kind!='system' GROUP BY SUBSTR(created_at,1,10)").await;
    let days: Vec<Value> = (0..14)
        .rev()
        .map(|back| {
            let day = (chrono::Utc::now() - chrono::Duration::days(back))
                .format("%Y-%m-%d")
                .to_string();
            json!({
                "day": day,
                "signups": signups.get(&day).copied().unwrap_or(0),
                "messages": messages.get(&day).copied().unwrap_or(0),
            })
        })
        .collect();
    let top_groups: Vec<Value> = crate::database::query(
        "SELECT c.id,c.name,(SELECT COUNT(*) FROM chat_members m WHERE m.chat_id=c.id) AS members,
                (SELECT COUNT(*) FROM messages x WHERE x.chat_id=c.id AND x.created_at>=? AND x.kind!='system') AS recent
         FROM chats c WHERE c.type='group' ORDER BY recent DESC, members DESC LIMIT 5",
    )
    .bind(&since)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .iter()
    .map(|r| {
        json!({
            "id": r.try_get::<String, _>("id").unwrap_or_default(),
            "name": r.try_get::<Option<String>, _>("name").ok().flatten(),
            "members": r.try_get::<i64, _>("members").unwrap_or(0),
            "recent": r.try_get::<i64, _>("recent").unwrap_or(0),
        })
    })
    .collect();
    let newest: Vec<Value> = crate::database::query(
        "SELECT id,username,display_name,created_at FROM users ORDER BY COALESCE(created_at,'') DESC LIMIT 5",
    )
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .iter()
    .map(|r| {
        json!({
            "id": r.try_get::<String, _>("id").unwrap_or_default(),
            "username": r.try_get::<Option<String>, _>("username").ok().flatten(),
            "display_name": r.try_get::<Option<String>, _>("display_name").ok().flatten(),
            "created_at": r.try_get::<Option<String>, _>("created_at").ok().flatten(),
        })
    })
    .collect();
    json_ok(json!({"days": days, "top_groups": top_groups, "newest_users": newest}))
}

async fn user_set_email(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    if let Err(response) = need_fresh(&admin) {
        return response;
    }
    let name = match user_name(&state, &id).await {
        Ok(name) => name,
        Err(response) => return response,
    };
    let email = body["email"].as_str().unwrap_or("").trim().to_owned();
    if crate::api::auth::parse_email_address(&email).is_none() {
        return fail("Invalid e-mail address", "email", StatusCode::BAD_REQUEST);
    }
    let taken = crate::database::query_scalar::<i64>(
        "SELECT COUNT(*) FROM users WHERE email=? COLLATE NOCASE AND id!=?",
    )
    .bind(&email)
    .bind(&id)
    .fetch_one(&state.db)
    .await
    .unwrap_or(1);
    if taken > 0 {
        return fail(
            "This e-mail address is already used",
            "taken",
            StatusCode::CONFLICT,
        );
    }
    let Ok(mut tx) = state.db.begin_write().await else {
        return db_error();
    };
    let result = async {
        crate::database::query("UPDATE users SET email=? WHERE id=?")
            .bind(&email)
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        // Links sent to the old address stop working.
        crate::database::query("DELETE FROM password_resets WHERE user_id=?")
            .bind(&id)
            .execute(&mut *tx)
            .await?;
        Ok::<_, sqlx::Error>(())
    }
    .await;
    if result.is_err() || tx.commit().await.is_err() {
        return db_error();
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "user_set_email",
        Some(&name),
        Some(&email),
    )
    .await;
    json_ok(json!({}))
}

async fn user_set_display_name(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    let name = match user_name(&state, &id).await {
        Ok(name) => name,
        Err(response) => return response,
    };
    let normalized = body["display_name"]
        .as_str()
        .unwrap_or("")
        .split_whitespace()
        .collect::<Vec<_>>()
        .join(" ");
    if normalized.chars().count() > 32 || normalized.chars().any(char::is_control) {
        return fail(
            "Display name can be at most 32 characters",
            "display_name",
            StatusCode::BAD_REQUEST,
        );
    }
    let stored = (!normalized.is_empty()).then_some(normalized.as_str());
    if crate::database::query("UPDATE users SET display_name=? WHERE id=?")
        .bind(stored)
        .bind(&id)
        .execute(&state.db)
        .await
        .is_err()
    {
        return db_error();
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "user_set_display_name",
        Some(&name),
        Some(&normalized),
    )
    .await;
    json_ok(json!({}))
}

/// Everything the server stores about an account, except secrets and
/// encrypted content (for GDPR requests). Downloaded as a JSON file.
async fn user_export(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, false);
    let user = match crate::database::query("SELECT * FROM users WHERE id=?")
        .bind(&id)
        .fetch_optional(&state.db)
        .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return error("User not found", StatusCode::NOT_FOUND),
        Err(_) => return db_error(),
    };
    let opt = |name: &str| user.try_get::<Option<String>, _>(name).ok().flatten();
    let names = |sql: &'static str| {
        let id = id.clone();
        let state = state.clone();
        async move {
            crate::database::query_scalar::<Option<String>>(sql)
                .bind(&id)
                .fetch_all(&state.db)
                .await
                .unwrap_or_default()
                .into_iter()
                .flatten()
                .collect::<Vec<_>>()
        }
    };
    let devices: Vec<Value> = crate::database::query(
        "SELECT user_agent,created_at,last_seen,expires_at FROM user_sessions WHERE user_id=?",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .iter()
    .map(|r| {
        json!({
            "device": r.try_get::<Option<String>, _>("user_agent").ok().flatten(),
            "created_at": r.try_get::<Option<String>, _>("created_at").ok().flatten(),
            "last_seen": r.try_get::<Option<String>, _>("last_seen").ok().flatten(),
            "expires_at": r.try_get::<Option<String>, _>("expires_at").ok().flatten(),
        })
    })
    .collect();
    let chats: Vec<Value> = crate::database::query(
        "SELECT c.type,c.name,m.role,m.joined_at FROM chat_members m JOIN chats c ON c.id=m.chat_id WHERE m.user_id=?",
    )
    .bind(&id)
    .fetch_all(&state.db)
    .await
    .unwrap_or_default()
    .iter()
    .map(|r| {
        json!({
            "type": r.try_get::<String, _>("type").unwrap_or_default(),
            "name": r.try_get::<Option<String>, _>("name").ok().flatten(),
            "role": r.try_get::<String, _>("role").unwrap_or_default(),
            "joined_at": r.try_get::<Option<String>, _>("joined_at").ok().flatten(),
        })
    })
    .collect();
    let export = json!({
        "exported_at": now_iso(),
        "note": "Messages and files are end-to-end encrypted; the server cannot read them and they are not included.",
        "account": {
            "id": id,
            "username": opt("username"),
            "email": opt("email"),
            "display_name": opt("display_name"),
            "status_text": opt("status_text"),
            "created_at": opt("created_at"),
            "last_seen": opt("last_seen"),
            "banned_at": opt("banned_at"),
            "ban_reason": opt("ban_reason"),
            "two_factor_app": opt("totp_secret").is_some(),
            "public_keys": {"ecdh": opt("pub_ecdh"), "sign": opt("pub_sign")},
        },
        "passkeys": crate::database::query("SELECT name,created_at,last_used_at FROM passkeys WHERE user_id=?")
            .bind(&id)
            .fetch_all(&state.db)
            .await
            .unwrap_or_default()
            .iter()
            .map(|r| json!({
                "name": r.try_get::<Option<String>, _>("name").ok().flatten(),
                "created_at": r.try_get::<Option<String>, _>("created_at").ok().flatten(),
                "last_used_at": r.try_get::<Option<String>, _>("last_used_at").ok().flatten(),
            }))
            .collect::<Vec<_>>(),
        "devices": devices,
        "chats": chats,
        "friends": names("SELECT u.username FROM friendships f JOIN users u ON u.id = CASE WHEN f.user_a=?1 THEN f.user_b ELSE f.user_a END WHERE f.user_a=?1 OR f.user_b=?1").await,
        "blocked": names("SELECT u.username FROM blocks b JOIN users u ON u.id=b.blocked_id WHERE b.blocker_id=?1").await,
        "counts": {
            "messages_sent": count(&state, "SELECT COUNT(*) FROM messages WHERE sender_id=? AND deleted=0", &[&id]).await,
            "files_uploaded": count(&state, "SELECT COUNT(*) FROM files WHERE uploader_id=?", &[&id]).await,
            "file_bytes": count(&state, "SELECT COALESCE(SUM(size),0) FROM files WHERE uploader_id=?", &[&id]).await,
        },
    });
    let name = opt("username").unwrap_or_else(|| id.clone());
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "user_export",
        Some(&name),
        None,
    )
    .await;
    let safe: String = name
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-'))
        .collect();
    let mut response = json_response(StatusCode::OK, export);
    if let Ok(value) = HeaderValue::from_str(&format!(
        "attachment; filename=\"seres-export-{safe}.json\""
    )) {
        response
            .headers_mut()
            .insert(header::CONTENT_DISPOSITION, value);
    }
    response
}

async fn system_info(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let _admin = admin_or_return!(state, headers, peer, false);
    let set = |name: &str| setting(name).is_some();
    let now = now_iso();
    let db_bytes = if state.db.is_mysql() {
        crate::database::query_scalar::<i64>(
            "SELECT CAST(COALESCE(SUM(data_length+index_length),0) AS SIGNED) FROM information_schema.tables WHERE table_schema=DATABASE()",
        )
        .fetch_one(&state.db)
        .await
        .unwrap_or(0)
    } else {
        crate::database::query_scalar::<i64>(
            "SELECT page_count*page_size FROM pragma_page_count(), pragma_page_size()",
        )
        .fetch_one(&state.db)
        .await
        .unwrap_or(0)
    };
    let cfg = config();
    json_ok(json!({
        "database": if state.db.is_mysql() { "MariaDB/MySQL" } else { "SQLite" },
        "database_bytes": db_bytes,
        "uptime_seconds": started().elapsed().as_secs(),
        "backend_version": env!("CARGO_PKG_VERSION"),
        "chat_url": setting("PUBLIC_URL"),
        "admin_url": cfg.as_ref().map(|c| c.origin.clone()).ok(),
        "settings": {
            "mail": set("SMTP_HOST") || std::env::var("MAIL_DEBUG").as_deref() == Ok("1"),
            "turn": set("TURN_URLS") && set("TURN_SECRET"),
            "web_push": count(&state, "SELECT COUNT(*) FROM meta WHERE key='vapid_private'", &[]).await > 0,
            "report_webhook": set("REPORT_WEBHOOK_URL"),
            "admin_ip_allowlist": cfg.as_ref().map(|c| !c.allowed_ips.is_empty()).unwrap_or(false),
            "admin_role": cfg.as_ref().ok().and_then(|c| c.required_role.clone()),
            "admin_oid_list": cfg.as_ref().map(|c| c.allowed_oids.len()).unwrap_or(0),
        },
        "cleanup": {
            "expired_sessions": count(&state, "SELECT COUNT(*) FROM user_sessions WHERE expires_at<=?", &[&now]).await,
            "expired_resets": count(&state, "SELECT COUNT(*) FROM password_resets WHERE expires_at<=? OR used_at IS NOT NULL", &[&now]).await,
            "expired_links": count(&state, "SELECT COUNT(*) FROM device_links WHERE expires_at<=?", &[&now]).await,
            "expired_challenges": count(&state, "SELECT COUNT(*) FROM twofa_challenges WHERE expires_at<=?", &[&now]).await,
        },
        "push_devices": count(&state, "SELECT COUNT(*) FROM push_subscriptions", &[]).await
            + count(&state, "SELECT COUNT(*) FROM apns_tokens", &[]).await,
        "passkeys": count(&state, "SELECT COUNT(*) FROM passkeys", &[]).await,
        "totp_users": count(&state, "SELECT COUNT(*) FROM users WHERE totp_secret IS NOT NULL", &[]).await,
    }))
}

/// Status page: the last checks of every service and their last 24 hours.
async fn status_info(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let _admin = admin_or_return!(state, headers, peer, false);
    json_ok(super::status::report(&state.db).await)
}

/// "Check now" on the status page.
async fn status_check(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    if state.rate_limited(format!("admin-status:{}", admin.oid), 6, 60) {
        return error("Bitte kurz warten", StatusCode::TOO_MANY_REQUESTS);
    }
    super::status::check_now(&state.db).await;
    json_ok(super::status::report(&state.db).await)
}

/// Removes expired sessions, reset links, device links and 2FA challenges.
/// Microsoft Store version of the Windows app (what `version.json` gives).
async fn store_info(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let _admin = admin_or_return!(state, headers, peer, false);
    json_ok(super::desktop::store_status(&state.db).await)
}

/// Ends the grace period of a new Store version: it is required now.
async fn store_release(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    match super::desktop::release_now(&state.db).await {
        Ok(status) => {
            audit(
                &state,
                Some(&admin),
                admin.ip,
                "store_release",
                None,
                status["live_version"].as_str(),
            )
            .await;
            json_ok(status)
        }
        Err(code) => fail(
            "No new Store version is waiting",
            code,
            StatusCode::CONFLICT,
        ),
    }
}

/// Asks the Microsoft Store now; the chat server uses the result within 30 s.
async fn store_check(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    if state.rate_limited(format!("admin-store-check:{}", admin.oid), 10, 60) {
        return fail(
            "Too many checks, try again in a minute",
            "rate_limited",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    match super::desktop::check_store_now(&state.db).await {
        Ok(status) => {
            let detail = status["error"]
                .as_str()
                .map(|e| format!("error: {e}"))
                .or_else(|| status["live_version"].as_str().map(str::to_string));
            audit(
                &state,
                Some(&admin),
                admin.ip,
                "store_check",
                None,
                detail.as_deref(),
            )
            .await;
            json_ok(status)
        }
        Err(code) => fail(
            if code == "store_check_off" {
                "The Store check is turned off (SERES_MSSTORE_CHECK=0)"
            } else {
                "version.json has no msstore.identity / msstore.url"
            },
            code,
            StatusCode::CONFLICT,
        ),
    }
}

async fn system_cleanup(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    let now = now_iso();
    let Ok(mut tx) = state.db.begin_write().await else {
        return db_error();
    };
    let mut removed = 0u64;
    for sql in [
        "DELETE FROM push_subscriptions WHERE session_hash IN (SELECT token_hash FROM user_sessions WHERE expires_at<=?)",
        "DELETE FROM apns_tokens WHERE session_hash IN (SELECT token_hash FROM user_sessions WHERE expires_at<=?)",
        "DELETE FROM user_sessions WHERE expires_at<=?",
        "DELETE FROM password_resets WHERE expires_at<=? OR used_at IS NOT NULL",
        "DELETE FROM device_links WHERE expires_at<=?",
        "DELETE FROM twofa_challenges WHERE expires_at<=?",
        "DELETE FROM email_codes WHERE expires_at<=?",
        "DELETE FROM admin_login_states WHERE expires_at<=?",
        "DELETE FROM admin_sessions WHERE expires_at<=?",
    ] {
        match crate::database::query(sql)
            .bind(&now)
            .execute(&mut *tx)
            .await
        {
            Ok(done) => removed += done.rows_affected(),
            Err(_) => return db_error(),
        }
    }
    if tx.commit().await.is_err() {
        return db_error();
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "system_cleanup",
        None,
        Some(&format!("{removed} entries")),
    )
    .await;
    json_ok(json!({"removed": removed}))
}

async fn list_admin_sessions(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, false);
    let rows = crate::database::query(
        "SELECT token_hash,name,upn,ip,user_agent,created_at,last_seen,expires_at FROM admin_sessions WHERE expires_at>? ORDER BY last_seen DESC",
    )
    .bind(now_iso())
    .fetch_all(&state.db)
    .await;
    let Ok(rows) = rows else { return db_error() };
    let sessions: Vec<Value> = rows
        .iter()
        .map(|r| {
            let opt = |name: &str| r.try_get::<Option<String>, _>(name).ok().flatten();
            let hash = r.try_get::<String, _>("token_hash").unwrap_or_default();
            json!({
                "id": hash,
                "current": hash == admin.token_hash,
                "name": opt("name"),
                "upn": opt("upn"),
                "ip": opt("ip"),
                "user_agent": opt("user_agent"),
                "created_at": opt("created_at"),
                "last_seen": opt("last_seen"),
                "expires_at": opt("expires_at"),
            })
        })
        .collect();
    json_ok(json!({"sessions": sessions}))
}

async fn delete_admin_session(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    let name = crate::database::query_scalar::<Option<String>>(
        "SELECT name FROM admin_sessions WHERE token_hash=?",
    )
    .bind(&id)
    .fetch_optional(&state.db)
    .await
    .ok()
    .flatten()
    .flatten();
    if crate::database::query("DELETE FROM admin_sessions WHERE token_hash=?")
        .bind(&id)
        .execute(&state.db)
        .await
        .is_err()
    {
        return db_error();
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "admin_session_revoked",
        name.as_deref(),
        None,
    )
    .await;
    json_ok(json!({}))
}

// ---------------------------------------------------------------- new accounts

/// Days a temporary password works when nothing else is chosen.
const TEMP_PASSWORD_DAYS: i64 = 7;
const TEMP_PASSWORD_MIN: usize = 10;

/// 16 characters without look-alikes (0/O, 1/l/I).
fn generate_temp_password() -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnpqrstuvwxyz23456789";
    use rand::RngExt;
    let mut rng = rand::rng();
    (0..16)
        .map(|_| ALPHABET[rng.random_range(0..ALPHABET.len())] as char)
        .collect()
}

/// The temporary password from the request, or a new one; and how long it
/// works (1-30 days).
fn temp_password_from(body: &Value) -> Result<(String, i64), Response> {
    let days = match body.get("days") {
        None | Some(Value::Null) => TEMP_PASSWORD_DAYS,
        Some(v) => match v.as_i64() {
            Some(d) if (1..=30).contains(&d) => d,
            _ => return Err(error("Days must be 1-30", StatusCode::BAD_REQUEST)),
        },
    };
    let password = match body.get("password").and_then(Value::as_str).map(str::trim) {
        None | Some("") => generate_temp_password(),
        Some(p) if (TEMP_PASSWORD_MIN..=128).contains(&p.chars().count()) => p.to_owned(),
        Some(_) => {
            return Err(fail(
                "The temporary password needs at least 10 characters",
                "password",
                StatusCode::BAD_REQUEST,
            ));
        }
    };
    Ok((password, days))
}

/// What the server stores for a temporary password: the same check value the
/// web app sends at sign-in, hashed with Argon2 like every password.
fn temp_password_hash(password: &str) -> Result<(String, String, i64), Response> {
    let (salt, iterations) = crate::api::auth::new_kdf_salt();
    let auth_hash = crate::api::auth::client_auth_hash(password, &salt, iterations as u32)
        .ok_or_else(|| error("Could not hash password", StatusCode::INTERNAL_SERVER_ERROR))?;
    let hashed = crate::api::auth::hash_password(&auth_hash)
        .map_err(|_| error("Could not hash password", StatusCode::INTERNAL_SERVER_ERROR))?;
    Ok((hashed, salt, iterations))
}

/// Creates an account with a temporary password. Its owner signs in with it
/// once and must then choose their own password; only then are the
/// encryption keys made, in their browser (the server never has them).
async fn user_create(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    if let Err(response) = need_fresh(&admin) {
        return response;
    }
    let username = body["username"].as_str().unwrap_or("").trim().to_owned();
    let email = body["email"].as_str().unwrap_or("").trim().to_owned();
    if !crate::api::auth::username_valid(&username) {
        return fail(
            "Username must be 3-20 characters: letters, numbers, '_' or '-'",
            "username",
            StatusCode::BAD_REQUEST,
        );
    }
    if !crate::api::auth::email_valid(&email) {
        return fail("Invalid e-mail address", "email", StatusCode::BAD_REQUEST);
    }
    let (password, days) = match temp_password_from(&body) {
        Ok(v) => v,
        Err(response) => return response,
    };
    let taken = crate::database::query_scalar::<i64>(
        "SELECT COUNT(*) FROM users WHERE username=? COLLATE NOCASE OR email=? COLLATE NOCASE",
    )
    .bind(&username)
    .bind(&email)
    .fetch_one(&state.db)
    .await
    .unwrap_or(1);
    if taken > 0 {
        return fail(
            "Username or e-mail address is already used",
            "taken",
            StatusCode::CONFLICT,
        );
    }
    let (hashed, salt, iterations) = match temp_password_hash(&password) {
        Ok(v) => v,
        Err(response) => return response,
    };
    let id = uuid::Uuid::new_v4().to_string();
    let until = iso_after(days * 24 * 3600);
    let inserted = crate::database::query(
        "INSERT INTO users(id,email,username,passwd,auth_version,kdf_salt,kdf_iterations,created_at,password_setup_until) VALUES(?,?,?,?,1,?,?,?,?)",
    )
    .bind(&id)
    .bind(&email)
    .bind(&username)
    .bind(hashed)
    .bind(salt)
    .bind(iterations)
    .bind(now_iso())
    .bind(&until)
    .execute(&state.db)
    .await;
    match inserted {
        Ok(_) => {}
        Err(sqlx::Error::Database(e)) if e.is_unique_violation() => {
            return fail(
                "Username or e-mail address is already used",
                "taken",
                StatusCode::CONFLICT,
            );
        }
        Err(_) => return db_error(),
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "user_create",
        Some(&username),
        Some(&email),
    )
    .await;
    json_ok(json!({"id": id, "username": username, "password": password, "valid_until": until}))
}

/// A new temporary password for an account that was created here and has not
/// been set up yet (e.g. the first one expired). Never for a set-up account:
/// that would throw away its keys; use the reset link for those.
async fn user_temp_password(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    if let Err(response) = need_fresh(&admin) {
        return response;
    }
    let name = match user_name(&state, &id).await {
        Ok(name) => name,
        Err(response) => return response,
    };
    let (password, days) = match temp_password_from(&body) {
        Ok(v) => v,
        Err(response) => return response,
    };
    let (hashed, salt, iterations) = match temp_password_hash(&password) {
        Ok(v) => v,
        Err(response) => return response,
    };
    let until = iso_after(days * 24 * 3600);
    let updated = crate::database::query(
        "UPDATE users SET passwd=?,kdf_salt=?,kdf_iterations=?,password_setup_until=? WHERE id=? AND password_setup_until IS NOT NULL AND enc_private IS NULL",
    )
    .bind(hashed)
    .bind(salt)
    .bind(iterations)
    .bind(&until)
    .bind(&id)
    .execute(&state.db)
    .await;
    match updated {
        Ok(r) if r.rows_affected() == 1 => {}
        Ok(_) => {
            return fail(
                "Only for accounts that have not signed in yet",
                "set_up",
                StatusCode::CONFLICT,
            );
        }
        Err(_) => return db_error(),
    }
    let _ =
        crate::database::query("DELETE FROM twofa_challenges WHERE user_id=? AND purpose='setup'")
            .bind(&id)
            .execute(&state.db)
            .await;
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "user_temp_password",
        Some(&name),
        None,
    )
    .await;
    json_ok(json!({"password": password, "valid_until": until}))
}

// ---------------------------------------------------------------- reports

/// Handled reports are deleted after this many days (same as the chat server).
const KEEP_HANDLED_REPORT_DAYS: i64 = 90;
const MAX_REPORT_NOTE: usize = 1000;

async fn list_reports(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Query(query): Query<ListQuery>,
) -> Response {
    let _admin = admin_or_return!(state, headers, peer, false);
    let status = match query.filter.as_deref().unwrap_or("open") {
        "" | "open" => "open",
        "done" => "done",
        "all" => "",
        _ => return error("Invalid status", StatusCode::BAD_REQUEST),
    };
    let _ = crate::database::query("DELETE FROM reports WHERE status='done' AND handled_at<?")
        .bind(iso_after(-KEEP_HANDLED_REPORT_DAYS * 24 * 3600))
        .execute(&state.db)
        .await;
    let page = query.page.unwrap_or(0).clamp(0, 100_000);
    let pattern = like_pattern(query.q.as_deref().unwrap_or("").trim());
    let joins = "FROM reports r LEFT JOIN users a ON a.id=r.reporter_id LEFT JOIN users b ON b.id=r.reported_id";
    let filter = "(?2='' OR r.status=?2) AND (COALESCE(a.username,'') LIKE ?1 ESCAPE '\\' OR COALESCE(b.username,'') LIKE ?1 ESCAPE '\\' OR COALESCE(b.display_name,'') LIKE ?1 ESCAPE '\\' OR COALESCE(r.details,'') LIKE ?1 ESCAPE '\\' OR COALESCE(r.note,'') LIKE ?1 ESCAPE '\\' OR r.reason LIKE ?1 ESCAPE '\\')";
    let total =
        crate::database::query_scalar::<i64>(&format!("SELECT COUNT(*) {joins} WHERE {filter}"))
            .bind(&pattern)
            .bind(status)
            .fetch_one(&state.db)
            .await
            .unwrap_or(0);
    let rows = crate::database::query(&format!(
        "SELECT r.*, a.username AS reporter_name, b.username AS reported_name, b.display_name AS reported_display, b.banned_at AS reported_banned,
                (SELECT COUNT(*) FROM reports x WHERE x.reported_id=r.reported_id) AS reported_count
         {joins} WHERE {filter}
         ORDER BY CASE WHEN r.status='open' THEN 0 ELSE 1 END, r.created_at DESC LIMIT ?3 OFFSET ?4"
    ))
    .bind(&pattern)
    .bind(status)
    .bind(PAGE_SIZE)
    .bind(page * PAGE_SIZE)
    .fetch_all(&state.db)
    .await;
    let Ok(rows) = rows else { return db_error() };
    let reports: Vec<Value> = rows
        .iter()
        .map(|r| {
            let opt = |name: &str| r.try_get::<Option<String>, _>(name).ok().flatten();
            let message = opt("message_id").map(|message_id| {
                json!({
                    "chat_id": opt("chat_id"),
                    "message_id": message_id,
                    "text": opt("message_text"),
                    "sent_at": opt("message_sent_at"),
                })
            });
            // Reports handled here store "panel:<admin name>", reports handled
            // in the chat app store the admin's user id.
            let handled_by = opt("handled_by").map(|by| match by.strip_prefix("panel:") {
                Some(name) => name.to_owned(),
                None => by,
            });
            json!({
                "id": opt("id"),
                "reason": opt("reason"),
                "details": opt("details"),
                "status": opt("status"),
                "created_at": opt("created_at"),
                "reporter": {"id": opt("reporter_id"), "username": opt("reporter_name")},
                "reported": {
                    "id": opt("reported_id"),
                    "username": opt("reported_name"),
                    "display_name": opt("reported_display"),
                    "banned": opt("reported_banned").is_some(),
                    "reports": r.try_get::<i64, _>("reported_count").unwrap_or(0),
                },
                "message": message,
                "note": opt("note"),
                "handled_by": handled_by,
                "handled_at": opt("handled_at"),
            })
        })
        .collect();
    let open = count(
        &state,
        "SELECT COUNT(*) FROM reports WHERE status='open'",
        &[],
    )
    .await;
    json_ok(json!({"total": total, "page_size": PAGE_SIZE, "open": open, "reports": reports}))
}

async fn report_target(state: &AppState, id: &str) -> Result<String, Response> {
    match crate::database::query_scalar::<Option<String>>(
        "SELECT u.username FROM reports r LEFT JOIN users u ON u.id=r.reported_id WHERE r.id=?",
    )
    .bind(id)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(name)) => Ok(name.unwrap_or_else(|| "(gelöscht)".into())),
        Ok(None) => Err(error("Report not found", StatusCode::NOT_FOUND)),
        Err(_) => Err(db_error()),
    }
}

async fn update_report(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
    Json(body): Json<Value>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    let status = match body.get("status").and_then(Value::as_str) {
        Some("open") => "open",
        Some("done") => "done",
        _ => return error("Invalid status", StatusCode::BAD_REQUEST),
    };
    let note = match body.get("note") {
        None | Some(Value::Null) => None,
        Some(Value::String(text)) => {
            let text = text.trim();
            if text.chars().count() > MAX_REPORT_NOTE {
                return error("Note too long", StatusCode::BAD_REQUEST);
            }
            Some(text.to_owned())
        }
        _ => return error("Invalid note", StatusCode::BAD_REQUEST),
    };
    let target = match report_target(&state, &id).await {
        Ok(name) => name,
        Err(response) => return response,
    };
    let (handled_by, handled_at) = if status == "done" {
        (Some(format!("panel:{}", admin.name)), Some(now_iso()))
    } else {
        (None, None)
    };
    // An empty note clears it; no note keeps the old one.
    if crate::database::query(
        "UPDATE reports SET status=?1, handled_by=?2, handled_at=?3, note=CASE WHEN ?4 IS NULL THEN note WHEN ?4='' THEN NULL ELSE ?4 END WHERE id=?5",
    )
    .bind(status)
    .bind(handled_by)
    .bind(handled_at)
    .bind(note.as_deref())
    .bind(&id)
    .execute(&state.db)
    .await
    .is_err()
    {
        return db_error();
    }
    let detail = if status == "done" {
        "erledigt"
    } else {
        "offen"
    };
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "report_update",
        Some(&target),
        Some(detail),
    )
    .await;
    json_ok(json!({}))
}

async fn delete_report(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Path(id): Path<String>,
) -> Response {
    let admin = admin_or_return!(state, headers, peer, true);
    let target = match report_target(&state, &id).await {
        Ok(name) => name,
        Err(response) => return response,
    };
    if crate::database::query("DELETE FROM reports WHERE id=?")
        .bind(&id)
        .execute(&state.db)
        .await
        .is_err()
    {
        return db_error();
    }
    audit(
        &state,
        Some(&admin),
        admin.ip,
        "report_delete",
        Some(&target),
        None,
    )
    .await;
    json_ok(json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashMap;

    const TENANT: &str = "11111111-2222-3333-4444-555555555555";
    const CLIENT: &str = "66666666-7777-8888-9999-000000000000";
    const ADMIN: &str = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee";

    fn cfg_with(extra: &[(&str, &str)]) -> Result<EntraConfig, &'static str> {
        let mut map: HashMap<String, String> = [
            ("ADMIN_ENTRA_TENANT_ID", TENANT),
            ("ADMIN_ENTRA_CLIENT_ID", CLIENT),
            ("ADMIN_ENTRA_CLIENT_SECRET", "secret"),
            ("ADMIN_PUBLIC_URL", "https://admin.example.com/"),
            ("ADMIN_ALLOWED_OIDS", ADMIN),
        ]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();
        for (k, v) in extra {
            map.insert(k.to_string(), v.to_string());
        }
        config_from(&|name| map.get(name).filter(|v| !v.is_empty()).cloned())
    }

    fn good_claims(now: i64, nonce: &str) -> Value {
        json!({
            "iss": format!("https://login.microsoftonline.com/{TENANT}/v2.0"),
            "aud": CLIENT,
            "tid": TENANT,
            "oid": ADMIN,
            "exp": now + 3600,
            "nbf": now - 10,
            "iat": now - 10,
            "nonce": nonce,
            "name": "Admin",
            "preferred_username": "admin@example.com",
        })
    }

    async fn test_state() -> AppState {
        let path =
            std::env::temp_dir().join(format!("seres-admin-auth-{}.db", uuid::Uuid::new_v4()));
        AppState::new(crate::db::connect(&path).await.unwrap())
    }

    fn peer() -> SocketAddr {
        "203.0.113.7:50000".parse().unwrap()
    }

    fn with_cookie(name: &str, value: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{name}={value}")).unwrap(),
        );
        headers
    }

    async fn add_session(state: &AppState, token: &str, oid: &str, last_seen: &str) {
        crate::database::query(
            "INSERT INTO admin_sessions(token_hash,csrf,oid,name,upn,ip,user_agent,created_at,expires_at,last_seen) VALUES(?,?,?,?,?,?,?,?,?,?)",
        )
        .bind(hash_token(token))
        .bind("csrf-token")
        .bind(oid)
        .bind("Admin")
        .bind("admin@example.com")
        .bind("203.0.113.7")
        .bind("test")
        .bind(now_iso())
        .bind(iso_after(3600))
        .bind(last_seen)
        .execute(&state.db)
        .await
        .unwrap();
    }

    #[tokio::test]
    async fn no_admin_access_without_a_valid_session() {
        let state = test_state().await;
        let cfg = cfg_with(&[]).unwrap();
        let good = random_token();
        add_session(&state, &good, ADMIN, &now_iso()).await;
        let check = |headers: HeaderMap, write: bool| {
            let state = state.clone();
            let cfg = cfg.clone();
            async move { require_admin_with(&state, &headers, peer(), write, &cfg).await }
        };
        // No cookie, a made-up token, the token under the non-__Host- name.
        assert!(check(HeaderMap::new(), false).await.is_err());
        assert!(
            check(with_cookie("__Host-seres_admin", &random_token()), false)
                .await
                .is_err()
        );
        assert!(
            check(with_cookie("seres_admin", &good), false)
                .await
                .is_err()
        );
        // The real session works for reading.
        assert!(
            check(with_cookie("__Host-seres_admin", &good), false)
                .await
                .is_ok()
        );
        // Changes need the exact origin and the CSRF token.
        let mut headers = with_cookie("__Host-seres_admin", &good);
        assert!(check(headers.clone(), true).await.is_err());
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://evil.example.com"),
        );
        headers.insert("x-admin-csrf", HeaderValue::from_static("csrf-token"));
        assert!(check(headers.clone(), true).await.is_err());
        headers.insert(
            header::ORIGIN,
            HeaderValue::from_static("https://admin.example.com"),
        );
        headers.insert("x-admin-csrf", HeaderValue::from_static("wrong"));
        assert!(check(headers.clone(), true).await.is_err());
        headers.insert("x-admin-csrf", HeaderValue::from_static("csrf-token"));
        assert!(check(headers, true).await.is_ok());
    }

    #[tokio::test]
    async fn idle_removed_or_blocked_admins_are_signed_out() {
        let state = test_state().await;
        let cfg = cfg_with(&[]).unwrap();
        // Idle for 31 minutes: refused and the session is gone.
        let idle = random_token();
        add_session(&state, &idle, ADMIN, &iso_after(-31 * 60)).await;
        let headers = with_cookie("__Host-seres_admin", &idle);
        assert!(
            require_admin_with(&state, &headers, peer(), false, &cfg)
                .await
                .is_err()
        );
        let left = crate::database::query_scalar::<i64>(
            "SELECT COUNT(*) FROM admin_sessions WHERE token_hash=?",
        )
        .bind(hash_token(&idle))
        .fetch_one(&state.db)
        .await
        .unwrap();
        assert_eq!(left, 0);
        // Taken off the object-ID list: the old session stops working.
        let other = random_token();
        add_session(
            &state,
            &other,
            "99999999-9999-9999-9999-999999999999",
            &now_iso(),
        )
        .await;
        let headers = with_cookie("__Host-seres_admin", &other);
        assert!(
            require_admin_with(&state, &headers, peer(), false, &cfg)
                .await
                .is_err()
        );
        // Not on the IP list: refused even with a valid session.
        let good = random_token();
        add_session(&state, &good, ADMIN, &now_iso()).await;
        let limited = cfg_with(&[("ADMIN_ALLOWED_IPS", "198.51.100.1")]).unwrap();
        let headers = with_cookie("__Host-seres_admin", &good);
        assert!(
            require_admin_with(&state, &headers, peer(), false, &limited)
                .await
                .is_err()
        );
        let mapped: SocketAddr = "[::ffff:198.51.100.1]:4000".parse().unwrap();
        assert!(
            require_admin_with(&state, &headers, mapped, false, &limited)
                .await
                .is_ok()
        );
    }

    #[tokio::test]
    async fn broken_sign_ins_only_say_not_authorized() {
        let state = test_state().await;
        let cfg = cfg_with(&[]).unwrap();
        let flow = random_token();
        crate::database::query(
            "INSERT INTO admin_login_states(state_hash,nonce,verifier,created_at,expires_at) VALUES(?,?,?,?,?)",
        )
        .bind(hash_token(&flow))
        .bind("nonce")
        .bind("verifier")
        .bind(now_iso())
        .bind(iso_after(600))
        .execute(&state.db)
        .await
        .unwrap();
        let query = |code: Option<&str>, st: Option<&str>, error: Option<&str>| CallbackQuery {
            code: code.map(str::to_owned),
            state: st.map(str::to_owned),
            error: error.map(str::to_owned),
        };
        let cases = [
            // Microsoft said no.
            (HeaderMap::new(), query(None, None, Some("access_denied"))),
            // Answer without the browser's own flow cookie (login CSRF).
            (HeaderMap::new(), query(Some("c"), Some(&flow), None)),
            // Empty state and no cookie.
            (HeaderMap::new(), query(Some("c"), Some(""), None)),
            // Flow cookie that does not match.
            (
                with_cookie("__Host-seres_admin_flow", &random_token()),
                query(Some("c"), Some(&flow), None),
            ),
            // Matching but unknown state.
            {
                let unknown = random_token();
                (
                    with_cookie("__Host-seres_admin_flow", &unknown),
                    query(Some("c"), Some(&unknown), None),
                )
            },
        ];
        for (headers, q) in cases {
            let response = callback_with(&state, peer(), &headers, q, &cfg).await;
            assert_eq!(response.status(), StatusCode::SEE_OTHER);
            assert_eq!(
                response.headers().get(header::LOCATION).unwrap(),
                DENIED,
                "every failure goes to the same page"
            );
            for cookie in response.headers().get_all(header::SET_COOKIE) {
                assert!(
                    !cookie.to_str().unwrap().starts_with("__Host-seres_admin="),
                    "no session cookie"
                );
            }
        }
        let sessions = crate::database::query_scalar::<i64>("SELECT COUNT(*) FROM admin_sessions")
            .fetch_one(&state.db)
            .await
            .unwrap();
        assert_eq!(sessions, 0);
    }

    #[test]
    fn config_fails_closed() {
        let cfg = cfg_with(&[]).unwrap();
        assert_eq!(
            cfg.redirect_uri(),
            "https://admin.example.com/api/admin/auth/callback"
        );
        assert!(cfg.https);
        // Multi-tenant endpoints are refused: only one organization.
        for tenant in ["common", "organizations", "consumers", ""] {
            assert!(cfg_with(&[("ADMIN_ENTRA_TENANT_ID", tenant)]).is_err());
        }
        assert!(cfg_with(&[("ADMIN_ENTRA_CLIENT_SECRET", "")]).is_err());
        // Nobody allowed: locked.
        assert!(cfg_with(&[("ADMIN_ALLOWED_OIDS", "")]).is_err());
        assert!(
            cfg_with(&[
                ("ADMIN_ALLOWED_OIDS", ""),
                ("ADMIN_REQUIRED_ROLE", "SeresAdmin")
            ])
            .is_ok()
        );
        // Plain HTTP only for localhost.
        let plain = |host: &str| format!("{}://{host}", "http");
        assert!(cfg_with(&[("ADMIN_PUBLIC_URL", &plain("admin.example.com"))]).is_err());
        assert!(cfg_with(&[("ADMIN_PUBLIC_URL", &plain("localhost:2323"))]).is_ok());
        assert!(cfg_with(&[("ADMIN_ALLOWED_IPS", "nonsense")]).is_err());
        assert_eq!(
            cfg_with(&[("ADMIN_ALLOWED_IPS", "203.0.113.5, 2001:db8::1")])
                .unwrap()
                .allowed_ips
                .len(),
            2
        );
    }

    #[test]
    fn claims_are_checked() {
        let cfg = cfg_with(&[]).unwrap();
        let now = 1_800_000_000;
        // Random per run, like in a real sign-in.
        let nonce = random_token();
        assert!(check_claims(&cfg, &good_claims(now, &nonce), &nonce, now).is_ok());
        let broken = |key: &str, value: Value| {
            let mut claims = good_claims(now, &nonce);
            claims[key] = value;
            check_claims(&cfg, &claims, &nonce, now)
        };
        assert_eq!(
            broken(
                "iss",
                json!("https://login.microsoftonline.com/common/v2.0")
            ),
            Err("wrong issuer")
        );
        assert_eq!(broken("aud", json!("someone-else")), Err("wrong audience"));
        assert_eq!(
            broken("tid", json!("99999999-2222-3333-4444-555555555555")),
            Err("account from another organization")
        );
        assert_eq!(
            broken(
                "idp",
                json!("https://sts.windows.net/99999999-2222-3333-4444-555555555555/")
            ),
            Err("guest account")
        );
        assert!(broken("idp", json!(format!("https://sts.windows.net/{TENANT}/"))).is_ok());
        assert_eq!(broken("exp", json!(now - 600)), Err("token expired"));
        assert_eq!(broken("nbf", json!(now + 600)), Err("token not valid now"));
        assert_eq!(broken("iat", json!(now - 7200)), Err("token not valid now"));
        assert_eq!(broken("nonce", json!("other")), Err("wrong nonce"));
        assert_eq!(broken("oid", Value::Null), Err("no object id"));
    }

    #[test]
    fn only_listed_admins_or_role_holders() {
        let now = 1_800_000_000;
        let cfg = cfg_with(&[]).unwrap();
        let mut claims = good_claims(now, &random_token());
        assert!(authorized(&cfg, &claims));
        claims["oid"] = json!("bbbbbbbb-bbbb-cccc-dddd-eeeeeeeeeeee");
        assert!(!authorized(&cfg, &claims));
        let role_only = cfg_with(&[
            ("ADMIN_ALLOWED_OIDS", ""),
            ("ADMIN_REQUIRED_ROLE", "SeresAdmin"),
        ])
        .unwrap();
        assert!(!authorized(&role_only, &claims));
        claims["roles"] = json!(["SeresAdmin"]);
        assert!(authorized(&role_only, &claims));
        // Both set: both needed.
        let both = cfg_with(&[("ADMIN_REQUIRED_ROLE", "SeresAdmin")]).unwrap();
        assert!(!authorized(&both, &claims));
    }

    #[test]
    fn tokens_with_other_algorithms_or_bad_signatures_fail() {
        let enc = |v: Value| URL_SAFE_NO_PAD.encode(v.to_string());
        let token = format!(
            "{}.{}.{}",
            enc(json!({"alg":"RS256","kid":"k"})),
            enc(json!({})),
            URL_SAFE_NO_PAD.encode([1u8; 256])
        );
        let parts = split_jwt(&token).unwrap();
        let key = Jwk {
            kid: "k".into(),
            n: vec![0xc5; 256],
            e: vec![1, 0, 1],
        };
        assert_eq!(verify_signature(&parts, &key), Err("bad signature"));
        assert!(split_jwt("a.b").is_err());
        assert!(split_jwt("a.b.c.d").is_err());
        let jwks = parse_jwks(&json!({"keys":[
            {"kty":"RSA","use":"sig","kid":"one","n":"AQAB","e":"AQAB"},
            {"kty":"EC","kid":"two"},
            {"kty":"RSA","use":"enc","kid":"three","n":"AQAB","e":"AQAB"}
        ]}));
        assert_eq!(jwks.len(), 1);
        assert_eq!(jwks[0].kid, "one");
    }

    #[test]
    fn pkce_challenge_is_base64url_sha256() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r7wW1gjFWFOEjXk"),
            "3b4_Yg3npP58mldWJdaG2-SbjZE1FRDNqUI4eYOVhTU"
        );
    }

    #[test]
    fn like_pattern_escapes_wildcards() {
        assert_eq!(like_pattern("a_b%c"), "%a\\_b\\%c%");
    }

    #[tokio::test]
    async fn deleting_a_user_removes_their_data_and_hands_over_groups() {
        let path =
            std::env::temp_dir().join(format!("seres-admin-test-{}.db", uuid::Uuid::new_v4()));
        let pool = crate::db::connect(&path).await.unwrap();
        crate::database::raw_sql(
            "INSERT INTO users(id,username,email) VALUES('alice','alice','a@x'),('bob','bob','b@x');
             INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at) VALUES('s1','alice','2999-01-01T00:00:00Z','now');
             INSERT INTO friendships(user_a,user_b,created_at) VALUES('alice','bob','now');
             INSERT INTO chats(id,type,name,owner_id,created_at,last_activity) VALUES('g1','group','Team','alice','now','now'),('g2','group','Solo','alice','now','now'),('d1','dm',NULL,NULL,'now','now');
             INSERT INTO chat_members(chat_id,user_id,role,joined_at) VALUES('g1','alice','owner','1'),('g1','bob','member','2'),('g2','alice','owner','1'),('d1','alice','member','1'),('d1','bob','member','1');
             INSERT INTO messages(id,chat_id,sender_id,kind,payload,created_at) VALUES('m1','g2','alice','e2e','{}','now'),('m2','d1','alice','e2e','{}','now');",
        )
        .execute(&pool)
        .await
        .unwrap();
        let mut tx = pool.begin().await.unwrap();
        delete_user_data(&mut tx, "alice", "Alice").await.unwrap();
        tx.commit().await.unwrap();
        let scalar = |sql: &'static str| {
            let pool = pool.clone();
            async move {
                crate::database::query_scalar::<i64>(sql)
                    .fetch_one(&pool)
                    .await
                    .unwrap()
            }
        };
        assert_eq!(
            scalar("SELECT COUNT(*) FROM users WHERE id='alice'").await,
            0
        );
        assert_eq!(scalar("SELECT COUNT(*) FROM user_sessions").await, 0);
        assert_eq!(scalar("SELECT COUNT(*) FROM friendships").await, 0);
        // Group with others: bob owns it now. Group alone: gone.
        assert_eq!(
            scalar("SELECT COUNT(*) FROM chats WHERE id='g1' AND owner_id='bob'").await,
            1
        );
        assert_eq!(scalar("SELECT COUNT(*) FROM chat_members WHERE chat_id='g1' AND user_id='bob' AND role='owner'").await, 1);
        assert_eq!(scalar("SELECT COUNT(*) FROM chats WHERE id='g2'").await, 0);
        assert_eq!(
            scalar("SELECT COUNT(*) FROM messages WHERE id='m1'").await,
            0
        );
        // The DM stays with bob, including alice's message.
        assert_eq!(
            scalar("SELECT COUNT(*) FROM messages WHERE id='m2'").await,
            1
        );
        let _ = std::fs::remove_file(path);
    }
}
