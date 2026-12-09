//! Post-quantum key of an account (ML-KEM-768, hybrid with the P-256 keys).
//!
//! The browser makes the key; its seed is stored inside `enc_private` (which
//! only the password unlocks), the public key and its signature by the
//! account's signing key are published here. Each device then says that it
//! holds the key (`user_sessions.kem_ready`). Others only get the public key
//! while every device of the account has said so, so a device that can't
//! read post-quantum messages (older iOS / Windows app) never misses any:
//! senders fall back to the classic wrap for that account.

use super::auth::{require_user, session_hash, verify_password};
use super::{b64_field, error, json_ok, str_field};
use crate::state::AppState;
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use base64::{Engine, engine::general_purpose::STANDARD};
use serde_json::{Value, json};

/// Bytes of an ML-KEM-768 public key.
const KEM_PUBLIC_BYTES: usize = 1184;
/// Base64 of an ML-KEM-768 ciphertext (1088 bytes) is 1452 characters.
pub(crate) const KEM_CIPHERTEXT_B64_MAX: usize = 1452;

/// Columns for the ML-KEM key of `u` (a `users` row): `kem_ok` is 1 only
/// while the account has at least one live, approved device and all of its
/// live, approved devices hold the key (pending logins and expired sessions
/// don't count). Bind `now_iso()` twice, before the query's other values.
/// Read the result with [`published_kem`].
pub(crate) const KEM_COLUMNS_SQL: &str = "CASE WHEN u.pub_kem IS NOT NULL
    AND EXISTS (SELECT 1 FROM user_sessions ks WHERE ks.user_id=u.id AND ks.kem_ready=1 AND ks.approved=1 AND ks.expires_at>?)
    AND NOT EXISTS (SELECT 1 FROM user_sessions ks WHERE ks.user_id=u.id AND ks.kem_ready=0 AND ks.approved=1 AND ks.expires_at>?)
    THEN 1 ELSE 0 END AS kem_ok,u.pub_kem AS kem_pub_raw,u.kem_sig AS kem_sig_raw";

/// `(pub_kem, kem_sig)` to hand out for a row selected with [`KEM_COLUMNS_SQL`].
pub(crate) fn published_kem(row: &crate::database::Row) -> (Option<String>, Option<String>) {
    if row.try_get::<i64, _>("kem_ok").unwrap_or(0) != 1 {
        return (None, None);
    }
    (
        row.try_get::<Option<String>, _>("kem_pub_raw")
            .ok()
            .flatten(),
        row.try_get::<Option<String>, _>("kem_sig_raw")
            .ok()
            .flatten(),
    )
}

pub fn router() -> Router<AppState> {
    Router::new().route("/api/keys/kem", post(publish_kem))
}

/// Publishes the ML-KEM public key and marks this device as holding it.
/// A new public key (or a new enc_private) needs the password proof.
async fn publish_kem(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let user = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let Some(session) = session_hash(&headers) else {
        return error("Not logged in", StatusCode::UNAUTHORIZED);
    };
    let user_id: String = user.try_get("id").unwrap_or_default();
    let has_keys = user
        .try_get::<Option<String>, _>("pub_ecdh")
        .ok()
        .flatten()
        .is_some_and(|v| !v.is_empty());
    if !has_keys {
        return error("Your account has no keys yet", StatusCode::BAD_REQUEST);
    }
    let pub_kem = match b64_field(&body, "pub_kem", 1600) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    if STANDARD.decode(pub_kem).map(|v| v.len()).ok() != Some(KEM_PUBLIC_BYTES) {
        return error("Invalid 'pub_kem'", StatusCode::BAD_REQUEST);
    }
    let kem_sig = match b64_field(&body, "kem_sig", 256) {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let enc_private = match body.get("enc_private") {
        None | Some(Value::Null) => None,
        Some(_) => match str_field(&body, "enc_private", 8192) {
            Ok(v) => Some(v),
            Err(e) => return e.into_response(),
        },
    };
    let stored = user.try_get::<Option<String>, _>("pub_kem").ok().flatten();
    let changed = stored.as_deref() != Some(pub_kem);
    if changed || enc_private.is_some() {
        if state.rate_limited(format!("keys-kem:{user_id}"), 10, 300) {
            return error(
                "Too many attempts, please wait a few minutes",
                StatusCode::TOO_MANY_REQUESTS,
            );
        }
        let Ok(auth_hash) = b64_field(&body, "auth_hash", 128) else {
            return error("Password check needed", StatusCode::FORBIDDEN);
        };
        let passwd = user.try_get::<Option<String>, _>("passwd").ok().flatten();
        if !verify_password(passwd.as_deref(), auth_hash) {
            return error("Password check failed", StatusCode::FORBIDDEN);
        }
    }
    let mut tx = match state.db.begin_write().await {
        Ok(v) => v,
        Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
    };
    if changed && stored.is_some() {
        // Another device still holds the published key: replacing it would
        // make the post-quantum messages wrapped for it unreadable. That
        // device stores the key again at its next password login.
        let held = crate::database::query_scalar::<i64>(
            "SELECT COUNT(*) FROM user_sessions WHERE user_id=? AND token_hash!=? AND kem_ready=1 AND approved=1 AND expires_at>?",
        )
        .bind(&user_id)
        .bind(&session)
        .bind(super::auth::now_iso())
        .fetch_one(&mut *tx)
        .await;
        match held {
            Ok(0) => {}
            Ok(_) => {
                return error(
                    "Another device still holds the post-quantum key",
                    StatusCode::CONFLICT,
                );
            }
            Err(_) => return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
    if changed {
        // Devices holding the old key can't read messages for the new one.
        let ok = crate::database::query("UPDATE users SET pub_kem=?,kem_sig=? WHERE id=?")
            .bind(pub_kem)
            .bind(kem_sig)
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .is_ok()
            && crate::database::query("UPDATE user_sessions SET kem_ready=0 WHERE user_id=?")
                .bind(&user_id)
                .execute(&mut *tx)
                .await
                .is_ok();
        if !ok {
            return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR);
        }
    }
    if let Some(enc) = enc_private
        && crate::database::query("UPDATE users SET enc_private=? WHERE id=?")
            .bind(enc)
            .bind(&user_id)
            .execute(&mut *tx)
            .await
            .is_err()
    {
        return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR);
    }
    if crate::database::query(
        "UPDATE user_sessions SET kem_ready=1 WHERE token_hash=? AND user_id=?",
    )
    .bind(&session)
    .bind(&user_id)
    .execute(&mut *tx)
    .await
    .is_err()
        || tx.commit().await.is_err()
    {
        return error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR);
    }
    json_ok(json!({"pub_kem": pub_kem}))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::database::Db as SqlitePool;
    use axum::{
        body::to_bytes,
        http::{HeaderValue, header},
    };

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        async fn new() -> (Self, AppState) {
            let dir = std::env::temp_dir().join(format!("seres-kem-{}", uuid::Uuid::new_v4()));
            let pool = crate::db::connect(&dir.join("users.db")).await.unwrap();
            (Self(dir), AppState::new(pool))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn session(pool: &SqlitePool, user_id: &str, name: &str) -> HeaderMap {
        let token = format!("tok-{name}");
        crate::database::query(
            "INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,?,'2999-01-01T00:00:00Z','now',1)",
        )
        .bind(crate::api::auth::hash_token(&token))
        .bind(user_id)
        .execute(pool)
        .await
        .unwrap();
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("sessioncookie={token}")).unwrap(),
        );
        headers
    }

    async fn published(pool: &SqlitePool, user_id: &str) -> Option<String> {
        let now = crate::api::auth::now_iso();
        let row = crate::database::query(&format!(
            "SELECT {KEM_COLUMNS_SQL} FROM users u WHERE u.id=?"
        ))
        .bind(&now)
        .bind(&now)
        .bind(user_id)
        .fetch_one(pool)
        .await
        .unwrap();
        published_kem(&row).0
    }

    async fn call(state: &AppState, headers: &HeaderMap, body: Value) -> (StatusCode, Value) {
        let response = publish_kem(State(state.clone()), headers.clone(), Json(body)).await;
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    #[tokio::test]
    async fn kem_key_needs_password_and_is_only_published_when_all_devices_hold_it() {
        let (_fixture, state) = Fixture::new().await;
        let pool = &state.db;
        let auth = STANDARD.encode([5u8; 32]);
        let hashed = crate::api::auth::hash_password(&auth).unwrap();
        crate::database::query("INSERT INTO users(id,username,passwd,auth_version,pub_ecdh,pub_sign,enc_private) VALUES('u1','alice',?,1,'ecdh','sign','{\"v\":1}')")
            .bind(hashed)
            .execute(pool)
            .await
            .unwrap();
        let web = session(pool, "u1", "web").await;
        let app = session(pool, "u1", "app").await;
        let kem = STANDARD.encode([9u8; KEM_PUBLIC_BYTES]);
        let sig = STANDARD.encode([1u8; 64]);

        // A new key without the password proof is refused.
        let (status, _) = call(&state, &web, json!({"pub_kem": kem, "kem_sig": sig})).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        let (status, _) = call(
            &state,
            &web,
            json!({"pub_kem": kem, "kem_sig": sig, "auth_hash": STANDARD.encode([6u8; 32])}),
        )
        .await;
        assert_eq!(status, StatusCode::FORBIDDEN);
        // Wrong size.
        let (status, _) = call(
            &state,
            &web,
            json!({"pub_kem": STANDARD.encode([9u8; 32]), "kem_sig": sig, "auth_hash": auth}),
        )
        .await;
        assert_eq!(status, StatusCode::BAD_REQUEST);

        let (status, body) = call(
            &state,
            &web,
            json!({"pub_kem": kem, "kem_sig": sig, "auth_hash": auth, "enc_private": "{\"v\":1,\"new\":1}"}),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let enc: String =
            crate::database::query_scalar("SELECT enc_private FROM users WHERE id='u1'")
                .fetch_one(pool)
                .await
                .unwrap();
        assert_eq!(enc, "{\"v\":1,\"new\":1}");
        // The app device has not said it holds the key: not published yet.
        assert_eq!(published(pool, "u1").await, None);

        // Same key from the other device: no password needed.
        let (status, _) = call(&state, &app, json!({"pub_kem": kem, "kem_sig": sig})).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(published(pool, "u1").await, Some(kem.clone()));

        // A new device that can't (older app) stops publishing again.
        let _old_app = session(pool, "u1", "old-app").await;
        assert_eq!(published(pool, "u1").await, None);
        crate::database::query("DELETE FROM user_sessions WHERE token_hash=?")
            .bind(crate::api::auth::hash_token("tok-old-app"))
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(published(pool, "u1").await, Some(kem.clone()));

        // Pending logins and expired sessions don't hold it back.
        crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES('pending','u1','2999-01-01T00:00:00Z','now',0)")
            .execute(pool)
            .await
            .unwrap();
        crate::database::query("INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES('expired','u1','2000-01-01T00:00:00Z','now',1)")
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(published(pool, "u1").await, Some(kem.clone()));

        // A different key is refused while another device still holds the old one.
        let other = STANDARD.encode([8u8; KEM_PUBLIC_BYTES]);
        let (status, _) = call(
            &state,
            &web,
            json!({"pub_kem": other, "kem_sig": sig, "auth_hash": auth}),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT);
        assert_eq!(published(pool, "u1").await, Some(kem.clone()));

        // Once no other device has it, a new key replaces it and resets the devices.
        crate::database::query("DELETE FROM user_sessions WHERE token_hash=?")
            .bind(crate::api::auth::hash_token("tok-app"))
            .execute(pool)
            .await
            .unwrap();
        let (status, _) = call(
            &state,
            &web,
            json!({"pub_kem": other, "kem_sig": sig, "auth_hash": auth}),
        )
        .await;
        assert_eq!(status, StatusCode::OK);
        let ready: i64 = crate::database::query_scalar(
            "SELECT COUNT(*) FROM user_sessions WHERE user_id='u1' AND kem_ready=1",
        )
        .fetch_one(pool)
        .await
        .unwrap();
        assert_eq!(ready, 1);
        assert_eq!(published(pool, "u1").await, Some(other.clone()));

        // No devices at all: nothing is published.
        crate::database::query("DELETE FROM user_sessions WHERE user_id='u1'")
            .execute(pool)
            .await
            .unwrap();
        assert_eq!(published(pool, "u1").await, None);
    }
}
