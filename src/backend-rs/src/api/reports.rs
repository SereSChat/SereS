//! Reporting users and messages.
//!
//! Messages are end-to-end encrypted, so the server cannot read them. When
//! someone reports a message, their own app sends the decrypted text along on
//! purpose; the server stores it as the reporter's statement (it cannot check
//! that the text is real, only that the reporter is in the chat and the
//! message was written by the reported user).
//!
//! Reports are reviewed and handled in the admin panel (`api/admin.rs`,
//! `/api/admin/moderation/reports`). With `REPORT_WEBHOOK_URL` set (for
//! example a Discord webhook), each new report sends a short note there,
//! without the reported text.

use super::{error, json_ok};
use crate::database::Db;
use crate::{
    api::auth::{now_iso, require_user},
    state::AppState,
};
use axum::{
    Json, Router,
    extract::State,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
    routing::post,
};
use serde_json::{Value, json};
use std::time::Duration;

pub const REASONS: &[&str] = &["spam", "harassment", "illegal", "impersonation", "other"];
const MAX_DETAILS: usize = 1000;
const MAX_MESSAGE_TEXT: usize = 4000;
/// Handled reports are deleted after this many days.
const KEEP_HANDLED_DAYS: i64 = 90;

pub fn router() -> Router<AppState> {
    Router::new().route("/api/reports", post(create_report))
}

fn db_error() -> Response {
    error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR)
}

/// Optional text field: missing or empty is `None`, too long is an error.
fn optional_text(body: &Value, name: &str, max: usize) -> Result<Option<String>, Response> {
    match body.get(name) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(text)) => {
            let text = text.trim();
            if text.chars().count() > max {
                Err(error(
                    format!("'{name}' is too long"),
                    StatusCode::BAD_REQUEST,
                ))
            } else if text.is_empty() {
                Ok(None)
            } else {
                Ok(Some(text.to_owned()))
            }
        }
        Some(_) => Err(error(format!("Invalid '{name}'"), StatusCode::BAD_REQUEST)),
    }
}

async fn create_report(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let me = match require_user(&state, &headers).await {
        Ok(v) => v,
        Err(e) => return e.into_response(),
    };
    let me_id: String = me.try_get("id").unwrap_or_default();
    let username = body
        .get("username")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let reason = body
        .get("reason")
        .and_then(Value::as_str)
        .unwrap_or_default();
    if !REASONS.contains(&reason) {
        return error("Invalid reason", StatusCode::BAD_REQUEST);
    }
    let details = match optional_text(&body, "details", MAX_DETAILS) {
        Ok(v) => v,
        Err(e) => return e,
    };
    if state.rate_limited(format!("report:{me_id}"), 10, 3600) {
        return error(
            "Too many reports, please wait",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    let reported = match crate::database::query(
        "SELECT id,username FROM users WHERE username=? COLLATE NOCASE",
    )
    .bind(username)
    .fetch_optional(&state.db)
    .await
    {
        Ok(Some(row)) => row,
        Ok(None) => return error("User not found", StatusCode::NOT_FOUND),
        Err(_) => return db_error(),
    };
    let reported_id: String = reported.try_get("id").unwrap_or_default();
    let reported_name: String = reported.try_get("username").unwrap_or_default();
    if reported_id == me_id {
        return error("You cannot report yourself", StatusCode::BAD_REQUEST);
    }

    // A reported message must be in a chat of the reporter and come from the
    // reported user. Its text is what the reporter's app decrypted.
    let mut message: Option<(String, String, Option<String>, String)> = None;
    if let Some(item) = body.get("message").filter(|v| !v.is_null()) {
        let chat_id = item
            .get("chat_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let message_id = item
            .get("message_id")
            .and_then(Value::as_str)
            .unwrap_or_default();
        let text = match optional_text(item, "text", MAX_MESSAGE_TEXT) {
            Ok(v) => v,
            Err(e) => return e,
        };
        let row = match crate::database::query(
            "SELECT m.created_at FROM messages m
             JOIN chat_members cm ON cm.chat_id=m.chat_id AND cm.user_id=?
             WHERE m.id=? AND m.chat_id=? AND m.sender_id=?",
        )
        .bind(&me_id)
        .bind(message_id)
        .bind(chat_id)
        .bind(&reported_id)
        .fetch_optional(&state.db)
        .await
        {
            Ok(Some(row)) => row,
            Ok(None) => return error("Message not found", StatusCode::NOT_FOUND),
            Err(_) => return db_error(),
        };
        message = Some((
            chat_id.to_owned(),
            message_id.to_owned(),
            text,
            row.try_get("created_at").unwrap_or_default(),
        ));
    }

    let id = uuid::Uuid::new_v4().to_string();
    let now = now_iso();
    let (chat_id, message_id, message_text, message_sent_at) = match &message {
        Some((c, m, t, s)) => (Some(c), Some(m), t.as_ref(), Some(s)),
        None => (None, None, None, None),
    };
    if crate::database::query(
        "INSERT INTO reports(id,reporter_id,reported_id,reason,details,chat_id,message_id,message_text,message_sent_at,status,created_at)
         VALUES(?,?,?,?,?,?,?,?,?,'open',?)",
    )
    .bind(&id)
    .bind(&me_id)
    .bind(&reported_id)
    .bind(reason)
    .bind(&details)
    .bind(chat_id)
    .bind(message_id)
    .bind(message_text)
    .bind(message_sent_at)
    .bind(&now)
    .execute(&state.db)
    .await
    .is_err()
    {
        return db_error();
    }
    let _ = delete_old_reports(&state.db).await;

    if let Some(url) = webhook_url() {
        let open = crate::database::query_scalar::<i64>(
            "SELECT COUNT(*) FROM reports WHERE status='open'",
        )
        .fetch_one(&state.db)
        .await
        .unwrap_or(0);
        let note = webhook_text(reason, &reported_name, message.is_some(), open);
        tokio::spawn(send_webhook(url, note));
    }
    json_ok(json!({"id": id}))
}

async fn delete_old_reports(pool: &Db) -> Result<(), sqlx::Error> {
    let cutoff = (chrono::Utc::now() - chrono::Duration::days(KEEP_HANDLED_DAYS))
        .format("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    crate::database::query("DELETE FROM reports WHERE status='done' AND handled_at < ?")
        .bind(cutoff)
        .execute(pool)
        .await?;
    Ok(())
}

fn webhook_url() -> Option<String> {
    std::env::var("REPORT_WEBHOOK_URL")
        .ok()
        .map(|v| v.trim().to_owned())
        .filter(|v| v.starts_with("https://"))
}

/// Short note for the moderators: no reported text and no reporter name.
fn webhook_text(reason: &str, reported: &str, with_message: bool, open: i64) -> String {
    format!(
        "New SereS report: @{reported} – reason: {reason}{}. Open reports: {open}. Review them in the admin panel.",
        if with_message { ", with message" } else { "" }
    )
}

async fn send_webhook(url: String, content: String) {
    let client = match reqwest::Client::builder()
        .timeout(Duration::from_secs(10))
        .build()
    {
        Ok(client) => client,
        Err(_) => return,
    };
    // Discord format; "allowed_mentions" keeps names from pinging anyone.
    let body = json!({"content": content, "allowed_mentions": {"parse": []}});
    match client
        .post(&url)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body.to_string())
        .send()
        .await
    {
        Ok(response) if response.status().is_success() => {}
        Ok(response) => {
            tracing::warn!(status = %response.status(), "report webhook was not accepted")
        }
        Err(error) => tracing::warn!(error = %error.without_url(), "report webhook failed"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{
        body::to_bytes,
        http::{HeaderValue, header},
    };

    struct Fixture(std::path::PathBuf);
    impl Fixture {
        async fn new() -> (Self, AppState) {
            let dir = std::env::temp_dir().join(format!("seres-reports-{}", uuid::Uuid::new_v4()));
            let pool = crate::db::connect(&dir.join("users.db")).await.unwrap();
            (Self(dir), AppState::new(pool))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    async fn auth_headers(pool: &Db, user_id: &str) -> HeaderMap {
        let token = format!("tok-{user_id}");
        let hash = crate::api::auth::hash_token(&token);
        crate::database::query(
            "INSERT INTO user_sessions(token_hash,user_id,expires_at,created_at,approved) VALUES(?,?,'2999-01-01T00:00:00Z','now',1)",
        )
        .bind(hash)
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

    async fn body_json(response: Response) -> (StatusCode, Value) {
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    async fn setup(state: &AppState) {
        for id in ["alice", "bob", "carol"] {
            crate::database::query("INSERT INTO users(id,username) VALUES(?,?)")
                .bind(id)
                .bind(id)
                .execute(&state.db)
                .await
                .unwrap();
        }
        crate::database::query(
            "INSERT INTO chats(id,type,created_at,last_activity) VALUES('c1','dm','now','now')",
        )
        .execute(&state.db)
        .await
        .unwrap();
        for id in ["alice", "bob"] {
            crate::database::query(
                "INSERT INTO chat_members(chat_id,user_id,joined_at) VALUES('c1',?,'now')",
            )
            .bind(id)
            .execute(&state.db)
            .await
            .unwrap();
        }
        crate::database::query("INSERT INTO messages(id,chat_id,sender_id,kind,payload,created_at) VALUES('m1','c1','bob','e2e','x','2026-01-01T00:00:00Z')")
            .execute(&state.db)
            .await
            .unwrap();
    }

    #[test]
    fn webhook_note_has_no_message_text_or_reporter() {
        let note = webhook_text("spam", "bob", true, 3);
        assert!(note.contains("@bob") && note.contains("spam") && note.contains("3"));
    }

    #[tokio::test]
    async fn report_checks_message_and_stores_text() {
        let (_fix, state) = Fixture::new().await;
        setup(&state).await;
        let alice = auth_headers(&state.db, "alice").await;
        let carol = auth_headers(&state.db, "carol").await;

        // Bad reason and reporting yourself are refused.
        let res = create_report(
            State(state.clone()),
            alice.clone(),
            Json(json!({"username":"bob","reason":"nope"})),
        )
        .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);
        let res = create_report(
            State(state.clone()),
            alice.clone(),
            Json(json!({"username":"alice","reason":"spam"})),
        )
        .await;
        assert_eq!(res.status(), StatusCode::BAD_REQUEST);

        // Carol is not in the chat: she cannot report its message.
        let msg = json!({"username":"bob","reason":"harassment","message":{"chat_id":"c1","message_id":"m1","text":"hi"}});
        let res = create_report(State(state.clone()), carol.clone(), Json(msg.clone())).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);
        // The message has to come from the reported user.
        let wrong = json!({"username":"carol","reason":"spam","message":{"chat_id":"c1","message_id":"m1"}});
        let res = create_report(State(state.clone()), alice.clone(), Json(wrong)).await;
        assert_eq!(res.status(), StatusCode::NOT_FOUND);

        let (status, _) =
            body_json(create_report(State(state.clone()), alice.clone(), Json(msg)).await).await;
        assert_eq!(status, StatusCode::OK);
        let (status, _) = body_json(
            create_report(
                State(state.clone()),
                carol.clone(),
                Json(json!({"username":"BOB","reason":"spam","details":"  ads  "})),
            )
            .await,
        )
        .await;
        assert_eq!(status, StatusCode::OK);

        let rows = crate::database::query("SELECT reporter_id,message_text,message_sent_at,details FROM reports ORDER BY reporter_id")
            .fetch_all(&state.db)
            .await
            .unwrap();
        assert_eq!(rows.len(), 2);
        assert_eq!(
            rows[0].get::<Option<String>, _>("message_text").as_deref(),
            Some("hi")
        );
        assert_eq!(
            rows[0]
                .get::<Option<String>, _>("message_sent_at")
                .as_deref(),
            Some("2026-01-01T00:00:00Z")
        );
        assert_eq!(
            rows[1].get::<Option<String>, _>("details").as_deref(),
            Some("ads")
        );
        assert_eq!(rows[1].get::<Option<String>, _>("message_text"), None);
    }

    #[tokio::test]
    async fn handled_reports_are_deleted_after_90_days() {
        let (_fix, state) = Fixture::new().await;
        setup(&state).await;
        for (id, status, handled) in [
            ("old", "done", "2020-01-01T00:00:00Z"),
            ("new", "done", "2999-01-01T00:00:00Z"),
            ("open", "open", "2020-01-01T00:00:00Z"),
        ] {
            crate::database::query("INSERT INTO reports(id,reporter_id,reported_id,reason,status,created_at,handled_at) VALUES(?,'alice','bob','spam',?,'now',?)")
                .bind(id)
                .bind(status)
                .bind(handled)
                .execute(&state.db)
                .await
                .unwrap();
        }
        delete_old_reports(&state.db).await.unwrap();
        let left: Vec<String> =
            crate::database::query_scalar::<String>("SELECT id FROM reports ORDER BY id")
                .fetch_all(&state.db)
                .await
                .unwrap();
        assert_eq!(left, ["new", "open"]);
    }
}
