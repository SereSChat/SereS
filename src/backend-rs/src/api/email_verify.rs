//! Confirming the e-mail address when an account is created.
//!
//! Before `/api/register` the client asks for a code at
//! `/api/register/email_code`. The server mails a 10 character code (letters
//! and numbers) that is valid for a few minutes; `/api/register` only creates
//! the account with the right code. Without e-mail (no SMTP) on the server, or
//! with `SERES_EMAIL_VERIFICATION=off`, no code is needed.

use super::{auth, client_ip, error, json_ok, json_response};
use crate::state::AppState;
use axum::{
    Json, Router,
    extract::{ConnectInfo, State},
    http::{HeaderMap, StatusCode},
    response::Response,
    routing::post,
};
use rand::{RngExt, rand_core::UnwrapErr, rngs::SysRng};
use serde_json::{Value, json};
use std::net::SocketAddr;

pub(crate) const CODE_LEN: usize = 10;
const CODE_MINUTES: i64 = 15;
const MAX_ATTEMPTS: i64 = 5;
/// No 0/O and 1/I/L, so the code can't be misread.
const ALPHABET: &[u8] = b"ABCDEFGHJKMNPQRSTUVWXYZ23456789";

pub fn router() -> Router<AppState> {
    Router::new().route("/api/register/email_code", post(request_code))
}

/// Is a code needed to register on this server?
pub(crate) fn verification_required() -> bool {
    #[cfg(test)]
    {
        tests::REQUIRED.with(|v| v.get())
    }
    #[cfg(not(test))]
    {
        let off = std::env::var("SERES_EMAIL_VERIFICATION").is_ok_and(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "off" | "0" | "false"
            )
        });
        !off && super::password_reset::mail_configured()
    }
}

fn random_code() -> String {
    let mut rng = UnwrapErr(SysRng);
    (0..CODE_LEN)
        .map(|_| ALPHABET[rng.random_range(0..ALPHABET.len())] as char)
        .collect()
}

/// What the user typed, without spaces or dashes, in capitals.
pub(crate) fn normalize_code(value: &str) -> String {
    value
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase()
}

fn email_key(email: &str) -> String {
    email.trim().to_lowercase()
}

/// The code in two blocks of five, easier to read and type.
fn pretty(code: &str) -> String {
    let (a, b) = code.split_at(code.len() / 2);
    format!("{a}-{b}")
}

async fn request_code(
    State(state): State<AppState>,
    ConnectInfo(peer): ConnectInfo<SocketAddr>,
    headers: HeaderMap,
    Json(body): Json<Value>,
) -> Response {
    let email = match body.get("email").and_then(Value::as_str) {
        Some(v) if !v.trim().is_empty() && v.chars().count() <= 254 => v.trim().to_owned(),
        _ => return error("Missing or invalid 'email'", StatusCode::BAD_REQUEST),
    };
    if auth::parse_email_address(&email).is_none() {
        return error("Email is invalid", StatusCode::BAD_REQUEST);
    }
    if !verification_required() {
        return json_ok(json!({"required": false}));
    }
    let username = body
        .get("username")
        .and_then(Value::as_str)
        .map(str::trim)
        .filter(|v| !v.is_empty() && v.chars().count() <= 64);
    let lang = body
        .get("lang")
        .and_then(Value::as_str)
        .filter(|v| matches!(*v, "en" | "de" | "fr"))
        .unwrap_or("en");
    let key = email_key(&email);
    let ip = client_ip(&headers, peer);
    if state.rate_limited(format!("email-code-ip:{ip}"), 10, 3600)
        || state.rate_limited(format!("email-code:{key}"), 5, 3600)
    {
        return error(
            "Too many attempts, please try again later",
            StatusCode::TOO_MANY_REQUESTS,
        );
    }
    // Same answer as /api/register would give, but before the user waits for a mail.
    let duplicate = crate::database::query(
        "SELECT 1 FROM users WHERE email=? COLLATE NOCASE OR username=? COLLATE NOCASE LIMIT 1",
    )
    .bind(&email)
    .bind(username.unwrap_or(""))
    .fetch_optional(&state.db)
    .await;
    match duplicate {
        Ok(Some(_)) => {
            return error(
                "Username already taken or email already in use",
                StatusCode::BAD_REQUEST,
            );
        }
        Ok(None) => {}
        Err(_) => return db_error(),
    }

    let code = random_code();
    let now = auth::now_iso();
    if store_code(&state, &key, &code, &now).await.is_err() {
        return db_error();
    }
    let (subject, template) = mail_copy(lang);
    let text = template
        .replace("{code}", &pretty(&code))
        .replace("{minutes}", &CODE_MINUTES.to_string());
    #[cfg(test)]
    tests::remember_sent(&key, &code);
    #[cfg(not(test))]
    tokio::task::spawn_blocking(move || {
        if let Err(err) = super::password_reset::send_mail(&email, subject, &text) {
            tracing::error!(error = %err, "e-mail confirmation code could not be sent");
        }
    });
    #[cfg(test)]
    let _ = (subject, text, email);
    json_ok(json!({"required": true, "minutes": CODE_MINUTES, "length": CODE_LEN}))
}

async fn store_code(state: &AppState, key: &str, code: &str, now: &str) -> Result<(), sqlx::Error> {
    let mut tx = state.db.begin_write().await?;
    crate::database::query("DELETE FROM email_codes WHERE email=? OR expires_at<=?")
        .bind(key)
        .bind(now)
        .execute(&mut *tx)
        .await?;
    crate::database::query(
        "INSERT INTO email_codes(email,code_hash,attempts,created_at,expires_at) VALUES(?,?,0,?,?)",
    )
    .bind(key)
    .bind(auth::hash_token(code))
    .bind(now)
    .bind(auth::iso_after(CODE_MINUTES * 60))
    .execute(&mut *tx)
    .await?;
    tx.commit().await
}

/// Why a code was refused at registration.
pub(crate) enum CodeCheck {
    Ok,
    Missing,
    Wrong,
    Database,
}

/// Checks the code for this address. A wrong code counts as an attempt;
/// after `MAX_ATTEMPTS` the code is gone and a new one is needed. The code
/// is only used up by `consume` when the account is really created.
pub(crate) async fn check_code(state: &AppState, email: &str, code: Option<&str>) -> CodeCheck {
    let Some(code) = code.map(normalize_code).filter(|v| !v.is_empty()) else {
        return CodeCheck::Missing;
    };
    let key = email_key(email);
    let now = auth::now_iso();
    let row = crate::database::query(
        "SELECT code_hash,attempts FROM email_codes WHERE email=? AND expires_at>? LIMIT 1",
    )
    .bind(&key)
    .bind(&now)
    .fetch_optional(&state.db)
    .await;
    let row = match row {
        Ok(Some(row)) => row,
        Ok(None) => return CodeCheck::Wrong,
        Err(_) => return CodeCheck::Database,
    };
    let stored: String = row.try_get("code_hash").unwrap_or_default();
    let attempts: i64 = row.try_get("attempts").unwrap_or(MAX_ATTEMPTS);
    let candidate = auth::hash_token(&code);
    let same = code.len() == CODE_LEN
        && stored.len() == candidate.len()
        && stored
            .bytes()
            .zip(candidate.bytes())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0;
    if same && attempts < MAX_ATTEMPTS {
        return CodeCheck::Ok;
    }
    let result = if attempts + 1 >= MAX_ATTEMPTS {
        crate::database::query("DELETE FROM email_codes WHERE email=?")
            .bind(&key)
            .execute(&state.db)
            .await
    } else {
        crate::database::query("UPDATE email_codes SET attempts=attempts+1 WHERE email=?")
            .bind(&key)
            .execute(&state.db)
            .await
    };
    if result.is_err() {
        return CodeCheck::Database;
    }
    CodeCheck::Wrong
}

/// Uses the code up, in the same transaction that creates the account.
pub(crate) async fn consume<'e>(
    executor: impl Into<crate::database::Ex<'e>>,
    email: &str,
) -> Result<(), sqlx::Error> {
    crate::database::query("DELETE FROM email_codes WHERE email=?")
        .bind(email_key(email))
        .execute(executor)
        .await
        .map(|_| ())
}

pub(crate) fn code_response(check: CodeCheck) -> Option<Response> {
    match check {
        CodeCheck::Ok => None,
        CodeCheck::Missing => Some(json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "message": "Please confirm your e-mail address with the code we sent you",
                "success": false,
                "email_code_required": true
            }),
        )),
        CodeCheck::Wrong => Some(json_response(
            StatusCode::BAD_REQUEST,
            json!({
                "message": "The code is wrong or expired",
                "success": false,
                "email_code_invalid": true
            }),
        )),
        CodeCheck::Database => Some(db_error()),
    }
}

fn db_error() -> Response {
    error("Database unavailable", StatusCode::INTERNAL_SERVER_ERROR)
}

fn mail_copy(language: &str) -> (&'static str, &'static str) {
    match language {
        "de" => (
            "Dein SereS-Bestätigungscode",
            "Hallo,\n\ndein Code zum Bestätigen deiner E-Mail-Adresse bei SereS lautet:\n\n    {code}\n\nGib ihn innerhalb von {minutes} Minuten bei der Registrierung ein.\n\nFalls du dich nicht bei SereS registrieren wolltest, ignoriere diese E-Mail einfach.\n",
        ),
        "fr" => (
            "Ton code de confirmation SereS",
            "Bonjour,\n\nvoici ton code pour confirmer ton adresse e-mail sur SereS :\n\n    {code}\n\nSaisis-le dans les {minutes} minutes lors de ton inscription.\n\nSi tu n'as pas voulu t'inscrire sur SereS, ignore simplement cet e-mail.\n",
        ),
        _ => (
            "Your SereS confirmation code",
            "Hi,\n\nyour code to confirm your e-mail address on SereS is:\n\n    {code}\n\nEnter it within {minutes} minutes to finish creating your account.\n\nIf you didn't try to sign up for SereS, you can ignore this e-mail.\n",
        ),
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::{cell::Cell, collections::HashMap, sync::Mutex};

    thread_local! {
        pub(crate) static REQUIRED: Cell<bool> = const { Cell::new(false) };
    }
    static SENT: Mutex<Option<HashMap<String, String>>> = Mutex::new(None);

    pub(crate) fn remember_sent(key: &str, code: &str) {
        SENT.lock()
            .unwrap()
            .get_or_insert_with(HashMap::new)
            .insert(key.to_owned(), code.to_owned());
    }

    pub(crate) fn sent_code(email: &str) -> Option<String> {
        SENT.lock()
            .unwrap()
            .as_ref()
            .and_then(|m| m.get(&email_key(email)).cloned())
    }

    /// Asks for a code like the login page does.
    pub(crate) async fn request_for_test(state: &AppState, email: &str) -> Value {
        let response = request_code(
            State(state.clone()),
            ConnectInfo(SocketAddr::from(([127, 0, 0, 1], 4000))),
            HeaderMap::new(),
            Json(json!({"email": email, "username": "someone-new", "lang": "de"})),
        )
        .await;
        let body = axum::body::to_bytes(response.into_body(), 16_384)
            .await
            .unwrap();
        serde_json::from_slice(&body).unwrap()
    }

    #[test]
    fn codes_have_ten_unambiguous_characters() {
        for _ in 0..200 {
            let code = random_code();
            assert_eq!(code.len(), CODE_LEN);
            assert!(code.bytes().all(|b| ALPHABET.contains(&b)));
            assert!(!code.contains(['0', 'O', '1', 'I', 'L']));
        }
        assert_eq!(normalize_code(" abcde-fghjk "), "ABCDEFGHJK");
        assert_eq!(pretty("ABCDEFGHJK"), "ABCDE-FGHJK");
    }
}
