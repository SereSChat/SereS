//! The SereS server API (the same endpoints the web client uses).
//!
//! The login is a cookie (`sessioncookie`). The app keeps the cookies itself so
//! they can be stored protected next to the keys and survive a restart.

use std::{
    collections::BTreeMap,
    sync::{Arc, Mutex},
    time::Duration,
};

use reqwest::{
    blocking::{Client, RequestBuilder, Response},
    header::{HeaderMap, ACCEPT, CONTENT_TYPE, COOKIE, SET_COOKIE},
    StatusCode,
};
use serde::de::DeserializeOwned;
use serde_json::Value;

/// Shown on the devices page; the web client recognises "SereS-Desktop".
pub const USER_AGENT: &str = concat!(
    "SereS-Desktop/",
    env!("CARGO_PKG_VERSION"),
    " (Windows NT 10.0; native)"
);

#[derive(Debug, Clone)]
pub struct ApiError {
    pub status: u16,
    pub message: String,
    pub data: Value,
    /// The server could not be reached at all (no answer, no connection).
    pub network: bool,
}

impl ApiError {
    pub fn network(message: impl Into<String>) -> Self {
        Self {
            status: 0,
            message: message.into(),
            data: Value::Null,
            network: true,
        }
    }

    pub fn other(message: impl Into<String>) -> Self {
        Self {
            status: 0,
            message: message.into(),
            data: Value::Null,
            network: false,
        }
    }

    /// No answer from the server, or an answer this app could not use.
    pub fn is_offline(&self) -> bool {
        self.status == 0
    }

    /// Only "the server could not be reached" (not a bad answer).
    pub fn is_network(&self) -> bool {
        self.network
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for ApiError {}

pub type ApiResult<T> = Result<T, ApiError>;

#[derive(Clone)]
pub struct Api {
    client: Client,
    base: Arc<Mutex<String>>,
    cookies: Arc<Mutex<BTreeMap<String, String>>>,
}

/// Checks a server address: https, or http only for this computer (tests).
pub fn clean_server(input: &str) -> Option<String> {
    let trimmed = input.trim().trim_end_matches('/');
    let with_scheme = if trimmed.contains("://") {
        trimmed.to_string()
    } else {
        format!("https://{trimmed}")
    };
    let url = url::Url::parse(&with_scheme).ok()?;
    let host = url.host_str()?;
    let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "::1");
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        _ => return None,
    }
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let mut out = format!("{}://{}", url.scheme(), host);
    if let Some(port) = url.port() {
        out.push_str(&format!(":{port}"));
    }
    Some(out)
}

impl Api {
    pub fn new(base: &str) -> Self {
        let client = Client::builder()
            .user_agent(USER_AGENT)
            .connect_timeout(Duration::from_secs(10))
            .timeout(Duration::from_secs(60))
            .redirect(reqwest::redirect::Policy::none())
            .build()
            .expect("HTTP client");
        Self {
            client,
            base: Arc::new(Mutex::new(base.to_string())),
            cookies: Arc::new(Mutex::new(BTreeMap::new())),
        }
    }

    pub fn base(&self) -> String {
        self.base.lock().map(|b| b.clone()).unwrap_or_default()
    }

    pub fn set_base(&self, base: &str) {
        if let Ok(mut b) = self.base.lock() {
            *b = base.to_string();
        }
    }

    pub fn cookies(&self) -> BTreeMap<String, String> {
        self.cookies.lock().map(|c| c.clone()).unwrap_or_default()
    }

    pub fn set_cookies(&self, cookies: BTreeMap<String, String>) {
        if let Ok(mut c) = self.cookies.lock() {
            *c = cookies;
        }
    }

    pub fn clear_cookies(&self) {
        self.set_cookies(BTreeMap::new());
    }

    pub fn has_session(&self) -> bool {
        self.cookies().contains_key("sessioncookie")
    }

    fn url(&self, path: &str) -> String {
        format!("{}{}", self.base(), path)
    }

    fn with_cookies(&self, request: RequestBuilder) -> RequestBuilder {
        let cookies = self.cookies();
        if cookies.is_empty() {
            return request;
        }
        let header = cookies
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect::<Vec<_>>()
            .join("; ");
        request.header(COOKIE, header)
    }

    fn take_cookies(&self, headers: &HeaderMap) {
        let Ok(mut jar) = self.cookies.lock() else {
            return;
        };
        for value in headers.get_all(SET_COOKIE) {
            let Ok(text) = value.to_str() else { continue };
            if let Some((name, value, expired)) = parse_set_cookie(text) {
                if expired || value.is_empty() {
                    jar.remove(&name);
                } else {
                    jar.insert(name, value);
                }
            }
        }
    }

    fn send(&self, request: RequestBuilder) -> ApiResult<(StatusCode, Value)> {
        let response: Response = self
            .with_cookies(request.header(ACCEPT, "application/json"))
            .send()
            .map_err(|e| ApiError::network(network_text(&e)))?;
        self.take_cookies(response.headers());
        let status = response.status();
        let data: Value = response.json().unwrap_or(Value::Null);
        Ok((status, data))
    }

    fn check(status: StatusCode, data: Value) -> ApiResult<Value> {
        let success = data.get("success").and_then(Value::as_bool).unwrap_or(true);
        if status.is_success() && success {
            return Ok(data);
        }
        let message = data
            .get("message")
            .and_then(Value::as_str)
            .map(str::to_string)
            .unwrap_or_else(|| format!("HTTP {}", status.as_u16()));
        Err(ApiError {
            status: status.as_u16(),
            message,
            data,
            network: false,
        })
    }

    pub fn get(&self, path: &str) -> ApiResult<Value> {
        let (status, data) = self.send(self.client.get(self.url(path)))?;
        Self::check(status, data)
    }

    pub fn get_as<T: DeserializeOwned>(&self, path: &str) -> ApiResult<T> {
        let value = self.get(path)?;
        serde_json::from_value(value).map_err(|e| ApiError::other(format!("Invalid answer: {e}")))
    }

    pub fn post(&self, path: &str, body: &Value) -> ApiResult<Value> {
        let (status, data) = self.send(
            self.client
                .post(self.url(path))
                .header(CONTENT_TYPE, "application/json")
                .body(body.to_string()),
        )?;
        Self::check(status, data)
    }

    /// Like `post`, but also returns the status and data of a refusal.
    pub fn try_post(&self, path: &str, body: &Value) -> ApiResult<(u16, Value)> {
        let (status, data) = self.send(
            self.client
                .post(self.url(path))
                .header(CONTENT_TYPE, "application/json")
                .body(body.to_string()),
        )?;
        Ok((status.as_u16(), data))
    }

    pub fn delete(&self, path: &str) -> ApiResult<Value> {
        let (status, data) = self.send(self.client.delete(self.url(path)))?;
        Self::check(status, data)
    }

    /// Uploads one file as a form field (profile picture).
    pub fn upload_form(
        &self,
        path: &str,
        field: &str,
        file_name: &str,
        data: Vec<u8>,
    ) -> ApiResult<Value> {
        let part = reqwest::blocking::multipart::Part::bytes(data).file_name(file_name.to_string());
        let form = reqwest::blocking::multipart::Form::new().part(field.to_string(), part);
        let (status, value) = self.send(self.client.post(self.url(path)).multipart(form))?;
        Self::check(status, value)
    }

    pub fn try_get(&self, path: &str) -> ApiResult<(u16, Value)> {
        let (status, data) = self.send(self.client.get(self.url(path)))?;
        Ok((status.as_u16(), data))
    }

    pub fn download(&self, path: &str) -> ApiResult<Vec<u8>> {
        let response = self
            .with_cookies(self.client.get(self.url(path)))
            .send()
            .map_err(|e| ApiError::network(network_text(&e)))?;
        let status = response.status();
        if !status.is_success() {
            return Err(ApiError {
                status: status.as_u16(),
                message: format!("HTTP {}", status.as_u16()),
                data: Value::Null,
                network: false,
            });
        }
        response
            .bytes()
            .map(|b| b.to_vec())
            .map_err(|e| ApiError::network(network_text(&e)))
    }

    pub fn upload(&self, path: &str, data: Vec<u8>) -> ApiResult<Value> {
        let (status, value) = self.send(
            self.client
                .post(self.url(path))
                .header(CONTENT_TYPE, "application/octet-stream")
                .body(data),
        )?;
        Self::check(status, value)
    }
}

fn network_text(error: &reqwest::Error) -> String {
    if error.is_timeout() {
        "The server is not answering".into()
    } else if error.is_connect() {
        "The server can't be reached".into()
    } else {
        error.to_string()
    }
}

/// (name, value, expired) of a `Set-Cookie` header.
fn parse_set_cookie(header: &str) -> Option<(String, String, bool)> {
    let mut parts = header.split(';');
    let (name, value) = parts.next()?.split_once('=')?;
    let name = name.trim();
    if name.is_empty() {
        return None;
    }
    let mut expired = false;
    for attr in parts {
        let attr = attr.trim();
        if let Some(age) = attr
            .strip_prefix("Max-Age=")
            .or_else(|| attr.strip_prefix("max-age="))
        {
            if age.trim().parse::<i64>().map(|a| a <= 0).unwrap_or(false) {
                expired = true;
            }
        }
        if let Some(date) = attr
            .strip_prefix("Expires=")
            .or_else(|| attr.strip_prefix("expires="))
        {
            if let Ok(when) = chrono::DateTime::parse_from_rfc2822(date.trim()) {
                if when < chrono::Utc::now() {
                    expired = true;
                }
            }
        }
    }
    Some((
        name.to_string(),
        value.trim().trim_matches('"').to_string(),
        expired,
    ))
}

/// Percent-encodes one path segment or query value.
pub fn enc(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cookies_are_parsed() {
        assert_eq!(
            parse_set_cookie("sessioncookie=abc; HttpOnly; SameSite=Strict; Path=/; Max-Age=100"),
            Some(("sessioncookie".into(), "abc".into(), false))
        );
        assert_eq!(
            parse_set_cookie("sessioncookie=; Path=/; Max-Age=0"),
            Some(("sessioncookie".into(), "".into(), true))
        );
        assert_eq!(parse_set_cookie("garbage"), None);
    }

    #[test]
    fn server_addresses_are_checked() {
        assert_eq!(
            clean_server("seres-chat.com/").as_deref(),
            Some("https://seres-chat.com")
        );
        // Plain http only for this computer (local test servers).
        let local = format!("{}://localhost:5055", "http");
        assert_eq!(clean_server(&local), Some(local.clone()));
        assert_eq!(clean_server(&format!("{}://example.com", "http")), None);
        assert_eq!(clean_server("https://user:pw@example.com"), None);
        assert_eq!(clean_server("ftp://example.com"), None);
    }
}
