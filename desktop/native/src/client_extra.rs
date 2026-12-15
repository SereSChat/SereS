//! Everything around the chats that the website's menus offer: friends and
//! requests, groups, chat settings, pins, scheduled messages, profile,
//! password, two-factor login and backup codes.

use serde_json::{json, Value};

use super::{Client, Shown};
use crate::{
    api::{enc, ApiResult},
    crypto::{self, PublicKeys},
    i18n::t,
    models::{Content, Me, Message, UserRef},
};

#[derive(Debug, Clone, Default)]
pub struct Social {
    pub friends: Vec<UserRef>,
    pub incoming: Vec<UserRef>,
    pub outgoing: Vec<UserRef>,
    pub blocked: Vec<UserRef>,
}

#[derive(Debug, Clone, Default)]
pub struct TwofaStatus {
    pub enabled: bool,
    pub totp: bool,
    /// (id, name, last used)
    pub passkeys: Vec<(String, String, Option<String>)>,
}

#[derive(Debug, Clone)]
pub struct Scheduled {
    pub id: String,
    pub send_at: String,
    pub shown: Shown,
}

fn users(value: &Value) -> Vec<UserRef> {
    serde_json::from_value(value.clone()).unwrap_or_default()
}

impl Client {
    pub fn social(&mut self) -> ApiResult<Social> {
        let data = self.api.get("/api/friends")?;
        Ok(Social {
            friends: users(&data["friends"]),
            incoming: users(&data["incoming"]),
            outgoing: users(&data["outgoing"]),
            blocked: users(&data["blocked"]),
        })
    }

    /// request, accept, decline, cancel, remove, block or unblock.
    pub fn friend_action(&mut self, action: &str, username: &str) -> ApiResult<Value> {
        let path = match action {
            "block" => "/api/block".to_string(),
            "unblock" => "/api/unblock".to_string(),
            other => format!("/api/friends/{other}"),
        };
        self.api.post(&path, &json!({ "username": username }))
    }

    pub fn mute_user(&mut self, username: &str, muted: bool) -> ApiResult<Value> {
        self.api.post(
            "/api/users/mute",
            &json!({ "username": username, "muted": muted }),
        )
    }

    pub fn create_group(&mut self, name: &str, usernames: &[String]) -> ApiResult<String> {
        let data = self.api.post(
            "/api/chats",
            &json!({ "type": "group", "name": name, "usernames": usernames }),
        )?;
        Ok(data["chat_id"].as_str().unwrap_or_default().to_string())
    }

    /// `/api/chats/{id}/{what}` with a JSON body (prefs, rename, members, …).
    pub fn chat_post(&mut self, chat_id: &str, what: &str, body: Value) -> ApiResult<Value> {
        self.api
            .post(&format!("/api/chats/{}/{what}", enc(chat_id)), &body)
    }

    pub fn invite_token(&mut self, renew: bool) -> ApiResult<String> {
        let data = if renew {
            self.api.post("/api/invite/renew", &json!({}))?
        } else {
            self.api.get("/api/invite")?
        };
        Ok(data["token"].as_str().unwrap_or_default().to_string())
    }

    fn members_for_encryption(&mut self, chat_id: &str) -> Result<Vec<PublicKeys>, String> {
        let details = self.chat_details(chat_id).map_err(|e| e.message)?;
        if !details.changed.is_empty() {
            return Err(t("msg.keyChanged"));
        }
        if !details.missing.is_empty() {
            return Err(t("msg.missingKeys"));
        }
        Ok(details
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
            .collect())
    }

    /// Encrypts like a normal message and lets the server send it at `send_at` (RFC 3339).
    pub fn schedule(
        &mut self,
        chat_id: &str,
        content: &Content,
        send_at: &str,
    ) -> Result<(), String> {
        let body = serde_json::to_vec(content).map_err(|e| e.to_string())?;
        for attempt in 0..2 {
            let members = self.members_for_encryption(chat_id)?;
            let identity = self
                .identity
                .as_ref()
                .ok_or_else(|| t("login.unlockFailed"))?;
            let id = uuid::Uuid::new_v4().to_string();
            let envelope = crypto::encrypt_message(identity, chat_id, &id, &body, &members)
                .map_err(|e| e.to_string())?;
            match self.api.post(
                &format!("/api/chats/{}/scheduled", enc(chat_id)),
                &json!({ "id": id, "payload": envelope, "send_at": send_at }),
            ) {
                Ok(_) => return Ok(()),
                Err(e) if e.status == 409 && attempt == 0 => continue,
                Err(e) => return Err(e.message),
            }
        }
        Err(t("common.requestFailed"))
    }

    pub fn scheduled(&mut self, chat_id: &str) -> ApiResult<Vec<Scheduled>> {
        let data = self
            .api
            .get(&format!("/api/chats/{}/scheduled", enc(chat_id)))?;
        let my_id = self.me.as_ref().map(|m| m.id.clone()).unwrap_or_default();
        let my_name = self
            .me
            .as_ref()
            .map(|m| m.username.clone())
            .unwrap_or_default();
        let mut list = Vec::new();
        for item in data["messages"].as_array().cloned().unwrap_or_default() {
            let id = item["id"].as_str().unwrap_or_default().to_string();
            let message = Message {
                id: id.clone(),
                seq: 0,
                rev: 0,
                sender_id: Some(my_id.clone()),
                sender: Some(my_name.clone()),
                kind: "e2e".into(),
                payload: item.get("payload").cloned(),
                created_at: item["created_at"].as_str().unwrap_or_default().to_string(),
                ..Default::default()
            };
            let shown = self.show(chat_id, &message);
            list.push(Scheduled {
                id,
                send_at: item["send_at"].as_str().unwrap_or_default().to_string(),
                shown,
            });
        }
        Ok(list)
    }

    pub fn cancel_scheduled(&mut self, chat_id: &str, id: &str) -> ApiResult<()> {
        self.api
            .delete(&format!(
                "/api/chats/{}/scheduled/{}",
                enc(chat_id),
                enc(id)
            ))
            .map(|_| ())
    }

    pub fn refresh_me(&mut self) -> ApiResult<Me> {
        let data = self.api.get("/api/me")?;
        let fresh: Me = serde_json::from_value(data["user"].clone())
            .map_err(|_| crate::api::ApiError::other(t("common.requestFailed")))?;
        if let Some(me) = &mut self.me {
            me.display_name = fresh.display_name.clone();
            me.status = fresh.status.clone();
            me.show_last_seen = fresh.show_last_seen;
            me.friend_requests_from = fresh.friend_requests_from.clone();
            me.enc_private = fresh.enc_private.clone();
            me.lang = fresh.lang.clone();
            return Ok(me.clone());
        }
        Ok(fresh)
    }

    pub fn set_profile(&mut self, what: &str, body: Value) -> ApiResult<Value> {
        self.api.post(&format!("/api/profile/{what}"), &body)
    }

    pub fn upload_avatar(&mut self, name: &str, data: Vec<u8>) -> ApiResult<Value> {
        self.api
            .upload_form("/api/upload_avatar", "avatar_img", name, data)
    }

    pub fn avatar(&mut self, username: &str) -> Option<Vec<u8>> {
        self.api
            .download(&format!("/api/users/{}/avatar", enc(username)))
            .ok()
            .filter(|b| !b.is_empty())
    }

    /// The password proof the server checks for account changes.
    fn password_proof(&self, password: &str) -> Result<crypto::AccountKeys, String> {
        let username = self
            .me
            .as_ref()
            .map(|m| m.username.clone())
            .unwrap_or_default();
        let pre = self
            .api
            .post("/api/prelogin", &json!({ "nameomail": username }))
            .map_err(|e| e.message)?;
        let salt = pre["kdf_salt"].as_str().unwrap_or_default();
        let iterations = pre["kdf_iterations"].as_u64().unwrap_or(0) as u32;
        crypto::derive_account_keys(password, salt, iterations)
            .map_err(|_| t("settings.wrongPassword"))
    }

    /// Opens the stored keys with the password: proves it is the right one.
    fn unlock_with(&mut self, keys: &crypto::AccountKeys) -> Result<crypto::Identity, String> {
        let fresh = self.refresh_me().map_err(|e| e.message)?;
        crypto::unlock_identity(
            &fresh.id,
            &fresh.enc_private,
            &*keys.wrap_key,
            &fresh.pub_ecdh,
            &fresh.pub_sign,
        )
        .map_err(|_| t("settings.wrongPassword"))
    }

    pub fn change_password(&mut self, old: &str, new: &str) -> Result<(), String> {
        let old_keys = self.password_proof(old)?;
        let identity = self.unlock_with(&old_keys)?;
        let salt = crypto::new_salt();
        let new_keys = crypto::derive_account_keys(new, &salt, crypto::DEFAULT_ITERATIONS)
            .map_err(|e| e.to_string())?;
        let enc_private = crypto::encrypt_private_keys(&identity, &*new_keys.wrap_key)
            .map_err(|e| e.to_string())?;
        self.api
            .post(
                "/api/change_password",
                &json!({
                    "old_auth_hash": old_keys.auth_hash,
                    "auth_hash": new_keys.auth_hash,
                    "kdf_salt": salt,
                    "kdf_iterations": crypto::DEFAULT_ITERATIONS,
                    "enc_private": enc_private,
                }),
            )
            .map_err(|e| e.message)?;
        if let Some(me) = &mut self.me {
            me.enc_private = enc_private;
        }
        Ok(())
    }

    pub fn delete_account(&mut self, password: &str, code: &str) -> Result<(), String> {
        let keys = self.password_proof(password)?;
        let mut body = json!({ "old_auth_hash": keys.auth_hash });
        if !code.is_empty() {
            body["code"] = json!(code);
        }
        match self.api.post("/api/account/delete", &body) {
            Ok(_) => {
                self.logout_local();
                Ok(())
            }
            Err(e) if e.status == 403 => Err(t("account.deleteNeedsCode")),
            Err(e) => Err(e.message),
        }
    }

    pub fn twofa_status(&mut self) -> ApiResult<TwofaStatus> {
        let data = self.api.get("/api/2fa")?;
        Ok(TwofaStatus {
            enabled: data["enabled"].as_bool().unwrap_or(false),
            totp: data["totp"].as_bool().unwrap_or(false),
            passkeys: data["passkeys"]
                .as_array()
                .cloned()
                .unwrap_or_default()
                .iter()
                .map(|p| {
                    (
                        p["id"]
                            .as_str()
                            .map(str::to_string)
                            .unwrap_or_else(|| p["id"].to_string()),
                        p["name"].as_str().unwrap_or_default().to_string(),
                        p["last_used_at"].as_str().map(str::to_string),
                    )
                })
                .collect(),
        })
    }

    /// Returns (otpauth URI, secret).
    pub fn totp_setup(&mut self, password: &str) -> Result<(String, String), String> {
        let keys = self.password_proof(password)?;
        let data = self
            .api
            .post(
                "/api/2fa/totp/setup",
                &json!({ "old_auth_hash": keys.auth_hash }),
            )
            .map_err(|e| e.message)?;
        Ok((
            data["uri"].as_str().unwrap_or_default().to_string(),
            data["secret"].as_str().unwrap_or_default().to_string(),
        ))
    }

    pub fn totp_enable(&mut self, code: &str) -> Result<(), String> {
        self.api
            .post("/api/2fa/totp/enable", &json!({ "code": code }))
            .map(|_| ())
            .map_err(|e| e.message)
    }

    /// Adds a passkey (Windows Hello, a security key, a phone) as a second
    /// factor. Blocks while the Windows dialog is open.
    pub fn passkey_add(&mut self, password: &str, name: &str) -> Result<(), String> {
        let keys = self.password_proof(password)?;
        let start = self
            .api
            .post(
                "/api/2fa/passkeys/options",
                &json!({ "old_auth_hash": keys.auth_hash }),
            )
            .map_err(|e| e.message)?;
        let credential = crate::passkey::create(&start["options"], &self.api.base())?;
        self.api
            .post(
                "/api/2fa/passkeys/register",
                &json!({ "token": start["token"], "credential": credential, "name": name }),
            )
            .map(|_| ())
            .map_err(|e| e.message)
    }

    /// Removes the authenticator app (`passkey` = None) or a passkey.
    pub fn twofa_remove(
        &mut self,
        passkey: Option<&str>,
        password: &str,
        code: &str,
    ) -> Result<(), String> {
        let keys = self.password_proof(password)?;
        let (path, mut body) = match passkey {
            Some(id) => (
                "/api/2fa/passkeys/delete",
                json!({ "id": id, "old_auth_hash": keys.auth_hash }),
            ),
            None => (
                "/api/2fa/totp/disable",
                json!({ "old_auth_hash": keys.auth_hash }),
            ),
        };
        if !code.is_empty() {
            body["code"] = json!(code);
        }
        match self.api.post(path, &body) {
            Ok(_) => Ok(()),
            Err(e) if e.status == 403 => Err(t("twofa.codeNeeded")),
            Err(e) => Err(e.message),
        }
    }

    /// (unused, total)
    pub fn codes_status(&mut self) -> ApiResult<(i64, i64)> {
        let data = self.api.get("/api/recovery/codes")?;
        Ok((
            data["unused"].as_i64().unwrap_or(0),
            data["total"].as_i64().unwrap_or(0),
        ))
    }

    pub fn generate_codes(&mut self, password: &str) -> Result<Vec<String>, String> {
        let keys = self.password_proof(password)?;
        let identity = self
            .unlock_with(&keys)
            .map_err(|_| t("settings.codesWrongPassword"))?;
        let (codes, stored) =
            crypto::create_recovery_codes(&identity).map_err(|e| e.to_string())?;
        self.api
            .post(
                "/api/recovery/codes",
                &json!({ "old_auth_hash": keys.auth_hash, "codes": stored }),
            )
            .map_err(|e| e.message)?;
        Ok(codes)
    }

    pub fn report(
        &mut self,
        username: &str,
        reason: &str,
        details: &str,
        message: Option<(String, String, Option<String>)>,
    ) -> ApiResult<Value> {
        let details = details.trim();
        self.api.post(
            "/api/reports",
            &json!({
                "username": username,
                "reason": reason,
                "details": if details.is_empty() { Value::Null } else { json!(details) },
                "message": message.map(|(chat_id, message_id, text)| json!({
                    "chat_id": chat_id, "message_id": message_id, "text": text
                })),
            }),
        )
    }
}

/// The first link in a text (punctuation at the end belongs to the sentence).
pub fn first_url(text: &str) -> Option<String> {
    text.split_whitespace()
        .filter_map(|word| {
            let start = word.find("https://").or_else(|| word.find("http://"))?;
            let url = word[start..].trim_end_matches(['.', ',', ';', ':', '!', '?', ')']);
            let rest = url.split_once("://")?.1;
            (!rest.is_empty()).then(|| url.to_string())
        })
        .next()
}

/// Host of a link without "www." (shown on the preview card).
pub fn url_host(url: &str) -> Option<String> {
    let rest = url.split_once("://")?.1;
    let host = rest.split(['/', '?', '#']).next()?;
    let host = host.rsplit('@').next()?.split(':').next()?;
    let host = host.strip_prefix("www.").unwrap_or(host);
    (!host.is_empty()).then(|| host.to_lowercase())
}

/// The picture of a preview travels inside the message, so it has to stay small.
const PREVIEW_IMAGE_LIMIT: usize = 120 * 1024;

impl Client {
    /// Preview of a link, fetched by the server (so the page never sees this
    /// device). The card links to what was typed, never to what the server says.
    pub fn link_preview(&mut self, url: &str) -> Option<Value> {
        if url.starts_with(&self.api.base()) {
            return None;
        }
        let data = self
            .api
            .get(&format!("/api/link-preview?url={}", enc(url)))
            .ok()?;
        let title: String = data["title"].as_str()?.chars().take(200).collect();
        if title.trim().is_empty() {
            return None;
        }
        let cut = |key: &str, max: usize| {
            data[key]
                .as_str()
                .filter(|s| !s.trim().is_empty())
                .map(|s| s.chars().take(max).collect::<String>())
        };
        let image = data["image"].as_str().filter(|s| {
            s.len() <= PREVIEW_IMAGE_LIMIT
                && [
                    "data:image/png;base64,",
                    "data:image/jpeg;base64,",
                    "data:image/webp;base64,",
                    "data:image/gif;base64,",
                ]
                .iter()
                .any(|prefix| s.starts_with(prefix))
        });
        Some(json!({
            "url": url,
            "title": title,
            "description": cut("description", 300),
            "site": cut("site", 80),
            "image": image,
        }))
    }
}

// -------------------------------------------------------------------- calls

impl Client {
    /// The calls I am part of, and the offers/answers sent to me since `after`.
    pub fn calls_poll(
        &mut self,
        after: i64,
    ) -> ApiResult<(Vec<crate::models::CallInfo>, Vec<crate::models::CallSignal>)> {
        let data = self.api.get(&format!("/api/calls?after={after}"))?;
        Ok((
            serde_json::from_value(data["calls"].clone()).unwrap_or_default(),
            serde_json::from_value(data["signals"].clone()).unwrap_or_default(),
        ))
    }

    fn call_from(data: &Value) -> ApiResult<crate::models::CallInfo> {
        serde_json::from_value(data["call"].clone()).map_err(|e| crate::api::ApiError {
            status: 0,
            message: e.to_string(),
            data: Value::Null,
        })
    }

    /// Calls everyone in the chat, or joins the call running there.
    pub fn call_start(&mut self, chat_id: &str) -> ApiResult<crate::models::CallInfo> {
        let data = self
            .api
            .post(&format!("/api/chats/{}/call", enc(chat_id)), &json!({}))?;
        Self::call_from(&data)
    }

    pub fn call_answer(&mut self, call_id: &str) -> ApiResult<crate::models::CallInfo> {
        let data = self
            .api
            .post(&format!("/api/calls/{}/answer", enc(call_id)), &json!({}))?;
        Self::call_from(&data)
    }

    pub fn call_decline(&mut self, call_id: &str) {
        let _ = self
            .api
            .post(&format!("/api/calls/{}/decline", enc(call_id)), &json!({}));
    }

    pub fn call_leave(&mut self, call_id: &str) {
        let _ = self
            .api
            .post(&format!("/api/calls/{}/leave", enc(call_id)), &json!({}));
    }

    /// More people: the server makes a group with everyone and calls it.
    pub fn call_add(
        &mut self,
        call_id: &str,
        usernames: &[String],
    ) -> ApiResult<(String, crate::models::CallInfo)> {
        let data = self.api.post(
            &format!("/api/calls/{}/add", enc(call_id)),
            &json!({ "usernames": usernames }),
        )?;
        Ok((
            data["chat_id"].as_str().unwrap_or_default().to_string(),
            Self::call_from(&data)?,
        ))
    }

    /// STUN/TURN servers with a login that is valid for an hour.
    pub fn call_ice(&mut self) -> ApiResult<Vec<crate::calls::IceServer>> {
        let data = self.api.get("/api/calls/ice")?;
        let servers = data["ice_servers"].as_array().cloned().unwrap_or_default();
        Ok(servers
            .iter()
            .map(|server| crate::calls::IceServer {
                urls: match &server["urls"] {
                    Value::String(url) => vec![url.clone()],
                    Value::Array(urls) => urls
                        .iter()
                        .filter_map(|u| u.as_str().map(str::to_string))
                        .collect(),
                    _ => Vec::new(),
                },
                username: server["username"].as_str().unwrap_or_default().to_string(),
                credential: server["credential"]
                    .as_str()
                    .unwrap_or_default()
                    .to_string(),
            })
            .filter(|server| !server.urls.is_empty())
            .collect())
    }

    /// Signs my offer or answer and hands it to the server for this member.
    pub fn call_signal(
        &mut self,
        call_id: &str,
        to: &str,
        kind: &str,
        sdp: &str,
    ) -> Result<(), String> {
        let identity = self
            .identity
            .as_ref()
            .ok_or_else(|| t("login.unlockFailed"))?;
        let sig = crypto::sign_call(identity, call_id, to, kind, sdp);
        self.api
            .post(
                &format!("/api/calls/{}/signal", enc(call_id)),
                &json!({ "to": to, "kind": kind, "data": { "sdp": sdp, "sig": sig } }),
            )
            .map(|_| ())
            .map_err(|e| e.message)
    }

    /// The signing key of a member of the call's chat, only when it is the
    /// one remembered for them (a changed key gets no call).
    pub fn call_sign_key(&mut self, chat_id: &str, user_id: &str) -> Option<String> {
        let details = self.chat_details(chat_id).ok()?;
        if details.changed.iter().any(|m| m.id == user_id) {
            return None;
        }
        let member = details.chat.members.iter().find(|m| m.id == user_id)?;
        let (ecdh, sign) = (member.pub_ecdh.as_ref()?, member.pub_sign.as_ref()?);
        let pinned = self.trust.pins.get(user_id)?;
        (*pinned == crypto::fingerprint(ecdh, sign)).then(|| sign.clone())
    }
}

#[cfg(test)]
mod link_tests {
    use super::*;

    #[test]
    fn finds_the_first_link() {
        assert_eq!(
            first_url("look at https://example.com/a?b=1, nice").as_deref(),
            Some("https://example.com/a?b=1")
        );
        assert_eq!(
            first_url("(https://example.com).").as_deref(),
            Some("https://example.com")
        );
        assert_eq!(first_url("no link here https://"), None);
    }

    #[test]
    fn host_of_a_link() {
        assert_eq!(
            url_host("https://www.Example.com:8443/x").as_deref(),
            Some("example.com")
        );
        assert_eq!(
            url_host("https://user@example.org?x").as_deref(),
            Some("example.org")
        );
        assert_eq!(url_host("nothing"), None);
    }
}
