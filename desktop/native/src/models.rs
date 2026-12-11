//! The data the server sends and what is inside an encrypted message.
//! Same JSON names as the web client; unknown fields are ignored and every
//! optional field may be missing, so older and newer servers both work.

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;

use crate::crypto::SharedKey;

fn lossy<'de, D, T>(d: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = Value::deserialize(d)?;
    Ok(serde_json::from_value(value).ok())
}

fn lossy_vec<'de, D, T>(d: D) -> Result<Vec<T>, D::Error>
where
    D: Deserializer<'de>,
    T: serde::de::DeserializeOwned,
{
    let value = Value::deserialize(d)?;
    Ok(match value {
        Value::Array(items) => items
            .into_iter()
            .filter_map(|v| serde_json::from_value(v).ok())
            .collect(),
        _ => Vec::new(),
    })
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Me {
    pub id: String,
    pub username: String,
    pub display_name: Option<String>,
    pub status: Option<String>,
    pub email: String,
    pub pub_ecdh: String,
    pub pub_sign: String,
    pub enc_private: String,
    pub lang: Option<String>,
    /// Published post-quantum (ML-KEM) key of the account.
    #[serde(default)]
    pub pub_kem: Option<String>,
    /// This device already said it holds that key.
    #[serde(default)]
    pub kem_ready: bool,
    /// Others may see when this account was last online.
    #[serde(default)]
    pub show_last_seen: Option<bool>,
    /// Who may send this account friend requests:
    /// "everyone", "friends_of_friends" or "nobody".
    #[serde(default)]
    pub friend_requests_from: Option<String>,
}

impl Me {
    pub fn name(&self) -> &str {
        nonempty(&self.display_name).unwrap_or(&self.username)
    }
}

pub fn nonempty(v: &Option<String>) -> Option<&str> {
    v.as_deref().filter(|s| !s.trim().is_empty())
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct UserRef {
    pub id: String,
    pub username: String,
    pub display_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    #[serde(default, alias = "status")]
    pub status_text: Option<String>,
}

impl UserRef {
    pub fn name(&self) -> &str {
        nonempty(&self.display_name).unwrap_or(&self.username)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct OldKeys {
    pub pub_ecdh: String,
    pub pub_sign: String,
    pub until: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Member {
    pub id: String,
    pub username: String,
    pub display_name: Option<String>,
    pub pub_ecdh: Option<String>,
    pub pub_sign: Option<String>,
    /// Post-quantum key, only when every device of the member holds it.
    #[serde(default)]
    pub pub_kem: Option<String>,
    #[serde(default)]
    pub kem_sig: Option<String>,
    #[serde(deserialize_with = "lossy_vec")]
    pub previous_keys: Vec<OldKeys>,
    pub role: Option<String>,
}

impl Member {
    pub fn name(&self) -> &str {
        nonempty(&self.display_name).unwrap_or(&self.username)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Message {
    pub seq: i64,
    pub rev: i64,
    pub id: String,
    pub sender_id: Option<String>,
    pub sender: Option<String>,
    pub sender_display: Option<String>,
    /// "e2e", "legacy" or "system"
    pub kind: String,
    pub payload: Option<Value>,
    pub created_at: String,
    pub edited_at: Option<String>,
    pub deleted: bool,
    pub silent: Option<bool>,
    pub expires_at: Option<String>,
    #[serde(deserialize_with = "lossy")]
    pub share: Option<SharedKey>,
    #[serde(deserialize_with = "lossy_vec")]
    pub shares: Vec<SharedKey>,
}

impl Message {
    pub fn all_shares(&self) -> Vec<SharedKey> {
        let mut list = self.shares.clone();
        if let Some(share) = &self.share {
            if !list.contains(share) {
                list.push(share.clone());
            }
        }
        list
    }

    pub fn sender_name(&self) -> Option<&str> {
        nonempty(&self.sender_display).or(self.sender.as_deref())
    }

    pub fn is_silent(&self) -> bool {
        self.silent == Some(true)
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Presence {
    pub online: bool,
    pub last_seen: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct ChatSummary {
    pub id: String,
    /// "dm" or "group"
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub role: Option<String>,
    pub member_count: Option<i64>,
    #[serde(deserialize_with = "lossy")]
    pub last_message: Option<Message>,
    pub unread: i64,
    pub last_activity: Option<String>,
    pub other_user: Option<String>,
    pub other_user_id: Option<String>,
    pub blocked: Option<bool>,
    pub muted: Option<bool>,
    #[serde(deserialize_with = "lossy_vec")]
    pub typing: Vec<UserRef>,
    #[serde(deserialize_with = "lossy_vec")]
    pub members: Vec<Member>,
    pub pinned: Option<bool>,
    pub archived: Option<bool>,
    #[serde(deserialize_with = "lossy")]
    pub presence: Option<Presence>,
    pub owner_id: Option<String>,
    pub disappear_seconds: Option<i64>,
    #[serde(deserialize_with = "lossy_vec")]
    pub pins: Vec<Pin>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Pin {
    pub message_id: String,
    pub seq: i64,
}

impl ChatSummary {
    pub fn is_group(&self) -> bool {
        self.kind == "group"
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct FileRef {
    pub id: String,
    pub key: String,
    pub iv: String,
    pub name: String,
    pub mime: String,
    pub size: i64,
    /// "image", "video", "audio", "voice" or "file"
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub duration: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub width: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub height: Option<i64>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
pub struct ReplyRef {
    pub id: String,
    pub sender_id: Option<String>,
    pub preview: String,
}

/// What is inside an encrypted message. Broken fields from another client
/// don't hide the whole message.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct Content {
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub text: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub reply: Option<ReplyRef>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub file: Option<FileRef>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub forwarded: Option<bool>,
    /// "reaction", "vote" or "location" for silent messages.
    #[serde(
        rename = "type",
        skip_serializing_if = "Option::is_none",
        deserialize_with = "lossy"
    )]
    pub kind: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub target: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub emoji: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub poll: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub choices: Option<Vec<i64>>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub preview: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub location: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub live: Option<Value>,
    /// Update of a live location (silent message with `type: "location"`).
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub lat: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub lng: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub acc: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none", deserialize_with = "lossy")]
    pub stopped: Option<bool>,
}

impl Content {
    pub fn is_silent_kind(&self) -> bool {
        matches!(
            self.kind.as_deref(),
            Some("reaction") | Some("vote") | Some("location")
        )
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Receipts {
    pub delivered_seq: i64,
    pub read_seq: i64,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct DeviceInfo {
    pub id: String,
    pub user_agent: Option<String>,
    pub created_at: String,
    pub last_seen: Option<String>,
    pub approved: bool,
    pub current: bool,
    pub main: bool,
}

/// A call as the server lists it.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CallInfo {
    pub id: String,
    pub chat_id: String,
    pub chat_name: String,
    pub chat_type: String,
    pub started_by: String,
    pub started_at: String,
    pub answered_at: Option<String>,
    pub participants: Vec<CallParticipant>,
}

impl CallInfo {
    /// "ringing", "joined", "declined", "missed" or "left".
    pub fn state_of(&self, user_id: &str) -> Option<&str> {
        self.participants
            .iter()
            .find(|p| p.id == user_id)
            .map(|p| p.state.as_str())
    }

    pub fn joined(&self) -> impl Iterator<Item = &CallParticipant> {
        self.participants.iter().filter(|p| p.state == "joined")
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(default)]
pub struct CallParticipant {
    pub id: String,
    pub username: String,
    pub display_name: Option<String>,
    pub state: String,
}

impl CallParticipant {
    pub fn name(&self) -> &str {
        self.display_name
            .as_deref()
            .filter(|n| !n.is_empty())
            .unwrap_or(&self.username)
    }
}

/// An offer or answer of another member, passed on by the server.
#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct CallSignal {
    pub id: i64,
    pub call_id: String,
    pub from: String,
    pub kind: String,
    pub data: CallSignalData,
}

#[derive(Debug, Clone, Default, Deserialize)]
#[serde(default)]
pub struct CallSignalData {
    pub sdp: String,
    pub sig: String,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tolerant_decoding() {
        let chat: ChatSummary = serde_json::from_value(serde_json::json!({
            "id": "c1", "type": "group", "name": "G", "unread": 2,
            "last_message": {"seq": 1, "id": "m", "created_at": "x", "share": 5},
            "members": [{"id": "u", "username": "a", "previous_keys": "broken"}, 7],
            "typing": null
        }))
        .unwrap();
        assert!(chat.is_group());
        assert_eq!(chat.members.len(), 1);
        assert!(chat.last_message.unwrap().share.is_none());
        let content: Content =
            serde_json::from_str(r#"{"text":"hi","reply":"bad","type":"reaction"}"#).unwrap();
        assert_eq!(content.text.as_deref(), Some("hi"));
        assert!(content.reply.is_none());
        assert!(content.is_silent_kind());
        assert_eq!(
            serde_json::to_string(&Content {
                text: Some("a/b".into()),
                ..Default::default()
            })
            .unwrap(),
            r#"{"text":"a/b"}"#
        );
    }
}
