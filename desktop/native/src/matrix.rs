//! Matrix: log in to a Matrix account and chat in its rooms, with
//! end-to-end encryption (matrix-sdk). It runs on its own thread; the window
//! sends commands and gets events.

use std::{path::PathBuf, sync::mpsc, time::Duration};

use matrix_sdk::{
    authentication::matrix::MatrixSession,
    config::SyncSettings,
    room::MessagesOptions,
    ruma::{
        api::client::room::create_room::v3::Request as CreateRoomRequest,
        events::{
            room::message::{MessageType, RoomMessageEventContent, SyncRoomMessageEvent},
            AnySyncMessageLikeEvent, AnySyncTimelineEvent,
        },
        OwnedRoomId, OwnedRoomOrAliasId, OwnedUserId, UInt,
    },
    store::RoomLoadSettings,
    Client, Room, RoomState,
};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

use crate::{i18n::t, storage::Storage};

#[derive(Debug)]
pub enum MatrixCmd {
    /// Log in with name and password on a homeserver ("matrix.org").
    Login {
        server: String,
        user: String,
        password: String,
    },
    /// Log in in the browser (single sign-on).
    LoginSso {
        server: String,
    },
    Logout,
    OpenRoom(String),
    CloseRoom,
    Send {
        room: String,
        text: String,
    },
    SendFile {
        room: String,
        path: PathBuf,
    },
    /// Save an attachment (mxc address of an unencrypted file is not enough
    /// for encrypted ones, so the event is looked up again).
    SaveFile {
        room: String,
        event: String,
        path: PathBuf,
    },
    CreateRoom {
        name: String,
        encrypted: bool,
    },
    Join(String),
    Invite {
        room: String,
        user: String,
    },
    Leave(String),
    AcceptInvite(String),
    /// Asks for what a call needs (the server's relays); answered with `CallReady`.
    CallPrepare {
        room: String,
    },
    /// Sends a call event ("m.call.invite", …) into the room.
    CallSend {
        room: String,
        kind: String,
        content: serde_json::Value,
    },
    /// Adds a Jitsi meeting to the room (a widget other Matrix apps show too).
    Widget {
        room: String,
        url: String,
    },
    /// Unlock older encrypted messages with the recovery key of the account.
    Recover(String),
    Stop,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MatrixRoom {
    pub id: String,
    pub name: String,
    pub invited: bool,
    pub encrypted: bool,
    pub unread: u64,
    pub direct: bool,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct MatrixMessage {
    pub id: String,
    pub sender: String,
    pub sender_name: String,
    pub mine: bool,
    /// Milliseconds since 1970.
    pub time: u64,
    pub text: String,
    /// Name of an attached file (picture, sound, video, file).
    pub file: Option<String>,
    /// The message could not be decrypted on this device.
    pub locked: bool,
}

#[derive(Debug)]
pub enum MatrixEvent {
    /// Not logged in (with the reason when a login failed).
    LoggedOut(Option<String>),
    Connecting,
    Ready {
        user: String,
        device: String,
    },
    /// Relays for a call in this room, and how many people are in it.
    CallReady {
        room: String,
        ice: Vec<crate::calls::IceServer>,
        members: u64,
    },
    /// A fresh call event from someone in the room (also my other devices).
    Call {
        room: String,
        sender: String,
        mine: bool,
        kind: String,
        content: serde_json::Value,
    },
    Rooms(Vec<MatrixRoom>),
    Messages {
        room: String,
        messages: Vec<MatrixMessage>,
    },
    Notice(String),
    Opened(String),
}

/// The handle the window keeps.
pub struct Matrix {
    commands: UnboundedSender<MatrixCmd>,
    pub events: mpsc::Receiver<MatrixEvent>,
}

impl Matrix {
    pub fn start(storage: Storage, wake: impl Fn() + Send + Sync + 'static) -> Self {
        // Fails only when a provider is installed already, which is fine.
        #[allow(deprecated)]
        let provider = rustls::crypto::ring::default_provider();
        let _ = provider.install_default();
        let (commands, receiver) = unbounded_channel();
        let (events_tx, events) = mpsc::channel();
        let _ = std::thread::Builder::new()
            .name("seres-matrix".into())
            .spawn(move || {
                let Ok(runtime) = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                else {
                    return;
                };
                let emit = Emit {
                    events: events_tx,
                    wake: std::sync::Arc::new(wake),
                };
                runtime.block_on(run(storage, receiver, emit));
            });
        Self { commands, events }
    }

    pub fn send(&self, command: MatrixCmd) {
        let _ = self.commands.send(command);
    }
}

impl Drop for Matrix {
    fn drop(&mut self) {
        let _ = self.commands.send(MatrixCmd::Stop);
    }
}

#[derive(Clone)]
struct Emit {
    events: mpsc::Sender<MatrixEvent>,
    wake: std::sync::Arc<dyn Fn() + Send + Sync>,
}

impl Emit {
    fn send(&self, event: MatrixEvent) {
        let _ = self.events.send(event);
        (self.wake)();
    }
}

fn error_text(error: impl std::fmt::Display) -> String {
    let text = error.to_string();
    // The long technical part helps nobody.
    text.split(" (")
        .next()
        .unwrap_or(&text)
        .chars()
        .take(200)
        .collect()
}

/// A homeserver address: a name ("matrix.org") or an https address.
pub fn clean_server(input: &str) -> Option<String> {
    let value = input.trim().trim_end_matches('/');
    if value.is_empty() || value.contains(char::is_whitespace) {
        return None;
    }
    if let Some(rest) = value.strip_prefix("http://") {
        // Plain http only for a server on this computer (tests).
        let host = rest.split([':', '/']).next().unwrap_or_default();
        return matches!(host, "localhost" | "127.0.0.1").then(|| value.to_string());
    }
    Some(value.to_string())
}

async fn build_client(storage: &Storage, server: &str, passphrase: &str) -> Result<Client, String> {
    let dir = storage.dir().join("matrix");
    std::fs::create_dir_all(&dir).map_err(|e| e.to_string())?;
    Client::builder()
        .server_name_or_homeserver_url(server)
        .sqlite_store(&dir, Some(passphrase))
        .build()
        .await
        .map_err(error_text)
}

fn new_passphrase() -> String {
    use rand_core::RngCore;
    let mut bytes = [0u8; 32];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn save_login(storage: &Storage, client: &Client, server: &str, passphrase: &str) {
    if let Some(session) = client.matrix_auth().session() {
        storage.save_matrix(&serde_json::json!({
            "server": server,
            "passphrase": passphrase,
            "session": session,
        }));
    }
}

async fn restore(storage: &Storage) -> Option<Client> {
    let saved = storage.load_matrix()?;
    let server = saved["server"].as_str()?;
    let passphrase = saved["passphrase"].as_str()?;
    let session: MatrixSession = serde_json::from_value(saved["session"].clone()).ok()?;
    let client = build_client(storage, server, passphrase).await.ok()?;
    client
        .matrix_auth()
        .restore_session(session, RoomLoadSettings::default())
        .await
        .ok()?;
    Some(client)
}

async fn run(storage: Storage, mut commands: UnboundedReceiver<MatrixCmd>, emit: Emit) {
    let mut client: Option<Client> = None;
    let mut open: Option<OwnedRoomId> = None;
    if storage.load_matrix().is_some() {
        emit.send(MatrixEvent::Connecting);
        client = restore(&storage).await;
        if client.is_none() {
            emit.send(MatrixEvent::LoggedOut(Some(t("native.matrixSessionLost"))));
        }
    } else {
        emit.send(MatrixEvent::LoggedOut(None));
    }
    if let Some(client) = &client {
        announce(client, &emit);
    }
    let mut first_sync = true;
    loop {
        // Without a login only commands matter; with one, syncing runs between them.
        let command = match &client {
            None => match commands.recv().await {
                Some(command) => Some(command),
                None => return,
            },
            Some(active) => {
                let timeout = if first_sync { 0 } else { 20 };
                let settings = SyncSettings::default().timeout(Duration::from_secs(timeout));
                tokio::select! {
                    command = commands.recv() => match command {
                        Some(command) => Some(command),
                        None => return,
                    },
                    result = active.sync_once(settings) => {
                        match result {
                            Ok(response) => {
                                first_sync = false;
                                emit.send(MatrixEvent::Rooms(rooms(active).await));
                                call_events(active, &response, &emit);
                                if let Some(room) = &open {
                                    if response.rooms.joined.contains_key(room) {
                                        show_room(active, room, &emit).await;
                                    }
                                }
                            }
                            Err(e) => {
                                let gone = e
                                    .as_client_api_error()
                                    .is_some_and(|api| api.status_code.as_u16() == 401);
                                if gone {
                                    storage.clear_matrix();
                                    client = None;
                                    open = None;
                                    emit.send(MatrixEvent::LoggedOut(Some(t("native.matrixSessionLost"))));
                                } else {
                                    tokio::time::sleep(Duration::from_secs(5)).await;
                                }
                            }
                        }
                        None
                    }
                }
            }
        };
        let Some(command) = command else { continue };
        match command {
            MatrixCmd::Stop => return,
            MatrixCmd::Login {
                server,
                user,
                password,
            } => {
                emit.send(MatrixEvent::Connecting);
                match login(&storage, &server, Some((&user, &password))).await {
                    Ok(new) => {
                        announce(&new, &emit);
                        client = Some(new);
                        first_sync = true;
                    }
                    Err(e) => emit.send(MatrixEvent::LoggedOut(Some(e))),
                }
            }
            MatrixCmd::LoginSso { server } => {
                emit.send(MatrixEvent::Connecting);
                // Waiting for the browser can take forever: any command cancels it.
                let result = tokio::select! {
                    result = login(&storage, &server, None) => Some(result),
                    _ = commands.recv() => None,
                };
                match result {
                    Some(Ok(new)) => {
                        announce(&new, &emit);
                        client = Some(new);
                        first_sync = true;
                    }
                    Some(Err(e)) => emit.send(MatrixEvent::LoggedOut(Some(e))),
                    None => {
                        storage.clear_matrix();
                        emit.send(MatrixEvent::LoggedOut(None));
                    }
                }
            }
            MatrixCmd::Logout => {
                if let Some(active) = client.take() {
                    let _ = active.matrix_auth().logout().await;
                }
                storage.clear_matrix();
                open = None;
                emit.send(MatrixEvent::LoggedOut(None));
            }
            other => {
                let Some(active) = &client else { continue };
                if let Err(e) = handle(active, other, &mut open, &emit).await {
                    emit.send(MatrixEvent::Notice(e));
                }
            }
        }
    }
}

fn announce(client: &Client, emit: &Emit) {
    let user = client.user_id().map(|u| u.to_string()).unwrap_or_default();
    let device = client
        .device_id()
        .map(|d| d.to_string())
        .unwrap_or_default();
    emit.send(MatrixEvent::Ready { user, device });
}

async fn login(
    storage: &Storage,
    server: &str,
    password: Option<(&str, &str)>,
) -> Result<Client, String> {
    let server = clean_server(server).ok_or_else(|| t("native.matrixServerInvalid"))?;
    // A new login starts with a fresh database.
    storage.clear_matrix();
    let passphrase = new_passphrase();
    let client = build_client(storage, &server, &passphrase).await?;
    let auth = client.matrix_auth();
    let name = "SereS (Windows)";
    match password {
        Some((user, password)) => {
            auth.login_username(user.trim(), password)
                .initial_device_display_name(name)
                .send()
                .await
                .map_err(error_text)?;
        }
        None => {
            auth.login_sso(|url| async move {
                crate::platform::open_url(&url);
                Ok(())
            })
            .initial_device_display_name(name)
            .send()
            .await
            .map_err(error_text)?;
        }
    }
    save_login(storage, &client, &server, &passphrase);
    Ok(client)
}

/// Call events are only good for a short time: an old invitation must not ring.
const CALL_EVENT_MAX_AGE_MS: u64 = 60_000;

fn is_call_event(kind: &str) -> bool {
    kind.starts_with("m.call.") || kind.starts_with("org.matrix.call.")
}

/// Hands the fresh call events of this sync to the window.
fn call_events(client: &Client, response: &matrix_sdk::sync::SyncResponse, emit: &Emit) {
    let me = client.user_id().map(|u| u.to_string()).unwrap_or_default();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0);
    for (room, update) in &response.rooms.joined {
        for event in &update.timeline.events {
            let Ok(value) = event.raw().deserialize_as_unchecked::<serde_json::Value>() else {
                continue;
            };
            let kind = value["type"].as_str().unwrap_or_default();
            if !is_call_event(kind) {
                continue;
            }
            let sent = value["origin_server_ts"].as_u64().unwrap_or(0);
            if now.saturating_sub(sent) > CALL_EVENT_MAX_AGE_MS {
                continue;
            }
            let sender = value["sender"].as_str().unwrap_or_default().to_string();
            emit.send(MatrixEvent::Call {
                room: room.to_string(),
                mine: sender == me,
                sender,
                kind: kind.to_string(),
                content: value["content"].clone(),
            });
        }
    }
}

async fn rooms(client: &Client) -> Vec<MatrixRoom> {
    let mut list = Vec::new();
    for room in client.rooms() {
        let invited = match room.state() {
            RoomState::Joined => false,
            RoomState::Invited => true,
            _ => continue,
        };
        if room.is_space() {
            continue;
        }
        let name = room
            .display_name()
            .await
            .map(|n| n.to_string())
            .unwrap_or_else(|_| room.room_id().to_string());
        list.push(MatrixRoom {
            id: room.room_id().to_string(),
            name,
            invited,
            encrypted: room.encryption_state().is_encrypted(),
            unread: room.unread_notification_counts().notification_count,
            direct: room.is_direct().await.unwrap_or(false),
        });
    }
    list.sort_by(|a, b| {
        b.invited
            .cmp(&a.invited)
            .then(a.name.to_lowercase().cmp(&b.name.to_lowercase()))
    });
    list
}

fn room_of(client: &Client, id: &str) -> Result<Room, String> {
    let id = OwnedRoomId::try_from(id).map_err(error_text)?;
    client
        .get_room(&id)
        .ok_or_else(|| t("native.matrixRoomGone"))
}

async fn show_room(client: &Client, room_id: &OwnedRoomId, emit: &Emit) {
    let Some(room) = client.get_room(room_id) else {
        return;
    };
    let mut options = MessagesOptions::backward();
    options.limit = UInt::from(60u32);
    let Ok(page) = room.messages(options).await else {
        return;
    };
    let me = client.user_id().map(|u| u.to_owned());
    let mut messages = Vec::new();
    for event in page.chunk.iter().rev() {
        let Ok(parsed) = event.raw().deserialize() else {
            continue;
        };
        let AnySyncTimelineEvent::MessageLike(message) = parsed else {
            continue;
        };
        let (id, sender, time) = (
            message.event_id().to_string(),
            message.sender().to_owned(),
            u64::from(message.origin_server_ts().0),
        );
        let (text, file, locked) = match &message {
            AnySyncMessageLikeEvent::RoomMessage(SyncRoomMessageEvent::Original(original)) => {
                match &original.content.msgtype {
                    MessageType::Text(text) => (text.body.clone(), None, false),
                    MessageType::Notice(text) => (text.body.clone(), None, false),
                    MessageType::Emote(text) => (format!("* {}", text.body), None, false),
                    MessageType::Image(file) => (String::new(), Some(file.body.clone()), false),
                    MessageType::File(file) => (String::new(), Some(file.body.clone()), false),
                    MessageType::Audio(file) => (String::new(), Some(file.body.clone()), false),
                    MessageType::Video(file) => (String::new(), Some(file.body.clone()), false),
                    other => (other.body().to_string(), None, false),
                }
            }
            AnySyncMessageLikeEvent::RoomEncrypted(_) => (String::new(), None, true),
            _ => continue,
        };
        let sender_name = match room.get_member_no_sync(&sender).await {
            Ok(Some(member)) => member.name().to_string(),
            _ => sender.localpart().to_string(),
        };
        messages.push(MatrixMessage {
            id,
            mine: me.as_ref() == Some(&sender),
            sender: sender.to_string(),
            sender_name,
            time,
            text,
            file,
            locked,
        });
    }
    // Mark as read up to the newest message.
    if let Some(last) = page.chunk.first().and_then(|e| e.event_id()) {
        use matrix_sdk::ruma::api::client::receipt::create_receipt::v3::ReceiptType;
        use matrix_sdk::ruma::events::receipt::ReceiptThread;
        let _ = room
            .send_single_receipt(ReceiptType::Read, ReceiptThread::Unthreaded, last.into())
            .await;
    }
    emit.send(MatrixEvent::Messages {
        room: room_id.to_string(),
        messages,
    });
}

async fn handle(
    client: &Client,
    command: MatrixCmd,
    open: &mut Option<OwnedRoomId>,
    emit: &Emit,
) -> Result<(), String> {
    match command {
        MatrixCmd::OpenRoom(id) => {
            let id = OwnedRoomId::try_from(id.as_str()).map_err(error_text)?;
            *open = Some(id.clone());
            show_room(client, &id, emit).await;
        }
        MatrixCmd::CloseRoom => *open = None,
        MatrixCmd::Send { room, text } => {
            let target = room_of(client, &room)?;
            target
                .send(RoomMessageEventContent::text_plain(text))
                .await
                .map_err(error_text)?;
            show_room(client, &target.room_id().to_owned(), emit).await;
        }
        MatrixCmd::SendFile { room, path } => {
            let target = room_of(client, &room)?;
            let data = std::fs::read(&path).map_err(|e| e.to_string())?;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "file".into());
            let mime: mime::Mime = crate::client::mime_for(&name)
                .parse()
                .unwrap_or(mime::APPLICATION_OCTET_STREAM);
            target
                .send_attachment(
                    name,
                    &mime,
                    data,
                    matrix_sdk::attachment::AttachmentConfig::new(),
                )
                .await
                .map_err(error_text)?;
            show_room(client, &target.room_id().to_owned(), emit).await;
        }
        MatrixCmd::SaveFile { room, event, path } => {
            let target = room_of(client, &room)?;
            let event_id =
                matrix_sdk::ruma::OwnedEventId::try_from(event.as_str()).map_err(error_text)?;
            let found = target.event(&event_id, None).await.map_err(error_text)?;
            let parsed = found.raw().deserialize().map_err(error_text)?;
            let AnySyncTimelineEvent::MessageLike(AnySyncMessageLikeEvent::RoomMessage(
                SyncRoomMessageEvent::Original(original),
            )) = parsed
            else {
                return Err(t("native.matrixRoomGone"));
            };
            use matrix_sdk::media::{MediaFormat, MediaRequestParameters};
            let source = match original.content.msgtype {
                MessageType::Image(c) => c.source,
                MessageType::File(c) => c.source,
                MessageType::Audio(c) => c.source,
                MessageType::Video(c) => c.source,
                _ => return Err(t("native.matrixRoomGone")),
            };
            let data = client
                .media()
                .get_media_content(
                    &MediaRequestParameters {
                        source,
                        format: MediaFormat::File,
                    },
                    true,
                )
                .await
                .map_err(error_text)?;
            std::fs::write(&path, data).map_err(|e| e.to_string())?;
            emit.send(MatrixEvent::Notice(t("native.saved")));
        }
        MatrixCmd::CreateRoom { name, encrypted } => {
            let mut request = CreateRoomRequest::new();
            request.name = Some(name);
            if encrypted {
                use matrix_sdk::ruma::events::{
                    room::encryption::RoomEncryptionEventContent, InitialStateEvent,
                };
                let content = RoomEncryptionEventContent::with_recommended_defaults();
                request.initial_state =
                    vec![InitialStateEvent::with_empty_state_key(content).to_raw_any()];
            }
            let room = client.create_room(request).await.map_err(error_text)?;
            emit.send(MatrixEvent::Rooms(rooms(client).await));
            emit.send(MatrixEvent::Opened(room.room_id().to_string()));
        }
        MatrixCmd::Join(target) => {
            let target = parse_room_target(&target).ok_or_else(|| t("native.matrixRoomInvalid"))?;
            let id = OwnedRoomOrAliasId::try_from(target.as_str())
                .map_err(|_| t("native.matrixRoomInvalid"))?;
            let room = client
                .join_room_by_id_or_alias(&id, &[])
                .await
                .map_err(error_text)?;
            emit.send(MatrixEvent::Rooms(rooms(client).await));
            emit.send(MatrixEvent::Opened(room.room_id().to_string()));
        }
        MatrixCmd::AcceptInvite(id) => {
            let room = room_of(client, &id)?;
            room.join().await.map_err(error_text)?;
            emit.send(MatrixEvent::Rooms(rooms(client).await));
            emit.send(MatrixEvent::Opened(id));
        }
        MatrixCmd::Invite { room, user } => {
            let target = room_of(client, &room)?;
            let user =
                OwnedUserId::try_from(user.trim()).map_err(|_| t("native.matrixUserInvalid"))?;
            target.invite_user_by_id(&user).await.map_err(error_text)?;
            emit.send(MatrixEvent::Notice(t("native.matrixInvited")));
        }
        MatrixCmd::Leave(id) => {
            let room = room_of(client, &id)?;
            room.leave().await.map_err(error_text)?;
            if open.as_ref().is_some_and(|o| o.as_str() == id) {
                *open = None;
            }
            emit.send(MatrixEvent::Rooms(rooms(client).await));
        }
        MatrixCmd::CallPrepare { room } => {
            let target = room_of(client, &room)?;
            use matrix_sdk::ruma::api::client::voip::get_turn_server_info::v3::Request;
            let ice = match client.send(Request::new()).await {
                Ok(turn) => vec![crate::calls::IceServer {
                    urls: turn.uris,
                    username: turn.username,
                    credential: turn.password,
                }],
                // A server without relays: the call still works in the same network.
                Err(_) => Vec::new(),
            };
            // Asked from the server when not known yet: the room's own count can lag.
            let members = match target.members(matrix_sdk::RoomMemberships::JOIN).await {
                Ok(list) => list.len() as u64,
                Err(_) => target.joined_members_count(),
            };
            emit.send(MatrixEvent::CallReady { room, ice, members });
        }
        MatrixCmd::CallSend {
            room,
            kind,
            content,
        } => {
            if !is_call_event(&kind) {
                return Ok(());
            }
            let target = room_of(client, &room)?;
            target.send_raw(&kind, content).await.map_err(error_text)?;
        }
        MatrixCmd::Widget { room, url } => {
            let target = room_of(client, &room)?;
            let id = format!(
                "seres-jitsi-{}",
                new_passphrase().get(..24).unwrap_or_default()
            );
            let content = serde_json::json!({
                "creator": client.user_id().map(|u| u.to_string()),
                "id": id,
                "name": "Jitsi video call",
                "type": "jitsi",
                "url": url,
                "roomId": room,
                "data": {},
                "waitForIframeLoad": true,
            });
            target
                .send_state_event_raw("im.vector.modular.widgets", &id, content)
                .await
                .map_err(error_text)?;
        }
        MatrixCmd::Recover(key) => {
            client
                .encryption()
                .recovery()
                .recover(key.trim())
                .await
                .map_err(|_| t("native.matrixRecoveryFailed"))?;
            emit.send(MatrixEvent::Notice(t("native.matrixRecovered")));
            if let Some(room) = open.clone() {
                show_room(client, &room, emit).await;
            }
        }
        MatrixCmd::Login { .. }
        | MatrixCmd::LoginSso { .. }
        | MatrixCmd::Logout
        | MatrixCmd::Stop => {}
    }
    Ok(())
}

/// A room to join: "#name:server", "!id:server" or a matrix.to link.
pub fn parse_room_target(input: &str) -> Option<String> {
    let value = input.trim();
    let value = value
        .strip_prefix("https://matrix.to/#/")
        .map(|rest| rest.split(['?', '/']).next().unwrap_or(rest))
        .unwrap_or(value);
    let value = value
        .replace("%23", "#")
        .replace("%21", "!")
        .replace("%3A", ":");
    ((value.starts_with('#') || value.starts_with('!'))
        && value.contains(':')
        && !value.contains(char::is_whitespace))
    .then_some(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn room_targets() {
        assert_eq!(
            parse_room_target(" #seres:matrix.org ").as_deref(),
            Some("#seres:matrix.org")
        );
        assert_eq!(
            parse_room_target("https://matrix.to/#/%23seres%3Amatrix.org?via=x").as_deref(),
            Some("#seres:matrix.org")
        );
        assert_eq!(
            parse_room_target("https://matrix.to/#/!abc:example.org").as_deref(),
            Some("!abc:example.org")
        );
        assert_eq!(parse_room_target("seres"), None);
        assert_eq!(parse_room_target("#a b:c"), None);
    }

    #[test]
    fn homeservers() {
        assert_eq!(clean_server(" matrix.org/ ").as_deref(), Some("matrix.org"));
        assert_eq!(
            clean_server("https://matrix.example.org").as_deref(),
            Some("https://matrix.example.org")
        );
        assert_eq!(clean_server("http://example.org"), None);
        assert!(clean_server("http://localhost:8008").is_some());
        assert_eq!(clean_server(""), None);
    }
}
