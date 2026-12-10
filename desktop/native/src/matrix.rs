//! Matrix: log in to a Matrix account and chat in its rooms, with
//! end-to-end encryption (matrix-sdk). It runs on its own thread; the window
//! sends commands and gets events.

use std::{path::PathBuf, sync::mpsc, time::Duration};

use matrix_sdk::{
    authentication::matrix::MatrixSession,
    config::SyncSettings,
    deserialized_responses::TimelineEvent,
    room::{IncludeRelations, MessagesOptions, RelationsOptions},
    ruma::{
        api::client::room::create_room::v3::Request as CreateRoomRequest,
        events::{
            relation::{RelationType, Thread},
            room::{
                encrypted::{Relation as HiddenRelation, SyncRoomEncryptedEvent},
                message::{MessageType, Relation, RoomMessageEventContent, SyncRoomMessageEvent},
            },
            AnySyncMessageLikeEvent, AnySyncTimelineEvent,
        },
        OwnedEventId, OwnedRoomId, OwnedRoomOrAliasId, OwnedUserId, UInt, UserId,
    },
    store::RoomLoadSettings,
    Client, Room, RoomState,
};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};

pub use crate::matrix_verify::{VerifyStep, VerifyUpdate};
use crate::{i18n::t, matrix_verify, storage::Storage};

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
    /// Shows a thread: the message it began with and the answers to it.
    OpenThread {
        room: String,
        root: String,
    },
    CloseThread,
    /// `thread` is the message a thread began with, when the text belongs there.
    Send {
        room: String,
        text: String,
        thread: Option<String>,
    },
    SendFile {
        room: String,
        path: PathBuf,
        thread: Option<String>,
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
    /// Compare emojis with another device of mine (no user) or with a person.
    VerifyStart {
        user: Option<String>,
    },
    VerifyAccept {
        user: String,
        flow: String,
    },
    /// The emojis are the same on both screens, or not.
    VerifyConfirm {
        user: String,
        flow: String,
        same: bool,
    },
    VerifyCancel {
        user: String,
        flow: String,
    },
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
    /// The other person of a direct chat.
    pub peer: Option<String>,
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
    /// The message a thread began with, when this one is an answer in it.
    pub thread: Option<String>,
    /// Answers in the thread that began with this message.
    pub replies: u64,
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
    /// A thread: the message it began with, then the answers.
    Thread {
        room: String,
        root: String,
        messages: Vec<MatrixMessage>,
    },
    /// Whether this device is confirmed as mine (signed by my account).
    Verified(bool),
    /// Where a comparison of emojis stands.
    Verify(VerifyUpdate),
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
pub(crate) struct Emit {
    events: mpsc::Sender<MatrixEvent>,
    wake: std::sync::Arc<dyn Fn() + Send + Sync>,
}

impl Emit {
    pub(crate) fn send(&self, event: MatrixEvent) {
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
    let mut open = Open::default();
    let mut verified = None;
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
                                let now = active.encryption().verification_state().get()
                                    == matrix_sdk::encryption::VerificationState::Verified;
                                if verified != Some(now) {
                                    verified = Some(now);
                                    emit.send(MatrixEvent::Verified(now));
                                }
                                if let Some(room) = &open.room {
                                    if response.rooms.joined.contains_key(room) {
                                        show_room(active, room, &emit).await;
                                        if let Some(root) = &open.thread {
                                            show_thread(active, room, root, &emit).await;
                                        }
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
                                    open = Open::default();
                                    verified = None;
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
                open = Open::default();
                verified = None;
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
    matrix_verify::listen(client, emit);
}

/// The room on the screen, and the thread when one is shown.
#[derive(Default)]
struct Open {
    room: Option<OwnedRoomId>,
    thread: Option<OwnedEventId>,
}

/// Gives the account its signing keys when it never had any (like other Matrix
/// apps do at the first login), so that devices and people can be confirmed.
/// An account that has them already is left alone.
async fn prepare_signing(client: &Client, password: Option<&str>) {
    use matrix_sdk::ruma::api::client::uiaa;
    let encryption = client.encryption();
    let Err(error) = encryption.bootstrap_cross_signing_if_needed(None).await else {
        return;
    };
    // Some servers want the password once more for this.
    let (Some(response), Some(password), Some(user)) =
        (error.as_uiaa_response(), password, client.user_id())
    else {
        return;
    };
    let name = uiaa::MatrixUserIdentifier::new(user.to_string());
    let mut auth = uiaa::Password::new(uiaa::UserIdentifier::Matrix(name), password.to_owned());
    auth.session = response.session.clone();
    let _ = encryption
        .bootstrap_cross_signing(Some(uiaa::AuthData::Password(auth)))
        .await;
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
            prepare_signing(&client, Some(password)).await;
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
            prepare_signing(&client, None).await;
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
            peer: room
                .direct_targets()
                .iter()
                .find_map(|target| target.as_user_id().map(|user| user.to_string())),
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
        if let Some(message) = to_message(&room, me.as_deref(), event).await {
            messages.push(message);
        }
    }
    count_answers(&mut messages);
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

/// One message of a room as the window shows it.
async fn to_message(
    room: &Room,
    me: Option<&UserId>,
    event: &TimelineEvent,
) -> Option<MatrixMessage> {
    let parsed = event.raw().deserialize().ok()?;
    let AnySyncTimelineEvent::MessageLike(message) = parsed else {
        return None;
    };
    let sender = message.sender().to_owned();
    let (mut text, mut file, mut locked, mut thread) = (String::new(), None, false, None);
    match &message {
        AnySyncMessageLikeEvent::RoomMessage(SyncRoomMessageEvent::Original(original)) => {
            if let Some(Relation::Thread(relation)) = &original.content.relates_to {
                thread = Some(relation.event_id.to_string());
            }
            match &original.content.msgtype {
                MessageType::Text(content) => text = content.body.clone(),
                MessageType::Notice(content) => text = content.body.clone(),
                MessageType::Emote(content) => text = format!("* {}", content.body),
                MessageType::Image(content) => file = Some(content.body.clone()),
                MessageType::File(content) => file = Some(content.body.clone()),
                MessageType::Audio(content) => file = Some(content.body.clone()),
                MessageType::Video(content) => file = Some(content.body.clone()),
                MessageType::VerificationRequest(_) => text = t("native.matrixVerifyAsked"),
                other => text = other.body().to_string(),
            }
        }
        AnySyncMessageLikeEvent::RoomEncrypted(hidden) => {
            locked = true;
            // Which thread it belongs to is readable without the key.
            if let SyncRoomEncryptedEvent::Original(original) = hidden {
                if let Some(HiddenRelation::Thread(relation)) = &original.content.relates_to {
                    thread = Some(relation.event_id.to_string());
                }
            }
        }
        _ => return None,
    }
    let sender_name = match room.get_member_no_sync(&sender).await {
        Ok(Some(member)) => member.name().to_string(),
        _ => sender.localpart().to_string(),
    };
    // The server tells how many answers a message has, also older ones.
    let replies = event
        .raw()
        .get_field::<serde_json::Value>("unsigned")
        .ok()
        .flatten()
        .and_then(|unsigned| unsigned["m.relations"]["m.thread"]["count"].as_u64())
        .unwrap_or(0);
    Some(MatrixMessage {
        id: message.event_id().to_string(),
        mine: me == Some(&*sender),
        sender: sender.to_string(),
        sender_name,
        time: u64::from(message.origin_server_ts().0),
        text,
        file,
        locked,
        thread,
        replies,
    })
}

/// Counts the answers on the page for each message a thread began with (the
/// server's own number can be behind for the newest ones).
fn count_answers(messages: &mut [MatrixMessage]) {
    let mut seen = std::collections::HashMap::<String, u64>::new();
    for message in messages.iter() {
        if let Some(root) = &message.thread {
            *seen.entry(root.clone()).or_default() += 1;
        }
    }
    for message in messages.iter_mut() {
        if let Some(count) = seen.get(&message.id) {
            message.replies = message.replies.max(*count);
        }
    }
}

/// The answers of a thread, oldest first (at most `limit`, the newest ones).
async fn thread_answers(
    room: &Room,
    root: &OwnedEventId,
    limit: u32,
) -> Result<Vec<TimelineEvent>, String> {
    let options = RelationsOptions {
        limit: Some(UInt::from(limit)),
        include_relations: IncludeRelations::RelationsOfType(RelationType::Thread),
        ..Default::default()
    };
    let mut page = room
        .relations(root.clone(), options)
        .await
        .map_err(error_text)?
        .chunk;
    page.reverse();
    Ok(page)
}

async fn show_thread(client: &Client, room_id: &OwnedRoomId, root: &OwnedEventId, emit: &Emit) {
    let Some(room) = client.get_room(room_id) else {
        return;
    };
    let me = client.user_id().map(|u| u.to_owned());
    let mut messages = Vec::new();
    if let Ok(first) = room.event(root, None).await {
        if let Some(mut message) = to_message(&room, me.as_deref(), &first).await {
            message.thread = None;
            messages.push(message);
        }
    }
    let Ok(answers) = thread_answers(&room, root, 100).await else {
        return;
    };
    for event in &answers {
        if let Some(message) = to_message(&room, me.as_deref(), event).await {
            messages.push(message);
        }
    }
    // Read up to the newest answer, in this thread only.
    if let Some(last) = answers.last().and_then(|e| e.event_id()) {
        use matrix_sdk::ruma::api::client::receipt::create_receipt::v3::ReceiptType;
        use matrix_sdk::ruma::events::receipt::ReceiptThread;
        let _ = room
            .send_single_receipt(
                ReceiptType::Read,
                ReceiptThread::Thread(root.clone()),
                last.into(),
            )
            .await;
    }
    emit.send(MatrixEvent::Thread {
        room: room_id.to_string(),
        root: root.to_string(),
        messages,
    });
}

/// Shows again what is on the screen after something was sent.
async fn refresh(client: &Client, room: &Room, thread: Option<&OwnedEventId>, emit: &Emit) {
    let id = room.room_id().to_owned();
    show_room(client, &id, emit).await;
    if let Some(root) = thread {
        show_thread(client, &id, root, emit).await;
    }
}

fn event_id(id: &str) -> Result<OwnedEventId, String> {
    OwnedEventId::try_from(id).map_err(error_text)
}

async fn handle(
    client: &Client,
    command: MatrixCmd,
    open: &mut Open,
    emit: &Emit,
) -> Result<(), String> {
    match command {
        MatrixCmd::OpenRoom(id) => {
            let id = OwnedRoomId::try_from(id.as_str()).map_err(error_text)?;
            *open = Open {
                room: Some(id.clone()),
                thread: None,
            };
            show_room(client, &id, emit).await;
        }
        MatrixCmd::CloseRoom => *open = Open::default(),
        MatrixCmd::OpenThread { room, root } => {
            let id = OwnedRoomId::try_from(room.as_str()).map_err(error_text)?;
            let root = event_id(&root)?;
            open.thread = Some(root.clone());
            show_thread(client, &id, &root, emit).await;
        }
        MatrixCmd::CloseThread => open.thread = None,
        MatrixCmd::Send { room, text, thread } => {
            let target = room_of(client, &room)?;
            let mut content = RoomMessageEventContent::text_plain(text);
            let root = thread.as_deref().map(event_id).transpose()?;
            if let Some(root) = &root {
                // Apps without threads show it as an answer to the newest one.
                let newest = thread_answers(&target, root, 1)
                    .await
                    .ok()
                    .and_then(|answers| {
                        answers
                            .last()
                            .and_then(|e| e.event_id())
                            .map(|id| id.to_owned())
                    })
                    .unwrap_or_else(|| root.clone());
                content.relates_to = Some(Relation::Thread(Thread::plain(root.clone(), newest)));
            }
            target.send(content).await.map_err(error_text)?;
            refresh(client, &target, root.as_ref(), emit).await;
        }
        MatrixCmd::SendFile { room, path, thread } => {
            let target = room_of(client, &room)?;
            let data = std::fs::read(&path).map_err(|e| e.to_string())?;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().to_string())
                .unwrap_or_else(|| "file".into());
            let mime: mime::Mime = crate::client::mime_for(&name)
                .parse()
                .unwrap_or(mime::APPLICATION_OCTET_STREAM);
            let root = thread.as_deref().map(event_id).transpose()?;
            let mut config = matrix_sdk::attachment::AttachmentConfig::new();
            if let Some(root) = &root {
                use matrix_sdk::room::reply::{EnforceThread, Reply};
                use matrix_sdk::ruma::events::room::message::{AddMentions, ReplyWithinThread};
                config.reply = Some(Reply {
                    event_id: root.clone(),
                    enforce_thread: EnforceThread::Threaded(ReplyWithinThread::No),
                    add_mentions: AddMentions::No,
                });
            }
            target
                .send_attachment(name, &mime, data, config)
                .await
                .map_err(error_text)?;
            refresh(client, &target, root.as_ref(), emit).await;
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
            if open.room.as_ref().is_some_and(|o| o.as_str() == id) {
                *open = Open::default();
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
            if let Some(room) = open.room.clone() {
                show_room(client, &room, emit).await;
                if let Some(root) = &open.thread {
                    show_thread(client, &room, root, emit).await;
                }
            }
        }
        MatrixCmd::VerifyStart { user } => matrix_verify::start(client, user, emit).await?,
        MatrixCmd::VerifyAccept { user, flow } => {
            matrix_verify::accept(client, &user, &flow).await?
        }
        MatrixCmd::VerifyConfirm { user, flow, same } => {
            matrix_verify::confirm(client, &user, &flow, same).await?
        }
        MatrixCmd::VerifyCancel { user, flow } => {
            matrix_verify::cancel(client, &user, &flow).await?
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

#[cfg(test)]
mod thread_tests {
    use super::*;

    #[test]
    fn answers_are_counted_for_the_first_message() {
        let message = |id: &str, thread: Option<&str>, replies: u64| MatrixMessage {
            id: id.into(),
            thread: thread.map(str::to_string),
            replies,
            ..Default::default()
        };
        let mut messages = vec![
            message("$a", None, 0),
            message("$b", Some("$a"), 0),
            message("$c", Some("$a"), 0),
            // The server already knows of five answers, three of them older.
            message("$d", None, 5),
            message("$e", Some("$d"), 0),
            message("$f", None, 0),
        ];
        count_answers(&mut messages);
        let replies: Vec<u64> = messages.iter().map(|m| m.replies).collect();
        assert_eq!(replies, [2, 0, 0, 5, 0, 0]);
    }
}
