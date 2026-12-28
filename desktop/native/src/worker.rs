//! The background thread: owns the `Client`, does all network and crypto
//! work and keeps polling the server, so the window never blocks. The window
//! sends `Cmd`s and receives `Event`s.

use std::{
    collections::{BTreeMap, HashMap},
    sync::mpsc::{Receiver, RecvTimeoutError, Sender},
    time::{Duration, Instant},
};

use crate::{
    api::Api,
    client::{
        content_preview, ApprovalState, Client, LinkRequest, LinkStart, LinkState,
        LinkVerification, LoginStep, Scheduled, Shown, ShownKind, Social, TwofaStatus,
    },
    i18n::{t, tf},
    models::{ChatSummary, Content, DeviceInfo, FileRef, Me, Member, Message, Receipts, UserRef},
    platform,
    storage::{Settings, Storage},
    update::{self, Release},
};

pub enum Cmd {
    Restore,
    /// Text typed into a notification's reply field: send it and mark the
    /// chat read, without opening the chat.
    QuickReply {
        chat_id: String,
        text: String,
    },
    SetServer(String),
    Login {
        name: String,
        password: String,
    },
    /// Forgot the password: set a new one with a backup code.
    Recover {
        name: String,
        code: String,
        password: String,
    },
    /// Forgot the password: ask for the link by e-mail.
    ResetMail(String),
    /// Without `email_code` the server is first asked to mail one.
    Register {
        username: String,
        email: String,
        password: String,
        email_code: Option<String>,
    },
    ResendEmailCode {
        username: String,
        email: String,
    },
    Totp {
        token: String,
        code: String,
    },
    /// Second step of the login with a passkey.
    Passkey {
        token: String,
    },
    PasskeyAdd {
        password: String,
        name: String,
    },
    Backup {
        token: String,
        code: String,
    },
    CancelLogin,
    StartLink,
    StopLink,
    OpenChat(String),
    CloseChat,
    LoadOlder,
    /// Search the messages of all chats (empty text stops the search).
    SearchAll(String),
    /// Open a chat at one message (a hit of the search).
    OpenChatAt {
        chat_id: String,
        message_id: String,
    },
    Send {
        chat_id: String,
        text: String,
        reply: Option<(String, Option<String>, String)>,
        edit: Option<String>,
        /// Look up a preview for the first link in the text.
        preview: bool,
    },
    SendFiles {
        chat_id: String,
        paths: Vec<std::path::PathBuf>,
    },
    React {
        chat_id: String,
        target: String,
        emoji: String,
    },
    Delete {
        chat_id: String,
        message_id: String,
    },
    SaveFile {
        chat_id: String,
        file: FileRef,
        path: std::path::PathBuf,
    },
    LoadImage {
        chat_id: String,
        file: FileRef,
    },
    AcceptKeys(Vec<Member>),
    ToggleVerified {
        user_id: String,
        fp: String,
    },
    Typing(String),
    LoadFriends,
    OpenDm(String),
    LoadDevices,
    ApproveDevice {
        id: String,
        allow: bool,
    },
    LogOutDevice(String),
    MakeMain(String),
    /// Hands the main device role to this device, then logs out.
    LogoutHandover(String),
    FindLink(String),
    ApproveLink(LinkRequest),
    DenyLink(LinkRequest),
    Logout,
    Focus(bool),
    Settings(Settings),
    Update(Release),
    LoadSocial,
    Friend {
        action: String,
        username: String,
    },
    MuteUser {
        username: String,
        muted: bool,
    },
    CreateGroup {
        name: String,
        usernames: Vec<String>,
    },
    /// `/api/chats/{id}/{what}`: prefs, rename, members, leave, delete, pins, …
    ChatPost {
        chat_id: String,
        what: String,
        body: serde_json::Value,
        done: Option<String>,
    },
    SendContent {
        chat_id: String,
        content: Content,
    },
    Forward {
        content: Content,
        chat_ids: Vec<String>,
    },
    Schedule {
        chat_id: String,
        content: Content,
        send_at: String,
    },
    LoadScheduled(String),
    CancelScheduled {
        chat_id: String,
        id: String,
    },
    LoadInvite {
        renew: bool,
    },
    Profile {
        what: String,
        body: serde_json::Value,
        done: String,
    },
    UploadAvatar(std::path::PathBuf),
    LoadAvatar(String),
    LoadSecurity,
    TotpSetup {
        password: String,
    },
    TotpEnable {
        code: String,
    },
    TwofaRemove {
        passkey: Option<String>,
        password: String,
        code: String,
    },
    GenerateCodes {
        password: String,
    },
    ChangePassword {
        old: String,
        new: String,
    },
    DeleteAccount {
        password: String,
        code: String,
    },
    Report {
        username: String,
        reason: String,
        details: String,
        message: Option<(String, String, Option<String>)>,
        block: bool,
    },
    ShareLocation {
        chat_id: String,
        /// Share live for this many seconds (None: only once).
        live: Option<i64>,
    },
    /// Stop a live location (id of its message).
    StopLive {
        chat_id: String,
        message_id: String,
    },
    /// Download and decode a voice message or sound file for playing.
    LoadVoice {
        chat_id: String,
        file: crate::models::FileRef,
    },
    /// Send a recorded voice message (WAV file, length in seconds).
    SendVoice {
        chat_id: String,
        wav: Vec<u8>,
        seconds: f64,
    },
    CallStart(String),
    CallAnswer(String),
    CallDecline(String),
    CallHangUp,
    CallMute(bool),
    CallVideo(Option<crate::calls::VideoKind>),
    CallAdd(Vec<String>),
    /// Load a map tile from OpenStreetMap (zoom, x, y).
    LoadTile(u8, u32, u32),
}

/// Which form a result belongs to (its message is shown there).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Form {
    AddFriend,
    NewChat,
    Profile,
    Avatar,
    Password,
    DeleteAccount,
    Twofa,
    Codes,
    Report,
    Schedule,
    Location,
    ChatInfo,
}

/// A message found by the search over all chats.
#[derive(Clone, Debug)]
pub struct SearchHit {
    pub chat_id: String,
    pub chat_name: String,
    pub message_id: String,
    pub sender: String,
    pub text: String,
    pub created_at: String,
}

struct IndexedMessage {
    id: String,
    sender: String,
    text: String,
    lower: String,
    created_at: String,
}

struct SearchJob {
    query: String,
    chats: std::collections::VecDeque<(String, String)>,
    total: usize,
    hits: Vec<SearchHit>,
}

/// How many messages per chat the search looks through (like the website).
const SEARCH_DEPTH: usize = 1000;

#[derive(Clone)]
pub struct ChatRow {
    pub chat: ChatSummary,
    pub preview: String,
}

#[derive(Clone)]
pub struct MsgRow {
    pub id: String,
    pub seq: i64,
    pub sender_id: Option<String>,
    pub sender_name: String,
    pub mine: bool,
    pub created_at: String,
    pub edited: bool,
    pub sender_username: String,
    pub shown: Shown,
    pub reactions: Vec<(String, usize, bool)>,
    /// Poll votes: latest choices per member.
    pub votes: Vec<(String, Vec<i64>)>,
    /// Latest update of a live location: (lat, lng, acc, stopped, time).
    pub live_update: Option<(f64, f64, Option<f64>, bool, String)>,
    pub expires_at: Option<String>,
}

pub struct OpenedChat {
    pub chat: ChatSummary,
    pub changed: Vec<Member>,
    pub missing: Vec<Member>,
    /// Security code per member (for comparing), and whether it is marked verified.
    pub safety: HashMap<String, (String, String, bool)>,
}

pub enum Event {
    /// Calls: ringing for me, running in my chats, and the one I am in.
    Calls {
        incoming: Vec<crate::models::CallInfo>,
        joinable: Vec<crate::models::CallInfo>,
        active: Option<Box<calls::CallView>>,
    },
    /// A sound ready to play (or why it can't be played).
    Voice {
        file_id: String,
        sound: Result<std::sync::Arc<crate::audio::Pcm>, String>,
    },
    /// Messages whose live location this app is sending right now.
    LiveShares(Vec<String>),
    SearchHits {
        query: String,
        hits: Vec<SearchHit>,
        done: usize,
        total: usize,
        running: bool,
    },
    JumpTo(String),
    LoggedOut {
        reason: Option<String>,
    },
    Offline(String),
    /// While signed in: the server stopped (false) or started (true) answering.
    Connection(bool),
    Ready {
        me: Me,
    },
    LoginStep(LoginStep),
    LoginError(String),
    /// The e-mail code is on its way; the login screen asks for it.
    EmailCodeSent {
        resent: bool,
    },
    BackupCodes(Vec<String>),
    Approval {
        main: Option<String>,
    },
    Link {
        qr: String,
        url: String,
        code: String,
        check: Option<String>,
    },
    LinkCheck(String),
    /// Main device: the pending SAS challenge failed, expired, or was denied.
    LinkCleared,
    LinkError(String),
    Chats(Vec<ChatRow>),
    Opened(Box<OpenedChat>),
    Messages {
        chat_id: String,
        rows: Vec<MsgRow>,
        receipts: Option<Receipts>,
        typing: Vec<UserRef>,
        more: bool,
    },
    Sent {
        chat_id: String,
    },
    SendFailed(String),
    Toast(String),
    Image {
        file_id: String,
        bytes: Vec<u8>,
    },
    Friends(Vec<UserRef>),
    OpenChat(String),
    Devices {
        devices: Vec<DeviceInfo>,
        is_main: bool,
    },
    LinkFound(LinkRequest),
    UpdateRequired(Release),
    /// A new version with "Later" (required from `required_at` on).
    UpdateOffered(Release),
    UpdateProgress(u8),
    UpdateFailed(String),
    Social(Social),
    Me(Me),
    Invite(String),
    Scheduled {
        chat_id: String,
        list: Vec<Scheduled>,
    },
    Avatar {
        username: String,
        bytes: Option<Vec<u8>>,
    },
    Twofa(TwofaStatus),
    Codes(i64, i64),
    TotpSetup {
        uri: String,
        secret: String,
    },
    FormResult {
        form: Form,
        result: Result<String, String>,
    },
    ChatGone(String),
}

struct Current {
    id: String,
    messages: BTreeMap<String, Message>,
    max_rev: i64,
    oldest_seq: i64,
    more: bool,
    last_read: i64,
    receipts: Option<Receipts>,
    typing: Vec<UserRef>,
}

pub struct Worker {
    client: Client,
    events: Sender<Event>,
    repaint: Box<dyn Fn() + Send>,
    settings: Settings,
    ready: bool,
    focused: bool,
    current: Option<Current>,
    link: Option<(LinkStart, Instant)>,
    pending_link_challenge: Option<(LinkRequest, Instant)>,
    waiting_approval: bool,
    /// Last seen message seq per chat, for notifications.
    seen: HashMap<String, i64>,
    first_chats: bool,
    /// Whether the last chat list request reached the server.
    online: bool,
    /// Chat list requests in a row that found no server.
    failed_polls: u32,
    is_main: bool,
    last_chats: Instant,
    last_sync: Instant,
    last_devices: Instant,
    last_update_check: Option<Instant>,
    pending_devices: usize,
    search: Option<SearchJob>,
    calls: calls::CallState,
    repaint_handle: std::sync::Arc<dyn Fn() + Send + Sync>,
    /// Live locations this app is sending: (chat, message, until, last update).
    live: Vec<(String, String, chrono::DateTime<chrono::Utc>, Instant)>,
    http: Option<reqwest::blocking::Client>,
    /// Decrypted text per chat for the search, kept for two minutes.
    index: HashMap<String, (Instant, Vec<IndexedMessage>)>,
}

#[path = "worker_calls.rs"]
pub mod calls;

const NEVER: Duration = Duration::from_secs(3600 * 24);

impl Worker {
    pub fn spawn(
        storage: Storage,
        settings: Settings,
        events: Sender<Event>,
        cmds: Receiver<Cmd>,
        repaint: Box<dyn Fn() + Send + Sync>,
    ) {
        std::thread::Builder::new()
            .name("seres-worker".into())
            .spawn(move || {
                let api = Api::new(&settings.server);
                let past = Instant::now()
                    .checked_sub(NEVER)
                    .unwrap_or_else(Instant::now);
                let repaint: std::sync::Arc<dyn Fn() + Send + Sync> = std::sync::Arc::from(repaint);
                let mut worker = Worker {
                    client: Client::new(api, storage),
                    events,
                    repaint_handle: repaint.clone(),
                    calls: calls::CallState::default(),
                    repaint: Box::new(move || repaint()),
                    settings,
                    ready: false,
                    focused: true,
                    current: None,
                    link: None,
                    pending_link_challenge: None,
                    waiting_approval: false,
                    seen: HashMap::new(),
                    first_chats: true,
                    online: true,
                    failed_polls: 0,
                    is_main: false,
                    last_chats: past,
                    last_sync: past,
                    last_devices: past,
                    last_update_check: None,
                    pending_devices: 0,
                    search: None,
                    live: Vec::new(),
                    http: None,
                    index: HashMap::new(),
                };
                worker.run(cmds);
            })
            .expect("worker thread");
    }

    fn emit(&self, event: Event) {
        let _ = self.events.send(event);
        (self.repaint)();
    }

    fn run(&mut self, cmds: Receiver<Cmd>) {
        loop {
            // While a search runs, it gets one chat per round.
            let wait = if self.search.is_some() { 5 } else { 400 };
            match cmds.recv_timeout(Duration::from_millis(wait)) {
                Ok(cmd) => self.handle(cmd),
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            self.search_step();
            self.live_step();
            self.calls_step();
            self.tick();
        }
    }

    fn tick(&mut self) {
        let due = |last: Instant, every: Duration| last.elapsed() >= every;
        if self
            .last_update_check
            .is_none_or(|l| l.elapsed() >= Duration::from_secs(600))
        {
            self.last_update_check = Some(Instant::now());
            match update::check(&self.client.api.base()) {
                Ok(Some(update::Found::Required(release))) => {
                    self.emit(Event::UpdateRequired(release))
                }
                Ok(Some(update::Found::Offered(release))) => {
                    self.emit(Event::UpdateOffered(release))
                }
                _ => {}
            }
        }
        if let Some((link, started)) = &self.link {
            if started.elapsed() >= Duration::from_secs(link.expires_in) {
                self.link = None;
                self.emit(Event::LinkError(t("link.expired")));
            } else if due(self.last_sync, Duration::from_secs(1)) {
                self.last_sync = Instant::now();
                let mut link = self.link.take().expect("link");
                match self.client.link_status(&mut link.0) {
                    Ok(LinkState::Waiting) => self.link = Some(link),
                    Ok(LinkState::Challenged(check)) => {
                        self.emit(Event::LinkCheck(check));
                        self.link = Some(link);
                    }
                    Ok(LinkState::Done) => self.became_ready(),
                    Ok(LinkState::Denied) => self.emit(Event::LinkError(t("link.denied"))),
                    Ok(LinkState::Expired) => self.emit(Event::LinkError(t("link.expired"))),
                    Err(e) => self.emit(Event::LinkError(e)),
                }
            }
            return;
        }
        if let Some((_, last_poll)) = &self.pending_link_challenge {
            if due(*last_poll, Duration::from_secs(1)) {
                let (mut req, _) = self.pending_link_challenge.take().expect("challenge");
                match self.client.poll_link_challenge(&mut req) {
                    Ok(true) => self.emit(Event::LinkFound(req)),
                    Ok(false) => {
                        self.pending_link_challenge = Some((req, Instant::now()));
                    }
                    Err(e) => {
                        self.emit(Event::LinkCleared);
                        self.emit(Event::Toast(e));
                    }
                }
            }
        }
        if self.waiting_approval && due(self.last_sync, Duration::from_millis(2500)) {
            self.last_sync = Instant::now();
            match self.client.approval_status() {
                ApprovalState::Waiting { main } => self.emit(Event::Approval { main }),
                ApprovalState::Refused => {
                    self.waiting_approval = false;
                    self.emit(Event::LoginError(t("approval.refused")));
                }
                ApprovalState::Approved => {
                    self.waiting_approval = false;
                    match self.client.finish_approved_login() {
                        Ok(()) => self.became_ready(),
                        Err(e) => self.emit(Event::LoginError(e)),
                    }
                }
            }
            return;
        }
        if !self.ready {
            return;
        }
        let chats_every = if self.focused { 6 } else { 20 };
        if due(self.last_chats, Duration::from_secs(chats_every)) {
            self.refresh_chats();
        }
        if self.focused
            && self.current.is_some()
            && due(self.last_sync, Duration::from_millis(2500))
        {
            self.sync_current();
        }
        if due(
            self.last_devices,
            Duration::from_secs(if self.focused { 8 } else { 30 }),
        ) {
            self.check_devices();
        }
    }

    fn handle(&mut self, cmd: Cmd) {
        match cmd {
            Cmd::Restore => self.restore(),
            Cmd::SetServer(server) => {
                self.client.logout_local();
                self.client.api.set_base(&server);
                self.settings.server = server;
                self.ready = false;
                self.last_update_check = None;
            }
            Cmd::Login { name, password } => match self.client.login(&name, &password) {
                Ok(step) => self.login_step(step),
                Err(e) => self.emit(Event::LoginError(e)),
            },
            Cmd::Recover {
                name,
                code,
                password,
            } => match self.client.reset_with_code(&name, &code, &password) {
                Ok(step) => {
                    self.emit(Event::Toast(t("recover.doneCode")));
                    self.login_step(step)
                }
                Err(e) => self.emit(Event::LoginError(e)),
            },
            Cmd::ResetMail(name) => {
                let text = self.client.request_reset_mail(&name);
                self.emit(Event::LoginError(text));
            }
            Cmd::Register {
                username,
                email,
                password,
                email_code,
            } => {
                if email_code.is_none() {
                    match self.client.request_email_code(&username, &email) {
                        Ok(true) => return self.emit(Event::EmailCodeSent { resent: false }),
                        Ok(false) => {}
                        Err(e) => return self.emit(Event::LoginError(e)),
                    }
                }
                match self
                    .client
                    .register(&username, &email, &password, email_code.as_deref())
                {
                    Ok(codes) => {
                        if !codes.is_empty() {
                            self.emit(Event::BackupCodes(codes));
                        }
                        self.became_ready();
                    }
                    Err(e) => self.emit(Event::LoginError(e)),
                }
            }
            Cmd::ResendEmailCode { username, email } => {
                match self.client.request_email_code(&username, &email) {
                    Ok(_) => self.emit(Event::EmailCodeSent { resent: true }),
                    Err(e) => self.emit(Event::LoginError(e)),
                }
            }
            Cmd::Totp { token, code } => match self.client.second_factor_totp(&token, &code) {
                Ok(step) => self.login_step(step),
                Err(e) => self.emit(Event::LoginError(e)),
            },
            Cmd::Passkey { token } => match self.client.second_factor_passkey(&token) {
                Ok(step) => self.login_step(step),
                Err(e) => self.emit(Event::LoginError(e)),
            },
            Cmd::PasskeyAdd { password, name } => {
                let result = self.client.passkey_add(&password, &name);
                self.emit(Event::FormResult {
                    form: Form::Twofa,
                    result: result.map(|_| t("twofa.passkeyAdded")),
                });
                if let Ok(status) = self.client.twofa_status() {
                    self.emit(Event::Twofa(status));
                }
            }
            Cmd::Backup { token, code } => match self.client.second_factor_backup(&token, &code) {
                Ok(step) => self.login_step(step),
                Err(e) => self.emit(Event::LoginError(e)),
            },
            Cmd::CancelLogin => {
                self.waiting_approval = false;
                self.link = None;
                self.client.cancel_login();
            }
            Cmd::StartLink => {
                self.waiting_approval = false;
                if self.client.api.has_session() {
                    self.client.cancel_login();
                }
                match self.client.link_start() {
                    Ok(link) => {
                        self.emit(Event::Link {
                            qr: link.qr.clone(),
                            url: link.url.clone(),
                            code: link.code.clone(),
                            check: link.check.clone(),
                        });
                        self.link = Some((link, Instant::now()));
                    }
                    Err(e) => self.emit(Event::LinkError(e)),
                }
            }
            Cmd::StopLink => self.link = None,
            Cmd::OpenChat(id) => self.open_chat(id),
            Cmd::CloseChat => self.current = None,
            Cmd::LoadOlder => self.load_older(),
            Cmd::SearchAll(query) => self.start_search(query),
            Cmd::OpenChatAt {
                chat_id,
                message_id,
            } => {
                self.open_chat(chat_id);
                // Load further back until the message is there.
                for _ in 0..(SEARCH_DEPTH / 50) {
                    let Some(current) = &self.current else { break };
                    if current.messages.contains_key(&message_id) || !current.more {
                        break;
                    }
                    self.load_older();
                }
                self.emit(Event::JumpTo(message_id));
            }
            Cmd::QuickReply { chat_id, text } => self.quick_reply(&chat_id, text),
            Cmd::Send {
                chat_id,
                text,
                reply,
                edit,
                preview,
            } => {
                // An edit keeps everything else of the message (file, reply, poll).
                let before = edit.as_deref().and_then(|id| {
                    let current = self.current.as_ref().filter(|c| c.id == chat_id)?;
                    let message = current.messages.get(id)?.clone();
                    self.client.show(&chat_id, &message).content
                });
                let mut content = before.unwrap_or_default();
                if edit.is_none() {
                    content.reply = reply.map(|(id, sender_id, preview)| crate::models::ReplyRef {
                        id,
                        sender_id,
                        preview,
                    });
                }
                content.preview = None;
                if preview {
                    if let Some(url) = crate::client::first_url(&text) {
                        content.preview = self.client.link_preview(&url);
                    }
                }
                content.text = Some(text);
                self.send(&chat_id, content, Vec::new(), edit.as_deref());
            }
            Cmd::SendFiles { chat_id, paths } => {
                for path in paths {
                    let name = path
                        .file_name()
                        .map(|n| n.to_string_lossy().to_string())
                        .unwrap_or_else(|| "file".into());
                    let data = match std::fs::read(&path) {
                        Ok(d) => d,
                        Err(e) => {
                            self.emit(Event::SendFailed(format!("{name}: {e}")));
                            continue;
                        }
                    };
                    match self.client.upload_file(&chat_id, &name, &data) {
                        Ok(file) => {
                            let id = file.id.clone();
                            let content = Content {
                                file: Some(file),
                                ..Default::default()
                            };
                            self.send(&chat_id, content, vec![id], None);
                        }
                        Err(e) => self.emit(Event::SendFailed(e)),
                    }
                }
            }
            Cmd::React {
                chat_id,
                target,
                emoji,
            } => {
                let content = Content {
                    kind: Some("reaction".into()),
                    target: Some(target),
                    emoji: Some(emoji),
                    ..Default::default()
                };
                self.send(&chat_id, content, Vec::new(), None);
            }
            Cmd::Delete {
                chat_id,
                message_id,
            } => {
                if let Err(e) = self.client.delete_message(&chat_id, &message_id) {
                    self.emit(Event::Toast(e.message));
                }
                self.sync_current();
            }
            Cmd::SaveFile {
                chat_id,
                file,
                path,
            } => match self.client.download_file(&chat_id, &file) {
                Ok(data) => match std::fs::write(&path, data) {
                    Ok(()) => self.emit(Event::Toast(t("native.saved"))),
                    Err(e) => self.emit(Event::Toast(e.to_string())),
                },
                Err(e) => self.emit(Event::Toast(e)),
            },
            Cmd::LoadImage { chat_id, file } => {
                if let Ok(bytes) = self.client.download_file(&chat_id, &file) {
                    self.emit(Event::Image {
                        file_id: file.id,
                        bytes,
                    });
                }
            }
            Cmd::AcceptKeys(members) => {
                self.client.accept_new_keys(&members);
                if let Some(id) = self.current.as_ref().map(|c| c.id.clone()) {
                    self.open_chat(id);
                }
            }
            Cmd::ToggleVerified { user_id, fp } => {
                self.client.toggle_verified(&user_id, &fp);
                if let Some(id) = self.current.as_ref().map(|c| c.id.clone()) {
                    self.send_details(&id);
                }
            }
            Cmd::Typing(chat_id) => self.client.typing(&chat_id),
            Cmd::LoadFriends => match self.client.friends() {
                Ok(friends) => self.emit(Event::Friends(friends)),
                Err(e) => self.emit(Event::Toast(e.message)),
            },
            Cmd::OpenDm(username) => match self.client.open_dm(&username) {
                Ok(id) if !id.is_empty() => {
                    self.refresh_chats();
                    self.emit(Event::OpenChat(id));
                }
                Ok(_) => {}
                Err(e) => self.emit(Event::Toast(e.message)),
            },
            Cmd::LoadDevices => self.check_devices(),
            Cmd::ApproveDevice { id, allow } => {
                if let Err(e) = self.client.approve_device(&id, allow) {
                    self.emit(Event::Toast(e.message));
                }
                self.check_devices();
            }
            Cmd::LogOutDevice(id) => {
                if let Err(e) = self.client.log_out_device(&id) {
                    self.emit(Event::Toast(e.message));
                }
                self.check_devices();
            }
            Cmd::FindLink(code) => match self.client.find_link(&code) {
                Ok(request) => {
                    if matches!(request.verification, LinkVerification::SasPending { .. }) {
                        self.pending_link_challenge = Some((request.clone(), Instant::now()));
                    } else {
                        self.pending_link_challenge = None;
                    }
                    self.emit(Event::LinkFound(request));
                }
                Err(e) => self.emit(Event::Toast(e.message)),
            },
            Cmd::ApproveLink(request) => {
                self.pending_link_challenge = None;
                match self.client.approve_link(&request) {
                    Ok(()) => self.emit(Event::Toast(t("link.done"))),
                    Err(e) => self.emit(Event::Toast(e)),
                }
            }
            Cmd::DenyLink(request) => {
                self.pending_link_challenge = None;
                self.client.deny_link(&request);
            }
            Cmd::MakeMain(id) => {
                if let Err(e) = self.client.make_main(&id) {
                    self.emit(Event::Toast(e.message));
                }
                self.check_devices();
            }
            Cmd::LogoutHandover(id) => match self
                .client
                .make_main(&id)
                .map_err(|e| e.message)
                .and_then(|_| self.client.logout())
            {
                Ok(()) => {
                    self.reset();
                    self.emit(Event::LoggedOut { reason: None });
                }
                Err(e) => self.emit(Event::Toast(e)),
            },
            Cmd::Logout => match self.client.logout() {
                Ok(()) => {
                    self.reset();
                    self.emit(Event::LoggedOut { reason: None });
                }
                Err(e) => self.emit(Event::Toast(e)),
            },
            Cmd::Focus(focused) => {
                let was = self.focused;
                self.focused = focused;
                if focused && !was {
                    // Coming back: refresh right away.
                    self.last_chats = Instant::now()
                        .checked_sub(NEVER)
                        .unwrap_or_else(Instant::now);
                    self.last_sync = self.last_chats;
                }
            }
            Cmd::Settings(settings) => self.settings = settings,
            Cmd::LoadSocial => self.load_social(),
            Cmd::Friend { action, username } => {
                let result = self.client.friend_action(&action, &username);
                match result {
                    Ok(data) => {
                        let message = match action.as_str() {
                            "request" => data["message"]
                                .as_str()
                                .map(str::to_string)
                                .unwrap_or_else(|| {
                                    tf("friends.requestSent", &[("name", &username)])
                                }),
                            "accept" => tf("friends.nowFriends", &[("name", &username)]),
                            "unblock" => tf("profile.unblocked", &[("name", &username)]),
                            _ => String::new(),
                        };
                        if action == "request" {
                            self.emit(Event::FormResult {
                                form: Form::AddFriend,
                                result: Ok(message),
                            });
                        } else if !message.is_empty() {
                            self.emit(Event::Toast(message));
                        }
                    }
                    Err(e) => {
                        // The other person's setting does not allow it.
                        let refused =
                            action == "request" && e.data["code"] == "friend_requests_restricted";
                        let text = if refused {
                            t("friendReq.refused")
                        } else {
                            e.message
                        };
                        if action == "request" {
                            self.emit(Event::FormResult {
                                form: Form::AddFriend,
                                result: Err(text),
                            });
                        } else {
                            self.emit(Event::Toast(text));
                        }
                    }
                }
                self.load_social();
                self.refresh_chats();
                if let Some(id) = self.current.as_ref().map(|c| c.id.clone()) {
                    self.send_details(&id);
                }
            }
            Cmd::MuteUser { username, muted } => {
                match self.client.mute_user(&username, muted) {
                    Ok(_) => self.emit(Event::Toast(tf(
                        if muted {
                            "profile.muted"
                        } else {
                            "profile.unmuted"
                        },
                        &[("name", &username)],
                    ))),
                    Err(e) => self.emit(Event::Toast(e.message)),
                }
                self.refresh_chats();
            }
            Cmd::CreateGroup { name, usernames } => {
                let result = if usernames.len() == 1 && name.trim().is_empty() {
                    self.client.open_dm(&usernames[0])
                } else {
                    self.client.create_group(&name, &usernames)
                };
                match result {
                    Ok(id) if !id.is_empty() => {
                        self.emit(Event::FormResult {
                            form: Form::NewChat,
                            result: Ok(String::new()),
                        });
                        self.refresh_chats();
                        self.emit(Event::OpenChat(id));
                    }
                    Ok(_) => {}
                    Err(e) => self.emit(Event::FormResult {
                        form: Form::NewChat,
                        result: Err(e.message),
                    }),
                }
            }
            Cmd::ChatPost {
                chat_id,
                what,
                body,
                done,
            } => {
                match self.client.chat_post(&chat_id, &what, body) {
                    Ok(_) => {
                        if let Some(key) = done {
                            self.emit(Event::Toast(t(&key)));
                        }
                        if what == "leave" || what == "delete" {
                            if self.current.as_ref().is_some_and(|c| c.id == chat_id) {
                                self.current = None;
                            }
                            self.emit(Event::ChatGone(chat_id.clone()));
                        } else if self.current.as_ref().is_some_and(|c| c.id == chat_id) {
                            self.send_details(&chat_id);
                            self.sync_current();
                        }
                    }
                    Err(e) => self.emit(Event::Toast(e.message)),
                }
                self.refresh_chats();
            }
            Cmd::SendContent { chat_id, content } => {
                self.send(&chat_id, content, Vec::new(), None);
            }
            Cmd::Forward { content, chat_ids } => {
                let mut sent = 0;
                for chat_id in &chat_ids {
                    let files: Vec<String> = content
                        .file
                        .as_ref()
                        .map(|f| vec![f.id.clone()])
                        .unwrap_or_default();
                    match self.client.send(chat_id, &content, &files, None) {
                        Ok(_) => sent += 1,
                        Err(e) => self.emit(Event::Toast(e)),
                    }
                }
                if sent > 0 {
                    self.emit(Event::Toast(tf(
                        "forward.done",
                        &[("count", &sent.to_string())],
                    )));
                }
                self.refresh_chats();
                self.sync_current();
            }
            Cmd::Schedule {
                chat_id,
                content,
                send_at,
            } => {
                let result = self.client.schedule(&chat_id, &content, &send_at);
                let ok = result.is_ok();
                self.emit(Event::FormResult {
                    form: Form::Schedule,
                    result: result.map(|_| String::new()),
                });
                if ok {
                    self.load_scheduled(&chat_id);
                }
            }
            Cmd::LoadScheduled(chat_id) => self.load_scheduled(&chat_id),
            Cmd::CancelScheduled { chat_id, id } => {
                if let Err(e) = self.client.cancel_scheduled(&chat_id, &id) {
                    self.emit(Event::Toast(e.message));
                }
                self.load_scheduled(&chat_id);
            }
            Cmd::LoadInvite { renew } => match self.client.invite_token(renew) {
                Ok(token) => {
                    let url = format!(
                        "{}/?invite={}",
                        self.client.api.base(),
                        crate::api::enc(&token)
                    );
                    self.emit(Event::Invite(url));
                }
                Err(e) => self.emit(Event::Toast(e.message)),
            },
            Cmd::Profile { what, body, done } => {
                let result = self.client.set_profile(&what, body);
                match result {
                    Ok(_) => {
                        if let Ok(me) = self.client.refresh_me() {
                            self.emit(Event::Me(me));
                        }
                        self.emit(Event::FormResult {
                            form: Form::Profile,
                            result: Ok(t(&done)),
                        });
                    }
                    Err(e) => self.emit(Event::FormResult {
                        form: Form::Profile,
                        result: Err(e.message),
                    }),
                }
            }
            Cmd::UploadAvatar(path) => {
                let name = path
                    .file_name()
                    .map(|n| n.to_string_lossy().to_string())
                    .unwrap_or_else(|| "avatar.png".into());
                let result = match std::fs::read(&path) {
                    Ok(data) if data.len() > 2 * 1024 * 1024 => Err(t("settings.fileTooLarge")),
                    Ok(data) => self
                        .client
                        .upload_avatar(&name, data)
                        .map(|_| t("settings.avatarUpdated"))
                        .map_err(|e| e.message),
                    Err(e) => Err(e.to_string()),
                };
                if result.is_ok() {
                    if let Some(username) = self.client.me().map(|m| m.username.clone()) {
                        let bytes = self.client.avatar(&username);
                        self.emit(Event::Avatar { username, bytes });
                    }
                }
                self.emit(Event::FormResult {
                    form: Form::Avatar,
                    result,
                });
            }
            Cmd::LoadAvatar(username) => {
                let bytes = self.client.avatar(&username);
                self.emit(Event::Avatar { username, bytes });
            }
            Cmd::LoadSecurity => {
                if let Ok(status) = self.client.twofa_status() {
                    self.emit(Event::Twofa(status));
                }
                if let Ok((unused, total)) = self.client.codes_status() {
                    self.emit(Event::Codes(unused, total));
                }
                self.check_devices();
            }
            Cmd::TotpSetup { password } => match self.client.totp_setup(&password) {
                Ok((uri, secret)) => self.emit(Event::TotpSetup { uri, secret }),
                Err(e) => self.emit(Event::FormResult {
                    form: Form::Twofa,
                    result: Err(e),
                }),
            },
            Cmd::TotpEnable { code } => {
                let result = self.client.totp_enable(&code);
                self.emit(Event::FormResult {
                    form: Form::Twofa,
                    result: result.map(|_| t("twofa.totpEnabled")),
                });
                if let Ok(status) = self.client.twofa_status() {
                    self.emit(Event::Twofa(status));
                }
            }
            Cmd::TwofaRemove {
                passkey,
                password,
                code,
            } => {
                let result = self
                    .client
                    .twofa_remove(passkey.as_deref(), &password, &code);
                self.emit(Event::FormResult {
                    form: Form::Twofa,
                    result: result.map(|_| t("twofa.removed")),
                });
                if let Ok(status) = self.client.twofa_status() {
                    self.emit(Event::Twofa(status));
                }
            }
            Cmd::GenerateCodes { password } => {
                match self.client.generate_codes(&password) {
                    Ok(codes) => {
                        self.emit(Event::FormResult {
                            form: Form::Codes,
                            result: Ok(String::new()),
                        });
                        self.emit(Event::BackupCodes(codes));
                    }
                    Err(e) => self.emit(Event::FormResult {
                        form: Form::Codes,
                        result: Err(e),
                    }),
                }
                if let Ok((unused, total)) = self.client.codes_status() {
                    self.emit(Event::Codes(unused, total));
                }
            }
            Cmd::ChangePassword { old, new } => {
                let result = self.client.change_password(&old, &new);
                self.emit(Event::FormResult {
                    form: Form::Password,
                    result: result.map(|_| t("settings.passwordChanged")),
                });
            }
            Cmd::DeleteAccount { password, code } => {
                match self.client.delete_account(&password, &code) {
                    Ok(()) => {
                        self.reset();
                        self.emit(Event::LoggedOut {
                            reason: Some(t("account.deleted")),
                        });
                    }
                    Err(e) => self.emit(Event::FormResult {
                        form: Form::DeleteAccount,
                        result: Err(e),
                    }),
                }
            }
            Cmd::Report {
                username,
                reason,
                details,
                message,
                block,
            } => {
                let result = self
                    .client
                    .report(&username, &reason, &details, message)
                    .map_err(|e| e.message);
                let result = match result {
                    Ok(_) if block => {
                        let _ = self.client.friend_action("block", &username);
                        self.load_social();
                        self.refresh_chats();
                        Ok(tf("report.sentBlocked", &[("name", &username)]))
                    }
                    Ok(_) => Ok(tf("report.sent", &[("name", &username)])),
                    Err(e) => Err(e),
                };
                self.emit(Event::FormResult {
                    form: Form::Report,
                    result,
                });
            }
            Cmd::ShareLocation { chat_id, live } => match platform::current_location() {
                Ok((lat, lng, acc)) => {
                    let until =
                        live.map(|seconds| chrono::Utc::now() + chrono::Duration::seconds(seconds));
                    let content = Content {
                        location: Some(serde_json::json!({
                            "lat": (lat * 1e6).round() / 1e6,
                            "lng": (lng * 1e6).round() / 1e6,
                            "acc": acc.round(),
                        })),
                        live: until.map(|u| serde_json::json!({ "until": u.to_rfc3339_opts(chrono::SecondsFormat::Millis, true) })),
                        ..Default::default()
                    };
                    self.emit(Event::FormResult {
                        form: Form::Location,
                        result: Ok(String::new()),
                    });
                    match self.client.send(&chat_id, &content, &[], None) {
                        Ok(id) => {
                            if let Some(until) = until {
                                self.live.push((chat_id.clone(), id, until, Instant::now()));
                                self.emit_live();
                            }
                            self.emit(Event::Sent {
                                chat_id: chat_id.clone(),
                            });
                            if self.current.as_ref().is_some_and(|c| c.id == chat_id) {
                                self.sync_current();
                            }
                            self.refresh_chats();
                        }
                        Err(e) => self.emit(Event::SendFailed(e)),
                    }
                }
                Err(e) => self.emit(Event::FormResult {
                    form: Form::Location,
                    result: Err(e),
                }),
            },
            Cmd::StopLive {
                chat_id,
                message_id,
            } => {
                self.live.retain(|(_, id, _, _)| *id != message_id);
                self.emit_live();
                let content = Content {
                    kind: Some("location".into()),
                    target: Some(message_id),
                    stopped: Some(true),
                    ..Default::default()
                };
                self.send(&chat_id, content, Vec::new(), None);
            }
            Cmd::LoadVoice { chat_id, file } => {
                let sound = self
                    .client
                    .download_file(&chat_id, &file)
                    .and_then(|bytes| crate::audio::decode(bytes, &file.name))
                    .map(std::sync::Arc::new);
                self.emit(Event::Voice {
                    file_id: file.id,
                    sound,
                });
            }
            Cmd::SendVoice {
                chat_id,
                wav,
                seconds,
            } => {
                let name = format!("{}.wav", t("voice.fileName"));
                match self.client.upload_file(&chat_id, &name, &wav) {
                    Ok(mut file) => {
                        file.kind = "voice".into();
                        file.duration = Some((seconds * 10.0).round() / 10.0);
                        let id = file.id.clone();
                        let content = Content {
                            file: Some(file),
                            ..Default::default()
                        };
                        self.send(&chat_id, content, vec![id], None);
                    }
                    Err(e) => self.emit(Event::SendFailed(e)),
                }
            }
            Cmd::CallStart(chat_id) => self.call_start(&chat_id),
            Cmd::CallAnswer(id) => self.call_answer(&id),
            Cmd::CallDecline(id) => self.call_decline(&id),
            Cmd::CallHangUp => self.call_hang_up(),
            Cmd::CallMute(muted) => self.call_mute(muted),
            Cmd::CallVideo(video) => self.call_video(video),
            Cmd::CallAdd(usernames) => self.call_add(usernames),
            Cmd::LoadTile(zoom, x, y) => {
                let http = self.http.get_or_insert_with(|| {
                    reqwest::blocking::Client::builder()
                        .user_agent(concat!("SereS-Desktop/", env!("CARGO_PKG_VERSION")))
                        .timeout(Duration::from_secs(10))
                        .build()
                        .unwrap_or_default()
                });
                let url = format!("https://tile.openstreetmap.org/{zoom}/{x}/{y}.png");
                if let Ok(bytes) = http
                    .get(url)
                    .send()
                    .and_then(|r| r.error_for_status())
                    .and_then(|r| r.bytes())
                {
                    self.emit(Event::Image {
                        file_id: format!("tile-{zoom}-{x}-{y}"),
                        bytes: bytes.to_vec(),
                    });
                }
            }
            Cmd::Update(release) => {
                let events = self.events.clone();
                let progress = move |p: u8| {
                    let _ = events.send(Event::UpdateProgress(p));
                };
                if let Err(e) = update::download_and_install(&release, &progress) {
                    self.emit(Event::UpdateFailed(e));
                }
            }
        }
    }

    fn load_social(&mut self) {
        match self.client.social() {
            Ok(social) => self.emit(Event::Social(social)),
            Err(e) => {
                self.session_lost(e.status);
            }
        }
    }

    fn load_scheduled(&mut self, chat_id: &str) {
        if let Ok(list) = self.client.scheduled(chat_id) {
            self.emit(Event::Scheduled {
                chat_id: chat_id.to_string(),
                list,
            });
        }
    }

    fn reset(&mut self) {
        self.calls_reset();
        self.ready = false;
        self.current = None;
        self.seen.clear();
        self.first_chats = true;
        self.online = true;
        self.failed_polls = 0;
        self.link = None;
        self.pending_link_challenge = None;
        self.waiting_approval = false;
    }

    fn restore(&mut self) {
        match self.client.restore() {
            Ok(true) => self.became_ready(),
            Ok(false) => self.emit(Event::LoggedOut { reason: None }),
            Err(e) if e.is_offline() => self.emit(Event::Offline(e.message)),
            Err(e) => self.emit(Event::LoggedOut {
                reason: Some(e.message),
            }),
        }
    }

    fn login_step(&mut self, step: LoginStep) {
        match step {
            LoginStep::Done => self.became_ready(),
            LoginStep::WaitForMain => {
                self.waiting_approval = true;
                self.emit(Event::Approval { main: None });
            }
            other => self.emit(Event::LoginStep(other)),
        }
    }

    fn became_ready(&mut self) {
        self.reset();
        self.ready = true;
        if let Some(me) = self.client.me().cloned() {
            if let Some(lang) = me.lang.as_deref().and_then(crate::i18n::Lang::parse) {
                if self.settings.lang.is_empty() {
                    crate::i18n::set_lang(lang);
                }
            }
            self.emit(Event::Ready { me });
        }
        self.refresh_chats();
        self.check_devices();
    }

    /// The session ended on the server (logged out elsewhere, expired).
    fn session_lost(&mut self, status: u16) -> bool {
        if status == 401 && self.ready {
            self.client.logout_local();
            self.reset();
            self.emit(Event::LoggedOut {
                reason: Some(t("twofa.expired")),
            });
            return true;
        }
        false
    }

    fn refresh_chats(&mut self) {
        self.last_chats = Instant::now();
        let chats = match self.client.chats() {
            Ok(c) => c,
            Err(e) => {
                // One lost request is no reason for the facts window: only
                // when the server can't be reached twice in a row.
                if e.is_network() {
                    self.failed_polls += 1;
                    if self.failed_polls >= 2 && self.online {
                        self.online = false;
                        self.emit(Event::Connection(false));
                    }
                }
                self.session_lost(e.status);
                return;
            }
        };
        self.failed_polls = 0;
        if !self.online {
            self.online = true;
            self.emit(Event::Connection(true));
        }
        let my_id = self.client.me().map(|m| m.id.clone()).unwrap_or_default();
        let mut rows = Vec::with_capacity(chats.len());
        let mut unread_total = 0;
        for chat in chats {
            let shown = chat
                .last_message
                .as_ref()
                .map(|m| self.client.show(&chat.id, m));
            let preview = self.client.preview_text(&chat, shown.as_ref());
            if chat.muted != Some(true) {
                unread_total += chat.unread;
            }
            if let Some(message) = &chat.last_message {
                let before = self.seen.insert(chat.id.clone(), message.seq);
                let is_new = before.is_some_and(|b| message.seq > b)
                    || (before.is_none() && !self.first_chats);
                let from_other = message.sender_id.as_deref().is_some_and(|s| s != my_id);
                let open_and_seen =
                    self.focused && self.current.as_ref().is_some_and(|c| c.id == chat.id);
                if is_new
                    && from_other
                    && !message.is_silent()
                    && chat.muted != Some(true)
                    && chat.unread > 0
                    && !open_and_seen
                    && self.settings.notifications
                {
                    let title = if chat.is_group() {
                        format!("{} · {}", message.sender_name().unwrap_or(""), chat.name)
                    } else {
                        chat.name.clone()
                    };
                    let body = if self.settings.notification_text {
                        shown.as_ref().map(content_preview).unwrap_or_default()
                    } else {
                        t("notify.newMessage")
                    };
                    platform::notify(
                        &title,
                        &body,
                        &chat.id,
                        Some(platform::ReplyField {
                            placeholder: t("native.replyPlaceholder"),
                            button: t("chat.send"),
                        }),
                    );
                }
            }
            rows.push(ChatRow { chat, preview });
        }
        self.first_chats = false;
        platform::set_badge(unread_total + self.pending_devices as i64);
        self.emit(Event::Chats(rows));
    }

    fn check_devices(&mut self) {
        self.last_devices = Instant::now();
        match self.client.devices() {
            Ok((devices, is_main)) => {
                self.is_main = is_main;
                let waiting = devices.iter().filter(|d| !d.approved).count();
                if is_main && waiting > self.pending_devices && self.settings.notifications {
                    let device = devices
                        .iter()
                        .find(|d| !d.approved)
                        .and_then(|d| d.user_agent.as_deref())
                        .map(crate::client::device_name)
                        .unwrap_or_default();
                    platform::notify(
                        &t("devices.requestTitle"),
                        &tf("devices.requestText", &[("device", &device), ("time", "")]),
                        "",
                        None,
                    );
                }
                self.pending_devices = if is_main { waiting } else { 0 };
                self.emit(Event::Devices { devices, is_main });
            }
            Err(e) => {
                self.session_lost(e.status);
            }
        }
    }

    fn send_details(&mut self, chat_id: &str) -> bool {
        match self.client.chat_details(chat_id) {
            Ok(details) => {
                let mut safety = HashMap::new();
                for member in &details.chat.members {
                    if let (Some(code), Some(e), Some(s)) = (
                        self.client.safety_number(member),
                        &member.pub_ecdh,
                        &member.pub_sign,
                    ) {
                        let fp = crate::crypto::fingerprint(e, s);
                        let verified = self.client.is_verified(&member.id, &fp);
                        safety.insert(member.id.clone(), (code, fp, verified));
                    }
                }
                self.emit(Event::Opened(Box::new(OpenedChat {
                    chat: details.chat,
                    changed: details.changed,
                    missing: details.missing,
                    safety,
                })));
                true
            }
            Err(e) => {
                if !self.session_lost(e.status) {
                    self.emit(Event::Toast(e.message));
                }
                false
            }
        }
    }

    fn open_chat(&mut self, id: String) {
        if !self.send_details(&id) {
            return;
        }
        self.current = Some(Current {
            id: id.clone(),
            messages: BTreeMap::new(),
            max_rev: 0,
            oldest_seq: i64::MAX,
            more: true,
            last_read: 0,
            receipts: None,
            typing: Vec::new(),
        });
        match self.client.messages(&id, "limit=50") {
            Ok(page) => {
                let count = page.messages.len();
                if let Some(current) = &mut self.current {
                    current.more = count >= 50;
                    current.receipts = page.receipts;
                    current.typing = page.typing;
                }
                self.merge(page.messages);
                self.publish();
            }
            Err(e) => self.emit(Event::Toast(e.message)),
        }
        self.last_sync = Instant::now();
    }

    fn emit_live(&mut self) {
        let ids = self.live.iter().map(|(_, id, _, _)| id.clone()).collect();
        self.emit(Event::LiveShares(ids));
    }

    /// Sends the position of the running live locations every 30 seconds.
    fn live_step(&mut self) {
        if self.live.is_empty() {
            return;
        }
        let now = chrono::Utc::now();
        let before = self.live.len();
        self.live.retain(|(_, _, until, _)| *until > now);
        if self.live.len() != before {
            self.emit_live();
        }
        let due: Vec<(String, String)> = self
            .live
            .iter_mut()
            .filter(|(_, _, _, last)| last.elapsed() >= Duration::from_secs(30))
            .map(|(chat, id, _, last)| {
                *last = Instant::now();
                (chat.clone(), id.clone())
            })
            .collect();
        if due.is_empty() {
            return;
        }
        let Ok((lat, lng, acc)) = platform::current_location() else {
            return;
        };
        for (chat_id, target) in due {
            let content = Content {
                kind: Some("location".into()),
                target: Some(target),
                lat: Some((lat * 1e6).round() / 1e6),
                lng: Some((lng * 1e6).round() / 1e6),
                acc: Some(acc.round()),
                ..Default::default()
            };
            self.send(&chat_id, content, Vec::new(), None);
        }
    }

    fn start_search(&mut self, query: String) {
        let query = query.trim().to_lowercase();
        if query.chars().count() < 2 {
            self.search = None;
            return;
        }
        let chats: std::collections::VecDeque<(String, String)> = self
            .client
            .chats()
            .unwrap_or_default()
            .into_iter()
            .map(|c| (c.id, c.name))
            .collect();
        self.search = Some(SearchJob {
            query,
            total: chats.len(),
            chats,
            hits: Vec::new(),
        });
    }

    /// Looks through the next chat of a running search.
    fn search_step(&mut self) {
        let Some(mut job) = self.search.take() else {
            return;
        };
        let Some((chat_id, chat_name)) = job.chats.pop_front() else {
            return;
        };
        if !self
            .index
            .get(&chat_id)
            .is_some_and(|(at, _)| at.elapsed() < Duration::from_secs(120))
        {
            let rows = self.index_chat(&chat_id);
            self.index.insert(chat_id.clone(), (Instant::now(), rows));
        }
        if let Some((_, rows)) = self.index.get(&chat_id) {
            job.hits.extend(
                rows.iter()
                    .filter(|r| r.lower.contains(&job.query))
                    .take(20)
                    .map(|r| SearchHit {
                        chat_id: chat_id.clone(),
                        chat_name: chat_name.clone(),
                        message_id: r.id.clone(),
                        sender: r.sender.clone(),
                        text: r.text.clone(),
                        created_at: r.created_at.clone(),
                    }),
            );
        }
        let running = !job.chats.is_empty();
        job.hits.sort_by(|a, b| b.created_at.cmp(&a.created_at));
        self.emit(Event::SearchHits {
            query: job.query.clone(),
            hits: job.hits.clone(),
            done: job.total - job.chats.len(),
            total: job.total,
            running,
        });
        if running {
            self.search = Some(job);
        }
    }

    fn index_chat(&mut self, chat_id: &str) -> Vec<IndexedMessage> {
        let my_id = self.client.me().map(|m| m.id.clone()).unwrap_or_default();
        let mut rows = Vec::new();
        let mut before = String::new();
        let mut loaded = 0;
        while loaded < SEARCH_DEPTH {
            let Ok(page) = self.client.messages(chat_id, &format!("limit=200{before}")) else {
                break;
            };
            let count = page.messages.len();
            loaded += count;
            let oldest = page.messages.iter().map(|m| m.seq).min();
            for message in &page.messages {
                let shown = self.client.show(chat_id, message);
                if !matches!(shown.kind, ShownKind::Text | ShownKind::Legacy) {
                    continue;
                }
                let mut parts = vec![shown.text.clone()];
                if let Some(content) = &shown.content {
                    if content.is_silent_kind() {
                        continue;
                    }
                    if let Some(poll) = &content.poll {
                        parts.push(poll["question"].as_str().unwrap_or_default().to_string());
                        if let Some(options) = poll["options"].as_array() {
                            parts.extend(
                                options
                                    .iter()
                                    .filter_map(|o| o.as_str().map(str::to_string)),
                            );
                        }
                    }
                    if let Some(file) = content.file.as_ref().filter(|f| f.kind != "voice") {
                        parts.push(file.name.clone());
                    }
                    if let Some(title) = content.preview.as_ref().and_then(|p| p["title"].as_str())
                    {
                        parts.push(title.to_string());
                    }
                }
                parts.retain(|p| !p.trim().is_empty());
                let text = parts.join(" \n");
                if text.trim().is_empty() {
                    continue;
                }
                rows.push(IndexedMessage {
                    id: message.id.clone(),
                    sender: if message.sender_id.as_deref() == Some(my_id.as_str()) {
                        t("msg.you")
                    } else {
                        message.sender_name().unwrap_or_default().to_string()
                    },
                    lower: text.to_lowercase(),
                    text,
                    created_at: message.created_at.clone(),
                });
            }
            match oldest {
                Some(seq) if count >= 200 => before = format!("&before_seq={seq}"),
                _ => break,
            }
        }
        rows
    }

    fn load_older(&mut self) {
        let Some(current) = &self.current else { return };
        if !current.more || current.oldest_seq == i64::MAX {
            return;
        }
        let (id, before) = (current.id.clone(), current.oldest_seq);
        if let Ok(page) = self
            .client
            .messages(&id, &format!("limit=50&before_seq={before}"))
        {
            let count = page.messages.len();
            if let Some(current) = &mut self.current {
                current.more = count >= 50;
            }
            self.merge(page.messages);
            self.publish();
        }
    }

    fn sync_current(&mut self) {
        self.last_sync = Instant::now();
        let Some(current) = &self.current else { return };
        let (id, since) = (current.id.clone(), current.max_rev);
        match self
            .client
            .messages(&id, &format!("since_rev={since}&limit=200"))
        {
            Ok(page) => {
                let reload = page.messages.iter().any(|m| {
                    m.kind == "system"
                        && matches!(
                            m.payload.as_ref().and_then(|p| p["event"].as_str()),
                            Some("keys_reset")
                                | Some("history_shared")
                                | Some("added")
                                | Some("removed")
                                | Some("left")
                        )
                });
                let changed = !page.messages.is_empty();
                if let Some(current) = &mut self.current {
                    current.receipts = page.receipts;
                    current.typing = page.typing;
                }
                self.merge(page.messages);
                if reload {
                    self.send_details(&id);
                }
                let _ = changed;
                self.publish();
            }
            Err(e) => {
                self.session_lost(e.status);
            }
        }
    }

    fn merge(&mut self, messages: Vec<Message>) {
        let Some(current) = &mut self.current else {
            return;
        };
        for message in messages {
            current.max_rev = current.max_rev.max(message.rev.max(message.seq));
            current.oldest_seq = current.oldest_seq.min(message.seq);
            current.messages.insert(message.id.clone(), message);
        }
    }

    /// Decrypts the open chat and sends the rows to the window.
    fn publish(&mut self) {
        let Some(current) = self.current.take() else {
            return;
        };
        let my_id = self.client.me().map(|m| m.id.clone()).unwrap_or_default();
        let mut ordered: Vec<&Message> = current.messages.values().collect();
        ordered.sort_by_key(|m| m.seq);
        // Latest reaction per member and target message.
        let mut reactions: HashMap<String, HashMap<String, (String, i64)>> = HashMap::new();
        // Latest vote per member and poll.
        let mut votes: HashMap<String, HashMap<String, (Vec<i64>, i64)>> = HashMap::new();
        // Live location updates per message: (sender, position, stopped, time, seq).
        type Live = (String, Option<(f64, f64, Option<f64>)>, bool, String, i64);
        let mut lives: HashMap<String, Live> = HashMap::new();
        let mut rows = Vec::new();
        let mut max_seq = 0;
        for message in ordered {
            max_seq = max_seq.max(message.seq);
            let shown = self.client.show(&current.id, message);
            if let Some(content) = &shown.content {
                if content.kind.as_deref() == Some("reaction") {
                    if let (Some(target), Some(sender)) = (&content.target, &message.sender_id) {
                        let entry = reactions.entry(target.clone()).or_default();
                        let emoji = content.emoji.clone().unwrap_or_default();
                        if entry.get(sender).is_none_or(|(_, seq)| *seq < message.seq) {
                            entry.insert(sender.clone(), (emoji, message.seq));
                        }
                    }
                    continue;
                }
                if content.kind.as_deref() == Some("vote") {
                    if let (Some(target), Some(sender), Some(choices)) =
                        (&content.target, &message.sender_id, &content.choices)
                    {
                        let entry = votes.entry(target.clone()).or_default();
                        if entry.get(sender).is_none_or(|(_, seq)| *seq < message.seq) {
                            entry.insert(sender.clone(), (choices.clone(), message.seq));
                        }
                    }
                    continue;
                }
                if content.kind.as_deref() == Some("location") {
                    if let (Some(target), Some(sender)) = (&content.target, &message.sender_id) {
                        let entry = lives
                            .entry(target.clone())
                            .or_insert_with(|| (sender.clone(), None, false, String::new(), 0));
                        if entry.0 == *sender && entry.4 <= message.seq {
                            if let (Some(lat), Some(lng)) = (content.lat, content.lng) {
                                if lat.abs() <= 85.05 && lng.abs() <= 180.0 {
                                    entry.1 = Some((lat, lng, content.acc));
                                }
                            }
                            entry.2 = entry.2 || content.stopped == Some(true);
                            entry.3 = message.created_at.clone();
                            entry.4 = message.seq;
                        }
                    }
                    continue;
                }
                if content.is_silent_kind() {
                    continue;
                }
            }
            if message.is_silent() && shown.kind != ShownKind::Error {
                continue;
            }
            if shown.kind == ShownKind::System && shown.text.is_empty() {
                continue;
            }
            let mine = message.sender_id.as_deref() == Some(my_id.as_str());
            rows.push(MsgRow {
                id: message.id.clone(),
                seq: message.seq,
                sender_id: message.sender_id.clone(),
                sender_name: if mine {
                    t("msg.you")
                } else {
                    message
                        .sender_name()
                        .map(str::to_string)
                        .unwrap_or_else(|| t("msg.unknown"))
                },
                mine,
                created_at: message.created_at.clone(),
                edited: message.edited_at.is_some(),
                sender_username: message.sender.clone().unwrap_or_default(),
                shown,
                reactions: Vec::new(),
                votes: Vec::new(),
                live_update: None,
                expires_at: message.expires_at.clone(),
            });
        }
        for row in &mut rows {
            if let Some((sender, position, stopped, at, _)) = lives.get(&row.id) {
                // Only the one who shares may move or stop the location.
                if row.sender_id.as_deref() == Some(sender.as_str()) {
                    let base = row.shown.content.as_ref().and_then(|c| c.location.as_ref());
                    let fallback = base.and_then(|l| {
                        Some((l["lat"].as_f64()?, l["lng"].as_f64()?, l["acc"].as_f64()))
                    });
                    if let Some((lat, lng, acc)) = position.or(fallback) {
                        row.live_update = Some((lat, lng, acc, *stopped, at.clone()));
                    }
                }
            }
            if let Some(map) = votes.get(&row.id) {
                row.votes = map
                    .iter()
                    .map(|(sender, (choices, _))| (sender.clone(), choices.clone()))
                    .collect();
            }
            if let Some(map) = reactions.get(&row.id) {
                let mut counts: BTreeMap<String, (usize, bool)> = BTreeMap::new();
                for (sender, (emoji, _)) in map {
                    if emoji.is_empty() {
                        continue;
                    }
                    let entry = counts.entry(emoji.clone()).or_default();
                    entry.0 += 1;
                    entry.1 |= *sender == my_id;
                }
                row.reactions = counts.into_iter().map(|(e, (n, me))| (e, n, me)).collect();
            }
        }
        let id = current.id.clone();
        let receipts = current.receipts.clone();
        let typing = current.typing.clone();
        let more = current.more;
        let mut current = current;
        if self.focused && max_seq > current.last_read {
            current.last_read = max_seq;
            self.client.mark_read(&id, max_seq);
        }
        self.current = Some(current);
        self.emit(Event::Messages {
            chat_id: id,
            rows,
            receipts,
            typing,
            more,
        });
    }

    fn quick_reply(&mut self, chat_id: &str, text: String) {
        let content = Content {
            text: Some(text),
            ..Default::default()
        };
        match self.client.send(chat_id, &content, &[], None) {
            Ok(_) => {
                // Answering counts as having read the chat.
                if let Some(seq) = self.seen.get(chat_id).copied() {
                    self.client.mark_read(chat_id, seq);
                }
                if self.current.as_ref().is_some_and(|c| c.id == chat_id) {
                    self.sync_current();
                }
                self.refresh_chats();
            }
            Err(e) => {
                crate::log::warn(&format!("reply from notification failed: {e}"));
                platform::notify(&t("native.replyFailed"), &e, chat_id, None);
            }
        }
    }

    fn send(&mut self, chat_id: &str, content: Content, files: Vec<String>, edit: Option<&str>) {
        match self.client.send(chat_id, &content, &files, edit) {
            Ok(_) => {
                self.emit(Event::Sent {
                    chat_id: chat_id.to_string(),
                });
                if self.current.as_ref().is_some_and(|c| c.id == chat_id) {
                    self.sync_current();
                }
                self.refresh_chats();
            }
            Err(e) => self.emit(Event::SendFailed(e)),
        }
    }
}
