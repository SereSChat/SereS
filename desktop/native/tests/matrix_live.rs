//! Two accounts chat over a real Matrix homeserver. Runs only when
//! `SERES_TEST_MATRIX` (address) and `SERES_TEST_MATRIX_USERS`
//! ("name:password,name:password") are set, e.g. with a local Synapse.

use std::time::{Duration, Instant};

use seres_native::{
    matrix::{Matrix, MatrixCmd, MatrixEvent, MatrixMessage, MatrixRoom, VerifyStep, VerifyUpdate},
    matrix_call::{MatrixCalls, Phase},
    storage::Storage,
};

struct Side {
    matrix: Matrix,
    user: String,
    rooms: Vec<MatrixRoom>,
    messages: Vec<MatrixMessage>,
    thread: Vec<MatrixMessage>,
    verify: Option<VerifyUpdate>,
    verified: Option<bool>,
    notices: Vec<String>,
    opened: Option<String>,
    logged_out: bool,
    calls: MatrixCalls,
}

impl Side {
    fn new(dir: &std::path::Path) -> Self {
        Self {
            matrix: Matrix::start(Storage::at(dir.to_path_buf()), || {}),
            user: String::new(),
            rooms: Vec::new(),
            messages: Vec::new(),
            thread: Vec::new(),
            verify: None,
            verified: None,
            notices: Vec::new(),
            opened: None,
            logged_out: false,
            calls: MatrixCalls::new(std::sync::Arc::new(|| {})),
        }
    }

    fn pump(&mut self) {
        for command in self.calls.tick() {
            self.matrix.send(command);
        }
        while let Ok(event) = self.matrix.events.try_recv() {
            for command in self.calls.on_event(&event) {
                self.matrix.send(command);
            }
            match event {
                MatrixEvent::CallReady { .. } | MatrixEvent::Call { .. } => {}
                MatrixEvent::Ready { user, .. } => {
                    self.user = user;
                    self.logged_out = false;
                }
                MatrixEvent::Rooms(rooms) => self.rooms = rooms,
                MatrixEvent::Messages { messages, .. } => self.messages = messages,
                MatrixEvent::Thread { messages, .. } => self.thread = messages,
                MatrixEvent::Verify(update) => self.verify = Some(update),
                MatrixEvent::Verified(verified) => self.verified = Some(verified),
                MatrixEvent::Notice(text) => self.notices.push(text),
                MatrixEvent::Opened(room) => self.opened = Some(room),
                MatrixEvent::LoggedOut(reason) => {
                    if let Some(reason) = reason {
                        panic!("login failed: {reason}");
                    }
                    self.logged_out = true;
                    self.user.clear();
                }
                MatrixEvent::Connecting => {}
            }
        }
    }

    fn wait(&mut self, what: &str, done: impl Fn(&Side) -> bool) {
        let start = Instant::now();
        loop {
            self.pump();
            if done(self) {
                return;
            }
            assert!(
                start.elapsed() < Duration::from_secs(40),
                "timed out: {what} (notices: {:?})",
                self.notices
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

/// The test server and the two accounts, when the test is asked for.
fn setup() -> Option<(String, Vec<(String, String)>)> {
    let (Ok(server), Ok(users)) = (
        std::env::var("SERES_TEST_MATRIX"),
        std::env::var("SERES_TEST_MATRIX_USERS"),
    ) else {
        eprintln!("skipped: SERES_TEST_MATRIX / SERES_TEST_MATRIX_USERS not set");
        return None;
    };
    let users: Vec<(String, String)> = users
        .split(',')
        .filter_map(|pair| pair.split_once(':'))
        .map(|(name, secret)| (name.to_string(), secret.to_string()))
        .collect();
    assert_eq!(users.len(), 2, "two accounts are needed");
    Some((server, users))
}

/// One test at a time: both use the same two accounts.
static ONE_AT_A_TIME: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn two_accounts_call_each_other() {
    let Some((server, users)) = setup() else {
        return;
    };
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let mut alice = Side::new(alice_dir.path());
    let mut bob = Side::new(bob_dir.path());
    for (side, (name, secret)) in [(&mut alice, &users[0]), (&mut bob, &users[1])] {
        side.matrix.send(MatrixCmd::Login {
            server: server.clone(),
            user: name.clone(),
            password: secret.clone(),
        });
        side.wait("login", |s| !s.user.is_empty());
    }
    alice.matrix.send(MatrixCmd::CreateRoom {
        name: format!("Call {}", std::process::id()),
        encrypted: true,
    });
    alice.wait("room created", |s| s.opened.is_some());
    let room = alice.opened.clone().unwrap();
    alice.matrix.send(MatrixCmd::Invite {
        room: room.clone(),
        user: bob.user.clone(),
    });
    bob.wait("invitation arrives", |s| {
        s.rooms.iter().any(|r| r.id == room && r.invited)
    });
    bob.matrix.send(MatrixCmd::AcceptInvite(room.clone()));
    bob.wait("joined", |s| {
        s.rooms.iter().any(|r| r.id == room && !r.invited)
    });
    // Alice has to learn that Bob joined.
    let until = Instant::now() + Duration::from_secs(4);
    while Instant::now() < until {
        alice.pump();
        std::thread::sleep(Duration::from_millis(100));
    }

    // Alice calls with video (the test picture), Bob's app rings.
    std::env::set_var("SERES_TEST_VIDEO", "1");
    for command in alice.calls.start(&room, true) {
        alice.matrix.send(command);
    }
    let start = Instant::now();
    let both =
        |alice: &mut Side, bob: &mut Side, what: &str, done: &dyn Fn(&Side, &Side) -> bool| loop {
            alice.pump();
            bob.pump();
            if done(alice, bob) {
                return;
            }
            assert!(
                start.elapsed() < Duration::from_secs(60),
                "timed out: {what} (alice: {:?} {:?}, bob: {:?} {:?})",
                alice.calls.call.as_ref().map(|c| c.phase),
                alice.calls.notices,
                bob.calls.call.as_ref().map(|c| c.phase),
                bob.calls.notices,
            );
            std::thread::sleep(Duration::from_millis(50));
        };
    both(&mut alice, &mut bob, "rings at Bob", &|a, b| {
        a.calls.call.is_none()
            || b.calls
                .call
                .as_ref()
                .is_some_and(|c| c.phase == Phase::Ringing && c.with_video)
    });
    if alice.calls.call.is_none() {
        // Without a sound device the call cannot start; anything else is a failure.
        let no_sound = seres_native::i18n::t("call.noMicrophone");
        assert_eq!(
            alice.calls.notices,
            vec![no_sound],
            "the call did not start"
        );
        eprintln!("skipped: no sound device");
        return;
    }
    for command in bob.calls.accept() {
        bob.matrix.send(command);
    }
    both(&mut alice, &mut bob, "connected", &|a, b| {
        let connected = |s: &Side| {
            s.calls
                .call
                .as_ref()
                .is_some_and(|c| c.phase == Phase::Connected)
        };
        connected(a) && connected(b)
    });
    // Alice's picture arrives at Bob.
    both(&mut alice, &mut bob, "picture arrives", &|_, b| {
        b.calls
            .call
            .as_ref()
            .and_then(|c| c.shared())
            .is_some_and(|shared| {
                shared
                    .frames
                    .lock()
                    .unwrap()
                    .contains_key(seres_native::matrix_call::PEER)
            })
    });
    assert_eq!(
        bob.calls.call.as_ref().unwrap().remote_video_off,
        Some(false)
    );

    // Bob hangs up, the call ends for Alice too.
    for command in bob.calls.hang_up() {
        bob.matrix.send(command);
    }
    both(&mut alice, &mut bob, "ended", &|a, b| {
        a.calls.call.is_none() && b.calls.call.is_none()
    });
}

#[test]
fn two_accounts_chat_encrypted() {
    let Some((server, users)) = setup() else {
        return;
    };
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());

    let alice_dir = tempfile::tempdir().unwrap();
    let bob_dir = tempfile::tempdir().unwrap();
    let mut alice = Side::new(alice_dir.path());
    let mut bob = Side::new(bob_dir.path());
    for (side, (name, secret)) in [(&mut alice, &users[0]), (&mut bob, &users[1])] {
        side.matrix.send(MatrixCmd::Login {
            server: server.clone(),
            user: name.clone(),
            password: secret.clone(),
        });
        side.wait("login", |s| !s.user.is_empty());
    }

    // Alice opens an encrypted room and invites Bob.
    let name = format!("Test {}", std::process::id());
    alice.matrix.send(MatrixCmd::CreateRoom {
        name: name.clone(),
        encrypted: true,
    });
    alice.wait("room created", |s| s.opened.is_some());
    let room = alice.opened.clone().unwrap();
    alice.matrix.send(MatrixCmd::OpenRoom(room.clone()));
    alice.matrix.send(MatrixCmd::Invite {
        room: room.clone(),
        user: bob.user.clone(),
    });
    alice.wait("invite sent", |s| !s.notices.is_empty());

    bob.wait("invitation arrives", |s| {
        s.rooms.iter().any(|r| r.id == room && r.invited)
    });
    bob.matrix.send(MatrixCmd::AcceptInvite(room.clone()));
    bob.wait("joined", |s| {
        s.rooms
            .iter()
            .any(|r| r.id == room && !r.invited && r.encrypted)
    });
    bob.matrix.send(MatrixCmd::OpenRoom(room.clone()));
    // Alice has to see that Bob joined before she encrypts for him.
    std::thread::sleep(Duration::from_secs(2));
    alice.pump();

    alice.matrix.send(MatrixCmd::Send {
        room: room.clone(),
        text: "Hello Bob".into(),
        thread: None,
    });
    bob.wait("message arrives decrypted", |s| {
        s.messages
            .iter()
            .any(|m| m.text == "Hello Bob" && !m.mine && !m.locked)
    });
    bob.matrix.send(MatrixCmd::Send {
        room: room.clone(),
        text: "Hello Alice".into(),
        thread: None,
    });
    alice.wait("answer arrives", |s| {
        s.messages
            .iter()
            .any(|m| m.text == "Hello Alice" && !m.mine)
    });
    assert!(alice
        .messages
        .iter()
        .any(|m| m.text == "Hello Bob" && m.mine));

    // Bob answers in a thread: the answer is kept out of the room's own flow
    // and shows up in the thread on both sides.
    let root = bob
        .messages
        .iter()
        .find(|m| m.text == "Hello Bob")
        .unwrap()
        .id
        .clone();
    bob.matrix.send(MatrixCmd::OpenThread {
        room: room.clone(),
        root: root.clone(),
    });
    bob.wait("thread opens with its first message", |s| {
        s.thread.len() == 1 && s.thread[0].id == root && s.thread[0].thread.is_none()
    });
    bob.matrix.send(MatrixCmd::Send {
        room: room.clone(),
        text: "In the thread".into(),
        thread: Some(root.clone()),
    });
    bob.wait("own answer shows in the thread", |s| {
        s.thread.len() == 2 && s.thread[1].text == "In the thread"
    });
    alice.wait("the first message counts its answer", |s| {
        s.messages.iter().any(|m| m.id == root && m.replies == 1)
            && s.messages
                .iter()
                .any(|m| m.text == "In the thread" && m.thread.as_deref() == Some(root.as_str()))
    });
    alice.matrix.send(MatrixCmd::OpenThread {
        room: room.clone(),
        root: root.clone(),
    });
    alice.wait("thread readable on the other side", |s| {
        s.thread.len() == 2 && s.thread[1].text == "In the thread" && !s.thread[1].locked
    });
    alice.matrix.send(MatrixCmd::Send {
        room: room.clone(),
        text: "Second answer".into(),
        thread: Some(root.clone()),
    });
    bob.wait("second answer arrives in the open thread", |s| {
        s.thread.len() == 3 && s.thread[2].text == "Second answer" && !s.thread[2].mine
    });
    bob.wait("the count follows", |s| {
        s.messages.iter().any(|m| m.id == root && m.replies == 2)
    });
    alice.matrix.send(MatrixCmd::CloseThread);
    bob.matrix.send(MatrixCmd::CloseThread);

    // A file goes there and comes back unchanged.
    let file = alice_dir.path().join("note.txt");
    std::fs::write(&file, b"file over matrix").unwrap();
    alice.matrix.send(MatrixCmd::SendFile {
        room: room.clone(),
        path: file,
        thread: None,
    });
    bob.wait("file arrives", |s| {
        s.messages
            .iter()
            .any(|m| m.file.as_deref() == Some("note.txt"))
    });
    let event = bob
        .messages
        .iter()
        .find(|m| m.file.is_some())
        .unwrap()
        .id
        .clone();
    let target = bob_dir.path().join("saved.txt");
    bob.notices.clear();
    bob.matrix.send(MatrixCmd::SaveFile {
        room: room.clone(),
        event,
        path: target.clone(),
    });
    bob.wait("file saved", |s| !s.notices.is_empty());
    assert_eq!(std::fs::read(&target).unwrap(), b"file over matrix");

    // The login survives a restart of the app.
    drop(bob);
    let mut bob = Side::new(bob_dir.path());
    bob.wait("restored", |s| {
        !s.user.is_empty() && s.rooms.iter().any(|r| r.id == room)
    });
    bob.matrix.send(MatrixCmd::OpenRoom(room.clone()));
    bob.wait("old messages readable", |s| {
        s.messages
            .iter()
            .any(|m| m.text == "Hello Bob" && !m.locked)
    });

    // Leaving and signing out.
    bob.matrix.send(MatrixCmd::Leave(room.clone()));
    bob.wait("left", |s| !s.rooms.iter().any(|r| r.id == room));
    bob.matrix.send(MatrixCmd::Logout);
    bob.wait("signed out", |s| s.logged_out);
    alice.matrix.send(MatrixCmd::Logout);
    alice.wait("signed out", |s| s.logged_out);
}

/// Two devices of one account compare emojis: both show the same seven, and
/// after both said yes the check is done on both.
#[test]
fn two_devices_compare_emojis() {
    let Some((server, users)) = setup() else {
        return;
    };
    let _guard = ONE_AT_A_TIME.lock().unwrap_or_else(|e| e.into_inner());
    let old_dir = tempfile::tempdir().unwrap();
    let new_dir = tempfile::tempdir().unwrap();
    let mut old = Side::new(old_dir.path());
    let mut new = Side::new(new_dir.path());
    let (name, secret) = &users[0];
    for side in [&mut old, &mut new] {
        side.matrix.send(MatrixCmd::Login {
            server: server.clone(),
            user: name.clone(),
            password: secret.clone(),
        });
        side.wait("login", |s| !s.user.is_empty());
        // The first sync tells whether the device is confirmed.
        side.wait("first sync", |s| s.verified.is_some());
    }

    // Saying no ends a check for both.
    new.matrix.send(MatrixCmd::VerifyStart { user: None });
    old.wait("first request arrives", |s| {
        s.verify
            .as_ref()
            .is_some_and(|v| v.step == VerifyStep::Incoming)
    });
    let refused = old.verify.clone().unwrap();
    old.matrix.send(MatrixCmd::VerifyCancel {
        user: refused.user.clone(),
        flow: refused.flow.clone(),
    });
    for side in [&mut old, &mut new] {
        side.wait("refusal shows on both", |s| {
            s.verify
                .as_ref()
                .is_some_and(|v| matches!(v.step, VerifyStep::Cancelled(_)))
        });
        side.verify = None;
    }

    new.matrix.send(MatrixCmd::VerifyStart { user: None });
    new.wait("request is out", |s| {
        s.verify
            .as_ref()
            .is_some_and(|v| v.own && v.step == VerifyStep::Waiting)
    });
    old.wait("request arrives on the other device", |s| {
        s.verify
            .as_ref()
            .is_some_and(|v| v.own && v.step == VerifyStep::Incoming)
    });
    let request = old.verify.clone().unwrap();
    assert_eq!(request.user, old.user);
    old.matrix.send(MatrixCmd::VerifyAccept {
        user: request.user.clone(),
        flow: request.flow.clone(),
    });

    let emojis = |side: &Side| match side.verify.as_ref().map(|v| &v.step) {
        Some(VerifyStep::Emojis(list)) => Some(list.clone()),
        _ => None,
    };
    old.wait("emojis on the old device", |s| emojis(s).is_some());
    new.wait("emojis on the new device", |s| emojis(s).is_some());
    let shown = emojis(&old).unwrap();
    assert_eq!(shown.len(), 7);
    assert_eq!(
        Some(shown.clone()),
        emojis(&new),
        "both devices show the same emojis"
    );
    assert!(shown
        .iter()
        .all(|(symbol, name)| !symbol.is_empty() && !name.is_empty()));

    for side in [&mut old, &mut new] {
        let check = side.verify.clone().unwrap();
        side.matrix.send(MatrixCmd::VerifyConfirm {
            user: check.user,
            flow: check.flow,
            same: true,
        });
    }
    old.wait("done on the old device", |s| {
        s.verify
            .as_ref()
            .is_some_and(|v| v.step == VerifyStep::Done)
    });
    new.wait("done on the new device", |s| {
        s.verify
            .as_ref()
            .is_some_and(|v| v.step == VerifyStep::Done)
    });

    for side in [&mut old, &mut new] {
        side.matrix.send(MatrixCmd::Logout);
        side.wait("signed out", |s| s.logged_out);
    }
}
