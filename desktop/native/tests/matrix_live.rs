//! Two accounts chat over a real Matrix homeserver. Runs only when
//! `SERES_TEST_MATRIX` (address) and `SERES_TEST_MATRIX_USERS`
//! ("name:password,name:password") are set, e.g. with a local Synapse.

use std::time::{Duration, Instant};

use seres_native::{
    matrix::{Matrix, MatrixCmd, MatrixEvent, MatrixMessage, MatrixRoom},
    storage::Storage,
};

struct Side {
    matrix: Matrix,
    user: String,
    rooms: Vec<MatrixRoom>,
    messages: Vec<MatrixMessage>,
    notices: Vec<String>,
    opened: Option<String>,
    logged_out: bool,
}

impl Side {
    fn new(dir: &std::path::Path) -> Self {
        Self {
            matrix: Matrix::start(Storage::at(dir.to_path_buf()), || {}),
            user: String::new(),
            rooms: Vec::new(),
            messages: Vec::new(),
            notices: Vec::new(),
            opened: None,
            logged_out: false,
        }
    }

    fn pump(&mut self) {
        while let Ok(event) = self.matrix.events.try_recv() {
            match event {
                MatrixEvent::Ready { user } => {
                    self.user = user;
                    self.logged_out = false;
                }
                MatrixEvent::Rooms(rooms) => self.rooms = rooms,
                MatrixEvent::Messages { messages, .. } => self.messages = messages,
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

#[test]
fn two_accounts_chat_encrypted() {
    let (Ok(server), Ok(users)) = (
        std::env::var("SERES_TEST_MATRIX"),
        std::env::var("SERES_TEST_MATRIX_USERS"),
    ) else {
        eprintln!("skipped: SERES_TEST_MATRIX / SERES_TEST_MATRIX_USERS not set");
        return;
    };
    let users: Vec<(String, String)> = users
        .split(',')
        .filter_map(|pair| pair.split_once(':'))
        .map(|(name, secret)| (name.to_string(), secret.to_string()))
        .collect();
    assert_eq!(users.len(), 2, "two accounts are needed");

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
    });
    bob.wait("message arrives decrypted", |s| {
        s.messages
            .iter()
            .any(|m| m.text == "Hello Bob" && !m.mine && !m.locked)
    });
    bob.matrix.send(MatrixCmd::Send {
        room: room.clone(),
        text: "Hello Alice".into(),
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

    // A file goes there and comes back unchanged.
    let file = alice_dir.path().join("note.txt");
    std::fs::write(&file, b"file over matrix").unwrap();
    alice.matrix.send(MatrixCmd::SendFile {
        room: room.clone(),
        path: file,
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
