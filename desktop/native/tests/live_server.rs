//! Against a real SereS server (the Rust backend), only when
//! `SERES_TEST_SERVER` is set, e.g.:
//!
//! ```text
//! SERES_DATA_DIR=$(mktemp -d) SERES_PUBLIC_DIR=src/public PORT=5055 \
//!   SERES_DISABLE_RATE_LIMIT=1 src/backend-rs/target/release/seres-backend &
//! SERES_TEST_SERVER=<address of that server, port 5055> cargo test --test live_server
//! ```
//!
//! Two accounts register, become friends and write each other; a second
//! device logs in with the password and waits for the main device; a third
//! device is linked by its code; a restart restores the session. The native
//! app replaces the old app (its main device): it takes over its login.

use std::time::{Duration, Instant};

use serde_json::json;
use seres_native::{
    api::Api,
    client::{ApprovalState, Client, LinkState, LinkVerification, LoginStep, ShownKind},
    models::Content,
    storage::Storage,
};

fn server() -> Option<String> {
    std::env::var("SERES_TEST_SERVER")
        .ok()
        .filter(|s| !s.is_empty())
}

fn new_client(server: &str) -> (Client, tempfile::TempDir) {
    let dir = tempfile::tempdir().unwrap();
    let client = Client::new(Api::new(server), Storage::at(dir.path().to_path_buf()));
    (client, dir)
}

fn text_of(client: &mut Client, chat_id: &str) -> Vec<String> {
    let page = client.messages(chat_id, "limit=50").unwrap();
    page.messages
        .iter()
        .map(|m| {
            let shown = client.show(chat_id, m);
            assert_ne!(shown.kind, ShownKind::Error, "{}", shown.text);
            shown.text
        })
        .collect()
}

fn send_text(client: &mut Client, chat_id: &str, text: &str) {
    let content = Content {
        text: Some(text.into()),
        ..Default::default()
    };
    client.send(chat_id, &content, &[], None).unwrap();
}

#[test]
fn two_accounts_devices_and_linking() {
    let Some(server) = server() else {
        eprintln!("SERES_TEST_SERVER not set, skipped");
        return;
    };
    let suffix = format!("{}", std::process::id() % 100_000);
    let (alice_name, bob_name) = (format!("alice{suffix}"), format!("bob{suffix}"));
    let password_owned = format!("pw-{}", uuid::Uuid::new_v4());
    let password = password_owned.as_str();

    let (mut alice, alice_dir) = new_client(&server);
    // The test server sends no e-mail, so no confirmation code is needed.
    assert_eq!(
        alice.request_email_code(&alice_name, &format!("{alice_name}@example.com")),
        Ok(false)
    );
    let codes = alice
        .register(
            &alice_name,
            &format!("{alice_name}@example.com"),
            password,
            None,
        )
        .unwrap();
    assert_eq!(codes.len(), 10, "backup codes saved with the account");
    let (mut bob, _bob_dir) = new_client(&server);
    bob.register(
        &bob_name,
        &format!("{bob_name}@example.com"),
        password,
        None,
    )
    .unwrap();

    alice
        .api
        .post("/api/friends/request", &json!({ "username": bob_name }))
        .unwrap();
    bob.api
        .post("/api/friends/accept", &json!({ "username": alice_name }))
        .unwrap();
    assert!(alice
        .friends()
        .unwrap()
        .iter()
        .any(|f| f.username == bob_name));

    let chat = alice.open_dm(&bob_name).unwrap();
    assert!(!chat.is_empty());
    send_text(&mut alice, &chat, "Hallo von Windows ✓ 😀");
    let chats = bob.chats().unwrap();
    let row = chats.iter().find(|c| c.id == chat).expect("chat at bob");
    let shown = bob.show(&chat, row.last_message.as_ref().unwrap());
    assert_eq!(shown.text, "Hallo von Windows ✓ 😀");
    send_text(&mut bob, &chat, "Antwort");
    assert_eq!(
        text_of(&mut alice, &chat),
        vec!["Hallo von Windows ✓ 😀", "Antwort"]
    );

    // A file round trip.
    let file = alice.upload_file(&chat, "a.txt", b"file contents").unwrap();
    let content = Content {
        file: Some(file.clone()),
        ..Default::default()
    };
    alice
        .send(&chat, &content, std::slice::from_ref(&file.id), None)
        .unwrap();
    assert_eq!(bob.download_file(&chat, &file).unwrap(), b"file contents");

    // Second device with the password: waits for the main device (alice).
    let (mut laptop, _laptop_dir) = new_client(&server);
    match laptop.login(&alice_name, password).unwrap() {
        LoginStep::WaitForMain => {}
        other => panic!("expected to wait for the main device, got {other:?}"),
    }
    assert!(matches!(
        laptop.approval_status(),
        ApprovalState::Waiting { .. }
    ));
    let (devices, is_main) = alice.devices().unwrap();
    assert!(is_main);
    let waiting = devices
        .iter()
        .find(|d| !d.approved)
        .expect("waiting device");
    alice.approve_device(&waiting.id, true).unwrap();
    assert!(matches!(laptop.approval_status(), ApprovalState::Approved));
    laptop.finish_approved_login().unwrap();
    assert_eq!(
        text_of(&mut laptop, &chat)[..2],
        ["Hallo von Windows ✓ 😀", "Antwort"]
    );

    // Third device linked by its manual code (Commit-then-Reveal SAS, sealed v3).
    let (mut phone, _phone_dir) = new_client(&server);
    let mut link = phone.link_start().unwrap();
    assert!(
        link.check.is_none(),
        "no precomputable check code before challenge"
    );
    let mut request = alice.find_link(&link.code).unwrap();
    assert!(
        matches!(request.verification, LinkVerification::SasPending { .. }),
        "manual code starts in SasPending"
    );
    assert!(
        alice.approve_link(&request).is_err(),
        "cannot approve before SAS reveal"
    );
    let phone_sas = match phone.link_status(&mut link).unwrap() {
        LinkState::Challenged(code) => code,
        _ => panic!("expected Challenged state after alice sent challenge"),
    };
    assert!(
        alice.poll_link_challenge(&mut request).unwrap(),
        "challenge should be revealed after phone called link_status"
    );
    let alice_sas = match &request.verification {
        LinkVerification::SasReady { check, .. } => check.clone(),
        other => panic!("expected SasReady, got {other:?}"),
    };
    assert_eq!(
        alice_sas, phone_sas,
        "both devices compute the same 12-digit Joint SAS"
    );
    alice.approve_link(&request).unwrap();
    let started = Instant::now();
    loop {
        match phone.link_status(&mut link).unwrap() {
            LinkState::Done => break,
            LinkState::Waiting if started.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(300))
            }
            _ => panic!("linking failed"),
        }
    }
    assert_eq!(phone.me().unwrap().username, alice_name);
    assert_eq!(text_of(&mut phone, &chat)[1], "Antwort");

    // Fourth device linked via Forward URL #k= (sealed v2).
    let (mut tablet, _tablet_dir) = new_client(&server);
    let qr_link = tablet.link_start().unwrap();
    let url_without_k = qr_link.url.split('#').next().unwrap().to_string();
    assert!(
        alice.find_link(&url_without_k).is_err(),
        "token link missing #k= must be rejected"
    );
    let tampered_k = seres_native::crypto::new_link_nonce();
    let url_tampered_k = format!("{url_without_k}#k={tampered_k}");
    assert!(
        alice.find_link(&url_tampered_k).is_err(),
        "token link with tampered #k= must be rejected and denied"
    );
    let mut qr_link = tablet.link_start().unwrap();
    let qr_request = alice.find_link(&qr_link.url).unwrap();
    assert!(matches!(
        qr_request.verification,
        LinkVerification::QrVerified
    ));
    alice.approve_link(&qr_request).unwrap();
    let started = Instant::now();
    loop {
        match tablet.link_status(&mut qr_link).unwrap() {
            LinkState::Done => break,
            LinkState::Waiting if started.elapsed() < Duration::from_secs(10) => {
                std::thread::sleep(Duration::from_millis(300))
            }
            _ => panic!("QR linking failed"),
        }
    }
    assert_eq!(tablet.me().unwrap().username, alice_name);
    assert_eq!(text_of(&mut tablet, &chat)[1], "Antwort");

    // Restart: the stored session opens again without a password.
    let mut restarted = Client::new(
        Api::new(&server),
        Storage::at(alice_dir.path().to_path_buf()),
    );
    assert!(restarted.restore().unwrap());
    assert_eq!(restarted.me().unwrap().username, alice_name);

    // Logging out removes the stored session.
    phone.logout().unwrap();
    assert!(phone.me().is_none());
}

#[test]
fn replacing_the_old_app_takes_over_its_main_device_role() {
    let Some(server) = server() else {
        eprintln!("SERES_TEST_SERVER not set, skipped");
        return;
    };
    let name = format!("carol{}", std::process::id() % 100_000);
    let password_owned = format!("pw-{}", uuid::Uuid::new_v4());
    let password = password_owned.as_str();

    // The "old app": the only device, so the main device.
    let (mut old, _old_dir) = new_client(&server);
    old.register(&name, &format!("{name}@example.com"), password, None)
        .unwrap();
    let (_, old_is_main) = old.devices().unwrap();
    assert!(old_is_main);
    let old_token = old.api.cookies().get("sessioncookie").cloned().unwrap();

    // Without the old login a new device would wait for the old app.
    let (mut new, _new_dir) = new_client(&server);
    new.set_old_app_session(Some(old_token));
    match new.login(&name, password).unwrap() {
        LoginStep::Done => {}
        _ => panic!("the old app should have allowed the login"),
    }
    assert!(new.identity().is_some());
    let (devices, new_is_main) = new.devices().unwrap();
    assert!(new_is_main, "main device role handed over");
    assert_eq!(devices.len(), 1, "old app logged out: {devices:?}");
    let (status, _) = old.api.try_get("/api/me").unwrap();
    assert_eq!(status, 401);
}

#[test]
fn forgotten_password_is_reset_with_a_backup_code() {
    let Some(server) = server() else {
        eprintln!("SERES_TEST_SERVER not set, skipped");
        return;
    };
    let name = format!("dora{}", std::process::id() % 100_000);
    let old_owned = format!("pw-{}", uuid::Uuid::new_v4());
    let new_owned = format!("pw-{}", uuid::Uuid::new_v4());

    let (mut first, _first_dir) = new_client(&server);
    let codes = first
        .register(&name, &format!("{name}@example.com"), &old_owned, None)
        .unwrap();
    let fingerprint = first.identity().unwrap().fingerprint();

    // A wrong code is refused, a real one sets the new password and signs in.
    let (mut second, _second_dir) = new_client(&server);
    assert!(second
        .reset_with_code(&name, "AAAA-BBBB-CCCC-DDDD", &new_owned)
        .is_err());
    let step = second
        .reset_with_code(&name, &codes[0], &new_owned)
        .unwrap();
    assert!(matches!(step, LoginStep::Done), "signed in after the reset");
    assert_eq!(
        second.identity().unwrap().fingerprint(),
        fingerprint,
        "the keys stay the same"
    );

    // The code is used up, the old password is gone, the new one works.
    let (mut third, _third_dir) = new_client(&server);
    assert!(third.reset_with_code(&name, &codes[0], &old_owned).is_err());
    assert!(third.login(&name, &old_owned).is_err());
    assert!(third.login(&name, &new_owned).is_ok());
}
