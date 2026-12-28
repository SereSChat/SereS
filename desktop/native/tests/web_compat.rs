//! The fixture was written by the web client's crypto.ts (the same file the iOS
//! app tests against). Everything the web client wrote must open here.

use serde_json::Value;
use seres_native::crypto::*;

fn fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/web-crypto.json")).unwrap()
}

fn s<'a>(v: &'a Value, path: &[&str]) -> &'a str {
    let mut cur = v;
    for p in path {
        cur = &cur[*p];
    }
    cur.as_str().unwrap_or_else(|| panic!("missing {path:?}"))
}

fn unlock(f: &Value, name: &str) -> Identity {
    let a = &f["accounts"][name];
    let keys = derive_account_keys_unchecked(
        s(a, &["password"]),
        s(a, &["salt"]),
        a["iterations"].as_u64().unwrap() as u32,
    )
    .unwrap();
    assert_eq!(keys.auth_hash, s(a, &["auth_hash"]), "auth hash of {name}");
    unlock_identity(
        s(a, &["id"]),
        s(a, &["enc_private"]),
        &*keys.wrap_key,
        s(a, &["pub_ecdh"]),
        s(a, &["pub_sign"]),
    )
    .unwrap()
}

fn public(f: &Value, name: &str) -> PublicKeys {
    let a = &f["accounts"][name];
    PublicKeys {
        id: s(a, &["id"]).into(),
        pub_ecdh: s(a, &["pub_ecdh"]).into(),
        pub_sign: s(a, &["pub_sign"]).into(),
        ..Default::default()
    }
}

fn envelope(f: &Value) -> Envelope {
    serde_json::from_value(f["message"]["envelope"].clone()).unwrap()
}

#[test]
fn password_gives_the_same_auth_hash_and_unlocks_web_keys() {
    let f = fixture();
    for name in ["alice", "bob", "carol"] {
        unlock(&f, name);
    }
}

#[test]
fn reads_a_message_the_browser_wrote() {
    let f = fixture();
    let bob = unlock(&f, "bob");
    let plain = decrypt_message(
        &bob,
        s(&f, &["message", "chat_id"]),
        s(&f, &["message", "id"]),
        &public(&f, "alice"),
        &envelope(&f),
        &[],
    )
    .unwrap();
    let content: Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(content, f["message"]["content"]);
}

#[test]
fn rejects_a_message_with_a_wrong_sender() {
    let f = fixture();
    let bob = unlock(&f, "bob");
    assert!(decrypt_message(
        &bob,
        s(&f, &["message", "chat_id"]),
        s(&f, &["message", "id"]),
        &public(&f, "carol"),
        &envelope(&f),
        &[],
    )
    .is_err());
}

#[test]
fn reads_a_message_key_shared_after_a_reset() {
    let f = fixture();
    let carol = unlock(&f, "carol");
    let share: SharedKey = serde_json::from_value(f["message"]["share"].clone()).unwrap();
    let plain = decrypt_message(
        &carol,
        s(&f, &["message", "chat_id"]),
        s(&f, &["message", "id"]),
        &public(&f, "alice"),
        &envelope(&f),
        &[share],
    )
    .unwrap();
    let content: Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(content, f["message"]["content"]);
}

#[test]
fn shares_a_key_only_with_members_of_the_message() {
    let f = fixture();
    let alice = unlock(&f, "alice");
    let carol = public(&f, "carol");
    let chat = s(&f, &["message", "chat_id"]);
    let id = s(&f, &["message", "id"]);
    assert!(share_message_key(
        &alice,
        chat,
        id,
        &public(&f, "alice"),
        &envelope(&f),
        &carol.id,
        &carol.pub_ecdh,
        &[]
    )
    .is_err());
    // For bob (who is in the envelope) with carol's keys, as after bob's reset.
    let wrapped = share_message_key(
        &alice,
        chat,
        id,
        &public(&f, "alice"),
        &envelope(&f),
        "user-bob",
        &carol.pub_ecdh,
        &[],
    )
    .unwrap();
    let a = &f["accounts"]["carol"];
    let keys = derive_account_keys_unchecked(
        s(a, &["password"]),
        s(a, &["salt"]),
        a["iterations"].as_u64().unwrap() as u32,
    )
    .unwrap();
    let bob_after_reset = unlock_identity(
        "user-bob",
        s(a, &["enc_private"]),
        &*keys.wrap_key,
        s(a, &["pub_ecdh"]),
        s(a, &["pub_sign"]),
    )
    .unwrap();
    let forged = SharedKey {
        iv: wrapped.iv.clone(),
        k: to_b64(b"0123456789abcdef0123456789abcdef"),
        from_pub: alice.pub_ecdh.clone(),
        kem: None,
    };
    let good = SharedKey {
        iv: wrapped.iv,
        k: wrapped.k,
        from_pub: alice.pub_ecdh.clone(),
        kem: None,
    };
    let plain = decrypt_message(
        &bob_after_reset,
        chat,
        id,
        &public(&f, "alice"),
        &envelope(&f),
        &[forged, good],
    )
    .unwrap();
    let content: Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(content, f["message"]["content"]);
}

#[test]
fn opens_keys_the_browser_sealed_for_a_new_device() {
    let f = fixture();
    let link = &f["link"];
    let device = LinkKeyPair::from_pkcs8(&from_b64(s(link, &["device_pkcs8"])).unwrap()).unwrap();
    assert_eq!(device.public, s(link, &["device_pub"]));

    let alice = public(&f, "alice");
    let device_nonce = s(link, &["device_nonce"]);
    let main_nonce = s(link, &["main_nonce"]);
    let offer_token = s(link, &["offer_token"]);
    let offer_key = s(link, &["offer_key"]);
    let sas_binding = s(link, &["sas_binding"]);

    assert_eq!(link_pub_hash(&device.public), s(link, &["pub_hash"]));
    assert_eq!(
        link_sas_commit(&device.public, device_nonce),
        s(link, &["sas_commit"])
    );
    assert_eq!(
        link_sas_code(&device.public, device_nonce, &alice.pub_sign, main_nonce),
        s(link, &["sas_code"])
    );
    assert_eq!(
        link_sas_binding(&alice.pub_sign, main_nonce, device_nonce),
        sas_binding
    );
    assert_eq!(
        link_offer_claim_mac(offer_key, offer_token, &device.public).unwrap(),
        s(link, &["offer_claim_mac"])
    );
    assert_eq!(
        link_offer_binding(offer_key, offer_token, &device.public).unwrap(),
        s(link, &["offer_binding"])
    );

    // Unsigned v1 payload must be rejected.
    let sealed_v1: SealedIdentity = serde_json::from_value(link["sealed"].clone()).unwrap();
    assert!(open_sealed_identity(
        &alice.id,
        &device,
        &sealed_v1,
        &alice.pub_ecdh,
        &alice.pub_sign,
        None,
    )
    .is_err());

    // Format 2 opens without binding, rejects wrong account, and rejects required binding.
    let sealed_v2: SealedIdentity = serde_json::from_value(link["sealed_v2"].clone()).unwrap();
    let identity = open_sealed_identity(
        &alice.id,
        &device,
        &sealed_v2,
        &alice.pub_ecdh,
        &alice.pub_sign,
        None,
    )
    .unwrap();
    assert_eq!(identity.pub_ecdh, alice.pub_ecdh);
    assert!(open_sealed_identity(
        "user-bob",
        &device,
        &sealed_v2,
        &alice.pub_ecdh,
        &alice.pub_sign,
        None,
    )
    .is_err());
    assert!(open_sealed_identity(
        &alice.id,
        &device,
        &sealed_v2,
        &alice.pub_ecdh,
        &alice.pub_sign,
        Some(sas_binding),
    )
    .is_err());

    // Browser-sealed format 3 opens with exact binding, rejects missing/wrong binding.
    let sealed_v3: SealedIdentity = serde_json::from_value(link["sealed_v3"].clone()).unwrap();
    let identity_v3 = open_sealed_identity(
        &alice.id,
        &device,
        &sealed_v3,
        &alice.pub_ecdh,
        &alice.pub_sign,
        Some(sas_binding),
    )
    .unwrap();
    assert_eq!(identity_v3.pub_ecdh, alice.pub_ecdh);
    assert!(open_sealed_identity(
        &alice.id,
        &device,
        &sealed_v3,
        &alice.pub_ecdh,
        &alice.pub_sign,
        None,
    )
    .is_err());
    assert!(open_sealed_identity(
        &alice.id,
        &device,
        &sealed_v3,
        &alice.pub_ecdh,
        &alice.pub_sign,
        Some(s(link, &["offer_binding"])),
    )
    .is_err());
}

#[test]
fn decrypts_a_file_and_checks_call_signatures_and_fingerprints() {
    let f = fixture();
    let plain = decrypt_file(
        &from_b64(s(&f, &["file", "data"])).unwrap(),
        s(&f, &["file", "key"]),
        s(&f, &["file", "iv"]),
    )
    .unwrap();
    assert_eq!(plain, from_b64(s(&f, &["file", "plain"])).unwrap());

    let c = &f["call"];
    let alice = public(&f, "alice");
    assert!(verify_call(
        &alice.pub_sign,
        s(c, &["call_id"]),
        s(c, &["from_id"]),
        s(c, &["to_id"]),
        s(c, &["kind"]),
        s(c, &["sdp"]),
        s(c, &["sig"])
    ));
    assert!(!verify_call(
        &alice.pub_sign,
        s(c, &["call_id"]),
        s(c, &["from_id"]),
        s(c, &["to_id"]),
        "answer",
        s(c, &["sdp"]),
        s(c, &["sig"])
    ));

    let bob = public(&f, "bob");
    let fa = fingerprint(&alice.pub_ecdh, &alice.pub_sign);
    let fb = fingerprint(&bob.pub_ecdh, &bob.pub_sign);
    assert_eq!(fa, s(&f, &["fingerprints", "alice"]));
    assert_eq!(fb, s(&f, &["fingerprints", "bob"]));
    assert_eq!(safety_number(&fa, &fb), s(&f, &["fingerprints", "safety"]));
}

#[test]
fn messages_written_here_open_with_web_keys() {
    let f = fixture();
    let alice = unlock(&f, "alice");
    let bob = unlock(&f, "bob");
    let members = [public(&f, "alice"), public(&f, "bob")];
    let env = encrypt_message(
        &bob,
        "chat-x",
        "msg-x",
        br#"{"text":"from windows"}"#,
        &members,
    )
    .unwrap();
    let plain = decrypt_message(&alice, "chat-x", "msg-x", &members[1], &env, &[]).unwrap();
    assert_eq!(&plain[..], br#"{"text":"from windows"}"#);
}

// ------------------------------------------------------------ post-quantum

fn pq_fixture() -> Value {
    serde_json::from_str(include_str!("fixtures/web-pq.json")).unwrap()
}

fn pq_public(f: &Value, name: &str) -> PublicKeys {
    let a = &f["accounts"][name];
    PublicKeys {
        id: s(a, &["id"]).into(),
        pub_ecdh: s(a, &["pub_ecdh"]).into(),
        pub_sign: s(a, &["pub_sign"]).into(),
        pub_kem: Some(s(a, &["pub_kem"]).into()),
        kem_sig: Some(s(a, &["kem_sig"]).into()),
    }
}

#[test]
fn web_post_quantum_messages_and_shares_open_here() {
    let f = pq_fixture();
    let bob = unlock(&f, "bob");
    // The ML-KEM seed came inside enc_private and gives the same public key.
    assert_eq!(
        bob.kem().unwrap().public,
        s(&f, &["accounts", "bob", "pub_kem"])
    );
    let envelope: Envelope = serde_json::from_value(f["message"]["envelope"].clone()).unwrap();
    assert!(is_post_quantum(&envelope, "u-bob"));
    let chat = s(&f, &["message", "chat"]);
    let id = s(&f, &["message", "id"]);
    let alice_keys = pq_public(&f, "alice");
    let plain = decrypt_message(&bob, chat, id, &alice_keys, &envelope, &[]).unwrap();
    let content: Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(content, f["message"]["content"]);
    // The hybrid key share made by the web client opens too.
    let share: SharedKey = serde_json::from_value(f["message"]["share"].clone()).unwrap();
    assert!(share.kem.is_some());
    let mut without_envelope_key = envelope.clone();
    without_envelope_key.kem.remove("u-bob");
    // Envelope entry now looks classic and fails; the share must carry it.
    assert!(decrypt_message(&bob, chat, id, &alice_keys, &without_envelope_key, &[]).is_err());
    let plain =
        decrypt_message(&bob, chat, id, &alice_keys, &without_envelope_key, &[share]).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&plain).unwrap(),
        f["message"]["content"]
    );
}

#[test]
fn post_quantum_messages_from_here_use_the_web_key_and_signature() {
    let f = pq_fixture();
    let alice = unlock(&f, "alice");
    let bob = unlock(&f, "bob");
    let members = [pq_public(&f, "alice"), pq_public(&f, "bob")];
    let envelope = encrypt_message(&alice, "c", "m", b"{\"text\":\"hi\"}", &members).unwrap();
    // The web client's signature over the ML-KEM key checks out here.
    assert!(is_post_quantum(&envelope, "u-bob"));
    assert!(is_post_quantum(&envelope, "u-alice"));
    let plain = decrypt_message(&bob, "c", "m", &members[0], &envelope, &[]).unwrap();
    assert_eq!(&plain[..], b"{\"text\":\"hi\"}");
}
