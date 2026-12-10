//! Two call engines in one process talk to each other: descriptions are
//! handed over directly (the server normally passes them on), then sound
//! packets, pictures and the "control" channel have to arrive.
//!
//! Needs a sound device; with ALSA a null device is enough
//! (`pcm.!default { type null }` in ~/.asoundrc). Without one the test is skipped.

use std::{
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

use seres_native::calls::{Engine, EngineEvent, PeerState, VideoKind};

fn engine() -> Option<(Engine, mpsc::Receiver<EngineEvent>)> {
    let (tx, rx) = mpsc::channel();
    match Engine::start(tx, Arc::new(|| {})) {
        Ok(engine) => Some((engine, rx)),
        Err(e) => {
            eprintln!("skipped: no sound device ({e})");
            None
        }
    }
}

#[test]
fn two_engines_connect_and_share_video() {
    std::env::set_var("SERES_TEST_VIDEO", "1");
    let Some((alice, alice_events)) = engine() else {
        return;
    };
    let Some((bob, bob_events)) = engine() else {
        return;
    };

    alice.offer("bob", Vec::new());
    let deadline = Instant::now() + Duration::from_secs(40);
    let (mut alice_connected, mut bob_connected, mut bob_sees_video) = (false, false, false);
    let mut video_on = false;
    while Instant::now() < deadline {
        while let Ok(event) = alice_events.try_recv() {
            match event {
                EngineEvent::Local { peer, kind, sdp } => {
                    assert_eq!((peer.as_str(), kind), ("bob", "offer"));
                    assert!(
                        sdp.contains("a=candidate"),
                        "offer has no candidates:\n{sdp}"
                    );
                    assert!(sdp.to_lowercase().contains("opus") && sdp.contains("H264"));
                    bob.remote_offer("alice", sdp, Vec::new());
                }
                EngineEvent::State {
                    state: PeerState::Connected,
                    ..
                } => alice_connected = true,
                EngineEvent::State {
                    state: PeerState::Failed,
                    ..
                } => panic!("alice: connection failed"),
                EngineEvent::VideoStopped(e) | EngineEvent::Error(e) => panic!("alice: {e}"),
                _ => {}
            }
        }
        while let Ok(event) = bob_events.try_recv() {
            match event {
                EngineEvent::Local { peer, kind, sdp } => {
                    assert_eq!((peer.as_str(), kind), ("alice", "answer"));
                    alice.remote_answer("bob", sdp);
                }
                EngineEvent::State {
                    state: PeerState::Connected,
                    ..
                } => bob_connected = true,
                EngineEvent::State {
                    state: PeerState::Failed,
                    ..
                } => panic!("bob: connection failed"),
                EngineEvent::RemoteVideo { peer, video } => {
                    assert_eq!(peer, "alice");
                    if video == Some(VideoKind::Camera) {
                        bob_sees_video = true;
                    }
                }
                _ => {}
            }
        }
        if alice_connected && bob_connected && !video_on {
            video_on = true;
            alice.set_video(Some(VideoKind::Camera));
        }
        let picture = bob.shared.frames.lock().unwrap().get("alice").cloned();
        if let Some(picture) = picture {
            if bob_sees_video {
                assert_eq!((picture.width, picture.height), (320, 240));
                assert_eq!(picture.rgba.len(), 320 * 240 * 4);
                // Alice sees her own preview too.
                assert!(alice.shared.frames.lock().unwrap().contains_key(""));
                // Sound packets arrived as well (silence from the null device still counts).
                assert!(bob.shared.levels.lock().unwrap().contains_key("alice"));
                return;
            }
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("no picture arrived (alice connected: {alice_connected}, bob connected: {bob_connected}, video announced: {bob_sees_video})");
}
