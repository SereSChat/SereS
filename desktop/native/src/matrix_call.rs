//! Matrix calls between two people (the "legacy" 1:1 calls every Matrix app
//! knows): `m.call.invite`, `answer`, `candidates`, `hangup` and friends,
//! carried by the same engine as SereS calls.

use std::{
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

use serde_json::{json, Value};

use crate::{
    calls::{Candidate, Engine, EngineEvent, IceServer, PeerState, Shared, VideoKind},
    i18n::t,
    matrix::{MatrixCmd, MatrixEvent},
};

/// The engine knows the other side under this name.
pub const PEER: &str = "peer";
/// How long a call rings.
const RING: Duration = Duration::from_secs(60);
const METADATA: &str = "org.matrix.msc3077.sdp_stream_metadata";
/// The stream our sound and picture are sent in (see `calls.rs`).
const STREAM: &str = "seres";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Asking the server for relays and opening the microphone.
    Preparing,
    /// The other side is ringing.
    Calling,
    /// Someone calls me.
    Ringing,
    Connecting,
    Connected,
}

pub struct Call {
    pub room: String,
    pub call_id: String,
    pub incoming: bool,
    pub phase: Phase,
    /// The other side asked for (or shows) a picture.
    pub with_video: bool,
    /// What I show.
    pub video: Option<VideoKind>,
    pub muted: bool,
    /// The other side turned its picture off (None: it did not say).
    pub remote_video_off: Option<bool>,
    pub since: Instant,
    pub connected_at: Option<Instant>,
    their_party: Option<String>,
    offer: Option<String>,
    waiting: Vec<Candidate>,
    answered: bool,
    engine: Option<Engine>,
    events: Option<mpsc::Receiver<EngineEvent>>,
}

impl Call {
    /// Pictures and loudness, once the call runs.
    pub fn shared(&self) -> Option<Arc<Shared>> {
        self.engine.as_ref().map(|e| e.shared.clone())
    }
}

pub struct MatrixCalls {
    device: String,
    wake: Arc<dyn Fn() + Send + Sync>,
    pub call: Option<Call>,
    /// Things to tell the person ("the call ended").
    pub notices: Vec<String>,
}

fn new_id() -> String {
    use rand_core::RngCore;
    let mut bytes = [0u8; 12];
    rand_core::OsRng.fill_bytes(&mut bytes);
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn offers_video(sdp: &str) -> bool {
    sdp.lines()
        .any(|line| line.starts_with("m=video") && !line.starts_with("m=video 0 "))
}

/// The other side's "my picture is off", if it said so.
fn remote_video_off(content: &Value) -> Option<bool> {
    let streams = content
        .get(METADATA)
        .or_else(|| content.get("sdp_stream_metadata"))?;
    streams
        .as_object()?
        .values()
        .find(|s| s["purpose"].as_str().unwrap_or("m.usermedia") == "m.usermedia")
        .and_then(|s| s["video_muted"].as_bool())
}

impl MatrixCalls {
    pub fn new(wake: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            device: String::new(),
            wake,
            call: None,
            notices: Vec::new(),
        }
    }

    fn metadata(call: &Call) -> Value {
        json!({ STREAM: {
            "purpose": "m.usermedia",
            "audio_muted": call.muted,
            "video_muted": call.video.is_none(),
        }})
    }

    fn event(&self, call: &Call, kind: &str, mut content: Value) -> MatrixCmd {
        content["call_id"] = json!(call.call_id);
        content["party_id"] = json!(self.device);
        content["version"] = json!("1");
        MatrixCmd::CallSend {
            room: call.room.clone(),
            kind: kind.to_string(),
            content,
        }
    }

    /// Calls the other person of this room.
    pub fn start(&mut self, room: &str, video: bool) -> Vec<MatrixCmd> {
        if self.call.is_some() {
            self.notices.push(t("native.matrixCallBusy"));
            return Vec::new();
        }
        self.call = Some(Call {
            room: room.to_string(),
            call_id: new_id(),
            incoming: false,
            phase: Phase::Preparing,
            with_video: video,
            video: None,
            muted: false,
            remote_video_off: None,
            since: Instant::now(),
            connected_at: None,
            their_party: None,
            offer: None,
            waiting: Vec::new(),
            answered: false,
            engine: None,
            events: None,
        });
        vec![MatrixCmd::CallPrepare {
            room: room.to_string(),
        }]
    }

    /// Takes the call that is ringing.
    pub fn accept(&mut self) -> Vec<MatrixCmd> {
        match &mut self.call {
            Some(call) if call.phase == Phase::Ringing => {
                call.phase = Phase::Preparing;
                vec![MatrixCmd::CallPrepare {
                    room: call.room.clone(),
                }]
            }
            _ => Vec::new(),
        }
    }

    /// Ends the call: declines one that rings, hangs up otherwise.
    pub fn hang_up(&mut self) -> Vec<MatrixCmd> {
        let Some(call) = self.call.take() else {
            return Vec::new();
        };
        let ringing = call.incoming && !call.answered;
        let command = if ringing {
            self.event(&call, "m.call.reject", json!({}))
        } else {
            self.event(&call, "m.call.hangup", json!({ "reason": "user_hangup" }))
        };
        vec![command]
    }

    pub fn set_muted(&mut self, muted: bool) -> Vec<MatrixCmd> {
        let Some(call) = &mut self.call else {
            return Vec::new();
        };
        call.muted = muted;
        if let Some(engine) = &call.engine {
            engine.set_muted(muted);
        }
        self.metadata_changed()
    }

    pub fn set_video(&mut self, video: Option<VideoKind>) -> Vec<MatrixCmd> {
        let Some(call) = &mut self.call else {
            return Vec::new();
        };
        call.video = video;
        if let Some(engine) = &call.engine {
            engine.set_video(video);
        }
        self.metadata_changed()
    }

    fn metadata_changed(&self) -> Vec<MatrixCmd> {
        match &self.call {
            Some(call) if call.answered || !call.incoming => vec![self.event(
                call,
                "org.matrix.call.sdp_stream_metadata_changed",
                json!({ METADATA: Self::metadata(call) }),
            )],
            _ => Vec::new(),
        }
    }

    fn end(&mut self, notice: String) {
        self.call = None;
        if !notice.is_empty() {
            self.notices.push(notice);
        }
    }

    /// Feed every Matrix event through here.
    pub fn on_event(&mut self, event: &MatrixEvent) -> Vec<MatrixCmd> {
        match event {
            MatrixEvent::Ready { device, .. } => {
                self.device = device.clone();
                Vec::new()
            }
            MatrixEvent::LoggedOut(_) => {
                self.call = None;
                Vec::new()
            }
            MatrixEvent::CallReady { room, ice, members } => {
                self.ready(room, ice.clone(), *members)
            }
            MatrixEvent::Call {
                room,
                mine,
                kind,
                content,
                ..
            } => {
                if *mine {
                    self.own_event(room, kind, content)
                } else {
                    self.their_event(room, kind, content)
                }
            }
            _ => Vec::new(),
        }
    }

    fn ready(&mut self, room: &str, ice: Vec<IceServer>, members: u64) -> Vec<MatrixCmd> {
        let Some(call) = &mut self.call else {
            return Vec::new();
        };
        if call.room != room || call.phase != Phase::Preparing || call.engine.is_some() {
            return Vec::new();
        }
        if !call.incoming && members != 2 {
            self.end(t("native.matrixCallDirect"));
            return Vec::new();
        }
        let (events_tx, events) = mpsc::channel();
        let engine = match Engine::start(events_tx, self.wake.clone()) {
            Ok(engine) => engine,
            Err(e) => {
                let out = self.hang_up();
                self.notices.push(e);
                return out;
            }
        };
        engine.set_muted(call.muted);
        match call.offer.take() {
            Some(sdp) => {
                engine.remote_offer(PEER, sdp, ice);
                engine.remote_candidates(PEER, std::mem::take(&mut call.waiting));
                call.phase = Phase::Connecting;
            }
            None => {
                if call.with_video {
                    call.video = Some(VideoKind::Camera);
                    engine.set_video(call.video);
                }
                engine.offer(PEER, ice);
            }
        }
        call.engine = Some(engine);
        call.events = Some(events);
        Vec::new()
    }

    fn their_event(&mut self, room: &str, kind: &str, content: &Value) -> Vec<MatrixCmd> {
        let call_id = content["call_id"].as_str().unwrap_or_default();
        let party = content["party_id"].as_str().map(str::to_string);
        if kind == "m.call.invite" {
            return self.invited(room, call_id, party, content);
        }
        let Some(call) = &mut self.call else {
            return Vec::new();
        };
        if call.room != room || call.call_id != call_id {
            return Vec::new();
        }
        // Once one of their devices answered, the others no longer count.
        if call.their_party.is_some() && party.is_some() && call.their_party != party {
            return Vec::new();
        }
        match kind {
            "m.call.answer" if !call.incoming && call.phase == Phase::Calling => {
                let Some(sdp) = content["answer"]["sdp"].as_str() else {
                    return Vec::new();
                };
                call.their_party = party.clone();
                call.remote_video_off = remote_video_off(content);
                call.phase = Phase::Connecting;
                if let Some(engine) = &call.engine {
                    engine.remote_answer(PEER, sdp.to_string());
                    engine.remote_candidates(PEER, std::mem::take(&mut call.waiting));
                }
                let chosen = json!({ "selected_party_id": party });
                let call = self.call.as_ref().expect("checked above");
                vec![self.event(call, "m.call.select_answer", chosen)]
            }
            "m.call.candidates" => {
                let list: Vec<Candidate> = content["candidates"]
                    .as_array()
                    .map(|items| {
                        items
                            .iter()
                            .filter_map(|c| serde_json::from_value(c.clone()).ok())
                            .collect()
                    })
                    .unwrap_or_default();
                match &call.engine {
                    Some(engine) if call.incoming || call.their_party.is_some() => {
                        engine.remote_candidates(PEER, list)
                    }
                    _ => call.waiting.extend(list),
                }
                Vec::new()
            }
            "m.call.negotiate" => {
                let description = &content["description"];
                if let Some(off) = remote_video_off(content) {
                    call.remote_video_off = Some(off);
                }
                if let (Some("offer"), Some(sdp), Some(engine)) = (
                    description["type"].as_str(),
                    description["sdp"].as_str(),
                    &call.engine,
                ) {
                    engine.renegotiate(PEER, sdp.to_string());
                }
                Vec::new()
            }
            "org.matrix.call.sdp_stream_metadata_changed"
            | "m.call.sdp_stream_metadata_changed" => {
                call.remote_video_off = remote_video_off(content);
                Vec::new()
            }
            "m.call.hangup" | "m.call.reject" => {
                let notice = match (kind, call.phase) {
                    ("m.call.reject", _) => t("native.matrixCallDeclined"),
                    (_, Phase::Ringing) => t("native.matrixCallMissed"),
                    _ => t("call.ended"),
                };
                self.end(notice);
                Vec::new()
            }
            _ => Vec::new(),
        }
    }

    fn invited(
        &mut self,
        room: &str,
        call_id: &str,
        party: Option<String>,
        content: &Value,
    ) -> Vec<MatrixCmd> {
        let Some(sdp) = content["offer"]["sdp"].as_str() else {
            return Vec::new();
        };
        if call_id.is_empty() {
            return Vec::new();
        }
        let call = Call {
            room: room.to_string(),
            call_id: call_id.to_string(),
            incoming: true,
            phase: Phase::Ringing,
            with_video: offers_video(sdp) && remote_video_off(content) != Some(true),
            video: None,
            muted: false,
            remote_video_off: remote_video_off(content),
            since: Instant::now(),
            connected_at: None,
            their_party: party,
            offer: Some(sdp.to_string()),
            waiting: Vec::new(),
            answered: false,
            engine: None,
            events: None,
        };
        if self.call.is_some() {
            // Busy: the second caller is told right away.
            return vec![self.event(&call, "m.call.reject", json!({}))];
        }
        self.call = Some(call);
        Vec::new()
    }

    /// Events of my own account: another device of mine took or declined the call.
    fn own_event(&mut self, room: &str, kind: &str, content: &Value) -> Vec<MatrixCmd> {
        let other_device = content["party_id"].as_str() != Some(self.device.as_str());
        if let Some(call) = &self.call {
            let same =
                call.room == room && content["call_id"].as_str() == Some(call.call_id.as_str());
            if same
                && other_device
                && call.incoming
                && !call.answered
                && matches!(kind, "m.call.answer" | "m.call.reject")
            {
                self.end(t("native.matrixCallElsewhere"));
            }
        }
        Vec::new()
    }

    /// Call this regularly: it carries what the engine has to say.
    pub fn tick(&mut self) -> Vec<MatrixCmd> {
        let mut out = Vec::new();
        let Some(call) = &mut self.call else {
            return out;
        };
        if matches!(call.phase, Phase::Calling | Phase::Ringing) && call.since.elapsed() > RING {
            let incoming = call.incoming;
            if !incoming {
                out.extend(self.hang_up());
            }
            self.end(if incoming {
                t("native.matrixCallMissed")
            } else {
                t("native.matrixCallNoAnswer")
            });
            return out;
        }
        let events: Vec<EngineEvent> = call
            .events
            .as_ref()
            .map(|events| events.try_iter().collect())
            .unwrap_or_default();
        for event in events {
            let Some(call) = &mut self.call else {
                break;
            };
            match event {
                EngineEvent::Local {
                    kind: "offer", sdp, ..
                } => {
                    call.phase = Phase::Calling;
                    call.since = Instant::now();
                    let content = json!({
                        "lifetime": RING.as_millis() as u64,
                        "offer": { "type": "offer", "sdp": sdp },
                        METADATA: Self::metadata(call),
                    });
                    let call = self.call.as_ref().expect("checked above");
                    out.push(self.event(call, "m.call.invite", content));
                }
                EngineEvent::Local { sdp, .. } => {
                    let first = !call.answered;
                    call.answered = true;
                    let metadata = Self::metadata(call);
                    let call = self.call.as_ref().expect("checked above");
                    out.push(if first {
                        self.event(
                            call,
                            "m.call.answer",
                            json!({ "answer": { "type": "answer", "sdp": sdp }, METADATA: metadata }),
                        )
                    } else {
                        self.event(
                            call,
                            "m.call.negotiate",
                            json!({ "description": { "type": "answer", "sdp": sdp }, METADATA: metadata }),
                        )
                    });
                }
                EngineEvent::State { state, .. } => match state {
                    PeerState::Connected => {
                        call.phase = Phase::Connected;
                        call.connected_at.get_or_insert_with(Instant::now);
                    }
                    PeerState::Failed => {
                        out.extend(self.hang_up());
                        self.notices.push(t("native.matrixCallFailed"));
                    }
                    _ => {}
                },
                EngineEvent::RemoteVideo { video, .. } => {
                    // Only another SereS app says this; Matrix apps use the metadata.
                    call.remote_video_off = Some(video.is_none());
                }
                EngineEvent::VideoStopped(reason) => {
                    call.video = None;
                    self.notices.push(reason);
                    out.extend(self.metadata_changed());
                }
                EngineEvent::Error(reason) => self.notices.push(reason),
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn calls() -> MatrixCalls {
        let mut calls = MatrixCalls::new(Arc::new(|| {}));
        calls.on_event(&MatrixEvent::Ready {
            user: "@me:example.org".into(),
            device: "MYDEVICE".into(),
        });
        calls
    }

    fn their(kind: &str, content: Value) -> MatrixEvent {
        MatrixEvent::Call {
            room: "!room:example.org".into(),
            sender: "@them:example.org".into(),
            mine: false,
            kind: kind.into(),
            content,
        }
    }

    fn invite(call_id: &str, sdp: &str) -> MatrixEvent {
        their(
            "m.call.invite",
            json!({ "call_id": call_id, "party_id": "THEIRS", "version": "1", "lifetime": 60000,
                "offer": { "type": "offer", "sdp": sdp } }),
        )
    }

    #[test]
    fn an_invitation_rings_and_can_be_declined() {
        let mut calls = calls();
        assert!(calls
            .on_event(&invite("c1", "v=0\r\nm=audio 9 UDP/TLS/RTP/SAVPF 111\r\n"))
            .is_empty());
        let call = calls.call.as_ref().unwrap();
        assert_eq!(call.phase, Phase::Ringing);
        assert!(!call.with_video);
        let out = calls.hang_up();
        let [MatrixCmd::CallSend { kind, content, .. }] = out.as_slice() else {
            panic!("one event expected");
        };
        assert_eq!(kind, "m.call.reject");
        assert_eq!(content["call_id"], "c1");
        assert_eq!(content["party_id"], "MYDEVICE");
        assert_eq!(content["version"], "1");
        assert!(calls.call.is_none());
    }

    #[test]
    fn a_second_caller_is_told_that_i_am_busy() {
        let mut calls = calls();
        calls.on_event(&invite("c1", "v=0\r\nm=audio 9 x\r\nm=video 9 x\r\n"));
        assert!(calls.call.as_ref().unwrap().with_video);
        let out = calls.on_event(&invite("c2", "v=0\r\nm=audio 9 x\r\n"));
        let [MatrixCmd::CallSend { kind, content, .. }] = out.as_slice() else {
            panic!("one event expected");
        };
        assert_eq!(kind, "m.call.reject");
        assert_eq!(content["call_id"], "c2");
        assert_eq!(calls.call.as_ref().unwrap().call_id, "c1");
    }

    #[test]
    fn the_caller_hanging_up_stops_the_ringing() {
        let mut calls = calls();
        calls.on_event(&invite("c1", "v=0\r\nm=audio 9 x\r\n"));
        // A hang-up of another call changes nothing.
        calls.on_event(&their(
            "m.call.hangup",
            json!({ "call_id": "other", "party_id": "THEIRS" }),
        ));
        assert!(calls.call.is_some());
        calls.on_event(&their(
            "m.call.hangup",
            json!({ "call_id": "c1", "party_id": "THEIRS" }),
        ));
        assert!(calls.call.is_none());
        assert_eq!(calls.notices.len(), 1);
    }

    #[test]
    fn answering_on_another_device_stops_the_ringing_here() {
        let mut calls = calls();
        calls.on_event(&invite("c1", "v=0\r\nm=audio 9 x\r\n"));
        let mine = |device: &str| MatrixEvent::Call {
            room: "!room:example.org".into(),
            sender: "@me:example.org".into(),
            mine: true,
            kind: "m.call.answer".into(),
            content: json!({ "call_id": "c1", "party_id": device }),
        };
        calls.on_event(&mine("MYDEVICE"));
        assert!(
            calls.call.is_some(),
            "my own answer is not another device's"
        );
        calls.on_event(&mine("PHONE"));
        assert!(calls.call.is_none());
    }

    #[test]
    fn the_picture_state_of_the_other_side_is_read() {
        let off = json!({ METADATA: { "s": { "purpose": "m.usermedia", "video_muted": true } } });
        assert_eq!(remote_video_off(&off), Some(true));
        assert_eq!(remote_video_off(&json!({})), None);
        assert!(offers_video("m=audio 9 x\r\nm=video 9 x"));
        assert!(!offers_video("m=audio 9 x\r\nm=video 0 x"));
    }
}
