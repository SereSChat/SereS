//! Calls in the worker: asks the server who is calling, passes signed
//! offers and answers between the server and the call engine, and tells the
//! window what to show. The rules are those of the website (calls.ts).

use std::{
    collections::{HashMap, HashSet},
    sync::{mpsc, Arc},
    time::{Duration, Instant},
};

use super::{Event, Worker};
use crate::{
    calls::{Engine, EngineEvent, IceServer, PeerState, Shared, VideoKind},
    crypto,
    i18n::{t, tf},
    models::CallInfo,
    platform,
};

pub struct ActiveCall {
    pub call: CallInfo,
    engine: Engine,
    events: mpsc::Receiver<EngineEvent>,
    ice: Vec<IceServer>,
    ice_at: Instant,
    /// Members a connection exists (or is being made) for.
    peers: HashSet<String>,
    states: HashMap<String, PeerState>,
    remote_video: HashMap<String, VideoKind>,
    failures: HashMap<String, u32>,
    lost_since: HashMap<String, Instant>,
    video: Option<VideoKind>,
    warned: HashSet<String>,
}

/// What the window shows of the call this app is in.
#[derive(Clone)]
pub struct CallView {
    pub call: CallInfo,
    pub states: HashMap<String, PeerState>,
    pub remote_video: HashMap<String, VideoKind>,
    pub muted: bool,
    pub video: Option<VideoKind>,
    pub shared: Arc<Shared>,
}

#[derive(Default)]
pub struct CallState {
    pub calls: Vec<CallInfo>,
    last_signal: i64,
    last_poll: Option<Instant>,
    pub active: Option<ActiveCall>,
    /// Incoming calls already announced with a notification.
    announced: HashSet<String>,
}

impl Worker {
    fn my_id(&self) -> String {
        self.client.me().map(|m| m.id.clone()).unwrap_or_default()
    }

    /// Called every round: polls the server and handles what the engine reports.
    pub(super) fn calls_step(&mut self) {
        if !self.ready {
            return;
        }
        self.engine_events();
        let my_id = self.my_id();
        let ringing = self
            .calls
            .calls
            .iter()
            .any(|c| c.state_of(&my_id) == Some("ringing"));
        let connecting = self.calls.active.as_ref().is_some_and(|a| {
            a.peers
                .iter()
                .any(|p| a.states.get(p) != Some(&PeerState::Connected))
        });
        let every = if connecting {
            400
        } else if self.calls.active.is_some() || ringing {
            1000
        } else {
            3000
        };
        if self
            .calls
            .last_poll
            .is_some_and(|l| l.elapsed() < Duration::from_millis(every))
        {
            return;
        }
        self.calls.last_poll = Some(Instant::now());
        let Ok((calls, signals)) = self.client.calls_poll(self.calls.last_signal) else {
            return;
        };
        let changed = calls != self.calls.calls;
        self.calls.calls = calls;
        self.calls_update(changed);
        for signal in signals {
            self.calls.last_signal = self.calls.last_signal.max(signal.id);
            self.call_signal(signal);
        }
        self.call_upkeep();
    }

    fn calls_update(&mut self, changed: bool) {
        let my_id = self.my_id();
        let mut ended = false;
        if let Some(active) = &mut self.calls.active {
            match self.calls.calls.iter().find(|c| c.id == active.call.id) {
                Some(call) if call.state_of(&my_id) == Some("joined") => active.call = call.clone(),
                _ => ended = true,
            }
        }
        if ended {
            self.calls.active = None;
            self.emit(Event::Toast(t("call.ended")));
        } else if self.calls.active.is_some() {
            self.sync_peers();
        }
        // A new incoming call: tell the user even when the window is hidden.
        for call in &self.calls.calls {
            if call.state_of(&my_id) == Some("ringing")
                && self.calls.announced.insert(call.id.clone())
            {
                let caller = call
                    .participants
                    .iter()
                    .find(|p| p.id == call.started_by)
                    .map(|p| p.name().to_string())
                    .unwrap_or_default();
                let text = if call.chat_type == "group" {
                    tf(
                        "call.incomingGroup",
                        &[("name", &caller), ("group", &call.chat_name)],
                    )
                } else {
                    tf("call.incoming", &[("name", &caller)])
                };
                if self.settings.notifications {
                    platform::notify("SereS", &text, &call.chat_id, None);
                }
            }
        }
        if changed || ended {
            self.publish_calls();
        }
    }

    pub(super) fn publish_calls(&mut self) {
        let my_id = self.my_id();
        let incoming: Vec<CallInfo> = self
            .calls
            .calls
            .iter()
            .filter(|c| c.state_of(&my_id) == Some("ringing"))
            .filter(|c| self.calls.active.as_ref().is_none_or(|a| a.call.id != c.id))
            .cloned()
            .collect();
        let active = self.calls.active.as_ref().map(|a| CallView {
            call: a.call.clone(),
            states: a.states.clone(),
            remote_video: a.remote_video.clone(),
            muted: a.engine.muted(),
            video: a.video,
            shared: a.engine.shared.clone(),
        });
        // Calls running in my chats that I could join.
        let joinable: Vec<CallInfo> = self
            .calls
            .calls
            .iter()
            .filter(|c| !matches!(c.state_of(&my_id), Some("joined") | Some("ringing")))
            .cloned()
            .collect();
        self.emit(Event::Calls {
            incoming,
            joinable,
            active: active.map(Box::new),
        });
    }

    /// Everyone is connected with everyone; the one with the smaller id offers.
    fn sync_peers(&mut self) {
        let my_id = self.my_id();
        let Some(active) = &mut self.calls.active else {
            return;
        };
        let joined: HashSet<String> = active.call.joined().map(|p| p.id.clone()).collect();
        let gone: Vec<String> = active
            .peers
            .iter()
            .filter(|p| !joined.contains(*p))
            .cloned()
            .collect();
        for peer in gone {
            active.engine.close_peer(&peer);
            active.peers.remove(&peer);
            active.states.remove(&peer);
            active.remote_video.remove(&peer);
            active.lost_since.remove(&peer);
        }
        for peer in joined {
            if peer != my_id
                && !active.peers.contains(&peer)
                && my_id < peer
                && active.failures.get(&peer).copied().unwrap_or(0) < 3
            {
                active.peers.insert(peer.clone());
                active.states.insert(peer.clone(), PeerState::Connecting);
                active.engine.offer(&peer, active.ice.clone());
            }
        }
    }

    fn call_signal(&mut self, signal: crate::models::CallSignal) {
        let my_id = self.my_id();
        let Some(active) = &self.calls.active else {
            return;
        };
        if signal.call_id != active.call.id || signal.from == my_id {
            return;
        }
        if active.call.state_of(&signal.from) != Some("joined") {
            return;
        }
        let valid_role = (signal.kind == "offer" && signal.from < my_id)
            || (signal.kind == "answer" && my_id < signal.from);
        if !valid_role {
            return;
        }
        let chat_id = active.call.chat_id.clone();
        let Some(key) = self.client.call_sign_key(&chat_id, &signal.from) else {
            if let Some(active) = &mut self.calls.active {
                if active.warned.insert(signal.from.clone()) {
                    self.emit(Event::Toast(t("msg.keyChanged")));
                }
            }
            return;
        };
        if !crypto::verify_call(
            &key,
            &signal.call_id,
            &signal.from,
            &my_id,
            &signal.kind,
            &signal.data.sdp,
            &signal.data.sig,
        ) {
            crate::log::warn("call: ignored a signal with a wrong signature");
            return;
        }
        let Some(active) = &mut self.calls.active else {
            return;
        };
        if signal.kind == "offer" {
            active.peers.insert(signal.from.clone());
            active
                .states
                .insert(signal.from.clone(), PeerState::Connecting);
            active
                .engine
                .remote_offer(&signal.from, signal.data.sdp, active.ice.clone());
        } else if active.peers.contains(&signal.from) {
            active.engine.remote_answer(&signal.from, signal.data.sdp);
        }
    }

    fn engine_events(&mut self) {
        let mut changed = false;
        loop {
            let Some(active) = &mut self.calls.active else {
                return;
            };
            let Ok(event) = active.events.try_recv() else {
                break;
            };
            match event {
                EngineEvent::Local { peer, kind, sdp } => {
                    let call_id = active.call.id.clone();
                    if let Err(e) = self.client.call_signal(&call_id, &peer, kind, &sdp) {
                        crate::log::warn(&format!("call: could not send the {kind}: {e}"));
                    }
                }
                EngineEvent::State { peer, state } => {
                    if !active.peers.contains(&peer) {
                        continue;
                    }
                    match state {
                        PeerState::Connected => {
                            active.lost_since.remove(&peer);
                        }
                        PeerState::Lost => {
                            active
                                .lost_since
                                .entry(peer.clone())
                                .or_insert_with(Instant::now);
                        }
                        PeerState::Failed => {
                            // Closed; the side that offers starts again with the next check.
                            *active.failures.entry(peer.clone()).or_default() += 1;
                            active.engine.close_peer(&peer);
                            active.peers.remove(&peer);
                            active.remote_video.remove(&peer);
                            active.lost_since.remove(&peer);
                        }
                        PeerState::Connecting => {}
                    }
                    active.states.insert(peer, state);
                    changed = true;
                }
                EngineEvent::RemoteVideo { peer, video } => {
                    match video {
                        Some(kind) => active.remote_video.insert(peer, kind),
                        None => active.remote_video.remove(&peer),
                    };
                    changed = true;
                }
                EngineEvent::VideoStopped(message) => {
                    active.video = None;
                    active.engine.set_video(None);
                    changed = true;
                    self.emit(Event::Toast(message));
                }
                EngineEvent::Error(message) => self.emit(Event::Toast(message)),
            }
        }
        if changed {
            self.publish_calls();
        }
    }

    /// Renews the relay login in long calls and reconnects what dropped.
    fn call_upkeep(&mut self) {
        let Some(active) = &mut self.calls.active else {
            return;
        };
        if active.ice_at.elapsed() > Duration::from_secs(30 * 60) {
            active.ice_at = Instant::now();
            if let Ok(ice) = self.client.call_ice() {
                if let Some(active) = &mut self.calls.active {
                    active.ice = ice;
                }
            }
        }
        let my_id = self.my_id();
        let Some(active) = &mut self.calls.active else {
            return;
        };
        // A connection that stays lost for a while is made again by the side that offers.
        let lost: Vec<String> = active
            .lost_since
            .iter()
            .filter(|(peer, since)| my_id < **peer && since.elapsed() > Duration::from_secs(6))
            .map(|(peer, _)| peer.clone())
            .collect();
        for peer in lost {
            active.lost_since.remove(&peer);
            active.engine.close_peer(&peer);
            active.peers.remove(&peer);
        }
        self.sync_peers();
    }

    fn enter_call(
        &mut self,
        call: CallInfo,
        engine: Option<(Engine, mpsc::Receiver<EngineEvent>)>,
    ) {
        let ice = self.client.call_ice().unwrap_or_default();
        let (engine, events) = match engine {
            Some(pair) => pair,
            None => match self.new_engine() {
                Ok(pair) => pair,
                Err(e) => {
                    self.client.call_leave(&call.id);
                    self.emit(Event::Toast(e));
                    return;
                }
            },
        };
        self.calls.calls.retain(|c| c.id != call.id);
        self.calls.calls.push(call.clone());
        self.calls.active = Some(ActiveCall {
            call,
            engine,
            events,
            ice,
            ice_at: Instant::now(),
            peers: HashSet::new(),
            states: HashMap::new(),
            remote_video: HashMap::new(),
            failures: HashMap::new(),
            lost_since: HashMap::new(),
            video: None,
            warned: HashSet::new(),
        });
        self.calls.last_poll = None;
        self.sync_peers();
        self.publish_calls();
    }

    /// Opens the microphone and speakers (before the server is told, like the website).
    fn new_engine(&self) -> Result<(Engine, mpsc::Receiver<EngineEvent>), String> {
        let (tx, rx) = mpsc::channel();
        let repaint = self.repaint_handle.clone();
        let engine = Engine::start(tx, Arc::new(move || repaint()))?;
        Ok((engine, rx))
    }

    fn take_engine(&mut self) -> Result<(Engine, mpsc::Receiver<EngineEvent>), String> {
        // Moving to another call keeps nothing of the old one.
        if let Some(old) = self.calls.active.take() {
            self.client.call_leave(&old.call.id);
        }
        self.new_engine()
    }

    pub(super) fn call_start(&mut self, chat_id: &str) {
        if self
            .calls
            .active
            .as_ref()
            .is_some_and(|a| a.call.chat_id == chat_id)
        {
            return;
        }
        let engine = match self.take_engine() {
            Ok(engine) => engine,
            Err(e) => return self.emit(Event::Toast(e)),
        };
        match self.client.call_start(chat_id) {
            Ok(call) => self.enter_call(call, Some(engine)),
            Err(e) => self.emit(Event::Toast(e.message)),
        }
    }

    pub(super) fn call_answer(&mut self, call_id: &str) {
        let engine = match self.take_engine() {
            Ok(engine) => engine,
            Err(e) => return self.emit(Event::Toast(e)),
        };
        match self.client.call_answer(call_id) {
            Ok(call) => {
                let chat_id = call.chat_id.clone();
                self.enter_call(call, Some(engine));
                self.emit(Event::OpenChat(chat_id));
            }
            Err(e) => self.emit(Event::Toast(e.message)),
        }
    }

    pub(super) fn call_decline(&mut self, call_id: &str) {
        self.client.call_decline(call_id);
        self.calls.calls.retain(|c| c.id != call_id);
        self.publish_calls();
    }

    pub(super) fn call_hang_up(&mut self) {
        if let Some(active) = self.calls.active.take() {
            let id = active.call.id.clone();
            drop(active);
            self.client.call_leave(&id);
            self.calls.calls.retain(|c| c.id != id);
            self.calls.last_poll = None;
            self.publish_calls();
        }
    }

    pub(super) fn call_mute(&mut self, muted: bool) {
        if let Some(active) = &self.calls.active {
            active.engine.set_muted(muted);
        }
        self.publish_calls();
    }

    pub(super) fn call_video(&mut self, video: Option<VideoKind>) {
        if let Some(active) = &mut self.calls.active {
            active.video = video;
            active.engine.set_video(video);
        }
        self.publish_calls();
    }

    pub(super) fn call_add(&mut self, usernames: Vec<String>) {
        let Some(active) = self.calls.active.take() else {
            return;
        };
        match self.client.call_add(&active.call.id, &usernames) {
            Ok((chat_id, call)) => {
                // The same microphone goes on in the new call.
                let ActiveCall {
                    engine,
                    events,
                    peers,
                    ..
                } = active;
                for peer in peers {
                    engine.close_peer(&peer);
                }
                self.enter_call(call, Some((engine, events)));
                self.refresh_chats();
                self.emit(Event::OpenChat(chat_id));
            }
            Err(e) => {
                self.calls.active = Some(active);
                self.emit(Event::Toast(e.message));
            }
        }
    }

    /// Logging out or closing: leave the call.
    pub(super) fn calls_reset(&mut self) {
        if let Some(active) = self.calls.active.take() {
            self.client.call_leave(&active.call.id);
        }
        self.calls = CallState::default();
    }
}
