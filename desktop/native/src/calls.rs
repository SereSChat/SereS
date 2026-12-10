//! Calls: sound, camera and screen sharing over WebRTC, compatible with the
//! website (`src/frontend/calls.ts`).
//!
//! Everyone in a call is connected with everyone. The descriptions (SDP)
//! carry all connection candidates (no trickling); the worker signs them and
//! passes them through the server. Sound is Opus, pictures are H.264. One
//! data channel ("control", id 0) tells the other side whether a camera or a
//! screen is shown.

use std::{
    collections::{HashMap, VecDeque},
    sync::{
        atomic::{AtomicBool, Ordering},
        mpsc, Arc, Mutex,
    },
    time::{Duration, Instant},
};

use bytes::Bytes;
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use rtc::{
    interceptor::Registry,
    media::{io::sample_builder::SampleBuilder, Sample},
    media_stream::MediaStreamTrack,
    peer_connection::{
        configuration::{
            interceptor_registry::register_default_interceptors,
            media_engine::{MediaEngine, MIME_TYPE_H264, MIME_TYPE_OPUS},
            RTCConfigurationBuilder,
        },
        sdp::RTCSessionDescription,
        transport::RTCIceServer,
    },
    rtp::codec::h264::H264Packet,
    rtp_transceiver::rtp_sender::{
        RTCRtpCodec, RTCRtpCodecParameters, RTCRtpCodingParameters, RTCRtpEncodingParameters,
        RtpCodecKind,
    },
};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use webrtc::{
    data_channel::{DataChannel, DataChannelEvent, RTCDataChannelInit},
    media_stream::{
        track_local::{static_sample::TrackLocalStaticSample, TrackLocal},
        track_remote::{TrackRemote, TrackRemoteEvent},
        Track,
    },
    peer_connection::{
        PeerConnection, PeerConnectionBuilder, PeerConnectionEventHandler, RTCIceGatheringState,
        RTCPeerConnectionState,
    },
    rtp_transceiver::RtpSender,
};

use crate::audio::{self, OpusDecoder, OpusEncoder};

/// How long to wait for connection candidates before a description is sent.
const ICE_WAIT: Duration = Duration::from_millis(3000);
const AUDIO_RATE: u32 = 48_000;

#[derive(Clone, Debug, Default)]
pub struct IceServer {
    pub urls: Vec<String>,
    pub username: String,
    pub credential: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VideoKind {
    Camera,
    Screen,
}

impl VideoKind {
    pub fn name(self) -> &'static str {
        match self {
            VideoKind::Camera => "camera",
            VideoKind::Screen => "screen",
        }
    }

    fn parse(value: &serde_json::Value) -> Option<Self> {
        match value.as_str() {
            Some("camera") => Some(VideoKind::Camera),
            Some("screen") => Some(VideoKind::Screen),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerState {
    Connecting,
    Connected,
    Lost,
    Failed,
}

/// What the engine tells the worker.
#[derive(Debug)]
pub enum EngineEvent {
    /// A description to sign and send to this member ("offer" or "answer").
    Local {
        peer: String,
        kind: &'static str,
        sdp: String,
    },
    State {
        peer: String,
        state: PeerState,
    },
    /// The member shows a camera or a screen (or stopped).
    RemoteVideo {
        peer: String,
        video: Option<VideoKind>,
    },
    /// My own camera or screen stopped (for example the camera was unplugged).
    VideoStopped(String),
    Error(String),
}

/// A picture (RGBA) with a number that changes with every new picture.
#[derive(Clone, Default)]
pub struct Frame {
    pub width: usize,
    pub height: usize,
    pub rgba: Arc<Vec<u8>>,
    pub serial: u64,
}

/// What the window reads directly: pictures and how loud everyone is.
#[derive(Default)]
pub struct Shared {
    /// Latest picture per member id; my own preview is under "".
    pub frames: Mutex<HashMap<String, Frame>>,
    /// Loudness (0 to 1) per member id; mine is under "".
    pub levels: Mutex<HashMap<String, f32>>,
    pub muted: AtomicBool,
}

enum Command {
    Offer {
        peer: String,
        ice: Vec<IceServer>,
    },
    RemoteOffer {
        peer: String,
        sdp: String,
        ice: Vec<IceServer>,
    },
    RemoteAnswer {
        peer: String,
        sdp: String,
    },
    /// Addresses the member can be reached at, sent after the description.
    Candidates {
        peer: String,
        candidates: Vec<Candidate>,
    },
    /// The member changed what it sends: answer on the running connection.
    Renegotiate {
        peer: String,
        sdp: String,
    },
    ClosePeer(String),
    SetVideo(Option<VideoKind>),
    Stop,
}

/// An ICE candidate as it is sent in signalling.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct Candidate {
    pub candidate: String,
    #[serde(rename = "sdpMid", default)]
    pub mid: Option<String>,
    #[serde(rename = "sdpMLineIndex", default)]
    pub index: Option<u16>,
}

/// One running call. Dropping it ends everything.
pub struct Engine {
    commands: UnboundedSender<Command>,
    pub shared: Arc<Shared>,
}

impl Engine {
    /// Starts the engine: opens the microphone and the speakers.
    pub fn start(
        events: mpsc::Sender<EngineEvent>,
        wake: Arc<dyn Fn() + Send + Sync>,
    ) -> Result<Self, String> {
        let shared = Arc::new(Shared::default());
        let (commands, receiver) = unbounded_channel();
        let (ready_tx, ready_rx) = mpsc::channel();
        let for_thread = shared.clone();
        std::thread::Builder::new()
            .name("seres-call".into())
            .spawn(move || {
                let runtime = match tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(2)
                    .enable_all()
                    .build()
                {
                    Ok(runtime) => runtime,
                    Err(e) => {
                        let _ = ready_tx.send(Err(e.to_string()));
                        return;
                    }
                };
                runtime.block_on(run(receiver, events, wake, for_thread, ready_tx));
            })
            .map_err(|e| e.to_string())?;
        ready_rx
            .recv_timeout(Duration::from_secs(10))
            .map_err(|_| crate::i18n::t("call.noMicrophone"))??;
        Ok(Self { commands, shared })
    }

    /// Connect to a member (this side offers).
    pub fn offer(&self, peer: &str, ice: Vec<IceServer>) {
        let _ = self.commands.send(Command::Offer {
            peer: peer.into(),
            ice,
        });
    }

    /// A member's offer arrived (already verified): answer it.
    pub fn remote_offer(&self, peer: &str, sdp: String, ice: Vec<IceServer>) {
        let _ = self.commands.send(Command::RemoteOffer {
            peer: peer.into(),
            sdp,
            ice,
        });
    }

    pub fn remote_answer(&self, peer: &str, sdp: String) {
        let _ = self.commands.send(Command::RemoteAnswer {
            peer: peer.into(),
            sdp,
        });
    }

    /// Addresses of a member that arrive after its description (Matrix).
    pub fn remote_candidates(&self, peer: &str, candidates: Vec<Candidate>) {
        let _ = self.commands.send(Command::Candidates {
            peer: peer.into(),
            candidates,
        });
    }

    /// A new offer on a connection that already runs (Matrix).
    pub fn renegotiate(&self, peer: &str, sdp: String) {
        let _ = self.commands.send(Command::Renegotiate {
            peer: peer.into(),
            sdp,
        });
    }

    pub fn close_peer(&self, peer: &str) {
        let _ = self.commands.send(Command::ClosePeer(peer.into()));
    }

    pub fn set_muted(&self, muted: bool) {
        self.shared.muted.store(muted, Ordering::Relaxed);
    }

    pub fn muted(&self) -> bool {
        self.shared.muted.load(Ordering::Relaxed)
    }

    /// Show my camera or screen to everyone (None turns it off).
    pub fn set_video(&self, video: Option<VideoKind>) {
        let _ = self.commands.send(Command::SetVideo(video));
    }
}

impl Drop for Engine {
    fn drop(&mut self) {
        let _ = self.commands.send(Command::Stop);
    }
}

// ------------------------------------------------------------------ engine

struct Peer {
    pc: Arc<dyn PeerConnection>,
    audio: Arc<TrackLocalStaticSample>,
    video: Arc<TrackLocalStaticSample>,
    audio_sender: Arc<dyn RtpSender>,
    video_sender: Arc<dyn RtpSender>,
    channel: Arc<dyn DataChannel>,
    offerer: bool,
    gathered: Arc<tokio::sync::Notify>,
}

type Peers = Arc<tokio::sync::Mutex<HashMap<String, Arc<Peer>>>>;

struct Context {
    peers: Peers,
    events: mpsc::Sender<EngineEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
    shared: Arc<Shared>,
    /// Sound of the others, waiting to be played (48 kHz mono per member).
    playback: Arc<Mutex<HashMap<String, PlayBuffer>>>,
    video: Mutex<Option<VideoKind>>,
    /// Takes the echo of the speakers out of the microphone.
    cleaner: Mutex<crate::echo::Cleaner>,
    /// Addresses that arrived before the member's description was set.
    early: Mutex<HashMap<String, Vec<Candidate>>>,
}

impl Context {
    fn emit(&self, event: EngineEvent) {
        let _ = self.events.send(event);
        (self.wake)();
    }
}

#[derive(Default)]
struct PlayBuffer {
    samples: VecDeque<f32>,
    /// Playing starts once a little sound has piled up (evens out the network).
    primed: bool,
}

async fn run(
    mut commands: UnboundedReceiver<Command>,
    events: mpsc::Sender<EngineEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
    shared: Arc<Shared>,
    ready: mpsc::Sender<Result<(), String>>,
) {
    let context = Arc::new(Context {
        peers: Arc::default(),
        events,
        wake,
        shared,
        playback: Arc::default(),
        video: Mutex::new(None),
        cleaner: Mutex::default(),
        early: Mutex::default(),
    });

    // Microphone → Opus packets → every member.
    let (packets_tx, mut packets_rx) = unbounded_channel::<Vec<u8>>();
    let stop_sound = Arc::new(AtomicBool::new(false));
    let sound = start_sound(context.clone(), packets_tx, stop_sound.clone());
    if ready.send(sound).is_err() {
        stop_sound.store(true, Ordering::Relaxed);
        return;
    }
    {
        let context = context.clone();
        tokio::spawn(async move {
            while let Some(packet) = packets_rx.recv().await {
                let data = Bytes::from(packet);
                let peers: Vec<Arc<Peer>> = context.peers.lock().await.values().cloned().collect();
                for peer in peers {
                    write_sample(
                        &peer.audio,
                        &peer.audio_sender,
                        data.clone(),
                        Duration::from_millis(20),
                    )
                    .await;
                }
            }
        });
    }

    // Camera or screen → H.264 → every member.
    let (frames_tx, mut frames_rx) = unbounded_channel::<(Vec<u8>, Duration)>();
    {
        let context = context.clone();
        tokio::spawn(async move {
            while let Some((data, duration)) = frames_rx.recv().await {
                let data = Bytes::from(data);
                let peers: Vec<Arc<Peer>> = context.peers.lock().await.values().cloned().collect();
                for peer in peers {
                    write_sample(&peer.video, &peer.video_sender, data.clone(), duration).await;
                }
            }
        });
    }
    let mut capture: Option<Arc<AtomicBool>> = None;

    while let Some(command) = commands.recv().await {
        match command {
            Command::Offer { peer, ice } => {
                let context = context.clone();
                tokio::spawn(async move {
                    if let Err(e) = offer(&context, &peer, ice).await {
                        crate::log::warn(&format!("call offer: {e}"));
                        context.emit(EngineEvent::State {
                            peer,
                            state: PeerState::Failed,
                        });
                    }
                });
            }
            Command::RemoteOffer { peer, sdp, ice } => {
                let context = context.clone();
                tokio::spawn(async move {
                    if let Err(e) = answer(&context, &peer, sdp, ice).await {
                        crate::log::warn(&format!("call answer: {e}"));
                        context.emit(EngineEvent::State {
                            peer,
                            state: PeerState::Failed,
                        });
                    }
                });
            }
            Command::RemoteAnswer { peer, sdp } => {
                let found = context.peers.lock().await.get(&peer).cloned();
                if let Some(found) = found.filter(|p| p.offerer) {
                    match RTCSessionDescription::answer(sdp) {
                        Ok(description) => {
                            if let Err(e) = found.pc.set_remote_description(description).await {
                                crate::log::warn(&format!("call: answer not accepted: {e}"));
                            }
                            add_early_candidates(&context, &peer, &found).await;
                        }
                        Err(e) => crate::log::warn(&format!("call: bad answer: {e}")),
                    }
                }
            }
            Command::Candidates { peer, candidates } => {
                if let Ok(mut early) = context.early.lock() {
                    early.entry(peer.clone()).or_default().extend(candidates);
                }
                let found = context.peers.lock().await.get(&peer).cloned();
                if let Some(found) = found {
                    if found.pc.remote_description().await.is_some() {
                        add_early_candidates(&context, &peer, &found).await;
                    }
                }
            }
            Command::Renegotiate { peer, sdp } => {
                let found = context.peers.lock().await.get(&peer).cloned();
                if let Some(found) = found {
                    let context = context.clone();
                    tokio::spawn(async move {
                        if let Err(e) = answer_on(&context, &peer, &found, sdp).await {
                            crate::log::warn(&format!("call renegotiation: {e}"));
                        }
                    });
                }
            }
            Command::ClosePeer(peer) => close_peer(&context, &peer).await,
            Command::SetVideo(kind) => {
                if let Some(stop) = capture.take() {
                    stop.store(true, Ordering::Relaxed);
                }
                if let Ok(mut frames) = context.shared.frames.lock() {
                    frames.remove("");
                }
                let mut shown = None;
                if let Some(kind) = kind {
                    match start_capture(kind, context.clone(), frames_tx.clone()) {
                        Ok(stop) => {
                            capture = Some(stop);
                            shown = Some(kind);
                        }
                        Err(e) => context.emit(EngineEvent::VideoStopped(e)),
                    }
                }
                if let Ok(mut video) = context.video.lock() {
                    *video = shown;
                }
                let peers: Vec<Arc<Peer>> = context.peers.lock().await.values().cloned().collect();
                for peer in peers {
                    send_video_state(&peer.channel, shown).await;
                }
                (context.wake)();
            }
            Command::Stop => break,
        }
    }
    stop_sound.store(true, Ordering::Relaxed);
    if let Some(stop) = capture {
        stop.store(true, Ordering::Relaxed);
    }
    let peers: Vec<Arc<Peer>> = context.peers.lock().await.drain().map(|(_, p)| p).collect();
    for peer in peers {
        let _ = peer.pc.close().await;
    }
}

async fn write_sample(
    track: &Arc<TrackLocalStaticSample>,
    sender: &Arc<dyn RtpSender>,
    data: Bytes,
    duration: Duration,
) {
    let Some(ssrc) = track.ssrcs().await.first().copied() else {
        return;
    };
    // Nothing is sent before the codec is agreed on.
    let Some(payload_type) = sender
        .get_parameters()
        .await
        .ok()
        .and_then(|p| p.rtp_parameters.codecs.first().map(|c| c.payload_type))
    else {
        return;
    };
    let _ = track
        .sample_writer(ssrc, payload_type)
        .write_sample(&Sample {
            data,
            duration,
            ..Sample::new(Instant::now())
        })
        .await;
}

fn audio_codec() -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: MIME_TYPE_OPUS.to_owned(),
            clock_rate: AUDIO_RATE,
            channels: 2,
            sdp_fmtp_line: "minptime=10;useinbandfec=1".to_owned(),
            rtcp_feedback: vec![],
        },
        payload_type: 111,
    }
}

fn video_codec() -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: MIME_TYPE_H264.to_owned(),
            clock_rate: 90_000,
            channels: 0,
            sdp_fmtp_line: "level-asymmetry-allowed=1;packetization-mode=1;profile-level-id=42e01f"
                .to_owned(),
            rtcp_feedback: vec![],
        },
        payload_type: 102,
    }
}

fn local_track(
    kind: RtpCodecKind,
    codec: &RTCRtpCodecParameters,
) -> Result<Arc<TrackLocalStaticSample>, String> {
    let name = if kind == RtpCodecKind::Audio {
        "audio"
    } else {
        "video"
    };
    TrackLocalStaticSample::new(
        Instant::now(),
        MediaStreamTrack::new(
            "seres".to_owned(),
            format!("seres-{name}"),
            format!("seres-{name}"),
            kind,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: RTCRtpCodingParameters {
                    ssrc: Some(rand_ssrc()),
                    ..Default::default()
                },
                codec: codec.rtp_codec.clone(),
                ..Default::default()
            }],
        ),
    )
    .map(Arc::new)
    .map_err(|e| e.to_string())
}

fn rand_ssrc() -> u32 {
    use rand_core::RngCore;
    rand_core::OsRng.next_u32() | 1
}

struct Handler {
    peer: String,
    context: Arc<Context>,
    gathered: Arc<tokio::sync::Notify>,
}

#[async_trait::async_trait]
impl PeerConnectionEventHandler for Handler {
    async fn on_ice_gathering_state_change(&self, state: RTCIceGatheringState) {
        if state == RTCIceGatheringState::Complete {
            self.gathered.notify_one();
        }
    }

    async fn on_connection_state_change(&self, state: RTCPeerConnectionState) {
        let state = match state {
            RTCPeerConnectionState::Connected => PeerState::Connected,
            RTCPeerConnectionState::Disconnected => PeerState::Lost,
            RTCPeerConnectionState::Failed => PeerState::Failed,
            RTCPeerConnectionState::Connecting | RTCPeerConnectionState::New => {
                PeerState::Connecting
            }
            _ => return,
        };
        self.context.emit(EngineEvent::State {
            peer: self.peer.clone(),
            state,
        });
    }

    async fn on_track(&self, track: Arc<dyn TrackRemote>) {
        let kind = track.kind().await;
        let (peer, context) = (self.peer.clone(), self.context.clone());
        if kind == RtpCodecKind::Audio {
            tokio::spawn(receive_audio(track, peer, context));
        } else {
            tokio::spawn(receive_video(track, peer, context));
        }
    }
}

async fn new_peer(
    context: &Arc<Context>,
    peer_id: &str,
    ice: Vec<IceServer>,
    offerer: bool,
) -> Result<Arc<Peer>, String> {
    let fail = |e: webrtc::error::Error| e.to_string();
    let (audio_codec, video_codec) = (audio_codec(), video_codec());
    let mut media = MediaEngine::default();
    media
        .register_codec(audio_codec.clone(), RtpCodecKind::Audio)
        .map_err(fail)?;
    media
        .register_codec(video_codec.clone(), RtpCodecKind::Video)
        .map_err(fail)?;
    let registry = register_default_interceptors(Registry::new(), &mut media).map_err(fail)?;
    let config = RTCConfigurationBuilder::new()
        .with_ice_servers(
            ice.into_iter()
                .map(|s| RTCIceServer {
                    urls: s.urls,
                    username: s.username,
                    credential: s.credential,
                })
                .collect(),
        )
        .build();
    let gathered = Arc::new(tokio::sync::Notify::new());
    let handler = Arc::new(Handler {
        peer: peer_id.to_string(),
        context: context.clone(),
        gathered: gathered.clone(),
    });
    let pc = PeerConnectionBuilder::new()
        .with_configuration(config)
        .with_media_engine(media)
        .with_interceptor_registry(registry)
        .with_handler(handler)
        .with_udp_addrs(local_addresses())
        .build()
        .await
        .map_err(fail)?;
    let pc: Arc<dyn PeerConnection> = Arc::new(pc);

    let audio = local_track(RtpCodecKind::Audio, &audio_codec)?;
    let video = local_track(RtpCodecKind::Video, &video_codec)?;
    let audio_sender = pc
        .add_track(audio.clone() as Arc<dyn TrackLocal>)
        .await
        .map_err(fail)?;
    let video_sender = pc
        .add_track(video.clone() as Arc<dyn TrackLocal>)
        .await
        .map_err(fail)?;
    let channel = pc
        .create_data_channel(
            "control",
            Some(RTCDataChannelInit {
                negotiated: Some(0),
                ..Default::default()
            }),
        )
        .await
        .map_err(fail)?;
    {
        let (channel, context, peer) = (channel.clone(), context.clone(), peer_id.to_string());
        tokio::spawn(async move {
            while let Some(event) = channel.poll().await {
                match event {
                    DataChannelEvent::OnOpen => {
                        let shown = context.video.lock().ok().and_then(|v| *v);
                        send_video_state(&channel, shown).await;
                    }
                    DataChannelEvent::OnMessage(message) => {
                        let Ok(value) = serde_json::from_slice::<serde_json::Value>(&message.data)
                        else {
                            continue;
                        };
                        if value["type"] == "video" {
                            let video = VideoKind::parse(&value["video"]);
                            if video.is_none() {
                                if let Ok(mut frames) = context.shared.frames.lock() {
                                    frames.remove(&peer);
                                }
                            }
                            context.emit(EngineEvent::RemoteVideo {
                                peer: peer.clone(),
                                video,
                            });
                        }
                    }
                    DataChannelEvent::OnClose => break,
                    _ => {}
                }
            }
        });
    }
    let peer = Arc::new(Peer {
        pc,
        audio,
        video,
        audio_sender,
        video_sender,
        channel,
        offerer,
        gathered,
    });
    let old = context
        .peers
        .lock()
        .await
        .insert(peer_id.to_string(), peer.clone());
    if let Some(old) = old {
        let _ = old.pc.close().await;
    }
    Ok(peer)
}

/// The addresses to listen on: every network of this computer.
fn local_addresses() -> Vec<String> {
    let mut addresses = Vec::new();
    // The address used towards the internet (nothing is sent for this).
    if let Ok(socket) = std::net::UdpSocket::bind("0.0.0.0:0") {
        if socket.connect("192.0.2.1:9").is_ok() {
            if let Ok(local) = socket.local_addr() {
                addresses.push(format!("{}:0", local.ip()));
            }
        }
    }
    if addresses.is_empty() {
        addresses.push("127.0.0.1:0".into());
    }
    addresses
}

async fn send_video_state(channel: &Arc<dyn DataChannel>, video: Option<VideoKind>) {
    let text =
        serde_json::json!({ "type": "video", "video": video.map(VideoKind::name) }).to_string();
    let _ = channel.send_text(&text).await;
}

/// The description with its candidates, once they are gathered.
async fn local_sdp(peer: &Peer) -> Result<String, String> {
    let _ = tokio::time::timeout(ICE_WAIT, peer.gathered.notified()).await;
    peer.pc
        .local_description()
        .await
        .map(|d| d.sdp)
        .ok_or_else(|| "no local description".to_string())
}

async fn offer(context: &Arc<Context>, peer_id: &str, ice: Vec<IceServer>) -> Result<(), String> {
    let peer = new_peer(context, peer_id, ice, true).await?;
    let offer = peer
        .pc
        .create_offer(None)
        .await
        .map_err(|e| e.to_string())?;
    peer.pc
        .set_local_description(offer)
        .await
        .map_err(|e| e.to_string())?;
    let sdp = local_sdp(&peer).await?;
    context.emit(EngineEvent::Local {
        peer: peer_id.to_string(),
        kind: "offer",
        sdp,
    });
    Ok(())
}

async fn answer(
    context: &Arc<Context>,
    peer_id: &str,
    sdp: String,
    ice: Vec<IceServer>,
) -> Result<(), String> {
    let peer = new_peer(context, peer_id, ice, false).await?;
    answer_on(context, peer_id, &peer, sdp).await
}

/// Takes the queued addresses of a member whose description is set now.
async fn add_early_candidates(context: &Arc<Context>, peer_id: &str, peer: &Peer) {
    let waiting = context
        .early
        .lock()
        .ok()
        .and_then(|mut early| early.remove(peer_id))
        .unwrap_or_default();
    for candidate in waiting {
        // An empty candidate only says "that was all".
        if candidate.candidate.trim().is_empty() {
            continue;
        }
        let init = rtc::peer_connection::transport::RTCIceCandidateInit {
            candidate: candidate.candidate,
            sdp_mid: candidate.mid,
            sdp_mline_index: candidate.index,
            ..Default::default()
        };
        if let Err(e) = peer.pc.add_ice_candidate(init).await {
            crate::log::warn(&format!("call: candidate not accepted: {e}"));
        }
    }
}

async fn answer_on(
    context: &Arc<Context>,
    peer_id: &str,
    peer: &Peer,
    sdp: String,
) -> Result<(), String> {
    let offer = RTCSessionDescription::offer(sdp).map_err(|e| e.to_string())?;
    peer.pc
        .set_remote_description(offer)
        .await
        .map_err(|e| e.to_string())?;
    add_early_candidates(context, peer_id, peer).await;
    let answer = peer
        .pc
        .create_answer(None)
        .await
        .map_err(|e| e.to_string())?;
    peer.pc
        .set_local_description(answer)
        .await
        .map_err(|e| e.to_string())?;
    let sdp = local_sdp(peer).await?;
    context.emit(EngineEvent::Local {
        peer: peer_id.to_string(),
        kind: "answer",
        sdp,
    });
    Ok(())
}

async fn close_peer(context: &Arc<Context>, peer_id: &str) {
    let peer = context.peers.lock().await.remove(peer_id);
    if let Some(peer) = peer {
        let _ = peer.pc.close().await;
    }
    if let Ok(mut early) = context.early.lock() {
        early.remove(peer_id);
    }
    if let Ok(mut playback) = context.playback.lock() {
        playback.remove(peer_id);
    }
    if let Ok(mut frames) = context.shared.frames.lock() {
        frames.remove(peer_id);
    }
    if let Ok(mut levels) = context.shared.levels.lock() {
        levels.remove(peer_id);
    }
}

// ------------------------------------------------------------------- sound

fn level_of(samples: &[f32]) -> f32 {
    if samples.is_empty() {
        return 0.0;
    }
    (samples.iter().map(|s| s * s).sum::<f32>() / samples.len() as f32)
        .sqrt()
        .min(1.0)
}

/// Opens the microphone and the speakers; both run on their own thread
/// until `stop` is set.
fn start_sound(
    context: Arc<Context>,
    packets: UnboundedSender<Vec<u8>>,
    stop: Arc<AtomicBool>,
) -> Result<(), String> {
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    std::thread::Builder::new()
        .name("seres-call-sound".into())
        .spawn(move || {
            let streams = (|| {
                let input = microphone(context.clone(), packets)?;
                let output = speakers(context.clone())?;
                Ok::<_, String>((input, output))
            })();
            match streams {
                Ok(streams) => {
                    let _ = ready_tx.send(Ok(()));
                    while !stop.load(Ordering::Relaxed) {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                    drop(streams);
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                }
            }
        })
        .map_err(|e| e.to_string())?;
    ready_rx
        .recv_timeout(Duration::from_secs(8))
        .map_err(|_| crate::i18n::t("call.noMicrophone"))?
}

fn microphone(
    context: Arc<Context>,
    packets: UnboundedSender<Vec<u8>>,
) -> Result<cpal::Stream, String> {
    let mut encoder = OpusEncoder::new(1)?;
    let mut pending: Vec<f32> = Vec::new();
    let mut rate = AUDIO_RATE;
    let rate_slot = Arc::new(std::sync::atomic::AtomicU32::new(0));
    let rate_for_callback = rate_slot.clone();
    let (stream, device_rate) = audio::input_stream(move |mono| {
        let known = rate_for_callback.load(Ordering::Relaxed);
        if known != 0 {
            rate = known;
        }
        pending.extend(audio::resample(mono, rate, AUDIO_RATE));
        while pending.len() >= OpusEncoder::FRAME {
            let mut frame: Vec<f32> = pending.drain(..OpusEncoder::FRAME).collect();
            if let Ok(mut cleaner) = context.cleaner.lock() {
                cleaner.recorded(&mut frame);
            }
            let muted = context.shared.muted.load(Ordering::Relaxed);
            if muted {
                frame.fill(0.0);
            }
            if let Ok(mut levels) = context.shared.levels.lock() {
                levels.insert(String::new(), level_of(&frame));
            }
            if let Ok(packet) = encoder.encode(&frame) {
                let _ = packets.send(packet);
            }
        }
    })
    .map_err(|_| crate::i18n::t("call.noMicrophone"))?;
    rate_slot.store(device_rate, Ordering::Relaxed);
    Ok(stream)
}

fn speakers(context: Arc<Context>) -> Result<cpal::Stream, String> {
    let device = cpal::default_host()
        .default_output_device()
        .ok_or("no speakers found")?;
    let config = device.default_output_config().map_err(|e| e.to_string())?;
    let channels = usize::from(config.channels()).max(1);
    let device_rate = config.sample_rate().0;
    let mut mix: Vec<f32> = Vec::new();
    let stream = audio::output_stream(&device, &config, move |out| {
        out.fill(0.0);
        let frames = out.len() / channels;
        // So many samples at 48 kHz cover this buffer.
        let needed =
            (frames as u64 * u64::from(AUDIO_RATE)).div_ceil(u64::from(device_rate)) as usize;
        mix.clear();
        mix.resize(needed, 0.0);
        if let Ok(mut playback) = context.playback.lock() {
            for buffer in playback.values_mut() {
                // Start once 60 ms are there; never lag more than 400 ms behind.
                if !buffer.primed && buffer.samples.len() >= AUDIO_RATE as usize * 60 / 1000 {
                    buffer.primed = true;
                }
                let most = AUDIO_RATE as usize * 400 / 1000;
                if buffer.samples.len() > most {
                    let extra = buffer.samples.len() - most;
                    buffer.samples.drain(..extra);
                }
                if !buffer.primed {
                    continue;
                }
                if buffer.samples.len() < needed {
                    buffer.primed = false;
                }
                for slot in mix.iter_mut() {
                    match buffer.samples.pop_front() {
                        Some(sample) => *slot += sample,
                        None => break,
                    }
                }
            }
        }
        if let Ok(mut cleaner) = context.cleaner.lock() {
            cleaner.played(&mix);
        }
        let sound = audio::resample(&mix, AUDIO_RATE, device_rate);
        for (frame, sample) in out.chunks_mut(channels).zip(sound.iter()) {
            frame.fill(sample.clamp(-1.0, 1.0));
        }
    })?;
    stream.play().map_err(|e| e.to_string())?;
    Ok(stream)
}

async fn receive_audio(track: Arc<dyn TrackRemote>, peer: String, context: Arc<Context>) {
    let Ok(mut decoder) = OpusDecoder::new(1) else {
        return;
    };
    let mut last_sequence: Option<u16> = None;
    while let Some(event) = track.poll().await {
        let TrackRemoteEvent::OnRtpPacket(packet) = event else {
            continue;
        };
        if packet.payload.is_empty() {
            continue;
        }
        let mut sound = Vec::new();
        // One lost packet is concealed, so there is no click.
        if let Some(last) = last_sequence {
            if packet.header.sequence_number == last.wrapping_add(2) {
                sound.extend(decoder.decode(&[]).unwrap_or_default());
            }
        }
        last_sequence = Some(packet.header.sequence_number);
        let Ok(decoded) = decoder.decode(&packet.payload) else {
            continue;
        };
        sound.extend(decoded);
        if let Ok(mut levels) = context.shared.levels.lock() {
            levels.insert(peer.clone(), level_of(&sound));
        }
        if let Ok(mut playback) = context.playback.lock() {
            playback
                .entry(peer.clone())
                .or_default()
                .samples
                .extend(sound);
        }
    }
}

// ------------------------------------------------------------------- video

async fn receive_video(track: Arc<dyn TrackRemote>, peer: String, context: Arc<Context>) {
    use rtc::rtcp::payload_feedbacks::picture_loss_indication::PictureLossIndication;
    let Some(media_ssrc) = track.ssrcs().await.first().copied() else {
        return;
    };
    // Ask for a full picture now and then, so a lost one heals.
    {
        let track = track.clone();
        tokio::spawn(async move {
            loop {
                let request = PictureLossIndication {
                    sender_ssrc: 0,
                    media_ssrc,
                };
                if track.write_rtcp(vec![Box::new(request)]).await.is_err() {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(3)).await;
            }
        });
    }
    // Decoding is heavy work: it runs on its own thread.
    let (samples_tx, samples_rx) = mpsc::channel::<Bytes>();
    {
        let (peer, context) = (peer.clone(), context.clone());
        std::thread::spawn(move || {
            let Ok(mut decoder) = openh264::decoder::Decoder::new() else {
                return;
            };
            let mut serial = 0u64;
            while let Ok(mut data) = samples_rx.recv() {
                // When decoding falls behind, only the newest counts.
                let mut skipped = false;
                while let Ok(newer) = samples_rx.try_recv() {
                    if decoder.decode(&data).is_err() {
                        skipped = true;
                    }
                    data = newer;
                }
                let _ = skipped;
                let Ok(Some(picture)) = decoder.decode(&data) else {
                    continue;
                };
                use openh264::formats::YUVSource;
                let (width, height) = picture.dimensions();
                let mut rgba = vec![0u8; width * height * 4];
                picture.write_rgba8(&mut rgba);
                serial += 1;
                if let Ok(mut frames) = context.shared.frames.lock() {
                    frames.insert(
                        peer.clone(),
                        Frame {
                            width,
                            height,
                            rgba: Arc::new(rgba),
                            serial,
                        },
                    );
                }
                (context.wake)();
            }
        });
    }
    let mut builder = SampleBuilder::new(512, H264Packet::default(), 90_000);
    while let Some(event) = track.poll().await {
        let TrackRemoteEvent::OnRtpPacket(packet) = event else {
            continue;
        };
        builder.push(Instant::now(), packet);
        while let Some(sample) = builder.pop(Instant::now()) {
            if samples_tx.send(sample.data).is_err() {
                return;
            }
        }
    }
}

/// A source of pictures: each call gives the next one (RGBA) or None when
/// there is no new one yet. An error ends the sharing.
pub type FrameSource = Box<dyn FnMut() -> Result<Option<(usize, usize, Vec<u8>)>, String>>;

/// Starts the camera or the screen capture on its own thread.
fn start_capture(
    kind: VideoKind,
    context: Arc<Context>,
    frames: UnboundedSender<(Vec<u8>, Duration)>,
) -> Result<Arc<AtomicBool>, String> {
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let (ready_tx, ready_rx) = mpsc::channel::<Result<(), String>>();
    std::thread::Builder::new()
        .name("seres-call-video".into())
        .spawn(move || {
            // The source is opened on this thread (cameras are tied to their thread).
            let mut source = match crate::capture::open(kind) {
                Ok(source) => {
                    let _ = ready_tx.send(Ok(()));
                    source
                }
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            let fps = 15.0;
            let interval = Duration::from_secs_f32(1.0 / fps);
            let mut encoder: Option<(openh264::encoder::Encoder, usize, usize)> = None;
            let mut last_key = Instant::now();
            let mut serial = 0u64;
            while !stopped.load(Ordering::Relaxed) {
                let started = Instant::now();
                match source() {
                    Ok(Some((width, height, rgba))) => {
                        let (width, height, rgba) = fit(
                            width,
                            height,
                            rgba,
                            if kind == VideoKind::Screen {
                                1600
                            } else {
                                1280
                            },
                        );
                        if encoder
                            .as_ref()
                            .is_none_or(|(_, w, h)| (*w, *h) != (width, height))
                        {
                            let config = openh264::encoder::EncoderConfig::new()
                                .bitrate(openh264::encoder::BitRate::from_bps(
                                    if kind == VideoKind::Screen {
                                        2_500_000
                                    } else {
                                        1_500_000
                                    },
                                ))
                                .max_frame_rate(openh264::encoder::FrameRate::from_hz(fps))
                                .usage_type(if kind == VideoKind::Screen {
                                    openh264::encoder::UsageType::ScreenContentRealTime
                                } else {
                                    openh264::encoder::UsageType::CameraVideoRealTime
                                });
                            match openh264::encoder::Encoder::with_api_config(
                                openh264::OpenH264API::from_source(),
                                config,
                            ) {
                                Ok(new) => encoder = Some((new, width, height)),
                                Err(e) => {
                                    context.emit(EngineEvent::VideoStopped(e.to_string()));
                                    return;
                                }
                            }
                        }
                        let Some((encoder, _, _)) = &mut encoder else {
                            continue;
                        };
                        // A full picture every two seconds, so people who join see something soon.
                        if last_key.elapsed() >= Duration::from_secs(2) {
                            encoder.force_intra_frame();
                            last_key = Instant::now();
                        }
                        let yuv = openh264::formats::YUVBuffer::from_rgb_source(
                            openh264::formats::RgbaSliceU8::new(&rgba, (width, height)),
                        );
                        if let Ok(bits) = encoder.encode(&yuv) {
                            let data = bits.to_vec();
                            if !data.is_empty() {
                                let _ = frames.send((data, interval));
                            }
                        }
                        serial += 1;
                        if let Ok(mut all) = context.shared.frames.lock() {
                            all.insert(
                                String::new(),
                                Frame {
                                    width,
                                    height,
                                    rgba: Arc::new(rgba),
                                    serial,
                                },
                            );
                        }
                        (context.wake)();
                    }
                    Ok(None) => {}
                    Err(e) => {
                        context.emit(EngineEvent::VideoStopped(e));
                        return;
                    }
                }
                if let Some(rest) = interval.checked_sub(started.elapsed()) {
                    std::thread::sleep(rest);
                }
            }
        })
        .map_err(|e| e.to_string())?;
    ready_rx
        .recv_timeout(Duration::from_secs(10))
        .map_err(|_| {
            crate::i18n::t(if kind == VideoKind::Camera {
                "call.noCamera"
            } else {
                "call.noScreen"
            })
        })??;
    Ok(stop)
}

/// Shrinks a picture to at most `max_width` and to even sizes (H.264 needs them).
fn fit(width: usize, height: usize, rgba: Vec<u8>, max_width: usize) -> (usize, usize, Vec<u8>) {
    let step = width.div_ceil(max_width).max(1);
    let (new_width, new_height) = ((width / step) & !1, (height / step) & !1);
    if step == 1 && new_width == width && new_height == height {
        return (width, height, rgba);
    }
    let mut out = Vec::with_capacity(new_width * new_height * 4);
    for y in 0..new_height {
        let row = y * step * width * 4;
        for x in 0..new_width {
            let at = row + x * step * 4;
            out.extend_from_slice(&rgba[at..at + 4]);
        }
    }
    (new_width, new_height, out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pictures_are_fitted_to_even_sizes() {
        let (w, h, data) = fit(5, 3, vec![7; 5 * 3 * 4], 1280);
        assert_eq!((w, h, data.len()), (4, 2, 4 * 2 * 4));
        let (w, h, data) = fit(3840, 2160, vec![0; 3840 * 2160 * 4], 1600);
        assert_eq!((w, h, data.len()), (1280, 720, 1280 * 720 * 4));
        let (w, h, _) = fit(640, 480, vec![0; 640 * 480 * 4], 1280);
        assert_eq!((w, h), (640, 480));
    }

    #[test]
    fn video_kinds_have_the_names_of_the_website() {
        assert_eq!(
            VideoKind::parse(&serde_json::json!("camera")),
            Some(VideoKind::Camera)
        );
        assert_eq!(
            VideoKind::parse(&serde_json::json!("screen")),
            Some(VideoKind::Screen)
        );
        assert_eq!(VideoKind::parse(&serde_json::Value::Null), None);
        assert_eq!(VideoKind::Screen.name(), "screen");
    }
}
