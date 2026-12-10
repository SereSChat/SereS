//! Sound: decoding voice messages and audio files, playing them, recording
//! from the microphone, and the Opus codec that calls use.
//!
//! The website records voice messages as WebM/Opus (Chrome, Edge), Ogg/Opus
//! (Firefox) or MP4/AAC (Safari); all of them are decoded here. This app
//! records WAV (16 kHz, mono), which every browser and phone can play.

use std::{
    io::Cursor,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Instant,
};

use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use symphonia::core::{
    audio::SampleBuffer,
    codecs::{DecoderOptions, CODEC_TYPE_NULL, CODEC_TYPE_OPUS},
    formats::FormatOptions,
    io::MediaSourceStream,
    meta::MetadataOptions,
    probe::Hint,
};

/// Sound as interleaved samples between -1 and 1.
#[derive(Clone, Debug, Default)]
pub struct Pcm {
    pub rate: u32,
    pub channels: usize,
    pub samples: Vec<f32>,
}

impl Pcm {
    pub fn seconds(&self) -> f64 {
        if self.rate == 0 || self.channels == 0 {
            return 0.0;
        }
        self.samples.len() as f64 / self.channels as f64 / f64::from(self.rate)
    }

    /// One channel (the average of all).
    pub fn mono(&self) -> Vec<f32> {
        if self.channels <= 1 {
            return self.samples.clone();
        }
        self.samples
            .chunks(self.channels)
            .map(|frame| frame.iter().sum::<f32>() / frame.len() as f32)
            .collect()
    }
}

// --------------------------------------------------------------------- opus

/// An Opus decoder (48 kHz).
pub struct OpusDecoder {
    raw: *mut unsafe_libopus::OpusDecoder,
    channels: usize,
}

// The decoder is plain memory that is only used through `&mut self`.
unsafe impl Send for OpusDecoder {}

impl OpusDecoder {
    pub fn new(channels: usize) -> Result<Self, String> {
        let channels = channels.clamp(1, 2);
        let mut error = 0;
        // SAFETY: valid arguments; the result is checked for null.
        let raw =
            unsafe { unsafe_libopus::opus_decoder_create(48_000, channels as i32, &mut error) };
        if raw.is_null() || error != 0 {
            return Err(format!("opus decoder: {error}"));
        }
        Ok(Self { raw, channels })
    }

    pub fn channels(&self) -> usize {
        self.channels
    }

    /// Decodes one packet (an empty packet conceals a lost one) into
    /// interleaved samples at 48 kHz.
    pub fn decode(&mut self, packet: &[u8]) -> Result<Vec<f32>, String> {
        // 120 ms is the longest Opus packet.
        const MAX_FRAMES: usize = 5760;
        let mut out = vec![0f32; MAX_FRAMES * self.channels];
        let (data, len) = if packet.is_empty() {
            (std::ptr::null(), 0)
        } else {
            (packet.as_ptr(), packet.len() as i32)
        };
        // For concealment the frame size has to be one packet (20 ms).
        let frames = if packet.is_empty() {
            960
        } else {
            MAX_FRAMES as i32
        };
        // SAFETY: `out` holds `frames * channels` samples; `data` is valid for `len` bytes.
        let decoded = unsafe {
            unsafe_libopus::opus_decode_float(self.raw, data, len, out.as_mut_ptr(), frames, 0)
        };
        if decoded < 0 {
            return Err(format!("opus decode: {decoded}"));
        }
        out.truncate(decoded as usize * self.channels);
        Ok(out)
    }
}

impl Drop for OpusDecoder {
    fn drop(&mut self) {
        // SAFETY: created by opus_decoder_create and not used afterwards.
        unsafe { unsafe_libopus::opus_decoder_destroy(self.raw) }
    }
}

/// An Opus encoder for speech (48 kHz, 20 ms packets).
pub struct OpusEncoder {
    raw: *mut unsafe_libopus::OpusEncoder,
    channels: usize,
}

unsafe impl Send for OpusEncoder {}

impl OpusEncoder {
    /// Samples per channel in one packet.
    pub const FRAME: usize = 960;

    pub fn new(channels: usize) -> Result<Self, String> {
        let channels = channels.clamp(1, 2);
        let mut error = 0;
        // SAFETY: valid arguments; the result is checked for null.
        let raw = unsafe {
            unsafe_libopus::opus_encoder_create(
                48_000,
                channels as i32,
                unsafe_libopus::OPUS_APPLICATION_VOIP,
                &mut error,
            )
        };
        if raw.is_null() || error != 0 {
            return Err(format!("opus encoder: {error}"));
        }
        Ok(Self { raw, channels })
    }

    /// Encodes 20 ms (`FRAME * channels` interleaved samples).
    pub fn encode(&mut self, pcm: &[f32]) -> Result<Vec<u8>, String> {
        if pcm.len() != Self::FRAME * self.channels {
            return Err("opus encode: wrong frame size".into());
        }
        let mut out = vec![0u8; 1500];
        // SAFETY: `pcm` holds one frame; `out` is valid for its length.
        let written = unsafe {
            unsafe_libopus::opus_encode_float(
                self.raw,
                pcm.as_ptr(),
                Self::FRAME as i32,
                out.as_mut_ptr(),
                out.len() as i32,
            )
        };
        if written < 0 {
            return Err(format!("opus encode: {written}"));
        }
        out.truncate(written as usize);
        Ok(out)
    }
}

impl Drop for OpusEncoder {
    fn drop(&mut self) {
        // SAFETY: created by opus_encoder_create and not used afterwards.
        unsafe { unsafe_libopus::opus_encoder_destroy(self.raw) }
    }
}

// ----------------------------------------------------------------- decoding

/// Decodes a sound file (WebM, Ogg, MP4, MP3, WAV, FLAC).
pub fn decode(bytes: Vec<u8>, name: &str) -> Result<Pcm, String> {
    let mut hint = Hint::new();
    if let Some(ext) = name.rsplit_once('.').map(|(_, e)| e.to_lowercase()) {
        hint.with_extension(&ext);
    }
    let source = MediaSourceStream::new(Box::new(Cursor::new(bytes)), Default::default());
    let probed = symphonia::default::get_probe()
        .format(
            &hint,
            source,
            &FormatOptions::default(),
            &MetadataOptions::default(),
        )
        .map_err(|e| e.to_string())?;
    let mut format = probed.format;
    let track = format
        .tracks()
        .iter()
        .find(|t| t.codec_params.codec != CODEC_TYPE_NULL)
        .ok_or("no sound in this file")?
        .clone();
    let track_id = track.id;
    let mut pcm = Pcm::default();

    if track.codec_params.codec == CODEC_TYPE_OPUS {
        // The header ("OpusHead") says how many channels there are.
        let channels = track
            .codec_params
            .extra_data
            .as_deref()
            .filter(|d| d.len() > 9 && d.starts_with(b"OpusHead"))
            .map(|d| usize::from(d[9]))
            .or_else(|| track.codec_params.channels.map(|c| c.count()))
            .unwrap_or(1)
            .clamp(1, 2);
        let mut decoder = OpusDecoder::new(channels)?;
        pcm.rate = 48_000;
        pcm.channels = channels;
        while let Ok(packet) = format.next_packet() {
            if packet.track_id() != track_id || packet.data.is_empty() {
                continue;
            }
            if let Ok(samples) = decoder.decode(&packet.data) {
                pcm.samples.extend(samples);
            }
        }
    } else {
        let mut decoder = symphonia::default::get_codecs()
            .make(&track.codec_params, &DecoderOptions::default())
            .map_err(|e| e.to_string())?;
        let mut buffer: Option<SampleBuffer<f32>> = None;
        while let Ok(packet) = format.next_packet() {
            if packet.track_id() != track_id {
                continue;
            }
            let Ok(decoded) = decoder.decode(&packet) else {
                continue;
            };
            let spec = *decoded.spec();
            pcm.rate = spec.rate;
            pcm.channels = spec.channels.count();
            let needed = decoded.capacity() * pcm.channels;
            if buffer.as_ref().is_none_or(|b| b.capacity() < needed) {
                buffer = Some(SampleBuffer::new(decoded.capacity() as u64, spec));
            }
            if let Some(buffer) = &mut buffer {
                buffer.copy_interleaved_ref(decoded);
                pcm.samples.extend_from_slice(buffer.samples());
            }
        }
    }
    if pcm.samples.is_empty() || pcm.rate == 0 || pcm.channels == 0 {
        return Err("this sound can't be played".into());
    }
    Ok(pcm)
}

/// Changes the sample rate of one channel (linear, with averaging when
/// going down; enough for speech).
pub fn resample(mono: &[f32], from: u32, to: u32) -> Vec<f32> {
    if from == to || mono.is_empty() || from == 0 || to == 0 {
        return mono.to_vec();
    }
    let step = f64::from(from) / f64::from(to);
    let len = (mono.len() as f64 / step).floor() as usize;
    let mut out = Vec::with_capacity(len);
    for i in 0..len {
        let pos = i as f64 * step;
        if step > 1.0 {
            // Average over the samples this output sample stands for.
            let start = pos as usize;
            let end = ((pos + step) as usize).clamp(start + 1, mono.len());
            out.push(mono[start..end].iter().sum::<f32>() / (end - start) as f32);
        } else {
            let index = pos as usize;
            let next = (index + 1).min(mono.len() - 1);
            let part = (pos - index as f64) as f32;
            out.push(mono[index] * (1.0 - part) + mono[next] * part);
        }
    }
    out
}

/// A WAV file (16 bit, mono).
pub fn wav(mono: &[f32], rate: u32) -> Vec<u8> {
    let data_len = (mono.len() * 2) as u32;
    let mut out = Vec::with_capacity(44 + mono.len() * 2);
    out.extend_from_slice(b"RIFF");
    out.extend_from_slice(&(36 + data_len).to_le_bytes());
    out.extend_from_slice(b"WAVEfmt ");
    out.extend_from_slice(&16u32.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes()); // PCM
    out.extend_from_slice(&1u16.to_le_bytes()); // mono
    out.extend_from_slice(&rate.to_le_bytes());
    out.extend_from_slice(&(rate * 2).to_le_bytes());
    out.extend_from_slice(&2u16.to_le_bytes());
    out.extend_from_slice(&16u16.to_le_bytes());
    out.extend_from_slice(b"data");
    out.extend_from_slice(&data_len.to_le_bytes());
    for sample in mono {
        let value = (sample.clamp(-1.0, 1.0) * f32::from(i16::MAX)) as i16;
        out.extend_from_slice(&value.to_le_bytes());
    }
    out
}

// ------------------------------------------------------------------ playing

struct PlayState {
    pcm: Arc<Pcm>,
    /// Position in frames of the sound (not of the device).
    position: f64,
    playing: bool,
}

/// Plays one sound on the default speakers.
pub struct Player {
    _stream: cpal::Stream,
    state: Arc<Mutex<PlayState>>,
    finished: Arc<AtomicBool>,
}

impl Player {
    pub fn new(pcm: Arc<Pcm>, on_progress: impl Fn() + Send + 'static) -> Result<Self, String> {
        let device = cpal::default_host()
            .default_output_device()
            .ok_or("no speakers found")?;
        let config = device.default_output_config().map_err(|e| e.to_string())?;
        let out_channels = usize::from(config.channels());
        let step = f64::from(pcm.rate) / f64::from(config.sample_rate().0);
        let state = Arc::new(Mutex::new(PlayState {
            pcm,
            position: 0.0,
            playing: true,
        }));
        let finished = Arc::new(AtomicBool::new(false));
        let (shared, done) = (state.clone(), finished.clone());
        let mut since_repaint = 0usize;
        let rate = config.sample_rate().0 as usize;
        let fill = move |out: &mut [f32]| {
            out.fill(0.0);
            let Ok(mut state) = shared.lock() else { return };
            if !state.playing {
                return;
            }
            let pcm = state.pcm.clone();
            let frames = pcm.samples.len() / pcm.channels;
            for frame in out.chunks_mut(out_channels) {
                let index = state.position as usize;
                if index + 1 >= frames {
                    state.playing = false;
                    done.store(true, Ordering::Relaxed);
                    break;
                }
                let part = (state.position - index as f64) as f32;
                for (channel, sample) in frame.iter_mut().enumerate() {
                    let source = channel.min(pcm.channels - 1);
                    let a = pcm.samples[index * pcm.channels + source];
                    let b = pcm.samples[(index + 1) * pcm.channels + source];
                    *sample = a * (1.0 - part) + b * part;
                }
                state.position += step;
            }
            since_repaint += out.len() / out_channels;
            if since_repaint > rate / 10 || !state.playing {
                since_repaint = 0;
                on_progress();
            }
        };
        let stream = output_stream(&device, &config, fill)?;
        stream.play().map_err(|e| e.to_string())?;
        Ok(Self {
            _stream: stream,
            state,
            finished,
        })
    }

    pub fn playing(&self) -> bool {
        self.state.lock().map(|s| s.playing).unwrap_or(false)
    }

    pub fn finished(&self) -> bool {
        self.finished.load(Ordering::Relaxed)
    }

    pub fn toggle(&self) {
        if let Ok(mut state) = self.state.lock() {
            state.playing = !state.playing;
        }
    }

    /// Position and length in seconds.
    pub fn progress(&self) -> (f64, f64) {
        self.state
            .lock()
            .map(|s| (s.position / f64::from(s.pcm.rate.max(1)), s.pcm.seconds()))
            .unwrap_or_default()
    }

    /// Jumps to a part of the sound (0 = start, 1 = end).
    pub fn seek(&self, part: f64) {
        if let Ok(mut state) = self.state.lock() {
            let frames = state.pcm.samples.len() / state.pcm.channels.max(1);
            state.position = part.clamp(0.0, 1.0) * frames as f64;
        }
    }
}

/// Opens an output stream that asks `fill` for samples (as f32), whatever
/// format the device wants.
pub fn output_stream(
    device: &cpal::Device,
    config: &cpal::SupportedStreamConfig,
    mut fill: impl FnMut(&mut [f32]) + Send + 'static,
) -> Result<cpal::Stream, String> {
    let on_error = |e| crate::log::warn(&format!("sound output: {e}"));
    let stream_config: cpal::StreamConfig = config.config();
    let mut scratch: Vec<f32> = Vec::new();
    let stream = match config.sample_format() {
        cpal::SampleFormat::F32 => device.build_output_stream(
            &stream_config,
            move |out: &mut [f32], _: &cpal::OutputCallbackInfo| fill(out),
            on_error,
            None,
        ),
        cpal::SampleFormat::I16 => device.build_output_stream(
            &stream_config,
            move |out: &mut [i16], _: &cpal::OutputCallbackInfo| {
                scratch.resize(out.len(), 0.0);
                fill(&mut scratch);
                for (o, s) in out.iter_mut().zip(&scratch) {
                    *o = (s.clamp(-1.0, 1.0) * f32::from(i16::MAX)) as i16;
                }
            },
            on_error,
            None,
        ),
        cpal::SampleFormat::U16 => device.build_output_stream(
            &stream_config,
            move |out: &mut [u16], _: &cpal::OutputCallbackInfo| {
                scratch.resize(out.len(), 0.0);
                fill(&mut scratch);
                for (o, s) in out.iter_mut().zip(&scratch) {
                    *o = ((s.clamp(-1.0, 1.0) * 0.5 + 0.5) * f32::from(u16::MAX)) as u16;
                }
            },
            on_error,
            None,
        ),
        other => return Err(format!("sound format {other:?} is not supported")),
    };
    stream.map_err(|e| e.to_string())
}

/// Opens the default microphone; `take` gets mono samples at the returned rate.
pub fn input_stream(
    mut take: impl FnMut(&[f32]) + Send + 'static,
) -> Result<(cpal::Stream, u32), String> {
    let device = cpal::default_host()
        .default_input_device()
        .ok_or_else(|| crate::i18n::t("voice.noMicrophone"))?;
    let config = device.default_input_config().map_err(|e| e.to_string())?;
    let channels = usize::from(config.channels()).max(1);
    let rate = config.sample_rate().0;
    let on_error = |e| crate::log::warn(&format!("microphone: {e}"));
    let stream_config: cpal::StreamConfig = config.config();
    let mut mono: Vec<f32> = Vec::new();
    let stream = match config.sample_format() {
        cpal::SampleFormat::F32 => device.build_input_stream(
            &stream_config,
            move |data: &[f32], _: &cpal::InputCallbackInfo| {
                mono.clear();
                mono.extend(
                    data.chunks(channels)
                        .map(|f| f.iter().sum::<f32>() / f.len() as f32),
                );
                take(&mono);
            },
            on_error,
            None,
        ),
        cpal::SampleFormat::I16 => device.build_input_stream(
            &stream_config,
            move |data: &[i16], _: &cpal::InputCallbackInfo| {
                mono.clear();
                mono.extend(data.chunks(channels).map(|f| {
                    f.iter()
                        .map(|s| f32::from(*s) / f32::from(i16::MAX))
                        .sum::<f32>()
                        / f.len() as f32
                }));
                take(&mono);
            },
            on_error,
            None,
        ),
        cpal::SampleFormat::U16 => device.build_input_stream(
            &stream_config,
            move |data: &[u16], _: &cpal::InputCallbackInfo| {
                mono.clear();
                mono.extend(data.chunks(channels).map(|f| {
                    f.iter()
                        .map(|s| f32::from(*s) / f32::from(u16::MAX) * 2.0 - 1.0)
                        .sum::<f32>()
                        / f.len() as f32
                }));
                take(&mono);
            },
            on_error,
            None,
        ),
        other => return Err(format!("sound format {other:?} is not supported")),
    };
    let stream = stream.map_err(|_| crate::i18n::t("voice.noMicrophone"))?;
    stream
        .play()
        .map_err(|_| crate::i18n::t("voice.noMicrophone"))?;
    Ok((stream, rate))
}

// ---------------------------------------------------------------- recording

/// The longest voice message, like on the website.
pub const MAX_RECORDING_SECONDS: f64 = 300.0;
/// Shorter recordings are thrown away (a slip of the finger).
pub const MIN_RECORDING_SECONDS: f64 = 0.7;
const VOICE_RATE: u32 = 16_000;

/// Records a voice message from the microphone.
pub struct Recorder {
    _stream: cpal::Stream,
    samples: Arc<Mutex<Vec<f32>>>,
    rate: u32,
    started: Instant,
}

impl Recorder {
    pub fn start() -> Result<Self, String> {
        let samples = Arc::new(Mutex::new(Vec::new()));
        let shared = samples.clone();
        // Never keep more than the longest message (at up to 192 kHz).
        let limit = (MAX_RECORDING_SECONDS * 192_000.0) as usize;
        let (stream, rate) = input_stream(move |mono| {
            if let Ok(mut all) = shared.lock() {
                if all.len() < limit {
                    all.extend_from_slice(mono);
                }
            }
        })?;
        Ok(Self {
            _stream: stream,
            samples,
            rate,
            started: Instant::now(),
        })
    }

    pub fn seconds(&self) -> f64 {
        self.started
            .elapsed()
            .as_secs_f64()
            .min(MAX_RECORDING_SECONDS)
    }

    /// How loud the last moment was (0 to 1), for the level display.
    pub fn level(&self) -> f32 {
        let Ok(samples) = self.samples.lock() else {
            return 0.0;
        };
        let tail = &samples[samples.len().saturating_sub(self.rate as usize / 10)..];
        tail.iter().fold(0f32, |max, s| max.max(s.abs())).min(1.0)
    }

    /// Ends the recording: the WAV file and its length in seconds.
    pub fn finish(self) -> (Vec<u8>, f64) {
        let samples = self.samples.lock().map(|s| s.clone()).unwrap_or_default();
        // Not more than the time that really passed (some devices deliver faster).
        let max = (self.seconds() * f64::from(self.rate)) as usize;
        let samples = &samples[..samples.len().min(max)];
        let seconds = samples.len() as f64 / f64::from(self.rate.max(1));
        (
            wav(&resample(samples, self.rate, VOICE_RATE), VOICE_RATE),
            seconds,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(rate: u32, seconds: f64) -> Vec<f32> {
        (0..(f64::from(rate) * seconds) as usize)
            .map(|i| (i as f32 * 440.0 * std::f32::consts::TAU / rate as f32).sin() * 0.5)
            .collect()
    }

    #[test]
    fn wav_round_trip() {
        let sound = tone(16_000, 0.5);
        let file = wav(&sound, 16_000);
        let pcm = decode(file, "voice.wav").expect("decode");
        assert_eq!((pcm.rate, pcm.channels), (16_000, 1));
        assert_eq!(pcm.samples.len(), sound.len());
        assert!((pcm.seconds() - 0.5).abs() < 0.01);
        assert!((pcm.samples[100] - sound[100]).abs() < 0.001);
    }

    #[test]
    fn resampling_keeps_the_length() {
        let sound = tone(48_000, 1.0);
        assert_eq!(resample(&sound, 48_000, 16_000).len(), 16_000);
        assert_eq!(resample(&sound, 48_000, 48_000).len(), 48_000);
        let up = resample(&tone(16_000, 1.0), 16_000, 48_000);
        assert_eq!(up.len(), 48_000);
        assert!(up.iter().all(|s| s.abs() <= 0.51));
    }

    #[test]
    fn opus_round_trip() {
        let sound = tone(48_000, 0.2);
        let mut encoder = OpusEncoder::new(1).expect("encoder");
        let mut decoder = OpusDecoder::new(1).expect("decoder");
        let mut out = Vec::new();
        for frame in sound.as_chunks::<{ OpusEncoder::FRAME }>().0 {
            let packet = encoder.encode(frame).expect("encode");
            assert!(!packet.is_empty() && packet.len() < 400);
            out.extend(decoder.decode(&packet).expect("decode"));
        }
        assert_eq!(
            out.len(),
            sound.len() / OpusEncoder::FRAME * OpusEncoder::FRAME
        );
        // The tone is still there (not silence).
        let energy: f32 =
            out[4800..].iter().map(|s| s * s).sum::<f32>() / (out.len() - 4800) as f32;
        assert!(energy > 0.05, "energy {energy}");
        // A lost packet is concealed instead of failing.
        assert_eq!(decoder.decode(&[]).expect("conceal").len(), 960);
    }
}

#[cfg(test)]
mod format_tests {
    use super::decode;

    /// What browsers record (made with ffmpeg: 0.6 s of a 440 Hz tone).
    #[test]
    fn browser_recordings_are_decoded() {
        for (name, bytes) in [
            (
                "voice.webm",
                &include_bytes!("../tests/fixtures/voice.webm")[..],
            ),
            (
                "voice.ogg",
                &include_bytes!("../tests/fixtures/voice.ogg")[..],
            ),
            (
                "voice.m4a",
                &include_bytes!("../tests/fixtures/voice.m4a")[..],
            ),
            (
                "voice.mp3",
                &include_bytes!("../tests/fixtures/voice.mp3")[..],
            ),
        ] {
            let pcm = decode(bytes.to_vec(), name).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(
                (pcm.seconds() - 0.6).abs() < 0.15,
                "{name}: {} s",
                pcm.seconds()
            );
            let mono = pcm.mono();
            let energy: f32 = mono.iter().map(|s| s * s).sum::<f32>() / mono.len() as f32;
            assert!(energy > 0.001, "{name}: silent ({energy})");
        }
    }
}
