//! Cleans the microphone during calls: removes the echo of what the
//! speakers play, damps background noise and evens out the volume
//! (a Rust port of the WebRTC audio processing, like browsers use).

use sonora::{
    config::{EchoCanceller, GainController2, HighPassFilter, NoiseSuppression},
    AudioProcessing, Config, StreamConfig,
};

/// The sample rate both sides are fed with.
pub const RATE: u32 = 48_000;
/// The processing works on pieces of 10 ms.
const CHUNK: usize = RATE as usize / 100;

pub struct Cleaner {
    processing: AudioProcessing,
    /// Played sound that does not fill a whole piece yet.
    played: Vec<f32>,
    scratch: Vec<f32>,
}

impl Default for Cleaner {
    fn default() -> Self {
        Self::new()
    }
}

impl Cleaner {
    pub fn new() -> Self {
        let config = Config {
            high_pass_filter: Some(HighPassFilter::default()),
            echo_canceller: Some(EchoCanceller::default()),
            noise_suppression: Some(NoiseSuppression::default()),
            gain_controller2: Some(GainController2::default()),
            ..Default::default()
        };
        let processing = AudioProcessing::builder()
            .config(config)
            .capture_config(StreamConfig::new(RATE, 1))
            .render_config(StreamConfig::new(RATE, 1))
            .build();
        Self {
            processing,
            played: Vec::new(),
            scratch: vec![0.0; CHUNK],
        }
    }

    /// Tells what the speakers are playing right now (mono, 48 kHz).
    pub fn played(&mut self, samples: &[f32]) {
        self.played.extend_from_slice(samples);
        let whole = self.played.len() / CHUNK * CHUNK;
        for chunk in self.played[..whole].chunks(CHUNK) {
            let _ = self
                .processing
                .process_render_f32(&[chunk], &mut [&mut self.scratch[..]]);
        }
        self.played.drain(..whole);
    }

    /// Cleans what the microphone recorded (mono, 48 kHz, a multiple of 10 ms).
    pub fn recorded(&mut self, samples: &mut [f32]) {
        for chunk in samples.chunks_mut(CHUNK) {
            if chunk.len() != CHUNK {
                break;
            }
            if self
                .processing
                .process_capture_f32(&[&*chunk], &mut [&mut self.scratch[..]])
                .is_ok()
            {
                chunk.copy_from_slice(&self.scratch);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn energy(samples: &[f32]) -> f32 {
        samples.iter().map(|s| s * s).sum::<f32>() / samples.len() as f32
    }

    /// Something like speech: noise that swells and fades, with pauses.
    fn far_end(seconds: usize) -> Vec<f32> {
        let mut state = 12_345u32;
        let mut smooth = 0.0f32;
        (0..RATE as usize * seconds)
            .map(|i| {
                let t = i as f32 / RATE as f32;
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                let noise = (state >> 16) as f32 / 32_768.0 - 1.0;
                // A simple low-pass: most of the energy below a few kHz.
                smooth += 0.25 * (noise - smooth);
                let swell = (0.5 + 0.5 * (t * 2.0 * std::f32::consts::PI * 1.3).sin()).powi(2);
                0.5 * swell * smooth
            })
            .collect()
    }

    #[test]
    fn the_echo_of_the_speakers_is_removed() {
        let far = far_end(8);
        // The microphone hears the speakers 40 ms later and quieter.
        let delay = RATE as usize * 40 / 1000;
        let mut cleaner = Cleaner::new();
        let mut before = Vec::new();
        let mut after = Vec::new();
        for (index, chunk) in far.chunks(CHUNK).enumerate() {
            if chunk.len() != CHUNK {
                break;
            }
            cleaner.played(chunk);
            let start = index * CHUNK;
            let mut heard: Vec<f32> = (start..start + CHUNK)
                .map(|i| {
                    if i >= delay {
                        0.5 * far[i - delay]
                    } else {
                        0.0
                    }
                })
                .collect();
            before.extend_from_slice(&heard);
            cleaner.recorded(&mut heard);
            after.extend_from_slice(&heard);
        }
        // After a few seconds of learning nearly nothing is left.
        let tail = RATE as usize * 5;
        let (raw, cleaned) = (energy(&before[tail..]), energy(&after[tail..]));
        assert!(cleaned < raw / 100.0, "echo before {raw}, after {cleaned}");
    }
}
