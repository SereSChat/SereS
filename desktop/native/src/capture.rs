//! Pictures for calls: the camera and the screen.
//!
//! On Windows the camera comes from Media Foundation (nokhwa) and the screen
//! from the desktop (xcap). Elsewhere there is only a moving test picture
//! (`SERES_TEST_VIDEO=1`), used by the tests.

use crate::calls::{FrameSource, VideoKind};

/// Opens the camera or the screen. Call it on the thread that will read the pictures.
pub fn open(kind: VideoKind) -> Result<FrameSource, String> {
    if std::env::var_os("SERES_TEST_VIDEO").is_some() {
        return Ok(test_picture());
    }
    platform::open(kind)
}

/// Coloured bars that move, 320×240.
fn test_picture() -> FrameSource {
    let mut tick = 0usize;
    Box::new(move || {
        tick += 1;
        let (width, height) = (320usize, 240usize);
        let mut rgba = vec![255u8; width * height * 4];
        for y in 0..height {
            for x in 0..width {
                let band = ((x + tick * 4) / 40) % 3;
                let at = (y * width + x) * 4;
                rgba[at] = if band == 0 { 230 } else { 20 };
                rgba[at + 1] = if band == 1 { 230 } else { 20 };
                rgba[at + 2] = if band == 2 { 230 } else { 20 };
            }
        }
        Ok(Some((width, height, rgba)))
    })
}

#[cfg(windows)]
mod platform {
    use super::*;
    use crate::i18n::t;

    pub fn open(kind: VideoKind) -> Result<FrameSource, String> {
        match kind {
            VideoKind::Camera => camera(),
            VideoKind::Screen => screen(),
        }
    }

    fn camera() -> Result<FrameSource, String> {
        use nokhwa::{
            pixel_format::RgbAFormat,
            utils::{
                CameraFormat, CameraIndex, FrameFormat, RequestedFormat, RequestedFormatType,
                Resolution,
            },
            Camera,
        };
        let wanted = CameraFormat::new(Resolution::new(1280, 720), FrameFormat::MJPEG, 30);
        let mut camera = Camera::new(
            CameraIndex::Index(0),
            RequestedFormat::new::<RgbAFormat>(RequestedFormatType::Closest(wanted)),
        )
        .or_else(|_| {
            Camera::new(
                CameraIndex::Index(0),
                RequestedFormat::new::<RgbAFormat>(RequestedFormatType::AbsoluteHighestFrameRate),
            )
        })
        .map_err(|e| {
            crate::log::warn(&format!("camera: {e}"));
            t("call.noCamera")
        })?;
        camera.open_stream().map_err(|e| {
            crate::log::warn(&format!("camera: {e}"));
            t("call.noCamera")
        })?;
        let mut failures = 0;
        Ok(Box::new(move || {
            let picture = camera
                .frame()
                .and_then(|frame| frame.decode_image::<RgbAFormat>());
            match picture {
                Ok(image) => {
                    failures = 0;
                    let (width, height) = (image.width() as usize, image.height() as usize);
                    Ok(Some((width, height, image.into_raw())))
                }
                Err(e) => {
                    failures += 1;
                    if failures > 30 {
                        crate::log::warn(&format!("camera: {e}"));
                        return Err(t("call.noCamera"));
                    }
                    Ok(None)
                }
            }
        }))
    }

    /// The screen the SereS window is not hiding: the primary monitor.
    fn screen() -> Result<FrameSource, String> {
        let failed = |e: xcap::XCapError| {
            crate::log::warn(&format!("screen: {e}"));
            t("call.noScreen")
        };
        let monitors = xcap::Monitor::all().map_err(failed)?;
        let monitor = monitors
            .iter()
            .find(|m| m.is_primary().unwrap_or(false))
            .or(monitors.first())
            .cloned()
            .ok_or_else(|| t("call.noScreen"))?;
        // Fails early when the screen can't be captured at all.
        monitor.capture_image().map_err(failed)?;
        let mut failures = 0;
        Ok(Box::new(move || match monitor.capture_image() {
            Ok(image) => {
                failures = 0;
                let (width, height) = (image.width() as usize, image.height() as usize);
                Ok(Some((width, height, image.into_raw())))
            }
            Err(e) => {
                failures += 1;
                if failures > 30 {
                    crate::log::warn(&format!("screen: {e}"));
                    return Err(t("call.noScreen"));
                }
                Ok(None)
            }
        }))
    }
}

#[cfg(not(windows))]
mod platform {
    use super::*;

    pub fn open(kind: VideoKind) -> Result<FrameSource, String> {
        Err(crate::i18n::t(match kind {
            VideoKind::Camera => "call.noCamera",
            VideoKind::Screen => "call.noScreen",
        }))
    }
}
