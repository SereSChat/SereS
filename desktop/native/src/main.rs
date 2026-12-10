// No console window on Windows.
#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use eframe::egui;
use seres_native::{app::SeresApp, i18n, log, platform, storage::Storage};

fn main() -> eframe::Result {
    let hidden = std::env::args().any(|a| a == "--hidden");
    if !platform::single_instance() {
        return Ok(());
    }
    let storage = Storage::open();
    log::init(storage.log_path());
    log::info(&format!("SereS {} starting", env!("CARGO_PKG_VERSION")));
    platform::register_app();
    let mut settings = storage.load_settings();
    // Fixed server: older versions could pick another one.
    if settings.server != seres_native::storage::DEFAULT_SERVER {
        settings.server = seres_native::storage::DEFAULT_SERVER.into();
        storage.save_settings(&settings);
    }
    // Development builds only: a local test server.
    #[cfg(debug_assertions)]
    if let Some(server) = std::env::var("SERES_DEV_SERVER")
        .ok()
        .and_then(|s| seres_native::api::clean_server(&s))
    {
        settings.server = server;
    }
    i18n::set_lang(i18n::Lang::parse(&settings.lang).unwrap_or_else(i18n::system_lang));

    let icon = image::load_from_memory(include_bytes!("../assets/icon-256.png"))
        .ok()
        .map(|i| {
            let rgba = i.to_rgba8();
            let (w, h) = rgba.dimensions();
            egui::IconData {
                rgba: rgba.into_raw(),
                width: w,
                height: h,
            }
        });
    let mut viewport = egui::ViewportBuilder::default()
        .with_title("SereS")
        .with_app_id("seres")
        .with_inner_size([1100.0, 720.0])
        .with_min_inner_size([720.0, 480.0])
        .with_drag_and_drop(true);
    if let Some(icon) = icon {
        viewport = viewport.with_icon(icon);
    }
    let options = eframe::NativeOptions {
        viewport,
        persist_window: true,
        persistence_path: Some(storage.dir().join("window.ron")),
        ..Default::default()
    };
    eframe::run_native(
        "SereS",
        options,
        Box::new(move |cc| Ok(Box::new(SeresApp::new(cc, storage, settings, hidden)))),
    )
}
