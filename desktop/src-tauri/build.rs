fn main() {
    // The app's own commands (server setting) get permissions, so only the
    // local settings page may call them, never a website.
    tauri_build::try_build(
        tauri_build::Attributes::new()
            .app_manifest(tauri_build::AppManifest::new().commands(&["get_server", "set_server"])),
    )
    .expect("tauri build");
}
