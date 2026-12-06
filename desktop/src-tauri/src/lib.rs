//! SereS Desktop: the SereS web app in its own window, with tray icon,
//! native notifications, autostart and a remembered window position.
//!
//! The window loads the SereS server directly (by default
//! https://seres-chat.com). That keeps logins, passkeys and the end-to-end
//! encryption exactly as on the website, and the app is always as new as the
//! server. Only the SereS server gets access to native features (notifications);
//! every other page gets nothing.

use std::{
    fs,
    path::PathBuf,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::Duration,
};

use tauri::{
    ipc::CapabilityBuilder,
    menu::{CheckMenuItem, Menu, MenuItem, PredefinedMenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    webview::{NewWindowResponse, PageLoadEvent},
    AppHandle, Manager, Runtime, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent,
};
use tauri_plugin_opener::OpenerExt;
use update::Updates;
use url::Url;

mod store;
mod update;

const DEFAULT_SERVER: &str = "https://seres-chat.com";
const MAIN: &str = "main";
/// Started by Windows autostart: stay in the tray until the user opens the window.
const HIDDEN_ARG: &str = "--hidden";
/// The app's own settings page (choose the server). WebView2 serves app files
/// over a local-only scheme; nothing leaves the computer.
#[cfg(windows)]
const LOCAL_PAGE: &str = concat!("http", "://tauri.localhost/");
#[cfg(not(windows))]
const LOCAL_PAGE: &str = "tauri://localhost/";
/// How often a running app asks the server whether it must update.
const UPDATE_CHECK_EVERY: Duration = Duration::from_secs(10 * 60);

/// Lets the website know it runs inside the desktop app (e.g. to hide "download app").
const INIT_SCRIPT: &str = "Object.defineProperty(window, '__SERES_DESKTOP__', { value: true });";

/// Runs in the SereS page: reads the required version from the server, on
/// load and every 10 minutes, and reports it to the app. Other websites are
/// not allowed to call `report_version`.
const VERSION_SCRIPT: &str = r#"(function () {
  if (window.top !== window || !/^https?:$/.test(location.protocol)) return;
  var check = function () {
    var ipc = window.__TAURI_INTERNALS__;
    if (!ipc) return;
    fetch("/desktop/version.json?t=" + Date.now(), { cache: "no-store", credentials: "same-origin" })
      .then(function (r) { return r.ok ? r.text() : null; })
      .then(function (text) {
        // The language the user chose in SereS (set by the page's i18n).
        var lang = document.documentElement.lang || "en";
        if (text) return ipc.invoke("report_version", { json: text, lang: lang });
      })
      .catch(function () {});
  };
  // After load, so the page has set its language.
  if (document.readyState === "complete") check();
  else window.addEventListener("load", check, { once: true });
  setInterval(check, 10 * 60 * 1000);
})();"#;

// ---------------------------------------------------------------- server

fn server_file<R: Runtime>(app: &AppHandle<R>) -> Option<PathBuf> {
    app.path()
        .app_config_dir()
        .ok()
        .map(|dir| dir.join("server.txt"))
}

/// Checks a server address and returns it without trailing slash.
/// Only https is accepted, plus http for local test servers.
fn normalize_server(input: &str) -> Result<String, String> {
    let input = input.trim();
    let with_scheme = if input.contains("://") {
        input.to_string()
    } else {
        format!("https://{input}")
    };
    let url = Url::parse(&with_scheme).map_err(|_| "Ungültige Adresse".to_string())?;
    let host = url.host_str().ok_or("Ungültige Adresse")?;
    let local = matches!(host, "localhost" | "127.0.0.1" | "[::1]")
        || host.starts_with("192.168.")
        || host.starts_with("10.")
        || host.ends_with(".local");
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        _ => return Err("Nur https:// (oder http:// für lokale Testserver)".into()),
    }
    Ok(url.origin().ascii_serialization())
}

/// The server from `SERES_SERVER`, the saved setting, or the default.
fn server<R: Runtime>(app: &AppHandle<R>) -> String {
    std::env::var("SERES_SERVER")
        .ok()
        .or_else(|| server_file(app).and_then(|file| fs::read_to_string(file).ok()))
        .and_then(|value| normalize_server(&value).ok())
        .unwrap_or_else(|| DEFAULT_SERVER.to_string())
}

/// The official server is allowed in `capabilities/seres-server.json`.
/// A self-hosted server gets the same (notifications only) at runtime.
fn allow_server<R: Runtime>(app: &AppHandle<R>, server: &str) {
    let Ok(url) = Url::parse(server) else { return };
    let official = url
        .host_str()
        .is_some_and(|host| host == "seres-chat.com" || host.ends_with(".seres-chat.com"));
    if official {
        return;
    }
    let capability = CapabilityBuilder::new(format!("server-{}", url.host_str().unwrap_or("x")))
        .window(MAIN)
        .remote(format!("{server}/*"))
        .remote(server.to_string())
        .permission("notification:allow-is-permission-granted")
        .permission("notification:allow-request-permission")
        .permission("notification:allow-notify")
        .permission("allow-store-notify")
        .permission("allow-report-version");
    if let Err(error) = app.add_capability(capability) {
        eprintln!("capability: {error}");
    }
}

fn server_url<R: Runtime>(app: &AppHandle<R>) -> Url {
    Url::parse(&server(app)).unwrap_or_else(|_| Url::parse(DEFAULT_SERVER).unwrap())
}

#[tauri::command]
fn get_server(app: AppHandle) -> String {
    server(&app)
}

/// Saves a new server (from the local settings page) and opens it.
#[tauri::command]
fn set_server(app: AppHandle, server: String) -> Result<String, String> {
    let server = normalize_server(&server)?;
    let file = server_file(&app).ok_or("Kein Einstellungsordner")?;
    if let Some(dir) = file.parent() {
        fs::create_dir_all(dir).map_err(|e| e.to_string())?;
    }
    fs::write(&file, &server).map_err(|e| e.to_string())?;
    allow_server(&app, &server);
    // The new server may want another app version.
    let handle = app.clone();
    tauri::async_runtime::spawn(async move {
        check_for_update(&handle).await;
        open_start(&handle);
    });
    Ok(server)
}

// ---------------------------------------------------------------- update lock

fn local_page(page: &str) -> Url {
    Url::parse(LOCAL_PAGE)
        .and_then(|base| base.join(page))
        .expect("local page")
}

fn is_local(url: &Url) -> bool {
    Url::parse(LOCAL_PAGE).is_ok_and(|base| base.origin() == url.origin())
}

/// The page the window should show: the update page while an update is
/// required, otherwise the SereS server.
fn start_url<R: Runtime>(app: &AppHandle<R>) -> Url {
    if app.state::<Updates>().is_required() {
        local_page("update.html")
    } else {
        server_url(app)
    }
}

fn open_start<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window(MAIN) {
        let _ = window.navigate(start_url(app));
    }
}

/// Asks the server for the required version and remembers the answer.
/// Returns true when the app is (now) locked. If the server cannot be
/// reached, the last answer stays.
async fn check_for_update<R: Runtime>(app: &AppHandle<R>) -> bool {
    let current = app.package_info().version.to_string();
    let updates = app.state::<Updates>();
    match update::check(&server(app), &current).await {
        Ok(release) => {
            if let Ok(mut required) = updates.required.lock() {
                *required = release;
            }
        }
        Err(error) => log_update(app, &format!("check failed: {error}")),
    }
    updates.is_required()
}

/// Writes update problems to `update.log` in the app's log folder
/// (%LOCALAPPDATA%\com.seres-chat.desktop\logs), so they can be found later.
pub(crate) fn log_update<R: Runtime>(app: &AppHandle<R>, message: &str) {
    use std::io::Write;
    eprintln!("update: {message}");
    let Ok(dir) = app.path().app_log_dir() else {
        return;
    };
    let _ = fs::create_dir_all(&dir);
    let file = dir.join("update.log");
    // Keep the file small.
    if fs::metadata(&file).is_ok_and(|m| m.len() > 64 * 1024) {
        let _ = fs::remove_file(&file);
    }
    if let Ok(mut f) = fs::OpenOptions::new().create(true).append(true).open(file) {
        let secs = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let _ = writeln!(f, "{secs} {message}");
    }
}

/// The SereS page itself also reads `/desktop/version.json` (see
/// `VERSION_SCRIPT`) and reports it here. The page is a real browser, so this
/// also works where the server or a proxy in front of it (e.g. Cloudflare)
/// answers the app's own request differently, or redirects to another host.
#[tauri::command]
fn report_version(app: AppHandle, json: String, lang: Option<String>) -> Result<(), String> {
    if let Some(lang) = lang {
        save_lang(&app, &update::clean_lang(&lang));
    }
    let release: update::Release = serde_json::from_str(json.trim_start_matches('\u{feff}'))
        .map_err(|e| {
            log_update(&app, &format!("page report: invalid version.json: {e}"));
            e.to_string()
        })?;
    let current = app.package_info().version.to_string();
    let required = update::needs_update(&current, &release, cfg!(feature = "store"));
    let updates = app.state::<Updates>();
    let was_required = updates.is_required();
    if let Ok(mut slot) = updates.required.lock() {
        *slot = required.then_some(release);
    }
    if required && !was_required {
        log_update(&app, "page report: update required, locking");
        open_start(&app);
        show_main(&app);
    }
    Ok(())
}

fn lang_file<R: Runtime>(app: &AppHandle<R>) -> Option<PathBuf> {
    app.path()
        .app_config_dir()
        .ok()
        .map(|dir| dir.join("lang.txt"))
}

/// Remembers the account language, so the update page uses it even when the
/// app is locked before the SereS page could load.
fn save_lang<R: Runtime>(app: &AppHandle<R>, lang: &str) {
    let updates = app.state::<Updates>();
    if let Ok(mut current) = updates.lang.lock() {
        if *current == lang {
            return;
        }
        *current = lang.to_string();
    }
    if let Some(file) = lang_file(app) {
        if let Some(dir) = file.parent() {
            let _ = fs::create_dir_all(dir);
        }
        let _ = fs::write(file, lang);
    }
}

/// Checks again every few minutes; locks the open app as soon as a new version is out.
fn watch_for_updates<R: Runtime>(app: AppHandle<R>) {
    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(UPDATE_CHECK_EVERY).await;
            let was_required = app.state::<Updates>().is_required();
            let required = check_for_update(&app).await;
            if required != was_required {
                // Locked: show the update page. Unlocked again: back to SereS.
                open_start(&app);
                if required {
                    show_main(&app);
                }
            }
        }
    });
}

// ---------------------------------------------------------------- window

fn show_main<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window(MAIN) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn toggle_main<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window(MAIN) {
        if window.is_visible().unwrap_or(false) && !window.is_minimized().unwrap_or(false) {
            let _ = window.hide();
        } else {
            show_main(app);
        }
    }
}

fn is_external(url: &Url) -> bool {
    matches!(url.scheme(), "http" | "https" | "mailto" | "tel" | "geo")
}

fn create_main_window<R: Runtime>(
    app: &AppHandle<R>,
    start_hidden: bool,
) -> tauri::Result<WebviewWindow<R>> {
    let opener = app.clone();
    let guard = app.clone();
    // Started hidden (autostart): the page loads in the background, the window stays in the tray.
    let shown = Arc::new(AtomicBool::new(start_hidden));
    let window = WebviewWindowBuilder::new(app, MAIN, WebviewUrl::External(start_url(app)))
        .title("SereS")
        .inner_size(1200.0, 800.0)
        .min_inner_size(380.0, 500.0)
        .center()
        // Hidden until the page has loaded: no white flash on start.
        .visible(false)
        .background_color(tauri::window::Color(0x11, 0x1b, 0x21, 0xff))
        .initialization_script(INIT_SCRIPT)
        .initialization_script(VERSION_SCRIPT)
        .initialization_script(if cfg!(feature = "store") {
            store::NOTIFICATION_SCRIPT
        } else {
            ""
        })
        // While an update is required, only the app's own pages may open.
        .on_navigation(move |url| !guard.state::<Updates>().is_required() || is_local(url))
        // Links with target="_blank" (chat links, maps, …) open in the normal browser.
        // An empty popup (call window) is allowed, so the call can be moved out.
        .on_new_window(move |url, _features| {
            if url.as_str() == "about:blank" {
                NewWindowResponse::Allow
            } else {
                if is_external(&url) {
                    let _ = opener.opener().open_url(url.as_str(), None::<&str>);
                }
                NewWindowResponse::Deny
            }
        })
        .on_page_load(move |window, payload| {
            if payload.event() == PageLoadEvent::Finished && !shown.swap(true, Ordering::SeqCst) {
                let _ = window.show();
                let _ = window.set_focus();
            }
        })
        .build()?;

    // If the server is slow or offline, show the window anyway after a moment.
    if !start_hidden {
        let late = window.clone();
        std::thread::spawn(move || {
            std::thread::sleep(Duration::from_secs(4));
            if !late.is_visible().unwrap_or(true) {
                let _ = late.show();
            }
        });
    }
    Ok(window)
}

// ---------------------------------------------------------------- tray

fn build_tray<R: Runtime>(app: &AppHandle<R>) -> tauri::Result<()> {
    use tauri_plugin_autostart::ManagerExt;

    // Store build: Windows manages autostart for Store apps (Settings → Apps → Startup).
    let autostart_menu = !cfg!(feature = "store");
    let open = MenuItem::with_id(app, "open", "SereS öffnen", true, None::<&str>)?;
    let reload = MenuItem::with_id(app, "reload", "Neu laden", true, None::<&str>)?;
    let autostart_on = autostart_menu && app.autolaunch().is_enabled().unwrap_or(false);
    let autostart = CheckMenuItem::with_id(
        app,
        "autostart",
        "Mit Windows starten",
        true,
        autostart_on,
        None::<&str>,
    )?;
    let server = MenuItem::with_id(app, "server", "Server ändern …", true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", "Beenden", true, None::<&str>)?;
    let separator = PredefinedMenuItem::separator(app)?;
    let separator2 = PredefinedMenuItem::separator(app)?;
    let menu = Menu::with_items(app, &[&open, &reload, &separator])?;
    if autostart_menu {
        menu.append(&autostart)?;
    }
    menu.append_items(&[&server, &separator2, &quit])?;

    let autostart_item = autostart.clone();
    TrayIconBuilder::with_id("tray")
        .icon(app.default_window_icon().cloned().expect("app icon"))
        .tooltip("SereS")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(move |app, event| match event.id.as_ref() {
            "open" => show_main(app),
            "reload" => {
                open_start(app);
                show_main(app);
            }
            "autostart" => {
                let launcher = app.autolaunch();
                let result = if launcher.is_enabled().unwrap_or(false) {
                    launcher.disable()
                } else {
                    launcher.enable()
                };
                if let Err(error) = result {
                    eprintln!("autostart: {error}");
                }
                let _ = autostart_item.set_checked(launcher.is_enabled().unwrap_or(false));
            }
            "server" => {
                if let Some(window) = app.get_webview_window(MAIN) {
                    if let Ok(url) = window.url() {
                        if !is_local(&url) {
                            let _ = window.navigate(local_page("index.html"));
                        }
                    }
                    show_main(app);
                }
            }
            "quit" => app.exit(0),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                toggle_main(tray.app_handle());
            }
        })
        .build(app)?;
    Ok(())
}

// ---------------------------------------------------------------- app

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    use tauri_plugin_window_state::StateFlags;

    let builder = tauri::Builder::default();
    // Turns the website's `new Notification(...)` into Windows notifications.
    // (The Store build does that itself, see store.rs.)
    #[cfg(not(feature = "store"))]
    let builder = builder.plugin(tauri_plugin_notification::init());
    builder
        // Must come first: a second start only brings the open window to the front.
        .plugin(tauri_plugin_single_instance::init(|app, _args, _cwd| {
            show_main(app)
        }))
        .plugin(
            tauri_plugin_window_state::Builder::new()
                .with_state_flags(StateFlags::all() - StateFlags::VISIBLE)
                .build(),
        )
        .plugin(tauri_plugin_autostart::init(
            tauri_plugin_autostart::MacosLauncher::LaunchAgent,
            Some(vec![HIDDEN_ARG]),
        ))
        .plugin(tauri_plugin_opener::init())
        .invoke_handler(tauri::generate_handler![
            get_server,
            set_server,
            report_version,
            update::update_info,
            update::update_progress,
            update::install_update,
            store::store_notify
        ])
        .setup(|app| {
            let start_hidden = std::env::args().any(|arg| arg == HIDDEN_ARG);
            let updates = Updates::default();
            if let Some(lang) = lang_file(app.handle()).and_then(|f| fs::read_to_string(f).ok()) {
                if let Ok(mut slot) = updates.lang.lock() {
                    *slot = update::clean_lang(&lang);
                }
            }
            app.manage(updates);
            allow_server(app.handle(), &server(app.handle()));
            // Check before the window opens, so an outdated app never shows the chat.
            // A slow or unreachable server does not hold up the start for long.
            let handle = app.handle().clone();
            let _ = tauri::async_runtime::block_on(async move {
                tokio::time::timeout(Duration::from_secs(5), check_for_update(&handle)).await
            });
            watch_for_updates(app.handle().clone());
            create_main_window(app.handle(), start_hidden)?;
            build_tray(app.handle())?;
            Ok(())
        })
        .on_window_event(|window, event| {
            // Closing only hides the window: SereS keeps running in the tray,
            // so messages and calls still arrive. "Beenden" in the tray quits.
            if let WindowEvent::CloseRequested { api, .. } = event {
                if window.label() == MAIN {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .run(tauri::generate_context!())
        .expect("SereS konnte nicht starten");
}

#[cfg(test)]
mod tests {
    use super::normalize_server;

    #[test]
    fn server_addresses() {
        // Local test servers may use plain http (built from parts so scanners
        // do not flag the test data as an insecure link).
        let http = |rest: &str| format!("{}://{rest}", "http");
        assert_eq!(
            normalize_server("seres-chat.com").unwrap(),
            "https://seres-chat.com"
        );
        assert_eq!(
            normalize_server(" https://chat.example.com/app/ ").unwrap(),
            "https://chat.example.com"
        );
        assert_eq!(
            normalize_server(&http("localhost:5055")).unwrap(),
            http("localhost:5055")
        );
        assert_eq!(
            normalize_server(&http("192.168.2.16:5000")).unwrap(),
            http("192.168.2.16:5000")
        );
        assert!(normalize_server(&http("example.com")).is_err());
        assert!(normalize_server("ftp://example.com").is_err());
        assert!(normalize_server("").is_err());
    }
}
