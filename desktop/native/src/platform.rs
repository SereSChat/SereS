//! Windows integration: notifications, autostart, single instance, showing
//! and hiding the window from the tray. Other systems (development builds)
//! get no-ops, so the app still runs there.

use std::sync::{Mutex, OnceLock};

type ClickHandler = Box<dyn Fn(String) + Send + Sync>;
type ReplyHandler = Box<dyn Fn(String, String) + Send + Sync>;

fn reply_handler() -> &'static Mutex<Option<ReplyHandler>> {
    static HANDLER: OnceLock<Mutex<Option<ReplyHandler>>> = OnceLock::new();
    HANDLER.get_or_init(|| Mutex::new(None))
}

/// Called with the chat id and the text typed into a notification's reply
/// field. The window stays where it is (hidden or in the background).
pub fn on_notification_reply(handler: impl Fn(String, String) + Send + Sync + 'static) {
    if let Ok(mut h) = reply_handler().lock() {
        *h = Some(Box::new(handler));
    }
}

#[allow(dead_code)]
fn replied(chat_id: String, text: String) {
    let text = text.trim().to_string();
    if chat_id.is_empty() || text.is_empty() {
        return;
    }
    if let Ok(h) = reply_handler().lock() {
        if let Some(handler) = h.as_ref() {
            handler(chat_id, text);
        }
    }
}

/// The reply field of a message notification.
pub struct ReplyField {
    pub placeholder: String,
    pub button: String,
}

fn click_handler() -> &'static Mutex<Option<ClickHandler>> {
    static HANDLER: OnceLock<Mutex<Option<ClickHandler>>> = OnceLock::new();
    HANDLER.get_or_init(|| Mutex::new(None))
}

/// Called with the chat id when a notification is clicked.
pub fn on_notification_click(handler: impl Fn(String) + Send + Sync + 'static) {
    if let Ok(mut h) = click_handler().lock() {
        *h = Some(Box::new(handler));
    }
}

#[allow(dead_code)]
fn clicked(chat_id: String) {
    if let Ok(h) = click_handler().lock() {
        if let Some(handler) = h.as_ref() {
            handler(chat_id);
        }
    }
}

pub const APP_ID: &str = "com.seres-chat.native";

#[cfg(windows)]
mod win {
    use std::sync::{
        atomic::{AtomicIsize, Ordering},
        Mutex, OnceLock,
    };

    use windows::{
        core::{Interface, HSTRING, PCWSTR},
        Data::Xml::Dom::XmlDocument,
        Foundation::TypedEventHandler,
        Win32::{
            Foundation::{GetLastError, ERROR_ALREADY_EXISTS, HWND},
            System::{
                Registry::{
                    RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegSetValueExW, HKEY,
                    HKEY_CURRENT_USER, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ,
                },
                Threading::CreateMutexW,
            },
            UI::{
                Shell::{SetCurrentProcessExplicitAppUserModelID, ShellExecuteW},
                WindowsAndMessaging::{
                    FindWindowW, IsIconic, SetForegroundWindow, ShowWindow, SW_HIDE, SW_RESTORE,
                    SW_SHOW, SW_SHOWNORMAL,
                },
            },
        },
        UI::Notifications::{ToastActivatedEventArgs, ToastNotification, ToastNotificationManager},
    };

    use super::{ReplyField, APP_ID};

    /// Id of the text field and arguments of the send button in the toast.
    const REPLY_INPUT: &str = "reply";
    const REPLY_ACTION: &str = "action=reply";

    pub const WINDOW_TITLE: &str = "SereS";

    static HWND_VALUE: AtomicIsize = AtomicIsize::new(0);

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn set_string(root: HKEY, path: &str, name: &str, value: &str) -> bool {
        unsafe {
            let mut key = HKEY::default();
            let path_w = wide(path);
            if RegCreateKeyExW(
                root,
                PCWSTR(path_w.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut key,
                None,
            )
            .is_err()
            {
                return false;
            }
            let name_w = wide(name);
            let value_w = wide(value);
            let bytes =
                std::slice::from_raw_parts(value_w.as_ptr() as *const u8, value_w.len() * 2);
            let ok =
                RegSetValueExW(key, PCWSTR(name_w.as_ptr()), None, REG_SZ, Some(bytes)).is_ok();
            let _ = RegCloseKey(key);
            ok
        }
    }

    fn delete_value(root: HKEY, path: &str, name: &str) {
        unsafe {
            let mut key = HKEY::default();
            let path_w = wide(path);
            if RegCreateKeyExW(
                root,
                PCWSTR(path_w.as_ptr()),
                None,
                PCWSTR::null(),
                REG_OPTION_NON_VOLATILE,
                KEY_WRITE,
                None,
                &mut key,
                None,
            )
            .is_ok()
            {
                let name_w = wide(name);
                let _ = RegDeleteValueW(key, PCWSTR(name_w.as_ptr()));
                let _ = RegCloseKey(key);
            }
        }
    }

    /// Lets Windows show notifications of an app that is not from the Store.
    pub fn register_app() {
        // Store build: Windows uses the identity of the installed package.
        if cfg!(feature = "store") {
            return;
        }
        let path = format!("Software\\Classes\\AppUserModelId\\{APP_ID}");
        set_string(HKEY_CURRENT_USER, &path, "DisplayName", "SereS");
        if let Ok(exe) = std::env::current_exe() {
            let icon = exe.with_file_name("seres.ico");
            if icon.exists() {
                set_string(HKEY_CURRENT_USER, &path, "IconUri", &icon.to_string_lossy());
            }
        }
        unsafe {
            let _ = SetCurrentProcessExplicitAppUserModelID(&HSTRING::from(APP_ID));
        }
    }

    pub fn set_autostart(enabled: bool) {
        // Store build: the package can't write the Run key (see app.rs).
        if cfg!(feature = "store") {
            return;
        }
        let path = "Software\\Microsoft\\Windows\\CurrentVersion\\Run";
        if enabled {
            if let Ok(exe) = std::env::current_exe() {
                set_string(
                    HKEY_CURRENT_USER,
                    path,
                    "SereS Native",
                    &format!("\"{}\" --hidden", exe.to_string_lossy()),
                );
            }
        } else {
            delete_value(HKEY_CURRENT_USER, path, "SereS Native");
        }
    }

    fn escape(text: &str) -> String {
        text.chars()
            .take(300)
            .map(|c| match c {
                '&' => "&amp;".to_string(),
                '<' => "&lt;".to_string(),
                '>' => "&gt;".to_string(),
                '"' => "&quot;".to_string(),
                '\'' => "&apos;".to_string(),
                c if c.is_control() && c != '\n' => String::new(),
                c => c.to_string(),
            })
            .collect()
    }

    fn keep() -> &'static Mutex<Vec<ToastNotification>> {
        static KEEP: OnceLock<Mutex<Vec<ToastNotification>>> = OnceLock::new();
        KEEP.get_or_init(|| Mutex::new(Vec::new()))
    }

    /// The text typed into the reply field, if the send button was pressed.
    fn reply_text(args: Option<&windows::core::IInspectable>) -> Option<String> {
        let args: ToastActivatedEventArgs = args?.cast().ok()?;
        if args.Arguments().ok()?.to_string_lossy() != REPLY_ACTION {
            return None;
        }
        let value = args
            .UserInput()
            .ok()?
            .Lookup(&HSTRING::from(REPLY_INPUT))
            .ok()?;
        let text = value
            .cast::<windows::Foundation::IPropertyValue>()
            .ok()?
            .GetString()
            .ok()?;
        Some(text.to_string_lossy())
    }

    pub fn notify(title: &str, body: &str, chat_id: &str, reply: Option<ReplyField>) {
        // Enter in the field sends too (hint-inputId ties the button to it).
        let actions = match &reply {
            Some(field) if !chat_id.is_empty() => format!(
                "<actions><input id=\"{REPLY_INPUT}\" type=\"text\" placeHolderContent=\"{}\"/><action content=\"{}\" arguments=\"{REPLY_ACTION}\" hint-inputId=\"{REPLY_INPUT}\" activationType=\"foreground\"/></actions>",
                escape(&field.placeholder),
                escape(&field.button),
            ),
            _ => String::new(),
        };
        let xml = format!(
            "<toast launch=\"action=open\"><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual>{actions}</toast>",
            escape(title),
            escape(body)
        );
        let result = (|| -> windows::core::Result<()> {
            let doc = XmlDocument::new()?;
            doc.LoadXml(&HSTRING::from(xml))?;
            let toast = ToastNotification::CreateToastNotification(&doc)?;
            let chat = chat_id.to_string();
            toast.Activated(&TypedEventHandler::new(
                move |_, args: windows::core::Ref<windows::core::IInspectable>| {
                    match reply_text(args.as_ref()) {
                        Some(text) => super::replied(chat.clone(), text),
                        None => super::clicked(chat.clone()),
                    }
                    Ok(())
                },
            ))?;
            let notifier = if cfg!(feature = "store") {
                // Inside the MSIX package: the package's own app id.
                ToastNotificationManager::CreateToastNotifier()?
            } else {
                ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(APP_ID))?
            };
            notifier.Show(&toast)?;
            if let Ok(mut list) = keep().lock() {
                list.push(toast);
                let excess = list.len().saturating_sub(20);
                list.drain(..excess);
            }
            Ok(())
        })();
        if let Err(e) = result {
            log::warn(&format!("notification failed: {e}"));
        }
    }

    pub fn set_hwnd(hwnd: isize) {
        HWND_VALUE.store(hwnd, Ordering::SeqCst);
    }

    fn hwnd() -> Option<HWND> {
        let value = HWND_VALUE.load(Ordering::SeqCst);
        (value != 0).then_some(HWND(value as *mut _))
    }

    pub fn show_window() {
        if let Some(hwnd) = hwnd() {
            unsafe {
                let _ = ShowWindow(
                    hwnd,
                    if IsIconic(hwnd).as_bool() {
                        SW_RESTORE
                    } else {
                        SW_SHOW
                    },
                );
                let _ = SetForegroundWindow(hwnd);
            }
        }
    }

    pub fn hide_window() {
        if let Some(hwnd) = hwnd() {
            unsafe {
                let _ = ShowWindow(hwnd, SW_HIDE);
            }
        }
    }

    /// False if SereS already runs; that window is brought to the front.
    pub fn single_instance() -> bool {
        unsafe {
            let name = wide("Local\\SereSNativeSingleInstance");
            let handle = CreateMutexW(None, true, PCWSTR(name.as_ptr()));
            if handle.is_ok() && GetLastError() == ERROR_ALREADY_EXISTS {
                let title = wide(WINDOW_TITLE);
                if let Ok(other) = FindWindowW(PCWSTR::null(), PCWSTR(title.as_ptr())) {
                    let _ = ShowWindow(other, SW_RESTORE);
                    let _ = SetForegroundWindow(other);
                }
                return false;
            }
            // Keep the mutex for the life of the process.
            std::mem::forget(handle);
            true
        }
    }

    pub fn open_url(url: &str) {
        let url_w = wide(url);
        let open = wide("open");
        unsafe {
            ShellExecuteW(
                None,
                PCWSTR(open.as_ptr()),
                PCWSTR(url_w.as_ptr()),
                PCWSTR::null(),
                PCWSTR::null(),
                SW_SHOWNORMAL,
            );
        }
    }

    use crate::log;
}

#[cfg(windows)]
pub use win::{
    hide_window, notify, open_url, register_app, set_autostart, set_hwnd, show_window,
    single_instance,
};

#[cfg(not(windows))]
mod other {
    pub fn notify(title: &str, body: &str, _chat_id: &str, _reply: Option<super::ReplyField>) {
        crate::log::info(&format!("notification: {title}: {body}"));
    }
    pub fn register_app() {}
    pub fn set_autostart(_enabled: bool) {}
    pub fn set_hwnd(_hwnd: isize) {}
    pub fn show_window() {}
    pub fn hide_window() {}
    pub fn single_instance() -> bool {
        true
    }
    pub fn open_url(url: &str) {
        let _ = std::process::Command::new("xdg-open").arg(url).spawn();
    }
}

#[cfg(not(windows))]
pub use other::{
    hide_window, notify, open_url, register_app, set_autostart, set_hwnd, show_window,
    single_instance,
};

/// The device's position (latitude, longitude, accuracy in metres) from the
/// Windows location service.
#[cfg(windows)]
pub fn current_location() -> Result<(f64, f64, f64), String> {
    use windows::Devices::Geolocation::{GeolocationAccessStatus, Geolocator};
    let failed = |_| crate::i18n::t("location.failed");
    let access = Geolocator::RequestAccessAsync()
        .and_then(|op| op.join())
        .map_err(failed)?;
    if access != GeolocationAccessStatus::Allowed {
        return Err(crate::i18n::t("native.locationDenied"));
    }
    let locator = Geolocator::new().map_err(failed)?;
    let position = locator
        .GetGeopositionAsync()
        .and_then(|op| op.join())
        .map_err(failed)?;
    let coordinate = position.Coordinate().map_err(failed)?;
    let point = coordinate
        .Point()
        .and_then(|p| p.Position())
        .map_err(failed)?;
    let accuracy = coordinate.Accuracy().unwrap_or(0.0);
    Ok((point.Latitude, point.Longitude, accuracy))
}

#[cfg(not(windows))]
pub fn current_location() -> Result<(f64, f64, f64), String> {
    // Tests on other systems give a position by hand.
    #[cfg(debug_assertions)]
    if let Some((lat, lng)) = std::env::var("SERES_TEST_LOCATION")
        .ok()
        .and_then(|v| {
            v.split_once(',')
                .map(|(a, b)| (a.parse::<f64>(), b.parse::<f64>()))
        })
        .and_then(|(a, b)| Some((a.ok()?, b.ok()?)))
    {
        return Ok((lat, lng, 10.0));
    }
    Err(crate::i18n::t("location.unsupported"))
}

/// The number of unread chats, shown in the tray tooltip.
pub fn set_badge(count: i64) {
    if let Ok(mut b) = badge().lock() {
        *b = count;
    }
}

pub fn badge_count() -> i64 {
    badge().lock().map(|b| *b).unwrap_or(0)
}

fn badge() -> &'static Mutex<i64> {
    static BADGE: OnceLock<Mutex<i64>> = OnceLock::new();
    BADGE.get_or_init(|| Mutex::new(0))
}
