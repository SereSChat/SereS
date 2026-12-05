//! Microsoft Store build (`--features store`).
//!
//! Inside an MSIX package Windows notifications must be sent with the
//! package's own identity, so this build shows them itself instead of using
//! the notification plugin (which uses the installer's app id).

/// Replaces the website's `Notification` with Windows notifications.
pub const NOTIFICATION_SCRIPT: &str = r#"(function () {
  if (!window.__TAURI_INTERNALS__) return;
  function SeresNotification(title, options) {
    const opts = options || {};
    window.__TAURI_INTERNALS__
      .invoke("store_notify", { title: String(title || ""), body: String(opts.body || "") })
      .catch(function () {});
    this.title = title;
    this.body = opts.body || "";
    this.tag = opts.tag || "";
    this.onclick = null;
  }
  SeresNotification.prototype.close = function () {};
  Object.defineProperty(SeresNotification, "permission", { get: function () { return "granted"; } });
  SeresNotification.requestPermission = function () { return Promise.resolve("granted"); };
  window.Notification = SeresNotification;
})();"#;

fn escape(text: &str) -> String {
    text.chars()
        .take(500)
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

fn toast_xml(title: &str, body: &str) -> String {
    format!(
        "<toast><visual><binding template=\"ToastGeneric\"><text>{}</text><text>{}</text></binding></visual></toast>",
        escape(title),
        escape(body)
    )
}

#[cfg(windows)]
fn show(title: &str, body: &str) -> Result<(), String> {
    use windows::{
        core::HSTRING,
        Data::Xml::Dom::XmlDocument,
        UI::Notifications::{ToastNotification, ToastNotificationManager},
    };
    let run = || -> windows::core::Result<()> {
        let xml = XmlDocument::new()?;
        xml.LoadXml(&HSTRING::from(toast_xml(title, body)))?;
        let toast = ToastNotification::CreateToastNotification(&xml)?;
        // Without an id: Windows uses the identity of the installed package.
        ToastNotificationManager::CreateToastNotifier()?.Show(&toast)
    };
    run().map_err(|e| e.to_string())
}

#[cfg(not(windows))]
fn show(title: &str, body: &str) -> Result<(), String> {
    eprintln!("notification: {}", toast_xml(title, body));
    Ok(())
}

#[tauri::command]
pub fn store_notify(title: String, body: String) -> Result<(), String> {
    show(&title, &body)
}

#[cfg(test)]
mod tests {
    use super::toast_xml;

    #[test]
    fn toast_text_is_escaped() {
        let xml = toast_xml("<b>Anna & Ben</b>", "\"hi\"");
        assert!(xml.contains("&lt;b&gt;Anna &amp; Ben&lt;/b&gt;"));
        assert!(xml.contains("&quot;hi&quot;"));
        assert!(!xml.contains("<b>"));
    }
}
