# SereS for Windows

A small native Windows app (built with [Tauri 2](https://v2.tauri.app)) that opens SereS in its own
window. It uses the Microsoft Edge WebView2 engine that ships with Windows 10 and 11, so it starts
fast, needs little memory (the installer is only a few MB) and scrolls as smoothly as Edge.

The app loads the SereS server directly (`https://seres-chat.com` by default). Login, passkeys,
calls and the end-to-end encryption therefore work exactly like on the website, and the app is
always as new as the server: a web update needs no new installer.

## What the app adds

- **Tray icon:** closing the window keeps SereS running in the tray, so messages and calls still
  arrive. Left click shows or hides the window; "Beenden" in the tray menu quits.
- **Windows notifications:** the website's notifications become native Windows notifications.
- **Start with Windows:** tray menu → "Mit Windows starten". It starts hidden in the tray.
- **One instance:** opening SereS again just brings the open window to the front.
- **Remembers size and position** of the window.
- **No white flash:** the window appears once the page has loaded.
- **Links** (chat links, maps, …) open in the normal browser.
- **Own server:** tray menu → "Server ändern …" (or the `SERES_SERVER` environment variable).
  `https://` is required; `http://` only for local test servers.

The website can check `window.__SERES_DESKTOP__` to know it runs inside the app (for example to
hide the "download app" button).

## Security

Only the SereS server may use a native feature, and only notifications
(`src-tauri/capabilities/seres-server.json`). Any other page gets no access. The server setting
can only be changed from the app's local settings page, never from a website.

## Build

The CI workflow `.github/workflows/desktop.yml` builds the installers on `windows-latest` for every
change in `desktop/` and uploads them as the `SereS-Windows` artifact (`.exe` = NSIS installer,
recommended; `.msi` for managed setups). Pushing a tag `desktop-v1.6.0` also attaches them to a
GitHub release.

Locally on Windows (needs [Rust](https://rustup.rs) and Node.js 22):

```powershell
cd desktop
npm ci
npm run dev     # start the app
npm run build   # installers in src-tauri/target/release/bundle/
```

The installers are not code-signed yet, so Windows SmartScreen shows a warning on first start
("More info" → "Run anyway"). A code-signing certificate can be added later in
`tauri.conf.json` → `bundle.windows`.
