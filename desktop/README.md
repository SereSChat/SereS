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

## Required updates

The server publishes [`src/public/desktop/version.json`](../src/public/desktop/version.json)
(served at `/desktop/version.json`). The app checks it at start and every 10 minutes. If its own
version is not **exactly** that version, it is locked on an update page: it downloads the new
installer, checks its SHA-256 against the value in the JSON, installs it and restarts. Until then
the chat cannot be opened. A server without this file (for example a self-hosted one) never locks
the app; an unreachable server does not lock it either.

Releasing a new version:

1. Raise `version` in `src-tauri/tauri.conf.json` (and `Cargo.toml`, `package.json`) and merge.
2. On that push to main, CI sees that there is no release `desktop-v<version>` yet: it builds the
   installer, creates the tag and the GitHub release, and opens a PR that writes the new version,
   download link and SHA-256 into `version.json`. (A tag or a release made by hand works too.)
3. Merge that PR and update the server (`git pull && docker compose build && docker compose up -d`).
   From then on every Windows app must update.

## Microsoft Store

The CI job "Microsoft-Store-Paket (MSIX)" builds the Store version (`--features store`) and uploads
`SereS_<version>.0_x64.msix` as the `SereS-Store` artifact. Upload that file in Partner Center.
The Store signs it, so no own certificate is needed.

The product identity from Partner Center (Product management → Product identity) is in
[`msix/store-identity.json`](msix/store-identity.json). If it changes (for example a new publisher
display name), update that file, or set the repository variables `MSSTORE_IDENTITY_NAME`,
`MSSTORE_PUBLISHER` or `MSSTORE_PUBLISHER_NAME`, which take precedence.

Differences of the Store version:

- Updates come from the Store. The version lock stays: it uses `msstore.version` from
  `version.json` and sends the user to `msstore.url` (product link
  `ms-windows-store://pdp/?productid=<Store ID>`, otherwise the Store's update page). Raise
  `msstore.version` only once the Store has approved the new version, so nobody is locked out
  while the review runs.
- Notifications are shown with the package identity (`src-tauri/src/store.rs`).
- No "Mit Windows starten" in the tray: Windows manages autostart for Store apps.

## Security

Only the SereS server may use a native feature, and only notifications
(`src-tauri/capabilities/seres-server.json`). Any other page gets no access. The server setting
and the update can only be triggered from the app's own local pages, never from a website. An
update installer is only started when it was downloaded over https and its SHA-256 matches.

## Build

The CI workflow `.github/workflows/desktop.yml` builds the installers on `windows-latest` for every
change in `desktop/` and uploads the installer (`.exe`) as the `SereS-Windows` artifact.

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
