# SereS für Windows – native App

Die Windows-App ohne Web-Ansicht: komplett in Rust geschrieben (Oberfläche
mit [egui](https://github.com/emilk/egui)), die Verschlüsselung läuft in der
App selbst. Sie spricht mit demselben Server wie die Website und die
Handy-App und ist mit beiden voll kompatibel.

Sie löst die bisherige App in `desktop/src-tauri` (lädt die Website in einem
Fenster) ab, siehe „Umstieg von der alten App“ unten.

## Was sie kann

- Anmelden (Passwort, Authenticator-Code, Backup-Code), registrieren
- Warten auf die Erlaubnis des Hauptgeräts oder per QR-Code / Code koppeln
- Als Hauptgerät: neue Anmeldungen erlauben/ablehnen, Geräte koppeln, abmelden
- Chats und Gruppen lesen und schreiben, antworten, bearbeiten, löschen,
  reagieren, Dateien senden (auch per Drag & Drop) und speichern, Bilder ansehen
- Sicherheitscodes vergleichen, als verifiziert markieren, Schlüsselwechsel
  erkennen und bestätigen (Trust on first use wie im Web)
- Lesebestätigungen, „schreibt…“, ungelesene Nachrichten
- Windows-Benachrichtigungen (Klick öffnet den Chat), Tray-Symbol, läuft beim
  Schließen im Hintergrund weiter, Autostart mit Windows
- Deutsch, Englisch, Französisch (die Texte kommen aus
  `src/public/language/*.js`, also dieselben wie auf der Website)
- Pflicht-Update über `desktop/version.json` (Teil `native`, siehe unten)

- Einstellungen wie auf der Website: Name, Status, Profilbild, Design,
  Privatsphäre, Sprache, Geräte, Passwort, Zwei-Faktor, Backup-Codes, Konto
  löschen
- Umfragen, geplante Nachrichten, angepinnte Nachrichten, Weiterleiten,
  Melden, Link-Vorschau, Erwähnungen, Suche über alle Chats, Entwürfe
- Standort senden (einmalig oder live), Karte von OpenStreetMap
- Sprachnachrichten aufnehmen und abspielen (`src/audio.rs`)
- Anrufe mit Ton, Kamera und Bildschirm, auch in Gruppen und mit der Website
  und der Handy-App (`src/calls.rs`, WebRTC; Video nur H.264). Das Mikrofon
  wird wie im Browser bereinigt: Echo-Unterdrückung, Rauschfilter,
  Lautstärke-Ausgleich (`src/echo.rs`)
- Matrix: mit einem Matrix-Konto anmelden (Passwort oder im Browser), Räume,
  Einladungen, verschlüsselt schreiben, Dateien, Wiederherstellungsschlüssel
  (`src/matrix.rs`, matrix-sdk). Anrufe zu zweit mit Ton und Video
  (`src/matrix_call.rs`); Element Call und Jitsi öffnen wie auf der Website
  den Browser. Threads: in einem Thread antworten und ihn lesen. Geräte und
  Personen bestätigen, indem beide Seiten sieben Emojis vergleichen
  (`src/matrix_verify.rs`)
- Passwort vergessen: neues Passwort mit einem Backup-Code setzen (alle
  Chats bleiben lesbar) oder den Link per E-Mail anfordern
- Passkeys (Windows Hello, Sicherheitsschlüssel, Handy) anlegen und beim
  Anmelden als zweiten Faktor nutzen (`src/passkey.rs`, über Windows)

## Sicherheit

- Gleiche Kryptografie wie `src/frontend/crypto.ts` (P-256, AES-256-GCM,
  PBKDF2/HKDF). `tests/web_compat.rs` öffnet Daten, die der Web-Client
  geschrieben hat (dieselbe Datei testet auch die iOS-App).
- Die entsperrten Schlüssel und die Anmeldung liegen in
  `%LOCALAPPDATA%\seres-chat\SereS Native\data\session.bin`, mit Windows
  DPAPI verschlüsselt (nur dieser Windows-Benutzer kann sie öffnen). Die
  gemerkten Kontakt-Schlüssel ebenso (`trust-*.bin`).
- Abmelden löscht beides.

## Bauen und testen

```sh
cd desktop/native
cargo test                 # Krypto-Kompatibilität, Einheitentests
cargo run                  # startet die App (auch unter Linux/macOS zum Entwickeln)
cargo build --release      # target/release/seres-native.exe
```

Ende-zu-Ende-Test gegen einen echten Server (zwei Konten schreiben sich,
Datei, zweites Gerät erlauben, drittes Gerät koppeln, Neustart):

```sh
# im Repo-Hauptordner
cargo build --release --manifest-path src/backend-rs/Cargo.toml
SERES_DATA_DIR=$(mktemp -d) SERES_PUBLIC_DIR=src/public PORT=5055 \
  SERES_DISABLE_RATE_LIMIT=1 src/backend-rs/target/release/seres-backend &
SERES_TEST_SERVER=<Adresse dieses Servers> cargo test --release \
  --manifest-path desktop/native/Cargo.toml --test live_server
```

Weitere Tests:

- `cargo test --test calls_loopback`: zwei Anruf-Seiten verbinden sich im
  selben Programm (Ton, Bild, Steuerkanal). Braucht ein Tongerät; ohne wird
  der Test übersprungen.
- `cargo test --test matrix_live`: zwei Matrix-Konten schreiben sich
  verschlüsselt (auch in einem Thread), rufen sich an, und zwei Geräte
  vergleichen Emojis. Läuft nur mit `SERES_TEST_MATRIX` (Adresse eines
  Test-Servers, z. B. ein lokales Synapse) und `SERES_TEST_MATRIX_USERS`
  (`name:passwort,name:passwort`).
- Unter Linux braucht der Bau `libasound2-dev`.

Die CI (`.github/workflows/desktop-native.yml`) macht das alles, baut auf
Windows die `.exe` und den Installer (NSIS, `installer/seres.nsi`) und lädt
beides als Artefakt **SereS-Native-Windows** hoch.

## Pflicht-Update

Die App liest `/desktop/version.json` vom Server, aber nur den Teil
`native` – die Versionsnummer der alten App sperrt sie nie:

```json
{
  "version": "1.6.1",
  "windows": { "url": "…", "sha256": "…" },
  "native": {
    "version": "2.0.0",
    "windows": { "url": "https://github.com/…/SereS-Native-Setup-2.0.0.exe", "sha256": "…" }
  }
}
```

Weicht `native.version` von der App ab, ist sie gesperrt, bis der Installer
geladen, seine SHA-256 geprüft und er (still) gestartet wurde.

## Server

Die App nutzt fest **https://beta.seres-chat.com** (`storage::DEFAULT_SERVER`),
eine Serverwahl gibt es nicht mehr. Gesperrt wird nur, wenn der Server eine
**neuere** Version verlangt, nie bei einer älteren.

## Umstieg von der alten App

Die alte App braucht dafür kein eigenes Update: ihr Pflicht-Update lädt
einfach den Installer, der in `version` / `windows` von
`desktop/version.json` steht. Die CI trägt dort nach jedem Release dieser App
deren Installer ein (Branch `desktop-native-update-<version>`).

1. Die alte App lädt den Installer, prüft die SHA-256 und startet ihn mit
   `/P /UPDATE /R`. Der Installer läuft dann ohne Fragen.
2. Er beendet die alte App, deinstalliert sie still und entfernt Autostart
   und Verknüpfungen. Ihr Datenordner
   (`%LOCALAPPDATA%\com.seres-chat.desktop`) bleibt vorerst.
3. Die neue App startet. Bei der Anmeldung (Passwort, ggf. 2FA) liest sie die
   Anmeldung der alten App aus deren WebView2-Profil (`src/legacy.rs`):
   War die alte App das Hauptgerät, erlaubt sie damit die neue Anmeldung
   selbst und gibt die Hauptgerät-Rolle ab. Danach wird die alte App
   abgemeldet und ihr Web-Speicher gelöscht.

Das Passwort ist einmal nötig, weil die Schlüssel der alten App im
Web-Speicher liegen; mit dem Passwort kommen sie wie auf jedem neuen Gerät
vom Server. Gemerkte Kontakt-Schlüssel (Sicherheitscodes) beginnen neu.

## Microsoft Store

`cargo build --release --features store` und `msix/build-msix.ps1` bauen das
Store-Paket (CI-Artefakt **SereS-Native-Store**, auch am Release). Es hat
dieselbe Store-Identität wie die alte App (`desktop/msix/store-identity.json`),
im Partner Center also einfach als neue Einreichung desselben Produkts
hochladen. Die Store-Version lädt nie selbst Updates: Sie folgt
`msstore.version` und öffnet die Store-Seite. Diese Nummer trägt der Server
selbst ein, sobald die neue Version im Store live ist (er fragt den Store
alle 30 Minuten, `src/backend-rs/src/api/desktop.rs`; aus mit
`SERES_MSSTORE_CHECK=0`; von Hand festlegen mit `SERES_MSSTORE_VERSION` in der `.env`).
Er fragt auch direkt nach jedem Neustart; das Admin-Panel (Reiter System)
zeigt die Store-Version und kann sofort abfragen. Eine neue Store-Version
ist erst nach einer Schonfrist Pflicht (`SERES_MSSTORE_GRACE_HOURS`,
Standard 2 Stunden): bis dahin zeigt die App nur „Eine neue Version ist
verfügbar“ mit „Später“, weil der Store sie nicht auf allen PCs sofort
anbietet.
