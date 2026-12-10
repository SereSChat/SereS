//! Translations. The app uses the website's own dictionaries
//! (`src/public/language/*.js`, built into the app), so both say the same
//! things; a few texts only the desktop app needs are listed below.

use std::{
    collections::HashMap,
    sync::{OnceLock, RwLock},
};

const DE: &str = include_str!("../../../src/public/language/de.js");
const EN: &str = include_str!("../../../src/public/language/en.js");
const FR: &str = include_str!("../../../src/public/language/fr.js");

/// Texts only the desktop app uses: (key, en, de, fr).
const NATIVE: &[(&str, &str, &str, &str)] = &[
    ("native.locationHint", "Your location is end-to-end encrypted. A live location is updated while SereS is running on this computer; the map pictures come from OpenStreetMap.", "Dein Standort ist Ende-zu-Ende-verschlüsselt. Ein Live-Standort wird aktualisiert, solange SereS auf diesem Computer läuft; die Kartenbilder kommen von OpenStreetMap.", "Ta position est chiffrée de bout en bout. Une position en direct est mise à jour tant que SereS tourne sur cet ordinateur ; les images de la carte viennent d'OpenStreetMap."),
    ("native.liveOtherDevice", "Updates come from the device where you started sharing.", "Aktualisiert wird von dem Gerät, auf dem du das Teilen gestartet hast.", "Les mises à jour viennent de l'appareil où tu as lancé le partage."),
    ("native.showLastSeen", "Show others when I was last online", "Anderen zeigen, wann ich zuletzt online war", "Montrer aux autres ma dernière connexion"),
    ("native.linkPreviews", "Show link previews", "Link-Vorschau anzeigen", "Afficher les aperçus de liens"),
    ("native.appSection", "App", "App", "Application"),
    ("native.fingerprint", "Security key", "Sicherheitsschlüssel", "Clé de sécurité"),
    ("native.passkeySettings", "Passkeys can only be added on the website. You can remove them here.", "Passkeys kannst du nur auf der Website hinzufügen. Entfernen geht hier.", "Les passkeys s'ajoutent uniquement sur le site web. Tu peux les supprimer ici."),
    ("native.displayNameHint", "Display name", "Anzeigename", "Nom affiché"),
    ("native.nameTooLong", "The name is too long (max. 32 characters).", "Der Name ist zu lang (max. 32 Zeichen).", "Le nom est trop long (32 caractères max.)."),
    ("native.locationDenied", "Your location could not be read. Allow location access in the Windows settings.", "Dein Standort konnte nicht gelesen werden. Erlaube den Standortzugriff in den Windows-Einstellungen.", "Impossible de lire ta position. Autorise l'accès à la position dans les paramètres Windows."),
    ("native.server", "Server", "Server", "Serveur"),
    ("native.serverInvalid", "Enter an https:// address.", "Gib eine https://-Adresse ein.", "Saisis une adresse https://."),
    ("native.serverSaved", "Server saved.", "Server gespeichert.", "Serveur enregistré."),
    ("native.connecting", "Connecting…", "Verbinde…", "Connexion…"),
    ("native.offline", "No connection to the server. Trying again…", "Keine Verbindung zum Server. Neuer Versuch…", "Pas de connexion au serveur. Nouvel essai…"),
    ("native.retry", "Try again", "Erneut versuchen", "Réessayer"),
    ("native.back", "Back", "Zurück", "Retour"),
    ("native.codeLabel", "Code", "Code", "Code"),
    ("native.backupCode", "Backup code", "Backup-Code", "Code de secours"),
    ("native.passkeyHint", "Passkeys need the browser. Use your authenticator app or a backup code here.", "Passkeys gehen nur im Browser. Nutze hier deine Authenticator-App oder einen Backup-Code.", "Les passkeys ne fonctionnent que dans le navigateur. Utilise ici ton application d'authentification ou un code de secours."),
    ("native.legacyBlocked", "This old account has no encryption keys yet. Log in once in the browser to set them up.", "Dieses alte Konto hat noch keine Schlüssel. Melde dich einmal im Browser an, um sie einzurichten.", "Ce compte ancien n'a pas encore de clés. Connecte-toi une fois dans le navigateur pour les créer."),
    ("native.noAccount", "No account yet? Register on the website.", "Noch kein Konto? Registriere dich auf der Website.", "Pas encore de compte ? Inscris-toi sur le site."),
    ("native.forgot", "Forgot your password? Reset it on the website.", "Passwort vergessen? Setze es auf der Website zurück.", "Mot de passe oublié ? Réinitialise-le sur le site."),
    ("native.openWebsite", "Open website", "Website öffnen", "Ouvrir le site"),
    ("native.copyCode", "Copy code", "Code kopieren", "Copier le code"),
    ("native.devices", "Devices", "Geräte", "Appareils"),
    ("native.linkDevice", "Link a new device", "Neues Gerät koppeln", "Associer un appareil"),
    ("native.linkCodeHint", "Type in the code the new device shows (e.g. ABCD-EFGH).", "Gib den Code ein, den das neue Gerät zeigt (z. B. ABCD-EFGH).", "Saisis le code affiché par le nouvel appareil (ex. ABCD-EFGH)."),
    ("native.allowLink", "Allow linking", "Koppeln erlauben", "Autoriser"),
    ("native.notifications", "Notifications", "Benachrichtigungen", "Notifications"),
    ("native.notificationText", "Show message text in notifications", "Nachrichtentext in Benachrichtigungen zeigen", "Afficher le texte dans les notifications"),
    ("native.autostart", "Start with Windows (in the background)", "Mit Windows starten (im Hintergrund)", "Lancer avec Windows (en arrière-plan)"),
    ("native.closeToTray", "Keep running in the background when the window is closed", "Beim Schließen im Hintergrund weiterlaufen", "Continuer en arrière-plan à la fermeture"),
    ("native.dark", "Dark design", "Dunkles Design", "Thème sombre"),
    ("native.about", "SereS for Windows {version} – native app", "SereS für Windows {version} – native App", "SereS pour Windows {version} – application native"),
    ("native.safety", "Security code", "Sicherheitscode", "Code de sécurité"),
    ("native.safetyHint", "Compare this code with {name} (in person or by phone). If both match, your chat is secure.", "Vergleiche diesen Code mit {name} (persönlich oder am Telefon). Stimmen beide überein, ist euer Chat sicher.", "Compare ce code avec {name} (en personne ou par téléphone). S'ils sont identiques, votre chat est sûr."),
    ("native.verified", "Verified", "Verifiziert", "Vérifié"),
    ("native.markVerified", "Mark as verified", "Als verifiziert markieren", "Marquer comme vérifié"),
    ("native.members", "Members", "Mitglieder", "Membres"),
    ("native.unsupported", "This kind of message can be seen in the browser or phone app.", "Diese Art Nachricht siehst du im Browser oder in der Handy-App.", "Ce type de message s'affiche dans le navigateur ou l'application mobile."),
    ("native.reaction", "reacted {emoji}", "hat mit {emoji} reagiert", "a réagi {emoji}"),
    ("native.saveFile", "Save file", "Datei speichern", "Enregistrer"),
    ("native.saved", "Saved.", "Gespeichert.", "Enregistré."),
    ("native.open", "Open SereS", "SereS öffnen", "Ouvrir SereS"),
    ("native.quit", "Quit", "Beenden", "Quitter"),
    ("native.updateTitle", "A new version is available", "Eine neue Version ist verfügbar", "Une nouvelle version est disponible"),
    ("native.updateNow", "Update now", "Jetzt aktualisieren", "Mettre à jour"),
    ("native.updating", "Downloading the update… {percent}%", "Update wird geladen… {percent} %", "Téléchargement… {percent} %"),
    ("native.updateFailed", "The update failed: {error}", "Das Update ist fehlgeschlagen: {error}", "La mise à jour a échoué : {error}"),
    ("native.newChat", "New chat with a friend", "Neuer Chat mit Freund", "Nouveau chat avec un ami"),
    ("native.noFriends", "No friends yet. Add friends on the website or in the phone app.", "Noch keine Freunde. Füge Freunde auf der Website oder in der Handy-App hinzu.", "Pas encore d'amis. Ajoute des amis sur le site ou dans l'application mobile."),
    ("native.waitingDevice", "{count} login(s) waiting for your approval", "{count} Anmeldung(en) warten auf deine Erlaubnis", "{count} connexion(s) en attente de ton accord"),
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    En,
    De,
    Fr,
}

impl Lang {
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::De => "de",
            Lang::Fr => "fr",
        }
    }

    pub fn parse(code: &str) -> Option<Lang> {
        match code
            .trim()
            .to_ascii_lowercase()
            .split(['-', '_'])
            .next()
            .unwrap_or("")
        {
            "en" => Some(Lang::En),
            "de" => Some(Lang::De),
            "fr" => Some(Lang::Fr),
            _ => None,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::De => "Deutsch",
            Lang::Fr => "Français",
        }
    }

    pub const ALL: [Lang; 3] = [Lang::En, Lang::De, Lang::Fr];
}

/// Reads `"key": "value",` lines of a dictionary file.
pub fn parse_dictionary(source: &str) -> HashMap<String, String> {
    let mut out = HashMap::new();
    for line in source.lines() {
        let line = line.trim();
        if !line.starts_with('"') {
            continue;
        }
        let entry = format!("{{{}}}", line.trim_end_matches(','));
        if let Ok(serde_json::Value::Object(map)) = serde_json::from_str(&entry) {
            for (k, v) in map {
                if let Some(text) = v.as_str() {
                    out.insert(k, text.trim().to_string());
                }
            }
        }
    }
    out
}

struct Dictionaries {
    en: HashMap<String, String>,
    de: HashMap<String, String>,
    fr: HashMap<String, String>,
}

fn dictionaries() -> &'static Dictionaries {
    static DICTS: OnceLock<Dictionaries> = OnceLock::new();
    DICTS.get_or_init(|| {
        let mut en = parse_dictionary(EN);
        let mut de = parse_dictionary(DE);
        let mut fr = parse_dictionary(FR);
        for (key, e, d, f) in NATIVE {
            en.insert((*key).into(), (*e).into());
            de.insert((*key).into(), (*d).into());
            fr.insert((*key).into(), (*f).into());
        }
        Dictionaries { en, de, fr }
    })
}

fn current() -> &'static RwLock<Lang> {
    static LANG: OnceLock<RwLock<Lang>> = OnceLock::new();
    LANG.get_or_init(|| RwLock::new(Lang::En))
}

pub fn set_lang(lang: Lang) {
    if let Ok(mut l) = current().write() {
        *l = lang;
    }
}

pub fn lang() -> Lang {
    current().read().map(|l| *l).unwrap_or(Lang::En)
}

/// The system's language (Windows display language), English if unknown.
pub fn system_lang() -> Lang {
    for var in ["LANG", "LC_ALL", "LC_MESSAGES"] {
        if let Some(lang) = std::env::var(var).ok().as_deref().and_then(Lang::parse) {
            return lang;
        }
    }
    #[cfg(windows)]
    {
        if let Some(lang) = windows_lang() {
            return lang;
        }
    }
    Lang::En
}

#[cfg(windows)]
fn windows_lang() -> Option<Lang> {
    use windows::Globalization::ApplicationLanguages;
    let langs = ApplicationLanguages::Languages().ok()?;
    let first = langs.GetAt(0).ok()?;
    Lang::parse(&first.to_string_lossy())
}

pub fn t(key: &str) -> String {
    let d = dictionaries();
    let dict = match lang() {
        Lang::En => &d.en,
        Lang::De => &d.de,
        Lang::Fr => &d.fr,
    };
    dict.get(key)
        .or_else(|| d.en.get(key))
        .cloned()
        .unwrap_or_else(|| key.to_string())
}

/// With placeholders like `{name}`.
pub fn tf(key: &str, params: &[(&str, &str)]) -> String {
    let mut text = t(key);
    for (name, value) in params {
        text = text.replace(&format!("{{{name}}}"), value);
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn website_dictionaries_load() {
        let d = dictionaries();
        assert!(d.en.len() > 500, "en has {}", d.en.len());
        assert_eq!(d.en.len(), d.de.len());
        assert_eq!(d.de.get("chat.send").map(String::as_str), Some("Senden"));
        set_lang(Lang::De);
        assert_eq!(tf("list.members", &[("count", "3")]), "3 Mitglieder");
        assert_eq!(t("native.quit"), "Beenden");
        set_lang(Lang::En);
        assert_eq!(t("does.not.exist"), "does.not.exist");
    }
}
