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
    ("native.weekdays", "Mo,Tu,We,Th,Fr,Sa,Su", "Mo,Di,Mi,Do,Fr,Sa,So", "Lu,Ma,Me,Je,Ve,Sa,Di"),
    ("native.months", "January,February,March,April,May,June,July,August,September,October,November,December", "Januar,Februar,März,April,Mai,Juni,Juli,August,September,Oktober,November,Dezember", "janvier,février,mars,avril,mai,juin,juillet,août,septembre,octobre,novembre,décembre"),
    ("native.time", "Time", "Uhrzeit", "Heure"),
    ("native.locationHint", "Your location is end-to-end encrypted. A live location is updated while SereS is running on this computer; the map pictures come from OpenStreetMap.", "Dein Standort ist Ende-zu-Ende-verschlüsselt. Ein Live-Standort wird aktualisiert, solange SereS auf diesem Computer läuft; die Kartenbilder kommen von OpenStreetMap.", "Ta position est chiffrée de bout en bout. Une position en direct est mise à jour tant que SereS tourne sur cet ordinateur ; les images de la carte viennent d'OpenStreetMap."),
    ("native.matrixTitle", "Chat with people on Matrix", "Mit Leuten auf Matrix schreiben", "Discuter avec des gens sur Matrix"),
    ("native.matrixText", "Sign in with your Matrix account. Your messages there stay end-to-end encrypted.", "Melde dich mit deinem Matrix-Konto an. Deine Nachrichten bleiben dort Ende-zu-Ende-verschlüsselt.", "Connecte-toi avec ton compte Matrix. Tes messages y restent chiffrés de bout en bout."),
    ("native.matrixServer", "Server (e.g. matrix.org)", "Server (z. B. matrix.org)", "Serveur (ex. matrix.org)"),
    ("native.matrixUser", "Username", "Benutzername", "Nom d'utilisateur"),
    ("native.matrixPassword", "Password", "Passwort", "Mot de passe"),
    ("native.matrixLogin", "Sign in", "Anmelden", "Se connecter"),
    ("native.matrixSso", "Sign in in the browser", "Im Browser anmelden", "Se connecter dans le navigateur"),
    ("native.matrixConnecting", "Connecting to Matrix…", "Verbinde mit Matrix…", "Connexion à Matrix…"),
    ("native.matrixSsoWait", "If your browser opened, finish signing in there.", "Falls sich dein Browser geöffnet hat, schließe die Anmeldung dort ab.", "Si ton navigateur s'est ouvert, termine la connexion là-bas."),
    ("native.matrixMenu", "More", "Mehr", "Plus"),
    ("native.matrixThread", "Thread", "Thread", "Fil"),
    ("native.matrixThreadReply", "Reply in a thread", "Im Thread antworten", "Répondre dans un fil"),
    ("native.matrixThreadOne", "1 reply", "1 Antwort", "1 réponse"),
    ("native.matrixThreadMany", "{count} replies", "{count} Antworten", "{count} réponses"),
    ("native.matrixThreadMessage", "Reply in this thread", "In diesem Thread antworten", "Répondre dans ce fil"),
    ("native.matrixVerifyTitle", "Compare emojis", "Emojis vergleichen", "Comparer les émojis"),
    ("native.matrixVerifyDevice", "Confirm this device", "Dieses Gerät bestätigen", "Confirmer cet appareil"),
    ("native.matrixVerifyPerson", "Confirm this person", "Diese Person bestätigen", "Confirmer cette personne"),
    ("native.matrixUnverified", "This device is not confirmed yet", "Dieses Gerät ist noch nicht bestätigt", "Cet appareil n'est pas encore confirmé"),
    ("native.matrixVerified", "This device is confirmed already.", "Dieses Gerät ist schon bestätigt.", "Cet appareil est déjà confirmé."),
    ("native.matrixVerifyOwn", "With another device of your Matrix account", "Mit einem anderen Gerät deines Matrix-Kontos", "Avec un autre appareil de ton compte Matrix"),
    ("native.matrixVerifyWith", "With {name}", "Mit {name}", "Avec {name}"),
    ("native.matrixVerifyIncoming", "You are asked to compare emojis. Accept only if you expect this.", "Du wirst gebeten, Emojis zu vergleichen. Nimm nur an, wenn du das erwartest.", "On te demande de comparer des émojis. N'accepte que si tu t'y attends."),
    ("native.matrixVerifyWaiting", "Waiting for the other side to accept…", "Warte, bis die andere Seite annimmt…", "En attente de l'acceptation de l'autre côté…"),
    ("native.matrixVerifyWaitingOwn", "Open your other Matrix app and accept the request there.", "Öffne deine andere Matrix-App und nimm die Anfrage dort an.", "Ouvre ton autre application Matrix et accepte la demande là-bas."),
    ("native.matrixVerifyCompare", "Do both screens show the same emojis in the same order?", "Zeigen beide Bildschirme dieselben Emojis in derselben Reihenfolge?", "Les deux écrans affichent-ils les mêmes émojis dans le même ordre ?"),
    ("native.matrixVerifySame", "They match", "Sie stimmen überein", "Ils correspondent"),
    ("native.matrixVerifyDifferent", "They are different", "Sie sind verschieden", "Ils sont différents"),
    ("native.matrixVerifyConfirmed", "Waiting for the other side to confirm…", "Warte auf die Bestätigung der anderen Seite…", "En attente de la confirmation de l'autre côté…"),
    ("native.matrixVerifyDone", "Confirmed. The connection is trusted now.", "Bestätigt. Die Verbindung ist jetzt vertrauenswürdig.", "Confirmé. La connexion est maintenant fiable."),
    ("native.matrixVerifyCancelled", "Not confirmed: {reason}", "Nicht bestätigt: {reason}", "Non confirmé : {reason}"),
    ("native.matrixVerifyTimeout", "Nobody answered in time.", "Niemand hat rechtzeitig geantwortet.", "Personne n'a répondu à temps."),
    ("native.matrixVerifyOtherWay", "The other app wants a check this app does not know.", "Die andere App möchte eine Prüfung, die diese App nicht kennt.", "L'autre application demande une vérification que cette application ne connaît pas."),
    ("native.matrixVerifyUnavailable", "This account has no signing keys yet. Set up the confirmation once in another Matrix app.", "Dieses Konto hat noch keine Signierschlüssel. Richte die Bestätigung einmal in einer anderen Matrix-App ein.", "Ce compte n'a pas encore de clés de signature. Configure la confirmation une fois dans une autre application Matrix."),
    ("native.matrixVerifyGone", "This request is over.", "Diese Anfrage ist vorbei.", "Cette demande est terminée."),
    ("native.matrixVerifyAsked", "Asked to compare emojis", "Bittet darum, Emojis zu vergleichen", "Demande de comparer des émojis"),
    ("native.sas.Dog", "Dog", "Hund", "Chien"),
    ("native.sas.Cat", "Cat", "Katze", "Chat"),
    ("native.sas.Lion", "Lion", "Löwe", "Lion"),
    ("native.sas.Horse", "Horse", "Pferd", "Cheval"),
    ("native.sas.Unicorn", "Unicorn", "Einhorn", "Licorne"),
    ("native.sas.Pig", "Pig", "Schwein", "Cochon"),
    ("native.sas.Elephant", "Elephant", "Elefant", "Éléphant"),
    ("native.sas.Rabbit", "Rabbit", "Hase", "Lapin"),
    ("native.sas.Panda", "Panda", "Panda", "Panda"),
    ("native.sas.Rooster", "Rooster", "Hahn", "Coq"),
    ("native.sas.Penguin", "Penguin", "Pinguin", "Manchot"),
    ("native.sas.Turtle", "Turtle", "Schildkröte", "Tortue"),
    ("native.sas.Fish", "Fish", "Fisch", "Poisson"),
    ("native.sas.Octopus", "Octopus", "Oktopus", "Pieuvre"),
    ("native.sas.Butterfly", "Butterfly", "Schmetterling", "Papillon"),
    ("native.sas.Flower", "Flower", "Blume", "Fleur"),
    ("native.sas.Tree", "Tree", "Baum", "Arbre"),
    ("native.sas.Cactus", "Cactus", "Kaktus", "Cactus"),
    ("native.sas.Mushroom", "Mushroom", "Pilz", "Champignon"),
    ("native.sas.Globe", "Globe", "Globus", "Globe"),
    ("native.sas.Moon", "Moon", "Mond", "Lune"),
    ("native.sas.Cloud", "Cloud", "Wolke", "Nuage"),
    ("native.sas.Fire", "Fire", "Feuer", "Feu"),
    ("native.sas.Banana", "Banana", "Banane", "Banane"),
    ("native.sas.Apple", "Apple", "Apfel", "Pomme"),
    ("native.sas.Strawberry", "Strawberry", "Erdbeere", "Fraise"),
    ("native.sas.Corn", "Corn", "Mais", "Maïs"),
    ("native.sas.Pizza", "Pizza", "Pizza", "Pizza"),
    ("native.sas.Cake", "Cake", "Kuchen", "Gâteau"),
    ("native.sas.Heart", "Heart", "Herz", "Cœur"),
    ("native.sas.Smiley", "Smiley", "Smiley", "Smiley"),
    ("native.sas.Robot", "Robot", "Roboter", "Robot"),
    ("native.sas.Hat", "Hat", "Hut", "Chapeau"),
    ("native.sas.Glasses", "Glasses", "Brille", "Lunettes"),
    ("native.sas.Spanner", "Spanner", "Schraubenschlüssel", "Clé plate"),
    ("native.sas.Santa", "Santa", "Weihnachtsmann", "Père Noël"),
    ("native.sas.ThumbsUp", "Thumbs Up", "Daumen hoch", "Pouce levé"),
    ("native.sas.Umbrella", "Umbrella", "Regenschirm", "Parapluie"),
    ("native.sas.Hourglass", "Hourglass", "Sanduhr", "Sablier"),
    ("native.sas.Clock", "Clock", "Uhr", "Horloge"),
    ("native.sas.Gift", "Gift", "Geschenk", "Cadeau"),
    ("native.sas.LightBulb", "Light Bulb", "Glühbirne", "Ampoule"),
    ("native.sas.Book", "Book", "Buch", "Livre"),
    ("native.sas.Pencil", "Pencil", "Bleistift", "Crayon"),
    ("native.sas.Paperclip", "Paperclip", "Büroklammer", "Trombone"),
    ("native.sas.Scissors", "Scissors", "Schere", "Ciseaux"),
    ("native.sas.Lock", "Lock", "Schloss", "Cadenas"),
    ("native.sas.Key", "Key", "Schlüssel", "Clé"),
    ("native.sas.Hammer", "Hammer", "Hammer", "Marteau"),
    ("native.sas.Telephone", "Telephone", "Telefon", "Téléphone"),
    ("native.sas.Flag", "Flag", "Flagge", "Drapeau"),
    ("native.sas.Train", "Train", "Zug", "Train"),
    ("native.sas.Bicycle", "Bicycle", "Fahrrad", "Vélo"),
    ("native.sas.Aeroplane", "Aeroplane", "Flugzeug", "Avion"),
    ("native.sas.Rocket", "Rocket", "Rakete", "Fusée"),
    ("native.sas.Trophy", "Trophy", "Pokal", "Trophée"),
    ("native.sas.Ball", "Ball", "Ball", "Ballon"),
    ("native.sas.Guitar", "Guitar", "Gitarre", "Guitare"),
    ("native.sas.Trumpet", "Trumpet", "Trompete", "Trompette"),
    ("native.sas.Bell", "Bell", "Glocke", "Cloche"),
    ("native.sas.Anchor", "Anchor", "Anker", "Ancre"),
    ("native.sas.Headphones", "Headphones", "Kopfhörer", "Casque"),
    ("native.sas.Folder", "Folder", "Ordner", "Dossier"),
    ("native.sas.Pin", "Pin", "Stecknadel", "Punaise"),
    ("native.matrixRecovery", "Unlock old messages", "Alte Nachrichten entsperren", "Déverrouiller les anciens messages"),
    ("native.matrixRecoveryHint", "Enter the recovery key of your Matrix account. This device can then read older encrypted messages.", "Gib den Wiederherstellungsschlüssel deines Matrix-Kontos ein. Dann kann dieses Gerät ältere verschlüsselte Nachrichten lesen.", "Saisis la clé de récupération de ton compte Matrix. Cet appareil pourra alors lire les anciens messages chiffrés."),
    ("native.matrixRecoveryKey", "Recovery key", "Wiederherstellungsschlüssel", "Clé de récupération"),
    ("native.matrixUnlock", "Unlock", "Entsperren", "Déverrouiller"),
    ("native.matrixLogout", "Disconnect Matrix", "Matrix trennen", "Déconnecter Matrix"),
    ("native.matrixLogoutAsk", "Disconnect your Matrix account from this app?", "Dein Matrix-Konto von dieser App trennen?", "Déconnecter ton compte Matrix de cette application ?"),
    ("native.matrixJoin", "Join a room", "Raum beitreten", "Rejoindre un salon"),
    ("native.matrixJoinHint", "Enter the address of the room (#room:server) or a matrix.to link.", "Gib die Adresse des Raums ein (#raum:server) oder einen matrix.to-Link.", "Saisis l'adresse du salon (#salon:serveur) ou un lien matrix.to."),
    ("native.matrixNewRoom", "New room", "Neuer Raum", "Nouveau salon"),
    ("native.matrixRoomName", "Name of the room", "Name des Raums", "Nom du salon"),
    ("native.matrixCreate", "Create", "Erstellen", "Créer"),
    ("native.matrixEncrypted", "End-to-end encrypted", "Ende-zu-Ende-verschlüsselt", "Chiffré de bout en bout"),
    ("native.matrixNotEncrypted", "Not encrypted", "Nicht verschlüsselt", "Non chiffré"),
    ("native.matrixNoRooms", "You are not in any room yet.", "Du bist noch in keinem Raum.", "Tu n'es encore dans aucun salon."),
    ("native.matrixInvitation", "You were invited to this room.", "Du wurdest in diesen Raum eingeladen.", "Tu as été invité dans ce salon."),
    ("native.matrixAccept", "Accept", "Annehmen", "Accepter"),
    ("native.matrixDecline", "Decline", "Ablehnen", "Refuser"),
    ("native.matrixPick", "Choose a room on the left.", "Wähle links einen Raum aus.", "Choisis un salon à gauche."),
    ("native.matrixInvite", "Invite someone", "Jemanden einladen", "Inviter quelqu'un"),
    ("native.matrixInviteHint", "Enter the Matrix name of the person (@name:server).", "Gib den Matrix-Namen der Person ein (@name:server).", "Saisis le nom Matrix de la personne (@nom:serveur)."),
    ("native.matrixCopyId", "Copy room address", "Raum-Adresse kopieren", "Copier l'adresse du salon"),
    ("native.matrixLeave", "Leave room", "Raum verlassen", "Quitter le salon"),
    ("native.matrixLeaveAsk", "Leave the room \"{name}\"?", "Den Raum „{name}“ verlassen?", "Quitter le salon « {name} » ?"),
    ("native.matrixMessage", "Message", "Nachricht", "Message"),
    ("native.matrixEmpty", "No messages yet.", "Noch keine Nachrichten.", "Pas encore de messages."),
    ("native.matrixLocked", "This device cannot read this message yet.", "Dieses Gerät kann diese Nachricht noch nicht lesen.", "Cet appareil ne peut pas encore lire ce message."),
    ("native.matrixSessionLost", "Your Matrix sign-in is no longer valid. Please sign in again.", "Deine Matrix-Anmeldung ist nicht mehr gültig. Bitte melde dich neu an.", "Ta connexion Matrix n'est plus valide. Reconnecte-toi."),
    ("native.matrixServerInvalid", "Please enter a valid server.", "Bitte gib einen gültigen Server ein.", "Saisis un serveur valide."),
    ("native.matrixRoomGone", "This could not be found.", "Das wurde nicht gefunden.", "Introuvable."),
    ("native.matrixRoomInvalid", "This is not a room address.", "Das ist keine Raum-Adresse.", "Ce n'est pas une adresse de salon."),
    ("native.matrixUserInvalid", "This is not a Matrix name (@name:server).", "Das ist kein Matrix-Name (@name:server).", "Ce n'est pas un nom Matrix (@nom:serveur)."),
    ("native.matrixInvited", "Invitation sent.", "Einladung gesendet.", "Invitation envoyée."),
    ("native.matrixRecoveryFailed", "The recovery key is not correct.", "Der Wiederherstellungsschlüssel stimmt nicht.", "La clé de récupération est incorrecte."),
    ("native.matrixRecovered", "Old messages are unlocked.", "Alte Nachrichten sind entsperrt.", "Les anciens messages sont déverrouillés."),
    ("native.matrixVoiceCall", "Voice call", "Sprachanruf", "Appel vocal"),
    ("native.matrixVideoCall", "Video call", "Videoanruf", "Appel vidéo"),
    ("native.matrixRtc", "Element Call (in the browser)", "Element Call (im Browser)", "Element Call (dans le navigateur)"),
    ("native.matrixJitsi", "Jitsi meeting", "Jitsi-Treffen", "Réunion Jitsi"),
    ("native.matrixJitsiHint", "The meeting is added to the room and opens in your browser. Jitsi is a separate service and not end-to-end encrypted by Matrix.", "Das Treffen wird dem Raum hinzugefügt und öffnet sich im Browser. Jitsi ist ein eigener Dienst und nicht von Matrix Ende-zu-Ende-verschlüsselt.", "La réunion est ajoutée au salon et s'ouvre dans le navigateur. Jitsi est un service séparé, non chiffré de bout en bout par Matrix."),
    ("native.matrixJitsiAdd", "Add and open", "Hinzufügen und öffnen", "Ajouter et ouvrir"),
    ("native.matrixJitsiInvalid", "Please enter a secure address (https://…).", "Bitte gib eine sichere Adresse ein (https://…).", "Saisis une adresse sécurisée (https://…)."),
    ("native.matrixCallIncoming", "{name} is calling you on Matrix", "{name} ruft dich über Matrix an", "{name} t'appelle sur Matrix"),
    ("native.matrixCallIncomingVideo", "{name} is calling you on Matrix (video)", "{name} ruft dich über Matrix an (Video)", "{name} t'appelle sur Matrix (vidéo)"),
    ("native.matrixCallDirect", "Calls only work in a room with exactly one other person.", "Anrufe gehen nur in einem Raum mit genau einer anderen Person.", "Les appels ne fonctionnent que dans un salon avec exactement une autre personne."),
    ("native.matrixCallElsewhere", "The call was answered on another device.", "Der Anruf wurde auf einem anderen Gerät angenommen.", "L'appel a été pris sur un autre appareil."),
    ("native.matrixCallBusy", "You are already in a call.", "Du bist schon in einem Anruf.", "Tu es déjà en appel."),
    ("native.matrixCallDeclined", "The call was declined.", "Der Anruf wurde abgelehnt.", "L'appel a été refusé."),
    ("native.matrixCallMissed", "Missed call on Matrix.", "Verpasster Anruf über Matrix.", "Appel manqué sur Matrix."),
    ("native.matrixCallNoAnswer", "Nobody answered.", "Niemand hat abgenommen.", "Personne n'a répondu."),
    ("native.matrixCallFailed", "The call could not be connected.", "Der Anruf konnte nicht verbunden werden.", "L'appel n'a pas pu être établi."),
    ("native.liveOtherDevice", "Updates come from the device where you started sharing.", "Aktualisiert wird von dem Gerät, auf dem du das Teilen gestartet hast.", "Les mises à jour viennent de l'appareil où tu as lancé le partage."),
    ("native.showLastSeen", "Show others when I was last online", "Anderen zeigen, wann ich zuletzt online war", "Montrer aux autres ma dernière connexion"),
    ("native.linkPreviews", "Show link previews", "Link-Vorschau anzeigen", "Afficher les aperçus de liens"),
    ("native.appSection", "App", "App", "Application"),
    ("native.fingerprint", "Security key", "Sicherheitsschlüssel", "Clé de sécurité"),
    ("native.passkeySettings", "Passkeys need Windows 10 (1903) or newer. You can remove them here.", "Passkeys brauchen Windows 10 (1903) oder neuer. Entfernen geht hier.", "Les passkeys nécessitent Windows 10 (1903) ou plus récent. Tu peux les supprimer ici."),
    ("native.passkeyUnsupported", "Passkeys are not available on this computer.", "Passkeys gehen auf diesem Computer nicht.", "Les passkeys ne sont pas disponibles sur cet ordinateur."),
    ("native.displayNameHint", "Display name", "Anzeigename", "Nom affiché"),
    ("native.nameTooLong", "The name is too long (max. 32 characters).", "Der Name ist zu lang (max. 32 Zeichen).", "Le nom est trop long (32 caractères max.)."),
    ("native.locationDenied", "Your location could not be read. Allow location access in the Windows settings.", "Dein Standort konnte nicht gelesen werden. Erlaube den Standortzugriff in den Windows-Einstellungen.", "Impossible de lire ta position. Autorise l'accès à la position dans les paramètres Windows."),
    ("native.server", "Server", "Server", "Serveur"),
    ("native.serverInvalid", "Enter an https:// address.", "Gib eine https://-Adresse ein.", "Saisis une adresse https://."),
    ("native.serverSaved", "Server saved.", "Server gespeichert.", "Serveur enregistré."),
    ("native.connecting", "Connecting…", "Verbinde…", "Connexion…"),
    ("native.offline", "No connection to the server. Trying again…", "Keine Verbindung zum Server. Neuer Versuch…", "Pas de connexion au serveur. Nouvel essai…"),
    ("native.retry", "Try again", "Erneut versuchen", "Réessayer"),
    ("native.connecting", "Connecting to SereS…", "Verbinde mit SereS…", "Connexion à SereS…"),
    ("native.back", "Back", "Zurück", "Retour"),
    ("native.codeLabel", "Code", "Code", "Code"),
    ("native.backupCode", "Backup code", "Backup-Code", "Code de secours"),
    ("native.passkeyHint", "Passkeys are not available on this computer. Use your authenticator app or a backup code.", "Passkeys gehen auf diesem Computer nicht. Nutze deine Authenticator-App oder einen Backup-Code.", "Les passkeys ne sont pas disponibles sur cet ordinateur. Utilise ton application d'authentification ou un code de secours."),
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
    ("native.replyPlaceholder", "Reply…", "Antworten…", "Répondre…"),
    ("native.replyFailed", "Reply not sent", "Antwort nicht gesendet", "Réponse non envoyée"),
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
    ("native.updateLater", "Later", "Später", "Plus tard"),
    ("native.updateDeadline", "You can keep using SereS until {time}. After that the update is required.", "Du kannst SereS bis {time} weiter nutzen. Danach ist das Update Pflicht.", "Tu peux utiliser SereS jusqu'au {time}. Ensuite, la mise à jour est obligatoire."),
    ("native.updateSoon", "The update will be required soon.", "Das Update ist bald Pflicht.", "La mise à jour sera bientôt obligatoire."),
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

/// The facts about SereS (`facts.1`, `facts.2`, … of the website's
/// dictionaries) in the current language, in order.
pub fn facts() -> Vec<String> {
    let d = dictionaries();
    let dict = match lang() {
        Lang::En => &d.en,
        Lang::De => &d.de,
        Lang::Fr => &d.fr,
    };
    (1..)
        .map_while(|n| {
            let key = format!("facts.{n}");
            dict.get(&key).or_else(|| d.en.get(&key)).cloned()
        })
        .collect()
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
    fn facts_come_from_the_website() {
        let d = dictionaries();
        let count = (1..)
            .take_while(|n| d.en.contains_key(&format!("facts.{n}")))
            .count();
        assert!(count >= 10, "only {count} facts");
        for n in 1..=count {
            let key = format!("facts.{n}");
            assert!(d.de.contains_key(&key) && d.fr.contains_key(&key), "{key}");
        }
    }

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
