// Service worker of SereS (plain JavaScript, not compiled from src/frontend).
// It makes SereS installable as an app and shows push notifications while
// SereS is closed. Pages and app files always load fresh from the network;
// only the offline page (offline.html with facts about SereS) and its few
// files are kept, so it can be shown when a page can't be loaded.
//
// A push only says who wrote or calls; the message texts stay end-to-end
// encrypted and are shown once SereS is open.

const TEXT = {
  en: { message: "New message", call: "is calling you", callIn: "is calling in", login: "New login", loginBody: "wants to log in. Open SereS to allow or refuse it." },
  de: { message: "Neue Nachricht", call: "ruft dich an", callIn: "ruft an in", login: "Neue Anmeldung", loginBody: "möchte sich anmelden. Öffne SereS, um es zu erlauben oder abzulehnen." },
  fr: { message: "Nouveau message", call: "t'appelle", callIn: "appelle dans", login: "Nouvelle connexion", loginBody: "veut se connecter. Ouvre SereS pour l'autoriser ou la refuser." },
};

function text() {
  const lang = (self.navigator.language || "en").slice(0, 2).toLowerCase();
  return TEXT[lang] || TEXT.en;
}

// Raise the number when the list changes.
const OFFLINE_CACHE = "seres-offline-1";
const OFFLINE_PAGE = "/offline.html";
const OFFLINE_FILES = [OFFLINE_PAGE, "/facts.js", "/language/en.js", "/language/de.js", "/language/fr.js", "/assets/icons/icon-192.png"];

self.addEventListener("install", (event) => {
  event.waitUntil(
    caches
      .open(OFFLINE_CACHE)
      .then((cache) => cache.addAll(OFFLINE_FILES))
      // Push must keep working even if the offline page couldn't be stored.
      .catch((error) => console.warn("Offline page not cached", error))
      .then(() => self.skipWaiting()),
  );
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    (async () => {
      for (const name of await caches.keys()) {
        if (name.startsWith("seres-offline-") && name !== OFFLINE_CACHE) await caches.delete(name);
      }
      await self.clients.claim();
    })(),
  );
});

self.addEventListener("fetch", (event) => {
  const request = event.request;
  if (request.method !== "GET") return;
  const url = new URL(request.url);
  if (url.origin !== self.location.origin) return;
  if (request.mode === "navigate") {
    // A page that can't be loaded at all: show the facts page instead.
    event.respondWith(
      fetch(request).catch(async () => (await caches.match(OFFLINE_PAGE)) || Response.error()),
    );
    return;
  }
  if (OFFLINE_FILES.includes(url.pathname) && url.pathname !== OFFLINE_PAGE) {
    // Network first, so the stored copy stays as new as the last visit.
    event.respondWith(
      (async () => {
        const cache = await caches.open(OFFLINE_CACHE);
        try {
          const response = await fetch(request);
          if (response.ok) await cache.put(url.pathname, response.clone());
          return response;
        } catch (error) {
          const stored = await cache.match(url.pathname);
          if (stored) return stored;
          throw error;
        }
      })(),
    );
  }
});

self.addEventListener("push", (event) => {
  let data = {};
  try {
    data = event.data ? event.data.json() : {};
  } catch {
    data = {};
  }
  const t = text();
  const from = data.from || "SereS";
  let title;
  let options;
  if (data.type === "login") {
    // A password login waits for this device (the main device) to allow it.
    title = t.login;
    options = { body: `${data.device || "?"} ${t.loginBody}`, tag: "login", renotify: true, requireInteraction: true };
  } else if (data.type === "call") {
    title = data.group || from;
    options = {
      body: data.group ? `${from} ${t.callIn} ${data.group}` : `${from} ${t.call}`,
      tag: "call-" + data.call,
      requireInteraction: true,
      vibrate: [400, 200, 400, 200, 400],
    };
  } else {
    title = data.group || from;
    options = {
      body: data.group ? `${from}: ${t.message}` : t.message,
      // One notification per chat, replaced by the next one.
      tag: data.chat || "seres",
      renotify: true,
    };
  }
  options.icon = "/assets/icons/icon-192.png";
  options.badge = "/assets/icons/icon-192.png";
  options.data = { chat: data.chat || null };
  event.waitUntil(self.registration.showNotification(title, options));
});

// Opens the chat: in a SereS window that is already open, or in a new one.
self.addEventListener("notificationclick", (event) => {
  event.notification.close();
  const chat = event.notification.data && event.notification.data.chat;
  const url = chat ? "/?chat=" + encodeURIComponent(chat) : "/";
  event.waitUntil(
    (async () => {
      const windows = await self.clients.matchAll({ type: "window", includeUncontrolled: true });
      // Only the chat page (/ or /index.html) understands "open-chat".
      for (const client of windows) {
        const page = new URL(client.url);
        if (page.origin !== self.location.origin || !["/", "/index.html"].includes(page.pathname)) continue;
        await client.focus();
        if (chat) client.postMessage({ type: "open-chat", chat });
        return;
      }
      await self.clients.openWindow(url);
    })(),
  );
});
