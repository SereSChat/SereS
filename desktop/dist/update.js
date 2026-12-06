"use strict";
(function () {
  const invoke = (cmd, args) => window.__TAURI_INTERNALS__.invoke(cmd, args);
  const texts = {
    en: {
      title: "A new version is available",
      update: "Update now",
      store: "Open Microsoft Store",
      downloading: "Downloading …",
      installing: "Installing … SereS restarts in a moment.",
      storeHint: "Install the update in the Microsoft Store, then open SereS again.",
      failed: "The update could not be installed. Please try again later.",
    },
    de: {
      title: "Eine neue Version ist verfügbar",
      update: "Jetzt aktualisieren",
      store: "Microsoft Store öffnen",
      downloading: "Wird heruntergeladen …",
      installing: "Wird installiert … SereS startet gleich neu.",
      storeHint: "Installiere das Update im Microsoft Store und öffne SereS danach wieder.",
      failed: "Das Update konnte nicht installiert werden. Bitte versuche es später erneut.",
    },
    fr: {
      title: "Une nouvelle version est disponible",
      update: "Mettre à jour",
      store: "Ouvrir le Microsoft Store",
      downloading: "Téléchargement …",
      installing: "Installation … SereS va redémarrer.",
      storeHint: "Installez la mise à jour dans le Microsoft Store, puis rouvrez SereS.",
      failed: "La mise à jour n'a pas pu être installée. Veuillez réessayer plus tard.",
    },
  };
  const title = document.getElementById("title");
  const status = document.getElementById("status");
  const error = document.getElementById("error");
  const progress = document.getElementById("progress");
  const bar = document.getElementById("bar");
  const button = document.getElementById("update");
  let t = texts.en;
  let store = false;
  let timer = null;

  const mb = (bytes) => (bytes / 1048576).toFixed(1) + " MB";

  function watchProgress() {
    timer = setInterval(async () => {
      const { downloaded, total } = await invoke("update_progress");
      if (total > 0) {
        bar.style.width = Math.min(100, (downloaded / total) * 100) + "%";
        status.textContent = t.downloading + " " + mb(downloaded) + " / " + mb(total);
      }
    }, 250);
  }

  async function update() {
    error.textContent = "";
    button.disabled = true;
    if (store) {
      status.textContent = t.storeHint;
      try {
        await invoke("install_update");
      } catch (message) {
        console.warn(message);
        error.textContent = t.failed;
      }
      button.disabled = false;
      return;
    }
    progress.hidden = false;
    bar.style.width = "0";
    status.textContent = t.downloading;
    watchProgress();
    try {
      await invoke("install_update");
      bar.style.width = "100%";
      status.textContent = t.installing;
    } catch (message) {
      console.warn(message);
      progress.hidden = true;
      status.textContent = "";
      error.textContent = t.failed;
      button.disabled = false;
    } finally {
      clearInterval(timer);
    }
  }

  invoke("update_info").then((info) => {
    t = texts[info.lang] || texts.en;
    document.documentElement.lang = texts[info.lang] ? info.lang : "en";
    store = info.store;
    title.textContent = t.title;
    button.textContent = store ? t.store : t.update;
  });
  button.addEventListener("click", update);
})();
