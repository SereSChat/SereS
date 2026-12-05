"use strict";
(function () {
  const invoke = (cmd, args) => window.__TAURI_INTERNALS__.invoke(cmd, args);
  const text = document.getElementById("text");
  const status = document.getElementById("status");
  const error = document.getElementById("error");
  const bar = document.getElementById("bar");
  const retry = document.getElementById("retry");
  let timer = null;

  const mb = (bytes) => (bytes / 1048576).toFixed(1).replace(".", ",") + " MB";

  function watchProgress() {
    timer = setInterval(async () => {
      const { downloaded, total } = await invoke("update_progress");
      if (total > 0) {
        bar.style.width = Math.min(100, (downloaded / total) * 100) + "%";
        status.textContent = "Wird heruntergeladen … " + mb(downloaded) + " von " + mb(total);
      } else if (downloaded > 0) {
        status.textContent = "Wird heruntergeladen … " + mb(downloaded);
      }
    }, 250);
  }

  async function start() {
    error.textContent = "";
    retry.hidden = true;
    const info = await invoke("update_info");
    if (!info.release) {
      // No update needed (any more): back to SereS.
      status.textContent = "SereS ist aktuell.";
      return;
    }
    if (info.store) {
      // Microsoft Store build: the Store installs the update.
      const wanted = (info.release.msstore && info.release.msstore.version) || info.release.version;
      text.textContent =
        "Version " + wanted + " ist im Microsoft Store verfügbar (du hast " + info.current + "). " +
        "Bitte aktualisiere SereS im Store. Danach startet die App wieder normal.";
      status.textContent = "";
      retry.textContent = "Microsoft Store öffnen";
      retry.hidden = false;
      try {
        await invoke("install_update");
      } catch (message) {
        error.textContent = String(message);
      }
      return;
    }
    text.textContent =
      "Version " + info.release.version + " ist da (du hast " + info.current + "). " +
      "Die App kann erst wieder benutzt werden, wenn sie aktualisiert ist.";
    status.textContent = "Wird heruntergeladen …";
    watchProgress();
    try {
      await invoke("install_update");
      bar.style.width = "100%";
      status.textContent = "Wird installiert … SereS startet gleich neu.";
    } catch (message) {
      error.textContent = String(message);
      status.textContent = "";
      bar.style.width = "0";
      retry.hidden = false;
    } finally {
      clearInterval(timer);
    }
  }

  retry.addEventListener("click", () => start());
  start();
})();
