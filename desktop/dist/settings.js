"use strict";
(function () {
  const invoke = (cmd, args) => window.__TAURI_INTERNALS__.invoke(cmd, args);
  const input = document.getElementById("server");
  const error = document.getElementById("error");

  invoke("get_server").then((server) => {
    input.value = server.replace(/^https:\/\//, "");
    input.focus();
    input.select();
  });

  async function save(server) {
    error.textContent = "";
    try {
      await invoke("set_server", { server });
    } catch (message) {
      error.textContent = String(message);
    }
  }

  document.getElementById("form").addEventListener("submit", (event) => {
    event.preventDefault();
    save(input.value);
  });
  document.getElementById("reset").addEventListener("click", () => save("https://seres-chat.com"));
})();
