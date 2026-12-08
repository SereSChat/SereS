"use strict";
// SereS admin panel (runs in the separate admin container). Everything from
// the server is put into the page as text, never as HTML.
let csrf = "";
const $ = (id) => document.getElementById(id);
const ERRORS = {
    not_configured: "Das Admin-Panel ist noch nicht eingerichtet (setup-admin.sh).",
    ip: "Zugriff von dieser IP-Adresse ist nicht erlaubt.",
    rate: "Zu viele Anmeldeversuche. Bitte ein paar Minuten warten.",
    denied: "Die Anmeldung bei Microsoft wurde abgebrochen.",
    invalid: "Ungültige Anmeldung. Bitte erneut versuchen.",
    expired: "Die Anmeldung hat zu lange gedauert. Bitte erneut versuchen.",
    token: "Microsoft hat die Anmeldung nicht bestätigt (falsche Organisation, Gastkonto oder ungültiges Token).",
    not_admin: "Dieses Konto ist kein Admin. Gib ihm in Microsoft Entra die App-Rolle (Unternehmensanwendungen → SereS Admin → Benutzer und Gruppen).",
    server: "Serverfehler bei der Anmeldung.",
};
const ACTIONS = {
    login: "Angemeldet",
    logout: "Abgemeldet",
    login_failed: "Anmeldung fehlgeschlagen",
    login_denied: "Anmeldung abgelehnt (kein Admin)",
    revoke_admin_sessions: "Alle Admin-Sitzungen beendet",
    user_logout_all: "Nutzer überall abgemeldet",
    user_logout_device: "Gerät abgemeldet",
    user_ban: "Nutzer gesperrt",
    user_unban: "Sperre aufgehoben",
    user_reset_2fa: "2FA zurückgesetzt",
    user_reset_profile: "Profil zurückgesetzt",
    user_send_reset: "Link zum Passwort-Zurücksetzen gesendet",
    user_delete: "Nutzer gelöscht",
    group_delete: "Gruppe gelöscht",
};
function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text != null)
        node.textContent = text;
    if (className)
        node.className = className;
    return node;
}
function when(value) {
    if (!value)
        return "–";
    const date = new Date(value);
    return isNaN(date.getTime()) ? value : date.toLocaleString("de-DE");
}
function bytes(n) {
    const units = ["B", "KB", "MB", "GB", "TB"];
    let i = 0;
    while (n >= 1024 && i < units.length - 1) {
        n /= 1024;
        i++;
    }
    return `${n.toFixed(i ? 1 : 0)} ${units[i]}`;
}
function toast(text) {
    const box = $("toast");
    box.textContent = text;
    box.hidden = false;
    window.setTimeout(() => { box.hidden = true; }, 3500);
}
class ApiFailure extends Error {
    constructor(message, code) {
        super(message);
        this.code = code;
    }
}
async function api(path, body) {
    const init = { credentials: "same-origin", headers: {} };
    if (body !== undefined) {
        init.method = "POST";
        init.headers = { "Content-Type": "application/json", "X-Admin-CSRF": csrf };
        init.body = JSON.stringify(body);
    }
    const response = await fetch(path, init);
    let data = {};
    try {
        data = await response.json();
    }
    catch { /* empty */ }
    if (!response.ok || data.success === false) {
        const code = String(data.code || "");
        if (code === "login") {
            showLogin();
        }
        throw new ApiFailure(String(data.message || `Fehler ${response.status}`), code);
    }
    return data;
}
async function run(action) {
    try {
        await action();
    }
    catch (err) {
        if (err instanceof ApiFailure && err.code === "reauth") {
            const again = await ask("Erneut anmelden", "Für diese Aktion musst du dich neu bei Microsoft anmelden (höchstens 15 Minuten alt).", null, "Neu anmelden");
            if (again !== null)
                window.location.href = "/api/admin/auth/login";
            return;
        }
        toast(err instanceof Error ? err.message : String(err));
    }
}
/// Dialog: returns the typed text (or "" without input), null on cancel.
function ask(title, text, input, ok = "OK") {
    const dialog = $("dialog");
    const field = $("dialog-input");
    $("dialog-title").textContent = title;
    $("dialog-text").textContent = text;
    $("dialog-ok").textContent = ok;
    field.hidden = !input;
    field.value = "";
    field.placeholder = input ? input.placeholder : "";
    return new Promise((resolve) => {
        let result = null;
        const form = $("dialog-form");
        const submit = (event) => { event.preventDefault(); result = input ? field.value : ""; dialog.close(); };
        const cancel = () => dialog.close();
        form.addEventListener("submit", submit);
        $("dialog-cancel").addEventListener("click", cancel);
        dialog.addEventListener("close", () => {
            form.removeEventListener("submit", submit);
            $("dialog-cancel").removeEventListener("click", cancel);
            resolve(result);
        }, { once: true });
        dialog.showModal();
        if (input)
            field.focus();
    });
}
function showLogin() {
    $("app-view").hidden = true;
    $("login-view").hidden = false;
}
function pager(container, total, pageSize, page, go) {
    container.replaceChildren();
    const pages = Math.max(1, Math.ceil(total / pageSize));
    const back = el("button", "‹ Zurück");
    back.disabled = page <= 0;
    back.addEventListener("click", () => go(page - 1));
    const next = el("button", "Weiter ›");
    next.disabled = page >= pages - 1;
    next.addEventListener("click", () => go(page + 1));
    container.append(back, el("span", `Seite ${page + 1} von ${pages} · ${total} Einträge`, "muted"), next);
}
function row(cells, onClick) {
    const tr = el("tr");
    for (const cell of cells) {
        const td = el("td");
        if (typeof cell === "string") {
            td.textContent = cell;
            td.title = cell;
        }
        else
            td.append(cell);
        tr.append(td);
    }
    if (onClick)
        tr.addEventListener("click", () => {
            tr.parentElement?.querySelectorAll("tr.selected").forEach((r) => r.classList.remove("selected"));
            tr.classList.add("selected");
            onClick();
        });
    return tr;
}
function facts(pairs) {
    const dl = el("dl");
    for (const [k, v] of pairs)
        dl.append(el("dt", k), el("dd", v));
    return dl;
}
function button(text, className, onClick) {
    const b = el("button", text, className);
    b.type = "button";
    b.addEventListener("click", onClick);
    return b;
}
// ------------------------------------------------------------- overview
async function loadStats() {
    const s = await api("/api/admin/stats");
    const items = [
        ["Nutzer", String(s.users)], ["Gerade online", String(s.online)], ["Aktiv (24 h)", String(s.active_day)],
        ["Neu (7 Tage)", String(s.new_week)], ["Gesperrt", String(s.banned)], ["Angemeldete Geräte", String(s.sessions)],
        ["Direktchats", String(s.dms)], ["Gruppen", String(s.groups)], ["Nachrichten", String(s.messages)],
        ["Nachrichten (24 h)", String(s.messages_day)], ["Dateien", `${s.files} (${bytes(s.file_bytes)})`], ["Anrufe (24 h)", String(s.calls_day)],
    ];
    $("stats").replaceChildren(...items.map(([label, value]) => {
        const box = el("div", null, "stat");
        box.append(el("span", label, "muted"), el("b", value));
        return box;
    }));
}
// ------------------------------------------------------------- users
let userPage = 0;
async function loadUsers() {
    const q = encodeURIComponent($("user-search").value.trim());
    const filter = $("user-banned").checked ? "&filter=banned" : "";
    const data = await api(`/api/admin/users?q=${q}&page=${userPage}${filter}`);
    $("user-rows").replaceChildren(...data.users.map((u) => {
        const status = u.banned_at ? el("span", "gesperrt", "badge red") : el("span", u.sessions ? `${u.sessions} Gerät(e)` : "abgemeldet", "badge");
        return row([u.username || u.id, u.email || "–", when(u.last_seen), status], () => run(() => showUser(u.id)));
    }));
    pager($("user-pager"), data.total, data.page_size, userPage, (p) => { userPage = p; run(loadUsers); });
}
async function showUser(id) {
    const { user: u } = await api(`/api/admin/users/${encodeURIComponent(id)}`);
    const box = $("user-detail");
    box.replaceChildren();
    const title = el("h2", u.display_name ? `${u.display_name} (@${u.username})` : `@${u.username}`);
    box.append(title);
    if (u.banned_at)
        box.append(el("p", `Gesperrt seit ${when(u.banned_at)}${u.ban_reason ? `: ${u.ban_reason}` : ""}`, "error"));
    box.append(facts([
        ["ID", u.id], ["E-Mail", u.email || "–"], ["Status", u.status_text || "–"],
        ["Registriert", when(u.created_at)], ["Zuletzt online", when(u.last_seen)],
        ["2FA", [u.totp ? "Authenticator-App" : "", u.passkeys ? `${u.passkeys} Passkey(s)` : ""].filter(Boolean).join(", ") || "aus"],
        ["Wiederherstellungscodes", String(u.recovery_codes)], ["Profilbild", u.avatar ? "ja" : "nein"],
        ["Freunde", String(u.friends)], ["Direktchats", String(u.dms)], ["Gesendete Nachrichten", String(u.messages)],
        ["Hochgeladene Dateien", bytes(u.file_bytes)],
    ]));
    const name = String(u.username || u.id);
    const actions = el("div", null, "actions");
    const post = (path, body, done) => run(async () => {
        await api(`/api/admin/users/${encodeURIComponent(id)}/${path}`, body);
        toast(done);
        await Promise.all([showUser(id), loadUsers()]);
    });
    actions.append(button("Überall abmelden", "", async () => {
        if (await ask("Überall abmelden?", `${name} wird auf allen Geräten abgemeldet.`, null) !== null)
            post("logout_all", {}, "Abgemeldet.");
    }));
    if (u.banned_at) {
        actions.append(button("Sperre aufheben", "", () => post("unban", {}, "Sperre aufgehoben.")));
    }
    else {
        actions.append(button("Sperren", "danger", async () => {
            const reason = await ask("Nutzer sperren", `${name} wird abgemeldet und kann sich nicht mehr anmelden.`, { placeholder: "Grund (optional)" }, "Sperren");
            if (reason !== null)
                post("ban", { reason }, "Gesperrt.");
        }));
    }
    if (u.email) {
        actions.append(button("Passwort-Link senden", "", async () => {
            const note = u.totp || u.passkeys
                ? " Achtung: Das Konto hat 2FA. Der Link funktioniert erst, wenn du vorher 2FA zurücksetzt."
                : "";
            if (await ask("Link zum Passwort-Zurücksetzen senden?", `${name} bekommt an ${u.email} eine E-Mail mit einem Link (60 Minuten gültig). Wegen der Verschlüsselung kann die Person danach alte Nachrichten nicht mehr lesen, außer sie hat einen Backup-Code.${note}`, null, "Senden") !== null)
                post("send_reset", { lang: "de" }, "E-Mail wird gesendet.");
        }));
    }
    actions.append(button("Profil zurücksetzen", "", async () => {
        if (await ask("Profil zurücksetzen?", "Profilbild, Anzeigename und Status werden entfernt.", null) !== null)
            post("reset_profile", {}, "Profil zurückgesetzt.");
    }));
    if (u.totp || u.passkeys) {
        actions.append(button("2FA zurücksetzen", "danger", async () => {
            if (await ask("2FA zurücksetzen?", `Authenticator-App und Passkeys von ${name} werden entfernt. Nur machen, wenn die Person sicher ist, wer sie ist.`, null) !== null)
                post("reset_2fa", {}, "2FA zurückgesetzt.");
        }));
    }
    actions.append(button("Konto löschen", "danger", async () => {
        const typed = await ask("Konto endgültig löschen", `Das Konto, Freundschaften, Geräte und Gruppen, in denen nur ${name} ist, werden gelöscht. Gesendete Nachrichten bleiben bei den anderen. Zum Bestätigen den Benutzernamen eintippen.`, { placeholder: name }, "Löschen");
        if (typed === null)
            return;
        if (typed !== name) {
            toast("Benutzername stimmt nicht.");
            return;
        }
        await run(async () => {
            await api(`/api/admin/users/${encodeURIComponent(id)}/delete`, { confirm: typed });
            toast("Konto gelöscht.");
            $("user-detail").replaceChildren(el("p", "Nutzer auswählen.", "muted"));
            await loadUsers();
        });
    }));
    box.append(actions);
    box.append(el("h3", `Geräte (${u.devices.length})`, "sub"));
    for (const d of u.devices) {
        const item = el("div", null, "item");
        const label = `${d.main ? "★ Hauptgerät · " : ""}${d.approved ? "" : "wartet auf Freigabe · "}${d.user_agent || "Unbekannt"} · zuletzt ${when(d.last_seen)}`;
        item.append(el("span", label), button("Abmelden", "", () => post(`sessions/${encodeURIComponent(d.id)}/delete`, {}, "Gerät abgemeldet.")));
        box.append(item);
    }
    box.append(el("h3", `Gruppen (${u.groups.length})`, "sub"));
    for (const g of u.groups) {
        const item = el("div", null, "item");
        item.append(el("span", `${g.name || "(ohne Namen)"} · ${g.role} · ${g.members} Mitglieder`));
        box.append(item);
    }
}
// ------------------------------------------------------------- groups
let groupPage = 0;
async function loadGroups() {
    const q = encodeURIComponent($("group-search").value.trim());
    const data = await api(`/api/admin/groups?q=${q}&page=${groupPage}`);
    $("group-rows").replaceChildren(...data.groups.map((g) => row([g.name || "(ohne Namen)", g.owner || "–", String(g.members), when(g.last_activity)], () => run(() => showGroup(g.id)))));
    pager($("group-pager"), data.total, data.page_size, groupPage, (p) => { groupPage = p; run(loadGroups); });
}
async function showGroup(id) {
    const { group: g } = await api(`/api/admin/groups/${encodeURIComponent(id)}`);
    const box = $("group-detail");
    const name = String(g.name || "");
    box.replaceChildren(el("h2", name || "(ohne Namen)"), facts([
        ["ID", g.id], ["Besitzer", g.owner || "–"], ["Erstellt", when(g.created_at)],
        ["Letzte Aktivität", when(g.last_activity)], ["Einladungslink", g.invite_link ? "aktiv" : "aus"],
        ["Nachrichten", String(g.messages)], ["Dateien", bytes(g.file_bytes)],
    ]));
    const actions = el("div", null, "actions");
    actions.append(button("Gruppe löschen", "danger", async () => {
        const typed = await ask("Gruppe endgültig löschen", "Alle Nachrichten, Dateien und Mitgliedschaften der Gruppe werden gelöscht. Zum Bestätigen den Gruppennamen eintippen.", { placeholder: name || "(leer lassen)" }, "Löschen");
        if (typed === null)
            return;
        await run(async () => {
            await api(`/api/admin/groups/${encodeURIComponent(id)}/delete`, { confirm: typed });
            toast("Gruppe gelöscht.");
            box.replaceChildren(el("p", "Gruppe auswählen.", "muted"));
            await loadGroups();
        });
    }));
    box.append(actions, el("h3", `Mitglieder (${g.members.length})`, "sub"));
    for (const m of g.members) {
        const item = el("div", null, "item");
        item.append(el("span", `${m.display_name || m.username} (@${m.username}) · ${m.role}`));
        item.append(button("Nutzer öffnen", "", () => { switchTab("users"); run(() => showUser(m.id)); }));
        box.append(item);
    }
}
// ------------------------------------------------------------- audit log
let auditPage = 0;
async function loadAudit() {
    const data = await api(`/api/admin/audit?page=${auditPage}`);
    $("audit-rows").replaceChildren(...data.entries.map((e) => row([when(e.at), e.admin || "–", ACTIONS[e.action] || e.action, e.target || "–", e.detail || "", e.ip || ""])));
    pager($("audit-pager"), data.total, data.page_size, auditPage, (p) => { auditPage = p; run(loadAudit); });
}
// ------------------------------------------------------------- start
function switchTab(tab) {
    document.querySelectorAll("#tabs button").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
    document.querySelectorAll(".tab").forEach((s) => { s.hidden = s.id !== `tab-${tab}`; });
    const loaders = { overview: loadStats, users: loadUsers, groups: loadGroups, audit: loadAudit };
    run(loaders[tab]);
}
async function start() {
    const params = new URLSearchParams(window.location.search);
    const errorCode = params.get("error");
    if (errorCode) {
        let text = ERRORS[errorCode] || "Anmeldung fehlgeschlagen.";
        const oid = params.get("oid");
        if (errorCode === "not_admin" && oid && /^[0-9a-f-]{36}$/i.test(oid)) {
            text += ` Objekt-ID dieses Kontos: ${oid} (nur nötig, falls du die Objekt-ID-Liste nutzt).`;
        }
        $("login-error").textContent = text;
        $("login-error").hidden = false;
        window.history.replaceState(null, "", "/");
    }
    const session = await api("/api/admin/session");
    if (!session.configured) {
        $("login-error").textContent = ERRORS.not_configured;
        $("login-error").hidden = false;
        $("login-button").hidden = true;
    }
    if (!session.logged_in) {
        showLogin();
        return;
    }
    csrf = session.csrf;
    $("admin-name").textContent = `${session.name || ""} ${session.upn ? `(${session.upn})` : ""}`.trim();
    $("login-view").hidden = true;
    $("app-view").hidden = false;
    document.querySelectorAll("#tabs button").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab || "overview")));
    let timer = 0;
    const debounced = (load) => () => { window.clearTimeout(timer); timer = window.setTimeout(load, 250); };
    $("user-search").addEventListener("input", debounced(() => { userPage = 0; run(loadUsers); }));
    $("user-banned").addEventListener("change", () => { userPage = 0; run(loadUsers); });
    $("group-search").addEventListener("input", debounced(() => { groupPage = 0; run(loadGroups); }));
    $("logout-button").addEventListener("click", () => run(async () => {
        await api("/api/admin/logout", {});
        window.location.href = "/";
    }));
    $("revoke-admins").addEventListener("click", async () => {
        if (await ask("Alle Admin-Sitzungen beenden?", "Alle Admins (auch du) werden sofort abgemeldet.", null) === null)
            return;
        await run(async () => { await api("/api/admin/sessions/revoke_all", {}); window.location.href = "/"; });
    });
    switchTab("overview");
}
document.addEventListener("DOMContentLoaded", () => { run(start); });
