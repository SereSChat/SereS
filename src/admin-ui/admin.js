"use strict";
// SereS admin panel (runs in the separate admin container). Everything from
// the server is put into the page as text, never as HTML.
let csrf = "";
let sessionEnd = 0;
const $ = (id) => document.getElementById(id);
/// Every failed sign-in shows only this, whatever went wrong.
const NOT_AUTHORIZED = "You're not authorized.";
const NOT_CONFIGURED = "Das Admin-Panel ist noch nicht eingerichtet (setup-admin.sh).";
const ACTIONS = {
    login: "Angemeldet",
    logout: "Abgemeldet",
    login_failed: "Anmeldung fehlgeschlagen",
    login_denied: "Anmeldung abgelehnt (kein Admin)",
    revoke_admin_sessions: "Alle Admin-Sitzungen beendet",
    admin_session_revoked: "Admin-Sitzung beendet",
    user_logout_all: "Nutzer überall abgemeldet",
    user_logout_device: "Gerät abgemeldet",
    user_ban: "Nutzer gesperrt",
    user_unban: "Sperre aufgehoben",
    user_reset_2fa: "2FA zurückgesetzt",
    user_reset_profile: "Profil zurückgesetzt",
    user_send_reset: "Passwort-Link gesendet",
    user_set_email: "E-Mail geändert",
    user_set_display_name: "Anzeigename geändert",
    user_export: "Daten exportiert",
    user_create: "Nutzer angelegt",
    user_temp_password: "Neues vorläufiges Passwort",
    user_delete: "Nutzer gelöscht",
    group_delete: "Gruppe gelöscht",
    system_cleanup: "Aufgeräumt",
    store_check: "Store-Version abgefragt",
    store_release: "Store-Version sofort freigegeben",
    report_update: "Meldung bearbeitet",
    report_delete: "Meldung gelöscht",
};
const REASONS = {
    spam: ["Spam", "campaign"],
    harassment: ["Belästigung", "front_hand"],
    illegal: ["Illegale Inhalte", "gavel"],
    impersonation: ["Identitätsdiebstahl", "theater_comedy"],
    other: ["Sonstiges", "flag"],
};
const TABS = {
    overview: ["Übersicht", "space_dashboard"],
    users: ["Nutzer", "group"],
    reports: ["Meldungen", "flag"],
    groups: ["Gruppen", "forum"],
    system: ["System", "dns"],
    admins: ["Admins", "shield_person"],
    audit: ["Protokoll", "receipt_long"],
};
/// On phones the bottom bar shows these, the rest is under "Mehr".
const MOBILE_TABS = ["overview", "users", "reports", "groups"];
// ------------------------------------------------------------- helpers
function el(tag, text, className) {
    const node = document.createElement(tag);
    if (text != null)
        node.textContent = text;
    if (className)
        node.className = className;
    return node;
}
function icon(name, className = "") {
    const span = el("span", name, `icon ${className}`.trim());
    span.setAttribute("aria-hidden", "true");
    return span;
}
function when(value) {
    if (!value)
        return "–";
    const date = new Date(value);
    return isNaN(date.getTime()) ? value : date.toLocaleString("de-DE", { dateStyle: "medium", timeStyle: "short" });
}
function ago(value) {
    if (!value)
        return "nie";
    const date = new Date(value);
    if (isNaN(date.getTime()))
        return value;
    const s = Math.round((Date.now() - date.getTime()) / 1000);
    if (s < 60)
        return "gerade eben";
    if (s < 3600)
        return `vor ${Math.floor(s / 60)} Min.`;
    if (s < 86400)
        return `vor ${Math.floor(s / 3600)} Std.`;
    if (s < 30 * 86400)
        return `vor ${Math.floor(s / 86400)} Tag${Math.floor(s / 86400) === 1 ? "" : "en"}`;
    return date.toLocaleDateString("de-DE");
}
function isOnline(value) {
    if (!value)
        return false;
    const t = new Date(value).getTime();
    return !isNaN(t) && Date.now() - t < 120000;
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
function num(n) {
    return Number(n || 0).toLocaleString("de-DE");
}
function duration(seconds) {
    const d = Math.floor(seconds / 86400);
    const h = Math.floor((seconds % 86400) / 3600);
    const m = Math.floor((seconds % 3600) / 60);
    if (d)
        return `${d} T. ${h} Std.`;
    if (h)
        return `${h} Std. ${m} Min.`;
    return `${m} Min.`;
}
const AVATAR_COLORS = ["#2f7f73", "#3d6fa8", "#7a5aa6", "#a3566a", "#a8743a", "#4f7d3a", "#386f86"];
function avatar(name, size = "", online = false) {
    const box = el("div", (name || "?").replace(/^@/, "").slice(0, 2).toUpperCase(), `avatar ${size}`.trim());
    let hash = 0;
    for (const ch of name || "")
        hash = (hash * 31 + ch.charCodeAt(0)) >>> 0;
    box.style.background = AVATAR_COLORS[hash % AVATAR_COLORS.length];
    box.setAttribute("aria-hidden", "true");
    if (online)
        box.append(el("span", null, "online"));
    return box;
}
function badge(text, color = "") {
    return el("span", text, `badge ${color}`.trim());
}
let toastTimer = 0;
function toast(text) {
    const box = $("toast");
    box.textContent = text;
    box.hidden = false;
    window.clearTimeout(toastTimer);
    toastTimer = window.setTimeout(() => { box.hidden = true; }, 3500);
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
        if (code === "login")
            showLogin();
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
            const again = await ask("Erneut anmelden", "Für diese Aktion musst du dich neu bei Microsoft anmelden (höchstens 15 Minuten alt).", null, "Neu anmelden", false);
            if (again !== null)
                window.location.href = "/api/admin/auth/login";
            return;
        }
        toast(err instanceof Error ? err.message : String(err));
    }
}
/// Dialog: returns the typed text (or "" without input), null on cancel.
function ask(title, text, input, ok = "OK", danger = true) {
    const dialog = $("dialog");
    const field = $("dialog-input");
    $("dialog-title").textContent = title;
    $("dialog-text").textContent = text;
    const okButton = $("dialog-ok");
    okButton.textContent = ok;
    okButton.className = danger ? "btn danger" : "btn primary";
    field.hidden = !input;
    field.value = input?.value || "";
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
    const back = button("Zurück", "", () => go(page - 1), "chevron_left");
    back.disabled = page <= 0;
    const next = button("Weiter", "", () => go(page + 1), "chevron_right");
    next.disabled = page >= pages - 1;
    container.append(back, el("span", `Seite ${page + 1} von ${pages} · ${num(total)}`, "muted tiny"), next);
}
function button(text, className, onClick, iconName) {
    const b = el("button", null, `btn ${className}`.trim());
    b.type = "button";
    if (iconName)
        b.append(icon(iconName));
    b.append(document.createTextNode(text));
    b.addEventListener("click", onClick);
    return b;
}
function empty(iconName, text) {
    const box = el("div", null, "empty");
    box.append(icon(iconName), el("p", text));
    return box;
}
function info(pairs) {
    const dl = el("dl", null, "info");
    for (const [k, v] of pairs) {
        const div = el("div");
        div.append(el("dt", k), el("dd", v));
        dl.append(div);
    }
    return dl;
}
function section(title, ...children) {
    const box = el("div", null, "section");
    box.append(el("h3", title), ...children);
    return box;
}
function listItem(title, sub, lead, trail, onClick) {
    const item = el("div", null, "list-item");
    if (lead)
        item.append(lead);
    const grow = el("div", null, "grow");
    grow.append(el("div", title, "title"), el("div", sub, "sub"));
    item.append(grow);
    if (trail)
        item.append(trail);
    if (onClick) {
        item.classList.add("clickable");
        item.tabIndex = 0;
        item.addEventListener("click", onClick);
        item.addEventListener("keydown", (e) => { if (e.key === "Enter")
            onClick(); });
    }
    return item;
}
function selectRow(row) {
    row.parentElement?.querySelectorAll(".row.selected").forEach((r) => r.classList.remove("selected"));
    row.classList.add("selected");
}
function makeRow(className, onClick) {
    const row = el("div", null, `row ${className}`.trim());
    if (onClick) {
        row.tabIndex = 0;
        row.setAttribute("role", "button");
        const go = () => { selectRow(row); onClick(); };
        row.addEventListener("click", go);
        row.addEventListener("keydown", (e) => { if (e.key === "Enter")
            go(); });
    }
    return row;
}
function cellText(title, sub) {
    const box = el("div");
    box.style.minWidth = "0";
    box.append(el("div", title, "title"));
    if (sub != null)
        box.append(el("div", sub, "sub"));
    return box;
}
/// Fills a detail panel; on phones it opens as a full-screen sheet.
function openDetail(id, ...children) {
    const box = $(id);
    const inner = el("div", null, "detail-inner");
    inner.append(...children);
    box.replaceChildren(inner);
    box.classList.add("open");
    box.scrollTop = 0;
}
function closeDetail(id, iconName, text) {
    const box = $(id);
    box.classList.remove("open");
    box.replaceChildren(empty(iconName, text));
    document.querySelectorAll(`#${id.replace("-detail", "-list")} .row.selected`).forEach((r) => r.classList.remove("selected"));
}
function backButton(id, iconName, text) {
    const b = el("button", null, "icon-btn detail-back");
    b.type = "button";
    b.title = "Zurück";
    b.setAttribute("aria-label", "Zurück");
    b.append(icon("arrow_back"));
    b.addEventListener("click", () => closeDetail(id, iconName, text));
    return b;
}
function detailHead(back, lead, title, sub, badges = []) {
    const head = el("div", null, "detail-head");
    const text = el("div");
    text.style.minWidth = "0";
    text.style.flex = "1";
    text.append(el("h2", title), el("div", sub, "muted tiny"));
    if (badges.length) {
        const b = el("div", null, "badges");
        b.style.justifyContent = "flex-start";
        b.style.marginTop = "6px";
        b.append(...badges);
        text.append(b);
    }
    head.append(back, lead, text);
    return head;
}
// ------------------------------------------------------------- chart
/// Bar chart with hover tooltip and a table view for screen readers.
function barChart(container, days, label) {
    const ns = "http://www.w3.org/2000/svg";
    const width = 560;
    const height = 170;
    const bottom = 22;
    const top = 10;
    const max = Math.max(1, ...days.map((d) => d.value));
    const step = width / days.length;
    const barWidth = Math.min(26, step * 0.62);
    const svg = document.createElementNS(ns, "svg");
    svg.setAttribute("viewBox", `0 0 ${width} ${height}`);
    svg.setAttribute("preserveAspectRatio", "none");
    svg.setAttribute("role", "img");
    svg.setAttribute("aria-label", `${label}, letzte ${days.length} Tage`);
    for (const f of [0, 0.5, 1]) {
        const y = top + (height - bottom - top) * (1 - f);
        const line = document.createElementNS(ns, "line");
        line.setAttribute("x1", "0");
        line.setAttribute("x2", String(width));
        line.setAttribute("y1", String(y));
        line.setAttribute("y2", String(y));
        line.setAttribute("class", "grid");
        svg.append(line);
    }
    const tooltip = $("tooltip");
    days.forEach((d, i) => {
        const h = d.value ? Math.max(3, ((height - bottom - top) * d.value) / max) : 0;
        const x = i * step + (step - barWidth) / 2;
        const y = height - bottom - h;
        const r = Math.min(4, barWidth / 2, h);
        const hit = document.createElementNS(ns, "rect");
        hit.setAttribute("x", String(i * step));
        hit.setAttribute("y", "0");
        hit.setAttribute("width", String(step));
        hit.setAttribute("height", String(height));
        hit.setAttribute("class", "hit");
        const bar = document.createElementNS(ns, "path");
        // Rounded top, flat base on the baseline.
        bar.setAttribute("d", h ? `M${x},${height - bottom} V${y + r} Q${x},${y} ${x + r},${y} H${x + barWidth - r} Q${x + barWidth},${y} ${x + barWidth},${y + r} V${height - bottom} Z` : "");
        bar.setAttribute("class", "bar");
        const date = new Date(`${d.day}T12:00:00`);
        const dayLabel = date.toLocaleDateString("de-DE", { weekday: "short", day: "numeric", month: "numeric" });
        const show = (e) => {
            tooltip.textContent = `${dayLabel}: ${num(d.value)} ${label}`;
            tooltip.hidden = false;
            tooltip.style.left = `${Math.min(window.innerWidth - tooltip.offsetWidth - 8, e.clientX + 12)}px`;
            tooltip.style.top = `${e.clientY - 34}px`;
            bar.classList.add("hover");
        };
        hit.addEventListener("mousemove", show);
        hit.addEventListener("mouseleave", () => { tooltip.hidden = true; bar.classList.remove("hover"); });
        svg.append(hit, bar);
        if (i % 2 === days.length % 2 || days.length <= 7) {
            const text = document.createElementNS(ns, "text");
            text.setAttribute("x", String(i * step + step / 2));
            text.setAttribute("y", String(height - 6));
            text.setAttribute("text-anchor", "middle");
            text.textContent = `${date.getDate()}.${date.getMonth() + 1}.`;
            svg.append(text);
        }
    });
    const total = days.reduce((sum, d) => sum + d.value, 0);
    const details = el("details");
    details.append(el("summary", "Als Tabelle"));
    const table = el("table");
    const head = el("tr");
    head.append(el("th", "Tag"), el("th", label));
    table.append(head);
    for (const d of days) {
        const tr = el("tr");
        tr.append(el("td", new Date(`${d.day}T12:00:00`).toLocaleDateString("de-DE")), el("td", num(d.value)));
        table.append(tr);
    }
    details.append(table);
    container.replaceChildren(svg, el("div", `Insgesamt ${num(total)} · höchstens ${num(max)} an einem Tag`, "total"), details);
}
// ------------------------------------------------------------- overview
async function loadOverview() {
    const [s, h] = await Promise.all([api("/api/admin/stats"), api("/api/admin/stats/history")]);
    updateReportCount(Number(s.reports_open || 0));
    const items = [
        ["group", "Nutzer", num(s.users), "", "users"],
        ["wifi", "Gerade online", num(s.online), "", "users:online"],
        ["bolt", "Aktiv (24 h)", num(s.active_day)],
        ["person_add", "Neu (7 Tage)", num(s.new_week), "", "users:new"],
        ["flag", "Offene Meldungen", num(s.reports_open), s.reports_open ? "red" : "", "reports"],
        ["block", "Gesperrt", num(s.banned), s.banned ? "red" : "", "users:banned"],
        ["devices", "Angemeldete Geräte", num(s.sessions)],
        ["chat", "Direktchats", num(s.dms)],
        ["forum", "Gruppen", num(s.groups), "", "groups"],
        ["mail", "Nachrichten", num(s.messages)],
        ["schedule", "Nachrichten (24 h)", num(s.messages_day)],
        ["attach_file", "Dateien", `${num(s.files)} · ${bytes(s.file_bytes)}`],
        ["call", "Anrufe (24 h)", num(s.calls_day)],
    ];
    $("stats").replaceChildren(...items.map(([iconName, label, value, color, link]) => {
        const box = el("div", null, "stat");
        const bubble = el("div", null, `bubble ${color || ""}`.trim());
        bubble.append(icon(iconName));
        const text = el("div");
        text.append(el("b", value), el("span", label));
        box.append(bubble, text);
        if (link) {
            box.style.cursor = "pointer";
            box.tabIndex = 0;
            box.setAttribute("role", "button");
            const go = () => {
                const [tab, filter] = link.split(":");
                if (tab === "users")
                    setUserFilter(filter || "");
                switchTab(tab);
            };
            box.addEventListener("click", go);
            box.addEventListener("keydown", (e) => { if (e.key === "Enter")
                go(); });
        }
        return box;
    }));
    barChart($("chart-signups"), h.days.map((d) => ({ day: d.day, value: d.signups })), "Registrierungen");
    barChart($("chart-messages"), h.days.map((d) => ({ day: d.day, value: d.messages })), "Nachrichten");
    const newest = $("newest-users");
    newest.replaceChildren(...(h.newest_users.length ? h.newest_users.map((u) => listItem(u.display_name || `@${u.username}`, `@${u.username} · ${ago(u.created_at)}`, avatar(u.username || "", "small"), undefined, () => { switchTab("users"); run(() => showUser(u.id)); })) : [empty("person_off", "Noch keine Nutzer")]));
    const groups = $("top-groups");
    groups.replaceChildren(...(h.top_groups.length ? h.top_groups.map((g) => listItem(g.name || "(ohne Namen)", `${num(g.members)} Mitglieder`, avatar(g.name || "#", "small"), badge(`${num(g.recent)} Nachr.`, "teal"), () => { switchTab("groups"); run(() => showGroup(g.id)); })) : [empty("forum", "Noch keine Gruppen")]));
}
// ------------------------------------------------------------- users
let userPage = 0;
let userFilter = "";
function setUserFilter(filter) {
    userFilter = filter;
    userPage = 0;
    document.querySelectorAll("#user-filters button").forEach((b) => b.classList.toggle("active", (b.dataset.filter || "") === filter));
}
async function loadUsers() {
    const q = encodeURIComponent($("user-search").value.trim());
    const sort = encodeURIComponent($("user-sort").value);
    const data = await api(`/api/admin/users?q=${q}&page=${userPage}&filter=${encodeURIComponent(userFilter)}&sort=${sort}`);
    const list = $("user-list");
    if (!data.users.length) {
        list.replaceChildren(empty("person_search", "Keine Nutzer gefunden"));
    }
    else {
        list.replaceChildren(...data.users.map((u) => {
            const row = makeRow("", () => run(() => showUser(u.id)));
            const name = String(u.username || u.id);
            const badges = el("div", null, "badges");
            if (u.banned_at)
                badges.append(badge("gesperrt", "red"));
            else if (u.setup_until)
                badges.append(badge("noch nicht angemeldet", "teal"));
            else if (isOnline(u.last_seen))
                badges.append(badge("online", "green"));
            if (u.twofa)
                badges.append(badge("2FA", "teal"));
            row.append(avatar(name, "", isOnline(u.last_seen)), cellText(u.display_name || `@${name}`, `@${name}`), el("div", u.email || "keine E-Mail", "cell hide-sm"), el("div", ago(u.last_seen), "cell hide-md"), badges);
            return row;
        }));
    }
    pager($("user-pager"), data.total, data.page_size, userPage, (p) => { userPage = p; run(loadUsers); });
}
async function showUser(id) {
    const { user: u } = await api(`/api/admin/users/${encodeURIComponent(id)}`);
    const name = String(u.username || u.id);
    const refresh = () => Promise.all([showUser(id), loadUsers()]).then(() => undefined);
    const post = (path, body, done) => run(async () => {
        await api(`/api/admin/users/${encodeURIComponent(id)}/${path}`, body);
        toast(done);
        await refresh();
    });
    const badges = [];
    if (u.banned_at)
        badges.push(badge("gesperrt", "red"));
    else if (isOnline(u.last_seen))
        badges.push(badge("online", "green"));
    if (u.totp || u.passkeys)
        badges.push(badge("2FA", "teal"));
    if (u.reports_open)
        badges.push(badge(`${u.reports_open} offene Meldung${u.reports_open === 1 ? "" : "en"}`, "red"));
    const parts = [
        detailHead(backButton("user-detail", "person_search", "Nutzer auswählen"), avatar(name, "large", isOnline(u.last_seen)), u.display_name || `@${name}`, `@${name}`, badges),
    ];
    if (u.banned_at) {
        const banner = el("div", null, "banner");
        banner.append(icon("block"), el("div", `Gesperrt seit ${when(u.banned_at)}${u.ban_reason ? `. Grund: ${u.ban_reason}` : ""}`));
        parts.push(banner);
    }
    if (u.setup_until) {
        const banner = el("div", null, "banner info-banner");
        const expired = new Date(u.setup_until).getTime() < Date.now();
        banner.append(icon("hourglass_top"), el("div", expired
            ? `Vom Admin angelegt. Das vorläufige Passwort ist am ${when(u.setup_until)} abgelaufen. Gib ein neues aus.`
            : `Vom Admin angelegt, noch nicht angemeldet. Das vorläufige Passwort gilt bis ${when(u.setup_until)}. Bei der ersten Anmeldung muss ein eigenes Passwort gewählt werden.`));
        parts.push(banner);
    }
    parts.push(info([
        ["E-Mail", u.email || "–"],
        ["Registriert", when(u.created_at)],
        ["Zuletzt online", ago(u.last_seen)],
        ["2FA", [u.totp ? "Authenticator-App" : "", u.passkeys ? `${u.passkeys} Passkey(s)` : ""].filter(Boolean).join(", ") || "aus"],
        ["Backup-Codes übrig", num(u.recovery_codes)],
        ["Freunde", num(u.friends)],
        ["Direktchats", num(u.dms)],
        ["Nachrichten", num(u.messages)],
        ["Dateien", bytes(u.file_bytes)],
        ["Meldungen gegen", num(u.reports || 0)],
        ["Status", u.status_text || "–"],
        ["ID", u.id],
    ]));
    const account = el("div", null, "actions");
    account.append(button("E-Mail ändern", "", async () => {
        const email = await ask("E-Mail ändern", `Neue E-Mail-Adresse für ${name}.`, { placeholder: "name@beispiel.de", value: u.email || "" }, "Speichern", false);
        if (email !== null && email.trim())
            post("email", { email: email.trim() }, "E-Mail geändert.");
    }, "alternate_email"), button("Name ändern", "", async () => {
        const display = await ask("Anzeigename ändern", "Leer lassen, um den Anzeigenamen zu entfernen.", { placeholder: "Anzeigename", value: u.display_name || "" }, "Speichern", false);
        if (display !== null)
            post("display_name", { display_name: display.trim() }, "Anzeigename geändert.");
    }, "badge"));
    if (u.email) {
        account.append(button("Passwort-Link", "", async () => {
            const note = u.totp || u.passkeys ? " Achtung: Das Konto hat 2FA. Der Link funktioniert erst, wenn du vorher 2FA zurücksetzt." : "";
            if (await ask("Link zum Passwort-Zurücksetzen senden?", `${name} bekommt an ${u.email} eine E-Mail mit einem Link (60 Minuten gültig). Wegen der Verschlüsselung kann die Person danach alte Nachrichten nicht mehr lesen, außer sie hat einen Backup-Code.${note}`, null, "Senden", false) !== null)
                post("send_reset", { lang: "de" }, "E-Mail wird gesendet.");
        }, "key"));
    }
    if (u.setup_until) {
        account.append(button("Neues vorläufiges Passwort", "", () => tempPasswordDialog(id, name), "password"));
    }
    const exportLink = el("a", null, "btn");
    exportLink.href = `/api/admin/users/${encodeURIComponent(id)}/export`;
    exportLink.setAttribute("download", "");
    exportLink.append(icon("download"), document.createTextNode("Daten exportieren"));
    account.append(exportLink);
    const security = el("div", null, "actions");
    security.append(button("Überall abmelden", "", async () => {
        if (await ask("Überall abmelden?", `${name} wird auf allen Geräten abgemeldet.`, null, "Abmelden") !== null)
            post("logout_all", {}, "Abgemeldet.");
    }, "logout"), button("Profil zurücksetzen", "", async () => {
        if (await ask("Profil zurücksetzen?", "Profilbild, Anzeigename und Status werden entfernt.", null, "Zurücksetzen") !== null)
            post("reset_profile", {}, "Profil zurückgesetzt.");
    }, "restart_alt"));
    if (u.totp || u.passkeys) {
        security.append(button("2FA zurücksetzen", "danger", async () => {
            if (await ask("2FA zurücksetzen?", `Authenticator-App und Passkeys von ${name} werden entfernt. Nur machen, wenn du sicher weißt, wer die Person ist.`, null, "Zurücksetzen") !== null)
                post("reset_2fa", {}, "2FA zurückgesetzt.");
        }, "lock_reset"));
    }
    if (u.banned_at) {
        security.append(button("Sperre aufheben", "", () => post("unban", {}, "Sperre aufgehoben."), "lock_open"));
    }
    else {
        security.append(button("Sperren", "danger", () => banUser(id, name, refresh), "block"));
    }
    security.append(button("Konto löschen", "danger", async () => {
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
            closeDetail("user-detail", "person_search", "Nutzer auswählen");
            await loadUsers();
        });
    }, "delete"));
    parts.push(section("Konto", account), section("Sicherheit", security));
    const devices = el("div", null, "list");
    for (const d of u.devices) {
        const sub = `${d.main ? "Hauptgerät · " : ""}${d.approved ? "" : "wartet auf Freigabe · "}zuletzt ${ago(d.last_seen)}`;
        const out = el("button", null, "icon-btn");
        out.type = "button";
        out.title = "Abmelden";
        out.setAttribute("aria-label", "Gerät abmelden");
        out.append(icon("logout"));
        out.addEventListener("click", () => post(`sessions/${encodeURIComponent(d.id)}/delete`, {}, "Gerät abgemeldet."));
        devices.append(listItem(deviceName(d.user_agent), sub, icon(d.main ? "star" : "devices"), out));
    }
    if (!u.devices.length)
        devices.append(el("p", "Auf keinem Gerät angemeldet.", "muted"));
    parts.push(section(`Geräte (${u.devices.length})`, devices));
    const groups = el("div", null, "list");
    for (const g of u.groups) {
        groups.append(listItem(g.name || "(ohne Namen)", `${roleName(g.role)} · ${num(g.members)} Mitglieder`, icon("forum"), undefined, () => { switchTab("groups"); run(() => showGroup(g.id)); }));
    }
    if (!u.groups.length)
        groups.append(el("p", "In keiner Gruppe.", "muted"));
    parts.push(section(`Gruppen (${u.groups.length})`, groups));
    if (u.reports) {
        parts.push(section("Meldungen", button("Meldungen gegen diesen Nutzer ansehen", "", () => {
            $("report-search").value = name;
            setReportFilter("all");
            switchTab("reports");
        }, "flag")));
    }
    openDetail("user-detail", ...parts);
}
async function banUser(id, name, then) {
    const reason = await ask("Nutzer sperren", `${name} wird abgemeldet und kann sich nicht mehr anmelden.`, { placeholder: "Grund (optional)" }, "Sperren");
    if (reason === null)
        return;
    await run(async () => {
        await api(`/api/admin/users/${encodeURIComponent(id)}/ban`, { reason });
        toast("Gesperrt.");
        await then();
    });
}
function deviceName(agent) {
    if (!agent)
        return "Unbekanntes Gerät";
    const os = /iPhone|iPad/.test(agent) ? "iPhone/iPad" : /Android/.test(agent) ? "Android" : /Windows/.test(agent) ? "Windows" : /Mac OS/.test(agent) ? "Mac" : /Linux/.test(agent) ? "Linux" : "";
    const browser = /SereS/i.test(agent) ? "SereS-App" : /Edg\//.test(agent) ? "Edge" : /Firefox\//.test(agent) ? "Firefox" : /Chrome\//.test(agent) ? "Chrome" : /Safari\//.test(agent) ? "Safari" : "";
    return [browser, os].filter(Boolean).join(" auf ") || agent.slice(0, 60);
}
function roleName(role) {
    return { owner: "Besitzer", admin: "Admin", member: "Mitglied" }[role] || role;
}
// ------------------------------------------------------------- create user
function field(label, input, hint) {
    const box = el("label");
    box.append(document.createTextNode(label), input);
    if (hint)
        box.append(el("span", hint, "hint"));
    return box;
}
function daysSelect() {
    const select = el("select");
    for (const [value, label] of [["1", "1 Tag"], ["3", "3 Tage"], ["7", "7 Tage"], ["14", "14 Tage"], ["30", "30 Tage"]]) {
        const option = el("option", label);
        option.value = value;
        if (value === "7")
            option.selected = true;
        select.append(option);
    }
    return select;
}
/// Shows the temporary password once, with a copy button.
function showTempPassword(dialog, title, who, password, until) {
    const body = $("create-body");
    const secret = el("div", null, "secret");
    const copy = button("Kopieren", "", () => {
        navigator.clipboard?.writeText(password).then(() => toast("Kopiert."), () => toast("Bitte von Hand kopieren."));
    }, "content_copy");
    secret.append(el("code", password), copy);
    const buttons = el("div", null, "dialog-buttons");
    buttons.append(button("Fertig", "primary", () => dialog.close()));
    body.replaceChildren(el("h3", title), el("p", `Gib ${who} dieses vorläufige Passwort auf sicherem Weg weiter. Es gilt bis ${when(until)} und wird nur jetzt angezeigt. Bei der ersten Anmeldung auf der Website muss ein eigenes Passwort gewählt werden.`), secret, buttons);
}
function openCreateUser() {
    const dialog = $("create-dialog");
    const body = $("create-body");
    const username = el("input");
    username.autocomplete = "off";
    username.maxLength = 20;
    username.placeholder = "z. B. max_muster";
    const email = el("input");
    email.type = "email";
    email.autocomplete = "off";
    email.placeholder = "name@beispiel.de";
    const password = el("input");
    password.autocomplete = "new-password";
    password.placeholder = "leer lassen = sicheres Passwort erzeugen";
    const days = daysSelect();
    const warning = el("p", null, "alert");
    warning.hidden = true;
    const form = el("form", null, "form");
    form.append(field("Benutzername", username, "3–20 Zeichen: Buchstaben, Zahlen, _ oder -"), field("E-Mail-Adresse", email), field("Vorläufiges Passwort (optional)", password, "Mindestens 10 Zeichen."), field("Gültig für", days), warning);
    const cancel = button("Abbrechen", "", () => dialog.close());
    const save = el("button", null, "btn primary");
    save.type = "submit";
    save.append(icon("person_add"), document.createTextNode("Anlegen"));
    const buttons = el("div", null, "dialog-buttons");
    buttons.append(cancel, save);
    form.append(buttons);
    form.addEventListener("submit", (event) => {
        event.preventDefault();
        warning.hidden = true;
        save.disabled = true;
        run(async () => {
            try {
                const res = await api("/api/admin/users/create", {
                    username: username.value.trim(),
                    email: email.value.trim(),
                    password: password.value,
                    days: Number(days.value),
                });
                showTempPassword(dialog, "Nutzer angelegt", `@${res.username}`, res.password, res.valid_until);
                userPage = 0;
                await loadUsers();
            }
            catch (err) {
                if (err instanceof ApiFailure && err.code !== "reauth" && err.code !== "login") {
                    warning.textContent = {
                        username: "Der Benutzername passt nicht: 3–20 Zeichen, nur Buchstaben, Zahlen, _ oder -.",
                        email: "Die E-Mail-Adresse ist ungültig.",
                        password: "Das vorläufige Passwort braucht mindestens 10 Zeichen.",
                        taken: "Benutzername oder E-Mail-Adresse wird schon verwendet.",
                    }[err.code] || err.message;
                    warning.hidden = false;
                    return;
                }
                throw err;
            }
            finally {
                save.disabled = false;
            }
        });
    });
    body.replaceChildren(el("h3", "Nutzer anlegen", undefined), el("p", "Die Person meldet sich mit dem vorläufigen Passwort an und muss dann ein eigenes wählen. Erst dabei entstehen ihre Schlüssel, in ihrem Browser."), form);
    body.querySelector("h3").id = "create-title";
    dialog.showModal();
    username.focus();
}
function tempPasswordDialog(id, name) {
    const dialog = $("create-dialog");
    const body = $("create-body");
    const password = el("input");
    password.autocomplete = "new-password";
    password.placeholder = "leer lassen = sicheres Passwort erzeugen";
    const days = daysSelect();
    const form = el("form", null, "form");
    form.append(field("Vorläufiges Passwort (optional)", password, "Mindestens 10 Zeichen."), field("Gültig für", days));
    const buttons = el("div", null, "dialog-buttons");
    const save = el("button", "Ausgeben", "btn primary");
    save.type = "submit";
    buttons.append(button("Abbrechen", "", () => dialog.close()), save);
    form.append(buttons);
    form.addEventListener("submit", (event) => {
        event.preventDefault();
        save.disabled = true;
        run(async () => {
            try {
                const res = await api(`/api/admin/users/${encodeURIComponent(id)}/temp_password`, { password: password.value, days: Number(days.value) });
                showTempPassword(dialog, "Neues vorläufiges Passwort", `@${name}`, res.password, res.valid_until);
                await Promise.all([showUser(id), loadUsers()]);
            }
            finally {
                save.disabled = false;
            }
        });
    });
    body.replaceChildren(el("h3", "Neues vorläufiges Passwort"), el("p", `Das alte vorläufige Passwort von ${name} gilt dann nicht mehr.`), form);
    dialog.showModal();
    password.focus();
}
// ------------------------------------------------------------- reports
let reportPage = 0;
let reportFilter = "open";
function setReportFilter(filter) {
    reportFilter = filter;
    reportPage = 0;
    document.querySelectorAll("#report-filters button").forEach((b) => b.classList.toggle("active", b.dataset.filter === filter));
}
function updateReportCount(open) {
    document.querySelectorAll(".nav-count").forEach((badgeEl) => {
        badgeEl.textContent = open > 99 ? "99+" : String(open);
        badgeEl.hidden = open === 0;
    });
}
function reasonIcon(reason, done) {
    const box = el("div", null, `reason ${done ? "done" : ""}`.trim());
    box.append(icon((REASONS[reason] || REASONS.other)[1]));
    return box;
}
async function loadReports() {
    const q = encodeURIComponent($("report-search").value.trim());
    const data = await api(`/api/admin/moderation/reports?q=${q}&page=${reportPage}&filter=${reportFilter}`);
    updateReportCount(Number(data.open || 0));
    const list = $("report-list");
    if (!data.reports.length) {
        list.replaceChildren(empty(reportFilter === "open" ? "task_alt" : "flag", reportFilter === "open" ? "Keine offenen Meldungen" : "Keine Meldungen gefunden"));
    }
    else {
        list.replaceChildren(...data.reports.map((r) => {
            const row = makeRow("report", () => showReport(r));
            const reported = r.reported.username ? `@${r.reported.username}` : "(gelöschter Nutzer)";
            const badges = el("div", null, "badges");
            if (r.message)
                badges.append(badge("Nachricht", "teal"));
            badges.append(r.status === "done" ? badge("erledigt", "green") : badge("offen", "red"));
            row.append(reasonIcon(r.reason, r.status === "done"), cellText(reported, `${(REASONS[r.reason] || [r.reason])[0]} · ${ago(r.created_at)}`), el("div", `von @${r.reporter.username || "?"}`, "cell hide-sm"), badges);
            return row;
        }));
    }
    pager($("report-pager"), data.total, data.page_size, reportPage, (p) => { reportPage = p; run(loadReports); });
}
function showReport(r) {
    const done = r.status === "done";
    const reportedName = r.reported.username ? `@${r.reported.username}` : "(gelöschter Nutzer)";
    const reasonLabel = (REASONS[r.reason] || [r.reason])[0];
    const badges = [done ? badge("erledigt", "green") : badge("offen", "red")];
    if (r.reported.banned)
        badges.push(badge("gesperrt", "red"));
    const parts = [
        detailHead(backButton("report-detail", "flag", "Meldung auswählen"), reasonIcon(r.reason, done), reasonLabel, `gegen ${reportedName}`, badges),
        info([
            ["Gemeldet", reportedName],
            ["Gemeldet von", r.reporter.username ? `@${r.reporter.username}` : "(gelöscht)"],
            ["Eingegangen", when(r.created_at)],
            ["Meldungen gegen diesen Nutzer", num(r.reported.reports)],
            ...(done ? [["Erledigt von", r.handled_by || "–"], ["Erledigt am", when(r.handled_at)]] : []),
        ]),
    ];
    if (r.details)
        parts.push(section("Beschreibung des Melders", el("div", r.details, "quote plain")));
    if (r.message) {
        const box = el("div");
        if (r.message.text) {
            box.append(el("div", r.message.text, "quote"));
            box.append(el("p", `Gesendet ${when(r.message.sent_at)}. Der Melder hat diesen Text freiwillig mitgeschickt. Der Server konnte nur prüfen, dass es die Nachricht im Chat gibt und dass sie von der gemeldeten Person stammt.`, "hint"));
        }
        else {
            box.append(el("p", `Eine Nachricht vom ${when(r.message.sent_at)} wurde gemeldet, aber ohne Text (der Melder wollte ihn nicht mitschicken).`, "muted"));
        }
        parts.push(section("Gemeldete Nachricht", box));
    }
    const note = el("textarea");
    note.maxLength = 1000;
    note.placeholder = "Interne Notiz, z. B. was du gemacht hast (nur für Admins sichtbar)";
    note.value = r.note || "";
    note.setAttribute("aria-label", "Notiz");
    parts.push(section("Notiz", note));
    const update = (status, message) => run(async () => {
        await api(`/api/admin/moderation/reports/${encodeURIComponent(r.id)}/update`, { status, note: note.value });
        toast(message);
        r.status = status;
        r.note = note.value.trim() || null;
        if (status === "done") {
            r.handled_by = adminName;
            r.handled_at = new Date().toISOString();
        }
        await loadReports();
        if (reportFilter === "all" || reportFilter === status) {
            showReport(r);
        }
        else {
            closeDetail("report-detail", "flag", "Meldung auswählen");
        }
    });
    const actions = el("div", null, "actions");
    if (done) {
        actions.append(button("Wieder öffnen", "", () => update("open", "Meldung wieder geöffnet."), "undo"));
    }
    else {
        actions.append(button("Erledigt", "primary", () => update("done", "Meldung erledigt."), "task_alt"));
    }
    actions.append(button("Notiz speichern", "", () => update(r.status, "Notiz gespeichert."), "save"));
    if (r.reported.id && r.reported.username) {
        actions.append(button("Nutzer öffnen", "", () => { switchTab("users"); run(() => showUser(r.reported.id)); }, "person"));
        if (!r.reported.banned) {
            actions.append(button("Nutzer sperren", "danger", () => banUser(r.reported.id, r.reported.username, async () => {
                r.reported.banned = true;
                if (!done && await ask("Meldung auch erledigen?", `${reportedName} ist jetzt gesperrt. Soll die Meldung als erledigt markiert werden?`, null, "Erledigt", false) !== null) {
                    if (!note.value.trim())
                        note.value = "Nutzer gesperrt.";
                    await update("done", "Gesperrt und erledigt.");
                }
                else {
                    showReport(r);
                }
            }), "block"));
        }
    }
    actions.append(button("Löschen", "danger", async () => {
        if (await ask("Meldung löschen?", "Die Meldung wird endgültig gelöscht (erledigte Meldungen werden nach 90 Tagen sowieso gelöscht).", null, "Löschen") === null)
            return;
        await run(async () => {
            await api(`/api/admin/moderation/reports/${encodeURIComponent(r.id)}/delete`, {});
            toast("Meldung gelöscht.");
            closeDetail("report-detail", "flag", "Meldung auswählen");
            await loadReports();
        });
    }, "delete"));
    parts.push(actions);
    openDetail("report-detail", ...parts);
}
// ------------------------------------------------------------- groups
let groupPage = 0;
async function loadGroups() {
    const q = encodeURIComponent($("group-search").value.trim());
    const data = await api(`/api/admin/groups?q=${q}&page=${groupPage}`);
    const list = $("group-list");
    if (!data.groups.length) {
        list.replaceChildren(empty("forum", "Keine Gruppen gefunden"));
    }
    else {
        list.replaceChildren(...data.groups.map((g) => {
            const row = makeRow("group", () => run(() => showGroup(g.id)));
            row.append(avatar(g.name || "#"), cellText(g.name || "(ohne Namen)", g.owner ? `Besitzer @${g.owner}` : "ohne Besitzer"), el("div", ago(g.last_activity), "cell hide-sm"), badge(`${num(g.members)} Mitgl.`, "teal"), el("div", when(g.created_at), "cell hide-md"));
            return row;
        }));
    }
    pager($("group-pager"), data.total, data.page_size, groupPage, (p) => { groupPage = p; run(loadGroups); });
}
async function showGroup(id) {
    const { group: g } = await api(`/api/admin/groups/${encodeURIComponent(id)}`);
    const name = String(g.name || "");
    const parts = [
        detailHead(backButton("group-detail", "forum", "Gruppe auswählen"), avatar(name || "#", "large"), name || "(ohne Namen)", `${g.members.length} Mitglieder`, g.invite_link ? [badge("Einladungslink aktiv", "teal")] : []),
        info([
            ["Besitzer", g.owner ? `@${g.owner}` : "–"],
            ["Erstellt", when(g.created_at)],
            ["Letzte Aktivität", ago(g.last_activity)],
            ["Nachrichten", num(g.messages)],
            ["Dateien", bytes(g.file_bytes)],
            ["ID", g.id],
        ]),
    ];
    const members = el("div", null, "list");
    for (const m of g.members) {
        members.append(listItem(m.display_name || `@${m.username}`, `@${m.username} · ${roleName(m.role)}`, avatar(m.username || "", "small"), m.role === "owner" ? badge("Besitzer", "teal") : undefined, () => { switchTab("users"); run(() => showUser(m.id)); }));
    }
    parts.push(section(`Mitglieder (${g.members.length})`, members));
    const actions = el("div", null, "actions");
    actions.append(button("Gruppe löschen", "danger", async () => {
        const typed = await ask("Gruppe endgültig löschen", "Alle Nachrichten, Dateien und Mitgliedschaften der Gruppe werden gelöscht. Zum Bestätigen den Gruppennamen eintippen.", { placeholder: name || "(leer lassen)" }, "Löschen");
        if (typed === null)
            return;
        await run(async () => {
            await api(`/api/admin/groups/${encodeURIComponent(id)}/delete`, { confirm: typed });
            toast("Gruppe gelöscht.");
            closeDetail("group-detail", "forum", "Gruppe auswählen");
            await loadGroups();
        });
    }, "delete"));
    parts.push(section("Aktionen", actions));
    openDetail("group-detail", ...parts);
}
// ------------------------------------------------------------- system
function check(label, ok, detail) {
    const row = el("div", null, "check");
    row.append(icon(ok ? "check_circle" : "radio_button_unchecked", ok ? "ok" : "bad"), el("span", label, "grow"), el("span", detail, "muted tiny"));
    return row;
}
/// Card: which Windows app version the Microsoft Store has live, and a button
/// that asks the Store now.
function storeCard(store) {
    const box = el("div", null, "card");
    box.append(el("h2", "Microsoft Store (Windows-App)"));
    if (!store) {
        box.append(el("p", "Konnte nicht geladen werden.", "muted"));
        return box;
    }
    const status = el("div", null, "check-list");
    const live = store.store_version ? String(store.store_version) : "";
    const grace = Number(store.grace_hours ?? 1);
    status.append(check("Automatische Abfrage", !!store.enabled && !!store.configured, !store.enabled ? "aus (SERES_MSSTORE_CHECK=0)" : store.configured ? `alle ${store.check_every_minutes} Min. und nach jedem Neustart` : "version.json ohne msstore.identity"), check("Schonfrist für neue Versionen", grace > 0, grace > 0 ? `${num(grace)} Std. (SERES_MSSTORE_GRACE_HOURS)` : "aus"), check("Letzte Abfrage", !!store.checked_at && !store.error, store.checked_at ? (store.error ? `fehlgeschlagen ${ago(store.checked_at)}` : ago(store.checked_at)) : "noch nie"));
    const rows = [
        ["Version im Store", live || "–"],
        ["Version in version.json", store.file_version || "–"],
    ];
    if (store.releases_at)
        rows.push(["Pflicht ab", when(store.releases_at)]);
    if (store.manual_version)
        rows.push(["Von Hand (SERES_MSSTORE_VERSION)", String(store.manual_version)]);
    rows.push(["Apps müssen haben", store.effective_version || "–"]);
    if (store.product)
        rows.push(["Produkt", String(store.product)]);
    if (store.checked_at)
        rows.push(["Abgefragt am", when(store.checked_at)]);
    const parts = [status, info(rows)];
    if (store.error)
        parts.push(el("p", `Fehler: ${store.error}`, "muted tiny"));
    if (store.releases_at)
        parts.push(el("p", `Version ${live} ist neu im Store. Bis ${when(store.releases_at)} zeigt die App nur „Neue Version erhältlich“ mit „Später“, danach ist das Update Pflicht.`, "muted tiny"));
    if (store.manual_version)
        parts.push(el("p", "SERES_MSSTORE_VERSION ist gesetzt und gilt statt der Abfrage.", "muted tiny"));
    const checkButton = button("Jetzt im Store abfragen", "", async () => {
        checkButton.disabled = true;
        await run(async () => {
            const r = await api("/api/admin/store/check", {});
            if (r.error)
                toast(`Store-Abfrage fehlgeschlagen: ${r.error}`);
            else
                toast(`Store-Version: ${r.store_version || "–"}. Der Chat-Server übernimmt sie in höchstens ${r.sync_seconds || 30} Sekunden.`);
            box.replaceWith(storeCard(r));
        });
        checkButton.disabled = false;
    }, "storefront");
    checkButton.disabled = !store.enabled || !store.configured;
    const actions = el("div", null, "actions");
    actions.append(checkButton);
    if (store.releases_at) {
        actions.append(button("Sofort zur Pflicht machen", "", async () => {
            if (await ask("Sofort Pflicht?", `Alle Store-Apps älter als ${live} werden gesperrt, bis sie aktualisiert sind. Mach das nur, wenn der Store die neue Version schon überall anbietet.`, null, "Pflicht machen", true) === null)
                return;
            await run(async () => {
                const r = await api("/api/admin/store/release", {});
                toast(`Version ${r.live_version || live} ist jetzt Pflicht (in höchstens ${r.sync_seconds || 30} Sekunden).`);
                box.replaceWith(storeCard(r));
            });
        }, "priority_high"));
    }
    box.append(...parts, actions);
    return box;
}
/// Name and icon of each service on the status page (ids from the server).
const SERVICES = {
    web: ["Web-App", "language", "Chat-Seite über die öffentliche Adresse"],
    server: ["Chat-Server", "dns", "API für Web, iOS- und Windows-App"],
    database: ["Datenbank", "database", "Konten, Chats, Nachrichten"],
    windows: ["Windows-App", "desktop_windows", "Update-Datei und Microsoft Store"],
    ios: ["iOS-App", "phone_iphone", "Apple-Push für Nachrichten und Anrufe"],
    web_push: ["Web-Push", "notifications", "Benachrichtigungen im Browser"],
    turn: ["Anrufe", "call", "TURN-Server für Sprach- und Videoanrufe"],
    mail: ["E-Mail", "mail", "Codes und Passwort-Links"],
};
const STATE_TEXT = {
    ok: "Läuft",
    warn: "Eingeschränkt",
    down: "Ausgefallen",
    off: "Nicht eingerichtet",
};
function statusBars(bars) {
    const box = el("div", null, "status-bars");
    box.setAttribute("aria-hidden", "true");
    bars.forEach((b, i) => {
        const bar = el("span", null, `status-bar ${b || "none"}`);
        const hoursAgo = (bars.length - i) / 2;
        bar.title = `${hoursAgo <= 0.5 ? "letzte halbe Stunde" : `vor ${hoursAgo} Std.`}: ${b ? STATE_TEXT[b] : "keine Daten"}`;
        box.append(bar);
    });
    return box;
}
/// Card: status page of all services (checked by the server every 5 minutes).
function statusCard(status, reload) {
    const box = el("div", null, "card wide");
    const head = el("div", null, "card-head");
    const checkButton = button("Jetzt prüfen", "", async () => {
        checkButton.disabled = true;
        await run(async () => {
            await api("/api/admin/status/check", {});
            toast("Alle Dienste geprüft.");
            await reload();
        });
        checkButton.disabled = false;
    }, "refresh");
    head.append(el("h2", "Status der Dienste"), checkButton);
    box.append(head);
    if (!status) {
        box.append(el("p", "Konnte nicht geladen werden.", "muted"));
        return box;
    }
    const services = status.services || [];
    const states = services.map((x) => String(x.state || ""));
    const [overall, overallClass, overallIcon] = states.includes("down")
        ? ["Mindestens ein Dienst ist ausgefallen", "down", "error"]
        : states.includes("warn")
            ? ["Einige Dienste sind eingeschränkt", "warn", "warning"]
            : states.some((x) => x === "ok")
                ? ["Alle Dienste laufen", "ok", "check_circle"]
                : ["Noch keine Prüfung", "none", "hourglass_empty"];
    const banner = el("div", null, `status-banner ${overallClass}`);
    const bannerText = el("div");
    bannerText.append(el("div", overall, "title"), el("div", status.checked_at ? `Zuletzt geprüft ${ago(status.checked_at)} · automatisch alle ${status.every_minutes || 5} Min.` : "Die erste Prüfung läuft gleich nach dem Start.", "muted tiny"));
    banner.append(icon(overallIcon), bannerText);
    box.append(banner);
    const list = el("div", null, "status-list");
    for (const service of services) {
        const [name, iconName, about] = SERVICES[service.id] || [service.id, "help", ""];
        const state = String(service.state || "none");
        const row = el("div", null, "status-row");
        const label = el("div", null, "status-name");
        const text = el("div");
        text.style.minWidth = "0";
        text.append(el("div", name, "title"), el("div", service.detail || about, "muted tiny"));
        label.append(icon(iconName), text);
        const pill = el("span", state === "none" ? "Ungeprüft" : STATE_TEXT[state] || state, `status-pill ${state}`);
        const facts = [];
        if (service.ms != null)
            facts.push(`${num(service.ms)} ms`);
        if (service.uptime_24h != null)
            facts.push(`${String(service.uptime_24h).replace(".", ",")} % (24 Std.)`);
        if (service.uptime_7d != null)
            facts.push(`${String(service.uptime_7d).replace(".", ",")} % (7 Tage)`);
        row.append(label, pill, el("span", facts.join(" · "), "status-facts muted tiny"), statusBars(service.bars || []));
        list.append(row);
    }
    box.append(list, el("p", "Balken: die letzten 24 Stunden, je eine halbe Stunde. Grün läuft, gelb eingeschränkt, rot ausgefallen, grau nicht eingerichtet.", "muted tiny"));
    return box;
}
async function loadSystem() {
    const [s, store, status] = await Promise.all([
        api("/api/admin/system"),
        api("/api/admin/store").catch(() => null),
        api("/api/admin/status").catch(() => null),
    ]);
    const card = (title, ...children) => {
        const box = el("div", null, "card");
        box.append(el("h2", title), ...children);
        return box;
    };
    const st = s.settings || {};
    const features = el("div", null, "check-list");
    features.append(check("E-Mail-Versand", !!st.mail, st.mail ? "eingerichtet" : "nicht eingerichtet"), check("TURN-Server für Anrufe", !!st.turn, st.turn ? "eingerichtet" : "fehlt"), check("Web-Push", !!st.web_push, st.web_push ? "aktiv" : "aus"), check("Apple-Push (iOS)", !!st.apns, st.apns ? "eingerichtet" : "aus"), check("Discord-Hinweis bei Meldungen", !!st.report_webhook, st.report_webhook ? "eingerichtet" : "aus"));
    const security = el("div", null, "check-list");
    security.append(check("Admin-Freigabe über App-Rolle", !!st.admin_role, st.admin_role || "aus"), check("Objekt-ID-Liste", st.admin_oid_list > 0, st.admin_oid_list ? `${st.admin_oid_list} Konto/Konten` : "nicht genutzt"), check("IP-Freigabeliste", !!st.admin_ip_allowlist, st.admin_ip_allowlist ? "aktiv" : "aus"));
    const c = s.cleanup || {};
    const old = Number(c.expired_sessions || 0) + Number(c.expired_resets || 0) + Number(c.expired_links || 0) + Number(c.expired_challenges || 0);
    const cleanup = el("div", null, "check-list");
    cleanup.append(check("Abgelaufene Anmeldungen", false, num(c.expired_sessions)), check("Alte Passwort-Links", false, num(c.expired_resets)), check("Alte Kopplungs-Links", false, num(c.expired_links)), check("Alte 2FA-Abfragen", false, num(c.expired_challenges)));
    cleanup.querySelectorAll(".icon").forEach((i) => { i.textContent = "delete_sweep"; i.className = "icon"; });
    const cleanButton = button(`Jetzt aufräumen (${num(old)})`, "", async () => {
        if (await ask("Aufräumen?", "Abgelaufene Anmeldungen, Links und Abfragen werden gelöscht. Angemeldete Nutzer merken davon nichts.", null, "Aufräumen", false) === null)
            return;
        await run(async () => {
            const r = await api("/api/admin/system/cleanup", {});
            toast(`${num(r.removed || 0)} Einträge gelöscht.`);
            await loadSystem();
        });
    }, "cleaning_services");
    cleanButton.disabled = old === 0;
    $("system").replaceChildren(statusCard(status, loadSystem), card("Server", info([
        ["Version", s.backend_version || "–"],
        ["Läuft seit", duration(Number(s.uptime_seconds || 0))],
        ["Datenbank", s.database || "–"],
        ["Größe", bytes(Number(s.database_bytes || 0))],
        ["Chat-Adresse", s.chat_url || "–"],
        ["Admin-Adresse", s.admin_url || "–"],
    ])), card("Funktionen", features), card("Sicherheit des Admin-Panels", security, info([
        ["Passkeys", num(s.passkeys)],
        ["Nutzer mit Authenticator", num(s.totp_users)],
        ["Push-Geräte", num(s.push_devices)],
    ])), storeCard(store), card("Aufräumen", cleanup, cleanButton));
}
// ------------------------------------------------------------- admins
async function loadAdmins() {
    const data = await api("/api/admin/admin_sessions");
    const list = $("admin-sessions");
    list.replaceChildren(...data.sessions.map((s) => {
        let trail;
        if (s.current) {
            trail = badge("diese Sitzung", "teal");
        }
        else {
            trail = el("button", null, "icon-btn");
            trail.type = "button";
            trail.title = "Sitzung beenden";
            trail.setAttribute("aria-label", "Sitzung beenden");
            trail.append(icon("logout"));
            trail.addEventListener("click", async () => {
                if (await ask("Sitzung beenden?", `${s.name || "Dieser Admin"} wird abgemeldet.`, null, "Beenden") === null)
                    return;
                await run(async () => {
                    await api(`/api/admin/admin_sessions/${encodeURIComponent(s.id)}/delete`, {});
                    toast("Sitzung beendet.");
                    await loadAdmins();
                });
            });
        }
        return listItem(`${s.name || "Admin"}${s.upn ? ` · ${s.upn}` : ""}`, `${deviceName(s.user_agent)} · ${s.ip || "?"} · angemeldet ${ago(s.created_at)} · aktiv ${ago(s.last_seen)}`, avatar(s.name || "A", "small"), trail);
    }));
    if (!data.sessions.length)
        list.replaceChildren(empty("shield_person", "Keine aktiven Sitzungen"));
}
// ------------------------------------------------------------- audit log
let auditPage = 0;
async function loadAudit() {
    const q = encodeURIComponent($("audit-search").value.trim());
    const action = encodeURIComponent($("audit-action").value);
    const data = await api(`/api/admin/audit?page=${auditPage}&q=${q}&filter=${action}`);
    const list = $("audit-list");
    if (!data.entries.length) {
        list.replaceChildren(empty("receipt_long", "Keine Einträge"));
    }
    else {
        list.replaceChildren(...data.entries.map((e) => {
            const row = makeRow("audit");
            const bad = /failed|denied|delete|ban$|reset_2fa/.test(String(e.action));
            const what = el("div");
            what.style.minWidth = "0";
            what.append(el("div", ACTIONS[e.action] || e.action, "title"), el("div", [e.target, e.detail].filter(Boolean).join(" · ") || "–", "sub"));
            if (bad)
                what.firstElementChild?.prepend(el("span", null, "dot"));
            const dot = what.querySelector(".dot");
            if (dot) {
                dot.style.background = "var(--danger)";
                dot.style.marginRight = "6px";
            }
            row.append(el("div", when(e.at), "cell"), what, el("div", e.admin || "–", "cell"), el("div", e.ip || "", "cell hide-md"), el("div", "", "cell hide-md"));
            return row;
        }));
    }
    pager($("audit-pager"), data.total, data.page_size, auditPage, (p) => { auditPage = p; run(loadAudit); });
}
// ------------------------------------------------------------- shell
let adminName = "";
let currentTab = "overview";
const LOADERS = {
    overview: loadOverview,
    users: loadUsers,
    reports: loadReports,
    groups: loadGroups,
    system: loadSystem,
    admins: loadAdmins,
    audit: loadAudit,
};
function switchTab(tab) {
    currentTab = tab;
    $("more-menu").hidden = true;
    document.querySelectorAll("#nav button, #bottom-nav button, #more-menu button").forEach((b) => {
        const isMore = b.dataset.tab === "more";
        b.classList.toggle("active", isMore ? !MOBILE_TABS.includes(tab) : b.dataset.tab === tab);
    });
    document.querySelectorAll(".page").forEach((s) => { s.hidden = s.id !== `tab-${tab}`; });
    $("page-title").textContent = TABS[tab][0];
    document.title = `${TABS[tab][0]} · SereS Admin`;
    document.querySelectorAll(".detail.open").forEach((d) => d.classList.remove("open"));
    window.scrollTo(0, 0);
    run(LOADERS[tab]);
}
function buildBottomNav() {
    const nav = $("bottom-nav");
    const make = (tab, label, iconName) => {
        const b = el("button");
        b.type = "button";
        b.dataset.tab = tab;
        b.append(icon(iconName), el("span", label));
        if (tab === "reports") {
            const count = el("span", null, "nav-count");
            count.hidden = true;
            b.append(count);
        }
        return b;
    };
    for (const tab of MOBILE_TABS) {
        const b = make(tab, TABS[tab][0], TABS[tab][1]);
        b.addEventListener("click", () => switchTab(tab));
        nav.append(b);
    }
    const more = make("more", "Mehr", "more_horiz");
    more.setAttribute("aria-haspopup", "menu");
    more.addEventListener("click", (e) => {
        e.stopPropagation();
        $("more-menu").hidden = !$("more-menu").hidden;
    });
    nav.append(more);
    const menu = $("more-menu");
    for (const tab of Object.keys(TABS).filter((t) => !MOBILE_TABS.includes(t))) {
        const b = el("button");
        b.type = "button";
        b.dataset.tab = tab;
        b.append(icon(TABS[tab][1]), el("span", TABS[tab][0]));
        b.addEventListener("click", () => switchTab(tab));
        menu.append(b);
    }
    const out = el("button");
    out.type = "button";
    out.append(icon("logout"), el("span", "Abmelden"));
    out.addEventListener("click", logout);
    menu.append(out);
    document.addEventListener("click", (e) => {
        if (!menu.hidden && !menu.contains(e.target))
            menu.hidden = true;
    });
}
function logout() {
    run(async () => {
        await api("/api/admin/logout", {});
        window.location.href = "/";
    });
}
function tickSession() {
    const left = Math.max(0, Math.round((sessionEnd - Date.now()) / 1000));
    const mins = Math.floor(left / 60);
    $("session-left").textContent = left <= 0 ? "abgelaufen"
        : mins >= 60 ? `${Math.floor(mins / 60)} Std. ${mins % 60} Min.`
            : `${mins}:${String(left % 60).padStart(2, "0")}`;
    $("session-timer").classList.toggle("warn", left < 600);
}
async function start() {
    const params = new URLSearchParams(window.location.search);
    if (params.has("error")) {
        $("login-error").textContent = NOT_AUTHORIZED;
        $("login-error").hidden = false;
        window.history.replaceState(null, "", "/");
    }
    const session = await api("/api/admin/session");
    if (!session.configured) {
        $("login-error").textContent = NOT_CONFIGURED;
        $("login-error").hidden = false;
        $("login-button").hidden = true;
    }
    if (!session.logged_in) {
        showLogin();
        return;
    }
    csrf = session.csrf;
    adminName = String(session.name || session.upn || "Admin");
    $("admin-name").textContent = adminName;
    $("admin-upn").textContent = session.upn || "";
    $("me-avatar").replaceWith(Object.assign(avatar(adminName, "small"), { id: "me-avatar" }));
    sessionEnd = new Date(session.expires_at).getTime() || Date.now() + 7200000;
    tickSession();
    window.setInterval(tickSession, 1000);
    $("login-view").hidden = true;
    $("app-view").hidden = false;
    buildBottomNav();
    document.querySelectorAll("#nav button").forEach((b) => b.addEventListener("click", () => switchTab(b.dataset.tab || "overview")));
    const debounce = (load) => {
        let timer = 0;
        return () => { window.clearTimeout(timer); timer = window.setTimeout(load, 250); };
    };
    $("user-search").addEventListener("input", debounce(() => { userPage = 0; run(loadUsers); }));
    $("user-sort").addEventListener("change", () => { userPage = 0; run(loadUsers); });
    $("create-user").addEventListener("click", openCreateUser);
    document.querySelectorAll("#user-filters button").forEach((b) => b.addEventListener("click", () => { setUserFilter(b.dataset.filter || ""); run(loadUsers); }));
    $("report-search").addEventListener("input", debounce(() => { reportPage = 0; run(loadReports); }));
    document.querySelectorAll("#report-filters button").forEach((b) => b.addEventListener("click", () => { setReportFilter(b.dataset.filter || "open"); run(loadReports); }));
    $("group-search").addEventListener("input", debounce(() => { groupPage = 0; run(loadGroups); }));
    $("audit-search").addEventListener("input", debounce(() => { auditPage = 0; run(loadAudit); }));
    const actionSelect = $("audit-action");
    const all = el("option", "Alle Aktionen");
    all.value = "";
    actionSelect.append(all, ...Object.entries(ACTIONS).map(([value, label]) => {
        const option = el("option", label);
        option.value = value;
        return option;
    }));
    actionSelect.addEventListener("change", () => { auditPage = 0; run(loadAudit); });
    $("refresh").addEventListener("click", () => run(LOADERS[currentTab]));
    $("logout-button").addEventListener("click", logout);
    $("logout-mobile").addEventListener("click", logout);
    $("revoke-admins").addEventListener("click", async () => {
        if (await ask("Alle Admin-Sitzungen beenden?", "Alle Admins (auch du) werden sofort abgemeldet.", null, "Alle beenden") === null)
            return;
        await run(async () => { await api("/api/admin/sessions/revoke_all", {}); window.location.href = "/"; });
    });
    document.addEventListener("keydown", (e) => {
        if (e.key === "Escape")
            document.querySelectorAll(".detail.open").forEach((d) => d.classList.remove("open"));
    });
    switchTab("overview");
}
document.addEventListener("DOMContentLoaded", () => { run(start); });
