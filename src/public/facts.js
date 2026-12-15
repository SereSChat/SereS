"use strict";
// Facts about SereS.
//
// - On the loading screen (index.html, #splash-fact) a new fact shows every
//   few seconds until the chats are ready.
// - Without internet, a layer with facts covers the page (index.html and
//   login.html); it goes away by itself once the connection is back.
// - offline.html is the page the service worker (sw.js) shows when a page
//   can't be loaded at all. It reloads as soon as the server answers again.
//
// The texts are the "facts.*" keys of language/*.js, so the website and the
// Windows app (desktop/native, same dictionaries) show the same facts.
(function () {
    const LANGS = ["en", "de", "fr"];
    const ROTATE_MS = 7000;
    function cookie(name) {
        const part = document.cookie.split("; ").find((p) => p.startsWith(name + "="));
        return part ? decodeURIComponent(part.slice(name.length + 1)) : "";
    }
    /** Preference cookies count only with consent, as in i18n.ts. */
    function preference(name) {
        return cookie("cookie_consent") === "accepted" ? cookie(name) : "";
    }
    function languages() {
        return window.SeresLang || {};
    }
    function language() {
        // i18n.js (if loaded) keeps the chosen language on <html lang>.
        if (window.SeresI18n && LANGS.includes(document.documentElement.lang))
            return document.documentElement.lang;
        const saved = preference("lang");
        if (LANGS.includes(saved))
            return saved;
        const nav = (navigator.language || "en").slice(0, 2).toLowerCase();
        return LANGS.includes(nav) ? nav : "en";
    }
    function dict() {
        const all = languages();
        return all[language()] || all.en || {};
    }
    function text(key) {
        return dict()[key] || (languages().en || {})[key] || "";
    }
    function facts() {
        const d = Object.keys(dict()).length ? dict() : languages().en || {};
        return Object.keys(d)
            .filter((k) => /^facts\.\d+$/.test(k))
            .sort((a, b) => Number(a.slice(6)) - Number(b.slice(6)))
            .map((k) => d[k]);
    }
    /** Hands out the facts in a shuffled order, so none repeats too soon. */
    function shuffler() {
        let queue = [];
        let last = "";
        return function next() {
            if (!queue.length) {
                queue = facts();
                for (let i = queue.length - 1; i > 0; i--) {
                    const j = Math.floor(Math.random() * (i + 1));
                    [queue[i], queue[j]] = [queue[j], queue[i]];
                }
                if (queue.length > 1 && queue[queue.length - 1] === last)
                    queue.unshift(queue.pop());
            }
            last = queue.pop() || "";
            return last;
        };
    }
    function bright() {
        return preference("theme") === "bright" || document.body.classList.contains("bright-body");
    }
    function el(tag, className, content) {
        const node = document.createElement(tag);
        if (className)
            node.className = className;
        if (content)
            node.textContent = content;
        return node;
    }
    /** Shows the next fact with a short fade. */
    function show(node, value) {
        node.classList.remove("facts-in");
        void node.offsetWidth;
        node.textContent = value;
        node.classList.add("facts-in");
    }
    // ------------------------------------------------------------ loading screen
    function setupSplash() {
        const box = document.getElementById("splash-fact");
        const splash = document.getElementById("app-splash");
        if (!box || !splash)
            return;
        const next = shuffler();
        const label = el("span", "splash-fact-label", text("facts.didYouKnow"));
        const line = el("span", "splash-fact-text facts-in", next());
        box.replaceChildren(label, line);
        if (!line.textContent)
            return;
        box.hidden = false;
        const timer = setInterval(() => {
            if (!splash.isConnected || splash.classList.contains("splash-hide")) {
                clearInterval(timer);
                return;
            }
            show(line, next());
        }, ROTATE_MS);
    }
    // ------------------------------------------------------- offline layer/page
    const STYLE = `
.facts-layer{position:fixed;inset:0;z-index:20000;display:grid;place-items:center;padding:24px;background:rgba(13,22,25,.97);color:#e9edef;font-family:"Segoe UI",Tahoma,Geneva,Verdana,sans-serif;overflow:auto}
.facts-layer.facts-bright{background:rgba(243,247,246,.98);color:#10201d}
.facts-card{position:relative;max-width:520px;width:100%;text-align:center;display:flex;flex-direction:column;align-items:center;gap:14px}
.facts-card img{width:76px;height:76px;border-radius:20px;box-shadow:0 10px 30px rgba(25,184,162,.35)}
.facts-title{font-size:1.5rem;font-weight:700;margin:0}
.facts-sub{opacity:.75;margin:0;line-height:1.45}
.facts-box{margin-top:6px;width:100%;padding:22px 22px 18px;border-radius:18px;background:rgba(255,255,255,.06);border:1px solid rgba(125,220,74,.25)}
.facts-bright .facts-box{background:#fff;border-color:rgba(25,184,162,.35)}
.facts-label{display:block;font-size:.8rem;font-weight:700;letter-spacing:.08em;text-transform:uppercase;background:linear-gradient(90deg,#7ddc4a,#19b8a2);-webkit-background-clip:text;background-clip:text;color:transparent;margin-bottom:8px}
.facts-text{display:block;font-size:1.1rem;line-height:1.5;min-height:3em}
.facts-buttons{display:flex;gap:10px;flex-wrap:wrap;justify-content:center}
.facts-buttons button{font:inherit;cursor:pointer;border:0;border-radius:999px;padding:9px 18px;background:linear-gradient(90deg,#7ddc4a,#19b8a2);color:#0d1619;font-weight:600}
.facts-buttons button.facts-quiet{background:transparent;color:inherit;border:1px solid currentColor;opacity:.7}
.facts-in{animation:facts-fade .45s ease both}
@keyframes facts-fade{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:none}}
@media (prefers-reduced-motion:reduce){.facts-in{animation:none}}
`;
    function addStyle() {
        if (document.getElementById("facts-style"))
            return;
        const style = el("style");
        style.id = "facts-style";
        style.textContent = STYLE;
        document.head.appendChild(style);
    }
    /** Builds the facts layer. `page` = offline.html (no hide button). */
    function buildLayer(page, onRetry) {
        addStyle();
        const next = shuffler();
        const layer = el("div", "facts-layer" + (bright() ? " facts-bright" : ""));
        layer.setAttribute("role", "dialog");
        layer.setAttribute("aria-live", "polite");
        const card = el("div", "facts-card");
        const logo = el("img");
        logo.src = "/assets/icons/icon-192.png";
        logo.alt = "SereS";
        const title = el("h1", "facts-title", text("facts.offlineTitle"));
        const sub = el("p", "facts-sub", text("facts.offlineText"));
        const box = el("div", "facts-box");
        const label = el("span", "facts-label", text("facts.didYouKnow"));
        const line = el("span", "facts-text facts-in", next());
        box.append(label, line);
        const buttons = el("div", "facts-buttons");
        const more = el("button", "", text("facts.next"));
        more.type = "button";
        buttons.appendChild(more);
        if (page) {
            const retry = el("button", "facts-quiet", text("facts.retry"));
            retry.type = "button";
            if (onRetry)
                retry.addEventListener("click", onRetry);
            buttons.appendChild(retry);
        }
        else {
            const hide = el("button", "facts-quiet", text("facts.hide"));
            hide.type = "button";
            hide.addEventListener("click", () => close(layer));
            buttons.appendChild(hide);
        }
        card.append(logo, title, sub, box, buttons);
        layer.appendChild(card);
        let timer;
        const restart = () => {
            clearInterval(timer);
            timer = window.setInterval(() => show(line, next()), ROTATE_MS);
        };
        more.addEventListener("click", () => {
            show(line, next());
            restart();
        });
        restart();
        layer.factsStop = () => clearInterval(timer);
        return layer;
    }
    function close(layer) {
        if (!layer)
            return;
        if (layer.factsStop)
            layer.factsStop();
        layer.remove();
    }
    /** index.html / login.html: the layer comes and goes with the connection. */
    function setupOverlay() {
        let layer = null;
        const open = () => {
            if (layer && layer.isConnected)
                return;
            layer = buildLayer(false);
            document.body.appendChild(layer);
        };
        const hide = () => {
            close(layer);
            layer = null;
        };
        window.addEventListener("offline", open);
        window.addEventListener("online", hide);
        if (navigator.onLine === false)
            open();
    }
    /** offline.html: asks the server every few seconds and reloads once it answers. */
    function setupOfflinePage() {
        document.title = "SereS";
        let reloading = false;
        const check = async () => {
            if (reloading)
                return;
            try {
                const res = await fetch("/manifest.webmanifest", { cache: "no-store" });
                if (res.ok) {
                    reloading = true;
                    // Opened as /offline.html itself (e.g. a restored tab): go to the
                    // start page, or it would reload this page forever.
                    if (location.pathname === "/offline.html")
                        location.replace("/");
                    else
                        location.reload();
                }
            }
            catch {
                // Still offline.
            }
        };
        document.body.appendChild(buildLayer(true, check));
        window.addEventListener("online", check);
        setInterval(check, 8000);
    }
    function start() {
        // The service worker shows offline.html when a page can't load; register
        // it on every page (index.ts registers the same one for Web Push).
        if ("serviceWorker" in navigator && window.isSecureContext) {
            navigator.serviceWorker.register("/sw.js").catch(() => { });
        }
        if (document.body.dataset.page === "offline") {
            setupOfflinePage();
            return;
        }
        setupSplash();
        setupOverlay();
    }
    window.SeresFacts = { list: facts };
    if (document.readyState === "loading")
        document.addEventListener("DOMContentLoaded", start);
    else
        start();
})();
