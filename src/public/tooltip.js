"use strict";
// Hover tooltips for icon buttons.
//
// When the mouse rests on an icon (a button that shows only an icon, or an
// icon with a title) for a moment, a small label appears next to it, e.g.
// "Requests" or "Friends". The text comes from data-tooltip, title or
// aria-label, so it follows the language the user picked (i18n fills those).
// The native browser tooltip is turned off for these elements, so only ours
// shows. Touch screens get nothing: there is no hover there.
(function () {
    const SHOW_DELAY = 550;
    const ICON_CLASS = "material-symbols-rounded";
    const CANDIDATES = "button, a, [role='button'], [data-tooltip], [title], ." + ICON_CLASS;
    let tip = null;
    let target = null;
    let timer;
    function iconText(el) {
        let text = (el.innerText || el.textContent || "").trim();
        el.querySelectorAll("." + ICON_CLASS + ", [class*='badge']").forEach((icon) => {
            const name = (icon.textContent || "").trim();
            if (name)
                text = text.replace(name, "");
        });
        return text.trim();
    }
    /** The label to show for el, or "" when el is not an icon with a label. */
    function labelFor(el) {
        if (el.closest("[data-no-tooltip]"))
            return "";
        const explicit = el.dataset.tooltip || "";
        if (explicit)
            return explicit;
        const label = el.getAttribute("title") || el.dataset.tooltipTitle || el.getAttribute("aria-label") || "";
        if (!label)
            return "";
        if (el.classList.contains(ICON_CLASS))
            return label;
        if (el.matches("input, select, textarea"))
            return "";
        // Only buttons whose visible content is an icon (or one or two symbols).
        return Array.from(iconText(el)).length <= 2 ? label : "";
    }
    function findTarget(start) {
        let node = start instanceof Element ? start.closest(CANDIDATES) : null;
        while (node) {
            const label = labelFor(node);
            if (label)
                return { el: node, label };
            node = node.parentElement ? node.parentElement.closest(CANDIDATES) : null;
        }
        return null;
    }
    /** Moves title into data-tooltip-title so the browser shows no second tooltip. */
    function muteNativeTitle(el) {
        const title = el.getAttribute("title");
        if (!title)
            return;
        el.dataset.tooltipTitle = title;
        if (!el.hasAttribute("aria-label") && !el.classList.contains(ICON_CLASS))
            el.setAttribute("aria-label", title);
        el.removeAttribute("title");
    }
    function restoreTitle(el) {
        // Code may have set a new title in the meantime; keep that one.
        if (!el.hasAttribute("title") && el.dataset.tooltipTitle)
            el.setAttribute("title", el.dataset.tooltipTitle);
        delete el.dataset.tooltipTitle;
    }
    function element() {
        if (!tip) {
            tip = document.createElement("div");
            tip.className = "seres-tooltip";
            tip.setAttribute("role", "tooltip");
            tip.setAttribute("aria-hidden", "true");
            document.body.appendChild(tip);
        }
        return tip;
    }
    function place(el, box) {
        const rect = el.getBoundingClientRect();
        const width = box.offsetWidth;
        const height = box.offsetHeight;
        const gap = 8;
        const vw = document.documentElement.clientWidth;
        const vh = document.documentElement.clientHeight;
        let left;
        let top;
        // Buttons on the left navigation rail: label to the right, like a menu.
        const rail = el.closest(".app-rail");
        const railRect = rail ? rail.getBoundingClientRect() : null;
        if (railRect && railRect.height > railRect.width && rect.right + gap + width < vw) {
            left = rect.right + gap;
            top = rect.top + rect.height / 2 - height / 2;
        }
        else {
            left = rect.left + rect.width / 2 - width / 2;
            top = rect.bottom + gap;
            if (top + height > vh - 4)
                top = rect.top - gap - height;
        }
        left = Math.max(4, Math.min(left, vw - width - 4));
        top = Math.max(4, Math.min(top, vh - height - 4));
        box.style.left = Math.round(left) + "px";
        box.style.top = Math.round(top) + "px";
    }
    function hide() {
        window.clearTimeout(timer);
        timer = undefined;
        if (target)
            restoreTitle(target);
        target = null;
        if (tip)
            tip.classList.remove("visible");
    }
    function show(el, label) {
        if (!el.isConnected || !el.matches(":hover"))
            return;
        const box = element();
        box.textContent = label;
        box.classList.remove("visible");
        box.style.left = "0px";
        box.style.top = "0px";
        place(el, box);
        box.classList.add("visible");
    }
    document.addEventListener("pointerover", (event) => {
        if (event.pointerType !== "mouse")
            return;
        const found = findTarget(event.target);
        if (found && found.el === target)
            return;
        hide();
        if (!found)
            return;
        target = found.el;
        muteNativeTitle(found.el);
        const { el, label } = found;
        timer = window.setTimeout(() => {
            // Read the label again: the language or state may have changed.
            show(el, labelFor(el) || label);
        }, SHOW_DELAY);
    });
    document.addEventListener("pointerout", (event) => {
        if (!target)
            return;
        const next = event.relatedTarget;
        if (next instanceof Node && target.contains(next))
            return;
        hide();
    });
    document.addEventListener("pointerdown", hide, true);
    document.addEventListener("keydown", hide, true);
    document.addEventListener("wheel", hide, { passive: true, capture: true });
    window.addEventListener("scroll", hide, true);
    window.addEventListener("blur", hide);
})();
