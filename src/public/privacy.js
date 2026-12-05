"use strict";
// Privacy policy page: shows the text in one language at a time. It follows
// the language chosen in SereS (or the browser's language) and can be switched
// with the select at the top; #de, #en or #fr in the address picks one, too.
document.addEventListener("DOMContentLoaded", () => {
    const articles = Array.from(document.querySelectorAll("article[data-lang]"));
    const select = document.getElementById("privacy-language");
    const available = articles.map((article) => article.dataset.lang || "");
    const pick = (value) => {
        const code = (value || "").toLowerCase().slice(0, 2);
        return available.includes(code) ? code : undefined;
    };
    function show(language) {
        for (const article of articles)
            article.hidden = article.dataset.lang !== language;
        document.documentElement.lang = language;
        const heading = articles.find((article) => !article.hidden)?.querySelector("h1");
        if (heading)
            document.title = "SereS – " + heading.textContent;
        if (select)
            select.value = language;
    }
    const i18n = window.SeresI18n;
    const fromHash = () => pick(location.hash.slice(1));
    const start = fromHash() ||
        pick(i18n?.getPreference("lang")) ||
        pick(navigator.language) ||
        "en";
    show(start);
    if (select) {
        select.hidden = false;
        select.addEventListener("change", () => {
            show(select.value);
            i18n?.setLanguage(select.value);
            if (location.hash)
                history.replaceState(null, "", location.pathname);
        });
    }
    window.addEventListener("hashchange", () => {
        const language = fromHash();
        if (language)
            show(language);
    });
});
