"use strict";
(() => {
    const t = SeresI18n.t;
    let mode = "login";
    let busy = false;
    function el(id) {
        return document.getElementById(id);
    }
    function setWarning(message) {
        el("warning").textContent = message;
    }
    function setBusy(value, label) {
        busy = value;
        el("login").disabled = value;
        el("register_redirect").disabled =
            value || (mode === "register" && !el("tos-checkbox").checked);
        if (label !== undefined)
            setWarning(label);
    }
    async function postJson(url, body) {
        const response = await fetch(url, {
            method: "POST",
            headers: { "Content-Type": "application/json", Accept: "application/json" },
            credentials: "include",
            body: JSON.stringify(body),
        });
        const data = await response.json().catch(() => ({}));
        return { ok: response.ok && data.success, status: response.status, data };
    }
    /** Logs in, unlocks the private keys locally and stores them for this browser. */
    async function loginWith(nameomail, password) {
        const pre = await postJson("/api/prelogin", { nameomail });
        if (!pre.ok)
            throw new Error(pre.data.message || t("login.failed"));
        const { authHash, wrapKey } = await SeresCrypto.deriveAccountKeys(password, pre.data.kdf_salt, pre.data.kdf_iterations);
        const body = { nameomail, auth_hash: authHash };
        if (pre.data.legacy) {
            if (await SeresCrypto.hasUsedE2ee(nameomail)) {
                throw new Error(t("login.legacyBlocked"));
            }
            if (!window.confirm(t("login.legacyConfirm"))) {
                throw new Error(t("login.legacyCancelled"));
            }
            // Account from before end-to-end encryption: upgrade it on this login.
            body.passwd = password;
            body.keys = await SeresCrypto.createKeyBundle(wrapKey);
        }
        const res = await postJson("/api/login", body);
        if (!res.ok && res.data.code === "password_setup" && typeof res.data.setup_token === "string") {
            // Account an administrator created: choose your own password first.
            setup = { token: res.data.setup_token, nameomail, temp: password };
            showSetup();
            return;
        }
        if (!res.ok) {
            throw new Error(res.status === 429
                ? res.data.message
                : t("login.failedCredentials"));
        }
        if (res.data.two_factor) {
            // Password is right; the session starts after the second factor.
            twofa = { ...res.data.two_factor, nameomail, wrapKey, authHash };
            showTwofa();
            return;
        }
        await finishLogin(res.data.user, wrapKey, {}, !!res.data.approval_required, authHash);
    }
    // ------------------------------------------------------------------ 2FA
    let twofa = null;
    function showTwofa() {
        if (!twofa)
            return;
        busy = false;
        showPanel("twofa");
        const passkey = twofa.methods.includes("passkey") && SeresPasskeys.supported();
        el("twofa-passkey").classList.toggle("modal-hidden", !passkey);
        el("twofa-totp-box").classList.toggle("modal-hidden", !twofa.methods.includes("totp"));
        el("twofa-backup-link").classList.toggle("modal-hidden", !twofa.backup_codes);
        el("twofa-backup-box").classList.add("modal-hidden");
        el("twofa-warning").textContent = "";
        if (twofa.methods.includes("totp"))
            el("twofa-login-code").focus();
    }
    /** Sends the second factor; on success the keys are unlocked and the chats open. */
    async function sendSecondFactor(body) {
        if (!twofa || busy)
            return;
        const current = twofa;
        busy = true;
        const warning = el("twofa-warning");
        warning.textContent = t("login.loggingIn");
        try {
            const res = await postJson("/api/login/2fa", { token: current.token, ...body });
            if (!res.ok) {
                if (res.status === 401) {
                    twofa = null;
                    throw new Error(t("twofa.expired"));
                }
                throw new Error(res.status === 429 ? res.data.message : t("twofa.wrong"));
            }
            const wrapKey = current.wrapKey;
            const authHash = current.authHash;
            twofa = null;
            await finishLogin(res.data.user, wrapKey, {}, !!res.data.approval_required, authHash);
        }
        catch (error) {
            const message = error instanceof Error ? error.message : t("common.unreachable");
            if (el("twofa-panel").classList.contains("modal-hidden"))
                setWarning(message);
            else
                warning.textContent = message;
            busy = false;
        }
    }
    async function usePasskey() {
        if (!twofa)
            return;
        const warning = el("twofa-warning");
        try {
            const res = await postJson("/api/login/2fa/options", { token: twofa.token });
            if (!res.ok)
                throw new Error(t("twofa.expired"));
            const credential = await SeresPasskeys.get(res.data.options);
            await sendSecondFactor({ method: "passkey", credential });
        }
        catch (error) {
            warning.textContent = error instanceof DOMException ? t("twofa.passkeyCancelled") : error instanceof Error ? error.message : String(error);
        }
    }
    async function useBackupCode() {
        if (!twofa)
            return;
        const parsed = SeresCrypto.normalizeCode(el("twofa-backup-code").value);
        if (!parsed) {
            el("twofa-warning").textContent = t("recover.invalidCode");
            return;
        }
        const pre = await postJson("/api/recovery/prelogin", { nameomail: twofa.nameomail, slot: parsed.slot });
        if (!pre.ok) {
            el("twofa-warning").textContent = pre.data.message || t("twofa.wrong");
            return;
        }
        const keys = await SeresCrypto.deriveCodeKeys(parsed.code, pre.data.kdf_salt);
        await sendSecondFactor({ method: "backup", slot: parsed.slot, auth_hash: keys.authHash });
    }
    /**
     * Unlocks the private keys after a successful login and opens the chats.
     * With a main device on the account, the login first waits until it is allowed there.
     */
    async function finishLogin(user, wrapKey, extraParams = {}, waitForMain = false, 
    // Proves the password to the server when the post-quantum key is stored.
    authHash) {
        let pendingWrapKey = wrapKey;
        try {
            let resolvedUser = user;
            if (waitForMain) {
                const approved = await waitForMainDevice();
                if (!approved)
                    return;
                const meRes = await fetch("/api/me", { credentials: "include" }).catch(() => null);
                const meData = meRes && meRes.ok ? await meRes.json().catch(() => null) : null;
                if (!meData?.success || !meData?.user) {
                    showPanel("login");
                    await fetch("/api/logout", { method: "POST", credentials: "include" }).catch(() => { });
                    throw new Error(t("login.unlockFailed"));
                }
                resolvedUser = meData.user;
            }
            let identity;
            let upgradedEncPrivate;
            // The ML-KEM key this browser had for the account, in case an older app
            // changed the password and stored the keys without it.
            const previous = await SeresCrypto.loadIdentity(resolvedUser.id).catch(() => null);
            try {
                const unlocked = await SeresCrypto.unlockIdentityWithKem(resolvedUser.id, resolvedUser.enc_private, pendingWrapKey, resolvedUser.pub_ecdh, resolvedUser.pub_sign, resolvedUser.pub_kem, previous);
                identity = unlocked.identity;
                upgradedEncPrivate = unlocked.encPrivate;
            }
            catch {
                if (waitForMain)
                    showPanel("login");
                await fetch("/api/logout", { method: "POST", credentials: "include" }).catch(() => { });
                throw new Error(t("login.unlockFailed"));
            }
            if (!(await publishKemKey(identity, resolvedUser, upgradedEncPrivate, authHash))) {
                // Not stored on the server: leave it out so this device stays classic.
                delete identity.kem;
            }
            await SeresCrypto.clearIdentities();
            await SeresCrypto.saveIdentity(identity);
            await SeresCrypto.markE2eeUsed([resolvedUser.username, resolvedUser.email]);
            openChats(extraParams);
        }
        finally {
            pendingWrapKey = null;
        }
    }
    /**
     * Publishes the account's ML-KEM public key and marks this device as able to
     * read post-quantum messages. A new key (or one that differs from the
     * published one) needs the password proof; a new enc_private goes with it.
     * Returns false when the key could not be stored.
     */
    async function publishKemKey(identity, user, encPrivate, authHash) {
        const pub = SeresCrypto.kemPublic(identity);
        if (!pub)
            return false;
        const changed = pub.pub_kem !== user.pub_kem;
        if ((changed || encPrivate) && !authHash)
            return false;
        const body = { ...pub };
        if (changed || encPrivate)
            body.auth_hash = authHash;
        if (encPrivate)
            body.enc_private = encPrivate;
        const res = await postJson("/api/keys/kem", body).catch(() => null);
        return !!res?.ok;
    }
    function openChats(extraParams = {}) {
        const params = new URLSearchParams({ login: "true", ...extraParams });
        const invite = new URLSearchParams(window.location.search).get("invite");
        if (invite)
            params.set("invite", invite);
        const join = new URLSearchParams(window.location.search).get("join");
        if (join)
            params.set("join", join);
        window.location.href = "index.html?" + params.toString();
    }
    async function login() {
        if (busy)
            return;
        const nameomail = el("email").value.trim();
        const password = el("password").value;
        if (!nameomail || !password) {
            setWarning(t("login.missingFields"));
            return;
        }
        setBusy(true, t("login.loggingIn"));
        try {
            await loginWith(nameomail, password);
        }
        catch (error) {
            setBusy(false, error instanceof Error ? error.message : t("common.unreachable"));
        }
    }
    // Registration waiting for the e-mail code (kept only in this page's memory).
    let pending = null;
    async function register() {
        if (busy)
            return;
        const username = el("username").value.trim();
        const email = el("email").value.trim();
        const password = el("password").value;
        if (!/^[A-Za-z0-9_-]{3,20}$/.test(username)) {
            setWarning(t("login.invalidUsername"));
            return;
        }
        if (!email) {
            setWarning(t("login.missingFields"));
            return;
        }
        if (password.length < 8) {
            setWarning(t("login.passwordTooShort"));
            return;
        }
        setBusy(true, t("verify.sending"));
        try {
            // First the e-mail address is confirmed with a code (if the server can send e-mail).
            const res = await postJson("/api/register/email_code", {
                email,
                username,
                lang: SeresI18n.getLanguage(),
            });
            if (!res.ok) {
                setBusy(false, res.data.message || t("login.registerFailed"));
                return;
            }
            if (res.data.required === false) {
                await createAccount(username, email, password, null, setWarning);
                return;
            }
            pending = { username, email, password };
            setBusy(false, "");
            showPanel("verify");
            el("verify-hint").textContent = t("verify.hint", { email });
            el("verify-warning").textContent = "";
            const input = el("verify-code");
            input.value = "";
            input.focus();
        }
        catch (error) {
            setBusy(false, error instanceof Error ? error.message : t("common.unreachable"));
        }
    }
    async function submitEmailCode() {
        if (busy || !pending)
            return;
        const warning = el("verify-warning");
        const code = el("verify-code").value.replace(/[\s-]/g, "").toUpperCase();
        if (!/^[A-Z0-9]{8,12}$/.test(code)) {
            warning.textContent = t("verify.invalid");
            return;
        }
        el("verify-submit").disabled = true;
        const show = (message) => (warning.textContent = message);
        const result = await createAccount(pending.username, pending.email, pending.password, code, show);
        el("verify-submit").disabled = false;
        if (result === "code")
            show(t("verify.wrong"));
    }
    async function resendEmailCode() {
        if (busy || !pending)
            return;
        const warning = el("verify-warning");
        busy = true;
        try {
            const res = await postJson("/api/register/email_code", {
                email: pending.email,
                username: pending.username,
                lang: SeresI18n.getLanguage(),
            });
            warning.textContent = res.ok ? t("verify.resent") : res.data.message || t("common.requestFailed");
        }
        catch {
            warning.textContent = t("common.unreachable");
        }
        finally {
            busy = false;
        }
    }
    /** Creates the account; "code" means the e-mail code was wrong or missing. */
    async function createAccount(username, email, password, emailCode, show) {
        setBusy(true);
        show(t("login.creating"));
        try {
            const kdfSalt = SeresCrypto.newSalt();
            const iterations = SeresCrypto.DEFAULT_ITERATIONS;
            const { authHash, wrapKey } = await SeresCrypto.deriveAccountKeys(password, kdfSalt, iterations);
            const keys = await SeresCrypto.createKeyBundle(wrapKey);
            // Like Discord: hand out the backup codes right away, shown only this once.
            // They are sent with the registration, which also starts the session, so
            // there is no second key derivation or login request.
            const created = await SeresCrypto.createRecoveryCodes(keys.enc_private, wrapKey, {
                pubEcdh: keys.pub_ecdh,
                pubSign: keys.pub_sign,
            }).catch(() => null);
            const res = await postJson("/api/register", {
                username,
                email,
                auth_hash: authHash,
                kdf_salt: kdfSalt,
                kdf_iterations: iterations,
                keys,
                recovery_codes: created ? created.stored : null,
                email_code: emailCode,
            });
            if (!res.ok) {
                setBusy(false);
                if (res.data.email_code_invalid || res.data.email_code_required)
                    return "code";
                show(res.data.message || t("login.registerFailed"));
                return "error";
            }
            pending = null;
            show(t("login.created"));
            if (created && res.data.recovery_codes_saved) {
                // Without codes they can still be created later in the settings.
                await new Promise((resolve) => SeresCodes.show(created.codes, username, resolve));
            }
            await finishLogin(res.data.user, wrapKey, {}, false, authHash);
            return "ok";
        }
        catch (error) {
            setBusy(false);
            show(error instanceof Error ? error.message : t("login.registerFailed"));
            return "error";
        }
    }
    // ----------------------------------------- first sign-in (temporary password)
    let setup = null;
    function showSetup() {
        busy = false;
        el("login").disabled = false;
        showPanel("setup");
        el("setup-new").value = "";
        el("setup-new2").value = "";
        el("setup-warning").textContent = "";
        el("setup-submit").disabled = false;
        el("setup-new").focus();
    }
    /** Own password and the account's keys, made here in the browser. */
    async function confirmSetup() {
        if (!setup || busy)
            return;
        const current = setup;
        const warning = el("setup-warning");
        const password = el("setup-new").value;
        if (password.length < 8) {
            warning.textContent = t("login.passwordTooShort");
            return;
        }
        if (password !== el("setup-new2").value) {
            warning.textContent = t("recover.mismatch");
            return;
        }
        if (password === current.temp) {
            warning.textContent = t("setup.same");
            return;
        }
        busy = true;
        el("setup-submit").disabled = true;
        warning.textContent = t("login.creating");
        try {
            const salt = SeresCrypto.newSalt();
            const iterations = SeresCrypto.DEFAULT_ITERATIONS;
            const { authHash, wrapKey } = await SeresCrypto.deriveAccountKeys(password, salt, iterations);
            const keys = await SeresCrypto.createKeyBundle(wrapKey);
            const res = await postJson("/api/login/setup", {
                token: current.token,
                auth_hash: authHash,
                kdf_salt: salt,
                kdf_iterations: iterations,
                keys,
            });
            if (!res.ok) {
                if (res.status === 401) {
                    setup = null;
                    showPanel("login");
                    setWarning(t("setup.expired"));
                    busy = false;
                    return;
                }
                throw new Error(res.status === 429 ? res.data.message : res.data.message || t("common.requestFailed"));
            }
            setup = null;
            const user = res.data.user;
            // Backup codes right away, like after registering.
            if (user && user.enc_private) {
                try {
                    const created = await SeresCrypto.createRecoveryCodes(user.enc_private, wrapKey, {
                        pubEcdh: user.pub_ecdh,
                        pubSign: user.pub_sign,
                    });
                    const saved = await postJson("/api/recovery/codes", { old_auth_hash: authHash, codes: created.stored });
                    if (saved.ok)
                        await new Promise((resolve) => SeresCodes.show(created.codes, user.username, resolve));
                }
                catch {
                    /* codes can still be created later in the settings */
                }
            }
            await finishLogin(user, wrapKey, {}, !!res.data.approval_required, authHash);
        }
        catch (error) {
            warning.textContent = error instanceof Error ? error.message : t("common.unreachable");
            busy = false;
            el("setup-submit").disabled = false;
        }
    }
    // ------------------------------------------------------ forgot password
    function showPanel(panel) {
        el("verify-panel").classList.toggle("modal-hidden", panel !== "verify");
        el("twofa-panel").classList.toggle("modal-hidden", panel !== "twofa");
        el("login-panel").classList.toggle("modal-hidden", panel !== "login");
        el("recover-panel").classList.toggle("modal-hidden", panel !== "recover");
        el("reset-panel").classList.toggle("modal-hidden", panel !== "reset");
        el("approval-panel").classList.toggle("modal-hidden", panel !== "approval");
        el("link-panel").classList.toggle("modal-hidden", panel !== "link");
        el("setup-panel").classList.toggle("modal-hidden", panel !== "setup");
        if (panel !== "link")
            stopLinking();
        el("landr").textContent = t(panel === "verify"
            ? "verify.title"
            : panel === "twofa"
                ? "twofa.loginTitle"
                : panel === "approval"
                    ? "approval.title"
                    : panel === "link"
                        ? "link.title"
                        : panel === "setup"
                            ? "setup.title"
                            : panel !== "login"
                                ? "recover.title"
                                : mode === "register"
                                    ? "login.registerTitle"
                                    : "login.title");
        el("recover-warning").textContent = "";
        if (panel === "recover") {
            const typed = el("email").value.trim();
            if (typed)
                el("recover-name").value = typed;
            el(typed ? "recover-code" : "recover-name").focus();
        }
    }
    // ------------------------------------------------------- main device
    function deviceText(userAgent) {
        const device = SeresDevices.describe(userAgent);
        return `${device.os} · ${device.browser}`;
    }
    const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));
    let waitingForMain = false;
    /** Waits until the main device allows this login; false when refused or cancelled. */
    async function waitForMainDevice() {
        showPanel("approval");
        setBusy(false);
        el("approval-warning").textContent = "";
        waitingForMain = true;
        while (waitingForMain) {
            const res = await fetch("/api/devices/approval", { credentials: "include" }).catch(() => null);
            if (res && res.status === 401) {
                waitingForMain = false;
                await SeresCrypto.clearIdentities();
                el("approval-warning").textContent = t("approval.refused");
                return false;
            }
            const data = res && res.ok ? await res.json().catch(() => null) : null;
            if (data?.approved) {
                waitingForMain = false;
                return true;
            }
            if (data?.main) {
                el("approval-main").textContent = t("approval.mainIs", { device: deviceText(data.main.user_agent) });
            }
            await sleep(2500);
        }
        return false;
    }
    /** Instead of waiting for the main device to allow the login: link this device by QR code. */
    async function waitingToLinking() {
        waitingForMain = false;
        await fetch("/api/logout", { method: "POST", credentials: "include" }).catch(() => { });
        await SeresCrypto.clearIdentities();
        startLinking();
    }
    async function cancelWaiting() {
        waitingForMain = false;
        await fetch("/api/logout", { method: "POST", credentials: "include" }).catch(() => { });
        await SeresCrypto.clearIdentities();
        showPanel("login");
    }
    // ---------------------------------------------------------- linking
    let linking = null;
    function stopLinking() {
        if (linking)
            linking.stop = true;
        linking = null;
    }
    function isText(value, max = 4096) {
        return typeof value === "string" && value.length > 0 && value.length <= max;
    }
    /** Only plain objects keyed by user id; nothing that could touch prototypes. */
    function cleanMap(value, check) {
        const out = Object.create(null);
        if (!value || typeof value !== "object" || Array.isArray(value))
            return out;
        for (const [key, item] of Object.entries(value)) {
            if (!isText(key, 128) || key === "__proto__" || key === "constructor" || key === "prototype")
                continue;
            const clean = check(item);
            if (clean !== null)
                out[key] = clean;
        }
        return out;
    }
    function cleanKeyRecord(item) {
        const r = item;
        if (!r || typeof r !== "object" || !isText(r.fp, 256) || !isText(r.pub_ecdh) || !isText(r.pub_sign))
            return null;
        return { fp: r.fp, pub_ecdh: r.pub_ecdh, pub_sign: r.pub_sign };
    }
    function readLocalJson(key) {
        try {
            const parsed = JSON.parse(localStorage.getItem(key) || "{}");
            return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
        }
        catch {
            return {};
        }
    }
    /**
     * Takes over the main device's trusted contact keys after linking (signed by
     * the account itself, checked in openLinkTrust). The main device's pins win,
     * since the user already accepted those key changes there; old keys from both
     * sides are kept so history from before a key change stays readable.
     */
    function importLinkTrust(userId, trust) {
        const box = trust;
        if (!box || typeof box !== "object" || box.v !== 1)
            return;
        const pins = cleanMap(box.pins, (v) => (isText(v, 256) ? v : null));
        const verified = cleanMap(box.verified, (v) => (isText(v, 256) ? v : null));
        const pinKeys = cleanMap(box.pinKeys, cleanKeyRecord);
        const pinHistory = cleanMap(box.pinHistory, (list) => {
            if (!Array.isArray(list))
                return null;
            const entries = list
                .slice(0, 64)
                .map((entry) => {
                const record = cleanKeyRecord(entry);
                const until = entry?.until;
                return record && isText(until, 64) && Number.isFinite(Date.parse(until)) ? { ...record, until } : null;
            })
                .filter((entry) => entry !== null);
            return entries.length ? entries : null;
        });
        const store = (kind) => "seres-" + kind + ":" + userId;
        try {
            const localHistory = readLocalJson(store("pin-history"));
            for (const [id, list] of Object.entries(pinHistory)) {
                const merged = Array.isArray(localHistory[id]) ? localHistory[id] : [];
                for (const entry of list) {
                    if (!merged.some((old) => old?.fp === entry.fp))
                        merged.push(entry);
                }
                localHistory[id] = merged;
            }
            // Only pin keys that belong to the pin they come with.
            for (const [id, record] of Object.entries(pinKeys)) {
                if (pins[id] !== record.fp)
                    delete pinKeys[id];
            }
            for (const [id, fp] of Object.entries(verified)) {
                if (pins[id] !== fp)
                    delete verified[id];
            }
            localStorage.setItem(store("pins"), JSON.stringify({ ...readLocalJson(store("pins")), ...pins }));
            localStorage.setItem(store("pin-keys"), JSON.stringify({ ...readLocalJson(store("pin-keys")), ...pinKeys }));
            localStorage.setItem(store("pin-history"), JSON.stringify(localHistory));
            localStorage.setItem(store("verified"), JSON.stringify({ ...readLocalJson(store("verified")), ...verified }));
        }
        catch {
            /* storage unavailable: the device still works, only old history may stay locked */
        }
    }
    /**
     * This device asks to be linked by the main device: it shows a QR code, a
     * link and a short code, then waits for the account keys sealed for it.
     */
    /** Updates the check-number box; waiting hints use muted body styling while SAS codes keep monospace digits. */
    function setLinkCheck(text, isCode = false) {
        const node = el("link-check");
        node.textContent = text;
        if (isCode) {
            node.style.fontFamily = "";
            node.style.fontSize = "";
            node.style.fontWeight = "";
            node.style.letterSpacing = "";
            node.style.opacity = "";
        }
        else {
            node.style.fontFamily = "inherit";
            node.style.fontSize = "0.9rem";
            node.style.fontWeight = "400";
            node.style.letterSpacing = "normal";
            node.style.opacity = "0.8";
        }
    }
    /** Shows the parts of the link panel for showing a QR code, or only the check number after scanning one. */
    function linkPanelMode(scanned) {
        showPanel("link");
        el("link-warning").textContent = "";
        el("link-qr").textContent = "";
        el("link-code").textContent = "";
        setLinkCheck("", true);
        for (const id of ["link-qr", "link-code-label", "link-code", "link-url-box", "link-copy"]) {
            el(id).classList.toggle("modal-hidden", scanned);
        }
        // After scanning, the QR code's secret proves this device: no digits to compare.
        el("link-check").parentElement?.classList.toggle("modal-hidden", scanned);
        const hint = scanned ? "offer.scannedHint" : "link.hint";
        el("link-hint").dataset.i18n = hint;
        el("link-hint").textContent = t(hint);
    }
    /** Reads offer and optional secret key k from a hash or query string (hash takes precedence). */
    function readOfferParams(hash, search) {
        const hashParams = new URLSearchParams(hash.replace(/^#/, ""));
        const searchParams = new URLSearchParams(search);
        const offer = hashParams.get("offer") || searchParams.get("offer");
        if (!offer)
            return null;
        const offerKey = hashParams.get("k") ?? searchParams.get("k") ?? null;
        return { offer, offerKey };
    }
    async function startLinking() {
        stopLinking();
        linkPanelMode(false);
        const session = { token: "", stop: false };
        linking = session;
        const keys = await SeresCrypto.newLinkKeyPair();
        if (session.stop)
            return;
        const deviceNonce = SeresCrypto.newLinkNonce();
        const sasCommit = await SeresCrypto.linkSasCommit(keys.pub, deviceNonce);
        if (session.stop)
            return;
        const res = await postJson("/api/link/start", { pub: keys.pub, sas_commit: sasCommit });
        if (session.stop)
            return;
        if (!res.ok) {
            el("link-warning").textContent = res.data.message || t("common.requestFailed");
            return;
        }
        session.token = res.data.token;
        const pubHash = await SeresCrypto.linkPubHash(keys.pub);
        const url = `${window.location.origin}/?link=${encodeURIComponent(session.token)}#k=${pubHash}`;
        // The QR code uses the app's own link (seres://), so the iPhone camera
        // opens the SereS app directly; the app's scanner reads it as well.
        // The https link below is for copying to a main device in the browser.
        el("link-qr").appendChild(SeresQR.toSvg(`seres://link?link=${encodeURIComponent(session.token)}&k=${pubHash}`));
        el("link-url").value = url;
        const code = String(res.data.code);
        el("link-code").textContent = code.slice(0, 4) + "-" + code.slice(4);
        setLinkCheck(t("link.waitingCheck"), false);
        await waitForKeys(session, keys, Date.now() + Number(res.data.expires_in ?? 600) * 1000, { deviceNonce });
    }
    /**
     * This phone scanned the QR code its main device shows (login.html#offer=…&k=…):
     * it proves knowledge of k via HMAC, commits a fresh SAS nonce, and waits for the keys.
     */
    async function claimOffer(offer, offerKey) {
        if (!offerKey || !SeresCrypto.isValidLinkParam(offerKey)) {
            setWarning(t("link.missingKey"));
            return;
        }
        stopLinking();
        linkPanelMode(true);
        // Cancellable from the start: "Back" during the requests below ends it.
        const session = { token: "", stop: false };
        linking = session;
        const keys = await SeresCrypto.newLinkKeyPair();
        if (session.stop)
            return;
        const deviceNonce = SeresCrypto.newLinkNonce();
        const sasCommit = await SeresCrypto.linkSasCommit(keys.pub, deviceNonce);
        const claimMac = await SeresCrypto.linkOfferClaimMac(offerKey, offer, keys.pub);
        if (session.stop)
            return;
        const res = await postJson("/api/link/claim", {
            offer,
            pub: keys.pub,
            sas_commit: sasCommit,
            claim_mac: claimMac,
        });
        if (session.stop)
            return;
        if (!res.ok) {
            el("link-warning").textContent = res.status === 404 ? t("offer.invalid") : res.data.message || t("common.requestFailed");
            return;
        }
        session.token = res.data.token;
        await waitForKeys(session, keys, Date.now() + Number(res.data.expires_in ?? 600) * 1000, { deviceNonce, offer, offerKey });
    }
    /**
     * Reads the offer and secret key from a QR code the main device shows:
     * …/login.html#offer=…&k=… of this server (older codes: ?offer=…) or
     * seres://login?offer=…&k=….
     */
    function offerFromQr(text) {
        try {
            const url = new URL(text.trim());
            if (url.origin !== window.location.origin && url.protocol !== "seres:")
                return null;
            return readOfferParams(url.hash, url.search);
        }
        catch {
            return null;
        }
    }
    async function scanOffer() {
        const text = await SeresQRScan.scan(t("offer.scanTitle"), t("offer.scanHint"));
        if (!text)
            return;
        const parsed = offerFromQr(text);
        if (!parsed) {
            setWarning(t("offer.unknown"));
            return;
        }
        if (!parsed.offerKey || !SeresCrypto.isValidLinkParam(parsed.offerKey)) {
            setWarning(t("link.missingKey"));
            return;
        }
        await claimOffer(parsed.offer, parsed.offerKey);
    }
    /** Waits until the main device sent the sealed keys, handling SAS challenge/reveal, then opens the chats. */
    async function waitForKeys(session, keys, until, ctx) {
        let revealed = false;
        let sasState = null;
        while (!session.stop) {
            await sleep(1000);
            if (session.stop)
                return;
            if (Date.now() > until) {
                el("link-warning").textContent = t("link.expired");
                return;
            }
            const status = await fetch("/api/link/status", {
                method: "POST",
                headers: { "Content-Type": "application/json", Accept: "application/json" },
                credentials: "include",
                body: JSON.stringify({ token: session.token }),
            }).catch(() => null);
            if (!status)
                continue;
            if (status.status === 410) {
                el("link-warning").textContent = t("link.expired");
                return;
            }
            if (!status.ok)
                continue;
            const data = await status.json().catch(() => null);
            if (data?.state === "denied") {
                el("link-warning").textContent = t("link.denied");
                return;
            }
            if (data?.state === "challenged" && !(ctx.offer && ctx.offerKey)) {
                const mainNonce = data.main_nonce;
                const mainPub = data.main_pub;
                if (!SeresCrypto.isValidLinkParam(mainNonce) || typeof mainPub !== "string" || mainPub.length === 0) {
                    el("link-warning").textContent = t("link.tampered");
                    return;
                }
                if (sasState) {
                    if (!SeresCrypto.ctEqual(mainNonce, sasState.mainNonce) || !SeresCrypto.ctEqual(mainPub, sasState.mainPub)) {
                        el("link-warning").textContent = t("link.tampered");
                        return;
                    }
                    if (revealed)
                        continue;
                }
                else {
                    // Latch the first challenge before revealing deviceNonce so a malicious
                    // server cannot fail /api/link/reveal and grind a second main_nonce or
                    // downgrade the session to v2.
                    const [sasCode, binding] = await Promise.all([
                        SeresCrypto.linkSasCode(keys.pub, ctx.deviceNonce, mainPub, mainNonce),
                        SeresCrypto.linkSasBinding(mainPub, mainNonce, ctx.deviceNonce),
                    ]);
                    if (session.stop)
                        return;
                    sasState = { mainPub, mainNonce, sasCode, binding };
                }
                const res = await fetch("/api/link/reveal", {
                    method: "POST",
                    headers: { "Content-Type": "application/json", Accept: "application/json" },
                    credentials: "include",
                    body: JSON.stringify({ token: session.token, nonce: ctx.deviceNonce }),
                }).catch(() => null);
                if (session.stop)
                    return;
                if (res && res.ok) {
                    revealed = true;
                    setLinkCheck(sasState.sasCode, true);
                }
                continue;
            }
            if (data?.state === "revealed") {
                if (sasState && !revealed) {
                    revealed = true;
                    setLinkCheck(sasState.sasCode, true);
                }
                continue;
            }
            if (data?.state === "approved") {
                try {
                    const user = data.user;
                    let binding;
                    // Reverse-QR offers always bind to offerKey so an injected SAS challenge cannot downgrade them.
                    if (ctx.offer && ctx.offerKey) {
                        binding = await SeresCrypto.linkOfferBinding(ctx.offerKey, ctx.offer, keys.pub);
                    }
                    else if (sasState) {
                        // Confirm the approved account key matches the main device committed during SAS to block account substitution.
                        if (!SeresCrypto.ctEqual(user?.pub_sign, sasState.mainPub)) {
                            await fetch("/api/logout", { method: "POST", credentials: "include" }).catch(() => { });
                            el("link-warning").textContent = t("link.tampered");
                            return;
                        }
                        binding = sasState.binding;
                    }
                    const identity = await SeresCrypto.openSealedIdentity(user.id, keys.privateKey, data.sealed, user.pub_ecdh, user.pub_sign, { devicePub: keys.pub, binding });
                    await SeresCrypto.clearIdentities();
                    await SeresCrypto.saveIdentity(identity);
                    const trust = await SeresCrypto.openLinkTrust(user.id, keys.privateKey, data.sealed, user.pub_sign, keys.pub);
                    if (trust)
                        importLinkTrust(user.id, trust);
                    await SeresCrypto.markE2eeUsed([user.username, user.email]);
                    openChats();
                }
                catch {
                    await fetch("/api/logout", { method: "POST", credentials: "include" }).catch(() => { });
                    el("link-warning").textContent = t("link.failed");
                }
                return;
            }
        }
    }
    /** Asks the server to e-mail a reset link. */
    async function requestResetMail() {
        if (busy)
            return;
        const warning = el("recover-warning");
        const nameomail = el("reset-mail-name").value.trim();
        if (!nameomail) {
            warning.textContent = t("login.missingFields");
            return;
        }
        busy = true;
        el("reset-mail-submit").disabled = true;
        try {
            const res = await postJson("/api/password_reset/request", { nameomail, lang: SeresI18n.getLanguage() });
            warning.textContent = res.ok
                ? t("recover.mailSent")
                : res.status === 503
                    ? t("recover.mailDisabled")
                    : res.data.message || t("common.requestFailed");
        }
        catch {
            warning.textContent = t("common.unreachable");
        }
        finally {
            busy = false;
            el("reset-mail-submit").disabled = false;
        }
    }
    /** The page was opened from the reset e-mail (?reset=TOKEN). */
    async function openResetLink(token) {
        showPanel("reset");
        const res = await postJson("/api/password_reset/check", { token }).catch(() => null);
        if (!res || !res.ok) {
            el("reset-warning").textContent = t(res && res.data.two_factor ? "twofa.resetBlocked" : "reset.invalid");
            el("reset-submit").disabled = true;
            return;
        }
        el("reset-account").textContent = t("reset.account", { name: res.data.display_name, username: res.data.username });
        el("reset-new").focus();
    }
    /** New password and brand-new keys; the old ones can't be recovered without the password. */
    async function confirmReset(token) {
        if (busy)
            return;
        const warning = el("reset-warning");
        const password = el("reset-new").value;
        if (password.length < 8) {
            warning.textContent = t("login.passwordTooShort");
            return;
        }
        if (password !== el("reset-new2").value) {
            warning.textContent = t("recover.mismatch");
            return;
        }
        if (!window.confirm(t("reset.confirm")))
            return;
        busy = true;
        el("reset-submit").disabled = true;
        warning.textContent = t("login.creating");
        try {
            const salt = SeresCrypto.newSalt();
            const iterations = SeresCrypto.DEFAULT_ITERATIONS;
            const { authHash, wrapKey } = await SeresCrypto.deriveAccountKeys(password, salt, iterations);
            const keys = await SeresCrypto.createKeyBundle(wrapKey);
            const res = await postJson("/api/password_reset/confirm", {
                token,
                auth_hash: authHash,
                kdf_salt: salt,
                kdf_iterations: iterations,
                keys,
            });
            if (!res.ok)
                throw new Error(res.status === 404 ? t("reset.invalid") : res.data.message || t("common.requestFailed"));
            const user = res.data.user;
            // The old backup codes belonged to the old keys: hand out new ones right away.
            try {
                const created = await SeresCrypto.createRecoveryCodes(user.enc_private, wrapKey, {
                    pubEcdh: user.pub_ecdh,
                    pubSign: user.pub_sign,
                });
                const saved = await postJson("/api/recovery/codes", { old_auth_hash: authHash, codes: created.stored });
                if (saved.ok)
                    await new Promise((resolve) => SeresCodes.show(created.codes, user.username, resolve));
            }
            catch {
                /* codes can still be created later in the settings */
            }
            await finishLogin(user, wrapKey, { recovered: "mail" }, false, authHash);
        }
        catch (error) {
            warning.textContent = error instanceof Error ? error.message : t("common.unreachable");
            busy = false;
            el("reset-submit").disabled = false;
        }
    }
    function selectRecoverTab(tab) {
        document.querySelectorAll(".recover-tab").forEach((b) => b.classList.toggle("active", b.dataset.tab === tab));
        document.querySelectorAll(".recover-pane").forEach((p) => p.classList.toggle("modal-hidden", p.dataset.pane !== tab));
        el("recover-warning").textContent = "";
    }
    /**
     * Sets a new password with a backup code. The code unlocks the private keys
     * in the browser, they are encrypted again with the new password, so all
     * chats stay readable.
     */
    async function recoverWithCode() {
        if (busy)
            return;
        const warning = el("recover-warning");
        const nameomail = el("recover-name").value.trim();
        const parsed = SeresCrypto.normalizeCode(el("recover-code").value);
        const password = el("recover-new").value;
        if (!nameomail) {
            warning.textContent = t("login.missingFields");
            return;
        }
        if (!parsed) {
            warning.textContent = t("recover.invalidCode");
            return;
        }
        if (password.length < 8) {
            warning.textContent = t("login.passwordTooShort");
            return;
        }
        if (password !== el("recover-new2").value) {
            warning.textContent = t("recover.mismatch");
            return;
        }
        busy = true;
        el("recover-submit").disabled = true;
        warning.textContent = t("recover.working");
        try {
            const pre = await postJson("/api/recovery/prelogin", { nameomail, slot: parsed.slot });
            if (!pre.ok)
                throw new Error(pre.data.message || t("recover.failed"));
            const codeKeys = await SeresCrypto.deriveCodeKeys(parsed.code, pre.data.kdf_salt);
            const check = { nameomail, slot: parsed.slot, auth_hash: codeKeys.authHash };
            const unlocked = await postJson("/api/recovery/unlock", check);
            if (!unlocked.ok)
                throw new Error(unlocked.status === 429 ? unlocked.data.message : t("recover.failed"));
            const salt = SeresCrypto.newSalt();
            const iterations = SeresCrypto.DEFAULT_ITERATIONS;
            const newKeys = await SeresCrypto.deriveAccountKeys(password, salt, iterations);
            let encPrivate;
            try {
                encPrivate = await SeresCrypto.rewrapPrivateKeys(unlocked.data.enc_private, codeKeys.wrapKey, newKeys.wrapKey, { pubEcdh: unlocked.data.pub_ecdh, pubSign: unlocked.data.pub_sign });
            }
            catch {
                throw new Error(t("recover.failed"));
            }
            const reset = await postJson("/api/recovery/reset", {
                ...check,
                new_auth_hash: newKeys.authHash,
                kdf_salt: salt,
                kdf_iterations: iterations,
                enc_private: encPrivate,
            });
            if (!reset.ok)
                throw new Error(reset.status === 429 ? reset.data.message : t("recover.failed"));
            await finishLogin(reset.data.user, newKeys.wrapKey, { recovered: "code" }, false, newKeys.authHash);
        }
        catch (error) {
            warning.textContent = error instanceof Error ? error.message : t("common.unreachable");
            busy = false;
            el("recover-submit").disabled = false;
        }
    }
    function showMode(next) {
        mode = next;
        const isRegister = next === "register";
        const loginButton = el("login");
        const mainButton = el("register_redirect");
        el("landr").textContent = t(isRegister ? "login.registerTitle" : "login.title");
        el("username").style.display = isRegister ? "block" : "none";
        el("tos-container").style.display = isRegister ? "flex" : "none";
        loginButton.style.display = isRegister ? "none" : "block";
        el("forgot-link").style.display = isRegister ? "none" : "block";
        mainButton.className = isRegister ? "action-button" : "";
        mainButton.disabled = isRegister && !el("tos-checkbox").checked;
        el("email").placeholder = t(isRegister ? "login.email" : "login.usernameOrEmail");
        el("password").placeholder = t(isRegister ? "login.passwordNew" : "login.password");
        const switchLink = el("ahaa");
        switchLink.textContent = "";
        if (isRegister) {
            const link = document.createElement("a");
            link.textContent = t("login.haveAccount");
            link.href = "#";
            link.addEventListener("click", (event) => {
                event.preventDefault();
                showMode("login");
            });
            switchLink.appendChild(link);
        }
        setWarning("");
    }
    function applyLoginTheme() {
        const isBright = SeresI18n.getPreference("theme") === "bright";
        document.body.classList.toggle("bright-body", isBright);
        document.querySelector(".login")?.classList.toggle("bright-login", isBright);
        document.querySelector(".landr")?.classList.toggle("bright-landr", isBright);
        document.querySelector(".login-f")?.classList.toggle("bright-login-f", isBright);
        document.querySelector("#ahaa")?.classList.toggle("bright-ahaa", isBright);
        document
            .querySelector(".tos-container")
            ?.classList.toggle("bright-tos-container", isBright);
    }
    function toggleLoginTheme() {
        const newTheme = SeresI18n.getPreference("theme") === "bright" ? "dark" : "bright";
        SeresI18n.setPreference("theme", newTheme);
        applyLoginTheme();
    }
    document.addEventListener("DOMContentLoaded", () => {
        SeresI18n.apply();
        showMode("login");
        el("login").addEventListener("click", login);
        el("register_redirect").addEventListener("click", () => {
            if (mode === "register")
                register();
            else
                showMode("register");
        });
        el("tos-checkbox").addEventListener("change", () => {
            el("register_redirect").disabled =
                busy || !el("tos-checkbox").checked;
        });
        el("tos-link").addEventListener("click", (event) => {
            event.preventDefault();
            el("tos-modal").style.display = "flex";
        });
        el("tos-close").addEventListener("click", () => {
            el("tos-modal").style.display = "none";
        });
        el("tos-modal").addEventListener("click", (event) => {
            if (event.target === el("tos-modal"))
                el("tos-modal").style.display = "none";
        });
        el("forgot-link").addEventListener("click", (event) => {
            event.preventDefault();
            showPanel("recover");
        });
        el("link-device-link").addEventListener("click", (event) => {
            event.preventDefault();
            startLinking().catch(() => (el("link-warning").textContent = t("common.requestFailed")));
        });
        // A phone with a camera scans the QR code its main device shows instead.
        if (typeof SeresQRScan !== "undefined" && SeresQRScan.available())
            el("offer-scan-link").classList.remove("modal-hidden");
        el("offer-scan-link").addEventListener("click", (event) => {
            event.preventDefault();
            // Until a code is read the login form is still shown, so errors go there.
            scanOffer().catch(() => {
                if (el("link-panel").classList.contains("modal-hidden"))
                    setWarning(t("common.requestFailed"));
                else
                    el("link-warning").textContent = t("common.requestFailed");
            });
        });
        el("link-back").addEventListener("click", (event) => {
            event.preventDefault();
            showPanel("login");
        });
        // Main device lost while linking: reset with a backup code instead, which
        // makes this device the new main device.
        el("link-lost").addEventListener("click", (event) => {
            event.preventDefault();
            showPanel("recover");
        });
        el("link-copy").addEventListener("click", () => {
            navigator.clipboard
                ?.writeText(el("link-url").value)
                .then(() => (el("link-warning").textContent = t("link.copied")))
                .catch(() => el("link-url").select());
        });
        el("approval-link").addEventListener("click", (event) => {
            event.preventDefault();
            waitingToLinking();
        });
        el("approval-cancel").addEventListener("click", (event) => {
            event.preventDefault();
            cancelWaiting();
        });
        // Main device lost: a reset with a backup code logs out every device, so
        // this one becomes the main device.
        el("approval-lost").addEventListener("click", (event) => {
            event.preventDefault();
            waitingForMain = false;
            fetch("/api/logout", { method: "POST", credentials: "include" }).catch(() => { });
            showPanel("recover");
        });
        el("recover-back").addEventListener("click", (event) => {
            event.preventDefault();
            showPanel("login");
        });
        document.querySelectorAll(".recover-tab").forEach((tab) => {
            tab.addEventListener("click", () => selectRecoverTab(tab.dataset.tab));
        });
        el("recover-submit").addEventListener("click", recoverWithCode);
        el("twofa-passkey").addEventListener("click", usePasskey);
        el("twofa-totp-submit").addEventListener("click", () => sendSecondFactor({ method: "totp", code: el("twofa-login-code").value.replace(/\s/g, "") }));
        el("twofa-login-code").addEventListener("keydown", (event) => {
            if (event.key === "Enter")
                el("twofa-totp-submit").click();
        });
        el("twofa-backup-link").addEventListener("click", (event) => {
            event.preventDefault();
            el("twofa-backup-box").classList.remove("modal-hidden");
            el("twofa-backup-code").focus();
        });
        el("twofa-backup-submit").addEventListener("click", useBackupCode);
        el("reset-mail-submit").addEventListener("click", requestResetMail);
        el("verify-submit").addEventListener("click", submitEmailCode);
        el("verify-code").addEventListener("keydown", (event) => {
            if (event.key === "Enter")
                submitEmailCode();
        });
        el("verify-resend").addEventListener("click", (event) => {
            event.preventDefault();
            resendEmailCode();
        });
        el("verify-back").addEventListener("click", (event) => {
            event.preventDefault();
            pending = null;
            showPanel("login");
        });
        el("recover-new2").addEventListener("keydown", (event) => {
            if (event.key === "Enter")
                recoverWithCode();
        });
        el("password").addEventListener("keydown", (event) => {
            if (event.key === "Enter") {
                if (mode === "register")
                    register();
                else
                    login();
            }
        });
        el("setup-submit").addEventListener("click", () => confirmSetup());
        el("setup-new2").addEventListener("keydown", (event) => {
            if (event.key === "Enter")
                confirmSetup();
        });
        el("setup-back").addEventListener("click", (event) => {
            event.preventDefault();
            setup = null;
            showPanel("login");
        });
        const params = new URLSearchParams(window.location.search);
        const reason = params.get("reason");
        const resetToken = params.get("reset");
        if (resetToken) {
            // Keep the token out of the address bar (and browser history) from now on.
            window.history.replaceState({}, document.title, window.location.pathname);
            el("reset-submit").addEventListener("click", () => confirmReset(resetToken));
            openResetLink(resetToken);
        }
        if (params.get("invite"))
            setWarning(t("invite.loginHint"));
        if (params.get("join"))
            setWarning(t("groupInvite.loginHint"));
        if (params.get("link"))
            setWarning(t("link.openOnMain"));
        // Opened from the main device's QR code with the phone camera (#offer=…&k=…, older ?offer=…).
        const openOffer = (parsed) => {
            if (!parsed)
                return;
            // The offer is used once: keep it and its secret key out of the address bar and history.
            window.history.replaceState({}, document.title, window.location.pathname);
            if (!parsed.offerKey || !SeresCrypto.isValidLinkParam(parsed.offerKey)) {
                setWarning(t("link.missingKey"));
                return;
            }
            claimOffer(parsed.offer, parsed.offerKey).catch(() => (el("link-warning").textContent = t("common.requestFailed")));
        };
        openOffer(readOfferParams(window.location.hash, window.location.search));
        // Login page already open in this tab: the link only changes the #fragment.
        window.addEventListener("hashchange", () => openOffer(readOfferParams(window.location.hash, "")));
        if (reason === "keys") {
            setWarning(t("login.reloginKeys"));
        }
        if (params.get("deleted") === "1") {
            window.history.replaceState({}, document.title, window.location.pathname);
            setWarning(t("account.deleted"));
        }
        const toggleBtn = document.createElement("button");
        toggleBtn.className = "theme-toggle-floating";
        toggleBtn.type = "button";
        toggleBtn.dataset.i18n = "common.themeToggle";
        toggleBtn.textContent = t("common.themeToggle");
        toggleBtn.addEventListener("click", toggleLoginTheme);
        // Switching the language re-renders the texts that depend on the mode.
        const languageSelect = SeresI18n.languageSelect(() => showMode(mode));
        const controls = document.createElement("div");
        controls.className = "floating-controls";
        controls.append(languageSelect, toggleBtn);
        document.body.appendChild(controls);
        applyLoginTheme();
    });
})();
