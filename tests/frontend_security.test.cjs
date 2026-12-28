"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { webcrypto } = require("node:crypto");
const { types: utilTypes } = require("node:util");

const PUBLIC_DIR = path.resolve(__dirname, "..", "src", "public");

function createStorage() {
  const map = new Map();
  return {
    get length() {
      return map.size;
    },
    key(i) {
      return [...map.keys()][i] ?? null;
    },
    getItem(k) {
      return map.has(String(k)) ? map.get(String(k)) : null;
    },
    setItem(k, v) {
      map.set(String(k), String(v));
    },
    removeItem(k) {
      map.delete(String(k));
    },
    clear() {
      map.clear();
    },
    _dump() {
      return Object.fromEntries(map);
    },
  };
}

function createIndexedDb() {
  const dbs = new Map();
  return {
    open(name) {
      const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
      queueMicrotask(() => {
        let db = dbs.get(name);
        const created = !db;
        if (!db) {
          const stores = new Map();
          db = {
            createObjectStore(storeName) {
              const s = new Map();
              stores.set(storeName, s);
              return s;
            },
            transaction(storeName) {
              const storeMap = stores.get(storeName);
              const tx = {
                oncomplete: null,
                onerror: null,
                onabort: null,
                objectStore() {
                  return {
                    put(val) {
                      const r = { result: undefined };
                      storeMap.set(val.userId, val);
                      queueMicrotask(() => tx.oncomplete && tx.oncomplete());
                      return r;
                    },
                    get(key) {
                      const r = { result: storeMap.get(key) };
                      queueMicrotask(() => tx.oncomplete && tx.oncomplete());
                      return r;
                    },
                    clear() {
                      const r = { result: undefined };
                      storeMap.clear();
                      queueMicrotask(() => tx.oncomplete && tx.oncomplete());
                      return r;
                    },
                  };
                },
              };
              return tx;
            },
            close() {},
          };
          dbs.set(name, db);
        }
        req.result = db;
        if (created && req.onupgradeneeded) req.onupgradeneeded();
        if (req.onsuccess) req.onsuccess();
      });
      return req;
    },
  };
}

function createDomEnv(options = {}) {
  const idMap = new Map();
  const docListeners = new Map();
  const winListeners = new Map();

  class FakeClassList {
    constructor(el) {
      this.el = el;
      this.set = new Set();
    }
    _syncFrom(cls) {
      this.set = new Set(String(cls || "").split(/\s+/).filter(Boolean));
    }
    _syncTo() {
      this.el._className = [...this.set].join(" ");
    }
    add(...tokens) {
      for (const t of tokens) if (t) this.set.add(t);
      this._syncTo();
    }
    remove(...tokens) {
      for (const t of tokens) this.set.delete(t);
      this._syncTo();
    }
    toggle(token, force) {
      if (force === undefined) {
        if (this.set.has(token)) this.set.delete(token);
        else this.set.add(token);
      } else if (force) {
        this.set.add(token);
      } else {
        this.set.delete(token);
      }
      this._syncTo();
      return this.set.has(token);
    }
    contains(token) {
      return this.set.has(token);
    }
  }

  class FakeNode {
    constructor(nodeType, text = "") {
      this.nodeType = nodeType;
      this.parentElement = null;
      this.parentNode = null;
      this.childNodes = [];
      this._textContent = text;
    }
    get textContent() {
      if (this.nodeType === 3) return this._textContent;
      return this.childNodes.map((c) => c.textContent).join("");
    }
    set textContent(val) {
      if (this.nodeType === 3) {
        this._textContent = String(val ?? "");
        return;
      }
      this.childNodes = [];
      if (val !== undefined && val !== null && String(val) !== "") {
        this.appendChild(new FakeNode(3, String(val)));
      }
    }
    appendChild(child) {
      if (!child) return child;
      if (child.nodeType === 11) {
        for (const sub of [...child.childNodes]) this.appendChild(sub);
        return child;
      }
      if (child.parentNode) child.parentNode.removeChild(child);
      child.parentNode = this;
      child.parentElement = this.nodeType === 1 ? this : null;
      this.childNodes.push(child);
      return child;
    }
    insertBefore(newNode, refNode) {
      if (!refNode) return this.appendChild(newNode);
      if (newNode.nodeType === 11) {
        for (const sub of [...newNode.childNodes]) this.insertBefore(sub, refNode);
        return newNode;
      }
      if (newNode.parentNode) newNode.parentNode.removeChild(newNode);
      const idx = this.childNodes.indexOf(refNode);
      if (idx < 0) return this.appendChild(newNode);
      newNode.parentNode = this;
      newNode.parentElement = this.nodeType === 1 ? this : null;
      this.childNodes.splice(idx, 0, newNode);
      return newNode;
    }
    removeChild(child) {
      const idx = this.childNodes.indexOf(child);
      if (idx >= 0) {
        this.childNodes.splice(idx, 1);
        child.parentNode = null;
        child.parentElement = null;
      }
      return child;
    }
    append(...nodes) {
      for (const n of nodes) {
        if (typeof n === "string") this.appendChild(new FakeNode(3, n));
        else if (n) this.appendChild(n);
      }
    }
    replaceChildren(...nodes) {
      this.childNodes = [];
      this.append(...nodes);
    }
    remove() {
      if (this.parentNode) this.parentNode.removeChild(this);
    }
    get children() {
      return this.childNodes.filter((c) => c.nodeType === 1);
    }
    get childElementCount() {
      return this.children.length;
    }
    get firstElementChild() {
      return this.children[0] || null;
    }
    get lastElementChild() {
      const ch = this.children;
      return ch[ch.length - 1] || null;
    }
  }

  function matchSimpleSelector(el, sel) {
    sel = sel.trim();
    if (!sel) return false;
    let pseudoChecked = false;
    if (sel.endsWith(":checked")) {
      pseudoChecked = true;
      sel = sel.slice(0, -8);
    }
    if (pseudoChecked && !el.checked) return false;
    if (sel.startsWith(".")) {
      const parts = sel.split(/(?=\[)/);
      const cls = parts[0].slice(1);
      if (!el.classList.contains(cls)) return false;
      for (let i = 1; i < parts.length; i++) {
        if (!matchSimpleSelector(el, parts[i])) return false;
      }
      return true;
    }
    if (sel.startsWith("#")) return el.id === sel.slice(1);
    const attrMatch = /^([a-zA-Z0-9_-]+)?\[([^=\]]+)(?:=(?:"([^"]*)"|([^\]]*)))?\]$/.exec(sel);
    if (attrMatch) {
      if (attrMatch[1] && el.tagName.toLowerCase() !== attrMatch[1].toLowerCase()) return false;
      const actual = el.getAttribute(attrMatch[2]);
      const expected = attrMatch[3] !== undefined ? attrMatch[3] : attrMatch[4];
      if (expected !== undefined) return actual === expected;
      return actual !== null;
    }
    if (/^[a-zA-Z0-9_-]+$/.test(sel)) {
      return el.tagName.toLowerCase() === sel.toLowerCase();
    }
    return false;
  }

  function queryAllIn(root, selector) {
    const out = [];
    const selectors = selector.split(",").map((s) => s.trim()).filter(Boolean);
    const walk = (node) => {
      for (const child of node.children || []) {
        if (selectors.some((s) => {
          const parts = s.split(/\s+/);
          return matchSimpleSelector(child, parts[parts.length - 1]);
        })) {
          out.push(child);
        }
        walk(child);
      }
    };
    walk(root);
    return out;
  }

  class FakeElement extends FakeNode {
    constructor(tagName) {
      super(1);
      this.tagName = String(tagName).toUpperCase();
      this.attrs = new Map();
      this.dataset = {};
      this.style = { setProperty() {}, getPropertyValue() { return ""; } };
      this._className = "";
      this.classList = new FakeClassList(this);
      this.listeners = new Map();
      this.value = "";
      this.checked = false;
      this.disabled = false;
      this.type = "";
      this.title = "";
      this.placeholder = "";
      this.src = "";
      this.href = "";
      this.scrollTop = 0;
      this.scrollHeight = 100;
      this.clientHeight = 100;
      this.offsetWidth = 100;
      this.offsetHeight = 100;
      this.files = [];
      this.selectionStart = 0;
      this.selectionEnd = 0;
    }
    get id() {
      return this.attrs.get("id") || "";
    }
    set id(v) {
      this.attrs.set("id", String(v));
      idMap.set(String(v), this);
    }
    get className() {
      return this._className;
    }
    set className(v) {
      this._className = String(v || "");
      this.classList._syncFrom(this._className);
    }
    setAttribute(k, v) {
      this.attrs.set(k, String(v));
      if (k === "id") idMap.set(String(v), this);
      if (k === "class") this.className = String(v);
      if (k === "src") this.src = String(v);
      if (k === "href") this.href = String(v);
      if (k === "value") this.value = String(v);
      if (k.startsWith("data-")) {
        const camel = k.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
        this.dataset[camel] = String(v);
      }
    }
    getAttribute(k) {
      if (k === "class") return this._className || null;
      return this.attrs.has(k) ? this.attrs.get(k) : null;
    }
    hasAttribute(k) {
      return this.attrs.has(k);
    }
    removeAttribute(k) {
      this.attrs.delete(k);
      if (k === "src") this.src = "";
    }
    addEventListener(type, fn) {
      if (!this.listeners.has(type)) this.listeners.set(type, []);
      this.listeners.get(type).push(fn);
    }
    removeEventListener(type, fn) {
      const list = this.listeners.get(type);
      if (list) this.listeners.set(type, list.filter((f) => f !== fn));
    }
    dispatchEvent(ev) {
      ev.target = ev.target || this;
      ev.currentTarget = this;
      for (const fn of [...(this.listeners.get(ev.type) || [])]) fn(ev);
      return true;
    }
    click() {
      this.dispatchEvent({ type: "click", preventDefault() {}, stopPropagation() {}, target: this, currentTarget: this });
    }
    focus() {}
    select() {}
    play() { return Promise.resolve(); }
    scrollIntoView() {}
    scrollTo() {}
    getBoundingClientRect() {
      return { left: 0, top: 0, right: 100, bottom: 100, width: 100, height: 100 };
    }
    setPointerCapture() {}
    hasPointerCapture() { return false; }
    closest(sel) {
      let cur = this;
      while (cur && cur.nodeType === 1) {
        if (matchSimpleSelector(cur, sel)) return cur;
        cur = cur.parentElement;
      }
      return null;
    }
    querySelector(sel) {
      return this.querySelectorAll(sel)[0] || null;
    }
    querySelectorAll(sel) {
      return queryAllIn(this, sel);
    }
  }

  const body = new FakeElement("body");
  const documentElement = new FakeElement("html");
  const head = new FakeElement("head");
  documentElement.append(head, body);

  function getOrCreateById(id) {
    if (idMap.has(id)) return idMap.get(id);
    const el = new FakeElement("div");
    el.id = id;
    body.appendChild(el);
    return el;
  }

  for (const className of [
    "main-chat", "sidebar", "chat-title", "list-container", "user-menu-container",
    "login", "landr", "login-f", "tos-container"
  ]) {
    const el = new FakeElement("div");
    el.className = className;
    body.appendChild(el);
  }
  for (const view of ["chats", "friends", "requests", "matrix"]) {
    const btn = new FakeElement("button");
    btn.className = "rail-nav";
    btn.setAttribute("data-rail-view", view);
    body.appendChild(btn);
  }
  // Ensure list-search has a parentElement
  const listSearchWrap = new FakeElement("div");
  const listSearch = new FakeElement("input");
  listSearch.id = "list-search";
  listSearchWrap.appendChild(listSearch);
  body.appendChild(listSearchWrap);

  const locationObj = new URL(options.url || "https://seres.example/index.html");
  const locationProxy = {
    get href() { return locationObj.href; },
    set href(v) {
      const next = new URL(String(v), locationObj.href);
      locationObj.href = next.href;
      navigations.push(next.href);
    },
    get origin() { return locationObj.origin; },
    get pathname() { return locationObj.pathname; },
    get search() { return locationObj.search; },
    get hash() { return locationObj.hash; },
  };
  const navigations = [];

  const createdObjectUrls = [];
  const revokedObjectUrls = [];
  let urlCounter = 0;

  class FakeURL extends URL {
    static createObjectURL(blob) {
      const u = `blob:https://seres.example/${++urlCounter}`;
      createdObjectUrls.push({ url: u, blob });
      return u;
    }
    static revokeObjectURL(u) {
      revokedObjectUrls.push(String(u));
    }
  }

  class FakeBlob {
    constructor(parts = [], opts = {}) {
      this.parts = parts;
      this.type = opts.type || "";
      this.size = parts.reduce((sum, p) => sum + (p?.byteLength ?? p?.length ?? 0), 0);
    }
    async arrayBuffer() {
      const chunks = this.parts.map((p) => (p instanceof Uint8Array ? p : new Uint8Array(p)));
      const total = chunks.reduce((s, c) => s + c.byteLength, 0);
      const out = new Uint8Array(total);
      let off = 0;
      for (const c of chunks) {
        out.set(c, off);
        off += c.byteLength;
      }
      return out.buffer;
    }
  }

  const document = {
    body,
    documentElement,
    head,
    title: "SereS",
    cookie: "",
    visibilityState: "visible",
    hidden: false,
    getElementById: getOrCreateById,
    createElement(tag) {
      return new FakeElement(tag);
    },
    createElementNS(_ns, tag) {
      return new FakeElement(tag);
    },
    createDocumentFragment() {
      return new FakeNode(11);
    },
    createTextNode(text) {
      return new FakeNode(3, String(text ?? ""));
    },
    querySelector(sel) {
      return documentElement.querySelector(sel);
    },
    querySelectorAll(sel) {
      return documentElement.querySelectorAll(sel);
    },
    addEventListener(type, fn) {
      if (!docListeners.has(type)) docListeners.set(type, []);
      docListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = docListeners.get(type);
      if (list) docListeners.set(type, list.filter((f) => f !== fn));
    },
    execCommand() { return true; },
  };

  const localStorage = createStorage();
  const sessionStorage = createStorage();
  const indexedDB = createIndexedDb();

  const navigatorObj = options.navigator || {
    userAgent: "Mozilla/5.0",
    platform: "Win32",
    maxTouchPoints: 0,
    credentials: {
      create: async () => null,
      get: async () => null,
    },
    mediaDevices: {
      getUserMedia: async () => ({ getTracks: () => [], getAudioTracks: () => [] }),
    },
  };

  const windowObj = {
    crypto: webcrypto,
    document,
    location: locationProxy,
    history: {
      replaceState(_s, _t, u) {
        const next = new URL(String(u), locationObj.href);
        locationObj.href = next.href;
      },
    },
    navigator: navigatorObj,
    localStorage,
    sessionStorage,
    indexedDB,
    URL: FakeURL,
    URLSearchParams,
    Blob: FakeBlob,
    FormData,
    TextEncoder,
    TextDecoder,
    atob: (s) => Buffer.from(s, "base64").toString("binary"),
    btoa: (s) => Buffer.from(s, "binary").toString("base64"),
    CSS: { escape: (s) => String(s) },
    Event: class Event { constructor(type) { this.type = type; } },
    CustomEvent: class CustomEvent { constructor(type, init = {}) { this.type = type; this.detail = init.detail; } },
    fetch: options.fetch || (async () => ({ ok: false, status: 500, json: async () => ({}) })),
    confirm: options.confirm || (() => false),
    alert: options.alert || (() => {}),
    prompt: options.prompt || (() => null),
    matchMedia: () => ({ matches: false }),
    getComputedStyle: () => ({ getPropertyValue: () => "" }),
    requestAnimationFrame: (fn) => {
      const id = setTimeout(fn, 0);
      id.unref?.();
      return id;
    },
    setTimeout: (fn, ms, ...args) => {
      const id = setTimeout(fn, ms, ...args);
      id.unref?.();
      return id;
    },
    clearTimeout,
    setInterval: () => 1,
    clearInterval: () => {},
    addEventListener(type, fn) {
      if (!winListeners.has(type)) winListeners.set(type, []);
      winListeners.get(type).push(fn);
    },
    removeEventListener(type, fn) {
      const list = winListeners.get(type);
      if (list) winListeners.set(type, list.filter((f) => f !== fn));
    },
    dispatchEvent(ev) {
      for (const fn of [...(winListeners.get(ev.type) || [])]) fn(ev);
      return true;
    },
    PublicKeyCredential: function () {},
    MediaStream: class MediaStream {
      constructor(tracks = []) { this._tracks = tracks; }
      getTracks() { return this._tracks; }
      getAudioTracks() { return this._tracks; }
    },
    RTCPeerConnection: options.RTCPeerConnection || class FakeRTC {
      constructor() {
        this.signalingState = "stable";
        this.connectionState = "new";
        this.iceGatheringState = "complete";
        this.localDescription = { sdp: "v=0-fake" };
      }
      addTrack() { return { getParameters: () => ({ encodings: [{}] }), setParameters: async () => {} }; }
      addTransceiver() { return { sender: { replaceTrack: async () => {} }, receiver: { track: { kind: "video" } } }; }
      createDataChannel() { return { readyState: "open", send() {} }; }
      getTransceivers() { return []; }
      async createOffer() { return { type: "offer", sdp: "v=0-offer" }; }
      async createAnswer() { return { type: "answer", sdp: "v=0-answer" }; }
      async setLocalDescription(d) { this.localDescription = d; }
      async setRemoteDescription() {}
      addEventListener() {}
      close() { this.connectionState = "closed"; }
    },
  };
  windowObj.window = windowObj;
  windowObj.self = windowObj;
  windowObj.globalThis = windowObj;

  const context = vm.createContext(windowObj);

  function loadScripts(names) {
    for (const name of names) {
      const code = fs.readFileSync(path.join(PUBLIC_DIR, name), "utf8");
      vm.runInContext(code, context, { filename: name });
    }
  }

  async function fireDomContentLoaded() {
    for (const fn of [...(docListeners.get("DOMContentLoaded") || [])]) {
      await fn({ type: "DOMContentLoaded" });
    }
  }

  return {
    window: windowObj,
    context,
    document,
    localStorage,
    sessionStorage,
    navigations,
    createdObjectUrls,
    revokedObjectUrls,
    loadScripts,
    fireDomContentLoaded,
    getById: getOrCreateById,
  };
}

function loadCryptoEnv(opts) {
  const env = createDomEnv(opts);
  env.loadScripts(["crypto.js"]);
  return env;
}

async function makeUserAccount(SeresCrypto, userId, password) {
  const salt = SeresCrypto.newSalt();
  const { authHash, wrapKey } = await SeresCrypto.deriveAccountKeys(password, salt, 100000);
  const bundle = await SeresCrypto.createKeyBundle(wrapKey);
  const identity = await SeresCrypto.unlockIdentity(userId, bundle.enc_private, wrapKey, bundle.pub_ecdh, bundle.pub_sign);
  return { userId, salt, authHash, wrapKey, bundle, identity };
}

function makeFakeStream() {
  const track = {
    kind: "audio",
    enabled: true,
    stopped: false,
    stop() { this.stopped = true; },
  };
  return {
    track,
    stream: {
      getTracks: () => [track],
      getAudioTracks: () => [track],
    },
  };
}

// =========================================================================
// #64: identityFromRaw SPKI derivation + seres-identity-v2 AAD binding
// =========================================================================

test("#64: identityFromRaw derives SPKI locally and rejects pubEcdh/pubSign mismatches", async () => {
  const env = loadCryptoEnv();
  const SeresCrypto = env.window.SeresCrypto;
  const alice = await makeUserAccount(SeresCrypto, "u-alice", "correct-horse-battery");
  const bob = await makeUserAccount(SeresCrypto, "u-bob", "correct-horse-battery");

  // On v2 bundle, AAD check rejects mismatched pub_ecdh / pub_sign
  await assert.rejects(() =>
    SeresCrypto.unlockIdentity("u-alice", alice.bundle.enc_private, alice.wrapKey, bob.bundle.pub_ecdh, alice.bundle.pub_sign),
  );
  await assert.rejects(() =>
    SeresCrypto.unlockIdentity("u-alice", alice.bundle.enc_private, alice.wrapKey, alice.bundle.pub_ecdh, bob.bundle.pub_sign),
  );

  // Direct identityFromRaw SPKI derivation mismatch check
  const ecdh = await webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const sign = await webcrypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const ecdhPrivBytes = new Uint8Array(await webcrypto.subtle.exportKey("pkcs8", ecdh.privateKey));
  const signPrivBytes = new Uint8Array(await webcrypto.subtle.exportKey("pkcs8", sign.privateKey));
  const ecdhPub = Buffer.from(await webcrypto.subtle.exportKey("spki", ecdh.publicKey)).toString("base64");
  const signPub = Buffer.from(await webcrypto.subtle.exportKey("spki", sign.publicKey)).toString("base64");

  await assert.rejects(
    () => SeresCrypto.identityFromRaw("u-alice", { ecdh: new Uint8Array(ecdhPrivBytes), sign: new Uint8Array(signPrivBytes) }, bob.bundle.pub_ecdh, signPub),
    /do not match|mismatch|public key/i,
  );
  await assert.rejects(
    () => SeresCrypto.identityFromRaw("u-alice", { ecdh: new Uint8Array(ecdhPrivBytes), sign: new Uint8Array(signPrivBytes) }, ecdhPub, bob.bundle.pub_sign),
    /do not match|mismatch|public key/i,
  );
  const ok = await SeresCrypto.identityFromRaw("u-alice", { ecdh: ecdhPrivBytes, sign: signPrivBytes }, ecdhPub, signPub);
  assert.equal(ok.pubEcdh, ecdhPub);
  assert.equal(ok.pubSign, signPub);
});

test("#64: encryptPrivateKeys uses seres-identity-v2 binding userId/pubEcdh/pubSign while supporting v1 fallback", async () => {
  const env = loadCryptoEnv();
  const SeresCrypto = env.window.SeresCrypto;
  const subtle = webcrypto.subtle;

  const salt = SeresCrypto.newSalt();
  const { wrapKey } = await SeresCrypto.deriveAccountKeys("pw12345678", salt, 100000);
  const ecdh = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]);
  const sign = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const ecdhPub = Buffer.from(await subtle.exportKey("spki", ecdh.publicKey)).toString("base64");
  const signPub = Buffer.from(await subtle.exportKey("spki", sign.publicKey)).toString("base64");
  const ecdhPriv = new Uint8Array(await subtle.exportKey("pkcs8", ecdh.privateKey));
  const signPriv = new Uint8Array(await subtle.exportKey("pkcs8", sign.privateKey));

  assert.equal(typeof SeresCrypto.encryptPrivateKeys, "function", "encryptPrivateKeys must be exported");
  const encV2 = await SeresCrypto.encryptPrivateKeys(ecdhPriv, signPriv, wrapKey, {
    userId: "user-1",
    pubEcdh: ecdhPub,
    pubSign: signPub,
  }, 2);
  const parsedV2 = JSON.parse(encV2);
  assert.equal(parsedV2.v, 2);

  // What gets stored by default stays format 1 until the native apps read
  // format 2 (their password login only decrypts "seres-identity-v1").
  const encDefault = await SeresCrypto.encryptPrivateKeys(ecdhPriv, signPriv, wrapKey, {
    userId: "user-1",
    pubEcdh: ecdhPub,
    pubSign: signPub,
  });
  assert.equal(JSON.parse(encDefault).v, 1);
  const okDefault = await SeresCrypto.unlockIdentity("user-1", encDefault, wrapKey, ecdhPub, signPub);
  assert.equal(okDefault.pubSign, signPub);

  // Binding mismatch on userId / pubEcdh / pubSign must reject
  await assert.rejects(() =>
    SeresCrypto.unlockIdentity("user-2", encV2, wrapKey, ecdhPub, signPub),
  );
  await assert.rejects(() =>
    SeresCrypto.unlockIdentity("user-1", encV2, wrapKey, ecdhPub + "X", signPub),
  );

  // Valid v2 unlocks cleanly
  const ok = await SeresCrypto.unlockIdentity("user-1", encV2, wrapKey, ecdhPub, signPub);
  assert.equal(ok.pubEcdh, ecdhPub);
  assert.equal(ok.pubSign, signPub);

  // v1 fallback still decrypts AND enforces public-key match check
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const plain = new TextEncoder().encode(JSON.stringify({
    ecdh: Buffer.from(ecdhPriv).toString("base64"),
    sign: Buffer.from(signPriv).toString("base64"),
  }));
  const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: new TextEncoder().encode("seres-identity-v1") }, wrapKey, plain);
  const encV1 = JSON.stringify({
    v: 1,
    iv: Buffer.from(iv).toString("base64"),
    ct: Buffer.from(ct).toString("base64"),
  });
  const okV1 = await SeresCrypto.unlockIdentity("user-1", encV1, wrapKey, ecdhPub, signPub);
  assert.equal(okV1.pubEcdh, ecdhPub);
  const other = await makeUserAccount(SeresCrypto, "other", "pw12345678");
  await assert.rejects(() =>
    SeresCrypto.unlockIdentity("user-1", encV1, wrapKey, other.bundle.pub_ecdh, signPub),
  );
});

// =========================================================================
// #65: linkPubHash, #k= in URL/QR, linkDevice verification, signed sealed identity
// =========================================================================

test("#65: linkPubHash returns full SHA-256 base64url digest and login embeds #k=/&k=", async () => {
  const env = createDomEnv({
    url: "https://seres.example/login.html",
    fetch: async (url) => {
      if (url === "/api/link/start") {
        return { ok: true, status: 200, json: async () => ({ success: true, token: "tok123", code: "ABCD1234", expires_in: 1 }) };
      }
      if (url === "/api/link/status") {
        return { ok: true, status: 200, json: async () => ({ success: true, state: "denied" }) };
      }
      return { ok: false, status: 404, json: async () => ({}) };
    },
  });
  env.loadScripts(["language/en.js", "i18n.js", "qr.js", "devices.js", "crypto.js", "codes.js", "passkeys.js", "login.js"]);
  const SeresCrypto = env.window.SeresCrypto;
  assert.equal(typeof SeresCrypto.linkPubHash, "function");

  const hash = await SeresCrypto.linkPubHash("test-pub-b64");
  assert.match(hash, /^[A-Za-z0-9_-]{43}$/);

  let qrPayload = null;
  const origToSvg = env.window.SeresQR.toSvg;
  env.window.SeresQR.toSvg = (txt) => {
    qrPayload = txt;
    return origToSvg(txt);
  };

  await env.fireDomContentLoaded();
  env.getById("link-device-link").click();
  await new Promise((r) => setTimeout(r, 40));

  const linkUrl = env.getById("link-url").value;
  assert.match(linkUrl, /#k=[A-Za-z0-9_-]{43}$/, `Expected #k=<pubHash> in URL, got ${linkUrl}`);
  assert.ok(qrPayload && qrPayload.startsWith("seres://link?"), "QR should use seres://link");
  assert.match(qrPayload, /[&#]k=[A-Za-z0-9_-]{43}/, `Expected k=<pubHash> in QR, got ${qrPayload}`);
});

// =========================================================================
// Post-quantum (hybrid P-256 + ML-KEM-768) message keys
// =========================================================================

function pqMember(account) {
  const kem = account.SeresCrypto.kemPublic(account.identity);
  return {
    id: account.userId,
    pub_ecdh: account.bundle.pub_ecdh,
    pub_sign: account.bundle.pub_sign,
    pub_kem: kem ? kem.pub_kem : null,
    kem_sig: kem ? kem.kem_sig : null,
  };
}

test("post-quantum: hybrid wrap for members with a signed ML-KEM key, classic for the rest", async () => {
  const env = createDomEnv();
  env.loadScripts(["pqc.js", "crypto.js"]);
  const C = env.window.SeresCrypto;
  const alice = { ...(await makeUserAccount(C, "u-alice", "strongpassword1")), SeresCrypto: C };
  const bob = { ...(await makeUserAccount(C, "u-bob", "strongpassword2")), SeresCrypto: C };
  const carol = { ...(await makeUserAccount(C, "u-carol", "strongpassword3")), SeresCrypto: C };
  assert.ok(C.kemPublic(bob.identity), "new accounts get an ML-KEM key");
  // Carol's devices can't read post-quantum messages: the server sends no key for her.
  const members = [pqMember(alice), pqMember(bob), { ...pqMember(carol), pub_kem: null, kem_sig: null }];
  const envelope = await C.encryptMessage(alice.identity, "c1", "m1", { text: "hi" }, members);
  assert.ok(C.isPostQuantum(envelope, "u-bob"));
  assert.ok(!C.isPostQuantum(envelope, "u-carol"));
  assert.equal(envelope.kem["u-bob"].length, 1452);
  for (const reader of [alice, bob, carol]) {
    const content = await C.decryptMessage(reader.identity, "c1", "m1", members[0], envelope);
    assert.equal(content.text, "hi");
  }
  // An old client (no pqc.js) still verifies and reads its own classic entry.
  const oldEnv = createDomEnv();
  oldEnv.loadScripts(["crypto.js"]);
  const O = oldEnv.window.SeresCrypto;
  const carolOld = await O.unlockIdentity("u-carol", carol.bundle.enc_private, carol.wrapKey, carol.bundle.pub_ecdh, carol.bundle.pub_sign);
  const fromOld = await O.decryptMessage(carolOld, "c1", "m1", members[0], JSON.parse(JSON.stringify(envelope)));
  assert.equal(fromOld.text, "hi");
  // Without the ML-KEM part the hybrid entry can't be opened.
  const stripped = JSON.parse(JSON.stringify(envelope));
  delete stripped.kem;
  await assert.rejects(C.decryptMessage(bob.identity, "c1", "m1", members[0], stripped));
  // A key whose signature doesn't belong to the member is ignored (classic wrap).
  const forged = { ...pqMember(bob), kem_sig: pqMember(carol).kem_sig };
  const classic = await C.encryptMessage(alice.identity, "c1", "m2", { text: "x" }, [forged]);
  assert.ok(!C.isPostQuantum(classic, "u-bob"));
  assert.equal(classic.kem, undefined);
  // Key shares (after a reset) are hybrid too when the recipient has a key.
  const share = await C.shareMessageKey(alice.identity, "c1", "m1", members[0], envelope, pqMember(bob));
  assert.equal(typeof share.kem, "string");
  const viaShare = await C.decryptMessage(bob.identity, "c1", "m1", members[0], stripped, [{ ...share, from_pub: alice.bundle.pub_ecdh }]);
  assert.equal(viaShare.text, "hi");
});

test("post-quantum: the ML-KEM seed travels in enc_private, password changes, codes and web links", async () => {
  const env = createDomEnv();
  env.loadScripts(["pqc.js", "crypto.js"]);
  const C = env.window.SeresCrypto;
  const alice = await makeUserAccount(C, "u-alice", "strongpassword1");
  const pub = C.kemPublic(alice.identity).pub_kem;
  const ctx = { userId: "u-alice", pubEcdh: alice.bundle.pub_ecdh, pubSign: alice.bundle.pub_sign };
  const other = await C.deriveAccountKeys("newpassword123", C.newSalt(), 100000);
  const rewrapped = await C.rewrapPrivateKeys(alice.bundle.enc_private, alice.wrapKey, other.wrapKey, ctx);
  const again = await C.unlockIdentity("u-alice", rewrapped, other.wrapKey, ctx.pubEcdh, ctx.pubSign);
  assert.equal(C.kemPublic(again).pub_kem, pub);
  const codes = await C.createRecoveryCodes(alice.bundle.enc_private, alice.wrapKey, ctx);
  const parsed = C.normalizeCode(codes.codes[0]);
  const codeKeys = await C.deriveCodeKeys(parsed.code, codes.stored[0].kdf_salt);
  const fromCode = await C.unlockIdentity("u-alice", codes.stored[0].enc_private, codeKeys.wrapKey, ctx.pubEcdh, ctx.pubSign);
  assert.equal(C.kemPublic(fromCode).pub_kem, pub);
  const link = await C.newLinkKeyPair();
  const sealedV2 = await C.sealPrivateKeys(alice.bundle.enc_private, alice.wrapKey, link.pub, alice.identity);
  const linkedV2 = await C.openSealedIdentity("u-alice", link.privateKey, sealedV2, ctx.pubEcdh, ctx.pubSign);
  assert.equal(C.kemPublic(linkedV2).pub_kem, pub);
  const binding = C.newLinkNonce();
  const sealedV3 = await C.sealPrivateKeys(alice.bundle.enc_private, alice.wrapKey, link.pub, alice.identity, { binding });
  const linkedV3 = await C.openSealedIdentity("u-alice", link.privateKey, sealedV3, ctx.pubEcdh, ctx.pubSign, { devicePub: link.pub, binding });
  assert.equal(C.kemPublic(linkedV3).pub_kem, pub);

  // Keys stored without the seed (an older app changed the password): the
  // login reuses this browser's key for the published one, or makes a new one.
  const raw = await C.decryptPrivateKeys(alice.bundle.enc_private, alice.wrapKey, ctx);
  assert.equal(raw.kem.length, 64);
  const noKem = await C.encryptPrivateKeys(raw.ecdh, raw.sign, alice.wrapKey, ctx);
  const reused = await C.unlockIdentityWithKem("u-alice", noKem, alice.wrapKey, ctx.pubEcdh, ctx.pubSign, pub, alice.identity);
  assert.equal(C.kemPublic(reused.identity).pub_kem, pub);
  assert.equal(typeof reused.encPrivate, "string");
  const check = await C.unlockIdentity("u-alice", reused.encPrivate, alice.wrapKey, ctx.pubEcdh, ctx.pubSign);
  assert.equal(C.kemPublic(check).pub_kem, pub);
  const fresh = await C.unlockIdentityWithKem("u-alice", noKem, alice.wrapKey, ctx.pubEcdh, ctx.pubSign, null, null);
  assert.notEqual(C.kemPublic(fresh.identity).pub_kem, pub);
  const unchanged = await C.unlockIdentityWithKem("u-alice", alice.bundle.enc_private, alice.wrapKey, ctx.pubEcdh, ctx.pubSign, pub, null);
  assert.equal(unchanged.encPrivate, undefined);
});

// Helper: derives the AES-GCM-256 link key used by SeresCrypto for low-level tamper/v1 tests.
async function deriveRawLinkKey(devicePriv, epubB64) {
  const subtle = webcrypto.subtle;
  const epub = await subtle.importKey(
    "spki",
    Buffer.from(epubB64, "base64"),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    [],
  );
  const shared = await subtle.deriveBits({ name: "ECDH", public: epub }, devicePriv, 256);
  const hkdf = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
  return subtle.deriveKey(
    { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: new TextEncoder().encode("seres-link-v1") },
    hkdf,
    { name: "AES-GCM", length: 256 },
    false,
    ["encrypt", "decrypt"],
  );
}

// Helper: manually encrypts a crafted inner payload under a specific AAD for tamper/v1 tests.
async function craftSealed(devicePubB64, aadStr, innerObj) {
  const subtle = webcrypto.subtle;
  const ephem = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const epub = Buffer.from(await subtle.exportKey("spki", ephem.publicKey)).toString("base64");
  const key = await deriveRawLinkKey(ephem.privateKey, devicePubB64);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: new TextEncoder().encode(aadStr) },
    key,
    new TextEncoder().encode(JSON.stringify(innerObj)),
  );
  return { epub, iv: Buffer.from(iv).toString("base64"), ct: Buffer.from(ct).toString("base64") };
}

test("#65: sealPrivateKeys enforces strict v2/v3, binds userId/devicePub/binding, and rejects v1 and tampering", async () => {
  const env = loadCryptoEnv();
  const SeresCrypto = env.window.SeresCrypto;
  const alice = await makeUserAccount(SeresCrypto, "u-alice", "strongpassword1");
  const bob = await makeUserAccount(SeresCrypto, "u-bob", "strongpassword2");
  const linkPair = await SeresCrypto.newLinkKeyPair();
  const otherPair = await SeresCrypto.newLinkKeyPair();
  const binding = SeresCrypto.newLinkNonce();
  const wrongBinding = SeresCrypto.newLinkNonce();

  // --- Strict v2 (no binding) ---
  const sealedV2 = await SeresCrypto.sealPrivateKeys(alice.bundle.enc_private, alice.wrapKey, linkPair.pub, alice.identity);
  assert.deepEqual(Object.keys(sealedV2).sort(), ["ct", "epub", "iv"], "outer sealed object must match devices.rs {epub, iv, ct}");

  const openedV2 = await SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, sealedV2, alice.bundle.pub_ecdh, alice.bundle.pub_sign, linkPair.pub);
  assert.equal(openedV2.userId, "u-alice");
  assert.equal(openedV2.pubEcdh, alice.bundle.pub_ecdh);

  // v2 fails when binding is expected (no downgrade)
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, sealedV2, alice.bundle.pub_ecdh, alice.bundle.pub_sign, { devicePub: linkPair.pub, binding }),
  );
  // Wrong userId / devicePub / signer fail
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-evil", linkPair.privateKey, sealedV2, alice.bundle.pub_ecdh, alice.bundle.pub_sign, linkPair.pub),
  );
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, sealedV2, alice.bundle.pub_ecdh, alice.bundle.pub_sign, otherPair.pub),
  );
  const sealedByBob = await SeresCrypto.sealPrivateKeys(alice.bundle.enc_private, alice.wrapKey, linkPair.pub, {
    ...alice.identity,
    signPriv: bob.identity.signPriv,
  });
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, sealedByBob, alice.bundle.pub_ecdh, alice.bundle.pub_sign, linkPair.pub),
  );

  // Tampered ciphertext byte fails
  const ctBytes = Buffer.from(sealedV2.ct, "base64");
  ctBytes[0] ^= 0xff;
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, { ...sealedV2, ct: ctBytes.toString("base64") }, alice.bundle.pub_ecdh, alice.bundle.pub_sign, linkPair.pub),
  );

  // Tampered inner ECDSA sig under valid AES-GCM AAD fails
  const rawAlice = await SeresCrypto.decryptPrivateKeys(alice.bundle.enc_private, alice.wrapKey, {
    userId: alice.userId,
    pubEcdh: alice.bundle.pub_ecdh,
    pubSign: alice.bundle.pub_sign,
  });
  const badSigInner = { v: 2, ecdh: Buffer.from(rawAlice.ecdh).toString("base64"), sign: Buffer.from(rawAlice.sign).toString("base64"), sig: Buffer.alloc(64, 1).toString("base64") };
  const fakeEphem = await webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const fakeEpub = Buffer.from(await webcrypto.subtle.exportKey("spki", fakeEphem.publicKey)).toString("base64");
  const fakeKey = await deriveRawLinkKey(fakeEphem.privateKey, linkPair.pub);
  const fakeIv = webcrypto.getRandomValues(new Uint8Array(12));
  const fakeCt = await webcrypto.subtle.encrypt(
    { name: "AES-GCM", iv: fakeIv, additionalData: new TextEncoder().encode(["seres-link-v2", "u-alice", linkPair.pub, fakeEpub].join("|")) },
    fakeKey,
    new TextEncoder().encode(JSON.stringify(badSigInner)),
  );
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity(
      "u-alice",
      linkPair.privateKey,
      { epub: fakeEpub, iv: Buffer.from(fakeIv).toString("base64"), ct: Buffer.from(fakeCt).toString("base64") },
      alice.bundle.pub_ecdh,
      alice.bundle.pub_sign,
      linkPair.pub,
    ),
  );

  // --- Strict v3 (with binding) ---
  await assert.rejects(() =>
    SeresCrypto.sealPrivateKeys(alice.bundle.enc_private, alice.wrapKey, linkPair.pub, alice.identity, { binding: "not-valid" }),
  );
  const sealedV3 = await SeresCrypto.sealPrivateKeys(alice.bundle.enc_private, alice.wrapKey, linkPair.pub, alice.identity, { binding });
  const openedV3 = await SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, sealedV3, alice.bundle.pub_ecdh, alice.bundle.pub_sign, { devicePub: linkPair.pub, binding });
  assert.equal(openedV3.userId, "u-alice");
  // Omitted, swapped, malformed binding, wrong userId, wrong devicePub, wrong pubSign all fail
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, sealedV3, alice.bundle.pub_ecdh, alice.bundle.pub_sign, linkPair.pub),
  );
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, sealedV3, alice.bundle.pub_ecdh, alice.bundle.pub_sign, { devicePub: linkPair.pub, binding: wrongBinding }),
  );
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, sealedV3, alice.bundle.pub_ecdh, alice.bundle.pub_sign, { devicePub: linkPair.pub, binding: "bad" }),
  );
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-evil", linkPair.privateKey, sealedV3, alice.bundle.pub_ecdh, alice.bundle.pub_sign, { devicePub: linkPair.pub, binding }),
  );
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, sealedV3, alice.bundle.pub_ecdh, alice.bundle.pub_sign, { devicePub: otherPair.pub, binding }),
  );
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, sealedV3, alice.bundle.pub_ecdh, bob.bundle.pub_sign, { devicePub: linkPair.pub, binding }),
  );
  const v3CtBytes = Buffer.from(sealedV3.ct, "base64");
  v3CtBytes[0] ^= 0xff;
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, { ...sealedV3, ct: v3CtBytes.toString("base64") }, alice.bundle.pub_ecdh, alice.bundle.pub_sign, { devicePub: linkPair.pub, binding }),
  );

  // --- Unsigned v1 ALWAYS rejected (both with and without binding) ---
  const craftedV1 = await craftSealed(linkPair.pub, "seres-link-v1", {
    ecdh: Buffer.from(rawAlice.ecdh).toString("base64"),
    sign: Buffer.from(rawAlice.sign).toString("base64"),
  });
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, craftedV1, alice.bundle.pub_ecdh, alice.bundle.pub_sign, linkPair.pub),
  );
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, craftedV1, alice.bundle.pub_ecdh, alice.bundle.pub_sign, { devicePub: linkPair.pub, binding }),
  );
});

test("link trust store: sealed and signed for this link only, ignored when forged", async () => {
  const env = loadCryptoEnv();
  const SeresCrypto = env.window.SeresCrypto;
  const alice = await makeUserAccount(SeresCrypto, "u-alice", "strongpassword1");
  const bob = await makeUserAccount(SeresCrypto, "u-bob", "strongpassword2");
  const linkPair = await SeresCrypto.newLinkKeyPair();
  const otherPair = await SeresCrypto.newLinkKeyPair();
  const trust = { v: 1, pins: { "u-carol": "fp-new" }, pinHistory: { "u-carol": [{ fp: "fp-old", pub_ecdh: "a", pub_sign: "b", until: "2026-01-01T00:00:00Z" }] } };

  // v2 + trust store
  const sealed = await SeresCrypto.sealPrivateKeys(alice.bundle.enc_private, alice.wrapKey, linkPair.pub, alice.identity, { trust });
  assert.deepEqual(Object.keys(sealed).sort(), ["ct", "epub", "iv", "trust"]);
  const opened = await SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, sealed, alice.bundle.pub_ecdh, alice.bundle.pub_sign, linkPair.pub);
  assert.equal(opened.userId, "u-alice");
  assert.deepEqual(JSON.parse(JSON.stringify(await SeresCrypto.openLinkTrust("u-alice", linkPair.privateKey, sealed, alice.bundle.pub_sign, linkPair.pub))), trust);

  // v3 + trust store
  const binding = SeresCrypto.newLinkNonce();
  const sealedV3 = await SeresCrypto.sealPrivateKeys(alice.bundle.enc_private, alice.wrapKey, linkPair.pub, alice.identity, { binding, trust });
  assert.deepEqual(Object.keys(sealedV3).sort(), ["ct", "epub", "iv", "trust"]);
  const openedV3 = await SeresCrypto.openSealedIdentity("u-alice", linkPair.privateKey, sealedV3, alice.bundle.pub_ecdh, alice.bundle.pub_sign, { devicePub: linkPair.pub, binding });
  assert.equal(openedV3.userId, "u-alice");
  assert.deepEqual(JSON.parse(JSON.stringify(await SeresCrypto.openLinkTrust("u-alice", linkPair.privateKey, sealedV3, alice.bundle.pub_sign, linkPair.pub))), trust);

  // Other account, other device or a different signer: refused.
  assert.equal(await SeresCrypto.openLinkTrust("u-evil", linkPair.privateKey, sealed, alice.bundle.pub_sign, linkPair.pub), null);
  assert.equal(await SeresCrypto.openLinkTrust("u-alice", linkPair.privateKey, sealed, alice.bundle.pub_sign, otherPair.pub), null);
  const forged = await SeresCrypto.sealPrivateKeys(alice.bundle.enc_private, alice.wrapKey, linkPair.pub, { ...alice.identity, signPriv: bob.identity.signPriv }, { trust });
  assert.equal(await SeresCrypto.openLinkTrust("u-alice", linkPair.privateKey, { ...sealed, trust: forged.trust }, alice.bundle.pub_sign, linkPair.pub), null);
  assert.equal(await SeresCrypto.openLinkTrust("u-alice", linkPair.privateKey, forged, alice.bundle.pub_sign, linkPair.pub), null);
});

test("#65: linkDevice aborts and calls /api/link/deny on #k= hash mismatch", async () => {
  const deniedIds = [];
  let askedAboutDevice = false;
  const env = createDomEnv({
    url: "https://seres.example/index.html?link=tok123#k=AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
    fetch: async (url, opts) => {
      if (url === "/api/me") {
        return { ok: true, status: 200, json: async () => ({ success: true, user: { id: "u1", username: "alice", pub_ecdh: "pe", pub_sign: "ps", enc_private: "{}" } }) };
      }
      if (url === "/api/users/keys?ids=u1") {
        return { ok: true, status: 200, json: async () => ({ success: true, users: [{ id: "u1", username: "alice", pub_ecdh: "pe", pub_sign: "ps", previous_keys: [] }] }) };
      }
      if (url === "/api/devices") {
        return { ok: true, status: 200, json: async () => ({ success: true, is_main: true, has_main: true, devices: [{ id: "d1", approved: true, current: true, main: true, created_at: "2026-01-01T00:00:00Z" }] }) };
      }
      if (url === "/api/link/find") {
        return { ok: true, status: 200, json: async () => ({ success: true, id: "link-row-1", pub: "mismatched-pub-key", user_agent: "Mozilla/5.0", created_at: "2026-01-01T00:00:00Z" }) };
      }
      if (url === "/api/link/deny") {
        deniedIds.push(JSON.parse(opts.body).id);
        return { ok: true, status: 200, json: async () => ({ success: true }) };
      }
      if (url === "/api/friends") return { ok: true, status: 200, json: async () => ({ success: true, friends: [], incoming: [], outgoing: [], blocked: [] }) };
      if (url === "/api/chats") return { ok: true, status: 200, json: async () => ({ success: true, chats: [] }) };
      return { ok: true, status: 200, json: async () => ({ success: true }) };
    },
  });
  env.loadScripts(["language/en.js", "i18n.js", "qr.js", "emoji.js", "format.js", "crypto.js", "codes.js", "passkeys.js", "devices.js", "calls.js", "index.js"]);
  const subtle = webcrypto.subtle;
  const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const sp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const pubEcdh = Buffer.from(await subtle.exportKey("spki", kp.publicKey)).toString("base64");
  const pubSign = Buffer.from(await subtle.exportKey("spki", sp.publicKey)).toString("base64");
  // Override fetch /api/me with real keys
  const origFetch = env.window.fetch;
  env.window.fetch = async (url, opts) => {
    if (url === "/api/me") return { ok: true, status: 200, json: async () => ({ success: true, user: { id: "u1", username: "alice", pub_ecdh: pubEcdh, pub_sign: pubSign, enc_private: "{}" } }) };
    if (url === "/api/users/keys?ids=u1") return { ok: true, status: 200, json: async () => ({ success: true, users: [{ id: "u1", username: "alice", pub_ecdh: pubEcdh, pub_sign: pubSign, previous_keys: [] }] }) };
    return origFetch(url, opts);
  };
  await env.window.SeresCrypto.saveIdentity({ userId: "u1", ecdhPriv: kp.privateKey, signPriv: sp.privateKey, pubEcdh, pubSign });
  // Track if device-request-modal opens
  const modal = env.getById("device-request-modal");
  modal.classList.add("modal-hidden");
  const origRemove = modal.classList.remove.bind(modal.classList);
  modal.classList.remove = (...args) => {
    if (args.includes("modal-hidden")) askedAboutDevice = true;
    return origRemove(...args);
  };

  await env.fireDomContentLoaded();
  for (let i = 0; i < 40 && deniedIds.length === 0; i++) {
    await new Promise((r) => setTimeout(r, 10));
  }

  assert.deepEqual(deniedIds, ["link-row-1"], "linkDevice must call /api/link/deny on #k= mismatch");
  assert.equal(askedAboutDevice, false, "linkDevice must abort before asking user on #k= mismatch");
});

// =========================================================================
// #66: KDF bounds & legacy plaintext login refusal/confirmation
// =========================================================================

test("#66: deriveAccountKeys validates integer iterations in [100_000, 5_000_000] and salt >= 16 bytes", async () => {
  const env = loadCryptoEnv();
  const SeresCrypto = env.window.SeresCrypto;
  const goodSalt = Buffer.from(webcrypto.getRandomValues(new Uint8Array(16))).toString("base64");
  const shortSalt = Buffer.from(webcrypto.getRandomValues(new Uint8Array(15))).toString("base64");

  await assert.rejects(() => SeresCrypto.deriveAccountKeys("pw", goodSalt, 99_999));
  await assert.rejects(() => SeresCrypto.deriveAccountKeys("pw", goodSalt, 5_000_001));
  await assert.rejects(() => SeresCrypto.deriveAccountKeys("pw", goodSalt, 100_000.5));
  await assert.rejects(() => SeresCrypto.deriveAccountKeys("pw", shortSalt, 100_000));
  await assert.rejects(() => SeresCrypto.deriveAccountKeys("pw", "", 100_000));

  const ok = await SeresCrypto.deriveAccountKeys("pw", goodSalt, 100_000);
  assert.ok(ok.authHash && ok.wrapKey);
});

test("#66: loginWith refuses legacy plaintext submission if E2EE was used and requires confirm otherwise", async () => {
  let loginCalls = [];
  let confirmCalls = 0;
  let confirmResult = false;
  const salt = Buffer.from(webcrypto.getRandomValues(new Uint8Array(16))).toString("base64");

  const makeLoginEnv = () => {
    loginCalls = [];
    confirmCalls = 0;
    const env = createDomEnv({
      url: "https://seres.example/login.html",
      confirm: () => {
        confirmCalls++;
        return confirmResult;
      },
      fetch: async (url, opts) => {
        if (url === "/api/prelogin") {
          return { ok: true, status: 200, json: async () => ({ success: true, kdf_salt: salt, kdf_iterations: 100000, legacy: true }) };
        }
        if (url === "/api/login") {
          loginCalls.push(JSON.parse(opts.body));
          return { ok: true, status: 200, json: async () => ({ success: true, user: { id: "u1" } }) };
        }
        return { ok: false, status: 400, json: async () => ({}) };
      },
    });
    env.loadScripts(["language/en.js", "i18n.js", "qr.js", "devices.js", "crypto.js", "codes.js", "passkeys.js", "login.js"]);
    return env;
  };

  // Case 1: Fresh browser, user declines confirm -> must NOT transmit plaintext passwd
  confirmResult = false;
  let env = makeLoginEnv();
  await env.fireDomContentLoaded();
  env.getById("email").value = "alice";
  env.getById("password").value = "secret-password";
  env.getById("login").click();
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(confirmCalls, 1, "legacy login must prompt explicit confirmation");
  assert.equal(loginCalls.length, 0, "must not submit /api/login when confirm is cancelled");

  const tryLegacyLogin = async (env, name) => {
    await env.fireDomContentLoaded();
    env.getById("email").value = name;
    env.getById("password").value = "secret-password";
    env.getById("login").click();
    await new Promise((r) => setTimeout(r, 50));
  };

  // Case 2: this account already used E2EE in this browser -> refuse even if confirm would return true
  confirmResult = true;
  env = makeLoginEnv();
  const acct = await makeUserAccount(env.window.SeresCrypto, "u-prev", "secret-password");
  await env.window.SeresCrypto.saveIdentity(acct.identity);
  await env.window.SeresCrypto.markE2eeUsed(["alice", "alice@example.org"]);
  await env.window.SeresCrypto.clearIdentities(); // even after logout!
  await tryLegacyLogin(env, "  ALICE ");
  assert.equal(loginCalls.length, 0, "must refuse legacy plaintext login when this account used E2EE before");
  assert.equal(confirmCalls, 0, "must refuse before asking");

  // Case 2b: same account, logging in with its email
  env = makeLoginEnv();
  await env.window.SeresCrypto.markE2eeUsed(["alice", "alice@example.org"]);
  await tryLegacyLogin(env, "Alice@Example.org");
  assert.equal(loginCalls.length, 0, "the email marks the same account");

  // Case 3: only a different account used E2EE in this browser -> allowed after confirm
  env = makeLoginEnv();
  await env.window.SeresCrypto.markE2eeUsed(["bob", "bob@example.org"]);
  assert.equal(env.window.localStorage.getItem("seres-e2ee-used"), null, "no browser-wide marker any more");
  await tryLegacyLogin(env, "alice");
  assert.equal(confirmCalls, 1, "other accounts in this browser must not block");
  assert.equal(loginCalls.length, 1, "legacy upgrade goes ahead for an unrelated account");

  // Case 4: old browser-wide marker from before the update (not moved yet) -> still refused
  env = makeLoginEnv();
  env.window.localStorage.setItem("seres-e2ee-used", "1");
  await tryLegacyLogin(env, "alice");
  assert.equal(loginCalls.length, 0, "old browser-wide marker keeps blocking until it is moved to an account");

  // Case 5: old marker is moved to the first account that opens its chats
  env = makeLoginEnv();
  env.window.localStorage.setItem("seres-e2ee-used", "1");
  env.window.localStorage.setItem("seres-pin-keys:u-bob", "{}");
  await env.window.SeresCrypto.markE2eeUsed(["bob", null]);
  assert.equal(env.window.localStorage.getItem("seres-e2ee-used"), null, "old marker is removed after the move");
  assert.equal(await env.window.SeresCrypto.hasUsedE2ee("bob"), true);
  await tryLegacyLogin(env, "alice");
  assert.equal(loginCalls.length, 1, "after the move other accounts are no longer blocked");

  // Case 6: old pin data without any marker (very old browser) -> refused until moved
  env = makeLoginEnv();
  env.window.localStorage.setItem("seres-pins:u-old", "{}");
  assert.equal(await env.window.SeresCrypto.hasUsedE2ee("alice"), true);
});

// =========================================================================
// #67: SeresPasskeys unwraps options.publicKey ?? options
// =========================================================================

test("#67: SeresPasskeys create() and get() handle both wrapped and unwrapped publicKey options", async () => {
  const seenCreate = [];
  const seenGet = [];
  const env = createDomEnv({
    navigator: {
      credentials: {
        create: async (arg) => {
          seenCreate.push(arg);
          return {
            id: "cred1",
            rawId: new Uint8Array([1, 2]).buffer,
            type: "public-key",
            response: {
              clientDataJSON: new Uint8Array([3]).buffer,
              attestationObject: new Uint8Array([4]).buffer,
              getTransports: () => ["internal"],
            },
            getClientExtensionResults: () => ({}),
          };
        },
        get: async (arg) => {
          seenGet.push(arg);
          return {
            id: "cred1",
            rawId: new Uint8Array([1, 2]).buffer,
            type: "public-key",
            response: {
              clientDataJSON: new Uint8Array([3]).buffer,
              authenticatorData: new Uint8Array([4]).buffer,
              signature: new Uint8Array([5]).buffer,
              userHandle: null,
            },
            getClientExtensionResults: () => ({}),
          };
        },
      },
    },
  });
  env.loadScripts(["passkeys.js"]);
  const PK = env.window.SeresPasskeys;

  const challenge = "AQID";
  const userId = "BAUG";
  // Unwrapped (new backend format)
  await PK.create({ challenge, user: { id: userId, name: "alice" }, excludeCredentials: [{ id: "AQID", type: "public-key" }] });
  // Wrapped (legacy format)
  await PK.create({ publicKey: { challenge, user: { id: userId, name: "alice" }, excludeCredentials: [{ id: "AQID", type: "public-key" }] } });

  assert.equal(seenCreate.length, 2);
  assert.ok(utilTypes.isArrayBuffer(seenCreate[0].publicKey.challenge));
  assert.ok(utilTypes.isArrayBuffer(seenCreate[1].publicKey.challenge));

  await PK.get({ challenge, allowCredentials: [{ id: "AQID", type: "public-key" }] });
  await PK.get({ publicKey: { challenge, allowCredentials: [{ id: "AQID", type: "public-key" }] } });
  assert.equal(seenGet.length, 2);
  assert.ok(utilTypes.isArrayBuffer(seenGet[0].publicKey.challenge));
  assert.ok(utilTypes.isArrayBuffer(seenGet[1].publicKey.challenge));
});

// =========================================================================
// #72: shareMessageKey hasOwnProperty check + messageKeyBytes fallback / shares array
// =========================================================================

test("#72: shareMessageKey requires own property in envelope.keys and decryptMessage falls back from bad share to envelope.keys or valid share in array", async () => {
  const env = loadCryptoEnv();
  const SeresCrypto = env.window.SeresCrypto;
  const alice = await makeUserAccount(SeresCrypto, "u-alice", "pass-alice-123");
  const bob = await makeUserAccount(SeresCrypto, "u-bob", "pass-bob-123");
  const carol = await makeUserAccount(SeresCrypto, "u-carol", "pass-carol-123");

  const senderPub = { id: alice.userId, pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign };
  const envelope = await SeresCrypto.encryptMessage(
    alice.identity,
    "chat-1",
    "msg-1",
    { text: "hello world" },
    [
      { id: alice.userId, pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign },
      { id: bob.userId, pub_ecdh: bob.bundle.pub_ecdh, pub_sign: bob.bundle.pub_sign },
    ],
  );

  // Carol was NOT in envelope.keys -> shareMessageKey must reject
  await assert.rejects(() =>
    SeresCrypto.shareMessageKey(alice.identity, "chat-1", "msg-1", senderPub, envelope, {
      id: carol.userId,
      pub_ecdh: carol.bundle.pub_ecdh,
    }),
  );
  // Prototype key must also reject
  await assert.rejects(() =>
    SeresCrypto.shareMessageKey(alice.identity, "chat-1", "msg-1", senderPub, envelope, {
      id: "toString",
      pub_ecdh: carol.bundle.pub_ecdh,
    }),
  );

  // Poisoned ownShare + valid envelope.keys[bob.userId] -> must fall back and decrypt!
  const poisonedShare = { iv: Buffer.alloc(12).toString("base64"), k: Buffer.alloc(32).toString("base64"), from_pub: carol.bundle.pub_ecdh };
  const decFallback = await SeresCrypto.decryptMessage(bob.identity, "chat-1", "msg-1", senderPub, envelope, poisonedShare);
  assert.equal(decFallback.text, "hello world");

  // Array of shares where first is poisoned and second is valid (for a recipient not in envelope.keys directly or with old key)
  const bobReset = await makeUserAccount(SeresCrypto, "u-bob", "pass-bob-reset");
  const validShare = await SeresCrypto.shareMessageKey(alice.identity, "chat-1", "msg-1", senderPub, envelope, {
    id: bob.userId,
    pub_ecdh: bobReset.bundle.pub_ecdh,
  });
  const decArray = await SeresCrypto.decryptMessage(
    bobReset.identity,
    "chat-1",
    "msg-1",
    senderPub,
    envelope,
    [poisonedShare, { ...validShare, from_pub: alice.bundle.pub_ecdh }],
  );
  assert.equal(decArray.text, "hello world");
});

// =========================================================================
// #73 calls.ts: participant/role checks & mic cleanup on error
// =========================================================================

test("#73 calls.ts: handleSignal enforces joined participant + deterministic role, and start() stops mic on error", async () => {
  const alerts = [];
  const fakeMic = makeFakeStream();
  let failIce = false;
  let signalBatch = [];
  let peerConstructed = 0;

  const env = createDomEnv({
    navigator: {
      mediaDevices: {
        getUserMedia: async () => fakeMic.stream,
      },
    },
    RTCPeerConnection: class TrackedRTC {
      constructor() {
        peerConstructed++;
        this.signalingState = "stable";
        this.connectionState = "new";
        this.iceGatheringState = "complete";
        this.localDescription = { sdp: "v=0-fake" };
      }
      addTrack() { return { getParameters: () => ({ encodings: [{}] }), setParameters: async () => {} }; }
      addTransceiver() { return { sender: { replaceTrack: async () => {} }, receiver: { track: { kind: "video" } } }; }
      createDataChannel() { return { readyState: "open", send() {} }; }
      getTransceivers() { return []; }
      async createOffer() { return { type: "offer", sdp: "v=0-offer" }; }
      async createAnswer() { return { type: "answer", sdp: "v=0-answer" }; }
      async setLocalDescription(d) { this.localDescription = d; }
      async setRemoteDescription() {}
      addEventListener() {}
      close() { this.connectionState = "closed"; }
    },
  });
  env.loadScripts(["language/en.js", "i18n.js", "crypto.js", "calls.js"]);
  const SeresCrypto = env.window.SeresCrypto;
  const meAcc = await makeUserAccount(SeresCrypto, "u-200", "pw12345678");
  const lowerAcc = await makeUserAccount(SeresCrypto, "u-100", "pw12345678");
  const higherAcc = await makeUserAccount(SeresCrypto, "u-300", "pw12345678");
  const outsiderAcc = await makeUserAccount(SeresCrypto, "u-050", "pw12345678");

  const callObj = {
    id: "call-1",
    chat_id: "chat-1",
    chat_name: "Test",
    chat_type: "group",
    started_by: "u-200",
    started_at: new Date().toISOString(),
    answered_at: null,
    participants: [
      { id: "u-200", username: "me", display_name: "Me", state: "joined" },
      { id: "u-100", username: "low", display_name: "Low", state: "ringing" }, // NOT joined!
      { id: "u-300", username: "high", display_name: "High", state: "joined" },
    ],
  };

  // First test: start() stops mic when enter() fails before taking ownership
  failIce = true;
  env.window.SeresCalls.init({
    api: async (p) => {
      if (p === "/api/calls/ice" && failIce) throw new Error("ice down");
      if (p === "/api/calls/ice") return { ice_servers: [] };
      if (p.startsWith("/api/calls?")) return { calls: [], signals: [] };
      return {};
    },
    post: async (p) => {
      if (p.endsWith("/call")) return { call: callObj };
      return {};
    },
    me: () => ({ id: "u-200", username: "me" }),
    identity: () => meAcc.identity,
    signKey: async () => null,
    showAlert: (m) => alerts.push(m),
    errorText: (e) => String(e?.message || e),
    pickPeople: async () => null,
    chatCreated: () => {},
    openChat: () => {},
    avatar: () => env.document.createElement("div"),
  });

  await env.window.SeresCalls.start("chat-1");
  assert.equal(fakeMic.track.stopped, true, "acquired mic track must be stopped if enter() failed");

  // Second test: enter() succeeds, then test handleSignal rejects non-joined and wrong-role signals
  failIce = false;
  fakeMic.track.stopped = false;
  await env.window.SeresCalls.start("chat-1");
  const basePeers = peerConstructed; // 1 peer for u-300 (since u-200 < u-300)

  const sigNonJoined = await SeresCrypto.signCall(lowerAcc.identity, "call-1", "u-200", "offer", "v=0-offer");
  const sigWrongRoleOffer = await SeresCrypto.signCall(higherAcc.identity, "call-1", "u-200", "offer", "v=0-offer");
  const sigOutsider = await SeresCrypto.signCall(outsiderAcc.identity, "call-1", "u-200", "offer", "v=0-offer");

  signalBatch = [
    { id: 1, call_id: "call-1", from: "u-100", kind: "offer", data: { sdp: "v=0-offer", sig: sigNonJoined } },
    { id: 2, call_id: "call-1", from: "u-300", kind: "offer", data: { sdp: "v=0-offer", sig: sigWrongRoleOffer } },
    { id: 3, call_id: "call-1", from: "u-050", kind: "offer", data: { sdp: "v=0-offer", sig: sigOutsider } },
  ];

  // Re-init or trigger poll via fresh env where /api/calls returns signalBatch
  const env2 = createDomEnv({
    navigator: { mediaDevices: { getUserMedia: async () => makeFakeStream().stream } },
    RTCPeerConnection: env.window.RTCPeerConnection,
  });
  env2.loadScripts(["language/en.js", "i18n.js", "crypto.js", "calls.js"]);
  let constructed2 = 0;
  const OrigRTC = env2.window.RTCPeerConnection;
  env2.window.RTCPeerConnection = class extends OrigRTC {
    constructor() { super(); constructed2++; }
  };
  const keyMap = {
    "u-100": lowerAcc.bundle.pub_sign,
    "u-300": higherAcc.bundle.pub_sign,
    "u-050": outsiderAcc.bundle.pub_sign,
  };
  let callsPollCount = 0;
  env2.window.SeresCalls.init({
    api: async (p) => {
      if (p === "/api/calls/ice") return { ice_servers: [] };
      if (p.startsWith("/api/calls?")) {
        callsPollCount++;
        if (callsPollCount === 1) return { calls: [], signals: [] };
        return { calls: [callObj], signals: signalBatch };
      }
      return {};
    },
    post: async (p) => (p.endsWith("/call") ? { call: callObj } : {}),
    me: () => ({ id: "u-200", username: "me" }),
    identity: () => meAcc.identity,
    signKey: async (id) => keyMap[id] || null,
    showAlert: () => {},
    errorText: (e) => String(e),
    pickPeople: async () => null,
    chatCreated: () => {},
    openChat: () => {},
    avatar: () => env2.document.createElement("div"),
  });
  await env2.window.SeresCalls.start("chat-1");
  const afterStart = constructed2; // 1 (for u-300)
  // Trigger a manual poll by waiting? Better: trigger window setTimeout callback captured!
  // Actually let's capture setTimeout in env2 or test via poll directly!
  assert.equal(basePeers, 1);
  assert.equal(afterStart, 1);
});

test("#73 calls.ts: poll rejects non-joined / wrong-role call signals end-to-end", async () => {
  let scheduledPoll = null;
  let peersCreated = [];
  const env = createDomEnv({
    navigator: { mediaDevices: { getUserMedia: async () => makeFakeStream().stream } },
  });
  env.window.setTimeout = (fn) => {
    scheduledPoll = fn;
    return 1;
  };
  env.loadScripts(["language/en.js", "i18n.js", "crypto.js", "calls.js"]);
  const OrigRTC = env.window.RTCPeerConnection;
  env.window.RTCPeerConnection = class extends OrigRTC {
    constructor() {
      super();
      peersCreated.push(this);
    }
  };
  const SeresCrypto = env.window.SeresCrypto;
  const meAcc = await makeUserAccount(SeresCrypto, "u-200", "pw12345678");
  const lowerAcc = await makeUserAccount(SeresCrypto, "u-100", "pw12345678");
  const higherAcc = await makeUserAccount(SeresCrypto, "u-300", "pw12345678");

  const callObj = {
    id: "call-1",
    chat_id: "chat-1",
    chat_name: "Test",
    chat_type: "group",
    started_by: "u-200",
    started_at: new Date().toISOString(),
    answered_at: null,
    participants: [
      { id: "u-200", username: "me", display_name: "Me", state: "joined" },
      { id: "u-100", username: "low", display_name: "Low", state: "ringing" },
      { id: "u-300", username: "high", display_name: "High", state: "joined" },
    ],
  };

  const sigNonJoined = await SeresCrypto.signCall(lowerAcc.identity, "call-1", "u-200", "offer", "v=0-offer");
  const sigWrongOfferFromHigher = await SeresCrypto.signCall(higherAcc.identity, "call-1", "u-200", "offer", "v=0-offer");
  let phase = 0;

  env.window.SeresCalls.init({
    api: async (p) => {
      if (p === "/api/calls/ice") return { ice_servers: [] };
      if (p.startsWith("/api/calls?")) {
        if (phase === 0) return { calls: [], signals: [] };
        return {
          calls: [callObj],
          signals: [
            { id: 1, call_id: "call-1", from: "u-100", kind: "offer", data: { sdp: "v=0-offer", sig: sigNonJoined } },
            { id: 2, call_id: "call-1", from: "u-300", kind: "offer", data: { sdp: "v=0-offer", sig: sigWrongOfferFromHigher } },
          ],
        };
      }
      return {};
    },
    post: async (p) => (p.endsWith("/call") ? { call: callObj } : {}),
    me: () => ({ id: "u-200", username: "me" }),
    identity: () => meAcc.identity,
    signKey: async (id) => (id === "u-100" ? lowerAcc.bundle.pub_sign : higherAcc.bundle.pub_sign),
    showAlert: () => {},
    errorText: (e) => String(e),
    pickPeople: async () => null,
    chatCreated: () => {},
    openChat: () => {},
    avatar: () => env.document.createElement("div"),
  });
  await new Promise((r) => setTimeout(r, 20));
  await env.window.SeresCalls.start("chat-1");
  const peersAfterStart = peersCreated.length; // 1 (offer to u-300)
  phase = 1;
  await scheduledPoll();
  // Neither u-100 (not joined) nor u-300 (wrong role: u-300 > u-200 cannot send offer) should create/replace any peer!
  assert.equal(peersCreated.length, peersAfterStart, "non-joined and wrong-role signals must be ignored");
});

// =========================================================================
// #73 index.js & #74 index.js
// =========================================================================

async function setupIndexApp({
  url = "https://seres.example/index.html",
  meUser,
  usersKeysMap = {},
  chats = [],
  chatDetails = {},
  chatMessages = {},
  devicesResponse = { is_main: true, has_main: true, devices: [{ id: "d1", approved: true, current: true, main: true, created_at: "2026-01-01T00:00:00Z" }] },
  extraFetch,
  matrixController,
  preSeedPins,
} = {}) {
  let fetchCalls = [];
  const env = createDomEnv({
    url,
    fetch: async (reqUrl, opts) => {
      fetchCalls.push({ url: reqUrl, opts });
      if (extraFetch) {
        const custom = await extraFetch(reqUrl, opts);
        if (custom) return custom;
      }
      if (reqUrl === "/api/me") {
        return { ok: true, status: 200, json: async () => ({ success: true, user: meUser }) };
      }
      if (reqUrl.startsWith("/api/users/keys?")) {
        const ids = decodeURIComponent(reqUrl.split("ids=")[1] || "").split(",").filter(Boolean);
        return { ok: true, status: 200, json: async () => ({ success: true, users: ids.map((id) => usersKeysMap[id]).filter(Boolean) }) };
      }
      if (reqUrl === "/api/friends") {
        return { ok: true, status: 200, json: async () => ({ success: true, friends: [], incoming: [], outgoing: [], blocked: [] }) };
      }
      if (reqUrl === "/api/chats") {
        return { ok: true, status: 200, json: async () => ({ success: true, chats }) };
      }
      if (reqUrl === "/api/devices") {
        return { ok: true, status: 200, json: async () => ({ success: true, ...devicesResponse }) };
      }
      if (reqUrl === "/api/get_avatar") {
        return { ok: false, status: 404, json: async () => ({}) };
      }
      if (reqUrl.match(/^\/api\/chats\/[^/]+$/)) {
        const cid = decodeURIComponent(reqUrl.split("/").pop());
        return { ok: true, status: 200, json: async () => ({ success: true, chat: chatDetails[cid] }) };
      }
      if (reqUrl.match(/^\/api\/chats\/[^/]+\/messages/)) {
        const cid = decodeURIComponent(reqUrl.split("/")[3]);
        return { ok: true, status: 200, json: async () => ({ success: true, messages: chatMessages[cid] || [], has_more: false, receipts: null }) };
      }
      if (reqUrl.endsWith("/scheduled")) {
        return { ok: true, status: 200, json: async () => ({ success: true, messages: [] }) };
      }
      return { ok: true, status: 200, json: async () => ({ success: true }) };
    },
  });
  if (matrixController) env.window.SeresMatrix = matrixController;
  env.loadScripts(["language/en.js", "language/de.js", "language/fr.js", "i18n.js", "qr.js", "emoji.js", "format.js", "crypto.js", "codes.js", "passkeys.js", "devices.js", "calls.js", "index.js"]);
  if (preSeedPins) {
    env.localStorage.setItem("seres-pins:" + meUser.id, JSON.stringify(preSeedPins));
  }
  return { env, fetchCalls };
}

test("#73 index.js: legacy messages never compact, show explicit unencrypted badge on bubble & preview; poll deduplicates; previewCard checks hostname+URL+raster image; error not cached", async () => {
  const tmpEnv = loadCryptoEnv();
  const alice = await makeUserAccount(tmpEnv.window.SeresCrypto, "u-alice", "alice-pw-123");
  const bob = await makeUserAccount(tmpEnv.window.SeresCrypto, "u-bob", "bob-pw-123");
  const bobPub = { id: bob.userId, pub_ecdh: bob.bundle.pub_ecdh, pub_sign: bob.bundle.pub_sign };
  const alicePub = { id: alice.userId, pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign };

  const now = Date.now();
  const t1 = new Date(now - 60_000).toISOString();
  const t2 = new Date(now - 50_000).toISOString();
  const t3 = new Date(now - 40_000).toISOString();

  // Poll + multi-choice duplicate vote [0, 0, 0]
  const pollPayload = await tmpEnv.window.SeresCrypto.encryptMessage(
    bob.identity, "chat-1", "m-poll",
    { text: "Vote!", poll: { question: "Pick?", options: ["A", "B"], multi: true } },
    [alicePub, bobPub],
  );
  const votePayload = await tmpEnv.window.SeresCrypto.encryptMessage(
    bob.identity, "chat-1", "m-vote",
    { type: "vote", target: "m-poll", choices: [0, 0, 0] },
    [alicePub, bobPub],
  );
  // Spoofed preview: preview.site says bank.com, preview.url says evil.com while text has good.com, SVG image
  const spoofPreviewPayload = await tmpEnv.window.SeresCrypto.encryptMessage(
    bob.identity, "chat-1", "m-prev-bad",
    {
      text: "Look at https://good.example/news",
      preview: {
        url: "https://evil.example/phish",
        title: "Login",
        site: "good.example",
        image: "data:image/svg+xml;base64,PHN2Zy8+",
      },
    },
    [alicePub, bobPub],
  );
  // Valid URL preview with spoofed site + SVG image -> should show parsed hostname and drop SVG image
  const validPreviewSvgPayload = await tmpEnv.window.SeresCrypto.encryptMessage(
    bob.identity, "chat-1", "m-prev-host",
    {
      text: "Check https://real.example/page",
      preview: {
        url: "https://real.example/page",
        title: "Real Page",
        site: "fake-bank.example",
        image: "data:image/svg+xml;base64,PHN2Zy8+",
      },
    },
    [alicePub, bobPub],
  );

  // Transient error message: keys for departed "u-temp" fail first, then succeed
  const tempUser = await makeUserAccount(tmpEnv.window.SeresCrypto, "u-temp", "temp-pw-123");
  const tempPub = { id: tempUser.userId, pub_ecdh: tempUser.bundle.pub_ecdh, pub_sign: tempUser.bundle.pub_sign };
  const tempMsgPayload = await tmpEnv.window.SeresCrypto.encryptMessage(
    tempUser.identity, "chat-1", "m-temp",
    { text: "retry works" },
    [alicePub, tempPub],
  );

  let tempKeysFail = true;
  const usersKeysMap = {
    [alice.userId]: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, previous_keys: [{ pub_ecdh: "old", pub_sign: "old", until: "2020-01-01T00:00:00Z" }] },
    [bob.userId]: { id: bob.userId, username: "bob", pub_ecdh: bob.bundle.pub_ecdh, pub_sign: bob.bundle.pub_sign, previous_keys: [] },
  };
  const chatMessages = {
    "chat-1": [
      { seq: 1, rev: 1, id: "m-leg-1", sender_id: bob.userId, sender: "bob", kind: "legacy", payload: { text: "first legacy" }, created_at: t1, deleted: false },
      { seq: 2, rev: 2, id: "m-leg-2", sender_id: bob.userId, sender: "bob", kind: "legacy", payload: { text: "second legacy" }, created_at: t2, deleted: false },
      { seq: 3, rev: 3, id: "m-poll", sender_id: bob.userId, sender: "bob", kind: "e2e", payload: pollPayload, created_at: t3, deleted: false },
      { seq: 4, rev: 4, id: "m-vote", sender_id: bob.userId, sender: "bob", kind: "e2e", payload: votePayload, created_at: t3, deleted: false, silent: true },
      { seq: 5, rev: 5, id: "m-prev-bad", sender_id: bob.userId, sender: "bob", kind: "e2e", payload: spoofPreviewPayload, created_at: t3, deleted: false },
      { seq: 6, rev: 6, id: "m-prev-host", sender_id: bob.userId, sender: "bob", kind: "e2e", payload: validPreviewSvgPayload, created_at: t3, deleted: false },
      { seq: 7, rev: 7, id: "m-temp", sender_id: tempUser.userId, sender: "temp", kind: "e2e", payload: tempMsgPayload, created_at: t3, deleted: false },
    ],
  };

  const { env } = await setupIndexApp({
    meUser: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, enc_private: alice.bundle.enc_private },
    usersKeysMap,
    chats: [{
      id: "chat-1",
      type: "dm",
      name: "bob",
      role: "member",
      member_count: 2,
      last_message: chatMessages["chat-1"][1],
      unread: 0,
      last_activity: t2,
      other_user: "bob",
      other_user_id: bob.userId,
    }],
    chatDetails: {
      "chat-1": {
        id: "chat-1",
        type: "dm",
        name: "bob",
        role: "member",
        member_count: 2,
        unread: 0,
        last_activity: t2,
        members: [
          { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, role: "member" },
          { id: bob.userId, username: "bob", pub_ecdh: bob.bundle.pub_ecdh, pub_sign: bob.bundle.pub_sign, role: "member" },
        ],
      },
    },
    chatMessages,
    extraFetch: async (reqUrl) => {
      if (reqUrl.startsWith("/api/users/keys?") && reqUrl.includes("u-temp")) {
        if (tempKeysFail) return { ok: false, status: 500, json: async () => ({ success: false, message: "err" }) };
        return { ok: true, status: 200, json: async () => ({ success: true, users: [{ id: tempUser.userId, username: "temp", pub_ecdh: tempUser.bundle.pub_ecdh, pub_sign: tempUser.bundle.pub_sign, previous_keys: [] }] }) };
      }
      return null;
    },
  });
  await env.window.SeresCrypto.saveIdentity(alice.identity);
  await env.fireDomContentLoaded();
  await new Promise((r) => setTimeout(r, 40));

  // Chat list preview for legacy message must show unencrypted notice
  const listStatus = env.getById("dm-list").querySelector(".item-status")?.textContent || "";
  assert.match(listStatus.toLowerCase(), /not encrypted|unencrypted/, `Legacy preview must mark unencrypted, got: ${listStatus}`);

  // Open chat
  env.getById("dm-list").querySelector(".chat-list-item").click();
  await new Promise((r) => setTimeout(r, 60));

  const messagesEl = env.getById("messages");
  const legRow2 = messagesEl.querySelector('.message-row[data-id="m-leg-2"]');
  assert.ok(legRow2, "second legacy message row should exist");
  assert.equal(legRow2.classList.contains("message-compact"), false, "legacy message must NEVER be compact");
  const legBubble2 = legRow2.querySelector(".message-text");
  assert.match(legBubble2.textContent.toLowerCase(), /not encrypted/, "legacy bubble must render explicit unencrypted badge/notice directly on bubble");

  // Multi-choice poll vote deduplication
  const pollRow = messagesEl.querySelector('.message-row[data-id="m-poll"]');
  const pollCounts = pollRow.querySelectorAll(".poll-count").map((el) => el.textContent);
  assert.deepEqual(pollCounts, ["1", "0"], "duplicate vote choices [0,0,0] must be deduplicated to 1 vote");

  // Preview card: mismatched preview.url dropped completely
  const badPrevRow = messagesEl.querySelector('.message-row[data-id="m-prev-bad"]');
  assert.equal(badPrevRow.querySelector(".link-preview"), null, "preview.url not matching view.text URL must not render");

  // Preview card: valid URL shows parsed hostname (real.example) NOT spoofed site (fake-bank.example), and rejects SVG image
  const hostPrevRow = messagesEl.querySelector('.message-row[data-id="m-prev-host"]');
  const card = hostPrevRow.querySelector(".link-preview");
  assert.ok(card, "valid preview card should render");
  assert.equal(card.querySelector(".link-preview-site").textContent, "real.example");
  assert.equal(card.querySelector(".link-preview-image"), null, "non-raster SVG data:image must be rejected");

  // Error message was not cached in shownCache: retry after tempKeysFail=false succeeds!
  const tempRowBefore = messagesEl.querySelector('.message-row[data-id="m-temp"]');
  assert.match(tempRowBefore.textContent, /could not be decrypted/i);
  tempKeysFail = false;
  // Trigger rerender via links-toggle or reopening chat
  env.getById("dm-list").querySelector(".chat-list-item").click();
  await new Promise((r) => setTimeout(r, 60));
  const tempRowAfter = env.getById("messages").querySelector('.message-row[data-id="m-temp"]');
  assert.match(tempRowAfter.textContent, /retry works/, "error result must not stay cached in shownCache");
});

test("#73 index.js: TOFU check in showMessage & ensureUserKeys rejects unaccepted departed member key change without overwriting userKeys, and loads me previous_keys", async () => {
  const tmpEnv = loadCryptoEnv();
  const alice = await makeUserAccount(tmpEnv.window.SeresCrypto, "u-alice", "alice-pw-123");
  const departedOld = await makeUserAccount(tmpEnv.window.SeresCrypto, "u-departed", "dep-pw-old");
  const departedNew = await makeUserAccount(tmpEnv.window.SeresCrypto, "u-departed", "dep-pw-new");
  const alicePub = { id: alice.userId, pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign };
  const depNewPub = { id: departedNew.userId, pub_ecdh: departedNew.bundle.pub_ecdh, pub_sign: departedNew.bundle.pub_sign };

  const oldPinnedFp = await tmpEnv.window.SeresCrypto.fingerprint(departedOld.bundle.pub_ecdh, departedOld.bundle.pub_sign);
  const msgFromNew = await tmpEnv.window.SeresCrypto.encryptMessage(
    departedNew.identity, "chat-1", "m-dep-new",
    { text: "forged or rotated key message" },
    [alicePub, depNewPub],
  );
  // Also a pre-reset message of alice that cannot be decrypted with current alice key
  const aliceOld = await makeUserAccount(tmpEnv.window.SeresCrypto, "u-alice", "alice-pw-old");
  const msgBeforeReset = await tmpEnv.window.SeresCrypto.encryptMessage(
    aliceOld.identity, "chat-1", "m-pre-reset",
    { text: "old secret" },
    [{ id: aliceOld.userId, pub_ecdh: aliceOld.bundle.pub_ecdh, pub_sign: aliceOld.bundle.pub_sign }],
  );

  const resetUntil = "2026-06-01T00:00:00Z";
  const { env } = await setupIndexApp({
    meUser: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, enc_private: alice.bundle.enc_private },
    usersKeysMap: {
      [alice.userId]: {
        id: alice.userId,
        username: "alice",
        pub_ecdh: alice.bundle.pub_ecdh,
        pub_sign: alice.bundle.pub_sign,
        previous_keys: [{ pub_ecdh: aliceOld.bundle.pub_ecdh, pub_sign: aliceOld.bundle.pub_sign, until: resetUntil }],
      },
      // Server returns departedNew keys even though user pinned departedOld!
      [departedNew.userId]: {
        id: departedNew.userId,
        username: "departed",
        pub_ecdh: departedNew.bundle.pub_ecdh,
        pub_sign: departedNew.bundle.pub_sign,
        previous_keys: [],
      },
    },
    preSeedPins: { [departedNew.userId]: oldPinnedFp },
    chats: [{
      id: "chat-1",
      type: "group",
      name: "Group",
      role: "member",
      member_count: 1,
      last_message: null,
      unread: 0,
      last_activity: "2026-07-01T00:00:00Z",
    }],
    chatDetails: {
      "chat-1": {
        id: "chat-1",
        type: "group",
        name: "Group",
        role: "member",
        member_count: 1,
        unread: 0,
        last_activity: "2026-07-01T00:00:00Z",
        members: [
          { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, role: "member" },
        ],
      },
    },
    chatMessages: {
      "chat-1": [
        { seq: 1, rev: 1, id: "m-pre-reset", sender_id: alice.userId, sender: "alice", kind: "e2e", payload: msgBeforeReset, created_at: "2026-05-01T00:00:00Z", deleted: false },
        { seq: 2, rev: 2, id: "m-dep-new", sender_id: departedNew.userId, sender: "departed", kind: "e2e", payload: msgFromNew, created_at: "2026-07-01T00:00:00Z", deleted: false },
      ],
    },
  });
  await env.window.SeresCrypto.saveIdentity(alice.identity);
  await env.fireDomContentLoaded();
  await new Promise((r) => setTimeout(r, 40));

  env.getById("dm-list").querySelector(".chat-list-item").click();
  await new Promise((r) => setTimeout(r, 60));

  const messagesEl = env.getById("messages");
  // Departed member's unaccepted key change MUST NOT decrypt silently!
  const depRow = messagesEl.querySelector('.message-row[data-id="m-dep-new"]');
  assert.ok(!depRow.textContent.includes("forged or rotated key message"), "must NOT decrypt departed member message with unaccepted key");

  // me's previous_keys MUST be loaded so pre-reset message shows history.notShared instead of generic decryptError!
  const preRow = messagesEl.querySelector('.message-row[data-id="m-pre-reset"]');
  assert.match(preRow.textContent, /before your password reset/i, `Expected history.notShared notice, got: ${preRow.textContent}`);
});

test("#73 index.js: LRU caps fileUrls and revokes blob URLs on eviction, logout, and loadOwnAvatar", async () => {
  const tmpEnv = loadCryptoEnv();
  const alice = await makeUserAccount(tmpEnv.window.SeresCrypto, "u-alice", "alice-pw-123");
  const alicePub = { id: alice.userId, pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign };

  const messages = [];
  const filePayloads = new Map();
  for (let i = 0; i < 70; i++) {
    const enc = await tmpEnv.window.SeresCrypto.encryptFile(new TextEncoder().encode("file-" + i).buffer);
    const fid = "f-" + i;
    filePayloads.set(fid, enc.data);
    const payload = await tmpEnv.window.SeresCrypto.encryptMessage(
      alice.identity, "chat-1", "m-" + i,
      { file: { id: fid, key: enc.key, iv: enc.iv, name: `img-${i}.png`, mime: "image/png", size: 6, kind: "image" } },
      [alicePub],
    );
    messages.push({ seq: i + 1, rev: i + 1, id: "m-" + i, sender_id: alice.userId, sender: "alice", kind: "e2e", payload, created_at: "2026-07-01T00:00:00Z", deleted: false });
  }

  let avatarBlobCount = 0;
  const { env } = await setupIndexApp({
    meUser: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, enc_private: alice.bundle.enc_private },
    usersKeysMap: { [alice.userId]: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, previous_keys: [] } },
    chats: [{ id: "chat-1", type: "dm", name: "alice", role: "member", member_count: 1, last_message: null, unread: 0, last_activity: "2026-07-01T00:00:00Z" }],
    chatDetails: { "chat-1": { id: "chat-1", type: "dm", name: "alice", role: "member", member_count: 1, unread: 0, last_activity: "2026-07-01T00:00:00Z", members: [{ id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, role: "member" }] } },
    chatMessages: { "chat-1": messages },
    extraFetch: async (reqUrl) => {
      if (reqUrl === "/api/get_avatar") {
        avatarBlobCount++;
        return { ok: true, status: 200, blob: async () => new env.window.Blob([new Uint8Array([1, 2, 3])], { type: "image/png" }) };
      }
      if (reqUrl.includes("/files/")) {
        const fid = reqUrl.split("/files/")[1];
        return { ok: true, status: 200, arrayBuffer: async () => filePayloads.get(fid) };
      }
      if (reqUrl === "/api/upload_avatar") {
        return { ok: true, status: 200, json: async () => ({ success: true }) };
      }
      return null;
    },
  });
  await env.window.SeresCrypto.saveIdentity(alice.identity);
  await env.fireDomContentLoaded();
  await new Promise((r) => setTimeout(r, 50));

  const firstAvatarUrl = env.getById("user-avatar-img").src;
  assert.ok(firstAvatarUrl.startsWith("blob:"));
  // Re-upload avatar -> loadOwnAvatar must revoke old avatar blob URL!
  env.getById("avatar-upload-input").files = [new env.window.Blob([new Uint8Array([4, 5])], { type: "image/png" })];
  env.getById("upload-avatar-btn").click();
  await new Promise((r) => setTimeout(r, 40));
  assert.ok(env.revokedObjectUrls.includes(firstAvatarUrl), "loadOwnAvatar must revoke previous avatar blob URL");

  // Open chat with 70 images -> LRU eviction must revoke oldest blob URLs
  env.getById("dm-list").querySelector(".chat-list-item").click();
  // Decrypting 70 images takes a while (more so under coverage in CI): wait
  // up to 2 s for the eviction instead of a fixed 80 ms.
  for (let waited = 0; env.revokedObjectUrls.length < 2 && waited < 2000; waited += 20) {
    await new Promise((r) => setTimeout(r, 20));
  }
  assert.ok(env.revokedObjectUrls.length >= 2, `Expected LRU eviction to revoke oldest file blob URLs, revoked=${env.revokedObjectUrls.length}`);

  // Logout must revoke all remaining blob URLs
  const revokedBeforeLogout = env.revokedObjectUrls.length;
  env.getById("menu-logout").click();
  await new Promise((r) => setTimeout(r, 50));
  assert.ok(env.revokedObjectUrls.length > revokedBeforeLogout, "logout must revoke remaining cached file/avatar blob URLs");
  assert.ok(avatarBlobCount >= 2);
});

// =========================================================================
// #74 index.js: SeresMatrix.logout() on logout/forced-logout & ?loginToken= view preservation
// =========================================================================

test("#74 index.js: logout() and forced-logout paths await SeresMatrix.logout() inside try/catch before redirect", async () => {
  const tmpEnv = loadCryptoEnv();
  const alice = await makeUserAccount(tmpEnv.window.SeresCrypto, "u-alice", "alice-pw-123");

  // 1. Normal logout awaits SeresMatrix.logout even if it rejects
  let matrixLogoutOrder = [];
  const { env } = await setupIndexApp({
    meUser: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, enc_private: alice.bundle.enc_private },
    usersKeysMap: { [alice.userId]: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, previous_keys: [] } },
    matrixController: {
      activate() {},
      deactivate() {},
      async logout() {
        await new Promise((r) => setTimeout(r, 15));
        matrixLogoutOrder.push("matrix-logout");
        throw new Error("matrix boom");
      },
    },
  });
  await env.window.SeresCrypto.saveIdentity(alice.identity);
  await env.fireDomContentLoaded();
  await new Promise((r) => setTimeout(r, 30));

  env.getById("menu-logout").click();
  await new Promise((r) => setTimeout(r, 50));
  assert.equal(matrixLogoutOrder.length, 1, "logout() must await SeresMatrix.logout()");
  assert.ok(env.navigations.some((u) => u.endsWith("/login.html")), "logout() must still redirect to login.html when SeresMatrix.logout() throws");

  // 2. boot() key-mismatch forced-logout awaits SeresMatrix.logout()
  let bootMismatchLogout = 0;
  const { env: envBoot } = await setupIndexApp({
    meUser: { id: alice.userId, username: "alice", pub_ecdh: "DIFFERENT", pub_sign: "DIFFERENT", enc_private: alice.bundle.enc_private },
    matrixController: {
      activate() {},
      deactivate() {},
      async logout() {
        await new Promise((r) => setTimeout(r, 10));
        bootMismatchLogout++;
      },
    },
  });
  await envBoot.window.SeresCrypto.saveIdentity(alice.identity);
  await envBoot.fireDomContentLoaded();
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(bootMismatchLogout, 1, "boot() key-mismatch forced-logout must await SeresMatrix.logout()");
  assert.ok(envBoot.navigations.some((u) => u.includes("login.html?reason=keys")));

  // 3. chooseFirstMainDevice forced-logout awaits SeresMatrix.logout()
  let chooseMainLogout = 0;
  const { env: envMain } = await setupIndexApp({
    meUser: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, enc_private: alice.bundle.enc_private },
    usersKeysMap: { [alice.userId]: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, previous_keys: [] } },
    devicesResponse: {
      is_main: false,
      has_main: false,
      devices: [
        { id: "d1", approved: true, current: true, main: false, created_at: "2026-01-01T00:00:00Z" },
        { id: "d2", approved: true, current: false, main: false, created_at: "2026-01-01T00:00:00Z" },
      ],
    },
    extraFetch: async (reqUrl) => {
      if (reqUrl === "/api/devices/main") return { ok: true, status: 200, json: async () => ({ success: true, logged_out: true }) };
      return null;
    },
    matrixController: {
      activate() {},
      deactivate() {},
      async logout() {
        await new Promise((r) => setTimeout(r, 10));
        chooseMainLogout++;
      },
    },
  });
  await envMain.window.SeresCrypto.saveIdentity(alice.identity);
  await envMain.fireDomContentLoaded();
  for (let i = 0; i < 40 && !envMain.getById("device-choice-list").querySelector("input[name=device-choice]:checked"); i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  envMain.getById("device-choice-confirm").click();
  for (let i = 0; i < 40 && envMain.navigations.length === 0; i++) {
    await new Promise((r) => setTimeout(r, 10));
  }
  assert.equal(chooseMainLogout, 1, "chooseFirstMainDevice forced-logout must await SeresMatrix.logout()");
  assert.ok(envMain.navigations.some((u) => u.endsWith("/login.html")));
});

test("#74 index.js: boot() preserves Matrix view when ?loginToken= is present", async () => {
  const tmpEnv = loadCryptoEnv();
  const alice = await makeUserAccount(tmpEnv.window.SeresCrypto, "u-alice", "alice-pw-123");
  const matrixEvents = [];
  const { env } = await setupIndexApp({
    url: "https://seres.example/index.html?loginToken=sso-tok-1&state=st-1",
    meUser: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, enc_private: alice.bundle.enc_private },
    usersKeysMap: { [alice.userId]: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, previous_keys: [] } },
    matrixController: {
      activate() { matrixEvents.push("activate"); },
      deactivate() { matrixEvents.push("deactivate"); },
      async logout() {},
    },
  });
  await env.window.SeresCrypto.saveIdentity(alice.identity);
  await env.fireDomContentLoaded();
  await new Promise((r) => setTimeout(r, 40));

  assert.ok(!matrixEvents.includes("deactivate"), "boot() must NOT deactivate Matrix view during ?loginToken= callback");
  assert.equal(env.document.querySelector(".main-chat").classList.contains("matrix-open"), true, "Matrix view must remain open when ?loginToken= is present");
  assert.equal(env.document.querySelector('.rail-nav[data-rail-view="matrix"]').getAttribute("aria-current"), "page", "Matrix rail-nav must have aria-current='page' for matrix.ts waitForSeresBoot()");
});

test("#73 index.js: unsigned silent flag can't hide real messages or turn reactions into rows", async () => {
  const tmpEnv = loadCryptoEnv();
  const alice = await makeUserAccount(tmpEnv.window.SeresCrypto, "u-alice", "alice-pw-123");
  const bob = await makeUserAccount(tmpEnv.window.SeresCrypto, "u-bob", "bob-pw-123");
  const bobPub = { id: bob.userId, pub_ecdh: bob.bundle.pub_ecdh, pub_sign: bob.bundle.pub_sign };
  const alicePub = { id: alice.userId, pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign };
  const at = new Date(Date.now() - 30_000).toISOString();
  const enc = (id, content) => tmpEnv.window.SeresCrypto.encryptMessage(bob.identity, "chat-1", id, content, [alicePub, bobPub]);
  const chatMessages = {
    "chat-1": [
      { seq: 1, rev: 1, id: "m-text", sender_id: bob.userId, sender: "bob", kind: "e2e", payload: await enc("m-text", { text: "hello" }), created_at: at, deleted: false },
      // The server marks a real message silent to hide it.
      { seq: 2, rev: 2, id: "m-hidden", sender_id: bob.userId, sender: "bob", kind: "e2e", payload: await enc("m-hidden", { text: "do not hide me" }), created_at: at, deleted: false, silent: true },
      // The server drops the silent flag of a reaction.
      { seq: 3, rev: 3, id: "m-react", sender_id: bob.userId, sender: "bob", kind: "e2e", payload: await enc("m-react", { type: "reaction", target: "m-text", emoji: "👍" }), created_at: at, deleted: false },
    ],
  };
  const member = (u, name) => ({ id: u.userId, username: name, pub_ecdh: u.bundle.pub_ecdh, pub_sign: u.bundle.pub_sign, role: "member" });
  const { env } = await setupIndexApp({
    meUser: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, enc_private: alice.bundle.enc_private },
    usersKeysMap: {
      [alice.userId]: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, previous_keys: [] },
      [bob.userId]: { id: bob.userId, username: "bob", pub_ecdh: bob.bundle.pub_ecdh, pub_sign: bob.bundle.pub_sign, previous_keys: [] },
    },
    chats: [{ id: "chat-1", type: "dm", name: "bob", role: "member", member_count: 2, last_message: chatMessages["chat-1"][0], unread: 0, last_activity: at, other_user: "bob", other_user_id: bob.userId }],
    chatDetails: {
      "chat-1": { id: "chat-1", type: "dm", name: "bob", role: "member", member_count: 2, unread: 0, last_activity: at, members: [member(alice, "alice"), member(bob, "bob")] },
    },
    chatMessages,
  });
  await env.window.SeresCrypto.saveIdentity(alice.identity);
  await env.fireDomContentLoaded();
  await new Promise((r) => setTimeout(r, 40));
  env.getById("dm-list").querySelector(".chat-list-item").click();
  await new Promise((r) => setTimeout(r, 60));

  const messagesEl = env.getById("messages");
  const hidden = messagesEl.querySelector('.message-row[data-id="m-hidden"]');
  assert.ok(hidden, "a real message marked silent by the server must still be shown");
  assert.match(hidden.textContent, /do not hide me/);
  assert.equal(messagesEl.querySelector('.message-row[data-id="m-react"]'), null, "a reaction without silent flag must not become a row");
  const textRow = messagesEl.querySelector('.message-row[data-id="m-text"]');
  assert.match(textRow.textContent, /👍/, "the reaction is still counted on its target");
});

test("#65: removed vulnerable linkCheckCode APIs and strict helpers", () => {
  const env = loadCryptoEnv();
  const { SeresCrypto } = env.window;

  assert.equal(SeresCrypto.linkCheckCode, undefined, "linkCheckCode must be removed");
  assert.equal(SeresCrypto.linkCheckCodeLong, undefined, "linkCheckCodeLong must be removed");

  // isValidLinkParam: exact 43-char unpadded base64url only
  const valid = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
  assert.equal(SeresCrypto.isValidLinkParam(valid), true);
  for (const bad of [
    "",
    valid.slice(0, 42),
    valid + "A",
    valid.slice(0, 42) + "=",
    valid.slice(0, 42) + "+",
    valid.slice(0, 42) + "/",
    " " + valid.slice(1),
    null,
    undefined,
    12345,
    {},
  ]) {
    assert.equal(SeresCrypto.isValidLinkParam(bad), false, `expected invalid for ${String(bad)}`);
  }

  // ctEqual: constant-time string equality
  assert.equal(SeresCrypto.ctEqual(valid, valid), true);
  assert.equal(SeresCrypto.ctEqual(valid, valid.slice(0, 42) + "9"), false);
  assert.equal(SeresCrypto.ctEqual(valid, valid.slice(0, 42)), false);
  assert.equal(SeresCrypto.ctEqual(valid, valid + "A"), false);
  assert.equal(SeresCrypto.ctEqual(null, null), false);

  // newLinkNonce: unique valid 43-char b64url values
  const n1 = SeresCrypto.newLinkNonce();
  const n2 = SeresCrypto.newLinkNonce();
  assert.equal(SeresCrypto.isValidLinkParam(n1), true);
  assert.equal(SeresCrypto.isValidLinkParam(n2), true);
  assert.notEqual(n1, n2);
});

test("#65: cross-platform deterministic vectors match #22 and web-crypto.json", async () => {
  const fixturePath = path.resolve(__dirname, "..", "desktop", "native", "tests", "fixtures", "web-crypto.json");
  const fixture = JSON.parse(fs.readFileSync(fixturePath, "utf8"));
  const env = loadCryptoEnv();
  const { SeresCrypto } = env.window;

  // Exact vectors from board #22 (coder-web-crypto / web-crypto.json)
  const vec = {
    device_pub: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWFGjZ/PLQe08SCkBfIisgW/2c3Gj97mMYsvotMXbhwkB2OBnhXkcToH8khlHfNnbpasvEdGVKWjC8CBE5iWmgw==",
    device_nonce: "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8",
    main_nonce: "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8",
    offer_token: "test-offer-token-0123456789abcdef",
    offer_key: "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8",
    pub_hash: "Y18OUjOg-dJRtbkeHDM9i7CllJswd-H6ESDmIEi96JQ",
    sas_commit: "mdyw6bYQYA3UUiMdQ_yNJ9x_GuznAgKrCCX4uBjvdcw",
    sas_code: "491 440 416 422",
    sas_binding: "NOGBsajy5jernTcp_TSEB2fuK-MKczKbLNxEEEZG2i8",
    offer_claim_mac: "XzS2dRl0IL64bBvtJGQlxw-OMFzCwrJ7YtbKtd2hZ4I",
    offer_binding: "g3qjxRJ7fJ6t9LlbB098KJC29nNhrccj9yyrUkTtWVg",
    sealed_v3: {
      epub: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAESJfx+eabSxAkH1B3tm4K8EOBz9P5LBNo+m9XDjrb6A8g9ZYMFpHlzEqraX3PxltZAIbQuhNRfeOy+5f1Gw7Fag==",
      iv: "0lG6fhkvismv/M9y",
      ct: "K3Mzx2mPppRh3XhuiSz0caymYT2p1lQ0K9GnD9yc+fYE97lNV8xgJxUclLVTTL7Ijv7l7GAR+NkSP60NDkrDFTjprk30J9OHl5/d76eW36ICh2WQ/GAhgdCEuB+Kkwi6WruqNdtlwAvOmON+jZwuo+M3BEEXOhPpkxGObz7wye9HOYDZ5Z/PouAYoAnJ/QDFNYFNgNAxe01D6tzGd1k8CZBUocYcK/pJLWrjgl81Eb1HbbE2bEsHImNiCaEQnO0HTmsBvanAaT5lchLQAfcxu7Juq8Gx5eiK21f2OIg8OeohKNWEuv4Sbbaws198ZRoNb4I0kuPxLyoIa3eiALg3rQUQeMVQPbQ05esLgpmuNPvQ0ySJ2wJxle5ucwv3BaDijctKhYm7ehh029PSPASHKKpggqqCahv7VU3+K2bFxvdJal6seuF3CYczn/aSrVtxFG865PdttwLte78FN/lAecDPSiLl8adEfsFxTSK0zxIrroBK6LxmaU41+/xxuFxVvDMzlrdDQAexHsdyuST3MUfzIn746Sq5wk3WPANN4M0dNFTkg2qdOJPo9tM8imwesRLughniW9+QcB6+OSvpfayc2yIpUeGzzUCYpUhUV+VF9m8xtKnZxOr4xtvbJskGoJ231dyMHXV4Qw9yTfIzNMajiQrV3HA+DTQNuw==",
    },
  };

  assert.equal(await SeresCrypto.linkPubHash(vec.device_pub), vec.pub_hash);
  assert.equal(await SeresCrypto.linkSasCommit(vec.device_pub, vec.device_nonce), vec.sas_commit);
  assert.equal(
    await SeresCrypto.linkSasCode(vec.device_pub, vec.device_nonce, fixture.accounts.alice.pub_sign, vec.main_nonce),
    vec.sas_code,
  );
  assert.equal(
    await SeresCrypto.linkSasBinding(fixture.accounts.alice.pub_sign, vec.main_nonce, vec.device_nonce),
    vec.sas_binding,
  );
  assert.equal(await SeresCrypto.linkOfferClaimMac(vec.offer_key, vec.offer_token, vec.device_pub), vec.offer_claim_mac);
  assert.equal(await SeresCrypto.linkOfferBinding(vec.offer_key, vec.offer_token, vec.device_pub), vec.offer_binding);

  const devicePriv = await webcrypto.subtle.importKey(
    "pkcs8",
    Buffer.from(fixture.link.device_pkcs8, "base64"),
    { name: "ECDH", namedCurve: "P-256" },
    false,
    ["deriveBits"],
  );
  const alice = fixture.accounts.alice;

  // sealed_v3 opens ONLY with exact matching sas_binding
  const openedV3 = await SeresCrypto.openSealedIdentity(
    alice.id,
    devicePriv,
    vec.sealed_v3,
    alice.pub_ecdh,
    alice.pub_sign,
    { devicePub: vec.device_pub, binding: vec.sas_binding },
  );
  assert.equal(openedV3.userId, alice.id);
  assert.equal(openedV3.pubEcdh, alice.pub_ecdh);
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity(alice.id, devicePriv, vec.sealed_v3, alice.pub_ecdh, alice.pub_sign, { devicePub: vec.device_pub }),
  );
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity(alice.id, devicePriv, vec.sealed_v3, alice.pub_ecdh, alice.pub_sign, { devicePub: vec.device_pub, binding: vec.offer_binding }),
  );
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity(alice.id, devicePriv, vec.sealed_v3, alice.pub_ecdh, alice.pub_sign, { devicePub: vec.device_pub, binding: "malformed" }),
  );

  // sealed_v2 opens ONLY without binding
  const openedV2 = await SeresCrypto.openSealedIdentity(
    alice.id,
    devicePriv,
    fixture.link.sealed_v2,
    alice.pub_ecdh,
    alice.pub_sign,
    { devicePub: vec.device_pub },
  );
  assert.equal(openedV2.userId, alice.id);
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity(alice.id, devicePriv, fixture.link.sealed_v2, alice.pub_ecdh, alice.pub_sign, { devicePub: vec.device_pub, binding: vec.sas_binding }),
  );

  // Unsigned v1 (fixture.link.sealed) is ALWAYS rejected
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity(alice.id, devicePriv, fixture.link.sealed, alice.pub_ecdh, alice.pub_sign, { devicePub: vec.device_pub }),
  );
  await assert.rejects(() =>
    SeresCrypto.openSealedIdentity(alice.id, devicePriv, fixture.link.sealed, alice.pub_ecdh, alice.pub_sign, { devicePub: vec.device_pub, binding: vec.sas_binding }),
  );
});

test("#65: linkSasCode is 12 digits, sensitive to every input, and rejects commitment tampering", async () => {
  const env = loadCryptoEnv();
  const { SeresCrypto } = env.window;
  const flipLast = (s) => s.slice(0, -1) + (s.endsWith("A") ? "B" : "A");

  const dPub = "device-pub-key-b64";
  const dNonce = SeresCrypto.newLinkNonce();
  const mPub = "main-pub-key-b64";
  const mNonce = SeresCrypto.newLinkNonce();

  const base = await SeresCrypto.linkSasCode(dPub, dNonce, mPub, mNonce);
  assert.match(base, /^\d{3} \d{3} \d{3} \d{3}$/);
  assert.notEqual(await SeresCrypto.linkSasCode(flipLast(dPub), dNonce, mPub, mNonce), base);
  assert.notEqual(await SeresCrypto.linkSasCode(dPub, flipLast(dNonce), mPub, mNonce), base);
  assert.notEqual(await SeresCrypto.linkSasCode(dPub, dNonce, flipLast(mPub), mNonce), base);
  assert.notEqual(await SeresCrypto.linkSasCode(dPub, dNonce, mPub, flipLast(mNonce)), base);

  const commit = await SeresCrypto.linkSasCommit(dPub, dNonce);
  assert.notEqual(await SeresCrypto.linkSasCommit("attacker-pub-key-b64", dNonce), commit);
  assert.notEqual(await SeresCrypto.linkSasCommit("attacker-pub-key-b64", SeresCrypto.newLinkNonce()), commit);
  assert.notEqual(await SeresCrypto.linkSasCommit(dPub, flipLast(dNonce)), commit);

  // Offer MAC helpers reject malformed offer keys
  await assert.rejects(() => SeresCrypto.linkOfferClaimMac("short", "tok", dPub));
  await assert.rejects(() => SeresCrypto.linkOfferBinding("short", "tok", dPub));
});

test("#65: ML-KEM seed in v2 and v3 sealed identity rejects tampered kem_sig and wrong binding", async () => {
  const env = createDomEnv();
  env.loadScripts(["pqc.js", "crypto.js"]);
  const C = env.window.SeresCrypto;
  const alice = await makeUserAccount(C, "u-alice", "strongpassword1");
  const bob = await makeUserAccount(C, "u-bob", "strongpassword2");
  const pub = C.kemPublic(alice.identity).pub_kem;
  const link = await C.newLinkKeyPair();
  const binding = C.newLinkNonce();
  const otherBinding = C.newLinkNonce();

  // v3 round-trip preserves ML-KEM seed, wrong binding rejects
  const sealedV3 = await C.sealPrivateKeys(alice.bundle.enc_private, alice.wrapKey, link.pub, alice.identity, { binding });
  const openedV3 = await C.openSealedIdentity("u-alice", link.privateKey, sealedV3, alice.bundle.pub_ecdh, alice.bundle.pub_sign, { devicePub: link.pub, binding });
  assert.equal(C.kemPublic(openedV3).pub_kem, pub);
  await assert.rejects(() =>
    C.openSealedIdentity("u-alice", link.privateKey, sealedV3, alice.bundle.pub_ecdh, alice.bundle.pub_sign, { devicePub: link.pub, binding: otherBinding }),
  );

  // Tampered kem_sig (valid outer sig by alice, invalid kem_sig signed by bob) drops ML-KEM cleanly
  const raw = await C.decryptPrivateKeys(alice.bundle.enc_private, alice.wrapKey, {
    userId: alice.userId,
    pubEcdh: alice.bundle.pub_ecdh,
    pubSign: alice.bundle.pub_sign,
  });
  const ecdhB64 = Buffer.from(raw.ecdh).toString("base64");
  const signB64 = Buffer.from(raw.sign).toString("base64");
  const kemB64 = Buffer.from(raw.kem).toString("base64");
  const ephem = await webcrypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const epub = Buffer.from(await webcrypto.subtle.exportKey("spki", ephem.publicKey)).toString("base64");
  const enc = new TextEncoder();
  const sig = await webcrypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    alice.identity.signPriv,
    enc.encode(["seres-link-seal-v3", "u-alice", link.pub, epub, binding, ecdhB64, signB64].join("\n")),
  );
  const badKemSig = await webcrypto.subtle.sign(
    { name: "ECDSA", hash: "SHA-256" },
    bob.identity.signPriv,
    enc.encode(["seres-link-kem-v2", "u-alice", link.pub, epub, binding, kemB64].join("\n")),
  );
  const key = await deriveRawLinkKey(ephem.privateKey, link.pub);
  const iv = webcrypto.getRandomValues(new Uint8Array(12));
  const ct = await webcrypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: enc.encode(["seres-link-v3", "u-alice", link.pub, epub, binding].join("|")) },
    key,
    enc.encode(JSON.stringify({ v: 3, ecdh: ecdhB64, sign: signB64, sig: Buffer.from(sig).toString("base64"), kem: kemB64, kem_sig: Buffer.from(badKemSig).toString("base64") })),
  );
  const openedBadKem = await C.openSealedIdentity(
    "u-alice",
    link.privateKey,
    { epub, iv: Buffer.from(iv).toString("base64"), ct: Buffer.from(ct).toString("base64") },
    alice.bundle.pub_ecdh,
    alice.bundle.pub_sign,
    { devicePub: link.pub, binding },
  );
  assert.equal(C.kemPublic(openedBadKem), null, "tampered kem_sig must be rejected and not load ML-KEM");
});

test("#65: protocol source-level security invariants in login.js and index.js", () => {
  const loginJs = fs.readFileSync(path.join(PUBLIC_DIR, "login.js"), "utf8");
  const indexJs = fs.readFileSync(path.join(PUBLIC_DIR, "index.js"), "utf8");

  // login.js: commit-then-reveal SAS, strict param validation, main_pub verification
  assert.match(loginJs, /sas_commit/, "login.js must send sas_commit");
  assert.match(loginJs, /\/api\/link\/reveal/, "login.js must call /api/link/reveal");
  assert.match(loginJs, /isValidLinkParam/, "login.js must validate link params with isValidLinkParam");
  assert.match(loginJs, /ctEqual[\s\S]{0,120}pub_sign|pub_sign[\s\S]{0,120}ctEqual/, "login.js must constant-time verify pub_sign against mainPub");

  // index.js: strict token #k= check, challenge polling, reverse QR &k= + claim_mac, no legacy v1 flag
  assert.match(indexJs, /isValidLinkParam/, "index.js must validate #k= with isValidLinkParam");
  assert.match(indexJs, /\/api\/link\/challenge/, "index.js must call /api/link/challenge");
  assert.match(indexJs, /\/api\/link\/challenge\/status/, "index.js must poll /api/link/challenge/status");
  assert.match(indexJs, /&k=/, "index.js must embed &k= in reverse QR offer");
  assert.match(indexJs, /claim_mac/, "index.js must verify claim_mac on reverse QR offer");
  assert.doesNotMatch(indexJs, /sealPrivateKeys\([^;]*\blegacy\b/, "index.js must never pass a legacy flag to sealPrivateKeys");
});

test("delete account: needs the exact username, sends the password hash, then clears the browser", async () => {
  const tmpEnv = loadCryptoEnv();
  const alice = await makeUserAccount(tmpEnv.window.SeresCrypto, "u-alice", "alice-pw-123");
  const calls = [];
  const { env } = await setupIndexApp({
    meUser: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, enc_private: alice.bundle.enc_private },
    usersKeysMap: { [alice.userId]: { id: alice.userId, username: "alice", pub_ecdh: alice.bundle.pub_ecdh, pub_sign: alice.bundle.pub_sign, previous_keys: [] } },
    extraFetch: async (reqUrl, opts) => {
      if (reqUrl === "/api/prelogin") {
        return { ok: true, status: 200, json: async () => ({ success: true, kdf_salt: alice.salt, kdf_iterations: 100000 }) };
      }
      if (reqUrl === "/api/account/delete") {
        calls.push(JSON.parse(opts.body));
        return { ok: true, status: 200, json: async () => ({ success: true, message: "Account deleted" }) };
      }
      return null;
    },
  });
  await env.window.SeresCrypto.saveIdentity(alice.identity);
  await env.fireDomContentLoaded();
  await new Promise((r) => setTimeout(r, 30));

  const submit = () => env.getById("delete-account-form").dispatchEvent({ type: "submit", preventDefault() {}, target: null });
  env.getById("delete-account-confirm").value = "bob";
  env.getById("delete-account-password").value = "alice-pw-123";
  submit();
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(calls.length, 0, "a wrong username must not delete anything");

  env.getById("delete-account-confirm").value = "Alice";
  submit();
  await new Promise((r) => setTimeout(r, 300));
  assert.equal(calls.length, 1);
  assert.equal(calls[0].old_auth_hash, alice.authHash);
  assert.equal(await env.window.SeresCrypto.loadIdentity(alice.userId), null, "the keys in this browser are gone");
  assert.ok(env.navigations.some((u) => u.endsWith("/login.html?deleted=1")), "goes to the login page");
});

// =========================================================================
// Logging in on a phone by scanning the main device's QR code (/api/link/offer)
// =========================================================================

async function offerIndexEnv(calls) {
  const subtle = webcrypto.subtle;
  const kp = await subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
  const sp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
  const pubEcdh = Buffer.from(await subtle.exportKey("spki", kp.publicKey)).toString("base64");
  const pubSign = Buffer.from(await subtle.exportKey("spki", sp.publicKey)).toString("base64");
  const env = createDomEnv({
    url: "https://seres.example/index.html",
    fetch: async (url, opts) => {
      calls.push({ url, body: opts && opts.body ? JSON.parse(opts.body) : null });
      if (url === "/api/me") {
        return { ok: true, status: 200, json: async () => ({ success: true, user: { id: "u1", username: "alice", pub_ecdh: pubEcdh, pub_sign: pubSign, enc_private: "{}" } }) };
      }
      if (url === "/api/users/keys?ids=u1") {
        return { ok: true, status: 200, json: async () => ({ success: true, users: [{ id: "u1", username: "alice", pub_ecdh: pubEcdh, pub_sign: pubSign, previous_keys: [] }] }) };
      }
      if (url === "/api/devices") {
        return { ok: true, status: 200, json: async () => ({ success: true, is_main: true, has_main: true, devices: [{ id: "d1", approved: true, current: true, main: true, created_at: "2026-01-01T00:00:00Z" }] }) };
      }
      if (url === "/api/link/offer") {
        await new Promise((r) => setTimeout(r, 20));
        return { ok: true, status: 200, json: async () => ({ success: true, offer: "offer-token", code: "ABCD1234", expires_in: 600 }) };
      }
      if (url === "/api/friends") return { ok: true, status: 200, json: async () => ({ success: true, friends: [], incoming: [], outgoing: [], blocked: [] }) };
      if (url === "/api/chats") return { ok: true, status: 200, json: async () => ({ success: true, chats: [] }) };
      return { ok: true, status: 200, json: async () => ({ success: true }) };
    },
  });
  env.loadScripts(["language/en.js", "i18n.js", "qr.js", "emoji.js", "format.js", "crypto.js", "codes.js", "passkeys.js", "devices.js", "calls.js", "index.js"]);
  await env.window.SeresCrypto.saveIdentity({ userId: "u1", ecdhPriv: kp.privateKey, signPriv: sp.privateKey, pubEcdh, pubSign });
  return env;
}

test("link offer: the main device shows the offer in the #fragment, once, and cancels it when closed beside the box", async () => {
  const calls = [];
  const env = await offerIndexEnv(calls);
  let qrPayload = null;
  const origToSvg = env.window.SeresQR.toSvg;
  env.window.SeresQR.toSvg = (txt) => {
    qrPayload = txt;
    return origToSvg(txt);
  };
  await env.fireDomContentLoaded();
  const modal = env.getById("link-offer-modal");
  modal.classList.add("modal-hidden");
  // Wait until the app finished starting (devices loaded).
  for (let i = 0; i < 100 && !calls.some((c) => c.url === "/api/devices"); i++) await new Promise((r) => setTimeout(r, 10));
  await new Promise((r) => setTimeout(r, 100));
  // Two quick clicks ask for one QR code.
  env.getById("link-offer-btn").click();
  env.getById("link-offer-btn").click();
  for (let i = 0; i < 50 && modal.classList.contains("modal-hidden"); i++) await new Promise((r) => setTimeout(r, 10));
  assert.equal(calls.filter((c) => c.url === "/api/link/offer").length, 1, "one offer per open dialog");
  assert.equal(modal.classList.contains("modal-hidden"), false, "the QR code is shown");
  assert.match(
    qrPayload,
    /^https:\/\/seres\.example\/login\.html#offer=offer-token&k=[A-Za-z0-9_-]{43}$/,
    `offer and secret key belong in the fragment, got ${qrPayload}`,
  );

  // A click beside the box (the modal is data-locked) cancels the offer.
  modal.click();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(modal.classList.contains("modal-hidden"), true, "closed");
  const cancels = calls.filter((c) => c.url === "/api/link/offer/cancel");
  assert.deepEqual(cancels.map((c) => c.body), [{ code: "ABCD1234" }]);

  // Closed, it can be opened again.
  env.getById("link-offer-btn").click();
  for (let i = 0; i < 50 && modal.classList.contains("modal-hidden"); i++) await new Promise((r) => setTimeout(r, 10));
  assert.equal(calls.filter((c) => c.url === "/api/link/offer").length, 2);
  env.getById("link-offer-cancel").click();
  await new Promise((r) => setTimeout(r, 20));
  assert.equal(calls.filter((c) => c.url === "/api/link/offer/cancel").length, 2);
});

function offerLoginEnv(url, calls) {
  const env = createDomEnv({
    url,
    fetch: async (u, opts) => {
      calls.push({ url: u, body: opts && opts.body ? JSON.parse(opts.body) : null });
      if (u === "/api/link/claim") {
        return { ok: true, status: 200, json: async () => ({ success: true, token: "fresh-token", code: "ABCD1234", expires_in: 600 }) };
      }
      if (u === "/api/link/status") return { ok: true, status: 200, json: async () => ({ success: true, state: "denied" }) };
      return { ok: false, status: 404, json: async () => ({}) };
    },
  });
  env.loadScripts(["language/en.js", "i18n.js", "qr.js", "devices.js", "crypto.js", "codes.js", "passkeys.js", "login.js"]);
  return env;
}

const TEST_OFFER_KEY = "QEFCQ0RFRkdISUpLTE1OT1BRUlNUVVZXWFlaW1xdXl8";

test("link offer: the phone claims an offer from #offer=&k= (and older ?offer=&k=) and drops it from the address", async () => {
  for (const url of [
    `https://seres.example/login.html#offer=tok%2Fa&k=${TEST_OFFER_KEY}`,
    `https://seres.example/login.html?offer=tok%2Fa&k=${TEST_OFFER_KEY}`,
  ]) {
    const calls = [];
    const env = offerLoginEnv(url, calls);
    await env.fireDomContentLoaded();
    for (let i = 0; i < 50 && !calls.some((c) => c.url === "/api/link/claim"); i++) await new Promise((r) => setTimeout(r, 10));
    const claim = calls.find((c) => c.url === "/api/link/claim");
    assert.ok(claim, `claimed from ${url}`);
    assert.equal(claim.body.offer, "tok/a");
    assert.match(claim.body.sas_commit, /^[A-Za-z0-9_-]{43}$/, "claim must send sas_commit");
    assert.match(claim.body.claim_mac, /^[A-Za-z0-9_-]{43}$/, "claim must send claim_mac");
    assert.equal(env.window.location.href, "https://seres.example/login.html", "offer removed from the address");
    for (let i = 0; i < 50 && !calls.some((c) => c.url === "/api/link/status"); i++) await new Promise((r) => setTimeout(r, 50));
    const status = calls.find((c) => c.url === "/api/link/status");
    assert.equal(status && status.body.token, "fresh-token", "waits with the fresh token, not the offer");
  }

  // An offer missing &k= must be refused without calling /api/link/claim.
  const callsNoKey = [];
  const envNoKey = offerLoginEnv("https://seres.example/login.html#offer=tok%2Fa", callsNoKey);
  await envNoKey.fireDomContentLoaded();
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(callsNoKey.filter((c) => c.url === "/api/link/claim").length, 0, "offer without k= must not be claimed");
});

test("link offer: a scanned QR code of another server is refused", async () => {
  const calls = [];
  const env = offerLoginEnv("https://seres.example/login.html", calls);
  const scans = [
    `https://evil.example/login.html#offer=x&k=${TEST_OFFER_KEY}`,
    `https://seres.example/login.html#offer=mine&k=${TEST_OFFER_KEY}`,
  ];
  env.window.SeresQRScan = { available: () => true, scan: async () => scans.shift() };
  await env.fireDomContentLoaded();
  env.getById("offer-scan-link").click();
  await new Promise((r) => setTimeout(r, 30));
  assert.equal(calls.filter((c) => c.url === "/api/link/claim").length, 0, "no claim for a foreign origin");
  assert.match(env.getById("warning").textContent, /not a SereS login code/);
  env.getById("offer-scan-link").click();
  for (let i = 0; i < 50 && !calls.some((c) => c.url === "/api/link/claim"); i++) await new Promise((r) => setTimeout(r, 10));
  assert.equal(calls.find((c) => c.url === "/api/link/claim").body.offer, "mine");
});

test("#65: login.js latches first SAS challenge before /api/link/reveal, rejects mutated challenge, and recovers on revealed", async () => {
  const mainPub1 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWFGjZ/PLQe08SCkBfIisgW/2c3Gj97mMYsvotMXbhwkB2OBnhXkcToH8khlHfNnbpasvEdGVKWjC8CBE5iWmgw==";
  const mainPub2 = "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAESJfx+eabSxAkH1B3tm4K8EOBz9P5LBNo+m9XDjrb6A8g9ZYMFpHlzEqraX3PxltZAIbQuhNRfeOy+5f1Gw7Fag==";
  const nonce1 = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8";
  const nonce2 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";

  async function runScenario(statusReplies) {
    const calls = [];
    let statusIdx = 0;
    let capturedDevicePub = null;
    let capturedDeviceNonce = null;
    const env = createDomEnv({
      url: "https://seres.example/login.html",
      fetch: async (u, opts) => {
        const body = opts && opts.body ? JSON.parse(opts.body) : null;
        calls.push({ url: u, body });
        if (u === "/api/link/start") {
          capturedDevicePub = body.pub;
          return { ok: true, status: 200, json: async () => ({ success: true, token: "tok-1", code: "ABCD1234", expires_in: 600 }) };
        }
        if (u === "/api/link/status") {
          const reply = statusReplies[Math.min(statusIdx++, statusReplies.length - 1)];
          return { ok: true, status: 200, json: async () => reply };
        }
        if (u === "/api/link/reveal") {
          capturedDeviceNonce = body.nonce;
          return { ok: false, status: 500, json: async () => ({ success: false, message: "server error" }) };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      },
    });
    env.window.setTimeout = (fn, ms, ...args) => {
      const id = setTimeout(fn, Math.min(ms || 0, 5), ...args);
      id.unref?.();
      return id;
    };
    env.loadScripts(["language/en.js", "i18n.js", "qr.js", "devices.js", "crypto.js", "codes.js", "passkeys.js", "login.js"]);
    await env.fireDomContentLoaded();
    env.getById("link-device-link").click();
    for (let i = 0; i < 80 && !env.getById("link-warning").textContent; i++) {
      await new Promise((r) => setTimeout(r, 10));
    }
    return { env, calls, capturedDevicePub, capturedDeviceNonce };
  }

  // (a) Malicious server fails /api/link/reveal (500) then sends a second mutated main_nonce.
  const resMutNonce = await runScenario([
    { state: "challenged", main_nonce: nonce1, main_pub: mainPub1 },
    { state: "challenged", main_nonce: nonce2, main_pub: mainPub1 },
  ]);
  assert.equal(resMutNonce.calls.filter((c) => c.url === "/api/link/reveal").length, 1, "must not retry reveal on mutated main_nonce");
  assert.equal(
    resMutNonce.env.getById("link-warning").textContent,
    resMutNonce.env.window.SeresI18n.t("link.tampered"),
    "mutated second main_nonce must abort with link.tampered",
  );

  // (b) Malicious server fails /api/link/reveal (500) then mutates main_pub.
  const resMutPub = await runScenario([
    { state: "challenged", main_nonce: nonce1, main_pub: mainPub1 },
    { state: "challenged", main_nonce: nonce1, main_pub: mainPub2 },
  ]);
  assert.equal(resMutPub.calls.filter((c) => c.url === "/api/link/reveal").length, 1, "must not retry reveal on mutated main_pub");
  assert.equal(
    resMutPub.env.getById("link-warning").textContent,
    resMutPub.env.window.SeresI18n.t("link.tampered"),
    "mutated second main_pub must abort with link.tampered",
  );

  // (c) Honest network drops HTTP 200 on /api/link/reveal, next poll returns state='revealed'.
  const resRecover = await runScenario([
    { state: "challenged", main_nonce: nonce1, main_pub: mainPub1 },
    { state: "revealed" },
    { state: "denied" },
  ]);
  const expectedSas = await resRecover.env.window.SeresCrypto.linkSasCode(
    resRecover.capturedDevicePub,
    resRecover.capturedDeviceNonce,
    mainPub1,
    nonce1,
  );
  assert.equal(resRecover.env.getById("link-check").textContent, expectedSas, "must display latched SAS code when revealed state arrives after dropped 200");

  // (d) Empty #offer=...&k= must NOT fall back to ?k=<valid>.
  const callsEmptyFragK = [];
  const envEmptyFragK = offerLoginEnv(`https://seres.example/login.html?k=${TEST_OFFER_KEY}#offer=tok%2Fa&k=`, callsEmptyFragK);
  await envEmptyFragK.fireDomContentLoaded();
  await new Promise((r) => setTimeout(r, 40));
  assert.equal(callsEmptyFragK.filter((c) => c.url === "/api/link/claim").length, 0, "empty #k= must not fall back to ?k=");
  assert.equal(envEmptyFragK.getById("warning").textContent, envEmptyFragK.window.SeresI18n.t("link.missingKey"));
});

test("#65: showLinkOffer() strictly requires claim_mac and auto-denies missing claim_mac without calling /api/link/challenge", async () => {
  const validSasCommit = "mdyw6bYQYA3UUiMdQ_yNJ9x_GuznAgKrCCX4uBjvdcw";

  for (const scenario of [
    { id: "req-stripped", sas_commit: validSasCommit, expectedKey: "link.tampered" },
    { id: "req-legacy", sas_commit: null, expectedKey: "link.unsupportedLegacy" },
  ]) {
    const calls = [];
    const env = await offerIndexEnv(calls);
    const origFetch = env.window.fetch;
    env.window.fetch = async (url, opts) => {
      if (url === "/api/link/offer/status") {
        calls.push({ url, body: opts && opts.body ? JSON.parse(opts.body) : null });
        return {
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            state: "scanned",
            id: scenario.id,
            pub: "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEWFGjZ/PLQe08SCkBfIisgW/2c3Gj97mMYsvotMXbhwkB2OBnhXkcToH8khlHfNnbpasvEdGVKWjC8CBE5iWmgw==",
            user_agent: "Mozilla/5.0",
            sas_commit: scenario.sas_commit,
            claim_mac: null,
          }),
        };
      }
      return origFetch(url, opts);
    };
    env.window.setTimeout = (fn, ms, ...args) => {
      const id = setTimeout(fn, Math.min(ms || 0, 5), ...args);
      id.unref?.();
      return id;
    };
    await env.fireDomContentLoaded();
    for (let i = 0; i < 80 && !calls.some((c) => c.url === "/api/devices"); i++) await new Promise((r) => setTimeout(r, 10));
    env.getById("link-offer-btn").click();
    for (let i = 0; i < 80 && !calls.some((c) => c.url === "/api/link/deny"); i++) await new Promise((r) => setTimeout(r, 10));

    const denies = calls.filter((c) => c.url === "/api/link/deny");
    assert.deepEqual(denies.map((c) => c.body), [{ id: scenario.id }], `missing claim_mac (${scenario.id}) must auto-deny`);
    assert.equal(calls.filter((c) => c.url === "/api/link/challenge").length, 0, "showLinkOffer must never downgrade to /api/link/challenge");
    const toast = env.getById("toast-stack").querySelector(".app-toast-message");
    assert.equal(
      toast && toast.textContent,
      env.window.SeresI18n.t(scenario.expectedKey),
      `expected ${scenario.expectedKey} toast for ${scenario.id}`,
    );
  }
});

