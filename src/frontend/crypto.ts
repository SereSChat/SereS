// End-to-end encryption for SereS.
//
// Every account owns two P-256 key pairs that are generated in the browser:
//   - ECDH  (key agreement, used to wrap per-message keys for each member)
//   - ECDSA (signatures, proves who wrote a message)
// The private keys are encrypted with a key derived from the password
// (PBKDF2 -> HKDF) before they are uploaded, so the server only ever stores
// ciphertext. The server also only receives a separate HKDF output of the
// password ("auth hash"), never the password or the encryption key.
//
// Messages: a fresh AES-256-GCM key per message encrypts the content. That key
// is wrapped for every chat member (including the sender) with a pairwise key
// derived from ECDH(sender, member). The whole envelope is signed with ECDSA.
//
// Post-quantum ("hybrid"): accounts also own an ML-KEM-768 key (FIPS 203).
// When every device of a member understands it, the server hands out its
// public key and the sender wraps the message key for that member with
// HKDF(ECDH secret || ML-KEM secret). Breaking the wrap then needs both
// P-256 and ML-KEM broken, so recorded messages stay safe against a future
// quantum computer ("harvest now, decrypt later"). The ML-KEM seed travels
// inside enc_private, so password logins, password changes, backup codes and
// linking web devices carry it along. Members without it (old apps) keep
// getting the classic wrap.
//
// After a password reset by e-mail an account has new keys and can't unwrap
// its old message keys any more. Another member who still can unwraps them
// and wraps each one again for the new keys ("shared key"); the content and
// the sender's signature stay the same, the server never sees a message key.

/** The account's ML-KEM-768 key: its seed stays encrypted under a non-extractable key. */
interface SeresKemKey {
  pub: string;
  // ECDSA signature (account signing key) over the ECDH and ML-KEM public keys.
  sig: string;
  seedKey: CryptoKey;
  iv: string;
  ct: string;
}

interface SeresIdentity {
  userId: string;
  ecdhPriv: CryptoKey;
  signPriv: CryptoKey;
  pubEcdh: string;
  pubSign: string;
  kem?: SeresKemKey;
}

/** ML-KEM-768 from pqc.js (bundled @noble/post-quantum). */
declare const SeresPQ:
  | {
      keygen(seed: Uint8Array): { publicKey: Uint8Array; secretKey: Uint8Array };
      encapsulate(publicKey: Uint8Array): { cipherText: Uint8Array; sharedSecret: Uint8Array };
      decapsulate(cipherText: Uint8Array, secretKey: Uint8Array): Uint8Array;
    }
  | undefined;

/** The account keys sealed for a new device by the main device. */
interface SeresSealedIdentity {
  epub: string;
  iv: string;
  ct: string;
  // Web to web only: the main device's trusted contact keys (pins and their
  // history), so the new device can read history from before a key change.
  trust?: { iv: string; ct: string };
}

interface SeresLinkSealOptions {
  binding?: string;
  trust?: unknown;
}

interface SeresOpenSealedOptions {
  devicePub?: string;
  binding?: string;
}

interface SeresPublicKeys {
  id: string;
  pub_ecdh: string;
  pub_sign: string;
  // Only when every device of the member can use it (see the server).
  pub_kem?: string | null;
  kem_sig?: string | null;
}

interface SeresEnvelope {
  v: 1;
  iv: string;
  ct: string;
  sig: string;
  keys: Record<string, { iv: string; k: string }>;
  // ML-KEM ciphertext per member whose key is wrapped post-quantum. Not part
  // of the signature (old clients check that); it is bound by the wrap key.
  kem?: Record<string, string>;
}

/** A message key another member wrapped again for this account. */
interface SeresSharedKey {
  iv: string;
  k: string;
  // ECDH public key of the member who shared it.
  from_pub: string;
  // ML-KEM ciphertext when it was wrapped post-quantum.
  kem?: string;
}

interface SeresKeyBundle {
  pub_ecdh: string;
  pub_sign: string;
  enc_private: string;
}

const SeresCrypto = (() => {
  const subtle = window.crypto.subtle;
  const encoder = new TextEncoder();
  const decoder = new TextDecoder();
  const ECDH = { name: "ECDH", namedCurve: "P-256" };
  const ECDSA = { name: "ECDSA", namedCurve: "P-256" };
  const DEFAULT_ITERATIONS = 600000;
  const MIN_ITERATIONS = 100_000;
  const MAX_ITERATIONS = 5_000_000;
  const MIN_SALT_BYTES = 16;
  /** Old browser-wide marker (before markers were kept per account). */
  const E2EE_USED_KEY = "seres-e2ee-used";
  /** Per-account marker: prefix + SHA-256 of the normalised login name. */
  const E2EE_USED_ACCOUNT_PREFIX = "seres-e2ee-used:";
  /** Set once the old browser-wide state has been moved to an account. */
  const E2EE_SCOPED_KEY = "seres-e2ee-scoped";
  const DB_NAME = "seres-keys";
  const KEM_SEED_BYTES = 64;
  const KEM_PUBLIC_BYTES = 1184;
  const KEM_CIPHERTEXT_BYTES = 1088;
  const STORE = "identity";

  function toB64(data: ArrayBuffer | Uint8Array): string {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    let binary = "";
    for (let i = 0; i < bytes.length; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary);
  }

  function toB64url(data: ArrayBuffer | Uint8Array): string {
    return toB64(data).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  }

  function fromB64(value: string): Uint8Array<ArrayBuffer> {
    const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/"));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  function fromB64url(value: string): Uint8Array<ArrayBuffer> {
    if (typeof value !== "string" || !/^[A-Za-z0-9_-]*$/.test(value) || value.length % 4 === 1) {
      throw new Error("Invalid base64url value");
    }
    const pad = (4 - (value.length % 4)) % 4;
    const binary = atob(value.replace(/-/g, "+").replace(/_/g, "/") + "=".repeat(pad));
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  function randomBytes(length: number): Uint8Array<ArrayBuffer> {
    return window.crypto.getRandomValues(new Uint8Array(length));
  }

  function newSalt(): string {
    return toB64(randomBytes(16));
  }

  // ---------------------------------------------------------------- account

  async function deriveAccountKeys(
    password: string,
    saltB64: string,
    iterations: number,
  ): Promise<{ authHash: string; wrapKey: CryptoKey }> {
    if (!Number.isInteger(iterations) || iterations < MIN_ITERATIONS || iterations > MAX_ITERATIONS) {
      throw new Error("Invalid KDF iterations");
    }
    if (typeof saltB64 !== "string" || !saltB64) {
      throw new Error("Invalid KDF salt");
    }
    const salt = fromB64(saltB64);
    if (salt.length < MIN_SALT_BYTES) {
      throw new Error("Invalid KDF salt");
    }
    const passwordKey = await subtle.importKey(
      "raw",
      encoder.encode(password),
      "PBKDF2",
      false,
      ["deriveBits"],
    );
    const master = await subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations },
      passwordKey,
      256,
    );
    const hkdf = await subtle.importKey("raw", master, "HKDF", false, [
      "deriveBits",
      "deriveKey",
    ]);
    const authBits = await subtle.deriveBits(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(0),
        info: encoder.encode("seres-auth-v1"),
      },
      hkdf,
      256,
    );
    const wrapKey = await subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new Uint8Array(0),
        info: encoder.encode("seres-keywrap-v1"),
      },
      hkdf,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
    return { authHash: toB64(authBits), wrapKey };
  }

  interface IdentityBindContext {
    userId?: string;
    pubEcdh?: string;
    pubSign?: string;
  }

  async function deriveSpkiFromPkcs8(
    pkcs8: Uint8Array | ArrayBuffer,
    algorithm: EcKeyImportParams,
    privUsages: KeyUsage[],
    pubUsages: KeyUsage[],
  ): Promise<string> {
    const tmp = await subtle.importKey("pkcs8", pkcs8 as BufferSource, algorithm, true, privUsages);
    const jwk = await subtle.exportKey("jwk", tmp);
    try {
      const pub = await subtle.importKey(
        "jwk",
        { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y, ext: true },
        algorithm,
        true,
        pubUsages,
      );
      return toB64(await subtle.exportKey("spki", pub));
    } finally {
      jwk.d = "";
    }
  }

  async function derivePublicSpki(
    ecdhPkcs8: Uint8Array | ArrayBuffer,
    signPkcs8: Uint8Array | ArrayBuffer,
  ): Promise<{ pubEcdh: string; pubSign: string }> {
    const [pubEcdh, pubSign] = await Promise.all([
      deriveSpkiFromPkcs8(ecdhPkcs8, ECDH, ["deriveBits"], []),
      deriveSpkiFromPkcs8(signPkcs8, ECDSA, ["sign"], ["verify"]),
    ]);
    return { pubEcdh, pubSign };
  }

  interface RawPrivateKeys {
    ecdh: Uint8Array<ArrayBuffer>;
    sign: Uint8Array<ArrayBuffer>;
    kem?: Uint8Array<ArrayBuffer>;
  }

  function parseKemSeed(value: unknown): Uint8Array<ArrayBuffer> | undefined {
    if (typeof value !== "string" || !value) return undefined;
    try {
      const seed = fromB64(value);
      return seed.length === KEM_SEED_BYTES ? seed : undefined;
    } catch {
      return undefined;
    }
  }

  function wipeRaw(raw: RawPrivateKeys) {
    raw.ecdh.fill(0);
    raw.sign.fill(0);
    raw.kem?.fill(0);
  }

  function identityAad(userId: string | undefined, pubEcdh: string, pubSign: string, unbound: boolean) {
    return encoder.encode(
      ["seres-identity-v2", unbound ? "unbound" : userId || "", pubEcdh, pubSign].join("|"),
    );
  }

  // What is stored on the server stays in format 1 for now: the iOS/Android
  // apps only read that one (their password login would fail on format 2).
  // Format 2 (bound to the account and its public keys) is read already and
  // becomes the default once the apps understand it.
  const STORED_IDENTITY_VERSION: 1 | 2 = 1;

  async function encryptPrivateKeys(
    ecdhPkcs8: Uint8Array | ArrayBuffer,
    signPkcs8: Uint8Array | ArrayBuffer,
    wrapKey: CryptoKey,
    context?: IdentityBindContext,
    version: 1 | 2 = STORED_IDENTITY_VERSION,
    // ML-KEM seed (64 bytes). Older apps read the blob and ignore it.
    kemSeed?: Uint8Array | null,
  ): Promise<string> {
    const derived = await derivePublicSpki(ecdhPkcs8, signPkcs8);
    if (context?.pubEcdh && context.pubEcdh !== derived.pubEcdh) {
      throw new Error("ECDH private key does not match public key");
    }
    if (context?.pubSign && context.pubSign !== derived.pubSign) {
      throw new Error("Signing private key does not match public key");
    }
    const unbound = !context?.userId;
    const iv = randomBytes(12);
    const plain = encoder.encode(
      JSON.stringify(
        kemSeed && kemSeed.length === KEM_SEED_BYTES
          ? { ecdh: toB64(ecdhPkcs8), sign: toB64(signPkcs8), kem: toB64(kemSeed) }
          : { ecdh: toB64(ecdhPkcs8), sign: toB64(signPkcs8) },
      ),
    );
    if (version === 1) {
      try {
        const ct = await subtle.encrypt(
          { name: "AES-GCM", iv, additionalData: encoder.encode("seres-identity-v1") },
          wrapKey,
          plain,
        );
        return JSON.stringify({ v: 1, iv: toB64(iv), ct: toB64(ct) });
      } finally {
        plain.fill(0);
      }
    }
    try {
      const ct = await subtle.encrypt(
        {
          name: "AES-GCM",
          iv,
          additionalData: identityAad(context?.userId, derived.pubEcdh, derived.pubSign, unbound),
        },
        wrapKey,
        plain,
      );
      return JSON.stringify(
        unbound
          ? { v: 2, unbound: true, iv: toB64(iv), ct: toB64(ct) }
          : { v: 2, iv: toB64(iv), ct: toB64(ct) },
      );
    } finally {
      plain.fill(0);
    }
  }

  async function decryptPrivateKeys(
    encPrivate: string,
    wrapKey: CryptoKey,
    context?: IdentityBindContext,
  ): Promise<RawPrivateKeys> {
    const blob = JSON.parse(encPrivate);
    let additionalData: Uint8Array<ArrayBuffer>;
    if (blob?.v === 2) {
      if (!context?.pubEcdh || !context?.pubSign) {
        throw new Error("Missing public keys for identity decryption");
      }
      const unbound = blob.unbound === true;
      if (!unbound && !context.userId) {
        throw new Error("Missing userId for identity decryption");
      }
      additionalData = identityAad(context.userId, context.pubEcdh, context.pubSign, unbound);
    } else if (blob?.v === 1 || blob?.v === undefined) {
      additionalData = encoder.encode("seres-identity-v1");
    } else {
      throw new Error("Unsupported identity version");
    }
    const plain = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: fromB64(blob.iv),
        additionalData,
      },
      wrapKey,
      fromB64(blob.ct),
    );
    const plainBytes = new Uint8Array(plain);
    try {
      const keys = JSON.parse(decoder.decode(plainBytes));
      return { ecdh: fromB64(keys.ecdh), sign: fromB64(keys.sign), kem: parseKemSeed(keys.kem) };
    } finally {
      plainBytes.fill(0);
    }
  }

  /** Creates a new identity and returns what the server stores for it. */
  async function createKeyBundle(wrapKey: CryptoKey, userId?: string): Promise<SeresKeyBundle> {
    const ecdh = await subtle.generateKey(ECDH, true, ["deriveBits"]);
    const sign = await subtle.generateKey(ECDSA, true, ["sign", "verify"]);
    const [ecdhPub, signPub, ecdhPriv, signPriv] = await Promise.all([
      subtle.exportKey("spki", ecdh.publicKey),
      subtle.exportKey("spki", sign.publicKey),
      subtle.exportKey("pkcs8", ecdh.privateKey),
      subtle.exportKey("pkcs8", sign.privateKey),
    ]);
    const pub_ecdh = toB64(ecdhPub);
    const pub_sign = toB64(signPub);
    const kemSeed = pqAvailable() ? randomBytes(KEM_SEED_BYTES) : null;
    try {
      return {
        pub_ecdh,
        pub_sign,
        enc_private: await encryptPrivateKeys(
          ecdhPriv,
          signPriv,
          wrapKey,
          { userId, pubEcdh: pub_ecdh, pubSign: pub_sign },
          STORED_IDENTITY_VERSION,
          kemSeed,
        ),
      };
    } finally {
      kemSeed?.fill(0);
    }
  }

  /** Decrypts the private keys and imports them as non-extractable keys. */
  async function unlockIdentity(
    userId: string,
    encPrivate: string,
    wrapKey: CryptoKey,
    pubEcdh: string,
    pubSign: string,
  ): Promise<SeresIdentity> {
    const raw = await decryptPrivateKeys(encPrivate, wrapKey, { userId, pubEcdh, pubSign });
    return identityFromRaw(userId, raw, pubEcdh, pubSign);
  }

  /** Imports the private keys as non-extractable keys without persisting raw key material. */
  async function identityFromRaw(
    userId: string,
    raw: RawPrivateKeys,
    pubEcdh: string,
    pubSign: string,
  ): Promise<SeresIdentity> {
    try {
      const derived = await derivePublicSpki(raw.ecdh, raw.sign);
      if (derived.pubEcdh !== pubEcdh || derived.pubSign !== pubSign) {
        throw new Error("Decrypted private keys do not match public keys");
      }
      const ecdhPriv = await subtle.importKey("pkcs8", raw.ecdh, ECDH, false, ["deriveBits"]);
      const signPriv = await subtle.importKey("pkcs8", raw.sign, ECDSA, false, ["sign"]);
      const identity: SeresIdentity = { userId, ecdhPriv, signPriv, pubEcdh: derived.pubEcdh, pubSign: derived.pubSign };
      if (raw.kem) {
        const kem = await kemKeyFromSeed(raw.kem, signPriv, derived.pubEcdh);
        if (kem) identity.kem = kem;
      }
      return identity;
    } finally {
      wipeRaw(raw);
    }
  }

  // ------------------------------------------------------- post-quantum key

  function pqAvailable(): boolean {
    return typeof SeresPQ !== "undefined" && !!SeresPQ && typeof SeresPQ.encapsulate === "function";
  }

  function kemSigningInput(pubEcdh: string, pubKem: string) {
    return encoder.encode(["seres-kem-v1", pubEcdh, pubKem].join("\n"));
  }

  /** Turns an ML-KEM seed into the key kept on this device (seed encrypted, public key signed). */
  async function kemKeyFromSeed(
    seed: Uint8Array<ArrayBuffer>,
    signPriv: CryptoKey,
    pubEcdh: string,
  ): Promise<SeresKemKey | undefined> {
    if (!pqAvailable() || seed.length !== KEM_SEED_BYTES) return undefined;
    const pair = SeresPQ!.keygen(seed);
    pair.secretKey.fill(0);
    const pub = toB64(pair.publicKey);
    const sig = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, signPriv, kemSigningInput(pubEcdh, pub));
    const seedKey = await subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    const iv = randomBytes(12);
    const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: encoder.encode("seres-kem-seed-v1|" + pub) }, seedKey, seed);
    return { pub, sig: toB64(sig), seedKey, iv: toB64(iv), ct: toB64(ct) };
  }

  async function kemSeed(kem: SeresKemKey): Promise<Uint8Array<ArrayBuffer>> {
    return new Uint8Array(
      await subtle.decrypt(
        { name: "AES-GCM", iv: fromB64(kem.iv), additionalData: encoder.encode("seres-kem-seed-v1|" + kem.pub) },
        kem.seedKey,
        fromB64(kem.ct),
      ),
    );
  }

  const kemSecretCache = new Map<string, Promise<Uint8Array>>();

  function kemSecretKey(kem: SeresKemKey): Promise<Uint8Array> {
    let secret = kemSecretCache.get(kem.pub);
    if (!secret) {
      secret = (async () => {
        if (!pqAvailable()) throw new Error("Post-quantum encryption is not available");
        const seed = await kemSeed(kem);
        try {
          const pair = SeresPQ!.keygen(seed);
          if (toB64(pair.publicKey) !== kem.pub) throw new Error("ML-KEM key does not match");
          return pair.secretKey;
        } finally {
          seed.fill(0);
        }
      })();
      kemSecretCache.set(kem.pub, secret);
      secret.catch(() => kemSecretCache.delete(kem.pub));
    }
    return secret;
  }

  const kemSigCache = new Map<string, Promise<boolean>>();

  /** The member's ML-KEM public key, if it is there and signed by the member's own signing key. */
  async function verifiedKemPub(member: {
    pub_ecdh: string;
    pub_sign?: string | null;
    pub_kem?: string | null;
    kem_sig?: string | null;
  }): Promise<string | null> {
    if (!pqAvailable() || !member.pub_kem || !member.kem_sig || !member.pub_sign) return null;
    const cacheKey = [member.pub_sign, member.pub_ecdh, member.pub_kem, member.kem_sig].join("|");
    let ok = kemSigCache.get(cacheKey);
    if (!ok) {
      ok = (async () => {
        try {
          if (fromB64(member.pub_kem!).length !== KEM_PUBLIC_BYTES) return false;
          return await subtle.verify(
            { name: "ECDSA", hash: "SHA-256" },
            await importSignPublic(member.pub_sign!),
            fromB64(member.kem_sig!),
            kemSigningInput(member.pub_ecdh, member.pub_kem!),
          );
        } catch {
          return false;
        }
      })();
      kemSigCache.set(cacheKey, ok);
    }
    return (await ok) ? member.pub_kem : null;
  }

  /** What the server publishes for this device's ML-KEM key, or null without one. */
  function kemPublic(identity: SeresIdentity | null | undefined): { pub_kem: string; kem_sig: string } | null {
    return identity?.kem ? { pub_kem: identity.kem.pub, kem_sig: identity.kem.sig } : null;
  }

  /** Format of a stored enc_private blob (2 or 1). */
  function storedIdentityVersion(encPrivate: string): 1 | 2 {
    try {
      return JSON.parse(encPrivate)?.v === 2 ? 2 : 1;
    } catch {
      return 1;
    }
  }

  /**
   * Password login: unlocks the keys and makes sure the account has an ML-KEM
   * key. When enc_private has none yet, it takes the one this browser still
   * has for the published public key (an older app may have stored the
   * password change without it), or makes a new one, and returns the new
   * enc_private to store.
   */
  async function unlockIdentityWithKem(
    userId: string,
    encPrivate: string,
    wrapKey: CryptoKey,
    pubEcdh: string,
    pubSign: string,
    publishedKem?: string | null,
    previous?: SeresIdentity | null,
  ): Promise<{ identity: SeresIdentity; encPrivate?: string }> {
    const context = { userId, pubEcdh, pubSign };
    const raw = await decryptPrivateKeys(encPrivate, wrapKey, context);
    if (raw.kem || !pqAvailable()) {
      return { identity: await identityFromRaw(userId, raw, pubEcdh, pubSign) };
    }
    let seed: Uint8Array<ArrayBuffer> | null = null;
    try {
      if (
        previous?.kem &&
        publishedKem &&
        previous.kem.pub === publishedKem &&
        previous.userId === userId &&
        previous.pubEcdh === pubEcdh
      ) {
        seed = await kemSeed(previous.kem).catch(() => null);
      }
      if (!seed) seed = randomBytes(KEM_SEED_BYTES);
      const version = storedIdentityVersion(encPrivate);
      const updated = await encryptPrivateKeys(raw.ecdh, raw.sign, wrapKey, context, version, seed);
      raw.kem = seed;
      seed = null;
      return { identity: await identityFromRaw(userId, raw, pubEcdh, pubSign), encPrivate: updated };
    } finally {
      seed?.fill(0);
      wipeRaw(raw);
    }
  }

  // ---------------------------------------------------------- linking
  // The new device makes an ephemeral ECDH key pair and sends its public key
  // (plus a SAS commitment when not verified via QR key hash). The main device
  // derives a shared key from it (ECDH + HKDF), signs the account's private
  // keys with its signing key, and seals them under strict v2 (QR-verified) or
  // v3 (binding-verified) domain-separated AAD. Unsigned v1 is removed so a
  // compromised server cannot downgrade linking via User-Agent spoofing.

  const LINK_INFO = encoder.encode("seres-link-v1");
  const LINK_PARAM_RE = /^[A-Za-z0-9_-]{43}$/;
  // Largest multiple of 1_000_000 <= 2^32 for rejection sampling without modulo bias.
  const SAS_REJECTION_LIMIT = 4294000000;
  const linkPubByPriv = new WeakMap<CryptoKey, string>();

  function isValidLinkParam(value: string): boolean {
    return typeof value === "string" && value.length === 43 && LINK_PARAM_RE.test(value);
  }

  function ctEqual(a: string, b: string): boolean {
    if (typeof a !== "string" || typeof b !== "string") return false;
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
    return diff === 0;
  }

  function newLinkNonce(): string {
    return toB64url(randomBytes(32));
  }

  async function linkKey(privateKey: CryptoKey, publicB64: string) {
    const shared = await subtle.deriveBits({ name: "ECDH", public: await importEcdhPublic(publicB64) }, privateKey, 256);
    const hkdf = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
    return subtle.deriveKey(
      { name: "HKDF", hash: "SHA-256", salt: new Uint8Array(0), info: LINK_INFO },
      hkdf,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  }

  async function newLinkKeyPair(): Promise<{ privateKey: CryptoKey; pub: string }> {
    const pair = await subtle.generateKey(ECDH, false, ["deriveBits"]);
    const pub = toB64(await subtle.exportKey("spki", pair.publicKey));
    linkPubByPriv.set(pair.privateKey, pub);
    return { privateKey: pair.privateKey, pub };
  }

  /** Full SHA-256 base64url digest of the new device's linking public key. */
  async function linkPubHash(pubB64: string): Promise<string> {
    const digest = new Uint8Array(await subtle.digest("SHA-256", encoder.encode(pubB64)));
    return toB64url(digest);
  }

  /** Commitment over the new device's public key and secret nonce (commit-then-reveal SAS). */
  async function linkSasCommit(devicePubB64: string, deviceNonce: string): Promise<string> {
    const digest = new Uint8Array(
      await subtle.digest(
        "SHA-256",
        encoder.encode(["seres-link-sas-commit-v1", devicePubB64, deviceNonce].join("|")),
      ),
    );
    return toB64url(digest);
  }

  /**
   * Unbiased 12-digit Short Authentication String binding both devices' public
   * keys and fresh nonces. Uses rejection sampling below 4294 * 10^6 so every
   * 6-digit chunk is strictly uniform over [0, 999999].
   */
  async function linkSasCode(
    devicePubB64: string,
    deviceNonce: string,
    mainPubB64: string,
    mainNonce: string,
  ): Promise<string> {
    const seed = new Uint8Array(
      await subtle.digest(
        "SHA-256",
        encoder.encode(
          ["seres-link-sas-v1", devicePubB64, deviceNonce, mainPubB64, mainNonce].join("|"),
        ),
      ),
    );
    const input = new Uint8Array(36);
    input.set(seed, 0);
    const chunks: string[] = [];
    for (let ctr = 0; chunks.length < 2; ctr++) {
      input[32] = (ctr >>> 24) & 0xff;
      input[33] = (ctr >>> 16) & 0xff;
      input[34] = (ctr >>> 8) & 0xff;
      input[35] = ctr & 0xff;
      const block = new Uint8Array(await subtle.digest("SHA-256", input));
      for (let offset = 0; offset < 32 && chunks.length < 2; offset += 4) {
        const word =
          ((block[offset] << 24) |
            (block[offset + 1] << 16) |
            (block[offset + 2] << 8) |
            block[offset + 3]) >>>
          0;
        if (word < SAS_REJECTION_LIMIT) {
          chunks.push(String(word % 1000000).padStart(6, "0"));
        }
      }
    }
    return `${chunks[0].slice(0, 3)} ${chunks[0].slice(3, 6)} ${chunks[1].slice(0, 3)} ${chunks[1].slice(3, 6)}`;
  }

  /** Domain-separated binding digest authenticating a v3 sealed identity for a SAS exchange. */
  async function linkSasBinding(
    mainPubB64: string,
    mainNonce: string,
    deviceNonce: string,
  ): Promise<string> {
    const digest = new Uint8Array(
      await subtle.digest(
        "SHA-256",
        encoder.encode(["seres-link-bind-sas-v1", mainPubB64, mainNonce, deviceNonce].join("|")),
      ),
    );
    return toB64url(digest);
  }

  async function linkOfferHmac(
    domain: string,
    offerKeyB64url: string,
    offerToken: string,
    devicePubB64: string,
  ): Promise<string> {
    if (!isValidLinkParam(offerKeyB64url)) {
      throw new Error("Invalid offer key");
    }
    const keyBytes = fromB64url(offerKeyB64url);
    if (keyBytes.length !== 32) {
      throw new Error("Invalid offer key length");
    }
    const key = await subtle.importKey("raw", keyBytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
    const mac = await subtle.sign("HMAC", key, encoder.encode([domain, offerToken, devicePubB64].join("|")));
    return toB64url(mac);
  }

  /** HMAC proving possession of the reverse-QR secret key when claiming an offer. */
  function linkOfferClaimMac(offerKeyB64url: string, offerToken: string, devicePubB64: string): Promise<string> {
    return linkOfferHmac("seres-offer-claim-v1", offerKeyB64url, offerToken, devicePubB64);
  }

  /** Domain-separated binding digest authenticating a v3 sealed identity for a reverse-QR offer. */
  function linkOfferBinding(offerKeyB64url: string, offerToken: string, devicePubB64: string): Promise<string> {
    return linkOfferHmac("seres-link-bind-offer-v1", offerKeyB64url, offerToken, devicePubB64);
  }

  function linkSealParams(userId: string, devicePub: string, epub: string, binding?: string) {
    if (binding !== undefined) {
      if (!isValidLinkParam(binding)) {
        throw new Error("Invalid link binding");
      }
      return {
        version: 3 as const,
        aad: encoder.encode(["seres-link-v3", userId, devicePub, epub, binding].join("|")),
        signingInput: (ecdhB64: string, signB64: string) =>
          encoder.encode(["seres-link-seal-v3", userId, devicePub, epub, binding, ecdhB64, signB64].join("\n")),
        kemSigningInput: (kem: string) =>
          encoder.encode(["seres-link-kem-v2", userId, devicePub, epub, binding, kem].join("\n")),
      };
    }
    return {
      version: 2 as const,
      aad: encoder.encode(["seres-link-v2", userId, devicePub, epub].join("|")),
      signingInput: (ecdhB64: string, signB64: string) =>
        encoder.encode(["seres-link-seal-v2", userId, devicePub, epub, ecdhB64, signB64].join("\n")),
      kemSigningInput: (kem: string) =>
        encoder.encode(["seres-link-kem-v1", userId, devicePub, epub, kem].join("\n")),
    };
  }

  function linkTrustAad(userId: string, devicePub: string, epub: string) {
    return encoder.encode(["seres-link-trust-v1", userId, devicePub, epub].join("|"));
  }

  function linkTrustSigningInput(userId: string, devicePub: string, epub: string, data: string) {
    return encoder.encode(["seres-link-trust-v1", userId, devicePub, epub, data].join("\n"));
  }

  /**
   * Main device: decrypts encPrivate with wrapKey, signs, and seals the account
   * keys for the new device in strict v2 (no binding) or v3 (with binding).
   */
  async function sealPrivateKeys(
    encPrivate: string,
    wrapKey: CryptoKey,
    devicePubB64: string,
    identity: SeresIdentity,
    options?: SeresLinkSealOptions,
  ): Promise<SeresSealedIdentity> {
    if (!identity?.userId || !identity?.signPriv) {
      throw new Error("Missing identity for sealing keys");
    }
    const binding = options?.binding;
    const raw = await decryptPrivateKeys(encPrivate, wrapKey, {
      userId: identity.userId,
      pubEcdh: identity.pubEcdh,
      pubSign: identity.pubSign,
    });
    try {
      const ephemeral = await subtle.generateKey(ECDH, false, ["deriveBits"]);
      const epub = toB64(await subtle.exportKey("spki", ephemeral.publicKey));
      const params = linkSealParams(identity.userId, devicePubB64, epub, binding);
      const key = await linkKey(ephemeral.privateKey, devicePubB64);
      const iv = randomBytes(12);
      const ecdhB64 = toB64(raw.ecdh);
      const signB64 = toB64(raw.sign);
      const kemB64 = raw.kem ? toB64(raw.kem) : "";
      const sigBytes = await subtle.sign(
        { name: "ECDSA", hash: "SHA-256" },
        identity.signPriv,
        params.signingInput(ecdhB64, signB64),
      );
      const sealedKeys: Record<string, unknown> = {
        v: params.version,
        ecdh: ecdhB64,
        sign: signB64,
        sig: toB64(sigBytes),
      };
      if (kemB64) {
        const kemSig = await subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          identity.signPriv,
          params.kemSigningInput(kemB64),
        );
        sealedKeys.kem = kemB64;
        sealedKeys.kem_sig = toB64(kemSig);
      }
      const plain = encoder.encode(JSON.stringify(sealedKeys));
      let sealed: SeresSealedIdentity;
      try {
        const ct = await subtle.encrypt(
          { name: "AES-GCM", iv, additionalData: params.aad },
          key,
          plain,
        );
        sealed = { epub, iv: toB64(iv), ct: toB64(ct) };
      } finally {
        plain.fill(0);
      }
      if (options?.trust !== undefined) {
        const data = JSON.stringify(options.trust);
        const trustSig = await subtle.sign(
          { name: "ECDSA", hash: "SHA-256" },
          identity.signPriv,
          linkTrustSigningInput(identity.userId, devicePubB64, epub, data),
        );
        const trustIv = randomBytes(12);
        const trustCt = await subtle.encrypt(
          { name: "AES-GCM", iv: trustIv, additionalData: linkTrustAad(identity.userId, devicePubB64, epub) },
          key,
          encoder.encode(JSON.stringify({ v: 1, data, sig: toB64(trustSig) })),
        );
        sealed.trust = { iv: toB64(trustIv), ct: toB64(trustCt) };
      }
      return sealed;
    } finally {
      wipeRaw(raw);
    }
  }

  /**
   * New device: strictly verifies version, AAD (v3 when binding is provided,
   * otherwise v2), and ECDSA signature with no fallback to older formats.
   */
  async function openSealedIdentity(
    userId: string,
    privateKey: CryptoKey,
    sealed: SeresSealedIdentity,
    pubEcdh: string,
    pubSign: string,
    devicePubOrOpts?: string | SeresOpenSealedOptions,
  ): Promise<SeresIdentity> {
    const opts = typeof devicePubOrOpts === "object" ? devicePubOrOpts : undefined;
    const devicePub =
      (typeof devicePubOrOpts === "string" ? devicePubOrOpts : opts?.devicePub) ??
      linkPubByPriv.get(privateKey);
    if (!devicePub) throw new Error("Missing device public key");
    const params = linkSealParams(userId, devicePub, sealed.epub, opts?.binding);
    const key = await linkKey(privateKey, sealed.epub);
    const plain = new Uint8Array(
      await subtle.decrypt(
        {
          name: "AES-GCM",
          iv: fromB64(sealed.iv),
          additionalData: params.aad,
        },
        key,
        fromB64(sealed.ct),
      ),
    );
    let keys: { v?: number; ecdh: string; sign: string; sig?: string; kem?: string; kem_sig?: string };
    try {
      keys = JSON.parse(decoder.decode(plain));
    } finally {
      plain.fill(0);
    }
    if (keys.v !== params.version || typeof keys.sig !== "string" || !keys.sig) {
      throw new Error("Invalid sealed identity version or signature");
    }
    const verified = await subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      await importSignPublic(pubSign),
      fromB64(keys.sig),
      params.signingInput(keys.ecdh, keys.sign),
    );
    if (!verified) throw new Error("Invalid sealed identity signature");
    let kem: Uint8Array<ArrayBuffer> | undefined;
    if (typeof keys.kem === "string" && typeof keys.kem_sig === "string") {
      const kemOk = await subtle
        .verify(
          { name: "ECDSA", hash: "SHA-256" },
          await importSignPublic(pubSign),
          fromB64(keys.kem_sig),
          params.kemSigningInput(keys.kem),
        )
        .catch(() => false);
      // Without a valid signature the keys still work, just without ML-KEM.
      if (kemOk) kem = parseKemSeed(keys.kem);
    }
    return identityFromRaw(
      userId,
      { ecdh: fromB64(keys.ecdh), sign: fromB64(keys.sign), kem },
      pubEcdh,
      pubSign,
    );
  }

  /**
   * New device: opens the contact trust store the main device sealed next to
   * the keys. Only accepted when signed by the account's own signing key for
   * exactly this link, so the server can neither forge nor replay it.
   * Returns null when there is none or it does not check out.
   */
  async function openLinkTrust(
    userId: string,
    privateKey: CryptoKey,
    sealed: SeresSealedIdentity,
    signerPubSign: string,
    devicePub?: string,
  ): Promise<unknown | null> {
    const trust = sealed?.trust;
    if (!trust || typeof trust.iv !== "string" || typeof trust.ct !== "string") return null;
    const pub = devicePub ?? linkPubByPriv.get(privateKey);
    if (!pub || !signerPubSign) return null;
    try {
      const key = await linkKey(privateKey, sealed.epub);
      const plain = await subtle.decrypt(
        { name: "AES-GCM", iv: fromB64(trust.iv), additionalData: linkTrustAad(userId, pub, sealed.epub) },
        key,
        fromB64(trust.ct),
      );
      const box = JSON.parse(decoder.decode(plain));
      if (box?.v !== 1 || typeof box.data !== "string" || typeof box.sig !== "string") return null;
      const ok = await subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        await importSignPublic(signerPubSign),
        fromB64(box.sig),
        linkTrustSigningInput(userId, pub, sealed.epub, box.data),
      );
      return ok ? JSON.parse(box.data) : null;
    } catch {
      return null;
    }
  }

  async function rewrapPrivateKeys(
    encPrivate: string,
    oldWrapKey: CryptoKey,
    newWrapKey: CryptoKey,
    context?: IdentityBindContext,
  ): Promise<string> {
    const raw = await decryptPrivateKeys(encPrivate, oldWrapKey, context);
    try {
      return await encryptPrivateKeys(raw.ecdh, raw.sign, newWrapKey, context, STORED_IDENTITY_VERSION, raw.kem);
    } finally {
      wipeRaw(raw);
    }
  }

  // --------------------------------------------------------------- storage
  // Unlocked keys are kept in IndexedDB as non-extractable CryptoKeys, so even
  // script running in the page can use but never export them.

  function openDb(): Promise<IDBDatabase> {
    return new Promise((resolve, reject) => {
      const request = indexedDB.open(DB_NAME, 1);
      request.onupgradeneeded = () => {
        request.result.createObjectStore(STORE, { keyPath: "userId" });
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => reject(request.error);
    });
  }

  async function withStore<T>(
    mode: IDBTransactionMode,
    action: (store: IDBObjectStore) => IDBRequest<T>,
  ): Promise<T> {
    const dbh = await openDb();
    try {
      return await new Promise<T>((resolve, reject) => {
        const tx = dbh.transaction(STORE, mode);
        const request = action(tx.objectStore(STORE));
        tx.oncomplete = () => resolve(request.result);
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error);
      });
    } finally {
      dbh.close();
    }
  }

  function stripTransfer(identity: SeresIdentity): SeresIdentity {
    return {
      userId: identity.userId,
      ecdhPriv: identity.ecdhPriv,
      signPriv: identity.signPriv,
      pubEcdh: identity.pubEcdh,
      pubSign: identity.pubSign,
      ...(identity.kem ? { kem: identity.kem } : {}),
    };
  }

  /** Same rule as the server: login names are matched trimmed and case-insensitive. */
  function normaliseLoginName(name: string): string {
    return String(name || "").trim().toLowerCase();
  }

  async function e2eeAccountKey(name: string): Promise<string | null> {
    const normalised = normaliseLoginName(name);
    if (!normalised) return null;
    const digest = await subtle.digest("SHA-256", encoder.encode("seres-e2ee-used\n" + normalised));
    const hex = Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, "0")).join("");
    return E2EE_USED_ACCOUNT_PREFIX + hex;
  }

  /** True if this browser still has the old browser-wide marker (not yet moved to an account). */
  function hasUnscopedE2eeState(): boolean {
    if (localStorage.getItem(E2EE_USED_KEY) === "1") return true;
    if (localStorage.getItem(E2EE_SCOPED_KEY) === "1") return false;
    for (let i = 0; i < localStorage.length; i++) {
      const key = localStorage.key(i);
      if (
        key &&
        (key.startsWith("seres-pins:") ||
          key.startsWith("seres-pin-keys:") ||
          key.startsWith("seres-pin-history:"))
      ) {
        return true;
      }
    }
    return false;
  }

  /**
   * Remembers that the account with these login names (username, email) uses
   * end-to-end encryption in this browser. The first call after the update also
   * moves the old browser-wide marker to this account.
   */
  async function markE2eeUsed(names: Array<string | null | undefined>): Promise<void> {
    try {
      let marked = false;
      for (const name of names) {
        const key = await e2eeAccountKey(name || "");
        if (!key) continue;
        localStorage.setItem(key, "1");
        marked = true;
      }
      if (marked) {
        localStorage.setItem(E2EE_SCOPED_KEY, "1");
        localStorage.removeItem(E2EE_USED_KEY);
      }
    } catch {
      /* storage unavailable */
    }
  }

  /**
   * Whether the account behind this login name already used end-to-end
   * encryption in this browser. Used to refuse a downgrade to the old
   * plaintext-password login. Other accounts in the same browser don't count.
   */
  async function hasUsedE2ee(nameomail: string): Promise<boolean> {
    try {
      if (hasUnscopedE2eeState()) return true;
      const key = await e2eeAccountKey(nameomail);
      if (key && localStorage.getItem(key) === "1") return true;
    } catch {
      /* storage unavailable */
    }
    return false;
  }

  async function saveIdentity(identity: SeresIdentity): Promise<void> {
    await withStore("readwrite", (store) => store.put(stripTransfer(identity)));
  }

  async function loadIdentity(userId: string): Promise<SeresIdentity | null> {
    try {
      const result = await withStore("readonly", (store) => store.get(userId));
      if (!result) return null;
      const clean = stripTransfer(result as SeresIdentity);
      if ("transfer" in (result as any)) {
        await saveIdentity(clean).catch(() => {});
      }
      return clean;
    } catch {
      return null;
    }
  }

  async function clearIdentities(): Promise<void> {
    // Expanded ML-KEM secret keys kept in memory for this page.
    for (const secret of kemSecretCache.values()) {
      secret.then((key) => key.fill(0)).catch(() => {});
    }
    kemSecretCache.clear();
    try {
      await withStore("readwrite", (store) => store.clear());
    } catch {
      /* nothing stored */
    }
  }

  // ------------------------------------------------------------ public keys

  const ecdhPublicCache = new Map<string, Promise<CryptoKey>>();
  const signPublicCache = new Map<string, Promise<CryptoKey>>();
  const pairKeyCache = new Map<string, Promise<CryptoKey>>();

  function importEcdhPublic(b64: string): Promise<CryptoKey> {
    let key = ecdhPublicCache.get(b64);
    if (!key) {
      key = subtle.importKey("spki", fromB64(b64), ECDH, false, []);
      ecdhPublicCache.set(b64, key);
    }
    return key;
  }

  function importSignPublic(b64: string): Promise<CryptoKey> {
    let key = signPublicCache.get(b64);
    if (!key) {
      key = subtle.importKey("spki", fromB64(b64), ECDSA, false, ["verify"]);
      signPublicCache.set(b64, key);
    }
    return key;
  }

  function pairKey(identity: SeresIdentity, otherPubEcdh: string): Promise<CryptoKey> {
    const cacheKey = identity.userId + "|" + otherPubEcdh;
    let key = pairKeyCache.get(cacheKey);
    if (!key) {
      key = (async () => {
        const pub = await importEcdhPublic(otherPubEcdh);
        const shared = await subtle.deriveBits(
          { name: "ECDH", public: pub },
          identity.ecdhPriv,
          256,
        );
        const hkdf = await subtle.importKey("raw", shared, "HKDF", false, ["deriveKey"]);
        return subtle.deriveKey(
          {
            name: "HKDF",
            hash: "SHA-256",
            salt: new Uint8Array(0),
            info: encoder.encode("seres-pair-v1"),
          },
          hkdf,
          { name: "AES-GCM", length: 256 },
          false,
          ["encrypt", "decrypt"],
        );
      })();
      pairKeyCache.set(cacheKey, key);
      key.catch(() => pairKeyCache.delete(cacheKey));
    }
    return key;
  }

  /**
   * Hybrid wrap key: HKDF over the ECDH secret and the ML-KEM secret, salted
   * with the ML-KEM public key and ciphertext, so an attacker needs both.
   */
  async function hybridWrapKey(
    identity: SeresIdentity,
    otherPubEcdh: string,
    kemSecret: Uint8Array,
    kemCipherText: Uint8Array,
    kemPub: string,
    label: "key" | "share",
    messageId: string,
    recipientId: string,
  ): Promise<CryptoKey> {
    const pub = await importEcdhPublic(otherPubEcdh);
    const shared = new Uint8Array(await subtle.deriveBits({ name: "ECDH", public: pub }, identity.ecdhPriv, 256));
    const ikm = new Uint8Array(shared.length + kemSecret.length);
    ikm.set(shared, 0);
    ikm.set(kemSecret, shared.length);
    shared.fill(0);
    try {
      const prefix = encoder.encode("seres-pq-v1\n");
      const pubBytes = fromB64(kemPub);
      const saltInput = new Uint8Array(prefix.length + pubBytes.length + kemCipherText.length);
      saltInput.set(prefix, 0);
      saltInput.set(pubBytes, prefix.length);
      saltInput.set(kemCipherText, prefix.length + pubBytes.length);
      const salt = await subtle.digest("SHA-256", saltInput);
      const hkdf = await subtle.importKey("raw", ikm, "HKDF", false, ["deriveKey"]);
      return await subtle.deriveKey(
        {
          name: "HKDF",
          hash: "SHA-256",
          salt,
          info: encoder.encode(["seres-pq-wrap-v1", label, messageId, recipientId].join("|")),
        },
        hkdf,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"],
      );
    } finally {
      ikm.fill(0);
    }
  }

  /** Sender side: a fresh ML-KEM encapsulation to the recipient, and the hybrid key from it. */
  async function hybridWrapKeyFor(
    identity: SeresIdentity,
    recipient: { id: string; pub_ecdh: string },
    recipientKemPub: string,
    label: "key" | "share",
    messageId: string,
  ): Promise<{ key: CryptoKey; kem: string }> {
    const { cipherText, sharedSecret } = SeresPQ!.encapsulate(fromB64(recipientKemPub));
    try {
      const key = await hybridWrapKey(
        identity,
        recipient.pub_ecdh,
        sharedSecret,
        cipherText,
        recipientKemPub,
        label,
        messageId,
        recipient.id,
      );
      return { key, kem: toB64(cipherText) };
    } finally {
      sharedSecret.fill(0);
    }
  }

  /** Recipient side: opens the ML-KEM ciphertext with this account's key. */
  async function hybridUnwrapKey(
    identity: SeresIdentity,
    otherPubEcdh: string,
    kemB64: string,
    label: "key" | "share",
    messageId: string,
  ): Promise<CryptoKey> {
    if (!identity.kem) throw new Error("This device has no post-quantum key");
    const cipherText = fromB64(kemB64);
    if (cipherText.length !== KEM_CIPHERTEXT_BYTES) throw new Error("Invalid ML-KEM ciphertext");
    const secret = SeresPQ!.decapsulate(cipherText, await kemSecretKey(identity.kem));
    try {
      return await hybridWrapKey(identity, otherPubEcdh, secret, cipherText, identity.kem.pub, label, messageId, identity.userId);
    } finally {
      secret.fill(0);
    }
  }

  /** Hex fingerprint of a user's identity keys. */
  async function fingerprint(pubEcdh: string, pubSign: string): Promise<string> {
    const digest = await subtle.digest(
      "SHA-256",
      encoder.encode("seres-fp-v1|" + pubEcdh + "|" + pubSign),
    );
    return Array.from(new Uint8Array(digest))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  }

  /** 60 digit security code two people can compare, like WhatsApp/Signal. */
  async function safetyNumber(fpA: string, fpB: string): Promise<string> {
    const [first, second] = [fpA, fpB].sort();
    const digest = new Uint8Array(
      await subtle.digest("SHA-512", encoder.encode("seres-safety-v1|" + first + "|" + second)),
    );
    const groups: string[] = [];
    for (let i = 0; i < 12; i++) {
      const value =
        ((digest[i * 4] << 24) |
          (digest[i * 4 + 1] << 16) |
          (digest[i * 4 + 2] << 8) |
          digest[i * 4 + 3]) >>>
        0;
      groups.push(String(value % 100000).padStart(5, "0"));
    }
    return groups.join(" ");
  }

  // --------------------------------------------------------------- messages

  function signingInput(
    chatId: string,
    messageId: string,
    senderId: string,
    iv: string,
    ct: string,
    keys: Record<string, { iv: string; k: string }>,
  ): Uint8Array<ArrayBuffer> {
    const wrapped = Object.keys(keys)
      .sort()
      .map((id) => id + ":" + keys[id].iv + ":" + keys[id].k)
      .join(",");
    return encoder.encode(
      ["seres-sig-v1", chatId, messageId, senderId, iv, ct, wrapped].join("\n"),
    );
  }

  function contentAad(chatId: string, messageId: string, senderId: string) {
    return encoder.encode(["seres-msg-v1", chatId, messageId, senderId].join("|"));
  }

  function keyAad(messageId: string, recipientId: string) {
    return encoder.encode(["seres-key-v1", messageId, recipientId].join("|"));
  }

  function shareAad(messageId: string, recipientId: string) {
    return encoder.encode(["seres-share-v1", messageId, recipientId].join("|"));
  }

  async function encryptMessage(
    identity: SeresIdentity,
    chatId: string,
    messageId: string,
    content: object,
    members: SeresPublicKeys[],
  ): Promise<SeresEnvelope> {
    const messageKey = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, [
      "encrypt",
    ]);
    const rawKey = new Uint8Array(await subtle.exportKey("raw", messageKey));
    const iv = randomBytes(12);
    const ct = await subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: contentAad(chatId, messageId, identity.userId) },
      messageKey,
      encoder.encode(JSON.stringify(content)),
    );
    const keys: Record<string, { iv: string; k: string }> = {};
    const kem: Record<string, string> = {};
    try {
      for (const member of members) {
        const wrapIv = randomBytes(12);
        const kemPub = await verifiedKemPub(member);
        let wrapKey: CryptoKey;
        if (kemPub) {
          const hybrid = await hybridWrapKeyFor(identity, member, kemPub, "key", messageId);
          wrapKey = hybrid.key;
          kem[member.id] = hybrid.kem;
        } else {
          wrapKey = await pairKey(identity, member.pub_ecdh);
        }
        const wrapped = await subtle.encrypt(
          { name: "AES-GCM", iv: wrapIv, additionalData: keyAad(messageId, member.id) },
          wrapKey,
          rawKey,
        );
        keys[member.id] = { iv: toB64(wrapIv), k: toB64(wrapped) };
      }
    } finally {
      rawKey.fill(0);
    }
    const ivB64 = toB64(iv);
    const ctB64 = toB64(ct);
    const sig = await subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      identity.signPriv,
      signingInput(chatId, messageId, identity.userId, ivB64, ctB64, keys),
    );
    const envelope: SeresEnvelope = { v: 1, iv: ivB64, ct: ctB64, sig: toB64(sig), keys };
    if (Object.keys(kem).length) envelope.kem = kem;
    return envelope;
  }

  /** True when the key of this message for this account was wrapped post-quantum. */
  function isPostQuantum(envelope: SeresEnvelope | null | undefined, userId: string): boolean {
    const kem = envelope?.kem;
    return !!kem && typeof kem === "object" && Object.prototype.hasOwnProperty.call(kem, userId) && typeof kem[userId] === "string";
  }

  async function verifyEnvelope(chatId: string, messageId: string, sender: SeresPublicKeys, envelope: SeresEnvelope) {
    const verified = await subtle.verify(
      { name: "ECDSA", hash: "SHA-256" },
      await importSignPublic(sender.pub_sign),
      fromB64(envelope.sig),
      signingInput(chatId, messageId, sender.id, envelope.iv, envelope.ct, envelope.keys),
    );
    if (!verified) throw new Error("Invalid signature");
  }

  /** The raw message key: from a shared key (trying multiple if present), or from the envelope. */
  async function messageKeyBytes(
    identity: SeresIdentity,
    messageId: string,
    sender: SeresPublicKeys,
    envelope: SeresEnvelope,
    share?: SeresSharedKey | SeresSharedKey[] | null,
  ): Promise<ArrayBuffer> {
    const shares = Array.isArray(share) ? share : share ? [share] : [];
    for (const entry of shares) {
      if (!entry || !entry.from_pub || !entry.iv || !entry.k) continue;
      try {
        const key =
          typeof entry.kem === "string" && entry.kem
            ? await hybridUnwrapKey(identity, entry.from_pub, entry.kem, "share", messageId)
            : await pairKey(identity, entry.from_pub);
        return await subtle.decrypt(
          { name: "AES-GCM", iv: fromB64(entry.iv), additionalData: shareAad(messageId, identity.userId) },
          key,
          fromB64(entry.k),
        );
      } catch {
        // Ignore invalid/poisoned share and try the next share or envelope key.
      }
    }
    if (envelope.keys && Object.prototype.hasOwnProperty.call(envelope.keys, identity.userId)) {
      const mine = envelope.keys[identity.userId];
      if (mine) {
        const key = isPostQuantum(envelope, identity.userId)
          ? await hybridUnwrapKey(identity, sender.pub_ecdh, envelope.kem![identity.userId], "key", messageId)
          : await pairKey(identity, sender.pub_ecdh);
        return subtle.decrypt(
          { name: "AES-GCM", iv: fromB64(mine.iv), additionalData: keyAad(messageId, identity.userId) },
          key,
          fromB64(mine.k),
        );
      }
    }
    throw new Error("Message was not encrypted for this account");
  }

  async function decryptMessage(
    identity: SeresIdentity,
    chatId: string,
    messageId: string,
    sender: SeresPublicKeys,
    envelope: SeresEnvelope,
    share?: SeresSharedKey | SeresSharedKey[] | null,
  ): Promise<any> {
    await verifyEnvelope(chatId, messageId, sender, envelope);
    const rawKey = await messageKeyBytes(identity, messageId, sender, envelope, share);
    const messageKey = await subtle.importKey("raw", rawKey, "AES-GCM", false, ["decrypt"]);
    const plain = await subtle.decrypt(
      {
        name: "AES-GCM",
        iv: fromB64(envelope.iv),
        additionalData: contentAad(chatId, messageId, sender.id),
      },
      messageKey,
      fromB64(envelope.ct),
    );
    return JSON.parse(decoder.decode(plain));
  }

  /** Wraps the key of a message this account can read for someone who reset their keys. */
  async function shareMessageKey(
    identity: SeresIdentity,
    chatId: string,
    messageId: string,
    sender: SeresPublicKeys,
    envelope: SeresEnvelope,
    recipient: { id: string; pub_ecdh: string; pub_sign?: string | null; pub_kem?: string | null; kem_sig?: string | null },
    ownShare?: SeresSharedKey | SeresSharedKey[] | null,
  ): Promise<{ iv: string; k: string; kem?: string }> {
    if (!envelope.keys || !Object.prototype.hasOwnProperty.call(envelope.keys, recipient.id)) {
      throw new Error("Recipient is not in message envelope");
    }
    // Never pass on a message whose signature doesn't hold.
    await verifyEnvelope(chatId, messageId, sender, envelope);
    const rawKey = new Uint8Array(await messageKeyBytes(identity, messageId, sender, envelope, ownShare));
    try {
      const iv = randomBytes(12);
      const kemPub = await verifiedKemPub(recipient);
      const hybrid = kemPub ? await hybridWrapKeyFor(identity, recipient, kemPub, "share", messageId) : null;
      const wrapped = await subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: shareAad(messageId, recipient.id) },
        hybrid ? hybrid.key : await pairKey(identity, recipient.pub_ecdh),
        rawKey,
      );
      return hybrid ? { iv: toB64(iv), k: toB64(wrapped), kem: hybrid.kem } : { iv: toB64(iv), k: toB64(wrapped) };
    } finally {
      rawKey.fill(0);
    }
  }

  // ------------------------------------------------------------------ calls
  // The audio of a call is encrypted by WebRTC (DTLS-SRTP). Its connection
  // offer contains the fingerprint of that encryption; signing it with the
  // account key means the server can't swap in its own and listen in.

  function callSigningInput(callId: string, fromId: string, toId: string, kind: string, sdp: string) {
    return encoder.encode(["seres-call-v1", callId, fromId, toId, kind, sdp].join("\n"));
  }

  async function signCall(identity: SeresIdentity, callId: string, toId: string, kind: string, sdp: string) {
    const sig = await subtle.sign(
      { name: "ECDSA", hash: "SHA-256" },
      identity.signPriv,
      callSigningInput(callId, identity.userId, toId, kind, sdp),
    );
    return toB64(sig);
  }

  async function verifyCall(
    fromPubSign: string,
    callId: string,
    fromId: string,
    toId: string,
    kind: string,
    sdp: string,
    sig: string,
  ): Promise<boolean> {
    try {
      return await subtle.verify(
        { name: "ECDSA", hash: "SHA-256" },
        await importSignPublic(fromPubSign),
        fromB64(sig),
        callSigningInput(callId, fromId, toId, kind, sdp),
      );
    } catch {
      return false;
    }
  }

  // ----------------------------------------------------------- backup codes
  // Each code looks like "K7QF-2M9X-HP4C-ZT8B". The first group is a public
  // "slot" so the server can find the code; all 16 characters (80 bits) go
  // through the same key derivation as a password. The private keys are
  // encrypted once per code, so any unused code can unlock the account.

  const CODE_ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"; // no 0/O, 1/I
  const RECOVERY_ITERATIONS = 100000;
  const RECOVERY_CODE_COUNT = 10;

  function randomCode(): string {
    // 256 is a multiple of 32, so taking the byte modulo 32 is unbiased.
    const chars = Array.from(randomBytes(16), (b) => CODE_ALPHABET[b % 32]).join("");
    return chars.match(/.{4}/g)!.join("-");
  }

  /** Accepts codes with or without dashes, spaces or lower case. */
  function normalizeCode(input: string): { slot: string; code: string } | null {
    const plain = input.toUpperCase().replace(/[\s-]/g, "");
    if (plain.length !== 16 || [...plain].some((c) => !CODE_ALPHABET.includes(c))) return null;
    return { slot: plain.slice(0, 4), code: plain.match(/.{4}/g)!.join("-") };
  }

  /** Derives the server check value and the key-wrapping key of a code. */
  function deriveCodeKeys(code: string, saltB64: string) {
    return deriveAccountKeys(code, saltB64, RECOVERY_ITERATIONS);
  }

  /**
   * Makes 10 new codes for the private keys in encPrivate (unlocked with wrapKey).
   * Returns the codes to show once and what the server stores for them.
   */
  async function createRecoveryCodes(encPrivate: string, wrapKey: CryptoKey, context?: IdentityBindContext) {
    const raw = await decryptPrivateKeys(encPrivate, wrapKey, context);
    try {
      const codes: string[] = [];
      const slots = new Set<string>();
      while (codes.length < RECOVERY_CODE_COUNT) {
        const code = randomCode();
        if (slots.has(code.slice(0, 4))) continue;
        slots.add(code.slice(0, 4));
        codes.push(code);
      }
      const stored = await Promise.all(
        codes.map(async (code) => {
          const salt = newSalt();
          const keys = await deriveCodeKeys(code, salt);
          return {
            slot: code.slice(0, 4),
            kdf_salt: salt,
            auth_hash: keys.authHash,
            enc_private: await encryptPrivateKeys(
              raw.ecdh,
              raw.sign,
              keys.wrapKey,
              { pubEcdh: context?.pubEcdh, pubSign: context?.pubSign },
              STORED_IDENTITY_VERSION,
              raw.kem,
            ),
          };
        }),
      );
      return { codes, stored };
    } finally {
      wipeRaw(raw);
    }
  }

  // ------------------------------------------------------------ attachments
  // Each file gets its own random AES-256-GCM key. The key and IV are put into
  // the (encrypted and signed) message, the server only stores the ciphertext.

  const FILE_AAD = encoder.encode("seres-file-v1");

  async function encryptFile(data: ArrayBuffer): Promise<{ data: ArrayBuffer; key: string; iv: string }> {
    const key = await subtle.generateKey({ name: "AES-GCM", length: 256 }, true, ["encrypt"]);
    const iv = randomBytes(12);
    const ct = await subtle.encrypt({ name: "AES-GCM", iv, additionalData: FILE_AAD }, key, data);
    const raw = await subtle.exportKey("raw", key);
    return { data: ct, key: toB64(raw), iv: toB64(iv) };
  }

  async function decryptFile(data: ArrayBuffer, keyB64: string, ivB64: string): Promise<ArrayBuffer> {
    const key = await subtle.importKey("raw", fromB64(keyB64), "AES-GCM", false, ["decrypt"]);
    return subtle.decrypt({ name: "AES-GCM", iv: fromB64(ivB64), additionalData: FILE_AAD }, key, data);
  }

  return {
    DEFAULT_ITERATIONS,
    normalizeCode,
    deriveCodeKeys,
    createRecoveryCodes,
    encryptFile,
    decryptFile,
    newSalt,
    deriveAccountKeys,
    encryptPrivateKeys,
    decryptPrivateKeys,
    identityFromRaw,
    createKeyBundle,
    unlockIdentity,
    unlockIdentityWithKem,
    kemPublic,
    newLinkKeyPair,
    isValidLinkParam,
    ctEqual,
    newLinkNonce,
    linkPubHash,
    linkSasCommit,
    linkSasCode,
    linkSasBinding,
    linkOfferClaimMac,
    linkOfferBinding,
    sealPrivateKeys,
    openSealedIdentity,
    openLinkTrust,
    rewrapPrivateKeys,
    saveIdentity,
    loadIdentity,
    clearIdentities,
    markE2eeUsed,
    hasUsedE2ee,
    fingerprint,
    safetyNumber,
    encryptMessage,
    decryptMessage,
    isPostQuantum,
    shareMessageKey,
    signCall,
    verifyCall,
  };
})();

(window as any).SeresCrypto = SeresCrypto;
