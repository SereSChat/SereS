//! End-to-end encryption, byte-for-byte compatible with the web client
//! (`src/frontend/crypto.ts`) and the iOS app.
//!
//! - Account: PBKDF2-SHA256(password) -> HKDF -> "auth hash" for the server and
//!   an AES-256-GCM key that unwraps the private keys (format 1 and 2).
//! - Keys: P-256 ECDH + ECDSA, public keys as SPKI, private keys as PKCS#8
//!   (both base64), signatures as r||s (64 bytes) like WebCrypto.
//! - Messages: one AES-256-GCM key per message, wrapped for every member with
//!   HKDF(ECDH(sender, member)), the envelope signed with ECDSA.
//! - Linking a device: ECDH with the new device's key, sealed format 2
//!   (signed, bound to account and device) or format 3 (also bound to the
//!   session SAS/offer binding).
//! - Post-quantum (hybrid): the account also has an ML-KEM-768 key (seed in
//!   enc_private). For members whose devices all hold one, the message key is
//!   wrapped with HKDF(ECDH secret || ML-KEM secret), like the web client.

use std::collections::BTreeMap;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Nonce,
};
use base64::{
    alphabet,
    engine::{general_purpose::STANDARD, DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig},
    Engine,
};
use hkdf::Hkdf;
use ml_kem::{
    array::Array, Ciphertext, Decapsulate, DecapsulationKey, EncapsulationKey, Key, KeyExport,
    MlKem768,
};
use p256::{
    ecdsa::{
        signature::{Signer, Verifier},
        Signature, SigningKey, VerifyingKey,
    },
    pkcs8::{DecodePrivateKey, DecodePublicKey, EncodePrivateKey, EncodePublicKey},
    PublicKey, SecretKey,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha512};
use zeroize::{Zeroize, Zeroizing};

pub const DEFAULT_ITERATIONS: u32 = 600_000;
const MIN_ITERATIONS: u32 = 100_000;
const MAX_ITERATIONS: u32 = 5_000_000;
const MIN_SALT_BYTES: usize = 16;
pub const RECOVERY_ITERATIONS: u32 = 100_000;
const CODE_ALPHABET: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
const KEM_SEED_BYTES: usize = 64;
const KEM_PUBLIC_BYTES: usize = 1184;
const KEM_CIPHERTEXT_BYTES: usize = 1088;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CryptoError(pub &'static str);

impl std::fmt::Display for CryptoError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for CryptoError {}

pub type Result<T> = std::result::Result<T, CryptoError>;

// ------------------------------------------------------------------ base64

/// Like the web client's `fromB64`: standard or URL-safe alphabet, padding optional.
const FORGIVING: GeneralPurpose = GeneralPurpose::new(
    &alphabet::STANDARD,
    GeneralPurposeConfig::new()
        .with_decode_padding_mode(DecodePaddingMode::Indifferent)
        .with_decode_allow_trailing_bits(true),
);

pub fn to_b64(data: &[u8]) -> String {
    STANDARD.encode(data)
}

pub fn to_b64url(data: &[u8]) -> String {
    to_b64(data)
        .replace('+', "-")
        .replace('/', "_")
        .trim_end_matches('=')
        .to_string()
}

pub fn from_b64(value: &str) -> Result<Vec<u8>> {
    let cleaned: String = value
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .map(|c| match c {
            '-' => '+',
            '_' => '/',
            c => c,
        })
        .collect();
    FORGIVING
        .decode(cleaned.as_bytes())
        .map_err(|_| CryptoError("Invalid base64"))
}

pub fn random_bytes<const N: usize>() -> [u8; N] {
    // Every byte comes straight from the system RNG.
    std::array::from_fn(|_| OsRng.next_u32().to_le_bytes()[0])
}

pub fn new_salt() -> String {
    to_b64(&random_bytes::<16>())
}

// ----------------------------------------------------------------- AES-GCM

#[allow(deprecated)]
pub(crate) fn aes_encrypt(key: &[u8], iv: &[u8], aad: &[u8], plain: &[u8]) -> Result<Vec<u8>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError("Invalid key"))?;
    if iv.len() != 12 {
        return Err(CryptoError("Invalid IV"));
    }
    cipher
        .encrypt(Nonce::from_slice(iv), Payload { msg: plain, aad })
        .map_err(|_| CryptoError("Encryption failed"))
}

#[allow(deprecated)]
pub(crate) fn aes_decrypt(
    key: &[u8],
    iv: &[u8],
    aad: &[u8],
    ct: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let cipher = Aes256Gcm::new_from_slice(key).map_err(|_| CryptoError("Invalid key"))?;
    if iv.len() != 12 {
        return Err(CryptoError("Invalid IV"));
    }
    cipher
        .decrypt(Nonce::from_slice(iv), Payload { msg: ct, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError("Decryption failed"))
}

fn hkdf32(ikm: &[u8], info: &[u8]) -> Zeroizing<[u8; 32]> {
    // WebCrypto's empty salt is the same as HKDF without salt (HashLen zeros).
    let hk = Hkdf::<Sha256>::new(Some(&[]), ikm);
    let mut out = Zeroizing::new([0u8; 32]);
    hk.expand(info, out.as_mut())
        .expect("32 bytes is a valid HKDF length");
    out
}

fn sha256(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

/// RFC 2104 HMAC-SHA256 using `sha2::Sha256` directly to avoid new dependencies.
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    const BLOCK: usize = 64;
    let mut padded = Zeroizing::new([0u8; BLOCK]);
    if key.len() > BLOCK {
        let hashed = sha256(key);
        padded[..32].copy_from_slice(&hashed);
    } else {
        padded[..key.len()].copy_from_slice(key);
    }
    let mut ipad = Zeroizing::new([0x36u8; BLOCK]);
    let mut opad = Zeroizing::new([0x5cu8; BLOCK]);
    for i in 0..BLOCK {
        ipad[i] ^= padded[i];
        opad[i] ^= padded[i];
    }
    let mut inner = Sha256::new();
    inner.update(&*ipad);
    inner.update(message);
    let inner_hash = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(&*opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

// ------------------------------------------------------------------- keys

fn import_ecdh_public(b64: &str) -> Result<PublicKey> {
    PublicKey::from_public_key_der(&from_b64(b64)?).map_err(|_| CryptoError("Invalid public key"))
}

fn import_sign_public(b64: &str) -> Result<VerifyingKey> {
    VerifyingKey::from_public_key_der(&from_b64(b64)?)
        .map_err(|_| CryptoError("Invalid public key"))
}

fn spki_of(secret: &SecretKey) -> Result<String> {
    let der = secret
        .public_key()
        .to_public_key_der()
        .map_err(|_| CryptoError("Invalid key"))?;
    Ok(to_b64(der.as_bytes()))
}

fn ecdh_shared(secret: &SecretKey, public: &PublicKey) -> Zeroizing<[u8; 32]> {
    let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), public.as_affine());
    let mut out = Zeroizing::new([0u8; 32]);
    out.copy_from_slice(shared.raw_secret_bytes());
    out
}

fn sign(key: &SecretKey, data: &[u8]) -> String {
    let signing = SigningKey::from(key);
    let sig: Signature = signing.sign(data);
    to_b64(&sig.to_bytes())
}

fn verify(pub_sign: &str, data: &[u8], sig_b64: &str) -> bool {
    let Ok(key) = import_sign_public(pub_sign) else {
        return false;
    };
    let Ok(bytes) = from_b64(sig_b64) else {
        return false;
    };
    let Ok(sig) = Signature::from_slice(&bytes) else {
        return false;
    };
    // WebCrypto accepts both forms of s; so do we.
    let sig = sig.normalize_s().unwrap_or(sig);
    key.verify(data, &sig).is_ok()
}

/// The account's ML-KEM-768 key: seed (d || z, FIPS 203) and what is published.
#[derive(Clone)]
pub struct KemKey {
    seed: Zeroizing<[u8; KEM_SEED_BYTES]>,
    /// Public (encapsulation) key, base64.
    pub public: String,
    /// ECDSA signature by the account's signing key over the ECDH and ML-KEM public keys.
    pub sig: String,
}

impl KemKey {
    fn decapsulation_key(&self) -> DecapsulationKey<MlKem768> {
        DecapsulationKey::<MlKem768>::from_seed(Array::from(*self.seed))
    }
}

/// The unlocked account: who it is and its private keys.
#[derive(Clone)]
pub struct Identity {
    pub user_id: String,
    pub pub_ecdh: String,
    pub pub_sign: String,
    ecdh: SecretKey,
    sign: SecretKey,
    /// The PKCS#8 bytes as they came (re-sealed unchanged for a new device).
    ecdh_pkcs8: Zeroizing<Vec<u8>>,
    sign_pkcs8: Zeroizing<Vec<u8>>,
    kem: Option<KemKey>,
}

impl std::fmt::Debug for Identity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Identity")
            .field("user_id", &self.user_id)
            .finish_non_exhaustive()
    }
}

/// What is kept on disk (protected by Windows) to stay logged in.
#[derive(Serialize, Deserialize)]
pub struct StoredIdentity {
    pub user_id: String,
    pub pub_ecdh: String,
    pub pub_sign: String,
    pub ecdh: String,
    pub sign: String,
    /// ML-KEM seed (base64), if the account has one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem: Option<String>,
}

impl Drop for StoredIdentity {
    fn drop(&mut self) {
        self.ecdh.zeroize();
        self.sign.zeroize();
        if let Some(kem) = self.kem.as_mut() {
            kem.zeroize();
        }
    }
}

impl Identity {
    /// Checks that the private keys belong to the account's public keys.
    pub fn from_raw(
        user_id: &str,
        ecdh_pkcs8: &[u8],
        sign_pkcs8: &[u8],
        pub_ecdh: &str,
        pub_sign: &str,
    ) -> Result<Self> {
        let ecdh = SecretKey::from_pkcs8_der(ecdh_pkcs8)
            .map_err(|_| CryptoError("Invalid private key"))?;
        let sign = SecretKey::from_pkcs8_der(sign_pkcs8)
            .map_err(|_| CryptoError("Invalid private key"))?;
        if spki_of(&ecdh)? != pub_ecdh || spki_of(&sign)? != pub_sign {
            return Err(CryptoError(
                "Decrypted private keys do not match public keys",
            ));
        }
        Ok(Self {
            user_id: user_id.to_string(),
            pub_ecdh: pub_ecdh.to_string(),
            pub_sign: pub_sign.to_string(),
            ecdh,
            sign,
            ecdh_pkcs8: Zeroizing::new(ecdh_pkcs8.to_vec()),
            sign_pkcs8: Zeroizing::new(sign_pkcs8.to_vec()),
            kem: None,
        })
    }

    /// Adds the ML-KEM key from its seed (ignored unless exactly 64 bytes).
    pub fn with_kem_seed(mut self, seed: Option<&[u8]>) -> Self {
        self.kem = seed
            .filter(|s| s.len() == KEM_SEED_BYTES)
            .map(|s| self.kem_from_seed(s));
        self
    }

    fn kem_from_seed(&self, seed: &[u8]) -> KemKey {
        let mut bytes = Zeroizing::new([0u8; KEM_SEED_BYTES]);
        bytes.copy_from_slice(seed);
        let dk = DecapsulationKey::<MlKem768>::from_seed(Array::from(*bytes));
        let public = to_b64(dk.encapsulation_key().to_bytes().as_slice());
        let sig = sign(&self.sign, &kem_signing_input(&self.pub_ecdh, &public));
        KemKey {
            seed: bytes,
            public,
            sig,
        }
    }

    /// The ML-KEM key, if this device has one.
    pub fn kem(&self) -> Option<&KemKey> {
        self.kem.as_ref()
    }

    /// Forgets the ML-KEM key (when it could not be stored on the server).
    pub fn drop_kem(&mut self) {
        self.kem = None;
    }

    fn kem_seed_b64(&self) -> Option<Zeroizing<String>> {
        self.kem
            .as_ref()
            .map(|k| Zeroizing::new(to_b64(k.seed.as_slice())))
    }

    pub fn to_stored(&self) -> StoredIdentity {
        StoredIdentity {
            user_id: self.user_id.clone(),
            pub_ecdh: self.pub_ecdh.clone(),
            pub_sign: self.pub_sign.clone(),
            ecdh: to_b64(&self.ecdh_pkcs8),
            sign: to_b64(&self.sign_pkcs8),
            kem: self.kem_seed_b64().map(|s| s.to_string()),
        }
    }

    pub fn from_stored(stored: &StoredIdentity) -> Result<Self> {
        let ecdh = Zeroizing::new(from_b64(&stored.ecdh)?);
        let sign = Zeroizing::new(from_b64(&stored.sign)?);
        let kem = stored
            .kem
            .as_deref()
            .and_then(|k| from_b64(k).ok())
            .map(Zeroizing::new);
        Ok(Self::from_raw(
            &stored.user_id,
            &ecdh,
            &sign,
            &stored.pub_ecdh,
            &stored.pub_sign,
        )?
        .with_kem_seed(kem.as_deref().map(Vec::as_slice)))
    }

    fn pair_key(&self, other_pub_ecdh: &str) -> Result<Zeroizing<[u8; 32]>> {
        let public = import_ecdh_public(other_pub_ecdh)?;
        Ok(hkdf32(&*ecdh_shared(&self.ecdh, &public), b"seres-pair-v1"))
    }

    pub fn fingerprint(&self) -> String {
        fingerprint(&self.pub_ecdh, &self.pub_sign)
    }
}

// ---------------------------------------------------------------- account

pub struct AccountKeys {
    pub auth_hash: String,
    pub wrap_key: Zeroizing<[u8; 32]>,
}

pub fn derive_account_keys(password: &str, salt_b64: &str, iterations: u32) -> Result<AccountKeys> {
    if !(MIN_ITERATIONS..=MAX_ITERATIONS).contains(&iterations) {
        return Err(CryptoError("Invalid KDF iterations"));
    }
    derive_account_keys_unchecked(password, salt_b64, iterations)
}

/// Without the iteration limits (recovery codes use 100,000; tests use fewer).
pub fn derive_account_keys_unchecked(
    password: &str,
    salt_b64: &str,
    iterations: u32,
) -> Result<AccountKeys> {
    let salt = from_b64(salt_b64)?;
    if salt.len() < MIN_SALT_BYTES {
        return Err(CryptoError("Invalid KDF salt"));
    }
    let mut master = Zeroizing::new([0u8; 32]);
    pbkdf2::pbkdf2_hmac::<Sha256>(password.as_bytes(), &salt, iterations, master.as_mut());
    let auth = hkdf32(&*master, b"seres-auth-v1");
    let wrap_key = hkdf32(&*master, b"seres-keywrap-v1");
    Ok(AccountKeys {
        auth_hash: to_b64(&*auth),
        wrap_key,
    })
}

#[derive(Deserialize)]
struct IdentityBlob {
    v: Option<u8>,
    #[serde(default)]
    unbound: bool,
    iv: String,
    ct: String,
}

#[derive(Serialize, Deserialize)]
struct RawKeys {
    ecdh: String,
    sign: String,
    /// ML-KEM seed; older apps ignore it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    kem: Option<String>,
}

impl Drop for RawKeys {
    fn drop(&mut self) {
        self.ecdh.zeroize();
        self.sign.zeroize();
        if let Some(kem) = self.kem.as_mut() {
            kem.zeroize();
        }
    }
}

fn kem_seed_of(value: Option<&str>) -> Option<Zeroizing<Vec<u8>>> {
    value
        .and_then(|v| from_b64(v).ok())
        .filter(|v| v.len() == KEM_SEED_BYTES)
        .map(Zeroizing::new)
}

fn identity_aad(user_id: &str, pub_ecdh: &str, pub_sign: &str, unbound: bool) -> Vec<u8> {
    let who = if unbound { "unbound" } else { user_id };
    ["seres-identity-v2", who, pub_ecdh, pub_sign]
        .join("|")
        .into_bytes()
}

/// Opens `enc_private` (format 1 or 2) and checks the keys against the public keys.
pub fn unlock_identity(
    user_id: &str,
    enc_private: &str,
    wrap_key: &[u8],
    pub_ecdh: &str,
    pub_sign: &str,
) -> Result<Identity> {
    let blob: IdentityBlob =
        serde_json::from_str(enc_private).map_err(|_| CryptoError("Invalid identity"))?;
    let aad = match blob.v {
        Some(2) => {
            if !blob.unbound && user_id.is_empty() {
                return Err(CryptoError("Missing userId for identity decryption"));
            }
            identity_aad(user_id, pub_ecdh, pub_sign, blob.unbound)
        }
        Some(1) | None => b"seres-identity-v1".to_vec(),
        _ => return Err(CryptoError("Unsupported identity version")),
    };
    let plain = aes_decrypt(wrap_key, &from_b64(&blob.iv)?, &aad, &from_b64(&blob.ct)?)?;
    let keys: RawKeys =
        serde_json::from_slice(&plain).map_err(|_| CryptoError("Invalid identity"))?;
    let ecdh = Zeroizing::new(from_b64(&keys.ecdh)?);
    let sign = Zeroizing::new(from_b64(&keys.sign)?);
    let kem = kem_seed_of(keys.kem.as_deref());
    Ok(
        Identity::from_raw(user_id, &ecdh, &sign, pub_ecdh, pub_sign)?
            .with_kem_seed(kem.as_deref().map(Vec::as_slice)),
    )
}

/// Password login: unlocks the keys and makes sure the account has an ML-KEM
/// key. When enc_private has none yet, it takes the one this device still has
/// for the published key, or makes a new one, and returns the new enc_private
/// to store (with the password proof).
pub fn unlock_identity_with_kem(
    user_id: &str,
    enc_private: &str,
    wrap_key: &[u8],
    pub_ecdh: &str,
    pub_sign: &str,
    published_kem: Option<&str>,
    previous: Option<&Identity>,
) -> Result<(Identity, Option<String>)> {
    let identity = unlock_identity(user_id, enc_private, wrap_key, pub_ecdh, pub_sign)?;
    if identity.kem.is_some() {
        return Ok((identity, None));
    }
    let reuse = previous
        .filter(|p| p.user_id == user_id && p.pub_ecdh == pub_ecdh)
        .and_then(|p| p.kem.as_ref())
        .filter(|k| published_kem == Some(k.public.as_str()))
        .map(|k| Zeroizing::new(k.seed.to_vec()));
    let seed = reuse.unwrap_or_else(|| Zeroizing::new(random_bytes::<KEM_SEED_BYTES>().to_vec()));
    let identity = identity.with_kem_seed(Some(&seed));
    let updated = encrypt_private_keys(&identity, wrap_key)?;
    Ok((identity, Some(updated)))
}

/// Opens keys locked with one key (a backup code) so they can be locked with
/// another one. The identity has no account id here: backup codes store the
/// keys in the form that is not bound to one.
pub fn rewrap_private_keys<T>(
    enc_private: &str,
    old_wrap_key: &[u8],
    pub_ecdh: &str,
    pub_sign: &str,
    seal: impl FnOnce(&Identity) -> Result<(String, T)>,
) -> Result<(String, T)> {
    let identity = unlock_identity("", enc_private, old_wrap_key, pub_ecdh, pub_sign)?;
    seal(&identity)
}

/// Encrypts the private keys in format 1 (what the server stores for now; the apps only read format 1).
pub fn encrypt_private_keys(identity: &Identity, wrap_key: &[u8]) -> Result<String> {
    let plain = Zeroizing::new(
        serde_json::to_vec(&RawKeys {
            ecdh: to_b64(&identity.ecdh_pkcs8),
            sign: to_b64(&identity.sign_pkcs8),
            kem: identity.kem_seed_b64().map(|s| s.to_string()),
        })
        .map_err(|_| CryptoError("Encoding failed"))?,
    );
    let iv = random_bytes::<12>();
    let ct = aes_encrypt(wrap_key, &iv, b"seres-identity-v1", &plain)?;
    Ok(serde_json::json!({"v": 1, "iv": to_b64(&iv), "ct": to_b64(&ct)}).to_string())
}

/// What the server stores for a new account (or an account from before E2EE).
#[derive(Debug, Serialize)]
pub struct KeyBundle {
    pub pub_ecdh: String,
    pub pub_sign: String,
    pub enc_private: String,
}

pub fn generate_identity(user_id: &str) -> Result<Identity> {
    let ecdh = SecretKey::random(&mut OsRng);
    let sign = SecretKey::random(&mut OsRng);
    let ecdh_pkcs8 = ecdh
        .to_pkcs8_der()
        .map_err(|_| CryptoError("Key export failed"))?;
    let sign_pkcs8 = sign
        .to_pkcs8_der()
        .map_err(|_| CryptoError("Key export failed"))?;
    let pub_ecdh = spki_of(&ecdh)?;
    let pub_sign = spki_of(&sign)?;
    let kem_seed = Zeroizing::new(random_bytes::<KEM_SEED_BYTES>());
    Ok(Identity::from_raw(
        user_id,
        ecdh_pkcs8.as_bytes(),
        sign_pkcs8.as_bytes(),
        &pub_ecdh,
        &pub_sign,
    )?
    .with_kem_seed(Some(kem_seed.as_slice())))
}

pub fn create_key_bundle(wrap_key: &[u8]) -> Result<(KeyBundle, Identity)> {
    let identity = generate_identity("")?;
    let bundle = KeyBundle {
        pub_ecdh: identity.pub_ecdh.clone(),
        pub_sign: identity.pub_sign.clone(),
        enc_private: encrypt_private_keys(&identity, wrap_key)?,
    };
    Ok((bundle, identity))
}

// ---------------------------------------------------------------- linking

const LINK_INFO: &[u8] = b"seres-link-v1";

/// The new device's one-time key pair; the public key goes into the QR code.
pub struct LinkKeyPair {
    secret: SecretKey,
    pub public: String,
}

impl LinkKeyPair {
    pub fn generate() -> Result<Self> {
        let secret = SecretKey::random(&mut OsRng);
        let public = spki_of(&secret)?;
        Ok(Self { secret, public })
    }

    pub fn from_pkcs8(pkcs8: &[u8]) -> Result<Self> {
        let secret =
            SecretKey::from_pkcs8_der(pkcs8).map_err(|_| CryptoError("Invalid private key"))?;
        let public = spki_of(&secret)?;
        Ok(Self { secret, public })
    }
}

fn link_key(secret: &SecretKey, public_b64: &str) -> Result<Zeroizing<[u8; 32]>> {
    let public = import_ecdh_public(public_b64)?;
    Ok(hkdf32(&*ecdh_shared(secret, &public), LINK_INFO))
}

/// True when `value` is exactly 43 unpadded base64url chars decoding to 32 bytes.
pub fn is_valid_link_param(value: &str) -> bool {
    value.len() == 43
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        && matches!(from_b64(value), Ok(bytes) if bytes.len() == 32)
}

/// Constant-time equality comparison for linking hashes, MACs, and nonces.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Generates a fresh 256-bit random nonce encoded as unpadded base64url (43 chars).
pub fn new_link_nonce() -> String {
    to_b64url(&random_bytes::<32>())
}

/// SHA-256 (base64url) of the new device's public key, for the `#k=` part of the link.
pub fn link_pub_hash(pub_b64: &str) -> String {
    to_b64url(&sha256(pub_b64.as_bytes()))
}

/// Commitment to the new device's public key and nonce for commit-then-reveal SAS.
pub fn link_sas_commit(device_pub: &str, device_nonce: &str) -> String {
    to_b64url(&sha256(
        format!("seres-link-sas-commit-v1|{device_pub}|{device_nonce}").as_bytes(),
    ))
}

/// Unbiased 12-digit SAS derived from both devices' public keys and nonces.
pub fn link_sas_code(
    device_pub: &str,
    device_nonce: &str,
    main_pub: &str,
    main_nonce: &str,
) -> String {
    // Largest multiple of 1_000_000 fitting in u32; rejecting words >= LIMIT eliminates modulo bias.
    const LIMIT: u32 = 4_294_000_000;
    let seed = sha256(
        format!("seres-link-sas-v1|{device_pub}|{device_nonce}|{main_pub}|{main_nonce}").as_bytes(),
    );
    let mut chunks = [0u32; 2];
    let mut count = 0usize;
    let mut ctr = 0u32;
    while count < 2 {
        let mut hasher = Sha256::new();
        hasher.update(seed);
        hasher.update(ctr.to_be_bytes());
        let digest = hasher.finalize();
        for bytes in digest.chunks_exact(4) {
            let word = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            if word < LIMIT {
                chunks[count] = word % 1_000_000;
                count += 1;
                if count == 2 {
                    break;
                }
            }
        }
        ctr = ctr.wrapping_add(1);
    }
    format!(
        "{:03} {:03} {:03} {:03}",
        chunks[0] / 1000,
        chunks[0] % 1000,
        chunks[1] / 1000,
        chunks[1] % 1000
    )
}

/// Transcript binding digest for v3 sealed identities established via SAS.
pub fn link_sas_binding(main_pub: &str, main_nonce: &str, device_nonce: &str) -> String {
    to_b64url(&sha256(
        format!("seres-link-bind-sas-v1|{main_pub}|{main_nonce}|{device_nonce}").as_bytes(),
    ))
}

fn decode_offer_key(offer_key_b64url: &str) -> Result<Zeroizing<[u8; 32]>> {
    if !is_valid_link_param(offer_key_b64url) {
        return Err(CryptoError("Invalid offer key"));
    }
    let bytes = Zeroizing::new(from_b64(offer_key_b64url)?);
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// HMAC-SHA256 authenticating a new device's claim against a reverse-QR offer key.
pub fn link_offer_claim_mac(
    offer_key_b64url: &str,
    offer_token: &str,
    device_pub: &str,
) -> Result<String> {
    let key = decode_offer_key(offer_key_b64url)?;
    let mac = hmac_sha256(
        &*key,
        format!("seres-offer-claim-v1|{offer_token}|{device_pub}").as_bytes(),
    );
    Ok(to_b64url(&mac))
}

/// Transcript binding MAC for v3 sealed identities established via reverse-QR offer.
pub fn link_offer_binding(
    offer_key_b64url: &str,
    offer_token: &str,
    device_pub: &str,
) -> Result<String> {
    let key = decode_offer_key(offer_key_b64url)?;
    let mac = hmac_sha256(
        &*key,
        format!("seres-link-bind-offer-v1|{offer_token}|{device_pub}").as_bytes(),
    );
    Ok(to_b64url(&mac))
}

fn checked_binding(binding: Option<&str>) -> Result<Option<&str>> {
    match binding {
        Some(b) if is_valid_link_param(b) => Ok(Some(b)),
        Some(_) => Err(CryptoError("Invalid link binding")),
        None => Ok(None),
    }
}

fn link_aad(user_id: &str, device_pub: &str, epub: &str, binding: Option<&str>) -> Vec<u8> {
    match binding {
        Some(b) => ["seres-link-v3", user_id, device_pub, epub, b].join("|"),
        None => ["seres-link-v2", user_id, device_pub, epub].join("|"),
    }
    .into_bytes()
}

fn link_signing_input(
    user_id: &str,
    device_pub: &str,
    epub: &str,
    binding: Option<&str>,
    ecdh: &str,
    sign: &str,
) -> Vec<u8> {
    match binding {
        Some(b) => [
            "seres-link-seal-v3",
            user_id,
            device_pub,
            epub,
            b,
            ecdh,
            sign,
        ]
        .join("\n"),
        None => ["seres-link-seal-v2", user_id, device_pub, epub, ecdh, sign].join("\n"),
    }
    .into_bytes()
}

fn link_kem_signing_input(
    user_id: &str,
    device_pub: &str,
    epub: &str,
    binding: Option<&str>,
    kem: &str,
) -> Vec<u8> {
    match binding {
        Some(b) => ["seres-link-kem-v2", user_id, device_pub, epub, b, kem].join("\n"),
        None => ["seres-link-kem-v1", user_id, device_pub, epub, kem].join("\n"),
    }
    .into_bytes()
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SealedIdentity {
    pub epub: String,
    pub iv: String,
    pub ct: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trust: Option<serde_json::Value>,
}

/// Main device: seals the account keys for a new device (v2 without binding,
/// v3 bound to the SAS/offer transcript when `binding` is `Some`).
pub fn seal_identity(
    identity: &Identity,
    device_pub: &str,
    binding: Option<&str>,
) -> Result<SealedIdentity> {
    let binding = checked_binding(binding)?;
    let version: u8 = if binding.is_some() { 3 } else { 2 };
    let ephemeral = SecretKey::random(&mut OsRng);
    let epub = spki_of(&ephemeral)?;
    let key = link_key(&ephemeral, device_pub)?;
    let iv = random_bytes::<12>();
    let ecdh_b64 = Zeroizing::new(to_b64(&identity.ecdh_pkcs8));
    let sign_b64 = Zeroizing::new(to_b64(&identity.sign_pkcs8));
    let sig = sign(
        &identity.sign,
        &link_signing_input(
            &identity.user_id,
            device_pub,
            &epub,
            binding,
            &ecdh_b64,
            &sign_b64,
        ),
    );
    let mut keys =
        serde_json::json!({"v": version, "ecdh": *ecdh_b64, "sign": *sign_b64, "sig": sig});
    if let Some(kem) = identity.kem_seed_b64() {
        // Separate signature: older versions check "sig" over ecdh/sign only.
        let kem_sig = sign(
            &identity.sign,
            &link_kem_signing_input(&identity.user_id, device_pub, &epub, binding, &kem),
        );
        keys["kem"] = serde_json::Value::String(kem.to_string());
        keys["kem_sig"] = serde_json::Value::String(kem_sig);
    }
    let plain = Zeroizing::new(keys.to_string());
    let aad = link_aad(&identity.user_id, device_pub, &epub, binding);
    let ct = aes_encrypt(&*key, &iv, &aad, plain.as_bytes())?;
    Ok(SealedIdentity {
        epub,
        iv: to_b64(&iv),
        ct: to_b64(&ct),
        trust: None,
    })
}

#[derive(Deserialize)]
struct SealedKeys {
    v: Option<u8>,
    ecdh: String,
    sign: String,
    sig: Option<String>,
    #[serde(default)]
    kem: Option<String>,
    #[serde(default)]
    kem_sig: Option<String>,
}

impl Drop for SealedKeys {
    fn drop(&mut self) {
        self.ecdh.zeroize();
        self.sign.zeroize();
        if let Some(kem) = self.kem.as_mut() {
            kem.zeroize();
        }
    }
}

/// New device: opens what the main device sealed (strictly v2 when `binding` is
/// `None`, strictly v3 when `binding` is `Some`) and verifies its signature.
pub fn open_sealed_identity(
    user_id: &str,
    pair: &LinkKeyPair,
    sealed: &SealedIdentity,
    pub_ecdh: &str,
    pub_sign: &str,
    binding: Option<&str>,
) -> Result<Identity> {
    let binding = checked_binding(binding)?;
    let expected_version: u8 = if binding.is_some() { 3 } else { 2 };
    let key = link_key(&pair.secret, &sealed.epub)?;
    let iv = from_b64(&sealed.iv)?;
    let ct = from_b64(&sealed.ct)?;
    let plain = aes_decrypt(
        &*key,
        &iv,
        &link_aad(user_id, &pair.public, &sealed.epub, binding),
        &ct,
    )?;
    let keys: SealedKeys =
        serde_json::from_slice(&plain).map_err(|_| CryptoError("Invalid sealed identity"))?;
    let sig = keys.sig.as_deref().unwrap_or("");
    if keys.v != Some(expected_version) || sig.is_empty() {
        return Err(CryptoError("Missing sealed identity signature"));
    }
    let input = link_signing_input(
        user_id,
        &pair.public,
        &sealed.epub,
        binding,
        &keys.ecdh,
        &keys.sign,
    );
    if !verify(pub_sign, &input, sig) {
        return Err(CryptoError("Invalid sealed identity signature"));
    }
    let ecdh = Zeroizing::new(from_b64(&keys.ecdh)?);
    let sign_raw = Zeroizing::new(from_b64(&keys.sign)?);
    // The ML-KEM seed only with its own valid signature (otherwise classic only).
    let kem = match (&keys.kem, &keys.kem_sig) {
        (Some(kem), Some(sig))
            if verify(
                pub_sign,
                &link_kem_signing_input(user_id, &pair.public, &sealed.epub, binding, kem),
                sig,
            ) =>
        {
            kem_seed_of(Some(kem))
        }
        _ => None,
    };
    Ok(
        Identity::from_raw(user_id, &ecdh, &sign_raw, pub_ecdh, pub_sign)?
            .with_kem_seed(kem.as_deref().map(Vec::as_slice)),
    )
}

// ------------------------------------------------------------ fingerprints

/// Hex fingerprint of a user's identity keys.
pub fn fingerprint(pub_ecdh: &str, pub_sign: &str) -> String {
    let digest = sha256(format!("seres-fp-v1|{pub_ecdh}|{pub_sign}").as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// 60-digit security code two people can compare.
pub fn safety_number(fp_a: &str, fp_b: &str) -> String {
    let (first, second) = if fp_a <= fp_b {
        (fp_a, fp_b)
    } else {
        (fp_b, fp_a)
    };
    let digest = Sha512::digest(format!("seres-safety-v1|{first}|{second}").as_bytes());
    (0..12)
        .map(|i| {
            let value = u32::from_be_bytes([
                digest[i * 4],
                digest[i * 4 + 1],
                digest[i * 4 + 2],
                digest[i * 4 + 3],
            ]);
            format!("{:05}", value % 100_000)
        })
        .collect::<Vec<_>>()
        .join(" ")
}

// --------------------------------------------------------------- messages

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WrappedKey {
    pub iv: String,
    pub k: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub v: u8,
    pub iv: String,
    pub ct: String,
    pub sig: String,
    pub keys: BTreeMap<String, WrappedKey>,
    /// ML-KEM ciphertext per member wrapped post-quantum (not signed, bound by the wrap key).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub kem: BTreeMap<String, String>,
}

/// A message key another member wrapped again for this account (after a reset).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SharedKey {
    pub iv: String,
    pub k: String,
    pub from_pub: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kem: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PublicKeys {
    pub id: String,
    pub pub_ecdh: String,
    pub pub_sign: String,
    /// Only when every device of the member holds it (see the server).
    pub pub_kem: Option<String>,
    pub kem_sig: Option<String>,
}

// ------------------------------------------------------------ post-quantum

fn kem_signing_input(pub_ecdh: &str, pub_kem: &str) -> Vec<u8> {
    ["seres-kem-v1", pub_ecdh, pub_kem].join("\n").into_bytes()
}

/// The member's ML-KEM public key, if present and signed by the member.
fn verified_kem_pub(member: &PublicKeys) -> Option<&str> {
    let (Some(kem), Some(sig)) = (member.pub_kem.as_deref(), member.kem_sig.as_deref()) else {
        return None;
    };
    if from_b64(kem).ok()?.len() != KEM_PUBLIC_BYTES {
        return None;
    }
    verify(
        &member.pub_sign,
        &kem_signing_input(&member.pub_ecdh, kem),
        sig,
    )
    .then_some(kem)
}

/// HKDF over the ECDH and ML-KEM secrets, salted with the ML-KEM public key and ciphertext.
#[allow(clippy::too_many_arguments)]
fn hybrid_wrap_key(
    identity: &Identity,
    other_pub_ecdh: &str,
    kem_secret: &[u8],
    kem_ciphertext: &[u8],
    kem_pub: &str,
    label: &str,
    message_id: &str,
    recipient_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let public = import_ecdh_public(other_pub_ecdh)?;
    let shared = ecdh_shared(&identity.ecdh, &public);
    let mut ikm = Zeroizing::new(Vec::with_capacity(64));
    ikm.extend_from_slice(&*shared);
    ikm.extend_from_slice(kem_secret);
    let mut salt_input = b"seres-pq-v1\n".to_vec();
    salt_input.extend_from_slice(&from_b64(kem_pub)?);
    salt_input.extend_from_slice(kem_ciphertext);
    let salt = sha256(&salt_input);
    let info = ["seres-pq-wrap-v1", label, message_id, recipient_id].join("|");
    let mut out = Zeroizing::new([0u8; 32]);
    Hkdf::<Sha256>::new(Some(&salt), &ikm)
        .expand(info.as_bytes(), out.as_mut())
        .map_err(|_| CryptoError("HKDF failed"))?;
    Ok(out)
}

/// Sender: a fresh encapsulation to the recipient and the hybrid key from it.
fn hybrid_wrap_key_for(
    identity: &Identity,
    recipient_id: &str,
    recipient_pub_ecdh: &str,
    kem_pub: &str,
    label: &str,
    message_id: &str,
) -> Result<(Zeroizing<[u8; 32]>, String)> {
    let bytes = from_b64(kem_pub)?;
    let key = Key::<EncapsulationKey<MlKem768>>::try_from(bytes.as_slice())
        .map_err(|_| CryptoError("Invalid ML-KEM key"))?;
    let ek =
        EncapsulationKey::<MlKem768>::new(&key).map_err(|_| CryptoError("Invalid ML-KEM key"))?;
    let m = Zeroizing::new(random_bytes::<32>());
    let (ct, secret) = ek.encapsulate_deterministic(&Array::from(*m));
    let secret = Zeroizing::new(secret.to_vec());
    let wrap = hybrid_wrap_key(
        identity,
        recipient_pub_ecdh,
        &secret,
        ct.as_slice(),
        kem_pub,
        label,
        message_id,
        recipient_id,
    )?;
    Ok((wrap, to_b64(ct.as_slice())))
}

/// Recipient: opens the ML-KEM ciphertext with this account's key.
fn hybrid_unwrap_key(
    identity: &Identity,
    other_pub_ecdh: &str,
    kem_b64: &str,
    label: &str,
    message_id: &str,
) -> Result<Zeroizing<[u8; 32]>> {
    let kem = identity
        .kem
        .as_ref()
        .ok_or(CryptoError("This device has no post-quantum key"))?;
    let bytes = from_b64(kem_b64)?;
    if bytes.len() != KEM_CIPHERTEXT_BYTES {
        return Err(CryptoError("Invalid ML-KEM ciphertext"));
    }
    let ct = Ciphertext::<MlKem768>::try_from(bytes.as_slice())
        .map_err(|_| CryptoError("Invalid ML-KEM ciphertext"))?;
    let secret = Zeroizing::new(kem.decapsulation_key().decapsulate(&ct).to_vec());
    hybrid_wrap_key(
        identity,
        other_pub_ecdh,
        &secret,
        &bytes,
        &kem.public,
        label,
        message_id,
        &identity.user_id,
    )
}

/// True when the key of this message for this account was wrapped post-quantum.
pub fn is_post_quantum(envelope: &Envelope, user_id: &str) -> bool {
    envelope.kem.contains_key(user_id)
}

fn signing_input(
    chat_id: &str,
    message_id: &str,
    sender_id: &str,
    iv: &str,
    ct: &str,
    keys: &BTreeMap<String, WrappedKey>,
) -> Vec<u8> {
    // BTreeMap iterates sorted by id like Object.keys(...).sort() (UTF-16 order
    // and byte order are the same for the ids the server makes).
    let wrapped = keys
        .iter()
        .map(|(id, key)| format!("{id}:{}:{}", key.iv, key.k))
        .collect::<Vec<_>>()
        .join(",");
    [
        "seres-sig-v1",
        chat_id,
        message_id,
        sender_id,
        iv,
        ct,
        &wrapped,
    ]
    .join("\n")
    .into_bytes()
}

fn content_aad(chat_id: &str, message_id: &str, sender_id: &str) -> Vec<u8> {
    ["seres-msg-v1", chat_id, message_id, sender_id]
        .join("|")
        .into_bytes()
}

fn key_aad(message_id: &str, recipient_id: &str) -> Vec<u8> {
    ["seres-key-v1", message_id, recipient_id]
        .join("|")
        .into_bytes()
}

fn share_aad(message_id: &str, recipient_id: &str) -> Vec<u8> {
    ["seres-share-v1", message_id, recipient_id]
        .join("|")
        .into_bytes()
}

/// Encrypts message content (JSON bytes) for every member, the sender included.
pub fn encrypt_message(
    identity: &Identity,
    chat_id: &str,
    message_id: &str,
    content: &[u8],
    members: &[PublicKeys],
) -> Result<Envelope> {
    let message_key = Zeroizing::new(random_bytes::<32>());
    let iv = random_bytes::<12>();
    let ct = aes_encrypt(
        &*message_key,
        &iv,
        &content_aad(chat_id, message_id, &identity.user_id),
        content,
    )?;
    let mut keys = BTreeMap::new();
    let mut kem = BTreeMap::new();
    for member in members {
        let wrap_iv = random_bytes::<12>();
        let pair = match verified_kem_pub(member) {
            Some(kem_pub) => {
                let (key, ct) = hybrid_wrap_key_for(
                    identity,
                    &member.id,
                    &member.pub_ecdh,
                    kem_pub,
                    "key",
                    message_id,
                )?;
                kem.insert(member.id.clone(), ct);
                key
            }
            None => identity.pair_key(&member.pub_ecdh)?,
        };
        let wrapped = aes_encrypt(
            &*pair,
            &wrap_iv,
            &key_aad(message_id, &member.id),
            &*message_key,
        )?;
        keys.insert(
            member.id.clone(),
            WrappedKey {
                iv: to_b64(&wrap_iv),
                k: to_b64(&wrapped),
            },
        );
    }
    let iv_b64 = to_b64(&iv);
    let ct_b64 = to_b64(&ct);
    let sig = sign(
        &identity.sign,
        &signing_input(
            chat_id,
            message_id,
            &identity.user_id,
            &iv_b64,
            &ct_b64,
            &keys,
        ),
    );
    Ok(Envelope {
        v: 1,
        iv: iv_b64,
        ct: ct_b64,
        sig,
        keys,
        kem,
    })
}

fn verify_envelope(
    chat_id: &str,
    message_id: &str,
    sender: &PublicKeys,
    envelope: &Envelope,
) -> Result<()> {
    let input = signing_input(
        chat_id,
        message_id,
        &sender.id,
        &envelope.iv,
        &envelope.ct,
        &envelope.keys,
    );
    if verify(&sender.pub_sign, &input, &envelope.sig) {
        Ok(())
    } else {
        Err(CryptoError("Invalid signature"))
    }
}

fn message_key_bytes(
    identity: &Identity,
    message_id: &str,
    sender: &PublicKeys,
    envelope: &Envelope,
    shares: &[SharedKey],
) -> Result<Zeroizing<Vec<u8>>> {
    for share in shares {
        if share.from_pub.is_empty() || share.iv.is_empty() || share.k.is_empty() {
            continue;
        }
        let attempt = (|| {
            let pair = match share.kem.as_deref().filter(|k| !k.is_empty()) {
                Some(kem) => {
                    hybrid_unwrap_key(identity, &share.from_pub, kem, "share", message_id)?
                }
                None => identity.pair_key(&share.from_pub)?,
            };
            aes_decrypt(
                &*pair,
                &from_b64(&share.iv)?,
                &share_aad(message_id, &identity.user_id),
                &from_b64(&share.k)?,
            )
        })();
        // A broken or forged share is skipped.
        if let Ok(key) = attempt {
            return Ok(key);
        }
    }
    if let Some(mine) = envelope.keys.get(&identity.user_id) {
        let pair = match envelope.kem.get(&identity.user_id) {
            Some(kem) => hybrid_unwrap_key(identity, &sender.pub_ecdh, kem, "key", message_id)?,
            None => identity.pair_key(&sender.pub_ecdh)?,
        };
        return aes_decrypt(
            &*pair,
            &from_b64(&mine.iv)?,
            &key_aad(message_id, &identity.user_id),
            &from_b64(&mine.k)?,
        );
    }
    Err(CryptoError("Message was not encrypted for this account"))
}

/// Verifies the sender's signature and decrypts; returns the content's JSON bytes.
pub fn decrypt_message(
    identity: &Identity,
    chat_id: &str,
    message_id: &str,
    sender: &PublicKeys,
    envelope: &Envelope,
    shares: &[SharedKey],
) -> Result<Zeroizing<Vec<u8>>> {
    verify_envelope(chat_id, message_id, sender, envelope)?;
    let key = message_key_bytes(identity, message_id, sender, envelope, shares)?;
    aes_decrypt(
        &key,
        &from_b64(&envelope.iv)?,
        &content_aad(chat_id, message_id, &sender.id),
        &from_b64(&envelope.ct)?,
    )
}

/// Wraps the key of a readable message for a member who reset their keys.
#[allow(clippy::too_many_arguments)]
pub fn share_message_key(
    identity: &Identity,
    chat_id: &str,
    message_id: &str,
    sender: &PublicKeys,
    envelope: &Envelope,
    recipient_id: &str,
    recipient_pub_ecdh: &str,
    own_shares: &[SharedKey],
) -> Result<WrappedKey> {
    if !envelope.keys.contains_key(recipient_id) {
        return Err(CryptoError("Recipient is not in message envelope"));
    }
    verify_envelope(chat_id, message_id, sender, envelope)?;
    let raw = message_key_bytes(identity, message_id, sender, envelope, own_shares)?;
    let iv = random_bytes::<12>();
    let pair = identity.pair_key(recipient_pub_ecdh)?;
    let wrapped = aes_encrypt(&*pair, &iv, &share_aad(message_id, recipient_id), &raw)?;
    Ok(WrappedKey {
        iv: to_b64(&iv),
        k: to_b64(&wrapped),
    })
}

// ------------------------------------------------------------ attachments

const FILE_AAD: &[u8] = b"seres-file-v1";

pub struct EncryptedFile {
    pub data: Vec<u8>,
    pub key: String,
    pub iv: String,
}

pub fn encrypt_file(data: &[u8]) -> Result<EncryptedFile> {
    let key = Zeroizing::new(random_bytes::<32>());
    let iv = random_bytes::<12>();
    let ct = aes_encrypt(&*key, &iv, FILE_AAD, data)?;
    Ok(EncryptedFile {
        data: ct,
        key: to_b64(&*key),
        iv: to_b64(&iv),
    })
}

pub fn decrypt_file(data: &[u8], key_b64: &str, iv_b64: &str) -> Result<Vec<u8>> {
    let key = Zeroizing::new(from_b64(key_b64)?);
    aes_decrypt(&key, &from_b64(iv_b64)?, FILE_AAD, data).map(|plain| plain.to_vec())
}

// ------------------------------------------------------------------ calls

fn call_signing_input(call_id: &str, from_id: &str, to_id: &str, kind: &str, sdp: &str) -> Vec<u8> {
    ["seres-call-v1", call_id, from_id, to_id, kind, sdp]
        .join("\n")
        .into_bytes()
}

pub fn sign_call(identity: &Identity, call_id: &str, to_id: &str, kind: &str, sdp: &str) -> String {
    sign(
        &identity.sign,
        &call_signing_input(call_id, &identity.user_id, to_id, kind, sdp),
    )
}

pub fn verify_call(
    from_pub_sign: &str,
    call_id: &str,
    from_id: &str,
    to_id: &str,
    kind: &str,
    sdp: &str,
    sig: &str,
) -> bool {
    verify(
        from_pub_sign,
        &call_signing_input(call_id, from_id, to_id, kind, sdp),
        sig,
    )
}

// ----------------------------------------------------------- backup codes

/// Accepts codes with or without dashes, spaces or lower case: (slot, code).
pub fn normalize_code(input: &str) -> Option<(String, String)> {
    let plain: String = input
        .to_uppercase()
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect();
    if plain.chars().count() != 16 || plain.chars().any(|c| !CODE_ALPHABET.contains(c)) {
        return None;
    }
    let groups: Vec<&str> = (0..4).map(|i| &plain[i * 4..i * 4 + 4]).collect();
    Some((plain[..4].to_string(), groups.join("-")))
}

fn random_code() -> String {
    let alphabet: Vec<char> = CODE_ALPHABET.chars().collect();
    // 256 is a multiple of 32, so taking the byte modulo 32 is unbiased.
    let chars: Vec<char> = random_bytes::<16>()
        .iter()
        .map(|b| alphabet[usize::from(*b) % 32])
        .collect();
    chars
        .chunks(4)
        .map(|c| c.iter().collect::<String>())
        .collect::<Vec<_>>()
        .join("-")
}

/// What the server stores for one backup code.
#[derive(Debug, Serialize)]
pub struct StoredCode {
    pub slot: String,
    pub kdf_salt: String,
    pub auth_hash: String,
    pub enc_private: String,
}

/// Ten new backup codes: the codes to show once and what the server stores.
pub fn create_recovery_codes(identity: &Identity) -> Result<(Vec<String>, Vec<StoredCode>)> {
    let mut codes: Vec<String> = Vec::new();
    while codes.len() < 10 {
        let code = random_code();
        if codes.iter().any(|c| c[..4] == code[..4]) {
            continue;
        }
        codes.push(code);
    }
    let mut stored = Vec::new();
    for code in &codes {
        let salt = new_salt();
        let keys = derive_code_keys(code, &salt)?;
        stored.push(StoredCode {
            slot: code[..4].to_string(),
            kdf_salt: salt,
            auth_hash: keys.auth_hash,
            enc_private: encrypt_private_keys(identity, &*keys.wrap_key)?,
        });
    }
    Ok((codes, stored))
}

pub fn derive_code_keys(code: &str, salt_b64: &str) -> Result<AccountKeys> {
    derive_account_keys_unchecked(code, salt_b64, RECOVERY_ITERATIONS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64_is_forgiving() {
        assert_eq!(from_b64("aGk").unwrap(), b"hi");
        assert_eq!(from_b64("aGk=").unwrap(), b"hi");
        assert_eq!(from_b64("-_8").unwrap(), from_b64("+/8=").unwrap());
        assert!(from_b64("!!").is_err());
    }

    #[test]
    fn messages_round_trip_and_reject_tampering() {
        let alice = generate_identity("alice").unwrap();
        let bob = generate_identity("bob").unwrap();
        let members = [
            PublicKeys {
                id: "alice".into(),
                pub_ecdh: alice.pub_ecdh.clone(),
                pub_sign: alice.pub_sign.clone(),
                ..Default::default()
            },
            PublicKeys {
                id: "bob".into(),
                pub_ecdh: bob.pub_ecdh.clone(),
                pub_sign: bob.pub_sign.clone(),
                ..Default::default()
            },
        ];
        let envelope = encrypt_message(&alice, "c1", "m1", br#"{"text":"hi"}"#, &members).unwrap();
        let plain = decrypt_message(&bob, "c1", "m1", &members[0], &envelope, &[]).unwrap();
        assert_eq!(&plain[..], br#"{"text":"hi"}"#);
        // Another chat or message id breaks the signature.
        assert!(decrypt_message(&bob, "c2", "m1", &members[0], &envelope, &[]).is_err());
        let mut forged = envelope.clone();
        forged.ct = to_b64(b"nope");
        assert!(decrypt_message(&bob, "c1", "m1", &members[0], &forged, &[]).is_err());
    }

    #[test]
    fn stored_identity_round_trips() {
        let alice = generate_identity("alice").unwrap();
        let back = Identity::from_stored(&alice.to_stored()).unwrap();
        assert_eq!(back.fingerprint(), alice.fingerprint());
        let wrap = random_bytes::<32>();
        let enc = encrypt_private_keys(&alice, &wrap).unwrap();
        let unlocked =
            unlock_identity("alice", &enc, &wrap, &alice.pub_ecdh, &alice.pub_sign).unwrap();
        assert_eq!(unlocked.user_id, "alice");
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_case_2() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        let hex: String = mac.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn link_helpers_validate_and_compare_correctly() {
        let nonce = new_link_nonce();
        assert!(is_valid_link_param(&nonce));
        assert!(!is_valid_link_param("short"));
        assert!(!is_valid_link_param(&format!("{nonce}=")));
        assert!(!is_valid_link_param(&nonce.replace(&nonce[..1], "+")));
        assert!(ct_eq(&nonce, &nonce));
        assert!(!ct_eq(&nonce, "different"));
        assert!(!ct_eq("abc", "abd"));

        let dev_pub = LinkKeyPair::generate().unwrap().public;
        let main_pub = generate_identity("alice").unwrap().pub_sign;
        let other_nonce = new_link_nonce();
        let commit = link_sas_commit(&dev_pub, &nonce);
        assert!(is_valid_link_param(&commit));
        assert_ne!(commit, link_sas_commit(&dev_pub, &other_nonce));

        let sas = link_sas_code(&dev_pub, &nonce, &main_pub, &other_nonce);
        let groups: Vec<&str> = sas.split(' ').collect();
        assert_eq!(groups.len(), 4);
        assert!(groups
            .iter()
            .all(|g| g.len() == 3 && g.bytes().all(|b| b.is_ascii_digit())));
        assert_ne!(
            sas,
            link_sas_code(&dev_pub, &other_nonce, &main_pub, &nonce)
        );

        let binding = link_sas_binding(&main_pub, &other_nonce, &nonce);
        assert!(is_valid_link_param(&binding));

        let offer_key = new_link_nonce();
        let claim = link_offer_claim_mac(&offer_key, "tok-1", &dev_pub).unwrap();
        let offer_bind = link_offer_binding(&offer_key, "tok-1", &dev_pub).unwrap();
        assert!(is_valid_link_param(&claim));
        assert!(is_valid_link_param(&offer_bind));
        assert_ne!(claim, offer_bind);
        assert!(link_offer_claim_mac("bad-key", "tok-1", &dev_pub).is_err());
        assert!(link_offer_binding("bad-key", "tok-1", &dev_pub).is_err());
    }

    #[test]
    fn link_seal_enforces_v2_and_v3_and_rejects_v1_and_tampering() {
        let alice = generate_identity("alice").unwrap();
        let device = LinkKeyPair::generate().unwrap();
        let binding = new_link_nonce();
        let wrong_binding = new_link_nonce();

        // v2 round-trip and strict rejection rules.
        let sealed_v2 = seal_identity(&alice, &device.public, None).unwrap();
        let opened_v2 = open_sealed_identity(
            "alice",
            &device,
            &sealed_v2,
            &alice.pub_ecdh,
            &alice.pub_sign,
            None,
        )
        .unwrap();
        assert_eq!(opened_v2.fingerprint(), alice.fingerprint());
        assert!(open_sealed_identity(
            "mallory",
            &device,
            &sealed_v2,
            &alice.pub_ecdh,
            &alice.pub_sign,
            None,
        )
        .is_err());
        assert!(open_sealed_identity(
            "alice",
            &device,
            &sealed_v2,
            &alice.pub_ecdh,
            &alice.pub_sign,
            Some(&binding),
        )
        .is_err());

        // v3 round-trip and strict binding enforcement.
        let sealed_v3 = seal_identity(&alice, &device.public, Some(&binding)).unwrap();
        let opened_v3 = open_sealed_identity(
            "alice",
            &device,
            &sealed_v3,
            &alice.pub_ecdh,
            &alice.pub_sign,
            Some(&binding),
        )
        .unwrap();
        assert_eq!(opened_v3.fingerprint(), alice.fingerprint());
        assert!(open_sealed_identity(
            "alice",
            &device,
            &sealed_v3,
            &alice.pub_ecdh,
            &alice.pub_sign,
            None,
        )
        .is_err());
        assert!(open_sealed_identity(
            "alice",
            &device,
            &sealed_v3,
            &alice.pub_ecdh,
            &alice.pub_sign,
            Some(&wrong_binding),
        )
        .is_err());
        assert!(seal_identity(&alice, &device.public, Some("not-a-valid-binding")).is_err());

        // Unsigned v1 payload is rejected.
        let ephemeral = SecretKey::random(&mut OsRng);
        let epub = spki_of(&ephemeral).unwrap();
        let key = link_key(&ephemeral, &device.public).unwrap();
        let iv = random_bytes::<12>();
        let plain = serde_json::json!({
            "ecdh": to_b64(&alice.ecdh_pkcs8),
            "sign": to_b64(&alice.sign_pkcs8),
        })
        .to_string();
        let ct = aes_encrypt(&*key, &iv, LINK_INFO, plain.as_bytes()).unwrap();
        let unsigned_v1 = SealedIdentity {
            epub,
            iv: to_b64(&iv),
            ct: to_b64(&ct),
            trust: None,
        };
        assert!(open_sealed_identity(
            "alice",
            &device,
            &unsigned_v1,
            &alice.pub_ecdh,
            &alice.pub_sign,
            None,
        )
        .is_err());

        // v2 payload with tampered signature is rejected.
        let epub = spki_of(&ephemeral).unwrap();
        let key = link_key(&ephemeral, &device.public).unwrap();
        let iv = random_bytes::<12>();
        let bad_sig = to_b64(&[0u8; 64]);
        let plain = serde_json::json!({
            "v": 2,
            "ecdh": to_b64(&alice.ecdh_pkcs8),
            "sign": to_b64(&alice.sign_pkcs8),
            "sig": bad_sig,
        })
        .to_string();
        let aad = link_aad("alice", &device.public, &epub, None);
        let ct = aes_encrypt(&*key, &iv, &aad, plain.as_bytes()).unwrap();
        let bad_sig_sealed = SealedIdentity {
            epub,
            iv: to_b64(&iv),
            ct: to_b64(&ct),
            trust: None,
        };
        assert!(open_sealed_identity(
            "alice",
            &device,
            &bad_sig_sealed,
            &alice.pub_ecdh,
            &alice.pub_sign,
            None,
        )
        .is_err());
    }

    fn keys_of(identity: &Identity, pq: bool) -> PublicKeys {
        let kem = identity.kem().filter(|_| pq);
        PublicKeys {
            id: identity.user_id.clone(),
            pub_ecdh: identity.pub_ecdh.clone(),
            pub_sign: identity.pub_sign.clone(),
            pub_kem: kem.map(|k| k.public.clone()),
            kem_sig: kem.map(|k| k.sig.clone()),
        }
    }

    #[test]
    fn post_quantum_wrap_for_members_with_a_kem_key_only() {
        let alice = generate_identity("alice").unwrap();
        let bob = generate_identity("bob").unwrap();
        let carol = generate_identity("carol").unwrap();
        assert!(bob.kem().is_some());
        // Carol's devices can't do it yet: the server sends no ML-KEM key for her.
        let members = [
            keys_of(&alice, true),
            keys_of(&bob, true),
            keys_of(&carol, false),
        ];
        let envelope = encrypt_message(&alice, "c1", "m1", b"{}", &members).unwrap();
        assert!(is_post_quantum(&envelope, "bob"));
        assert!(!is_post_quantum(&envelope, "carol"));
        for reader in [&alice, &bob, &carol] {
            let plain = decrypt_message(reader, "c1", "m1", &members[0], &envelope, &[]).unwrap();
            assert_eq!(&plain[..], b"{}");
        }
        // The ML-KEM part is needed: without the key (or with another ciphertext) it fails.
        let mut no_kem = bob.clone();
        no_kem.drop_kem();
        assert!(decrypt_message(&no_kem, "c1", "m1", &members[0], &envelope, &[]).is_err());
        let mut swapped = envelope.clone();
        let other = encrypt_message(&alice, "c1", "m2", b"{}", &members).unwrap();
        swapped.kem.insert("bob".into(), other.kem["bob"].clone());
        assert!(decrypt_message(&bob, "c1", "m1", &members[0], &swapped, &[]).is_err());
        // A key with a wrong signature is not used (classic wrap instead).
        let mut forged = keys_of(&bob, true);
        forged.kem_sig = Some(keys_of(&carol, true).kem_sig.unwrap());
        let classic = encrypt_message(&alice, "c1", "m3", b"{}", &[forged]).unwrap();
        assert!(!is_post_quantum(&classic, "bob"));
        // The envelope still parses without "kem" (old senders) and leaves it out when empty.
        let json = serde_json::to_value(&classic).unwrap();
        assert!(json.get("kem").is_none());
    }

    #[test]
    fn kem_seed_travels_in_enc_private_storage_and_links() {
        let alice = generate_identity("alice").unwrap();
        let public = alice.kem().unwrap().public.clone();
        let wrap = random_bytes::<32>();
        let enc = encrypt_private_keys(&alice, &wrap).unwrap();
        let unlocked =
            unlock_identity("alice", &enc, &wrap, &alice.pub_ecdh, &alice.pub_sign).unwrap();
        assert_eq!(unlocked.kem().unwrap().public, public);
        let stored = Identity::from_stored(&alice.to_stored()).unwrap();
        assert_eq!(stored.kem().unwrap().public, public);
        let device = LinkKeyPair::generate().unwrap();
        let sealed = seal_identity(&alice, &device.public, None).unwrap();
        let opened = open_sealed_identity(
            "alice",
            &device,
            &sealed,
            &alice.pub_ecdh,
            &alice.pub_sign,
            None,
        )
        .unwrap();
        assert_eq!(opened.kem().unwrap().public, public);
        let binding = new_link_nonce();
        let sealed_v3 = seal_identity(&alice, &device.public, Some(&binding)).unwrap();
        let opened_v3 = open_sealed_identity(
            "alice",
            &device,
            &sealed_v3,
            &alice.pub_ecdh,
            &alice.pub_sign,
            Some(&binding),
        )
        .unwrap();
        assert_eq!(opened_v3.kem().unwrap().public, public);

        // Keys stored without the seed (older app): the login adds one, or
        // reuses the one this device still has for the published key.
        let mut old = alice.clone();
        old.drop_kem();
        let enc_old = encrypt_private_keys(&old, &wrap).unwrap();
        let (fresh, updated) = unlock_identity_with_kem(
            "alice",
            &enc_old,
            &wrap,
            &alice.pub_ecdh,
            &alice.pub_sign,
            None,
            None,
        )
        .unwrap();
        assert_ne!(fresh.kem().unwrap().public, public);
        let updated = updated.unwrap();
        let again =
            unlock_identity("alice", &updated, &wrap, &alice.pub_ecdh, &alice.pub_sign).unwrap();
        assert_eq!(again.kem().unwrap().public, fresh.kem().unwrap().public);
        let (reused, _) = unlock_identity_with_kem(
            "alice",
            &enc_old,
            &wrap,
            &alice.pub_ecdh,
            &alice.pub_sign,
            Some(&public),
            Some(&alice),
        )
        .unwrap();
        assert_eq!(reused.kem().unwrap().public, public);
        let (_, nothing) = unlock_identity_with_kem(
            "alice",
            &enc,
            &wrap,
            &alice.pub_ecdh,
            &alice.pub_sign,
            None,
            None,
        )
        .unwrap();
        assert!(nothing.is_none());
    }

    #[test]
    fn backup_codes_are_normalised() {
        assert_eq!(
            normalize_code("k7qf 2m9x-hp4c zt8b"),
            Some(("K7QF".into(), "K7QF-2M9X-HP4C-ZT8B".into()))
        );
        assert_eq!(normalize_code("K7QF-2M9X-HP4C-ZT80"), None);
        let code = random_code();
        assert_eq!(normalize_code(&code).map(|c| c.1), Some(code));
    }
}
