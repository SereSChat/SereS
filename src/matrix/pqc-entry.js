// Post-quantum key encapsulation (ML-KEM-768, FIPS 203) for SereS.
// Bundled by build.mjs into src/public/pqc.js as the global `SeresPQ`;
// crypto.ts combines it with the classic P-256 key agreement ("hybrid").
import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

const api = Object.freeze({
  /** 64-byte seed -> { publicKey, secretKey } (deterministic). */
  keygen: (seed) => ml_kem768.keygen(seed),
  /** publicKey -> { cipherText, sharedSecret } */
  encapsulate: (publicKey) => ml_kem768.encapsulate(publicKey),
  /** (cipherText, secretKey) -> sharedSecret */
  decapsulate: (cipherText, secretKey) => ml_kem768.decapsulate(cipherText, secretKey),
  lengths: Object.freeze({ seed: 64, publicKey: 1184, cipherText: 1088, sharedSecret: 32 }),
});

Object.defineProperty(globalThis, "SeresPQ", { value: api, writable: false, configurable: false });
