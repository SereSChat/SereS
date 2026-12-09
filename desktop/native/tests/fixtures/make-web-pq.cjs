// Writes web-pq.json: a post-quantum (hybrid) message and key share made by
// the web client's crypto.js + pqc.js, for tests/web_compat.rs.
// Run from the repository root: node desktop/native/tests/fixtures/make-web-pq.cjs
"use strict";
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");
const { webcrypto } = require("node:crypto");

const pub = path.resolve(__dirname, "../../../../src/public");
const context = { crypto: webcrypto, TextEncoder, TextDecoder, atob, btoa, console };
context.window = context;
vm.createContext(context);
for (const name of ["pqc.js", "crypto.js"]) {
  vm.runInContext(fs.readFileSync(path.join(pub, name), "utf8"), context, { filename: name });
}
const C = context.SeresCrypto;

async function account(id, password) {
  const salt = C.newSalt();
  const { authHash, wrapKey } = await C.deriveAccountKeys(password, salt, 100000);
  const bundle = await C.createKeyBundle(wrapKey);
  const identity = await C.unlockIdentity(id, bundle.enc_private, wrapKey, bundle.pub_ecdh, bundle.pub_sign);
  const kem = C.kemPublic(identity);
  return {
    identity,
    out: { id, password, salt, iterations: 100000, auth_hash: authHash, ...bundle, ...kem },
  };
}

(async () => {
  const alice = await account("u-alice", "alice-test-password");
  const bob = await account("u-bob", "bob-test-password");
  const members = [alice.out, bob.out].map((a) => ({
    id: a.id, pub_ecdh: a.pub_ecdh, pub_sign: a.pub_sign, pub_kem: a.pub_kem, kem_sig: a.kem_sig,
  }));
  const content = { type: "text", text: "post-quantum hello" };
  const envelope = await C.encryptMessage(alice.identity, "chat-pq", "msg-pq", content, members);
  if (!envelope.kem || !envelope.kem["u-bob"]) throw new Error("not post-quantum");
  const share = await C.shareMessageKey(
    alice.identity, "chat-pq", "msg-pq", members[0], envelope, members[1],
  );
  const fixture = {
    note: "Made-up test accounts. Written by make-web-pq.cjs.",
    accounts: { alice: alice.out, bob: bob.out },
    message: { chat: "chat-pq", id: "msg-pq", content, envelope, share: { ...share, from_pub: alice.out.pub_ecdh } },
  };
  fs.writeFileSync(path.join(__dirname, "web-pq.json"), JSON.stringify(fixture, null, 2) + "\n");
})().catch((e) => {
  console.error(e);
  process.exit(1);
});
