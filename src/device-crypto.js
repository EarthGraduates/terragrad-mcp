// Ed25519 and AES-256-GCM helpers using Node built-in crypto.
import crypto from "node:crypto";
import { bytesToB64url, b64urlToBytes } from "./encoding.js";

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function generateEd25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const pkcs8 = privateKey.export({ type: "pkcs8", format: "der" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  return { sk: pkcs8.subarray(pkcs8.length - 32), pk: spki.subarray(spki.length - 32) };
}

function importEd25519Private(sk) {
  return crypto.createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(sk)]),
    format: "der",
    type: "pkcs8",
  });
}

function importEd25519Public(pk) {
  return crypto.createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pk)]),
    format: "der",
    type: "spki",
  });
}

export function ed25519Sign(sk, data) {
  return crypto.sign(null, Buffer.from(data), importEd25519Private(sk));
}

export function ed25519Verify(pk, sig, data) {
  try {
    return crypto.verify(null, Buffer.from(data), importEd25519Public(pk), Buffer.from(sig));
  } catch {
    return false;
  }
}

export function ed25519SignB64(skB64, data) {
  const sk = b64urlToBytes(skB64);
  if (!sk || sk.length !== 32) throw new Error("invalid Ed25519 private key");
  return bytesToB64url(ed25519Sign(sk, data));
}

export function ed25519VerifyB64(pkB64, sigB64, data) {
  const pk = b64urlToBytes(pkB64);
  const sig = b64urlToBytes(sigB64);
  if (!pk || pk.length !== 32 || !sig || sig.length !== 64) return false;
  return ed25519Verify(pk, sig, data);
}

export function aes256gcmSeal(key, nonce, plaintext, aad) {
  const cipher = crypto.createCipheriv("aes-256-gcm", key, nonce);
  if (aad && aad.length) cipher.setAAD(Buffer.from(aad));
  return Buffer.concat([cipher.update(Buffer.from(plaintext)), cipher.final(), cipher.getAuthTag()]);
}

export function aes256gcmOpen(key, nonce, ciphertext, aad) {
  const buf = Buffer.from(ciphertext);
  if (buf.length < 16) throw new Error("AES-GCM open failed");
  const tag = buf.subarray(buf.length - 16);
  const data = buf.subarray(0, buf.length - 16);
  const decipher = crypto.createDecipheriv("aes-256-gcm", key, nonce);
  if (aad && aad.length) decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]);
}

export function scryptKey(passphrase, salt, n = 16384, r = 8, p = 1) {
  return crypto.scryptSync(String(passphrase), salt, 32, { N: n, r, p, maxmem: 64 * 1024 * 1024 });
}
