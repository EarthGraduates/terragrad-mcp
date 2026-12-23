// RFC 9180 HPKE using Node.js built-in crypto only.
// Suite: mode Base (0x00), DHKEM(X25519, HKDF-SHA256) 0x0020,
// HKDF-SHA256 0x0001, AES-256-GCM 0x0002.
// Node >= 18 provides X25519, HKDF/HMAC-SHA256, and AES-256-GCM.
// Node does not ship a built-in HPKE API; this module implements RFC 9180
// from those primitives and is checked against CFRG/RFC test vectors.

import crypto from "node:crypto";

export const HPKE_MODE_BASE = 0x00;
export const HPKE_KEM_X25519_HKDF_SHA256 = 0x0020;
export const HPKE_KDF_HKDF_SHA256 = 0x0001;
export const HPKE_AEAD_AES_128_GCM = 0x0001;
export const HPKE_AEAD_AES_256_GCM = 0x0002;

const HPKE_V1 = Buffer.from("HPKE-v1", "utf8");
const NSECRET = 32;
const NSK = 32;
const NPK = 32;
const NH = 32;
const NN = 12;

function i2osp(n, w) {
  const out = Buffer.alloc(w);
  let x = n;
  for (let i = w - 1; i >= 0; i--) {
    out[i] = x & 0xff;
    x = Math.floor(x / 256);
  }
  return out;
}

function concat(...parts) {
  return Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(p))));
}

function hmacSha256(key, data) {
  return crypto.createHmac("sha256", key).update(data).digest();
}

/** HKDF-Extract (RFC 5869) with SHA-256. Empty salt is HashLen zeros. */
export function hkdfExtract(salt, ikm) {
  const s = !salt || salt.length === 0 ? Buffer.alloc(NH, 0) : Buffer.from(salt);
  return hmacSha256(s, ikm);
}

/** HKDF-Expand (RFC 5869) with SHA-256. */
export function hkdfExpand(prk, info, length) {
  const n = Math.ceil(length / NH);
  if (n > 255) throw new Error("HKDF expand length too large");
  let t = Buffer.alloc(0);
  const blocks = [];
  const infoBuf = Buffer.from(info);
  for (let i = 1; i <= n; i++) {
    t = hmacSha256(prk, concat(t, infoBuf, Buffer.from([i])));
    blocks.push(t);
  }
  return Buffer.concat(blocks).subarray(0, length);
}

function kemSuiteId(kemId = HPKE_KEM_X25519_HKDF_SHA256) {
  return concat(Buffer.from("KEM", "utf8"), i2osp(kemId, 2));
}

function hpkeSuiteId(kemId, kdfId, aeadId) {
  return concat(Buffer.from("HPKE", "utf8"), i2osp(kemId, 2), i2osp(kdfId, 2), i2osp(aeadId, 2));
}

function labeledExtract(suiteId, salt, label, ikm) {
  const labeledIkm = concat(HPKE_V1, suiteId, Buffer.from(label, "utf8"), ikm);
  return hkdfExtract(salt, labeledIkm);
}

function labeledExpand(suiteId, prk, label, info, length) {
  const labeledInfo = concat(i2osp(length, 2), HPKE_V1, suiteId, Buffer.from(label, "utf8"), info);
  return hkdfExpand(prk, labeledInfo, length);
}

function importX25519Private(raw32) {
  if (!raw32 || raw32.length !== NSK) throw new Error("DeserializeError: X25519 private key must be 32 bytes");
  return crypto.createPrivateKey({
    key: { kty: "OKP", crv: "X25519", d: Buffer.from(raw32).toString("base64url"), x: Buffer.from(x25519PublicFromPrivate(raw32)).toString("base64url") },
    format: "jwk",
  });
}

function importX25519Public(raw32) {
  if (!raw32 || raw32.length !== NPK) throw new Error("DeserializeError: X25519 public key must be 32 bytes");
  return crypto.createPublicKey({
    key: { kty: "OKP", crv: "X25519", x: Buffer.from(raw32).toString("base64url") },
    format: "jwk",
  });
}

export function x25519PublicFromPrivate(skRaw) {
  const pkcs8Prefix = Buffer.from("302e020100300506032b656e04220420", "hex");
  const der = Buffer.concat([pkcs8Prefix, Buffer.from(skRaw)]);
  const priv = crypto.createPrivateKey({ key: der, format: "der", type: "pkcs8" });
  const pub = crypto.createPublicKey(priv);
  const spki = pub.export({ type: "spki", format: "der" });
  return spki.subarray(spki.length - 32);
}

function dhX25519(skRaw, pkRaw) {
  const shared = crypto.diffieHellman({
    privateKey: importX25519Private(skRaw),
    publicKey: importX25519Public(pkRaw),
  });
  if (shared.length !== 32 || shared.equals(Buffer.alloc(32, 0))) {
    throw new Error("ValidationError: X25519 shared secret is invalid");
  }
  return shared;
}

export function generateX25519KeyPair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("x25519");
  const pkcs8 = privateKey.export({ type: "pkcs8", format: "der" });
  const spki = publicKey.export({ type: "spki", format: "der" });
  return { sk: pkcs8.subarray(pkcs8.length - 32), pk: spki.subarray(spki.length - 32) };
}

/** RFC 9180 DeriveKeyPair for DHKEM(X25519, HKDF-SHA256). */
export function deriveKeyPairX25519(ikm) {
  const suiteId = kemSuiteId();
  const dkpPrk = labeledExtract(suiteId, Buffer.alloc(0), "dkp_prk", Buffer.from(ikm));
  const sk = labeledExpand(suiteId, dkpPrk, "sk", Buffer.alloc(0), NSK);
  const pk = x25519PublicFromPrivate(sk);
  return { sk, pk };
}

function extractAndExpand(dh, kemContext) {
  const suiteId = kemSuiteId();
  const eaePrk = labeledExtract(suiteId, Buffer.alloc(0), "eae_prk", dh);
  return labeledExpand(suiteId, eaePrk, "shared_secret", kemContext, NSECRET);
}

export function encap(pkR, ephemeral) {
  const kp = ephemeral || generateX25519KeyPair();
  const dh = dhX25519(kp.sk, pkR);
  const enc = Buffer.from(kp.pk);
  const kemContext = concat(enc, pkR);
  const sharedSecret = extractAndExpand(dh, kemContext);
  return { sharedSecret, enc, skE: kp.sk };
}

export function decap(enc, skR) {
  if (!enc || enc.length !== NPK) throw new Error("DeserializeError: enc must be 32 bytes");
  const pkR = x25519PublicFromPrivate(skR);
  const dh = dhX25519(skR, enc);
  const kemContext = concat(enc, pkR);
  return extractAndExpand(dh, kemContext);
}

function aeadName(aeadId) {
  if (aeadId === HPKE_AEAD_AES_256_GCM) return { name: "aes-256-gcm", nk: 32 };
  if (aeadId === HPKE_AEAD_AES_128_GCM) return { name: "aes-128-gcm", nk: 16 };
  throw new Error("unsupported AEAD");
}

function keySchedule(mode, sharedSecret, info, kemId, kdfId, aeadId) {
  const suiteId = hpkeSuiteId(kemId, kdfId, aeadId);
  const pskIdHash = labeledExtract(suiteId, Buffer.alloc(0), "psk_id_hash", Buffer.alloc(0));
  const infoHash = labeledExtract(suiteId, Buffer.alloc(0), "info_hash", Buffer.from(info || ""));
  const keyScheduleContext = concat(Buffer.from([mode]), pskIdHash, infoHash);
  const secret = labeledExtract(suiteId, sharedSecret, "secret", Buffer.alloc(0));
  const { nk } = aeadName(aeadId);
  const key = labeledExpand(suiteId, secret, "key", keyScheduleContext, nk);
  const baseNonce = labeledExpand(suiteId, secret, "base_nonce", keyScheduleContext, NN);
  const exporterSecret = labeledExpand(suiteId, secret, "exp", keyScheduleContext, NH);
  return { key, baseNonce, exporterSecret, seq: 0, aeadId };
}

function computeNonce(baseNonce, seq) {
  const nonce = Buffer.from(baseNonce);
  const seqBytes = i2osp(seq, NN);
  for (let i = 0; i < NN; i++) nonce[i] ^= seqBytes[i];
  return nonce;
}

function aeadSeal(aeadId, key, nonce, aad, pt) {
  const { name } = aeadName(aeadId);
  const cipher = crypto.createCipheriv(name, key, nonce);
  if (aad && aad.length) cipher.setAAD(Buffer.from(aad));
  const ct = Buffer.concat([cipher.update(Buffer.from(pt)), cipher.final(), cipher.getAuthTag()]);
  return ct;
}

function aeadOpen(aeadId, key, nonce, aad, ct) {
  const { name } = aeadName(aeadId);
  const buf = Buffer.from(ct);
  if (buf.length < 16) throw new Error("OpenError");
  const tag = buf.subarray(buf.length - 16);
  const data = buf.subarray(0, buf.length - 16);
  const decipher = crypto.createDecipheriv(name, key, nonce);
  if (aad && aad.length) decipher.setAAD(Buffer.from(aad));
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(data), decipher.final()]);
  } catch {
    throw new Error("OpenError");
  }
}

export function setupBaseS(pkR, info, suite = defaultSuite(), ephemeral) {
  const { sharedSecret, enc } = encap(pkR, ephemeral);
  const ctx = keySchedule(HPKE_MODE_BASE, sharedSecret, info, suite.kemId, suite.kdfId, suite.aeadId);
  return { enc, ctx, sharedSecret };
}

export function setupBaseR(enc, skR, info, suite = defaultSuite()) {
  const sharedSecret = decap(enc, skR);
  const ctx = keySchedule(HPKE_MODE_BASE, sharedSecret, info, suite.kemId, suite.kdfId, suite.aeadId);
  return { ctx, sharedSecret };
}

export function contextSeal(ctx, aad, pt) {
  const nonce = computeNonce(ctx.baseNonce, ctx.seq);
  const ct = aeadSeal(ctx.aeadId, ctx.key, nonce, aad, pt);
  ctx.seq += 1;
  return ct;
}

export function contextOpen(ctx, aad, ct) {
  const nonce = computeNonce(ctx.baseNonce, ctx.seq);
  const pt = aeadOpen(ctx.aeadId, ctx.key, nonce, aad, ct);
  ctx.seq += 1;
  return pt;
}

export function defaultSuite() {
  return {
    kemId: HPKE_KEM_X25519_HKDF_SHA256,
    kdfId: HPKE_KDF_HKDF_SHA256,
    aeadId: HPKE_AEAD_AES_256_GCM,
  };
}

export function aes128Suite() {
  return {
    kemId: HPKE_KEM_X25519_HKDF_SHA256,
    kdfId: HPKE_KDF_HKDF_SHA256,
    aeadId: HPKE_AEAD_AES_128_GCM,
  };
}

/** Single-shot RFC 9180 SealBase. info/aad/pt are bytes. */
export function sealBase(pkR, info, aad, pt, suite = defaultSuite(), ephemeral) {
  const { enc, ctx } = setupBaseS(pkR, info, suite, ephemeral);
  const ct = contextSeal(ctx, aad, pt);
  return { enc, ct };
}

/** Single-shot RFC 9180 OpenBase. */
export function openBase(enc, skR, info, aad, ct, suite = defaultSuite()) {
  const { ctx } = setupBaseR(enc, skR, info, suite);
  return contextOpen(ctx, aad, ct);
}

export function exportFromContext(ctx, exporterContext, length, suite = defaultSuite()) {
  const suiteId = hpkeSuiteId(suite.kemId, suite.kdfId, suite.aeadId);
  return labeledExpand(suiteId, ctx.exporterSecret, "sec", Buffer.from(exporterContext || ""), length);
}
