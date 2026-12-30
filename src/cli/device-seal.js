// Device Flow sealed delivery: X25519 + HKDF-SHA256 + AES-256-GCM.
// Byte layout matches Hub spec §4.2 exactly (lp16 length prefixes, raw 32-byte pubs).
import crypto from "node:crypto";
import { bytesToB64url, b64urlToBytes } from "../encoding.js";
import { generateX25519KeyPair, x25519PublicFromPrivate } from "../hpke.js";
import { aes256gcmSeal, aes256gcmOpen } from "../device-crypto.js";

export const DEVICE_ALG = "X25519-HKDF-SHA256-AES256GCM";
export const DEVICE_PROTOCOL_VERSION = "1";

export function lp16(x) {
  const buf = Buffer.isBuffer(x) ? x : Buffer.from(String(x), "utf8");
  if (buf.length > 65535) throw new Error("lp16 overflow");
  const len = Buffer.alloc(2);
  len.writeUInt16BE(buf.length);
  return Buffer.concat([len, buf]);
}

export function concatLp16(parts) {
  return Buffer.concat(parts.map((p) => lp16(p)));
}

export function decodeCanonicalPub(b64, label = "public key") {
  const raw = b64urlToBytes(b64);
  if (!raw || raw.length !== 32) {
    const err = new Error(label + " must be canonical base64url of 32 bytes");
    err.code = "INVALID_PUBKEY";
    throw err;
  }
  return raw;
}

export function decodeCanonicalNonce(b64) {
  const raw = b64urlToBytes(b64);
  if (!raw || raw.length !== 12) {
    const err = new Error("nonce must be canonical base64url of 12 bytes");
    err.code = "INVALID_NONCE";
    throw err;
  }
  return raw;
}

function importX25519Private(raw32) {
  const pk = x25519PublicFromPrivate(raw32);
  return crypto.createPrivateKey({
    key: {
      kty: "OKP",
      crv: "X25519",
      d: Buffer.from(raw32).toString("base64url"),
      x: Buffer.from(pk).toString("base64url"),
    },
    format: "jwk",
  });
}

function importX25519Public(raw32) {
  return crypto.createPublicKey({
    key: { kty: "OKP", crv: "X25519", x: Buffer.from(raw32).toString("base64url") },
    format: "jwk",
  });
}

export function x25519SharedSecret(skRaw, pkRaw) {
  if (!skRaw || skRaw.length !== 32 || !pkRaw || pkRaw.length !== 32) {
    throw new Error("X25519 keys must be 32 bytes");
  }
  const shared = crypto.diffieHellman({
    privateKey: importX25519Private(skRaw),
    publicKey: importX25519Public(pkRaw),
  });
  if (shared.length !== 32) throw new Error("X25519 shared secret must be 32 bytes");
  const zeros = Buffer.alloc(32, 0);
  if (crypto.timingSafeEqual(shared, zeros)) {
    const err = new Error("X25519 shared secret is all zeros");
    err.code = "INVALID_SHARED";
    throw err;
  }
  return shared;
}

export function deriveDeviceKek({ shared, sessionId, userCode, hubPkRaw, cliPkRaw }) {
  const salt = crypto.createHash("sha256").update(Buffer.concat([
    lp16("tg-device-v1/salt"),
    lp16(sessionId),
    lp16(userCode),
  ])).digest();
  const info = Buffer.concat([
    lp16("tg-device-v1/kek"),
    lp16(hubPkRaw),
    lp16(cliPkRaw),
  ]);
  return Buffer.from(crypto.hkdfSync("sha256", shared, salt, info, 32));
}

export function buildDeviceAad({
  protocolVersion = DEVICE_PROTOCOL_VERSION,
  sessionId,
  userCode,
  switchId,
  botId,
  botName,
  connectionMode,
  expiresAt,
  hubPkRaw,
  cliPkRaw,
}) {
  return Buffer.concat([
    lp16("tg-device-v1/aad"),
    lp16(protocolVersion),
    lp16(sessionId),
    lp16(userCode),
    lp16(switchId),
    lp16(botId),
    lp16(botName),
    lp16(connectionMode),
    lp16(expiresAt),
    lp16(hubPkRaw),
    lp16(cliPkRaw),
  ]);
}

export function generateCliKeyPair() {
  return generateX25519KeyPair();
}

export function zeroize(buf) {
  if (buf && Buffer.isBuffer(buf)) buf.fill(0);
}

export function sealDevicePayload({
  cliPkRaw,
  sessionId,
  userCode,
  switchId,
  botId,
  botName,
  connectionMode,
  expiresAt,
  plaintextObj,
  hubKeyPair,
  nonce,
}) {
  const hub = hubKeyPair || generateX25519KeyPair();
  const shared = x25519SharedSecret(hub.sk, cliPkRaw);
  const kek = deriveDeviceKek({
    shared, sessionId, userCode, hubPkRaw: hub.pk, cliPkRaw,
  });
  const aad = buildDeviceAad({
    sessionId, userCode, switchId, botId, botName, connectionMode, expiresAt,
    hubPkRaw: hub.pk, cliPkRaw,
  });
  const n = nonce || crypto.randomBytes(12);
  const pt = Buffer.from(JSON.stringify(plaintextObj), "utf8");
  const ct = aes256gcmSeal(kek, n, pt, aad);
  kek.fill(0);
  shared.fill(0);
  return {
    envelope: {
      v: 1,
      alg: DEVICE_ALG,
      hub_ephemeral_pubkey: bytesToB64url(hub.pk),
      nonce: bytesToB64url(n),
      ciphertext: bytesToB64url(ct),
    },
    hubPkRaw: hub.pk,
  };
}

export function openDevicePayload({
  cliSk,
  cliPkRaw,
  envelope,
  sessionId,
  userCode,
  switchId,
  botId,
  botName,
  connectionMode,
  expiresAt,
}) {
  if (!envelope || envelope.v !== 1 || envelope.alg !== DEVICE_ALG) {
    throw new Error("sealed_payload version or alg is invalid");
  }
  const hubPkRaw = decodeCanonicalPub(envelope.hub_ephemeral_pubkey, "hub_ephemeral_pubkey");
  const nonce = decodeCanonicalNonce(envelope.nonce);
  const ct = b64urlToBytes(envelope.ciphertext);
  if (!ct || ct.length < 16) throw new Error("sealed_payload ciphertext is invalid");
  const shared = x25519SharedSecret(cliSk, hubPkRaw);
  const kek = deriveDeviceKek({
    shared, sessionId, userCode, hubPkRaw, cliPkRaw,
  });
  const aad = buildDeviceAad({
    sessionId, userCode, switchId, botId, botName, connectionMode, expiresAt,
    hubPkRaw, cliPkRaw,
  });
  let pt;
  try {
    pt = aes256gcmOpen(kek, nonce, ct, aad);
  } catch {
    kek.fill(0);
    shared.fill(0);
    throw new Error("sealed_payload decryption failed");
  }
  kek.fill(0);
  shared.fill(0);
  return JSON.parse(pt.toString("utf8"));
}

export function encodeCliPub(pkRaw) {
  return bytesToB64url(pkRaw);
}
