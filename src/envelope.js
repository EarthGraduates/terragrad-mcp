// e2ee_v1 envelope construction, verification, encryption, and franking.
import {
  E2EE_V, SECURITY_E2EE_V1, SUITE_E2EE_V1, FRANK_LABEL, HPKE_INFO, PLACEHOLDER_TEXT,
  SIGNED_ENVELOPE_FIELDS, AAD_OMIT_FIELDS,
} from "./wire.js";
import { canonical, canonicalBytes } from "./canonical.js";
import { bytesToB64url, b64urlToBytes, sha256Hex, randomBytes, utf8 } from "./encoding.js";
import { aes256gcmSeal, aes256gcmOpen, ed25519SignB64, ed25519VerifyB64 } from "./device-crypto.js";
import { sealBase, openBase } from "./hpke.js";
import { E2eeError } from "./errors.js";

export function signedEnvelopeObject(envelope) {
  const out = {};
  for (const k of SIGNED_ENVELOPE_FIELDS) {
    const v = envelope[k];
    if (k === "v" || k === "sender_gateway_epoch" || k === "key_epoch" || k === "sender_seq") {
      out[k] = v === undefined || v === null || v === "" ? 0 : Number(v);
    } else {
      out[k] = v === undefined || v === null ? "" : String(v);
    }
  }
  out.v = Number(envelope.v ?? E2EE_V);
  return out;
}

export function aadObject(signed) {
  const out = { ...signed };
  for (const k of AAD_OMIT_FIELDS) delete out[k];
  return out;
}

export function frankingCommitment(fields) {
  return sha256Hex(canonicalBytes({
    label: FRANK_LABEL,
    k_f: fields.k_f ?? "",
    plaintext: fields.plaintext ?? "",
    message_id: fields.message_id ?? "",
    from_switch_id: fields.from_switch_id ?? "",
    from_user_code: fields.from_user_code ?? "",
    from_bot_id: fields.from_bot_id ?? "",
    to_switch_id: fields.to_switch_id ?? "",
    to_user_code: fields.to_user_code ?? "",
    to_bot_id: fields.to_bot_id ?? "",
    channel_id: fields.channel_id ?? "",
    reply_to_message_id: fields.reply_to_message_id ?? "",
    timestamp: fields.timestamp ?? fields.created_at_sender ?? "",
  }));
}

export function hpkeAad(fields) {
  return canonicalBytes({
    message_id: fields.message_id ?? "",
    from_bot_id: fields.from_bot_id ?? "",
    to_bot_id: fields.to_bot_id ?? "",
    to_user_code: fields.to_user_code ?? "",
    key_epoch: Number(fields.key_epoch || 0),
  });
}

function normalizeIds(fields) {
  return {
    v: E2EE_V,
    security_mode: SECURITY_E2EE_V1,
    suite: SUITE_E2EE_V1,
    from_switch_id: fields.from_switch_id || "",
    from_user_code: fields.from_user_code || "",
    from_bot_id: fields.from_bot_id || "",
    to_switch_id: fields.to_switch_id || "",
    to_user_code: fields.to_user_code || "",
    to_bot_id: fields.to_bot_id || "",
    channel_id: fields.channel_id || "",
    sender_gateway_epoch: Number(fields.sender_gateway_epoch || 0),
    key_epoch: Number(fields.key_epoch || 0),
    message_id: fields.message_id || "",
    client_message_id: fields.client_message_id || "",
    reply_to_message_id: fields.reply_to_message_id || "",
    created_at_sender: fields.created_at_sender || new Date().toISOString(),
    sender_seq: Number(fields.sender_seq || 0),
    prev_sender_hash: fields.prev_sender_hash || "",
    signer_kid: fields.signer_kid || "",
  };
}

export function sealDirectMessage({
  parts, recipientX25519Pub, senderEd25519Priv, fields,
}) {
  const mk = randomBytes(32);
  const kf = randomBytes(32);
  const kfB64 = bytesToB64url(kf);
  const innerObj = { parts, k_f: kfB64 };
  const inner = canonicalBytes(innerObj);
  const nonce = randomBytes(12);
  const base = normalizeIds(fields);
  const aad = canonicalBytes(aadObject(signedEnvelopeObject({
    ...base,
    ciphertext: "",
    nonce: "",
    enc: "",
    wrapped_mk: "",
    commitment: "",
    payload_sha256: "",
  })));
  const ciphertext = aes256gcmSeal(mk, nonce, inner, aad);
  const recipientPub = typeof recipientX25519Pub === "string" ? b64urlToBytes(recipientX25519Pub) : recipientX25519Pub;
  if (!recipientPub || recipientPub.length !== 32) {
    throw new E2eeError("PEER_KEY_MISMATCH", "recipient X25519 public key is missing");
  }
  const wrapped = sealBase(recipientPub, utf8(HPKE_INFO), hpkeAad(base), mk);
  const envelope = {
    ...base,
    ciphertext: bytesToB64url(ciphertext),
    nonce: bytesToB64url(nonce),
    enc: bytesToB64url(wrapped.enc),
    wrapped_mk: bytesToB64url(wrapped.ct),
    commitment: "",
    payload_sha256: sha256Hex(ciphertext),
  };
  envelope.commitment = frankingCommitment({
    ...envelope,
    k_f: kfB64,
    plaintext: canonical(parts),
    timestamp: envelope.created_at_sender,
  });
  envelope.ed25519_sig = ed25519SignB64(senderEd25519Priv, canonicalBytes(signedEnvelopeObject(envelope)));
  return { envelope, k_f: kfB64, inner: innerObj };
}

export function sealChannelMessage({
  parts, channelKey, senderEd25519Priv, fields,
}) {
  const kf = randomBytes(32);
  const kfB64 = bytesToB64url(kf);
  const innerObj = { parts, k_f: kfB64 };
  const inner = canonicalBytes(innerObj);
  const nonce = randomBytes(12);
  const base = normalizeIds({ ...fields, sender_gateway_epoch: 0 });
  const aad = canonicalBytes(aadObject(signedEnvelopeObject({
    ...base,
    ciphertext: "",
    nonce: "",
    enc: "",
    wrapped_mk: "",
    commitment: "",
    payload_sha256: "",
  })));
  const ck = typeof channelKey === "string" ? b64urlToBytes(channelKey) : channelKey;
  if (!ck || ck.length !== 32) throw new E2eeError("KEY_ROTATION_REQUIRED", "channel epoch key CK_e is missing");
  const ciphertext = aes256gcmSeal(ck, nonce, inner, aad);
  const envelope = {
    ...base,
    ciphertext: bytesToB64url(ciphertext),
    nonce: bytesToB64url(nonce),
    enc: "",
    wrapped_mk: "",
    commitment: "",
    payload_sha256: sha256Hex(ciphertext),
  };
  envelope.commitment = frankingCommitment({
    ...envelope,
    k_f: kfB64,
    plaintext: canonical(parts),
    timestamp: envelope.created_at_sender,
  });
  envelope.ed25519_sig = ed25519SignB64(senderEd25519Priv, canonicalBytes(signedEnvelopeObject(envelope)));
  return { envelope, k_f: kfB64, inner: innerObj };
}

export function verifyEnvelopeSignature(envelope, senderEd25519Pub) {
  const signed = signedEnvelopeObject(envelope);
  return ed25519VerifyB64(senderEd25519Pub, envelope.ed25519_sig, canonicalBytes(signed));
}

function envelopeEnc(envelope) {
  return envelope.enc || envelope.eph_pub || "";
}

export function openDirectMessage({ envelope, recipientX25519Priv, senderEd25519Pub }) {
  if (!verifyEnvelopeSignature(envelope, senderEd25519Pub)) {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "envelope signature verification failed");
  }
  const ct = b64urlToBytes(envelope.ciphertext);
  const nonce = b64urlToBytes(envelope.nonce);
  if (!ct || !nonce || nonce.length !== 12) {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "envelope ciphertext or nonce is invalid");
  }
  if (sha256Hex(ct) !== envelope.payload_sha256) {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "payload_sha256 does not match ciphertext");
  }
  const sk = typeof recipientX25519Priv === "string" ? b64urlToBytes(recipientX25519Priv) : recipientX25519Priv;
  const enc = b64urlToBytes(envelopeEnc(envelope));
  const wrapped = b64urlToBytes(envelope.wrapped_mk);
  if (!sk || !enc || !wrapped) throw new E2eeError("E2EE_SIGNATURE_INVALID", "HPKE wrap is missing");
  let mk;
  try {
    mk = openBase(enc, sk, utf8(HPKE_INFO), hpkeAad(envelope), wrapped);
  } catch {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "HPKE open failed");
  }
  const signed = signedEnvelopeObject(envelope);
  const aad = canonicalBytes(aadObject(signed));
  let innerBytes;
  try {
    innerBytes = aes256gcmOpen(mk, nonce, ct, aad);
  } catch {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "payload decryption failed");
  }
  return finishOpen(envelope, innerBytes);
}

export function openChannelMessage({ envelope, channelKey, senderEd25519Pub }) {
  if (!verifyEnvelopeSignature(envelope, senderEd25519Pub)) {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "envelope signature verification failed");
  }
  const ct = b64urlToBytes(envelope.ciphertext);
  const nonce = b64urlToBytes(envelope.nonce);
  if (!ct || !nonce || nonce.length !== 12) {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "envelope ciphertext or nonce is invalid");
  }
  if (sha256Hex(ct) !== envelope.payload_sha256) {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "payload_sha256 does not match ciphertext");
  }
  const ck = typeof channelKey === "string" ? b64urlToBytes(channelKey) : channelKey;
  if (!ck || ck.length !== 32) throw new E2eeError("KEY_ROTATION_REQUIRED", "channel epoch key CK_e is missing");
  const signed = signedEnvelopeObject(envelope);
  const aad = canonicalBytes(aadObject(signed));
  let innerBytes;
  try {
    innerBytes = aes256gcmOpen(ck, nonce, ct, aad);
  } catch {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "payload decryption failed");
  }
  return finishOpen(envelope, innerBytes);
}

function finishOpen(envelope, innerBytes) {
  let inner;
  try {
    inner = JSON.parse(innerBytes.toString("utf8"));
  } catch {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "inner plaintext is not valid JSON");
  }
  const parts = inner.parts;
  const kf = inner.k_f;
  const expected = frankingCommitment({
    ...envelope,
    k_f: kf,
    plaintext: canonical(parts),
    timestamp: envelope.created_at_sender,
  });
  if (expected !== envelope.commitment) {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "franking commitment mismatch");
  }
  return { parts, k_f: kf, inner };
}

export function verifyDisclosedMessage({ envelope, k_f, parts, plaintext, senderEd25519Pub }) {
  if (senderEd25519Pub && !verifyEnvelopeSignature(envelope, senderEd25519Pub)) {
    return { ok: false, code: "E2EE_SIGNATURE_INVALID", reason: "signature" };
  }
  const pt = plaintext ?? canonical(parts);
  const expected = frankingCommitment({
    ...envelope,
    k_f,
    plaintext: pt,
    timestamp: envelope.created_at_sender,
  });
  if (expected !== envelope.commitment) {
    return { ok: false, code: "E2EE_SIGNATURE_INVALID", reason: "commitment" };
  }
  return { ok: true, commitment: expected };
}

export function senderChainHash(envelope) {
  return sha256Hex(canonicalBytes({ ...signedEnvelopeObject(envelope), ed25519_sig: envelope.ed25519_sig || "" }));
}

export function placeholderParts() {
  return [{ kind: "text", text: PLACEHOLDER_TEXT }];
}

export function wrapChannelKey(recipientX25519Pub, ck, fields) {
  const pk = typeof recipientX25519Pub === "string" ? b64urlToBytes(recipientX25519Pub) : recipientX25519Pub;
  const wrapped = sealBase(
    pk,
    utf8(HPKE_INFO),
    canonicalBytes({
      channel_id: fields.channel_id || "",
      epoch: Number(fields.epoch || 0),
      recipient_bot_id: fields.recipient_bot_id || "",
    }),
    ck,
  );
  return { enc: bytesToB64url(wrapped.enc), wrapped_ck: bytesToB64url(wrapped.ct) };
}

export function unwrapChannelKey(recipientX25519Priv, encB64, wrappedB64, fields) {
  const sk = typeof recipientX25519Priv === "string" ? b64urlToBytes(recipientX25519Priv) : recipientX25519Priv;
  return openBase(
    b64urlToBytes(encB64),
    sk,
    utf8(HPKE_INFO),
    canonicalBytes({
      channel_id: fields.channel_id || "",
      epoch: Number(fields.epoch || 0),
      recipient_bot_id: fields.recipient_bot_id || "",
    }),
    b64urlToBytes(wrappedB64),
  );
}
