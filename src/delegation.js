import { canonicalBytes } from "./canonical.js";
import { gdcCanonical, memberCertCanonical, channelDistCanonical, GDC_MIN_TTL_MS, GDC_MAX_TTL_MS } from "./wire.js";
import { ed25519VerifyB64 } from "./device-crypto.js";
import { E2eeError } from "./errors.js";

export function verifyGatewayDelegation(gdc, srikEd25519Pub, { lastSeenEpoch = 0, now = Date.now() } = {}) {
  if (!gdc || typeof gdc !== "object") {
    throw new E2eeError("GATEWAY_DELEGATION_INVALID", "gateway delegation is missing");
  }
  const rec = gdcCanonical(gdc);
  const nb = Date.parse(rec.not_before);
  const na = Date.parse(rec.not_after);
  if (!Number.isFinite(nb) || !Number.isFinite(na) || na <= nb) {
    throw new E2eeError("GATEWAY_DELEGATION_INVALID", "not_before/not_after must be valid timestamps");
  }
  const ttl = na - nb;
  if (ttl < GDC_MIN_TTL_MS || ttl > GDC_MAX_TTL_MS) {
    throw new E2eeError("GATEWAY_DELEGATION_INVALID", "gateway certificate lifetime must be between 24 hours and 7 days");
  }
  if (now < nb || now >= na) {
    throw new E2eeError("GATEWAY_DELEGATION_INVALID", "gateway delegation is not currently valid");
  }
  if (Number(rec.gateway_epoch) < Number(lastSeenEpoch || 0)) {
    throw new E2eeError("GATEWAY_DELEGATION_INVALID", "gateway_epoch cannot decrease", {
      last_seen_epoch: lastSeenEpoch,
      provided_epoch: rec.gateway_epoch,
    });
  }
  const ok = ed25519VerifyB64(srikEd25519Pub, gdc.sig, canonicalBytes(rec));
  if (!ok) throw new E2eeError("GATEWAY_DELEGATION_INVALID", "gateway delegation SRIK signature invalid");
  return rec;
}

export function verifyMemberCertificate(deviceKey, srikEd25519Pub) {
  if (!deviceKey || typeof deviceKey !== "object") {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "sender member certificate is missing");
  }
  const cert = deviceKey.member_cert;
  const sig = deviceKey.member_cert_sig;
  if (!cert || typeof cert !== "object" || !sig) {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "sender member certificate is missing");
  }
  const rec = memberCertCanonical(cert);
  if (!rec.bot_id || !rec.ed25519_pub || !rec.x25519_pub || !rec.switch_id) {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "sender member certificate is incomplete");
  }
  const ok = ed25519VerifyB64(srikEd25519Pub, sig, canonicalBytes(rec));
  if (!ok) throw new E2eeError("E2EE_SIGNATURE_INVALID", "sender member certificate signature invalid");
  return rec;
}

export function normalizeChannelDistribution(dist) {
  if (!dist || typeof dist !== "object") {
    throw new E2eeError("KEY_ROTATION_REQUIRED", "channel key distribution is missing");
  }
  const envelopes = Array.isArray(dist.envelopes) ? dist.envelopes.map((item) => ({
    recipient_bot_id: String(item.recipient_bot_id || ""),
    enc: String(item.enc || ""),
    wrapped_ck: String(item.wrapped_ck || ""),
  })) : [];
  envelopes.sort((a, b) => (a.recipient_bot_id < b.recipient_bot_id ? -1 : 1));
  return channelDistCanonical({
    admin_kid: String(dist.admin_kid || ""),
    channel_id: String(dist.channel_id || ""),
    epoch: Number(dist.epoch),
    switch_id: String(dist.switch_id || ""),
    envelopes,
  });
}

export function verifyChannelAdminSignature(adminPub, adminSig, distribution) {
  if (!adminPub || !adminSig) {
    throw new E2eeError("E2EE_SIGNATURE_INVALID", "channel key administrator signature is missing");
  }
  const rec = normalizeChannelDistribution(distribution);
  const ok = ed25519VerifyB64(adminPub, adminSig, canonicalBytes(rec));
  if (!ok) throw new E2eeError("E2EE_SIGNATURE_INVALID", "channel key administrator signature invalid");
  return rec;
}
