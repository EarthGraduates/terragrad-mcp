import { canonicalBytes } from "./canonical.js";
import {
  gdcCanonical, memberCertCanonical, channelDistCanonical, memberRoleCanonical, gatewayStateCanonical,
  GDC_MIN_TTL_MS, GDC_MAX_TTL_MS, ROLE_MAX_TTL_MS, CLOCK_SKEW_MS, MEMBER_ROLE_TYPE, GATEWAY_STATE_TYPE,
} from "./wire.js";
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

function parseWindow(issuedAt, notAfter, { now = Date.now(), skewMs = CLOCK_SKEW_MS, maxTtlMs = ROLE_MAX_TTL_MS, code, label }) {
  const issued = Date.parse(issuedAt);
  const until = Date.parse(notAfter);
  if (!Number.isFinite(issued) || !Number.isFinite(until) || until <= issued) {
    throw new E2eeError(code, label + " issued_at/not_after must be valid timestamps");
  }
  const ttl = until - issued;
  if (ttl > maxTtlMs) {
    throw new E2eeError(code, label + " lifetime must be at most 7 days");
  }
  if (now + skewMs < issued || now - skewMs >= until) {
    throw new E2eeError(code, label + " is not currently valid");
  }
  return { issued, until, ttl };
}

export function verifyMemberRole(roleRec, sig, srikEd25519Pub, { now = Date.now(), memberCert = null } = {}) {
  if (!roleRec || typeof roleRec !== "object") {
    throw new E2eeError("MEMBER_ROLE_INVALID", "member role declaration is missing");
  }
  if (!sig) throw new E2eeError("MEMBER_ROLE_INVALID", "member role signature is missing");
  const rec = memberRoleCanonical(roleRec);
  if (rec.type !== MEMBER_ROLE_TYPE) {
    throw new E2eeError("MEMBER_ROLE_INVALID", "member role type must be terragrad.member_role.v1");
  }
  if (rec.role !== "internal" && rec.role !== "gateway") {
    throw new E2eeError("MEMBER_ROLE_INVALID", "member role must be internal or gateway");
  }
  if (!rec.bot_id || !rec.ed25519_pub || !rec.x25519_pub || !rec.switch_id) {
    throw new E2eeError("MEMBER_ROLE_INVALID", "member role declaration is incomplete");
  }
  parseWindow(rec.issued_at, rec.not_after, { now, code: "MEMBER_ROLE_INVALID", label: "member role declaration" });
  const ok = ed25519VerifyB64(srikEd25519Pub, sig, canonicalBytes(rec));
  if (!ok) throw new E2eeError("MEMBER_ROLE_INVALID", "member role SRIK signature invalid");
  if (memberCert) {
    if (rec.bot_id !== memberCert.bot_id
        || rec.ed25519_pub !== memberCert.ed25519_pub
        || rec.x25519_pub !== memberCert.x25519_pub
        || rec.switch_id !== memberCert.switch_id
        || Number(rec.membership_epoch) !== Number(memberCert.membership_epoch)) {
      throw new E2eeError("MEMBER_ROLE_INVALID", "member role declaration does not match the member certificate");
    }
  }
  return rec;
}

export function verifyGatewayState(stateRec, sig, srikEd25519Pub, { now = Date.now(), lastSeenEpoch = 0 } = {}) {
  if (!stateRec || typeof stateRec !== "object") {
    throw new E2eeError("GATEWAY_STATE_INVALID", "gateway state declaration is missing");
  }
  const rec = gatewayStateCanonical(stateRec);
  const signature = sig || stateRec.sig;
  if (!signature) throw new E2eeError("GATEWAY_STATE_INVALID", "gateway state signature is missing");
  if (rec.type !== GATEWAY_STATE_TYPE) {
    throw new E2eeError("GATEWAY_STATE_INVALID", "gateway state type must be terragrad.gateway_state.v1");
  }
  if (!rec.default_bot_id || !rec.switch_id) {
    throw new E2eeError("GATEWAY_STATE_INVALID", "gateway state declaration is incomplete");
  }
  parseWindow(rec.issued_at, rec.not_after, { now, code: "GATEWAY_STATE_INVALID", label: "gateway state declaration" });
  if (Number(rec.gateway_epoch) < Number(lastSeenEpoch || 0)) {
    throw new E2eeError("GATEWAY_STATE_INVALID", "gateway_epoch cannot decrease", {
      last_seen_epoch: lastSeenEpoch,
      provided_epoch: rec.gateway_epoch,
    });
  }
  const ok = ed25519VerifyB64(srikEd25519Pub, signature, canonicalBytes(rec));
  if (!ok) throw new E2eeError("GATEWAY_STATE_INVALID", "gateway state SRIK signature invalid");
  return rec;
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
