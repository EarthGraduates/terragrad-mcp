import { canonicalBytes } from "./canonical.js";
import { gdcCanonical, GDC_MIN_TTL_MS, GDC_MAX_TTL_MS } from "./wire.js";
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
