// Binary encodings required by the Hub v0.3 E2EE wire format.
import crypto from "node:crypto";

export function bytesToB64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

export function b64urlToBytes(s) {
  if (typeof s !== "string" || !s) return null;
  if (!/^[A-Za-z0-9_-]+$/.test(s)) return null;
  try {
    const buf = Buffer.from(s, "base64url");
    if (bytesToB64url(buf) !== s) return null;
    return buf;
  } catch {
    return null;
  }
}

export function hex(buf) {
  return Buffer.from(buf).toString("hex");
}

export function sha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

export function sha256HexUtf8(s) {
  return sha256Hex(Buffer.from(String(s), "utf8"));
}

export function randomBytes(n) {
  return crypto.randomBytes(n);
}

export function utf8(s) {
  return Buffer.from(String(s), "utf8");
}

export function timingSafeEqualHex(a, b) {
  if (typeof a !== "string" || typeof b !== "string") return false;
  const aa = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (aa.length !== bb.length) return false;
  return crypto.timingSafeEqual(aa, bb);
}
