import { b64urlToBytes, bytesToB64url, sha256Hex } from "./encoding.js";

export function parseInviteFragment(raw) {
  let s = String(raw || "").trim();
  const hash = s.indexOf("#");
  if (hash >= 0) s = s.slice(hash + 1);
  s = s.replace(/^#/, "");
  if (!s) return { invite_id: "", secret: "", extras: {}, srik: null };
  const parts = s.split(".");
  const invite_id = parts[0] || "";
  const secret = parts[1] || "";
  const extras = {};
  for (let i = 2; i < parts.length; i++) {
    const p = parts[i];
    const eq = p.indexOf("=");
    if (eq > 0) extras[p.slice(0, eq)] = p.slice(eq + 1);
    else extras["seg" + i] = p;
  }
  let srik = null;
  if (extras.k) {
    const joined = b64urlToBytes(extras.k);
    if (joined && joined.length === 64) {
      srik = {
        srik_ed25519_pub: bytesToB64url(joined.subarray(0, 32)),
        srik_x25519_pub: bytesToB64url(joined.subarray(32, 64)),
        fingerprint: sha256Hex(joined),
      };
    }
  }
  return { invite_id, secret, extras, srik, v: extras.v || "" };
}

export function inviteFragmentSuffix(srikEd25519Pub, srikX25519Pub) {
  const a = b64urlToBytes(srikEd25519Pub);
  const b = b64urlToBytes(srikX25519Pub);
  if (!a || !b || a.length !== 32 || b.length !== 32) return "";
  const joined = Buffer.concat([a, b]);
  return ".k=" + bytesToB64url(joined) + ".v=1";
}

export function srikFingerprint(edPub, xPub) {
  const a = b64urlToBytes(edPub);
  const b = b64urlToBytes(xPub);
  if (!a || !b) return null;
  return sha256Hex(Buffer.concat([a, b]));
}

/** Draft Safety Number: truncated SHA-256(sort(SRIK_A, SRIK_B)). Truncation length is unspecified. */
export function safetyNumber(localEd, localX, peerEd, peerX) {
  const local = Buffer.concat([b64urlToBytes(localEd), b64urlToBytes(localX)]);
  const peer = Buffer.concat([b64urlToBytes(peerEd), b64urlToBytes(peerX)]);
  const [a, b] = Buffer.compare(local, peer) <= 0 ? [local, peer] : [peer, local];
  return sha256Hex(Buffer.concat([a, b]));
}
