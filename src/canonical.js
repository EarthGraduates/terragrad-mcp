// Hub canonical() encoding: sorted object keys, no whitespace, undefined omitted.
// Matches terragrad-hub e2ee.js canonical() used for signatures and franking.

export function canonical(v) {
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map((x) => (x === undefined ? "null" : canonical(x))).join(",") + "]";
  const keys = Object.keys(v).filter((k) => v[k] !== undefined).sort();
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + canonical(v[k])).join(",") + "}";
}

export function canonicalBytes(v) {
  return Buffer.from(canonical(v), "utf8");
}
