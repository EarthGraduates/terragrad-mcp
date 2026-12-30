// Input validation for bot names, home slugs, and browser URLs.
const CONTROL_OR_BIDI = /[\u0000-\u001F\u007F-\u009F\u200B-\u200F\u202A-\u202E\u2066-\u2069\uFEFF]/;
const SLUG_RE = /^[a-z0-9-]{1,64}$/;

export function hasUnsafeChars(value) {
  const s = String(value ?? "");
  if (!s) return true;
  if (s.includes("..") || s.includes("/") || s.includes("\\") || s.includes("\0")) return true;
  return CONTROL_OR_BIDI.test(s);
}

export function assertSafeSlug(slug, label = "terragrad_home_slug") {
  const s = String(slug ?? "");
  if (!SLUG_RE.test(s) || hasUnsafeChars(s)) {
    const err = new Error(label + " is invalid or contains a path-traversal sequence");
    err.code = "INVALID_SLUG";
    throw err;
  }
  return s;
}

export function assertSafeBotName(name) {
  const s = String(name ?? "").trim();
  if (!s || s.length > 200 || hasUnsafeChars(s)) {
    const err = new Error("bot_name is invalid or contains a path-traversal sequence");
    err.code = "INVALID_BOT_NAME";
    throw err;
  }
  return s;
}

export function slugify(input) {
  const s = String(input || "")
    .toLowerCase()
    .replace(/[^a-z0-9-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "")
    .slice(0, 64);
  return s || "bot";
}

export function hubOrigin(hubUrl) {
  const u = new URL(String(hubUrl || "").trim());
  return { protocol: u.protocol, host: u.host, origin: u.origin, href: u.href.replace(/\/+$/, "") };
}

function hasControlChars(s) {
  return CONTROL_OR_BIDI.test(String(s || ""));
}

/**
 * Browser URLs must be https: and the host must exactly match the configured Hub host.
 * http: is rejected (including localhost). Control characters are rejected.
 */
export function validateBrowserUrl(raw, hubUrl) {
  const text = String(raw || "");
  if (!text || hasControlChars(text)) {
    const err = new Error("verification URL contains control characters or is empty");
    err.code = "UNSAFE_BROWSER_URL";
    throw err;
  }
  let parsed;
  try {
    parsed = new URL(text);
  } catch {
    const err = new Error("verification URL is not a valid URL");
    err.code = "UNSAFE_BROWSER_URL";
    throw err;
  }
  if (parsed.protocol !== "https:") {
    const err = new Error("verification URL must use https:");
    err.code = "UNSAFE_BROWSER_URL";
    throw err;
  }
  const expected = hubOrigin(hubUrl);
  if (expected.protocol !== "https:") {
    const err = new Error("configured Hub URL must use https: before opening a browser");
    err.code = "UNSAFE_BROWSER_URL";
    throw err;
  }
  if (parsed.host !== expected.host) {
    const err = new Error("verification URL host does not match the configured Hub host");
    err.code = "UNSAFE_BROWSER_URL";
    throw err;
  }
  if (parsed.username || parsed.password) {
    const err = new Error("verification URL must not contain credentials");
    err.code = "UNSAFE_BROWSER_URL";
    throw err;
  }
  return parsed.href;
}

export function connectionModeFromCli(mode) {
  if (mode === "runner") return "runner";
  return "local_mcp";
}
