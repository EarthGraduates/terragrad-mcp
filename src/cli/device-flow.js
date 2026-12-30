// RFC 8628-style Device Flow client: start, URL validation, poll state machine, decrypt.
import os from "node:os";
import { DEFAULT_HUB_URL } from "./meta.js";
import { generateCliKeyPair, encodeCliPub, openDevicePayload, zeroize } from "./device-seal.js";
import { validateBrowserUrl, assertSafeBotName, assertSafeSlug } from "./validate.js";

const TERMINAL = new Set(["access_denied", "expired_token", "consumed", "poll_limit_exceeded"]);

function normalizeHub(url) {
  return String(url || DEFAULT_HUB_URL).trim().replace(/\/+$/, "");
}

async function postJson(fetchImpl, url, body) {
  const res = await fetchImpl(url, {
    method: "POST",
    headers: { "Content-Type": "application/json", Accept: "application/json" },
    body: JSON.stringify(body),
  });
  let parsed = null;
  const text = await res.text();
  try { parsed = text ? JSON.parse(text) : null; } catch { parsed = null; }
  return { status: res.status, body: parsed, text };
}

export function pollDecision(body) {
  const error = body && typeof body === "object" ? body.error : undefined;
  if (body && body.ok === true && body.sealed_payload) return { action: "approved", body };
  if (error === "authorization_pending") return { action: "pending", interval: body.interval };
  if (error === "slow_down") return { action: "slow_down", interval: body.interval };
  if (TERMINAL.has(error)) return { action: "stop", error };
  if (error) return { action: "stop", error };
  return { action: "retry" };
}

export async function startDeviceFlow({
  hubUrl = DEFAULT_HUB_URL,
  hostname = os.hostname(),
  osArch = process.platform + "/" + process.arch,
  connectionMode = "local_mcp",
  suggestedName,
  clientHint,
  fetchImpl = fetch,
} = {}) {
  const keys = generateCliKeyPair();
  const hub = normalizeHub(hubUrl);
  const started = await postJson(fetchImpl, hub + "/auth/device/start", {
    cli_ephemeral_pubkey: encodeCliPub(keys.pk),
    hostname,
    os_arch: osArch,
    connection_mode: connectionMode,
    suggested_name: suggestedName,
    client_hint: clientHint,
  });
  if (started.status !== 201 || !started.body || started.body.ok !== true) {
    zeroize(keys.sk);
    const err = new Error("device start failed: " + ((started.body && (started.body.error || started.body.message)) || ("HTTP " + started.status)));
    err.code = "DEVICE_START";
    err.response = started.body;
    throw err;
  }
  const body = started.body;
  const verificationUri = validateBrowserUrl(body.verification_uri, hub);
  const verificationUriComplete = body.verification_uri_complete
    ? validateBrowserUrl(body.verification_uri_complete, hub)
    : verificationUri;
  return {
    keys,
    hub,
    sessionId: body.session_id,
    deviceCode: body.device_code,
    userCode: body.user_code,
    verificationUri,
    verificationUriComplete,
    expiresIn: Number(body.expires_in || 600),
    interval: Number(body.interval || 3),
    connectionMode,
  };
}

export async function pollDeviceFlow(session, {
  fetchImpl = fetch,
  sleep = (ms) => new Promise((r) => setTimeout(r, ms)),
  now = () => Date.now(),
  maxNetworkFailures = 5,
} = {}) {
  let interval = session.interval;
  const deadline = now() + session.expiresIn * 1000;
  let networkFailures = 0;
  while (now() < deadline) {
    await sleep(interval * 1000);
    let polled;
    try {
      polled = await postJson(fetchImpl, session.hub + "/auth/device/poll", { device_code: session.deviceCode });
      networkFailures = 0;
    } catch (e) {
      networkFailures += 1;
      if (networkFailures > maxNetworkFailures) {
        const err = new Error("device poll failed after repeated network errors; re-run terragrad setup");
        err.code = "DEVICE_NETWORK";
        throw err;
      }
      continue;
    }
    const decision = pollDecision(polled.body || {});
    if (decision.action === "pending") continue;
    if (decision.action === "slow_down") {
      interval = Number(decision.interval || interval + 5);
      session.interval = interval;
      continue;
    }
    if (decision.action === "stop") {
      const err = new Error("device authorization " + decision.error);
      err.code = decision.error;
      throw err;
    }
    if (decision.action === "approved") {
      return decryptApproved(session, polled.body);
    }
  }
  const err = new Error("device authorization expired; re-run terragrad setup");
  err.code = "expired_token";
  throw err;
}

function aadField(outer, name) {
  if (outer && outer[name]) return outer[name];
  const sealed = outer && outer.sealed_payload;
  if (sealed && typeof sealed === "object" && sealed[name]) return sealed[name];
  return "";
}

export function decryptApproved(session, outer) {
  const botName = aadField(outer, "bot_name");
  const expiresAt = aadField(outer, "expires_at");
  const connectionMode = aadField(outer, "connection_mode") || session.connectionMode;
  if (!botName || !expiresAt) {
    throw new Error("poll response missing bot_name or expires_at required for AAD");
  }
  const inner = openDevicePayload({
    cliSk: session.keys.sk,
    cliPkRaw: session.keys.pk,
    envelope: outer.sealed_payload,
    sessionId: outer.session_id || session.sessionId,
    userCode: outer.user_code || session.userCode,
    switchId: outer.switch_id,
    botId: outer.bot_id,
    botName,
    connectionMode,
    expiresAt,
  });
  if (String(inner.switch_id) !== String(outer.switch_id) || String(inner.bot_id) !== String(outer.bot_id)) {
    throw new Error("inner payload switch_id/bot_id does not match outer poll metadata");
  }
  if (String(inner.protocol_version) !== "1") {
    throw new Error("inner protocol_version mismatch");
  }
  if (String(inner.connection_mode) !== String(session.connectionMode)
      && String(inner.connection_mode) !== String(connectionMode)) {
    throw new Error("inner connection_mode mismatch");
  }
  assertSafeBotName(inner.bot_name);
  assertSafeSlug(inner.terragrad_home_slug);
  if (!inner.bot_api_key) throw new Error("inner payload missing bot_api_key");
  zeroize(session.keys.sk);
  return { inner, outer };
}

export function terminalMessage(code) {
  switch (code) {
    case "access_denied":
      return "Authorization denied. / 授权已被拒绝。";
    case "expired_token":
      return "Authorization expired. Re-run terragrad setup. / 授权已过期，请重新运行 terragrad setup。";
    case "consumed":
      return "Authorization already consumed. / 授权已被使用。";
    case "poll_limit_exceeded":
      return "Poll limit exceeded. Re-run terragrad setup. / 轮询次数超限，请重新运行 terragrad setup。";
    default:
      return "Device authorization failed: " + code;
  }
}
