// Outbound Hub client used by Runner. Never logs API keys.
import { DEFAULT_HUB_URL, resolveTimeoutMs } from "../server.js";

function normalizeHubUrl(url) {
  return String(url || DEFAULT_HUB_URL).trim().replace(/\/+$/, "");
}

export function createRunnerHub({ hubUrl, apiKey, timeoutMs }) {
  const base = normalizeHubUrl(hubUrl);
  const timeout = resolveTimeoutMs(timeoutMs);
  let seq = 0;

  async function a2a(method, params) {
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), timeout);
    try {
      const res = await fetch(base + "/a2a", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Accept: "application/json",
          Authorization: "Bearer " + apiKey,
          "User-Agent": "terragrad-mcp-runner/0.4.0",
        },
        body: JSON.stringify({ jsonrpc: "2.0", id: "runner-" + (++seq), method, params: params || {} }),
        signal: controller.signal,
      });
      const body = await res.text();
      let parsed;
      try { parsed = JSON.parse(body); } catch { parsed = null; }
      const retryAfter = parsed?.error?.data?.retry_after_sec
        ?? parsed?.retry_after_sec
        ?? parsed?.result?.retry_after_sec
        ?? parsed?.result?.poll_advice?.min_retry_after_sec
        ?? (res.headers.get("retry-after") ? Number(res.headers.get("retry-after")) : undefined);
      if (parsed && parsed.error) {
        const err = new Error(parsed.error.message || "hub error");
        err.hub = parsed.error;
        err.retry_after_sec = retryAfter;
        err.code = parsed.error.data?.code || parsed.error.code;
        throw err;
      }
      if (parsed && parsed.result !== undefined) {
        return { result: parsed.result, retry_after_sec: retryAfter, status: res.status };
      }
      const err = new Error("unexpected hub response HTTP " + res.status);
      err.retry_after_sec = retryAfter;
      err.status = res.status;
      throw err;
    } finally {
      clearTimeout(timer);
    }
  }

  return { a2a, hubUrl: base };
}

export function readRetryAfter(source) {
  if (!source || typeof source !== "object") return 0;
  const candidates = [
    source.retry_after_sec,
    source.poll_advice?.min_retry_after_sec,
    source.data?.retry_after_sec,
    source.error?.data?.retry_after_sec,
    source.error?.retry_after_sec,
  ];
  let max = 0;
  for (const c of candidates) {
    const n = Number(c);
    if (Number.isFinite(n) && n > max) max = n;
  }
  return max;
}

export function computePollWaitSec({ pollAdvice, retryAfterSec, minSec = 30, jitter = true } = {}) {
  const server = Math.max(
    Number(pollAdvice?.min_retry_after_sec || 0),
    Number(retryAfterSec || 0),
    0,
  );
  const base = Math.max(minSec, server);
  const j = jitter ? 1 + Math.floor(Math.random() * 5) : 0;
  return base + j;
}
