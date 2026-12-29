// Rate-limited local audit log. Never records secrets or full prompts.
import fs from "node:fs";
import path from "node:path";
import { FILE_MODE, ensureDir } from "./fsutil.js";

const MAX_BYTES = 10 * 1024 * 1024;
const KEEP_FILES = 10;
const WINDOW_MS = 60_000;
const DETAIL_PER_KEY = 5;
const MAX_KEYS = 1000;
const MAX_LINES_PER_MIN = 100;

function clip(v, n = 128) {
  const s = String(v ?? "");
  return s.length > n ? s.slice(0, n) : s;
}

export function createAuditLog(file, { profile } = {}) {
  ensureDir(path.dirname(file));
  const buckets = new Map();
  let overflow = { count: 0, first: null, last: null };
  let windowStart = Date.now();
  let linesThisWindow = 0;

  function rotateIfNeeded() {
    try {
      if (!fs.existsSync(file)) return;
      const st = fs.statSync(file);
      if (st.size < MAX_BYTES) return;
      for (let i = KEEP_FILES - 1; i >= 1; i--) {
        const src = file + "." + i;
        const dst = file + "." + (i + 1);
        if (fs.existsSync(src)) fs.renameSync(src, dst);
      }
      fs.renameSync(file, file + ".1");
      const extra = file + "." + (KEEP_FILES + 1);
      if (fs.existsSync(extra)) fs.unlinkSync(extra);
    } catch { /* disk errors pause later */ }
  }

  function append(obj) {
    rotateIfNeeded();
    const line = JSON.stringify(obj) + "\n";
    fs.appendFileSync(file, line, { mode: FILE_MODE });
    try { fs.chmodSync(file, FILE_MODE); } catch { /* best effort */ }
  }

  function flushWindow(now = Date.now()) {
    for (const [key, b] of buckets) {
      if (b.suppressed > 0) {
        append({
          ts: new Date(now).toISOString(),
          profile,
          event: "reject_summary",
          sender_bot_id: b.sender,
          reason_code: b.reason,
          first_ts: b.first,
          last_ts: b.last,
          total: b.total,
          suppressed: b.suppressed,
        });
      }
    }
    if (overflow.count) {
      append({
        ts: new Date(now).toISOString(),
        profile,
        event: "reject_summary",
        sender_bot_id: "overflow",
        reason_code: "overflow",
        first_ts: overflow.first,
        last_ts: overflow.last,
        total: overflow.count,
        suppressed: overflow.count,
      });
    }
    buckets.clear();
    overflow = { count: 0, first: null, last: null };
    windowStart = now;
    linesThisWindow = 0;
  }

  function maybeRotateWindow(now) {
    if (now - windowStart >= WINDOW_MS) flushWindow(now);
  }

  function lifecycle(event) {
    maybeRotateWindow(Date.now());
    append({
      ts: new Date().toISOString(),
      profile,
      event: event.event,
      message_id: clip(event.message_id, 80),
      task_id: clip(event.task_id, 64),
      sender_bot_id: clip(event.sender_bot_id, 80),
      result: event.result,
      reason_code: event.reason_code,
      harness: clip(event.harness, 64),
      workdir_alias: clip(event.workdir_alias, 64),
      exit_code: event.exit_code,
      duration_ms: event.duration_ms,
      terminate_reason: event.terminate_reason,
      truncated: event.truncated,
      prompt_sha256: event.prompt_sha256,
      prompt_bytes: event.prompt_bytes,
    });
  }

  function reject({ sender_bot_id, reason_code, message_id, task_id }) {
    const now = Date.now();
    maybeRotateWindow(now);
    const sender = sender_bot_id || "unknown";
    const reason = reason_code || "rejected";
    const key = sender + "\0" + reason;
    if (!buckets.has(key) && buckets.size >= MAX_KEYS) {
      overflow.count += 1;
      overflow.first = overflow.first || new Date(now).toISOString();
      overflow.last = new Date(now).toISOString();
      return;
    }
    const b = buckets.get(key) || { sender, reason, total: 0, suppressed: 0, detailed: 0, first: null, last: null };
    b.total += 1;
    b.first = b.first || new Date(now).toISOString();
    b.last = new Date(now).toISOString();
    if (b.detailed < DETAIL_PER_KEY && linesThisWindow < MAX_LINES_PER_MIN) {
      b.detailed += 1;
      linesThisWindow += 1;
      append({
        ts: new Date(now).toISOString(),
        profile,
        event: "reject",
        sender_bot_id: clip(sender, 80),
        reason_code: clip(reason, 64),
        message_id: clip(message_id, 80),
        task_id: clip(task_id, 64),
      });
    } else {
      b.suppressed += 1;
    }
    buckets.set(key, b);
  }

  function close() {
    flushWindow(Date.now());
  }

  return { lifecycle, reject, close, flush: () => flushWindow(Date.now()) };
}
