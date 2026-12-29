// Cross-process directory lock shared by stdio MCP and Runner.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import {
  FILE_MODE, atomicWrite, readJson, lstatSafe, hostname, processStartTime, pidAlive, ensureDir,
} from "./fsutil.js";

export class LockError extends Error {
  constructor(message, extra) {
    super(message);
    this.name = "LockError";
    this.code = extra?.code || "LOCK_HELD";
    this.data = extra || {};
  }
}

function lockPaths(home) {
  return {
    lock: path.join(home, ".runner.lock"),
    guard: path.join(home, ".runner.lock.guard"),
  };
}

function readLock(file) {
  const rec = readJson(file, null);
  if (!rec || typeof rec !== "object") return null;
  return rec;
}

function holderStatus(rec) {
  if (!rec || !rec.pid) return { stale: true, unknown: false, reason: "missing" };
  const live = pidAlive(rec.pid);
  if (live.unknown) return { stale: false, unknown: true, reason: "eperm" };
  if (!live.alive) return { stale: true, unknown: false, reason: "dead" };
  const start = processStartTime(rec.pid);
  if (start && rec.start_time && String(start) !== String(rec.start_time)) {
    return { stale: true, unknown: false, reason: "pid_reuse" };
  }
  if (!start && rec.start_time && process.platform !== "linux") {
    return { stale: false, unknown: false, reason: "alive" };
  }
  return { stale: false, unknown: false, reason: "alive" };
}

function writeTempLock(home, rec) {
  const tmp = path.join(home, ".runner.lock." + process.pid + "." + crypto.randomBytes(8).toString("hex") + ".tmp");
  atomicWrite(tmp, JSON.stringify(rec, null, 2) + "\n", FILE_MODE);
  return tmp;
}

function publishLock(tmp, dest) {
  try {
    fs.linkSync(tmp, dest);
    try { fs.chmodSync(dest, FILE_MODE); } catch { /* best effort */ }
    return true;
  } catch (e) {
    if (e && e.code === "EEXIST") return false;
    throw e;
  } finally {
    try { fs.unlinkSync(tmp); } catch { /* ignore */ }
  }
}

function acquireGuard(home) {
  const { guard } = lockPaths(home);
  const rec = {
    pid: process.pid,
    start_time: processStartTime(process.pid),
    acquired_at: new Date().toISOString(),
  };
  const tmp = path.join(home, ".runner.lock.guard." + process.pid + "." + crypto.randomBytes(6).toString("hex") + ".tmp");
  atomicWrite(tmp, JSON.stringify(rec) + "\n", FILE_MODE);
  try {
    fs.linkSync(tmp, guard);
    try { fs.chmodSync(guard, FILE_MODE); } catch { /* best effort */ }
    return rec;
  } catch (e) {
    try { fs.unlinkSync(tmp); } catch { /* ignore */ }
    if (e && e.code === "EEXIST") {
      const existing = readLock(guard);
      const st = holderStatus(existing);
      const err = new LockError("directory lock guard is held; owner must clear a leftover guard after confirming no process is taking over", {
        code: "LOCK_GUARD",
        guard,
        holder: existing,
        stale: st.stale,
      });
      throw err;
    }
    throw e;
  } finally {
    try { fs.unlinkSync(tmp); } catch { /* ignore */ }
  }
}

function releaseGuard(home) {
  const { guard } = lockPaths(home);
  try { fs.unlinkSync(guard); } catch { /* ignore */ }
}

function newLockRecord(mode) {
  return {
    pid: process.pid,
    start_time: processStartTime(process.pid),
    mode,
    host: hostname(),
    lock_id: crypto.randomBytes(16).toString("hex"),
    acquired_at: new Date().toISOString(),
  };
}

export function inspectLock(home) {
  const { lock, guard } = lockPaths(home);
  const rec = lstatSafe(lock) ? readLock(lock) : null;
  const guardRec = lstatSafe(guard) ? readLock(guard) : null;
  return {
    lock: rec,
    lock_status: rec ? holderStatus(rec) : null,
    guard: guardRec,
    guard_status: guardRec ? holderStatus(guardRec) : null,
  };
}

export function acquireHomeLock(home, { mode = "stdio" } = {}) {
  ensureDir(home);
  const { lock } = lockPaths(home);
  acquireGuard(home);
  try {
    const existing = lstatSafe(lock) ? readLock(lock) : null;
    if (existing) {
      const st = holderStatus(existing);
      if (st.unknown) {
        throw new LockError("cannot determine lock holder state; refusing to take over", {
          code: "LOCK_UNKNOWN",
          holder: existing,
        });
      }
      if (!st.stale) {
        throw new LockError("TERRAGRAD_HOME is locked by another terragrad-mcp process", {
          code: "LOCK_HELD",
          holder: existing,
        });
      }
      const again = readLock(lock);
      if (!again || again.lock_id !== existing.lock_id) {
        throw new LockError("stale lock changed during takeover", { code: "LOCK_RACE", holder: again });
      }
      const st2 = holderStatus(again);
      if (!st2.stale) {
        throw new LockError("TERRAGRAD_HOME is locked by another terragrad-mcp process", {
          code: "LOCK_HELD",
          holder: again,
        });
      }
      fs.unlinkSync(lock);
    }
    const rec = newLockRecord(mode);
    const tmp = writeTempLock(home, rec);
    if (!publishLock(tmp, lock)) {
      const holder = readLock(lock);
      throw new LockError("TERRAGRAD_HOME is locked by another terragrad-mcp process", {
        code: "LOCK_HELD",
        holder,
      });
    }
    return {
      home,
      record: rec,
      release() { releaseHomeLock(home, rec.lock_id); },
    };
  } finally {
    releaseGuard(home);
  }
}

export function releaseHomeLock(home, lockId) {
  const { lock } = lockPaths(home);
  try {
    acquireGuard(home);
  } catch {
    return;
  }
  try {
    const rec = lstatSafe(lock) ? readLock(lock) : null;
    if (rec && rec.lock_id === lockId && rec.pid === process.pid) {
      fs.unlinkSync(lock);
    }
  } finally {
    releaseGuard(home);
  }
}
