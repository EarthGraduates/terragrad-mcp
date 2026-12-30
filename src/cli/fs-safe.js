// Safe filesystem helpers for CLI config writes: 0600 backups, atomic replace, runner.json lock.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { pidAlive } from "../runner/fsutil.js";

export const FILE_MODE = 0o600;
export const DIR_MODE = 0o700;
export const BEGIN_MARK = "# BEGIN TERRAGRAD MANAGED BLOCK";
export const END_MARK = "# END TERRAGRAD MANAGED BLOCK";

export function ensureDir(dir, mode = DIR_MODE) {
  fs.mkdirSync(dir, { recursive: true, mode });
  try { fs.chmodSync(dir, mode); } catch { /* best effort */ }
}

export function timestampStamp(d = new Date()) {
  const p = (n) => String(n).padStart(2, "0");
  return (
    d.getFullYear() + p(d.getMonth() + 1) + p(d.getDate()) + "-" +
    p(d.getHours()) + p(d.getMinutes()) + p(d.getSeconds())
  );
}

export function atomicWrite(file, data, mode = FILE_MODE) {
  const dir = path.dirname(file);
  ensureDir(dir);
  const tmp = path.join(dir, "." + path.basename(file) + "." + process.pid + "." + crypto.randomBytes(8).toString("hex") + ".tmp");
  const fd = fs.openSync(tmp, "w", mode);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try { fs.chmodSync(tmp, mode); } catch { /* best effort */ }
  fs.renameSync(tmp, file);
  try { fs.chmodSync(file, mode); } catch { /* best effort */ }
}

export function backupFile(file) {
  if (!fs.existsSync(file)) return null;
  const bak = file + ".bak." + timestampStamp();
  const src = fs.readFileSync(file);
  const fd = fs.openSync(bak, "w", FILE_MODE);
  try {
    fs.writeFileSync(fd, src);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  try { fs.chmodSync(bak, FILE_MODE); } catch { /* best effort */ }
  return bak;
}

export function fileSha256(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

export function readJsonStrict(file) {
  const raw = fs.readFileSync(file, "utf8");
  try {
    return JSON.parse(raw);
  } catch {
    const err = new Error(file + " is not valid JSON; refuse to overwrite. Repair the file manually.");
    err.code = "JSON_CORRUPT";
    throw err;
  }
}

function sleepMs(ms) {
  const end = Date.now() + ms;
  while (Date.now() < end) {
    /* busy wait for short lock polling in sync helpers */
  }
}

export function runnerLockPath(configPath) {
  return configPath + ".lock";
}

export function acquireRunnerJsonLock(configPath, { timeoutMs = 10000, staleMs = 60000 } = {}) {
  const lockFile = runnerLockPath(configPath);
  ensureDir(path.dirname(configPath));
  const started = Date.now();
  while (true) {
    try {
      const fd = fs.openSync(lockFile, "wx", FILE_MODE);
      const rec = JSON.stringify({ pid: process.pid, acquired_at: new Date().toISOString() }) + "\n";
      fs.writeFileSync(fd, rec);
      fs.fsyncSync(fd);
      fs.closeSync(fd);
      try { fs.chmodSync(lockFile, FILE_MODE); } catch { /* ignore */ }
      return {
        lockFile,
        release() {
          try {
            const cur = JSON.parse(fs.readFileSync(lockFile, "utf8"));
            if (cur && cur.pid === process.pid) fs.unlinkSync(lockFile);
          } catch { /* ignore */ }
        },
      };
    } catch (e) {
      if (!e || e.code !== "EEXIST") throw e;
      let stale = false;
      try {
        const rec = JSON.parse(fs.readFileSync(lockFile, "utf8"));
        const age = Date.now() - Date.parse(rec.acquired_at || 0);
        const live = pidAlive(rec.pid);
        if (!live.alive || (Number.isFinite(age) && age > staleMs)) stale = true;
      } catch {
        stale = true;
      }
      if (stale) {
        try { fs.unlinkSync(lockFile); } catch { /* ignore */ }
        continue;
      }
      if (Date.now() - started > timeoutMs) {
        const err = new Error("timed out waiting for runner.json lock at " + lockFile);
        err.code = "RUNNER_LOCK_TIMEOUT";
        throw err;
      }
      sleepMs(50);
    }
  }
}

export function inspectTomlMarkers(text) {
  const src = String(text || "");
  const begins = [];
  const ends = [];
  const lines = src.split(/\r?\n/);
  for (let i = 0; i < lines.length; i++) {
    if (lines[i].trim() === BEGIN_MARK) begins.push(i);
    if (lines[i].trim() === END_MARK) ends.push(i);
  }
  if (begins.length === 0 && ends.length === 0) return { ok: true, present: false };
  if (begins.length !== 1 || ends.length !== 1) {
    return { ok: false, reason: "TOML managed-block markers are missing, duplicated, or unbalanced" };
  }
  if (begins[0] > ends[0]) {
    return { ok: false, reason: "TOML managed-block markers are in reverse order" };
  }
  return { ok: true, present: true, begin: begins[0], end: ends[0] };
}
