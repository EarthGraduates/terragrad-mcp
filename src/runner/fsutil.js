// Shared filesystem helpers for Runner and the stdio directory lock.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";

export const FILE_MODE = 0o600;
export const DIR_MODE = 0o700;
export const KEY_READ_BITS = 0o044;

export function currentUid() {
  return typeof process.geteuid === "function" ? process.geteuid() : null;
}

export function ensureDir(dir, mode = DIR_MODE) {
  fs.mkdirSync(dir, { recursive: true, mode });
  try { fs.chmodSync(dir, mode); } catch { /* best effort */ }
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

export function writeJson(file, obj, mode = FILE_MODE) {
  atomicWrite(file, JSON.stringify(obj, null, 2) + "\n", mode);
}

export function readJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (e) {
    if (e && e.code === "ENOENT") return fallback;
    throw e;
  }
}

export function lstatSafe(p) {
  try { return fs.lstatSync(p); } catch (e) {
    if (e && e.code === "ENOENT") return null;
    throw e;
  }
}

export function isWindows() {
  return process.platform === "win32";
}

export function assertOwnedByCurrentUser(p, st) {
  const uid = currentUid();
  if (uid == null) return;
  if (st.uid !== uid) {
    const err = new Error(p + " is not owned by the current user");
    err.code = "PERM_OWNER";
    throw err;
  }
}

export function assertNotGroupOrOtherWritable(p, st) {
  if (isWindows()) return;
  if ((st.mode & 0o022) !== 0) {
    const err = new Error(p + " is group- or other-writable");
    err.code = "PERM_WRITABLE";
    throw err;
  }
}

export function assertNotGroupOrOtherReadable(p, st) {
  if (isWindows()) return;
  if ((st.mode & KEY_READ_BITS) !== 0) {
    const err = new Error(p + " is group- or other-readable");
    err.code = "PERM_READABLE";
    throw err;
  }
}

export function assertNotSymlink(p, st) {
  if (st.isSymbolicLink()) {
    const err = new Error(p + " must not be a symbolic link");
    err.code = "PERM_SYMLINK";
    throw err;
  }
}

export function checkDir(p, { mustExist = true, runnerDedicated = false } = {}) {
  const st = lstatSafe(p);
  if (!st) {
    if (mustExist) {
      const err = new Error(p + " does not exist");
      err.code = "PERM_MISSING";
      throw err;
    }
    return null;
  }
  if (runnerDedicated) assertNotSymlink(p, st);
  if (!st.isDirectory() && !st.isSymbolicLink()) {
    const err = new Error(p + " is not a directory");
    err.code = "PERM_NOT_DIR";
    throw err;
  }
  const real = st.isSymbolicLink() ? fs.statSync(p) : st;
  assertOwnedByCurrentUser(p, real);
  assertNotGroupOrOtherWritable(p, real);
  return real;
}

export function checkFile(p, { mustExist = true, secret = false } = {}) {
  const st = lstatSafe(p);
  if (!st) {
    if (mustExist) {
      const err = new Error(p + " does not exist");
      err.code = "PERM_MISSING";
      throw err;
    }
    return null;
  }
  if (st.isSymbolicLink()) {
    const err = new Error(p + " must not be a symbolic link");
    err.code = "PERM_SYMLINK";
    throw err;
  }
  if (!st.isFile()) {
    const err = new Error(p + " is not a regular file");
    err.code = "PERM_NOT_FILE";
    throw err;
  }
  assertOwnedByCurrentUser(p, st);
  assertNotGroupOrOtherWritable(p, st);
  if (secret) assertNotGroupOrOtherReadable(p, st);
  return st;
}

export function realpathInside(candidate, root) {
  const resolvedRoot = fs.realpathSync(root);
  const resolved = fs.realpathSync(candidate);
  const rel = path.relative(resolvedRoot, resolved);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    const err = new Error(candidate + " resolves outside " + root);
    err.code = "PATH_ESCAPE";
    throw err;
  }
  return resolved;
}

export function pathsOverlap(a, b) {
  const ra = path.resolve(a);
  const rb = path.resolve(b);
  if (ra === rb) return true;
  const relAb = path.relative(ra, rb);
  const relBa = path.relative(rb, ra);
  const inside = (rel) => rel && !rel.startsWith("..") && !path.isAbsolute(rel);
  return inside(relAb) || inside(relBa);
}

export function hostname() {
  try { return os.hostname(); } catch { return "unknown"; }
}

export function processStartTime(pid) {
  const n = Number(pid);
  if (!Number.isInteger(n) || n <= 0) return null;
  try {
    if (fs.existsSync("/proc/" + n + "/stat")) {
      const stat = fs.readFileSync("/proc/" + n + "/stat", "utf8");
      const rparen = stat.lastIndexOf(")");
      const rest = stat.slice(rparen + 2).trim().split(/\s+/);
      return rest[19] || null;
    }
  } catch { /* fall through */ }
  try {
    if (process.platform === "win32") {
      return null;
    }
  } catch { /* ignore */ }
  return null;
}

export function pidAlive(pid) {
  const n = Number(pid);
  if (!Number.isInteger(n) || n <= 0) return { alive: false, unknown: false };
  try {
    process.kill(n, 0);
    return { alive: true, unknown: false };
  } catch (e) {
    if (e && e.code === "EPERM") return { alive: true, unknown: true };
    return { alive: false, unknown: false };
  }
}
