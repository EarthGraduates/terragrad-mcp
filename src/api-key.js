// Resolve the bot API key from TERRAGRAD_API_KEY or TERRAGRAD_API_KEY_FILE.
// Priority: TERRAGRAD_API_KEY > TERRAGRAD_API_KEY_FILE. Never logs the key.
import fs from "node:fs";
import path from "node:path";
import { resolveHome } from "./keystore.js";

export class ApiKeyError extends Error {
  constructor(message, code = "API_KEY_FILE") {
    super(message);
    this.name = "ApiKeyError";
    this.code = code;
  }
}

function isWindows() {
  return process.platform === "win32";
}

function missingFileMessage(absPath, env) {
  const home = resolveHome(env);
  return (
    "Terragrad bot key file not found: " + absPath +
    '. Re-run "terragrad setup" or restore ' + path.join(home, "bot.key") + "."
  );
}

function assertRegularFile(absPath, lst) {
  if (!lst || lst.isSymbolicLink() || lst.isFIFO() || lst.isDirectory() || lst.isSocket() || lst.isCharacterDevice() || lst.isBlockDevice() || !lst.isFile()) {
    throw new ApiKeyError("TERRAGRAD_API_KEY_FILE is not a regular file", "API_KEY_FILE_TYPE");
  }
}

/**
 * Read TERRAGRAD_API_KEY_FILE with lstat + open + fstat.
 * Rejects relative paths, symlinks, FIFOs, directories, and other non-regular files.
 */
export function readApiKeyFile(filePath, { env = process.env, stderr = null } = {}) {
  const raw = String(filePath || "").trim();
  if (!raw) {
    throw new ApiKeyError("TERRAGRAD_API_KEY_FILE must be an absolute path", "API_KEY_FILE_PATH");
  }
  if (!path.isAbsolute(raw)) {
    throw new ApiKeyError("TERRAGRAD_API_KEY_FILE must be an absolute path", "API_KEY_FILE_PATH");
  }
  const absPath = raw;

  let lst;
  try {
    lst = fs.lstatSync(absPath);
  } catch (e) {
    if (e && e.code === "ENOENT") {
      throw new ApiKeyError(missingFileMessage(absPath, env), "API_KEY_FILE_MISSING");
    }
    throw new ApiKeyError(
      "Terragrad bot key file not found: " + absPath + '. Re-run "terragrad setup" or restore ' + path.join(resolveHome(env), "bot.key") + ".",
      "API_KEY_FILE_UNREADABLE",
    );
  }
  assertRegularFile(absPath, lst);

  let fd;
  try {
    fd = fs.openSync(absPath, "r");
  } catch (e) {
    if (e && e.code === "ENOENT") {
      throw new ApiKeyError(missingFileMessage(absPath, env), "API_KEY_FILE_MISSING");
    }
    throw new ApiKeyError(
      "Terragrad bot key file is unreadable: " + absPath + '. Re-run "terragrad setup" or restore ' + path.join(resolveHome(env), "bot.key") + ".",
      "API_KEY_FILE_UNREADABLE",
    );
  }
  try {
    const fst = fs.fstatSync(fd);
    if (!fst.isFile() || fst.isFIFO() || fst.isDirectory() || fst.isSocket()) {
      throw new ApiKeyError("TERRAGRAD_API_KEY_FILE is not a regular file", "API_KEY_FILE_TYPE");
    }
    if (lst.ino && fst.ino && (lst.ino !== fst.ino || lst.dev !== fst.dev)) {
      throw new ApiKeyError("TERRAGRAD_API_KEY_FILE is not a regular file", "API_KEY_FILE_TYPE");
    }
    if (!isWindows() && (fst.mode & 0o077) !== 0 && stderr) {
      stderr.write(
        "[terragrad] warning: " + absPath + " is readable by group or others; run: chmod 600 " + absPath + "\n",
      );
    }
    return fs.readFileSync(fd, "utf8").trim();
  } finally {
    fs.closeSync(fd);
  }
}

/**
 * Resolve the bot API key.
 * Returns { key, source, error, missingFile }.
 * Does not throw for missing configuration so MCP initialize/tools/list still work.
 * Throws (or returns error) for invalid TERRAGRAD_API_KEY_FILE usage.
 */
export function resolveApiKey(env = process.env, { stderr = null, throwOnFileError = false } = {}) {
  const direct = String(env.TERRAGRAD_API_KEY || "").trim();
  if (direct) return { key: direct, source: "env", error: null };

  const file = String(env.TERRAGRAD_API_KEY_FILE || "").trim();
  if (!file) return { key: "", source: "none", error: null };

  try {
    const key = readApiKeyFile(file, { env, stderr });
    return { key, source: "file", error: null, path: path.resolve(file) };
  } catch (e) {
    if (throwOnFileError) throw e;
    return { key: "", source: "file", error: e && e.message ? e.message : String(e), code: e && e.code };
  }
}
