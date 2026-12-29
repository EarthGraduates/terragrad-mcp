// Controlled child environment: never inherit Runner env.
import fs from "node:fs";
import path from "node:path";

const FORBIDDEN_EXACT = new Set([
  "NODE_OPTIONS", "NODE_PATH", "NODE_EXTRA_CA_CERTS",
  "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP",
  "BASH_ENV", "ENV", "ZDOTDIR", "SHELLOPTS", "BASHOPTS",
  "PERL5OPT", "PERL5LIB", "RUBYOPT",
  "LD_PRELOAD", "LD_LIBRARY_PATH",
  "PATH",
]);

const FORBIDDEN_PREFIX = ["TERRAGRAD_", "LD_", "DYLD_"];

export const DEFAULT_SYSTEM_PATH = ["/usr/local/bin", "/usr/bin", "/bin"];

export function isForbiddenEnvName(name) {
  const upper = String(name || "").toUpperCase();
  if (FORBIDDEN_EXACT.has(upper)) return true;
  return FORBIDDEN_PREFIX.some((p) => upper.startsWith(p));
}

export function validatePathArray(pathArr) {
  if (!Array.isArray(pathArr) || pathArr.length === 0) {
    throw Object.assign(new Error("profile.path must be a non-empty array of existing absolute directories"), { code: "CONFIG_PATH" });
  }
  const out = [];
  for (const item of pathArr) {
    if (typeof item !== "string" || !item || !path.isAbsolute(item)) {
      throw Object.assign(new Error("profile.path entries must be absolute directories"), { code: "CONFIG_PATH" });
    }
    if (item === "." || item.includes("\0")) {
      throw Object.assign(new Error("profile.path rejects empty, relative, or NUL entries"), { code: "CONFIG_PATH" });
    }
    let st;
    try { st = fs.statSync(item); } catch {
      throw Object.assign(new Error("profile.path directory does not exist: " + item), { code: "CONFIG_PATH" });
    }
    if (!st.isDirectory()) {
      throw Object.assign(new Error("profile.path entry is not a directory: " + item), { code: "CONFIG_PATH" });
    }
    out.push(item);
  }
  return out;
}

export function buildChildEnv({
  pathDirs,
  envAllow = [],
  envPassthroughSecrets = [],
  sourceEnv = process.env,
} = {}) {
  const env = Object.create(null);
  const dirs = validatePathArray(pathDirs && pathDirs.length ? pathDirs : DEFAULT_SYSTEM_PATH);
  env.PATH = dirs.join(path.delimiter);

  for (const name of envAllow) {
    if (typeof name !== "string" || !name) continue;
    if (isForbiddenEnvName(name)) continue;
    if (Object.prototype.hasOwnProperty.call(sourceEnv, name) && sourceEnv[name] != null) {
      env[name] = String(sourceEnv[name]);
    }
  }

  for (const name of envPassthroughSecrets) {
    if (typeof name !== "string" || !name) continue;
    if (isForbiddenEnvName(name)) continue;
    if (Object.prototype.hasOwnProperty.call(sourceEnv, name) && sourceEnv[name] != null) {
      env[name] = String(sourceEnv[name]);
    }
  }

  for (const key of Object.keys(env)) {
    if (isForbiddenEnvName(key) && key !== "PATH") delete env[key];
  }
  return env;
}
