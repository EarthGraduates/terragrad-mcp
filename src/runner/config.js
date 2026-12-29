// runner.json load, schema validation, and permission checks.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { checkDir, checkFile, ensureDir, pathsOverlap, FILE_MODE, DIR_MODE } from "./fsutil.js";
import { validatePathArray } from "./env.js";
import { getAdapter, adapterNames } from "./adapters/index.js";

export const DEFAULT_CONFIG_PATH = path.join(os.homedir(), ".terragrad", "runner", "runner.json");

export function resolveConfigPath(explicit) {
  if (explicit) return path.resolve(explicit);
  return DEFAULT_CONFIG_PATH;
}

export function controllerBotId(entry) {
  if (typeof entry === "string") return entry;
  if (entry && typeof entry === "object") return String(entry.bot_id || "");
  return "";
}

export function normalizeController(entry, profile) {
  if (typeof entry === "string") {
    return {
      bot_id: entry,
      harnesses: Object.keys(profile.harnesses || {}),
      workdirs: Object.keys(profile.workdirs || {}),
      max_idle_timeout_sec: null,
      max_runtime_sec: null,
      allow_cancel: true,
      allow_status: true,
      shorthand: true,
    };
  }
  if (!entry || typeof entry !== "object") {
    throw Object.assign(new Error("controller entry must be a bot_id string or object"), { code: "CONFIG_CONTROLLER" });
  }
  const missing = ["bot_id", "harnesses", "workdirs", "allow_cancel", "allow_status"].filter((k) => entry[k] === undefined);
  if (missing.length) {
    throw Object.assign(new Error("controller object missing required fields: " + missing.join(", ")), { code: "CONFIG_CONTROLLER" });
  }
  if (!Array.isArray(entry.harnesses) || !Array.isArray(entry.workdirs)) {
    throw Object.assign(new Error("controller harnesses and workdirs must be arrays"), { code: "CONFIG_CONTROLLER" });
  }
  const declaredH = new Set(Object.keys(profile.harnesses || {}));
  const declaredW = new Set(Object.keys(profile.workdirs || {}));
  for (const h of entry.harnesses) {
    if (!declaredH.has(h)) {
      throw Object.assign(new Error("controller harness is not declared on the profile: " + h), { code: "CONFIG_CONTROLLER" });
    }
  }
  for (const w of entry.workdirs) {
    if (!declaredW.has(w)) {
      throw Object.assign(new Error("controller workdir is not declared on the profile: " + w), { code: "CONFIG_CONTROLLER" });
    }
  }
  return {
    bot_id: String(entry.bot_id),
    harnesses: entry.harnesses.map(String),
    workdirs: entry.workdirs.map(String),
    max_idle_timeout_sec: entry.max_idle_timeout_sec == null ? null : Number(entry.max_idle_timeout_sec),
    max_runtime_sec: entry.max_runtime_sec == null ? null : Number(entry.max_runtime_sec),
    allow_cancel: Boolean(entry.allow_cancel),
    allow_status: Boolean(entry.allow_status),
    shorthand: false,
  };
}

function resolveMaybeRelative(baseDir, p) {
  if (!p) return p;
  return path.isAbsolute(p) ? p : path.resolve(baseDir, p);
}

export function loadRunnerConfig(configPath) {
  const file = resolveConfigPath(configPath);
  checkFile(file, { mustExist: true, secret: false });
  const raw = JSON.parse(fs.readFileSync(file, "utf8"));
  return { path: file, dir: path.dirname(file), raw };
}

export function validateRunnerConfig(loaded, { profileName } = {}) {
  const { path: file, dir, raw } = loaded;
  const errors = [];
  const warnings = [];
  try { checkFile(file, { secret: false }); } catch (e) { errors.push(e.message); }
  try { checkDir(dir, { runnerDedicated: true }); } catch (e) { errors.push(e.message); }

  if (!raw || typeof raw !== "object") errors.push("runner.json must be an object");
  if (raw.version !== 1 && raw.version !== "1") errors.push("runner.json version must be 1");
  if (!Array.isArray(raw.profiles) || !raw.profiles.length) errors.push("profiles must be a non-empty array");

  const profiles = [];
  const homes = new Map();
  for (const p of raw.profiles || []) {
    if (profileName && p.name !== profileName) continue;
    try {
      profiles.push(validateProfile(p, dir, raw));
    } catch (e) {
      errors.push((p && p.name ? p.name + ": " : "") + e.message);
    }
  }
  if (profileName && !profiles.length && !errors.length) errors.push("profile not found: " + profileName);

  for (const p of profiles) {
    const realHome = fs.existsSync(p.home) ? fs.realpathSync(p.home) : path.resolve(p.home);
    if (homes.has(realHome)) errors.push("profiles " + homes.get(realHome) + " and " + p.name + " share the same home");
    homes.set(realHome, p.name);
  }

  return { ok: errors.length === 0, errors, warnings, profiles, config: raw, configPath: file, configDir: dir };
}

export function validateProfile(p, configDir, root) {
  if (!p || typeof p !== "object") throw new Error("profile must be an object");
  if (!p.name) throw new Error("profile.name is required");
  if (!p.bot_id) throw new Error("profile.bot_id is required");
  const home = resolveMaybeRelative(configDir, p.home || path.join("profiles", p.name, "home"));
  const apiKeyFile = resolveMaybeRelative(configDir, p.api_key_file || path.join("profiles", p.name, "bot.key"));
  const profileDir = path.dirname(home);
  const runs = resolveMaybeRelative(configDir, p.runs || path.join(profileDir, "runs"));
  const state = resolveMaybeRelative(configDir, p.state || path.join(profileDir, "state"));
  const audit = resolveMaybeRelative(configDir, p.audit || path.join(profileDir, "audit.jsonl"));

  if (!p.harnesses || typeof p.harnesses !== "object" || !Object.keys(p.harnesses).length) {
    throw new Error("profile.harnesses must declare at least one harness");
  }
  if (!p.workdirs || typeof p.workdirs !== "object" || !Object.keys(p.workdirs).length) {
    throw new Error("profile.workdirs must declare at least one workdir");
  }

  const pathDirs = validatePathArray(p.path);
  const harnesses = {};
  for (const [name, h] of Object.entries(p.harnesses)) {
    if (!h || typeof h !== "object") throw new Error("harness " + name + " must be an object");
    const adapter = h.adapter || name;
    if (!adapterNames().includes(adapter)) throw new Error("unknown adapter for harness " + name);
    getAdapter(adapter);
    if (!h.command || !path.isAbsolute(h.command)) throw new Error("harness " + name + " command must be an absolute path");
    if (adapter === "custom") {
      if (!h.success || typeof h.success !== "object") {
        throw new Error("custom harness " + name + " must declare an explicit success condition");
      }
    }
    harnesses[name] = {
      ...h,
      adapter,
      idle_timeout_sec: Number(h.idle_timeout_sec || getAdapter(adapter).defaultIdleTimeoutSec),
      max_runtime_sec: Number(h.max_runtime_sec || 1800),
      max_output_bytes: Number(h.max_output_bytes || 262144),
      env_passthrough_secrets: Array.isArray(h.env_passthrough_secrets) ? h.env_passthrough_secrets.map(String) : [],
    };
  }

  const workdirs = {};
  for (const [alias, dir] of Object.entries(p.workdirs)) {
    if (!/^[A-Za-z0-9_-]{1,64}$/.test(alias)) throw new Error("invalid workdir alias: " + alias);
    if (!dir || !path.isAbsolute(dir)) throw new Error("workdir " + alias + " must be an absolute path");
    if (pathsOverlap(dir, home) || pathsOverlap(dir, configDir)) {
      throw new Error("workdir " + alias + " must not overlap TERRAGRAD_HOME or the runner root");
    }
    workdirs[alias] = dir;
  }

  const controllers = (p.controller_bot_ids || []).map((e) => normalizeController(e, { harnesses, workdirs }));
  const controllerIds = controllers.map((c) => c.bot_id);
  if (new Set(controllerIds).size !== controllerIds.length) throw new Error("duplicate controller bot_id");
  const gatewayBotIds = (p.gateway_bot_ids || []).map(String);
  const gatewayControllers = (p.gateway_controllers || []).map((e) => normalizeController(e, { harnesses, workdirs }));
  const gatewayControllerIds = gatewayControllers.map((c) => c.bot_id);

  const overlap = controllerIds.filter((id) => gatewayBotIds.includes(id));
  if (overlap.length) throw new Error("controller_bot_ids ∩ gateway_bot_ids must be empty: " + overlap.join(","));
  const overlap2 = controllerIds.filter((id) => gatewayControllerIds.includes(id));
  if (overlap2.length) throw new Error("controller_bot_ids ∩ gateway_controllers must be empty: " + overlap2.join(","));

  const messageWindow = Number(p.message_window_sec || 900);
  if (messageWindow < 600 || messageWindow > 900) throw new Error("message_window_sec must be between 600 and 900");
  const dedupRetention = Number(p.dedup_retention_sec || 1800);
  if (dedupRetention < messageWindow + 120) throw new Error("dedup_retention_sec must be at least message_window_sec + 120");
  const queueTimeout = Number(p.queue_timeout_sec || 600);
  if (queueTimeout > 900) throw new Error("queue_timeout_sec must not exceed 15 minutes");
  const maxPrompt = Number(p.max_prompt_bytes || 65536);
  if (maxPrompt <= 0 || maxPrompt > 262144) throw new Error("max_prompt_bytes must be between 1 and 262144");

  return {
    name: p.name,
    bot_id: String(p.bot_id),
    api_key_file: apiKeyFile,
    home,
    runs,
    state,
    audit,
    profileDir,
    controller_bot_ids: controllers,
    gateway_bot_ids: gatewayBotIds,
    gateway_controllers: gatewayControllers,
    allow_gateway_tasks: p.allow_gateway_tasks === true,
    max_concurrent: Number(p.max_concurrent || 1),
    max_queued: Number(p.max_queued || 20),
    message_window_sec: messageWindow,
    dedup_retention_sec: dedupRetention,
    queue_timeout_sec: queueTimeout,
    max_prompt_bytes: maxPrompt,
    max_payload_bytes: Number(p.max_payload_bytes || 320 * 1024),
    harnesses,
    workdirs,
    path: pathDirs,
    env_allow: Array.isArray(p.env_allow) ? p.env_allow.map(String) : ["HOME", "LANG"],
    hub_url: root.hub_url,
    max_concurrent_total: Number(root.max_concurrent_total || 2),
    circuit_breaker_failures: Number(p.circuit_breaker_failures || 5),
    circuit_breaker_pause_sec: Number(p.circuit_breaker_pause_sec || 60),
  };
}

export function ensureProfileLayout(profile) {
  ensureDir(profile.home, DIR_MODE);
  ensureDir(profile.runs, DIR_MODE);
  ensureDir(profile.state, DIR_MODE);
  ensureDir(profile.profileDir, DIR_MODE);
}

export function checkProfilePermissions(profile) {
  const errors = [];
  const check = (fn) => { try { fn(); } catch (e) { errors.push(e.message); } };
  check(() => checkDir(profile.home, { runnerDedicated: true }));
  check(() => checkDir(profile.runs, { runnerDedicated: true }));
  check(() => checkDir(profile.state, { runnerDedicated: true }));
  check(() => checkFile(profile.api_key_file, { secret: true }));
  if (fs.existsSync(profile.audit)) check(() => checkFile(profile.audit, { secret: false }));
  for (const f of ["tasks.json", "dedup.json", "cursor.json", "gateway-epoch.json"]) {
    const fp = path.join(profile.state, f);
    if (fs.existsSync(fp)) check(() => checkFile(fp, { secret: false }));
  }
  for (const dir of Object.values(profile.workdirs)) {
    check(() => {
      if (!fs.existsSync(dir)) throw new Error("workdir does not exist: " + dir);
      fs.realpathSync(dir);
    });
  }
  return errors;
}

export function findController(profile, botId) {
  return profile.controller_bot_ids.find((c) => c.bot_id === botId)
    || profile.gateway_controllers.find((c) => c.bot_id === botId)
    || null;
}

export { FILE_MODE, DIR_MODE };
