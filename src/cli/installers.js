// Safe writers for 7 MCP clients / Harnesses and runner.json.
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  atomicWrite, backupFile, ensureDir, readJsonStrict, fileSha256,
  inspectTomlMarkers, BEGIN_MARK, END_MARK, FILE_MODE, acquireRunnerJsonLock,
} from "./fs-safe.js";
import { parseYaml, dumpYaml, findMcpEntry } from "./yaml.js";
import { clientPaths, dshConfigPath, which } from "./scan.js";

export function mcpServerEntry({ command, hubUrl, home, keyFile }) {
  return {
    command,
    args: ["mcp"],
    env: {
      TERRAGRAD_HUB_URL: hubUrl,
      TERRAGRAD_HOME: home,
      TERRAGRAD_API_KEY_FILE: keyFile,
    },
  };
}

function mergeJsonMcp(file, entry) {
  ensureDir(path.dirname(file));
  let doc = { mcpServers: {} };
  let bak = null;
  if (fs.existsSync(file)) {
    bak = backupFile(file);
    doc = readJsonStrict(file);
    if (!doc || typeof doc !== "object" || Array.isArray(doc)) {
      const err = new Error(file + " is not a JSON object; refuse to overwrite");
      err.code = "JSON_CORRUPT";
      throw err;
    }
  }
  const servers = doc.mcpServers && typeof doc.mcpServers === "object" && !Array.isArray(doc.mcpServers)
    ? doc.mcpServers
    : {};
  servers.terragrad = entry;
  doc.mcpServers = servers;
  atomicWrite(file, JSON.stringify(doc, null, 2) + "\n", fs.existsSync(file) ? (fs.statSync(file).mode & 0o777) || 0o644 : 0o644);
  return { path: file, backup: bak };
}

function removeJsonMcp(file) {
  if (!fs.existsSync(file)) return { path: file, removed: false };
  const bak = backupFile(file);
  const doc = readJsonStrict(file);
  if (doc && doc.mcpServers && typeof doc.mcpServers === "object") {
    delete doc.mcpServers.terragrad;
  }
  atomicWrite(file, JSON.stringify(doc, null, 2) + "\n", (fs.statSync(file).mode & 0o777) || 0o644);
  return { path: file, backup: bak, removed: true };
}

function writeClaudeCode(entry, { env = process.env, spawn = spawnSync } = {}) {
  const json = JSON.stringify(entry);
  if (json.includes("tgb_")) {
    throw new Error("refusing to pass a plaintext bot key to claude mcp add-json");
  }
  const claude = which("claude", env);
  if (claude) {
    const r = spawn(claude, ["mcp", "add-json", "--scope", "user", "terragrad", json], {
      encoding: "utf8",
      env,
      windowsHide: true,
    });
    if (r.status === 0) return { path: clientPaths(env).claudeJson, method: "claude-mcp-add-json" };
  }
  return writeClaudeJsonFallback(entry, env);
}

function writeClaudeJsonFallback(entry, env) {
  const file = clientPaths(env).claudeJson;
  let lastErr;
  for (let attempt = 0; attempt < 3; attempt++) {
    const existed = fs.existsSync(file);
    const mtime = existed ? fs.statSync(file).mtimeMs : 0;
    const hash = existed ? fileSha256(file) : "";
    const bak = existed ? backupFile(file) : null;
    let doc = { mcpServers: {} };
    if (existed) doc = readJsonStrict(file);
    if (!doc.mcpServers || typeof doc.mcpServers !== "object") doc.mcpServers = {};
    doc.mcpServers.terragrad = entry;
    const tmp = file + ".terragrad.tmp";
    atomicWrite(tmp, JSON.stringify(doc, null, 2) + "\n", 0o600);
    if (existed) {
      const mtime2 = fs.statSync(file).mtimeMs;
      const hash2 = fileSha256(file);
      if (mtime2 !== mtime || hash2 !== hash) {
        try { fs.unlinkSync(tmp); } catch { /* ignore */ }
        lastErr = new Error("Claude Code rewrote ~/.claude.json during merge; close Claude Code and retry");
        continue;
      }
    }
    fs.renameSync(tmp, file);
    return { path: file, backup: bak, method: "json-fallback" };
  }
  throw lastErr || new Error("failed to write ~/.claude.json");
}

function writeDshYaml(entry, { profile, env = process.env }) {
  if (!profile) throw new Error("DeepSeek Harness profile is required");
  const file = dshConfigPath(profile, env);
  if (!fs.existsSync(file)) {
    const err = new Error("DeepSeek Harness config not found at " + file + "; add the server in the DSH settings UI");
    err.code = "DSH_CONFIG_MISSING";
    throw err;
  }
  const bak = backupFile(file);
  const raw = fs.readFileSync(file, "utf8");
  let doc;
  try {
    doc = parseYaml(raw);
  } catch (e) {
    const err = new Error("failed to parse " + file + "; backup kept at " + bak + ". Add terragrad in the DSH settings UI.");
    err.code = "DSH_YAML_PARSE";
    err.backup = bak;
    throw err;
  }
  const found = findMcpEntry(doc);
  if (!found.entry) {
    const err = new Error("cordis.patch.yml has no id: mcp entry; backup kept at " + bak + ". Add terragrad in the DSH settings UI.");
    err.code = "DSH_MCP_MISSING";
    err.backup = bak;
    throw err;
  }
  if (!found.entry.config || typeof found.entry.config !== "object" || Array.isArray(found.entry.config)) {
    const err = new Error("id: mcp config is not an object; backup kept at " + bak);
    err.code = "DSH_MCP_SHAPE";
    err.backup = bak;
    throw err;
  }
  if (found.entry.config.servers != null && (typeof found.entry.config.servers !== "object" || Array.isArray(found.entry.config.servers))) {
    const err = new Error("id: mcp config.servers is not an object; backup kept at " + bak);
    err.code = "DSH_MCP_SHAPE";
    err.backup = bak;
    throw err;
  }
  found.entry.config.servers = found.entry.config.servers || {};
  found.entry.config.servers.terragrad = {
    command: entry.command,
    args: entry.args,
    env: entry.env,
  };
  atomicWrite(file, dumpYaml(doc), 0o644);
  return { path: file, backup: bak };
}

function tomlEscape(s) {
  return JSON.stringify(String(s));
}

function renderCodexBlock(entry) {
  const envLines = Object.entries(entry.env).map(([k, v]) => k + " = " + tomlEscape(v)).join("\n");
  return [
    BEGIN_MARK,
    "[mcp_servers.terragrad]",
    "command = " + tomlEscape(entry.command),
    "args = [\"mcp\"]",
    "",
    "[mcp_servers.terragrad.env]",
    envLines,
    END_MARK,
    "",
  ].join("\n");
}

function writeCodexToml(entry, env) {
  const file = clientPaths(env).codex;
  ensureDir(path.dirname(file));
  let raw = "";
  let bak = null;
  if (fs.existsSync(file)) {
    bak = backupFile(file);
    raw = fs.readFileSync(file, "utf8");
  }
  const markers = inspectTomlMarkers(raw);
  if (!markers.ok) {
    const err = new Error(markers.reason + "; backup kept at " + bak + ". Repair ~/.codex/config.toml manually.");
    err.code = "TOML_MARKERS";
    err.backup = bak;
    throw err;
  }
  const block = renderCodexBlock(entry);
  let next;
  if (!markers.present) {
    next = (raw && !raw.endsWith("\n") ? raw + "\n" : raw) + (raw ? "\n" : "") + block;
  } else {
    const lines = raw.split(/\r?\n/);
    next = [...lines.slice(0, markers.begin), block.trimEnd(), ...lines.slice(markers.end + 1)].join("\n");
    if (!next.endsWith("\n")) next += "\n";
  }
  atomicWrite(file, next, 0o644);
  return { path: file, backup: bak };
}

function removeCodexToml(env) {
  const file = clientPaths(env).codex;
  if (!fs.existsSync(file)) return { path: file, removed: false };
  const bak = backupFile(file);
  const raw = fs.readFileSync(file, "utf8");
  const markers = inspectTomlMarkers(raw);
  if (!markers.ok) {
    const err = new Error(markers.reason + "; backup kept at " + bak);
    err.code = "TOML_MARKERS";
    throw err;
  }
  if (!markers.present) return { path: file, backup: bak, removed: false };
  const lines = raw.split(/\r?\n/);
  const next = [...lines.slice(0, markers.begin), ...lines.slice(markers.end + 1)].join("\n");
  atomicWrite(file, next.endsWith("\n") ? next : next + "\n", 0o644);
  return { path: file, backup: bak, removed: true };
}

function removeDshYaml({ profile, env }) {
  const file = dshConfigPath(profile, env);
  if (!fs.existsSync(file)) return { path: file, removed: false };
  const bak = backupFile(file);
  const doc = parseYaml(fs.readFileSync(file, "utf8"));
  const found = findMcpEntry(doc);
  if (found.entry?.config?.servers) delete found.entry.config.servers.terragrad;
  atomicWrite(file, dumpYaml(doc), 0o644);
  return { path: file, backup: bak, removed: true };
}

export function writeClientConfig(clientId, entry, opts = {}) {
  const env = opts.env || process.env;
  const p = clientPaths(env);
  switch (clientId) {
    case "claude-code":
      return writeClaudeCode(entry, opts);
    case "dsh":
      return writeDshYaml(entry, { profile: opts.profile, env });
    case "claude-desktop":
      return mergeJsonMcp(p.claudeDesktop, entry);
    case "cursor":
      return mergeJsonMcp(p.cursor, entry);
    case "codex-cli":
      return writeCodexToml(entry, env);
    case "gemini-cli":
      return mergeJsonMcp(p.gemini, entry);
    case "windsurf":
      return mergeJsonMcp(p.windsurf, entry);
    default:
      throw new Error("unknown client: " + clientId);
  }
}

export function removeClientConfig(clientId, opts = {}) {
  const env = opts.env || process.env;
  const p = clientPaths(env);
  switch (clientId) {
    case "claude-code":
      return removeJsonMcp(p.claudeJson);
    case "dsh":
      return removeDshYaml({ profile: opts.profile, env });
    case "claude-desktop":
      return removeJsonMcp(p.claudeDesktop);
    case "cursor":
      return removeJsonMcp(p.cursor);
    case "codex-cli":
      return removeCodexToml(env);
    case "gemini-cli":
      return removeJsonMcp(p.gemini);
    case "windsurf":
      return removeJsonMcp(p.windsurf);
    default:
      throw new Error("unknown client: " + clientId);
  }
}

export function defaultRunnerConfigPath(env = process.env) {
  const home = env.HOME || env.USERPROFILE || clientPaths(env).home;
  return path.join(home, ".terragrad", "runner", "runner.json");
}

export function upsertRunnerProfile(profile, { env = process.env, hubUrl, configPath } = {}) {
  const file = configPath || defaultRunnerConfigPath(env);
  ensureDir(path.dirname(file), 0o700);
  const lock = acquireRunnerJsonLock(file);
  try {
    let bak = null;
    let doc = { version: 1, hub_url: hubUrl, profiles: [] };
    if (fs.existsSync(file)) {
      bak = backupFile(file);
      doc = readJsonStrict(file);
    }
    if (!Array.isArray(doc.profiles)) doc.profiles = [];
    doc.version = 1;
    if (hubUrl) doc.hub_url = hubUrl;
    const idx = doc.profiles.findIndex((p) => p && p.name === profile.name);
    if (idx >= 0) doc.profiles[idx] = profile;
    else doc.profiles.push(profile);
    atomicWrite(file, JSON.stringify(doc, null, 2) + "\n", FILE_MODE);
    return { path: file, backup: bak };
  } finally {
    lock.release();
  }
}

export function removeRunnerProfile(profileName, { env = process.env, configPath } = {}) {
  const file = configPath || defaultRunnerConfigPath(env);
  if (!fs.existsSync(file)) return { path: file, removed: false };
  const lock = acquireRunnerJsonLock(file);
  try {
    const bak = backupFile(file);
    const doc = readJsonStrict(file);
    doc.profiles = (doc.profiles || []).filter((p) => p && p.name !== profileName);
    atomicWrite(file, JSON.stringify(doc, null, 2) + "\n", FILE_MODE);
    return { path: file, backup: bak, removed: true };
  } finally {
    lock.release();
  }
}

export { FILE_MODE };
