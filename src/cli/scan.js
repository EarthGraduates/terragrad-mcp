// Detect installed Harnesses / MCP clients. Read-only.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { DEFAULT_DSH_COMMAND } from "../runner/adapters/dsh-headless.js";

export const CLIENT_IDS = [
  "claude-code",
  "dsh",
  "claude-desktop",
  "cursor",
  "codex-cli",
  "gemini-cli",
  "windsurf",
];

function homeDir(env = process.env) {
  return env.HOME || env.USERPROFILE || os.homedir();
}

function exists(p) {
  try { fs.accessSync(p); return true; } catch { return false; }
}

function isFile(p) {
  try { return fs.statSync(p).isFile(); } catch { return false; }
}

function which(bin, env = process.env) {
  const pathEnv = env.PATH || "";
  const ext = process.platform === "win32" ? [".exe", ".cmd", ".bat", ""] : [""];
  for (const dir of pathEnv.split(path.delimiter)) {
    if (!dir) continue;
    for (const e of ext) {
      const cand = path.join(dir, bin + e);
      if (isFile(cand)) return cand;
    }
  }
  return null;
}

function dshProfiles(home) {
  const root = path.join(home, ".dsh", "profiles");
  if (!exists(root)) return [];
  try {
    return fs.readdirSync(root, { withFileTypes: true })
      .filter((d) => d.isDirectory())
      .map((d) => d.name)
      .sort();
  } catch {
    return [];
  }
}

export function clientPaths(env = process.env) {
  const home = homeDir(env);
  const platform = process.platform;
  const claudeDesktop = platform === "darwin"
    ? path.join(home, "Library", "Application Support", "Claude", "claude_desktop_config.json")
    : platform === "win32"
      ? path.join(env.APPDATA || path.join(home, "AppData", "Roaming"), "Claude", "claude_desktop_config.json")
      : path.join(home, ".config", "Claude", "claude_desktop_config.json");
  const cursor = platform === "win32"
    ? path.join(home, ".cursor", "mcp.json")
    : path.join(home, ".cursor", "mcp.json");
  return {
    home,
    claudeJson: path.join(home, ".claude.json"),
    dshApp: "/Applications/DeepSeek Harness.app",
    dshWrapper: DEFAULT_DSH_COMMAND,
    dshProfilesRoot: path.join(home, ".dsh", "profiles"),
    claudeDesktop,
    claudeApp: platform === "darwin" ? "/Applications/Claude.app" : path.join(env.LOCALAPPDATA || "", "AnthropicClaude"),
    cursor,
    cursorApp: "/Applications/Cursor.app",
    codex: path.join(home, ".codex", "config.toml"),
    gemini: path.join(home, ".gemini", "settings.json"),
    windsurf: path.join(home, ".codeium", "windsurf", "mcp_config.json"),
    windsurfApp: "/Applications/Windsurf.app",
  };
}

export function scanClients({ env = process.env } = {}) {
  const p = clientPaths(env);
  const profiles = dshProfiles(p.home);
  const dshBin = (process.platform === "darwin" && isFile(p.dshWrapper))
    ? p.dshWrapper
    : (which("dsh", env) || (isFile(p.dshWrapper) ? p.dshWrapper : null));
  const dshInstalled = Boolean(dshBin) || exists(p.dshApp) || profiles.length > 0;

  const clients = [
    {
      id: "claude-code",
      name: "Claude Code CLI",
      installed: Boolean(which("claude", env) || exists(p.claudeJson)),
      binary: which("claude", env),
      config_path: p.claudeJson,
      write: "claude-mcp-add-json",
      modes: ["mcp", "runner"],
    },
    {
      id: "dsh",
      name: "DeepSeek Harness",
      installed: dshInstalled,
      binary: dshBin,
      config_path: profiles.length === 1
        ? path.join(p.dshProfilesRoot, profiles[0], "cordis.patch.yml")
        : p.dshProfilesRoot,
      profiles,
      write: "dsh-yaml",
      modes: ["mcp", "runner"],
    },
    {
      id: "claude-desktop",
      name: "Claude Desktop",
      installed: exists(p.claudeApp) || exists(p.claudeDesktop),
      binary: exists(p.claudeApp) ? p.claudeApp : null,
      config_path: p.claudeDesktop,
      write: "json",
      modes: ["mcp"],
    },
    {
      id: "cursor",
      name: "Cursor",
      installed: Boolean(which("cursor", env) || exists(p.cursorApp) || exists(p.cursor)),
      binary: which("cursor", env) || (exists(p.cursorApp) ? p.cursorApp : null),
      config_path: p.cursor,
      write: "json",
      modes: ["mcp"],
    },
    {
      id: "codex-cli",
      name: "Codex CLI",
      installed: Boolean(which("codex", env) || exists(p.codex)),
      binary: which("codex", env),
      config_path: p.codex,
      write: "toml-markers",
      modes: ["mcp", "runner"],
    },
    {
      id: "gemini-cli",
      name: "Gemini CLI",
      installed: Boolean(which("gemini", env) || exists(p.gemini)),
      binary: which("gemini", env),
      config_path: p.gemini,
      write: "json",
      modes: ["mcp", "runner"],
    },
    {
      id: "windsurf",
      name: "Windsurf",
      installed: Boolean(which("windsurf", env) || exists(p.windsurfApp) || exists(p.windsurf)),
      binary: which("windsurf", env) || (exists(p.windsurfApp) ? p.windsurfApp : null),
      config_path: p.windsurf,
      write: "json",
      modes: ["mcp"],
    },
  ];

  return {
    platform: process.platform + "/" + process.arch,
    home: p.home,
    clients,
    installed: clients.filter((c) => c.installed).map((c) => c.id),
  };
}

export function dshConfigPath(profile, env = process.env) {
  const p = clientPaths(env);
  return path.join(p.dshProfilesRoot, profile, "cordis.patch.yml");
}

export function resolveDshCommand(env = process.env) {
  const p = clientPaths(env);
  if (process.platform === "darwin" && isFile(p.dshWrapper)) return p.dshWrapper;
  return which("dsh", env) || (isFile(p.dshWrapper) ? p.dshWrapper : null);
}

export { which };
