// launchd / systemd unit generation and runner stop.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { inspectLock } from "../runner/lock.js";
import { loadRunnerConfig, validateRunnerConfig } from "../runner/config.js";
import { pidAlive } from "../runner/fsutil.js";
import { atomicWrite, ensureDir } from "./fs-safe.js";

export function launchAgentPath(profile, home = os.homedir()) {
  return path.join(home, "Library", "LaunchAgents", "dev.terragrad.runner." + profile + ".plist");
}

export function systemdUnitPath(profile, home = os.homedir()) {
  return path.join(home, ".config", "systemd", "user", "terragrad-runner-" + profile + ".service");
}

function xmlEscape(s) {
  return String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");
}

function programArgs({ command, prefixArgs = [], profile, configPath }) {
  return [command, ...prefixArgs, "runner", "start", "--config", configPath, "--profile", profile];
}

export function renderLaunchAgent({ profile, command, prefixArgs = [], configPath, logPath }) {
  const args = programArgs({ command, prefixArgs, profile, configPath })
    .map((a) => "    <string>" + xmlEscape(a) + "</string>")
    .join("\n");
  return `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>dev.terragrad.runner.${profile}</string>
  <key>ProgramArguments</key>
  <array>
${args}
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>StandardOutPath</key><string>${logPath}</string>
  <key>StandardErrorPath</key><string>${logPath}</string>
</dict>
</plist>
`;
}

export function renderSystemdUnit({ profile, command, prefixArgs = [], configPath }) {
  const exec = programArgs({ command, prefixArgs, profile, configPath })
    .map((a) => (/\s/.test(a) ? JSON.stringify(a) : a))
    .join(" ");
  return `[Unit]
Description=Terragrad Runner (${profile})
After=network.target

[Service]
ExecStart=${exec}
Restart=always
RestartSec=5

[Install]
WantedBy=default.target
`;
}

export function writeServiceUnit({ profile, command, prefixArgs = [], configPath, homeDir, logPath }) {
  if (process.platform === "darwin") {
    const file = launchAgentPath(profile, homeDir);
    ensureDir(path.dirname(file), 0o755);
    atomicWrite(file, renderLaunchAgent({ profile, command, prefixArgs, configPath, logPath }), 0o644);
    return { path: file, load: "launchctl load -w " + file };
  }
  if (process.platform === "linux") {
    const file = systemdUnitPath(profile, homeDir);
    ensureDir(path.dirname(file), 0o755);
    atomicWrite(file, renderSystemdUnit({ profile, command, prefixArgs, configPath }), 0o644);
    return { path: file, load: "systemctl --user enable --now terragrad-runner-" + profile + ".service" };
  }
  return null;
}

export function stopRunner({ configPath, profileName, stdout = process.stdout, stderr = process.stderr } = {}) {
  const loaded = loadRunnerConfig(configPath);
  const validated = validateRunnerConfig(loaded, { profileName });
  if (!validated.ok) {
    stderr.write(validated.errors.join("\n") + "\n");
    return 1;
  }
  let stopped = 0;
  for (const profile of validated.profiles) {
    const plist = launchAgentPath(profile.name);
    const unit = systemdUnitPath(profile.name);
    if (process.platform === "darwin" && fs.existsSync(plist)) {
      spawnSync("launchctl", ["unload", plist], { stdio: "ignore" });
    }
    if (process.platform === "linux" && fs.existsSync(unit)) {
      spawnSync("systemctl", ["--user", "stop", "terragrad-runner-" + profile.name + ".service"], { stdio: "ignore" });
    }
    const lock = inspectLock(profile.home);
    if (lock.lock && lock.lock.pid) {
      const live = pidAlive(lock.lock.pid);
      if (live.alive) {
        try { process.kill(lock.lock.pid, "SIGTERM"); stopped += 1; } catch (e) {
          stderr.write("failed to stop pid " + lock.lock.pid + ": " + e.message + "\n");
        }
      }
    }
  }
  stdout.write(JSON.stringify({ ok: true, stopped }, null, 2) + "\n");
  return 0;
}
