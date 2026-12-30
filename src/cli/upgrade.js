// Self-upgrade. Windows stages .exe.new and applies with --apply.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { GITHUB_REPO, cliVersion } from "./meta.js";

const ASSETS = {
  "darwin-arm64": "terragrad-darwin-arm64",
  "darwin-x64": "terragrad-darwin-x64",
  "linux-x64": "terragrad-linux-x64",
  "linux-arm64": "terragrad-linux-arm64",
  "win32-x64": "terragrad-windows-x64.exe",
};

export function currentAssetName(platform = process.platform, arch = process.arch) {
  const key = platform + "-" + arch;
  const name = ASSETS[key];
  if (!name) throw new Error("unsupported platform for upgrade: " + key);
  return name;
}

function sha256File(file) {
  return crypto.createHash("sha256").update(fs.readFileSync(file)).digest("hex");
}

function parseSums(text, filename) {
  const hits = [];
  for (const line of String(text).split(/\r?\n/)) {
    const m = /^([0-9a-fA-F]{64})\s+\*?(.+)$/.exec(line.trim());
    if (!m) continue;
    if (m[2] === filename) hits.push(m[1].toLowerCase());
  }
  if (hits.length !== 1) throw new Error("SHA256SUMS.txt must contain exactly one line for " + filename);
  return hits[0];
}

async function download(url, dest, fetchImpl) {
  const res = await fetchImpl(url);
  if (!res.ok) throw new Error("download failed HTTP " + res.status + " for " + url);
  const buf = Buffer.from(await res.arrayBuffer());
  fs.writeFileSync(dest, buf);
}

export async function runUpgrade({
  version,
  apply = false,
  stdout = process.stdout,
  stderr = process.stderr,
  fetchImpl = fetch,
  execPath = process.execPath,
} = {}) {
  const exe = execPath;
  if (process.platform === "win32" && apply) {
    return applyWindows(exe, stdout, stderr);
  }

  const tag = version || "latest";
  let resolved = tag;
  if (tag === "latest") {
    const rel = await fetchImpl("https://api.github.com/repos/" + GITHUB_REPO + "/releases/latest", {
      headers: { Accept: "application/vnd.github+json", "User-Agent": "terragrad-upgrade" },
    });
    if (!rel.ok) throw new Error("could not resolve latest release");
    const body = await rel.json();
    resolved = body.tag_name;
  }
  const asset = currentAssetName();
  const base = "https://github.com/" + GITHUB_REPO + "/releases/download/" + resolved + "/";
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "terragrad-upgrade-"));
  try {
    const binPath = path.join(tmp, asset);
    const sumsPath = path.join(tmp, "SHA256SUMS.txt");
    await download(base + asset, binPath, fetchImpl);
    await download(base + "SHA256SUMS.txt", sumsPath, fetchImpl);
    const expected = parseSums(fs.readFileSync(sumsPath, "utf8"), asset);
    const actual = sha256File(binPath);
    if (actual !== expected) throw new Error("SHA-256 mismatch for " + asset);
    const gh = spawnSync("gh", ["attestation", "verify", binPath, "--repo", GITHUB_REPO], { encoding: "utf8" });
    if (gh.error && gh.error.code !== "ENOENT") {
      stderr.write("gh attestation verify failed\n");
    } else if (gh.status && gh.status !== 0 && !gh.error) {
      throw new Error("gh attestation verify failed");
    }

    if (process.platform === "win32") {
      const staged = exe.replace(/\.exe$/i, "") + ".exe.new";
      fs.copyFileSync(binPath, staged);
      stdout.write("Staged " + staged + "\n");
      stdout.write("Close all terragrad processes (including terragrad mcp and Runner), then run: terragrad upgrade --apply\n");
      return 0;
    }

    const dir = path.dirname(exe);
    const staged = path.join(dir, ".terragrad-upgrade-" + process.pid);
    fs.copyFileSync(binPath, staged);
    fs.chmodSync(staged, 0o755);
    fs.renameSync(staged, exe);
    stdout.write("Upgraded terragrad to " + resolved + " (was " + cliVersion() + ")\n");
    return 0;
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
}

function applyWindows(exe, stdout, stderr) {
  const current = exe;
  const staged = current.replace(/\.exe$/i, "") + ".exe.new";
  const old = current.replace(/\.exe$/i, "") + ".exe.old";
  if (!fs.existsSync(staged)) {
    stderr.write("no staged upgrade at " + staged + "\n");
    return 1;
  }
  try {
    if (fs.existsSync(old)) fs.unlinkSync(old);
    fs.renameSync(current, old);
    try {
      fs.renameSync(staged, current);
    } catch (e) {
      fs.renameSync(old, current);
      throw e;
    }
    stdout.write("Applied staged upgrade. Restart terragrad; .old will be removed on next start.\n");
    return 0;
  } catch (e) {
    stderr.write("upgrade --apply failed: " + e.message + "\n");
    return 1;
  }
}

export function cleanupWindowsOld(execPath = process.execPath) {
  if (process.platform !== "win32") return;
  const old = execPath.replace(/\.exe$/i, "") + ".exe.old";
  try { if (fs.existsSync(old)) fs.unlinkSync(old); } catch { /* ignore */ }
}
