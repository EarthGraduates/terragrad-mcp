// Safe subprocess execution with process groups, timeouts, and output caps.
import { spawn } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { getAdapter } from "./adapters/index.js";
import { createLineParser } from "./adapters/stream.js";
import { buildChildEnv } from "./env.js";
import { DIR_MODE, FILE_MODE, ensureDir, realpathInside, processStartTime } from "./fsutil.js";

const DISK_CAP = 10 * 1024 * 1024;
const KILL_GRACE_MS = Number(process.env.TERRAGRAD_KILL_GRACE_MS || 5000);

export function newRunUuid() {
  return crypto.randomUUID();
}

export function resolveWorkdir(profile, alias) {
  const declared = profile.workdirs[alias];
  if (!declared) {
    const err = new Error("unknown workdir_alias");
    err.code = "unknown_workdir";
    throw err;
  }
  return realpathInside(declared, declared);
}

function killGroup(pid, pgid) {
  if (process.platform === "win32") {
    try {
      spawn("taskkill", ["/PID", String(pid), "/T", "/F"], { windowsHide: true, stdio: "ignore", shell: false });
    } catch { /* ignore */ }
    return;
  }
  const group = Number(pgid || pid);
  try { process.kill(-group, "SIGTERM"); } catch { /* ignore */ }
}

function killGroupHard(pid, pgid) {
  if (process.platform === "win32") {
    try {
      spawn("taskkill", ["/PID", String(pid), "/T", "/F"], { windowsHide: true, stdio: "ignore", shell: false });
    } catch { /* ignore */ }
    return;
  }
  const group = Number(pgid || pid);
  try { process.kill(-group, "SIGKILL"); } catch { /* ignore */ }
}

export function processIdentityMatches(pid, startTime) {
  if (!pid) return false;
  try { process.kill(pid, 0); } catch { return false; }
  const now = processStartTime(pid);
  if (startTime && now && String(now) !== String(startTime)) return false;
  return true;
}

export async function terminateTaskProcess(task) {
  if (!task?.pid) return;
  if (!processIdentityMatches(task.pid, task.start_time)) return;
  killGroup(task.pid, task.pgid);
  await new Promise((r) => setTimeout(r, KILL_GRACE_MS));
  if (processIdentityMatches(task.pid, task.start_time)) killGroupHard(task.pid, task.pgid);
}

function appendCapped(file, chunk, state) {
  if (state.diskBytes >= DISK_CAP) {
    state.diskTruncated = true;
    return;
  }
  const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
  const room = DISK_CAP - state.diskBytes;
  const slice = buf.length > room ? buf.subarray(0, room) : buf;
  fs.appendFileSync(file, slice);
  state.diskBytes += slice.length;
  if (buf.length > room) state.diskTruncated = true;
}

export async function runHarness({
  profile,
  task,
  harnessName,
  prompt,
  workdirAlias,
  idleTimeoutSec,
  maxRuntimeSec,
  persist,
  sourceEnv = process.env,
}) {
  const harness = profile.harnesses[harnessName];
  const adapter = getAdapter(harness.adapter);
  const workdir = resolveWorkdir(profile, workdirAlias);
  const runUuid = task.run_uuid || newRunUuid();
  const runDir = path.join(profile.runs, runUuid);
  ensureDir(profile.runs, DIR_MODE);
  ensureDir(runDir, DIR_MODE);
  const stdoutFile = path.join(runDir, "stdout.log");
  const stderrFile = path.join(runDir, "stderr.log");

  const invocation = adapter.buildInvocation({ ...task, prompt }, harness, workdir);
  if (!path.isAbsolute(invocation.command)) {
    throw Object.assign(new Error("harness command must be absolute"), { code: "bad_command" });
  }
  const env = buildChildEnv({
    pathDirs: profile.path,
    envAllow: profile.env_allow,
    envPassthroughSecrets: harness.env_passthrough_secrets,
    sourceEnv,
  });

  persist({ status: "launching", run_uuid: runUuid });

  const spawnOpts = {
    cwd: invocation.cwd,
    env,
    shell: false,
    detached: process.platform !== "win32",
    stdio: ["pipe", "pipe", "pipe"],
    windowsHide: true,
  };

  const child = spawn(invocation.command, invocation.args, spawnOpts);
  const pid = child.pid;
  const pgid = pid;
  const startTime = processStartTime(pid);
  persist({ status: "running", run_uuid: runUuid, pid, pgid, start_time: startTime });

  const tracker = adapter.createActivityTracker ? adapter.createActivityTracker() : null;
  const stdoutParser = createLineParser();
  const stderrParser = createLineParser();
  let stdoutBuf = Buffer.alloc(0);
  let stderrBuf = Buffer.alloc(0);
  const disk = { diskBytes: 0, diskTruncated: false };
  let lastActivity = Date.now();
  const started = Date.now();
  let terminateReason = null;
  let stdinIncomplete = false;
  let settled = false;

  const maxOut = harness.max_output_bytes || 262144;

  function markActivity() { lastActivity = Date.now(); }

  child.stdout.on("data", (chunk) => {
    if (chunk && chunk.length) markActivity();
    stdoutParser.push(chunk);
    if (tracker) tracker.onEvent("stdout", chunk);
    appendCapped(stdoutFile, chunk, disk);
    if (stdoutBuf.length < maxOut) {
      stdoutBuf = Buffer.concat([stdoutBuf, chunk]).subarray(0, maxOut + 1);
    }
  });
  child.stderr.on("data", (chunk) => {
    if (chunk && chunk.length) markActivity();
    stderrParser.push(chunk);
    appendCapped(stderrFile, chunk, disk);
    if (stderrBuf.length < maxOut) {
      stderrBuf = Buffer.concat([stderrBuf, chunk]).subarray(0, maxOut + 1);
    }
  });
  child.stdout.on("error", () => {});
  child.stderr.on("error", () => {});
  let spawnError = null;
  child.on("error", (e) => { spawnError = e; });
  if (!pid) {
    persist({ status: "failed", terminate_reason: "spawn_failed", run_uuid: runUuid });
    return {
      status: "failed", reason: "spawn_failed", exit_code: null, truncated: false,
      summary: "spawn failed", structured: {}, stdout: "", stderr: "", run_uuid: runUuid, stdin_incomplete: false,
    };
  }

  const stdin = child.stdin;
  stdin.on("error", (e) => {
    if (e && (e.code === "EPIPE" || e.code === "ERR_STREAM_DESTROYED")) stdinIncomplete = true;
  });

  let promptWritten = false;
  try {
    if (invocation.stdin != null) {
      await new Promise((resolve, reject) => {
        stdin.write(invocation.stdin, "utf8", (err) => {
          if (err) {
            if (err.code === "EPIPE" || err.code === "ERR_STREAM_DESTROYED") {
              stdinIncomplete = true;
              resolve();
            } else reject(err);
          } else resolve();
        });
      });
      promptWritten = !stdinIncomplete;
    } else {
      promptWritten = true;
    }
    stdin.end();
  } catch (e) {
    if (e && (e.code === "EPIPE" || e.code === "ERR_STREAM_DESTROYED")) stdinIncomplete = true;
    else throw e;
  }

  const result = await new Promise((resolve) => {
    const idleMs = idleTimeoutSec * 1000;
    const runtimeMs = maxRuntimeSec * 1000;
    const timer = setInterval(() => {
      if (settled) return;
      const now = Date.now();
      if (now - started >= runtimeMs) {
        terminateReason = terminateReason || "max_runtime_exceeded";
        persist({ terminate_reason: terminateReason });
        killGroup(pid, pgid);
        setTimeout(() => killGroupHard(pid, pgid), KILL_GRACE_MS);
        return;
      }
      const waitingTool = tracker && tracker.waitingForTool();
      if (!waitingTool && now - lastActivity >= idleMs) {
        terminateReason = terminateReason || "idle_timeout";
        persist({ terminate_reason: terminateReason });
        killGroup(pid, pgid);
        setTimeout(() => killGroupHard(pid, pgid), KILL_GRACE_MS);
      }
    }, 50);
    if (typeof timer.unref === "function") timer.unref();

    const finish = (code, signal) => {
      if (settled) return;
      settled = true;
      clearInterval(timer);
      stdoutParser.finish();
      stderrParser.finish();
      resolve({ code, signal });
    };
    child.on("close", finish);
    child.on("error", (e) => { spawnError = e; finish(null, null); });
  });

  const stdoutText = stdoutBuf.toString("utf8");
  const stderrText = stderrBuf.toString("utf8");
  const truncated = stdoutBuf.length > maxOut || stderrBuf.length > maxOut || disk.diskTruncated;
  const parsed = adapter.parse(stdoutText.slice(0, maxOut), stderrText.slice(0, maxOut), result.code, harness);

  let status = parsed.status;
  let reason = parsed.status === "succeeded" ? null : "semantic_failure";
  if (spawnError) {
    status = "failed";
    reason = "spawn_failed";
  } else if (terminateReason) {
    status = terminateReason === "cancelled" ? "cancelled" : "timed_out";
    reason = terminateReason;
  } else if (stdinIncomplete && !promptWritten) {
    status = "failed";
    reason = "stdin_incomplete";
  }

  persist({
    status,
    terminate_reason: reason,
    exit_code: result.code,
    truncated,
    pid: null,
    pgid: null,
  });

  return {
    status,
    reason,
    exit_code: result.code,
    truncated,
    summary: parsed.summary,
    structured: parsed.structured,
    stdout: stdoutText.slice(0, maxOut),
    stderr: stderrText.slice(0, maxOut),
    run_uuid: runUuid,
    stdin_incomplete: stdinIncomplete,
  };
}

export { killGroup, killGroupHard };
