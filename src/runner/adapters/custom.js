import { collectJsonEvents } from "./stream.js";

export const adapter = "custom";
export const defaultIdleTimeoutSec = 300;

export function buildInvocation(task, harness, workdir) {
  const args = Array.isArray(harness.args) ? harness.args.map(String) : [];
  let stdin = task.prompt;
  if (harness.prompt_mode === "argv") {
    let prompt = String(task.prompt);
    if (prompt.startsWith("-")) prompt = prompt; // still passed as its own argv after --
    args.push("--", prompt);
    stdin = null;
  }
  return {
    command: harness.command,
    args,
    stdin,
    cwd: workdir,
  };
}

export function parse(stdout, stderr, exitCode, harness = {}) {
  const success = harness.success || {};
  if (success.exit_code != null && exitCode !== Number(success.exit_code)) {
    return { status: "failed", summary: "custom adapter exit code mismatch", structured: { exitCode } };
  }
  if (success.stdout_includes && !String(stdout || "").includes(String(success.stdout_includes))) {
    return { status: "failed", summary: "custom adapter stdout success condition failed", structured: { exitCode } };
  }
  if (success.json_path) {
    const events = collectJsonEvents(stdout);
    const last = events.length ? events[events.length - 1] : null;
    const parts = String(success.json_path).split(".");
    let cur = last;
    for (const p of parts) cur = cur && typeof cur === "object" ? cur[p] : undefined;
    if (success.json_equals !== undefined && cur !== success.json_equals) {
      return { status: "failed", summary: "custom adapter json success condition failed", structured: { exitCode, value: cur } };
    }
    if (success.json_equals === undefined && (cur === undefined || cur === null || cur === false)) {
      return { status: "failed", summary: "custom adapter json success condition failed", structured: { exitCode, value: cur } };
    }
  }
  if (success.exit_code == null && !success.stdout_includes && !success.json_path) {
    return { status: "failed", summary: "custom adapter success condition is missing", structured: { exitCode } };
  }
  return {
    status: "succeeded",
    summary: String(stdout || "").slice(0, 4000),
    structured: { exitCode },
  };
}

export function onEvent() {}
