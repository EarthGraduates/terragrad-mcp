import { collectJsonEvents } from "./stream.js";

export const adapter = "claude-code";
export const defaultIdleTimeoutSec = 180;

export function buildInvocation(task, harness, workdir) {
  const command = harness.command;
  const args = [
    "-p",
    "--output-format", "stream-json",
    "--include-partial-messages",
    "--verbose",
    "--permission-mode", harness.permission_mode || "dontAsk",
  ];
  if (Array.isArray(harness.allowed_tools) && harness.allowed_tools.length) {
    args.push("--allowedTools", harness.allowed_tools.join(","));
  }
  if (harness.bare === true) args.push("--bare");
  if (harness.max_turns != null) args.push("--max-turns", String(harness.max_turns));
  return {
    command,
    args,
    stdin: task.prompt,
    cwd: workdir,
  };
}

export function parse(stdout, stderr, exitCode) {
  const events = collectJsonEvents(stdout);
  const result = [...events].reverse().find((e) => e && e.type === "result");
  const ok = exitCode === 0 && result && result.is_error === false && result.subtype === "success";
  return {
    status: ok ? "succeeded" : "failed",
    summary: ok ? String(result.result ?? result.text ?? "") : "claude-code semantic parse failed",
    structured: { exitCode, result: result || null, event_count: events.length },
  };
}

export function onEvent() {}
