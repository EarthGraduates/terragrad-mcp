import { collectJsonEvents } from "./stream.js";

export const adapter = "gemini-cli";
export const defaultIdleTimeoutSec = 180;

export function buildInvocation(task, harness, workdir) {
  const approval = harness.approval_mode === "plan" ? "plan" : "default";
  const args = ["--output-format", "stream-json", "--approval-mode", approval];
  if (harness.sandbox === true) args.push("--sandbox");
  return {
    command: harness.command,
    args,
    stdin: task.prompt,
    cwd: workdir,
  };
}

export function parse(stdout, stderr, exitCode) {
  const events = collectJsonEvents(stdout);
  const result = [...events].reverse().find((e) => e && (e.type === "result" || e.status));
  const fatal = events.some((e) => e && (e.fatal === true || e.type === "error" && e.fatal !== false && e.status === "error"));
  const ok = exitCode === 0 && result && result.status === "success" && !fatal;
  const texts = events.filter((e) => e && (e.type === "assistant" || e.role === "assistant")).map((e) => e.text || e.content || "").filter(Boolean);
  return {
    status: ok ? "succeeded" : "failed",
    summary: ok ? (texts.join("\n") || String(result.response || result.text || "")) : "gemini-cli semantic parse failed",
    structured: { exitCode, result: result || null, event_count: events.length },
  };
}

export function onEvent() {}
