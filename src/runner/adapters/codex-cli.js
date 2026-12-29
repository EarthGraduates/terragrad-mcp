import { collectJsonEvents } from "./stream.js";

export const adapter = "codex-cli";
export const defaultIdleTimeoutSec = 240;

export function buildInvocation(task, harness, workdir) {
  const sandbox = harness.sandbox === "workspace-write" ? "workspace-write" : "read-only";
  return {
    command: harness.command,
    args: ["exec", "-", "--json", "--sandbox", sandbox, "--ephemeral"],
    stdin: task.prompt,
    cwd: workdir,
  };
}

export function parse(stdout, stderr, exitCode) {
  const events = collectJsonEvents(stdout);
  const failed = events.some((e) => e && (e.type === "turn.failed" || e.type === "error" && e.fatal !== false));
  const completed = events.some((e) => e && e.type === "turn.completed");
  const messages = events.filter((e) => e && (e.type === "agent_message" || e.item?.type === "agent_message"));
  const last = messages.length ? messages[messages.length - 1] : null;
  const text = last ? String(last.text || last.message || last.item?.text || "") : "";
  const ok = exitCode === 0 && completed && !failed;
  return {
    status: ok ? "succeeded" : "failed",
    summary: ok ? text : "codex-cli semantic parse failed",
    structured: { exitCode, completed, failed, last_agent_message: text, event_count: events.length },
  };
}

export function onEvent() {}
