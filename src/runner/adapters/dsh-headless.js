import { collectJsonEvents, parseJsonLine } from "./stream.js";

export const adapter = "dsh-headless";
export const defaultIdleTimeoutSec = 300;
export const DEFAULT_DSH_COMMAND = "/Applications/DeepSeek Harness.app/Contents/Resources/runtime/cli/bin/dsh";
export const DSH_ARGS = ["--profile", "headless", "--json", "--permission-mode", "workspace-write", "--approval-policy", "never", "-"];

export function buildInvocation(task, harness, workdir) {
  return {
    command: harness.command || DEFAULT_DSH_COMMAND,
    args: DSH_ARGS.slice(),
    stdin: task.prompt,
    cwd: workdir,
  };
}

export function createActivityTracker() {
  const pending = new Map();
  let seq = 0;
  return {
    onEvent(stream, chunk) {
      const text = Buffer.isBuffer(chunk) ? chunk.toString("utf8") : String(chunk);
      for (const line of text.split(/\n/)) {
        const ev = parseJsonLine(line.trim());
        if (!ev) continue;
        const kind = ev.type || ev.event || ev.kind;
        if (kind === "tool_call") {
          const id = ev.id || ev.call_id || ev.tool_call_id || ("anon_" + (++seq));
          pending.set(String(id), ev);
        } else if (kind === "tool_result") {
          const id = ev.id || ev.call_id || ev.tool_call_id;
          if (id && pending.has(String(id))) pending.delete(String(id));
          else if (pending.size) {
            const first = pending.keys().next().value;
            pending.delete(first);
          }
        }
      }
    },
    waitingForTool() { return pending.size > 0; },
    pendingCount() { return pending.size; },
  };
}

export function parse(stdout, stderr, exitCode) {
  const events = collectJsonEvents(stdout);
  const finals = events.filter((e) => e && (e.type === "final" || e.final));
  const lastWrap = finals.length ? finals[finals.length - 1] : null;
  const final = lastWrap?.final && typeof lastWrap.final === "object" ? lastWrap.final : lastWrap;
  const ok = exitCode === 0 && final && final.reason?.kind === "completed";
  return {
    status: ok ? "succeeded" : "failed",
    summary: ok ? String(final.text || "") : "dsh-headless semantic parse failed",
    structured: { exitCode, final: final || null, event_count: events.length },
  };
}

export function onEvent() {}
