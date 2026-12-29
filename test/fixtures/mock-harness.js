#!/usr/bin/env node
// Test double for local harness CLIs. Never reads real API keys from argv.
import fs from "node:fs";
import { spawn } from "node:child_process";

const args = process.argv.slice(2);
if (args.includes("--version")) {
  process.stdout.write("mock-harness 0.0.1\n");
  process.exit(0);
}

const mode = process.env.MOCK_HARNESS_MODE || "custom";

if (mode === "epipe") {
  process.exit(0);
}

const chunks = [];
process.stdin.on("data", (d) => chunks.push(d));
process.stdin.on("end", () => {
  const prompt = Buffer.concat(chunks).toString("utf8");
  if (process.env.MOCK_DUMP_ENV) {
    fs.writeFileSync(process.env.MOCK_DUMP_ENV, JSON.stringify({
      path: process.env.PATH,
      keys: Object.keys(process.env).sort(),
      terragrad: Object.keys(process.env).filter((k) => k.toUpperCase().startsWith("TERRAGRAD_")),
      node_options: process.env.NODE_OPTIONS || null,
      ld_preload: process.env.LD_PRELOAD || null,
      pythonpath: process.env.PYTHONPATH || null,
      deepseek: process.env.DEEPSEEK_API_KEY ? "present" : "absent",
      anthropic: process.env.ANTHROPIC_API_KEY ? "present" : "absent",
      argv: process.argv,
      cwd: process.cwd(),
      prompt_len: prompt.length,
    }));
  }
  if (mode === "hang") {
    setInterval(() => {}, 1000);
    return;
  }
  if (mode === "stream") {
    let n = 0;
    const t = setInterval(() => {
      process.stdout.write("tick " + (++n) + "\n");
      if (n >= 8) {
        clearInterval(t);
        process.stdout.write("CUSTOM_OK\n");
        process.exit(0);
      }
    }, 150);
    return;
  }
  if (mode === "exit0-nosemantic") {
    process.stdout.write("no result event\n");
    process.exit(0);
  }
  if (mode === "claude") {
    process.stdout.write(JSON.stringify({ type: "result", is_error: false, subtype: "success", result: "claude-ok" }) + "\n");
    process.exit(0);
  }
  if (mode === "gemini") {
    process.stdout.write(JSON.stringify({ type: "result", status: "success", response: "gemini-ok" }) + "\n");
    process.exit(0);
  }
  if (mode === "codex") {
    process.stdout.write(JSON.stringify({ type: "agent_message", text: "codex-ok" }) + "\n");
    process.stdout.write(JSON.stringify({ type: "turn.completed" }) + "\n");
    process.exit(0);
  }
  if (mode === "dsh") {
    process.stdout.write(JSON.stringify({ type: "tool_call", id: "t1" }) + "\n");
    setTimeout(() => {
      process.stdout.write(JSON.stringify({ type: "tool_result", id: "t1" }) + "\n");
      process.stdout.write(JSON.stringify({ type: "final", final: { text: "dsh-ok", reason: { kind: "completed" } } }) + "\n");
      process.exit(0);
    }, Number(process.env.MOCK_DSH_TOOL_MS || 400));
    return;
  }
  if (mode === "orphan") {
    spawn(process.execPath, ["-e", "setInterval(()=>{},1000)"], { stdio: "ignore", detached: true }).unref();
  }
  process.stdout.write("CUSTOM_OK\n");
  process.exit(Number(process.env.MOCK_EXIT || 0));
});
