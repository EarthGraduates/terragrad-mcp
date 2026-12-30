// Multi-profile Runner process.
import fs from "node:fs";
import path from "node:path";
import { sealDirectMessage } from "../envelope.js";
import { createKeystore } from "../keystore.js";
import { loadRunnerConfig, validateRunnerConfig, ensureProfileLayout, checkProfilePermissions } from "./config.js";
import { acquireHomeLock } from "./lock.js";
import { createAuditLog } from "./audit.js";
import { createProfileStore } from "./store.js";
import { createRunnerHub, computePollWaitSec, readRetryAfter } from "./hub.js";
import { loadProfileStore, localSwitchSrikPub, decryptInternalDm } from "./crypto.js";
import { evaluateHardGate, GateError, CAPABILITIES } from "./gate.js";
import { runHarness, terminateTaskProcess, newRunUuid, processIdentityMatches, killGroup } from "./exec.js";
import { runCheck } from "./check.js";

function readApiKey(file) {
  return fs.readFileSync(file, "utf8").trim();
}

function sleep(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

async function sendReceipt({ hub, store, identity, toBotId, payload, replyTo }) {
  const device = store.loadDevice();
  const recip = await hub.a2a("keys/get", { bot_id: toBotId });
  const cert = recip.result.device_key?.member_cert;
  const xpub = cert?.x25519_pub || recip.result.device_key?.x25519_pub;
  const chain = store.loadSenderChain();
  const seq = Number(chain.seq || 0) + 1;
  const { envelope } = sealDirectMessage({
    parts: [{ kind: "text", text: JSON.stringify(payload) }],
    recipientX25519Pub: xpub,
    senderEd25519Priv: device.ed25519_priv,
    fields: {
      from_switch_id: identity.switch_id,
      from_user_code: identity.user_code,
      from_bot_id: identity.bot_id,
      to_switch_id: identity.switch_id,
      to_user_code: "",
      to_bot_id: toBotId,
      channel_id: "",
      sender_gateway_epoch: 0,
      key_epoch: Number(cert?.membership_epoch || 1),
      message_id: "msg_" + Date.now().toString(16) + Math.random().toString(16).slice(2),
      client_message_id: "",
      reply_to_message_id: replyTo || "",
      created_at_sender: new Date().toISOString(),
      sender_seq: seq,
      prev_sender_hash: chain.prev_sender_hash || "",
      signer_kid: "bot:" + identity.bot_id,
    },
  });
  await hub.a2a("message/send", {
    target_bot_id: toBotId,
    reply_to_message_id: replyTo,
    envelope,
    metadata: { no_reply: true },
  });
  store.saveSenderChain({ seq, prev_sender_hash: "" });
}

async function recoverProfile(profile, store, audit) {
  for (const task of store.listTasks()) {
    if (task.status === "launching" || task.status === "running") {
      if (task.pid && processIdentityMatches(task.pid, task.start_time)) {
        try { killGroup(task.pid, task.pgid); } catch { /* ignore */ }
      }
      task.status = "failed";
      task.terminate_reason = "interrupted";
      task.pid = null;
      store.putTask(task);
      audit.lifecycle({ event: "interrupted", task_id: task.task_id, sender_bot_id: task.sender_bot_id, result: "failed" });
    }
  }
}

async function refreshTrust(hub, senderBotId) {
  const self = (await hub.a2a("keys/get", {})).result;
  const sender = (await hub.a2a("keys/get", { bot_id: senderBotId })).result;
  return { self, sender };
}

function gatewayStateFrom(self) {
  const gs = self.gateway_state;
  if (!gs) return null;
  if (gs.record) return gs;
  const { sig, ...record } = gs;
  return { record, sig };
}

async function handleMessage(ctx, msg) {
  const { profile, store, audit, hub, keystore, identity } = ctx;
  const envelope = msg.envelope;
  const senderBotId = envelope?.from_bot_id || msg.from_bot_id || "unknown";
  try {
    const trust = await refreshTrust(hub, senderBotId === "unknown" ? profile.bot_id : senderBotId);
    const srikPub = localSwitchSrikPub(keystore);
    let parts = msg.parts;
    let decryptError = null;
    if (envelope && (msg.encryption === "e2ee_v1" || envelope.security_mode === "e2ee_v1")) {
      try {
        const opened = decryptInternalDm({ store: keystore, envelope, senderDir: trust.sender, srikPub });
        parts = opened.parts;
      } catch (e) {
        decryptError = e;
      }
    }
    const persisted = store.loadEpoch();
    if (trust.self.gateway_epoch != null && persisted.gateway_epoch
        && Number(trust.self.gateway_epoch) > Number(persisted.gateway_epoch)
        && (!trust.self.gateway_state || Number((trust.self.gateway_state.gateway_epoch || trust.self.gateway_state.record?.gateway_epoch)) < Number(trust.self.gateway_epoch))) {
      throw new GateError("epoch_stale", "Hub reports a higher unsigned gateway_epoch");
    }

    const gate = evaluateHardGate({
      msg,
      envelope,
      parts,
      decryptError,
      duplicate: Boolean(msg.duplicate),
      profile,
      localSwitchId: identity.switch_id,
      srikPub,
      senderDir: trust.sender,
      gatewayState: gatewayStateFrom(trust.self),
      hubGatewayEpoch: trust.self.gateway_epoch,
      hubDefaultBotId: trust.self.default_bot_id,
      persistedEpoch: persisted.gateway_epoch,
      store,
    });

    store.persistGatewayEpoch(gate.state.gateway_epoch, gate.state);
    store.rememberMessage(gate.sender, envelope.message_id, envelope.created_at_sender);

    if (gate.task.kind === "task.status") {
      const existing = store.getTask(gate.sender, gate.task.task_id);
      await sendReceipt({
        hub, store: keystore, identity, toBotId: gate.sender, replyTo: envelope.message_id,
        payload: { tg_task: "v1", kind: "task.result", task_id: gate.task.task_id, status: existing.status, capabilities: CAPABILITIES },
      });
      audit.lifecycle({ event: "status", task_id: gate.task.task_id, sender_bot_id: gate.sender, result: existing.status });
      return;
    }

    if (gate.task.kind === "task.cancel") {
      const existing = store.getTask(gate.sender, gate.task.task_id);
      if (existing.status === "queued" || existing.status === "accepted") {
        existing.status = "cancelled";
        existing.terminate_reason = "cancelled";
        store.putTask(existing);
      } else if (existing.status === "running" || existing.status === "launching") {
        existing.terminate_reason = "cancelled";
        store.putTask(existing);
        await terminateTaskProcess(existing);
        existing.status = "cancelled";
        existing.pid = null;
        store.putTask(existing);
      }
      await sendReceipt({
        hub, store: keystore, identity, toBotId: gate.sender, replyTo: envelope.message_id,
        payload: { tg_task: "v1", kind: "task.result", task_id: gate.task.task_id, status: existing.status, capabilities: CAPABILITIES },
      });
      audit.lifecycle({ event: "cancel", task_id: gate.task.task_id, sender_bot_id: gate.sender, result: existing.status });
      return;
    }

    // task.submit
    const existing = store.getTask(gate.sender, gate.task.task_id);
    if (existing) {
      if (existing.content_sha256 && gate.task._prompt_sha256 && existing.content_sha256 !== gate.task._prompt_sha256) {
        throw new GateError("task_id_conflict", "task_id reused with different content");
      }
      await sendReceipt({
        hub, store: keystore, identity, toBotId: gate.sender, replyTo: envelope.message_id,
        payload: { tg_task: "v1", kind: "task.ack", task_id: gate.task.task_id, status: existing.status, capabilities: CAPABILITIES },
      });
      return;
    }

    if (gate.task._unsupported) {
      const rec = {
        sender_bot_id: gate.sender,
        task_id: gate.task.task_id,
        status: "unsupported",
        content_sha256: gate.task._prompt_sha256,
        created_at: new Date().toISOString(),
      };
      store.putTask(rec);
      await sendReceipt({
        hub, store: keystore, identity, toBotId: gate.sender, replyTo: envelope.message_id,
        payload: {
          tg_task: "v1", kind: "task.result", task_id: gate.task.task_id, status: "unsupported",
          capabilities: CAPABILITIES, output_refs: [], board_ref: null,
        },
      });
      audit.lifecycle({
        event: "unsupported", task_id: gate.task.task_id, sender_bot_id: gate.sender,
        prompt_sha256: gate.task._prompt_sha256, prompt_bytes: gate.task._prompt_bytes,
      });
      return;
    }

    const queuedCount = store.listTasks().filter((t) => t.status === "queued").length;
    if (queuedCount >= profile.max_queued) {
      await sendReceipt({
        hub, store: keystore, identity, toBotId: gate.sender, replyTo: envelope.message_id,
        payload: { tg_task: "v1", kind: "task.result", task_id: gate.task.task_id, status: "queue_full", capabilities: CAPABILITIES },
      });
      audit.lifecycle({ event: "queue_full", task_id: gate.task.task_id, sender_bot_id: gate.sender });
      return;
    }

    const rec = {
      sender_bot_id: gate.sender,
      task_id: gate.task.task_id,
      status: "queued",
      harness: gate.task.harness,
      workdir_alias: gate.task.workdir_alias,
      prompt: gate.task.prompt,
      idle_timeout_sec: gate.task._idle_timeout_sec,
      max_runtime_sec: gate.task._max_runtime_sec,
      gateway_epoch: gate.task.gateway_epoch,
      content_sha256: gate.task._prompt_sha256,
      prompt_bytes: gate.task._prompt_bytes,
      message_id: envelope.message_id,
      queue_expires_at: new Date(Date.now() + profile.queue_timeout_sec * 1000).toISOString(),
      created_at: new Date().toISOString(),
      run_uuid: newRunUuid(),
      is_gateway_sender: gate.isGatewaySender,
    };
    store.putTask(rec);
    await sendReceipt({
      hub, store: keystore, identity, toBotId: gate.sender, replyTo: envelope.message_id,
      payload: {
        tg_task: "v1", kind: "task.ack", task_id: gate.task.task_id,
        status: "queued", queue_expires_at: rec.queue_expires_at, capabilities: CAPABILITIES,
        runner_version: "0.5.0",
      },
    });
    audit.lifecycle({
      event: "accepted", task_id: rec.task_id, sender_bot_id: rec.sender_bot_id,
      harness: rec.harness, workdir_alias: rec.workdir_alias,
      prompt_sha256: rec.content_sha256, prompt_bytes: rec.prompt_bytes,
    });
  } catch (e) {
    const reason = e instanceof GateError ? e.reason : (e.codeName || e.code || "rejected");
    audit.reject({ sender_bot_id: senderBotId, reason_code: reason, message_id: envelope?.message_id, task_id: undefined });
  }
}

async function dequeueAndRun(ctx) {
  const { profile, store, audit, hub, keystore, identity } = ctx;
  const now = Date.now();
  const running = store.listTasks().filter((t) => t.status === "running" || t.status === "launching").length;
  if (running >= profile.max_concurrent) return;
  const queued = store.listTasks().filter((t) => t.status === "queued")
    .sort((a, b) => String(a.created_at).localeCompare(String(b.created_at)));
  for (const task of queued) {
    if (Date.parse(task.queue_expires_at) <= now) {
      task.status = "expired";
      store.putTask(task);
      try {
        await sendReceipt({
          hub, store: keystore, identity, toBotId: task.sender_bot_id, replyTo: task.message_id,
          payload: { tg_task: "v1", kind: "task.result", task_id: task.task_id, status: "expired", capabilities: CAPABILITIES },
        });
      } catch { /* keep local */ }
      continue;
    }
    try {
      const trust = await refreshTrust(hub, task.sender_bot_id);
      const srikPub = localSwitchSrikPub(keystore);
      evaluateHardGate({
        msg: { encryption: "e2ee_v1", envelope: { from_bot_id: task.sender_bot_id, to_bot_id: profile.bot_id, to_switch_id: identity.switch_id, from_switch_id: identity.switch_id, channel_id: "", to_user_code: "", created_at_sender: new Date().toISOString(), message_id: task.message_id, security_mode: "e2ee_v1" } },
        envelope: { from_bot_id: task.sender_bot_id, to_bot_id: profile.bot_id, to_switch_id: identity.switch_id, from_switch_id: identity.switch_id, channel_id: "", to_user_code: "", created_at_sender: new Date().toISOString(), message_id: task.message_id, security_mode: "e2ee_v1" },
        parts: [{ kind: "text", text: JSON.stringify({
          tg_task: "v1", kind: "task.submit", task_id: task.task_id, gateway_epoch: task.gateway_epoch,
          harness: task.harness, prompt: task.prompt, workdir_alias: task.workdir_alias,
        }) }],
        profile,
        localSwitchId: identity.switch_id,
        srikPub,
        senderDir: trust.sender,
        gatewayState: gatewayStateFrom(trust.self),
        hubGatewayEpoch: trust.self.gateway_epoch,
        hubDefaultBotId: trust.self.default_bot_id,
        persistedEpoch: store.loadEpoch().gateway_epoch,
        store,
        reverify: true,
      });
    } catch (e) {
      task.status = "rejected";
      task.terminate_reason = e.reason || "reverify_failed";
      store.putTask(task);
      audit.lifecycle({ event: "reverify_rejected", task_id: task.task_id, sender_bot_id: task.sender_bot_id, reason_code: task.terminate_reason });
      continue;
    }

    const started = Date.now();
    try {
      const result = await runHarness({
        profile,
        task,
        harnessName: task.harness,
        prompt: task.prompt,
        workdirAlias: task.workdir_alias,
        idleTimeoutSec: task.idle_timeout_sec,
        maxRuntimeSec: task.max_runtime_sec,
        persist: (patch) => {
          Object.assign(task, patch);
          store.putTask(task);
        },
      });
      task.status = result.status;
      task.terminate_reason = result.reason;
      task.exit_code = result.exit_code;
      task.truncated = result.truncated;
      task.summary = result.summary;
      delete task.prompt;
      store.putTask(task);
      audit.lifecycle({
        event: "finished", task_id: task.task_id, sender_bot_id: task.sender_bot_id,
        result: task.status, exit_code: task.exit_code, duration_ms: Date.now() - started,
        terminate_reason: task.terminate_reason, truncated: task.truncated,
      });

      let dmzClosed = false;
      if (task.is_gateway_sender) {
        try {
          const self = (await hub.a2a("keys/get", {})).result;
          if (self.gateway_can_call_internal_hint !== true && profile.allow_gateway_tasks !== true) dmzClosed = true;
          if (profile.allow_gateway_tasks !== true) dmzClosed = true;
        } catch { dmzClosed = true; }
      }
      if (!dmzClosed) {
        await sendReceipt({
          hub, store: keystore, identity, toBotId: task.sender_bot_id, replyTo: task.message_id,
          payload: {
            tg_task: "v1", kind: "task.result", task_id: task.task_id, status: task.status,
            exit_code: task.exit_code, reason: task.terminate_reason, summary: task.summary,
            truncated: task.truncated, output_refs: [], board_ref: null, capabilities: CAPABILITIES,
          },
        });
      }
    } catch (e) {
      task.status = "failed";
      task.terminate_reason = e.code || "spawn_failed";
      store.putTask(task);
    }
    break;
  }
}

async function pollOnce(ctx) {
  const { hub, store, profile } = ctx;
  const cursor = store.loadCursor().cursor;
  const pulled = await hub.a2a("inbox/pull", {
    after_cursor: cursor,
    limit: 20,
    kinds: ["internal_dm"],
  });
  const result = pulled.result || {};
  const messages = Array.isArray(result.messages) ? result.messages : [];
  for (const msg of messages) {
    await handleMessage(ctx, msg);
  }
  if (result.next_cursor !== undefined) store.saveCursor(result.next_cursor);
  else if (result.cursor !== undefined) store.saveCursor(result.cursor);
  await dequeueAndRun(ctx);
  return {
    count: messages.length,
    has_more: Boolean(result.has_more),
    poll_advice: result.poll_advice,
    retry_after_sec: readRetryAfter(result) || pulled.retry_after_sec,
    cursor_advanced: result.next_cursor !== undefined && result.next_cursor !== cursor,
  };
}

export async function startRunner({ configPath, profileName, stderr = process.stderr, once = false }) {
  const check = await runCheck({ configPath, profileName, stderr });
  if (!check.ok) {
    stderr.write(JSON.stringify(check, null, 2) + "\n");
    const err = new Error("runner check failed");
    err.report = check;
    throw err;
  }
  const loaded = loadRunnerConfig(configPath);
  const validated = validateRunnerConfig(loaded, { profileName });
  const contexts = [];
  for (const profile of validated.profiles) {
    ensureProfileLayout(profile);
    const perm = checkProfilePermissions(profile);
    if (perm.length) throw new Error(perm.join("; "));
    const lock = acquireHomeLock(profile.home, { mode: "runner" });
    const store = createProfileStore(profile);
    store.pruneDedup(Date.now(), profile.dedup_retention_sec, profile.message_window_sec);
    const audit = createAuditLog(profile.audit, { profile: profile.name });
    const apiKey = readApiKey(profile.api_key_file);
    const hub = createRunnerHub({ hubUrl: profile.hub_url || loaded.raw.hub_url, apiKey });
    const keystore = loadProfileStore(profile.home);
    keystore.ensureLayout();
    const identity = (await hub.a2a("switch/info", {})).result;
    const ctx = { profile, store, audit, hub, keystore, identity, lock, failures: 0, pausedUntil: 0 };
    await recoverProfile(profile, store, audit);
    contexts.push(ctx);
  }

  let stopping = false;
  const stop = async () => {
    if (stopping) return;
    stopping = true;
    for (const ctx of contexts) {
      for (const task of ctx.store.listTasks()) {
        if (task.status === "running" || task.status === "launching") {
          task.terminate_reason = task.terminate_reason || "interrupted";
          await terminateTaskProcess(task);
        }
      }
      ctx.audit.close();
      ctx.lock.release();
    }
  };
  process.on("SIGINT", () => { stop().then(() => process.exit(0)); });
  process.on("SIGTERM", () => { stop().then(() => process.exit(0)); });

  const minPoll = Number(validated.config.poll_min_sec || 30);
  stderr.write("[terragrad-mcp] runner started for " + contexts.map((c) => c.profile.name).join(",") + "\n");
  stderr.write("[terragrad-mcp] same-OS-user CLI children can read TERRAGRAD_HOME; isolate high-value profiles\n");

  if (once) {
    for (const ctx of contexts) await pollOnce(ctx);
    await stop();
    return { ok: true };
  }

  while (!stopping) {
    for (const ctx of contexts) {
      if (Date.now() < ctx.pausedUntil) continue;
      try {
        const info = await pollOnce(ctx);
        ctx.failures = 0;
        const wait = computePollWaitSec({
          pollAdvice: info.poll_advice,
          retryAfterSec: info.retry_after_sec,
          minSec: minPoll,
        });
        if (info.count > 0 && info.has_more && info.cursor_advanced) continue;
        await sleep(wait * 1000);
      } catch (e) {
        ctx.failures += 1;
        const retry = readRetryAfter(e) || e.retry_after_sec;
        const backoff = Math.min(300, 30 * (2 ** Math.min(ctx.failures - 1, 3)));
        const wait = computePollWaitSec({ retryAfterSec: Math.max(Number(retry || 0), backoff), minSec: minPoll });
        if (ctx.failures >= ctx.profile.circuit_breaker_failures) {
          ctx.pausedUntil = Date.now() + ctx.profile.circuit_breaker_pause_sec * 1000;
        }
        await sleep(wait * 1000);
      }
    }
  }
  await stop();
  return { ok: true };
}

export { pollOnce, handleMessage };
