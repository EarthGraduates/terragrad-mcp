// Dual-key DMZ hard gate for task.submit / task.cancel / task.status.
import { sha256HexUtf8 } from "../encoding.js";
import { verifyMemberCertificate, verifyMemberRole, verifyGatewayState } from "../delegation.js";
import { findController } from "./config.js";

export const TASK_ID_RE = /^[A-Za-z0-9_-]{1,64}$/;
export const INCOMING_KINDS = new Set(["task.submit", "task.cancel", "task.status"]);
export const RECEIPT_KINDS = new Set(["task.ack", "task.progress", "task.result"]);
export const CAPABILITIES = {
  file_refs: false,
  board_sync: false,
  input_refs: false,
  output_refs: false,
  board_ref: false,
};

const SUBMIT_FIELDS = new Set([
  "tg_task", "kind", "task_id", "gateway_epoch", "harness", "prompt", "workdir_alias",
  "input_refs", "output_refs", "idle_timeout_sec", "max_runtime_sec", "board_ref",
]);
const CONTROL_FIELDS = new Set(["tg_task", "kind", "task_id", "gateway_epoch"]);

const REF_FIELDS = new Set([
  "provider", "object_id", "uri", "sha256", "size_bytes", "mime", "version", "expires_at", "access",
]);

export class GateError extends Error {
  constructor(reason, message, extra) {
    super(message || reason);
    this.name = "GateError";
    this.reason = reason;
    this.extra = extra || {};
  }
}

function fail(reason, message, extra) {
  throw new GateError(reason, message, extra);
}

export function assertMutualExclusion(profile, { hubDefaultBotId, roleByBot } = {}) {
  const controllers = profile.controller_bot_ids.map((c) => c.bot_id);
  const gateways = new Set(profile.gateway_bot_ids);
  const gwControllers = new Set(profile.gateway_controllers.map((c) => c.bot_id));
  for (const id of controllers) {
    if (gateways.has(id)) fail("mutual_exclusion", "controller_bot_ids overlaps gateway_bot_ids");
    if (gwControllers.has(id)) fail("mutual_exclusion", "controller_bot_ids overlaps gateway_controllers");
    if (roleByBot && roleByBot[id] === "gateway") fail("controller_is_gateway", "controller has signed role gateway");
    if (hubDefaultBotId && hubDefaultBotId === id) fail("controller_is_gateway", "controller is Hub default_bot_id");
  }
}

function validateRef(ref, expectedMode) {
  if (!ref || typeof ref !== "object" || Array.isArray(ref)) fail("invalid_ref", "file ref must be an object");
  for (const k of Object.keys(ref)) {
    if (!REF_FIELDS.has(k)) fail("invalid_ref", "unknown file ref field");
  }
  if (typeof ref.provider !== "string" || !TASK_ID_RE.test(ref.provider)) fail("invalid_ref", "invalid provider");
  if (!ref.object_id && !ref.uri) fail("invalid_ref", "object_id or uri required");
  if (typeof ref.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(ref.sha256)) fail("invalid_ref", "invalid sha256");
  if (!Number.isSafeInteger(ref.size_bytes) || ref.size_bytes < 0) fail("invalid_ref", "invalid size_bytes");
  if (typeof ref.mime !== "string" || !ref.mime) fail("invalid_ref", "invalid mime");
  if (typeof ref.version !== "string" || !ref.version) fail("invalid_ref", "invalid version");
  if (typeof ref.expires_at !== "string" || !Number.isFinite(Date.parse(ref.expires_at))) fail("invalid_ref", "invalid expires_at");
  if (!ref.access || typeof ref.access !== "object") fail("invalid_ref", "invalid access");
  if (ref.access.mode !== expectedMode) fail("invalid_ref", "access.mode mismatch");
  if (!Array.isArray(ref.access.principals) || !ref.access.principals.length) fail("invalid_ref", "access.principals required");
}

function parseTaskEnvelope(parts, profile) {
  if (!Array.isArray(parts) || parts.length !== 1) fail("invalid_envelope", "decrypted parts must contain exactly one JSON text part");
  const part = parts[0];
  if (!part || part.kind !== "text" || typeof part.text !== "string") fail("invalid_envelope", "task part must be JSON text");
  const bytes = Buffer.byteLength(part.text, "utf8");
  if (bytes > profile.max_payload_bytes) fail("payload_oversize", "decrypted payload exceeds limit");
  let obj;
  try { obj = JSON.parse(part.text); } catch { fail("invalid_envelope", "task part is not JSON"); }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) fail("invalid_envelope", "task envelope must be an object");
  if (obj.tg_task !== "v1") fail("unknown_tg_task", "unknown tg_task version");
  if (RECEIPT_KINDS.has(obj.kind)) fail("receipt_kind", "receipt kinds never trigger execution");
  if (!INCOMING_KINDS.has(obj.kind)) fail("unknown_kind", "unknown kind");
  if (typeof obj.task_id !== "string" || !TASK_ID_RE.test(obj.task_id)) fail("invalid_task_id", "task_id is invalid");
  if (!Number.isInteger(Number(obj.gateway_epoch))) fail("invalid_epoch", "gateway_epoch is required");

  const allowed = obj.kind === "task.submit" ? SUBMIT_FIELDS : CONTROL_FIELDS;
  for (const k of Object.keys(obj)) {
    if (!allowed.has(k)) fail("unknown_field", "unknown task field: " + k);
  }

  if (obj.kind === "task.submit") {
    if (typeof obj.harness !== "string" || !obj.harness) fail("invalid_harness", "harness is required");
    if (typeof obj.workdir_alias !== "string" || !obj.workdir_alias) fail("invalid_workdir", "workdir_alias is required");
    if (typeof obj.prompt !== "string" || !obj.prompt) fail("invalid_prompt", "prompt must be a non-empty string");
    if (obj.prompt.includes("\0")) fail("invalid_prompt", "prompt contains NUL");
    const promptBytes = Buffer.byteLength(obj.prompt, "utf8");
    if (promptBytes > profile.max_prompt_bytes) fail("prompt_oversize", "prompt exceeds max_prompt_bytes");
    obj.input_refs = obj.input_refs === undefined ? [] : obj.input_refs;
    obj.output_refs = obj.output_refs === undefined ? [] : obj.output_refs;
    obj.board_ref = obj.board_ref === undefined ? null : obj.board_ref;
    if (!Array.isArray(obj.input_refs) || !Array.isArray(obj.output_refs)) fail("invalid_ref", "refs must be arrays");
    if (obj.input_refs.length > 20 || obj.output_refs.length > 20) fail("invalid_ref", "too many refs");
    for (const r of obj.input_refs) validateRef(r, "read");
    for (const r of obj.output_refs) validateRef(r, "write");
    if (obj.board_ref !== null) {
      if (!obj.board_ref || typeof obj.board_ref !== "object") fail("invalid_board_ref", "board_ref must be an object or null");
      for (const k of ["provider", "board_id", "card_id", "task_id"]) {
        if (typeof obj.board_ref[k] !== "string" || !obj.board_ref[k] || obj.board_ref[k].length > 128) {
          fail("invalid_board_ref", "board_ref fields are required");
        }
      }
      if (obj.board_ref.task_id !== obj.task_id) fail("board_ref_mismatch", "board_ref.task_id mismatch");
    }
    obj._prompt_sha256 = sha256HexUtf8(obj.prompt);
    obj._prompt_bytes = promptBytes;
  }
  obj.gateway_epoch = Number(obj.gateway_epoch);
  return obj;
}

export function checkMessageWindow(createdAt, profile, now = Date.now()) {
  const ts = Date.parse(createdAt);
  if (!Number.isFinite(ts)) fail("invalid_timestamp", "created_at_sender is invalid");
  const windowMs = profile.message_window_sec * 1000;
  if (now - ts > windowMs + 60_000) fail("message_expired", "message is outside the validity window");
  if (ts - now > 60_000) fail("message_from_future", "message timestamp is too far in the future");
}

export function evaluateHardGate({
  msg,
  envelope,
  parts,
  decryptError,
  duplicate,
  profile,
  localSwitchId,
  srikPub,
  senderDir,
  gatewayState,
  hubGatewayEpoch,
  hubDefaultBotId,
  persistedEpoch,
  store,
  now = Date.now(),
  reverify = false,
}) {
  if (decryptError) fail("decrypt_error", "decryption or signature verification failed");
  if (!envelope || (msg.encryption !== "e2ee_v1" && envelope.security_mode !== "e2ee_v1" && msg.security_mode !== "e2ee_v1")) {
    fail("plaintext", "plaintext messages are rejected");
  }
  if (envelope.security_mode && envelope.security_mode !== "e2ee_v1") fail("plaintext", "plaintext messages are rejected");

  if (envelope.to_bot_id !== profile.bot_id) fail("wrong_recipient", "message is not addressed to this runner bot");
  if (localSwitchId && envelope.to_switch_id && envelope.to_switch_id !== localSwitchId) fail("wrong_switch", "to_switch_id mismatch");
  if (localSwitchId && envelope.from_switch_id && envelope.from_switch_id !== localSwitchId) fail("external", "external messages are rejected");
  if (envelope.channel_id) fail("channel_message", "channel messages never trigger execution");
  if (envelope.to_user_code) fail("external", "external messages are rejected");
  if (msg.origin === "external" || msg.kind === "external" || msg.kind === "internal_channel") {
    fail(msg.kind === "internal_channel" || envelope.channel_id ? "channel_message" : "external", "non-internal-DM messages are rejected");
  }
  if (Array.isArray(msg.mentions) && msg.mentions.length) fail("channel_message", "channel mentions never trigger execution");

  if (!srikPub) fail("srik_unpinned", "local switch SRIK public key is required");
  const cert = verifyMemberCertificate(senderDir.device_key, srikPub);
  const roleRec = senderDir.device_key?.member_role;
  const roleSig = senderDir.device_key?.member_role_sig;
  const role = verifyMemberRole(roleRec, roleSig, srikPub, { now, memberCert: cert });

  const stateObj = gatewayState && gatewayState.record ? gatewayState.record : gatewayState;
  const stateSig = gatewayState && (gatewayState.sig || gatewayState.record?.sig);
  const state = verifyGatewayState(stateObj, stateSig, srikPub, { now, lastSeenEpoch: persistedEpoch || 0 });

  if (cert.bot_id !== envelope.from_bot_id) fail("cert_mismatch", "member certificate bot_id mismatch");
  if (role.switch_id !== cert.switch_id || (localSwitchId && role.switch_id !== localSwitchId)) fail("cert_mismatch", "switch_id mismatch");
  if (Number(role.gateway_epoch) !== Number(state.gateway_epoch)) fail("epoch_mismatch", "role and gateway state epochs differ");
  if (hubGatewayEpoch != null && Number(hubGatewayEpoch) !== Number(state.gateway_epoch)) {
    if (Number(hubGatewayEpoch) > Number(state.gateway_epoch)) fail("epoch_stale", "Hub reports a higher unsigned gateway_epoch");
    fail("epoch_mismatch", "Hub gateway_epoch does not match signed declarations");
  }
  if (role.role === "gateway" && role.bot_id !== state.default_bot_id) fail("role_mismatch", "gateway role requires default_bot_id match");
  if (role.role === "internal" && role.bot_id === state.default_bot_id) fail("role_mismatch", "default gateway must have role gateway");

  const task = parseTaskEnvelope(parts, profile);
  if (Number(task.gateway_epoch) !== Number(state.gateway_epoch)) fail("epoch_mismatch", "task gateway_epoch mismatch");
  if (Number(task.gateway_epoch) !== Number(role.gateway_epoch)) fail("epoch_mismatch", "task gateway_epoch mismatch");

  if (!reverify) checkMessageWindow(envelope.created_at_sender, profile, now);

  const sender = envelope.from_bot_id;
  if (!reverify && duplicate) fail("duplicate", "duplicate message");
  if (!reverify && store.hasMessage(sender, envelope.message_id)) fail("duplicate", "duplicate message");

  const roleByBot = { [sender]: role.role };
  assertMutualExclusion(profile, { hubDefaultBotId: hubDefaultBotId || state.default_bot_id, roleByBot });

  const isGatewaySender = role.role === "gateway" || profile.gateway_bot_ids.includes(sender) || sender === state.default_bot_id;
  let controller = null;
  if (isGatewaySender) {
    if (profile.allow_gateway_tasks !== true) fail("dmz_closed", "gateway sender rejected by DMZ");
    controller = profile.gateway_controllers.find((c) => c.bot_id === sender) || null;
    if (!controller) fail("dmz_closed", "gateway sender is not in gateway_controllers");
    if (role.role !== "gateway") fail("dmz_closed", "gateway controller must have signed role gateway");
  } else {
    if (role.role !== "internal") fail("not_internal", "controller must have signed role internal");
    controller = profile.controller_bot_ids.find((c) => c.bot_id === sender) || null;
    if (!controller) fail("not_controller", "sender is not an authorized controller");
  }

  if (task.kind === "task.submit") {
    if (!controller.harnesses.includes(task.harness)) fail("harness_forbidden", "harness is not permitted for this controller");
    if (!controller.workdirs.includes(task.workdir_alias)) fail("workdir_forbidden", "workdir is not permitted for this controller");
    if (!profile.harnesses[task.harness]) fail("unknown_harness", "harness is not declared");
    if (!profile.workdirs[task.workdir_alias]) fail("unknown_workdir", "workdir is not declared");
    const harness = profile.harnesses[task.harness];
    const idleCap = Math.min(
      harness.idle_timeout_sec,
      controller.max_idle_timeout_sec == null ? harness.idle_timeout_sec : controller.max_idle_timeout_sec,
    );
    const runCap = Math.min(
      harness.max_runtime_sec,
      controller.max_runtime_sec == null ? harness.max_runtime_sec : controller.max_runtime_sec,
    );
    if (task.idle_timeout_sec != null) {
      if (!Number.isInteger(task.idle_timeout_sec) || task.idle_timeout_sec <= 0 || task.idle_timeout_sec > idleCap) {
        fail("timeout_forbidden", "idle_timeout_sec exceeds the effective cap");
      }
    }
    if (task.max_runtime_sec != null) {
      if (!Number.isInteger(task.max_runtime_sec) || task.max_runtime_sec <= 0 || task.max_runtime_sec > runCap) {
        fail("timeout_forbidden", "max_runtime_sec exceeds the effective cap");
      }
    }
    task._idle_timeout_sec = task.idle_timeout_sec || idleCap;
    task._max_runtime_sec = task.max_runtime_sec || runCap;
    if ((task.input_refs && task.input_refs.length) || (task.output_refs && task.output_refs.length) || task.board_ref) {
      task._unsupported = true;
    }
  }

  if (task.kind === "task.cancel" || task.kind === "task.status") {
    const existing = store.getTask(sender, task.task_id);
    if (!existing) fail("task_not_found", "task not found");
    if (task.kind === "task.cancel" && !controller.allow_cancel) fail("cancel_forbidden", "cancel is not permitted");
    if (task.kind === "task.status" && !controller.allow_status) fail("status_forbidden", "status is not permitted");
  }

  return { task, cert, role, state, controller, sender, isGatewaySender };
}

export { findController };
