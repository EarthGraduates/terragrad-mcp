// Local zero-knowledge E2EE client. Hub sees only opaque envelopes and public keys.
import crypto from "node:crypto";
import { createKeystore } from "./keystore.js";
import { E2eeError, e2eeErrorResult } from "./errors.js";
import { parseInviteFragment, srikFingerprint, safetyNumber } from "./invite.js";
import { verifyGatewayDelegation, verifyMemberCertificate, verifyChannelAdminSignature, verifyMemberRole, verifyGatewayState } from "./delegation.js";
import {
  sealDirectMessage, sealChannelMessage, openDirectMessage, openChannelMessage,
  verifyDisclosedMessage, senderChainHash, wrapChannelKey, unwrapChannelKey, placeholderParts,
} from "./envelope.js";
import { canonicalBytes } from "./canonical.js";
import { ed25519SignB64, ed25519VerifyB64 } from "./device-crypto.js";
import { randomBytes } from "./encoding.js";
import {
  SECURITY_E2EE_V1, channelDistCanonical, srikRotationCanonical, gdcCanonical, memberCertCanonical,
  memberRoleCanonical, gatewayStateCanonical, MEMBER_ROLE_TYPE, GATEWAY_STATE_TYPE, ROLE_MAX_TTL_MS,
} from "./wire.js";

const LOCAL_TOOLS = new Set([
  "terragrad_e2ee_status",
  "terragrad_srik_generate",
  "terragrad_srik_publish",
  "terragrad_srik_rotate",
  "terragrad_srik_backup",
  "terragrad_srik_restore",
  "terragrad_srik_confirm_status",
  "terragrad_keys_publish",
  "terragrad_member_cert_publish",
  "terragrad_verify_invite",
  "terragrad_set_require_e2ee",
  "terragrad_pin_switch_srik",
  "terragrad_verify_franking",
  "terragrad_channel_keys_rotate",
  "terragrad_safety_number",
  "terragrad_mark_safety_verified",
  "terragrad_gateway_delegation_publish",
  "terragrad_publish_member_role",
  "terragrad_publish_gateway_state",
  "terragrad_pending_list",
]);

const SEND_TOOLS = new Set([
  "terragrad_send_internal",
  "terragrad_send_external",
  "terragrad_channels_post",
]);

const READ_TOOLS = new Set([
  "terragrad_pull_inbox",
  "terragrad_channels_read",
]);

function textResult(obj, isError = false) {
  const text = typeof obj === "string" ? obj : JSON.stringify(obj, null, 2);
  const out = { content: [{ type: "text", text }] };
  if (obj && typeof obj === "object" && !Array.isArray(obj)) out.structuredContent = obj;
  if (isError) out.isError = true;
  return out;
}

function newMessageId() {
  return "msg_" + crypto.randomBytes(16).toString("hex");
}

function textParts(text) {
  return [{ kind: "text", text }];
}

export function createE2eeRuntime(env, hub) {
  const store = createKeystore(env);
  let identity = null;

  async function rpc(method, params) {
    const r = await hub.a2a(method, params);
    if (!r.ok) {
      const err = r.errorResult;
      const e = new Error("hub rpc failed");
      e.hubResult = err;
      throw e;
    }
    return r.result;
  }

  async function loadIdentity() {
    if (identity) return identity;
    identity = await rpc("switch/info", {});
    return identity;
  }

  function wantsE2ee(args) {
    const policy = store.loadPolicy();
    if (policy.require_e2ee) return true;
    return args && (args.security_mode === SECURITY_E2EE_V1 || args.e2ee === true);
  }

  function localRequireE2ee() {
    return Boolean(store.loadPolicy().require_e2ee);
  }

  async function refreshSrikPublication() {
    const srik = store.loadSrik();
    if (!srik) return null;
    try {
      const dir = await rpc("keys/get", {});
      if (dir.srik_ed25519_pub && dir.srik_ed25519_pub === srik.srik_ed25519_pub
          && dir.srik_x25519_pub === srik.srik_x25519_pub
          && Number(dir.srik_epoch) === Number(srik.srik_epoch)) {
        if (srik.publication?.status !== "confirmed") store.markSrikConfirmed(dir.srik_epoch);
      }
    } catch {
      /* Hub directory is advisory until confirmation is visible */
    }
    return store.publicSrikView(store.loadSrik());
  }

  async function publishDeviceKeys() {
    const id = await loadIdentity();
    const device = store.ensureDevice(id.bot_id);
    await rpc("keys/publish", {
      ed25519_pub: device.ed25519_pub,
      x25519_pub: device.x25519_pub,
      kid: "bot:" + id.bot_id,
    });
    return device;
  }

  async function submitSrikPublish({ rotate = false, backup_commitment } = {}) {
    const id = await loadIdentity();
    let srik = store.loadSrik();
    if (!srik) {
      store.generateSrik();
      srik = store.loadSrik();
    }
    if (rotate) {
      store.rotateSrikLocal();
      srik = store.loadSrik();
    }
    const params = {
      srik_ed25519_pub: srik.srik_ed25519_pub,
      srik_x25519_pub: srik.srik_x25519_pub,
      srik_epoch: srik.srik_epoch,
    };
    if (backup_commitment) params.backup_commitment = backup_commitment;
    else if (srik.last_backup_commitment) params.backup_commitment = srik.last_backup_commitment;

    const hubDir = await rpc("keys/get", {});
    if (hubDir.srik_ed25519_pub) {
      const prev = (srik.previous || [])[0];
      if (!prev) throw new E2eeError("E2EE_SIGNATURE_INVALID", "rotation requires the previous local SRIK");
      const rec = {
        switch_id: id.switch_id,
        srik_epoch: srik.srik_epoch,
        srik_ed25519_pub: srik.srik_ed25519_pub,
        srik_x25519_pub: srik.srik_x25519_pub,
        prev_srik_ed25519_pub: prev.srik_ed25519_pub,
        backup_commitment: params.backup_commitment || "",
      };
      params.sig = ed25519SignB64(prev.srik_ed25519_priv, canonicalBytes(srikRotationCanonical(rec)));
      params.backup_commitment = rec.backup_commitment;
    }

    const result = await rpc("keys/srik_publish", params);
    if (result && result.pending) {
      store.markSrikPending(result);
      return {
        pending: true,
        stored: false,
        request_id: result.request_id,
        short_code: result.short_code,
        kind: result.kind,
        note: "Owner must confirm this short code in /console before Hub stores the SRIK public keys. The SRIK private key stays in the local keystore.",
        srik: store.publicSrikView(store.loadSrik()),
      };
    }
    // Hub contract: publication is not stored until Owner short-code confirmation.
    store.markSrikPending({
      kind: hubDir.srik_ed25519_pub ? "srik_rotate" : "srik_publish",
      request_id: result?.request_id || "",
      short_code: result?.short_code || "",
    });
    return {
      pending: true,
      stored: false,
      hub_result: result,
      note: "Treat SRIK publication as stored only after /console short-code confirmation and keys/get shows the public keys.",
      srik: store.publicSrikView(store.loadSrik()),
    };
  }

  async function confirmStatus() {
    const view = await refreshSrikPublication();
    const pending = await rpc("e2ee/pending_list", {}).catch(() => ({ requests: [] }));
    return {
      srik: view,
      stored: view?.publication?.status === "confirmed",
      pending_requests: pending.requests || [],
    };
  }

  function nextSenderChain() {
    const chain = store.loadSenderChain();
    const seq = Number(chain.seq || 0) + 1;
    return { sender_seq: seq, prev_sender_hash: chain.prev_sender_hash || "" };
  }

  function commitSenderChain(envelope) {
    store.saveSenderChain({
      seq: envelope.sender_seq,
      prev_sender_hash: senderChainHash(envelope),
    });
  }

  async function lookupPeerDirectory({ user_code, bot_id }) {
    return rpc("keys/get", user_code ? { user_code } : { bot_id });
  }

  function assertPinnedPeer(peerKey, directory) {
    const policy = store.loadPolicy();
    const pin = (policy.pinned_peers || {})[peerKey];
    if (!pin) return null;
    if (directory.srik_ed25519_pub && directory.srik_ed25519_pub !== pin.srik_ed25519_pub) {
      throw new E2eeError("PEER_KEY_MISMATCH", "Hub directory SRIK does not match the locally pinned peer key");
    }
    if (directory.srik_x25519_pub && directory.srik_x25519_pub !== pin.srik_x25519_pub) {
      throw new E2eeError("PEER_KEY_MISMATCH", "Hub directory SRIK does not match the locally pinned peer key");
    }
    return pin;
  }

  async function recipientForExternal(toUserCode) {
    const dir = await lookupPeerDirectory({ user_code: toUserCode });
    const peerKey = dir.user_code || toUserCode;
    const pin = assertPinnedPeer(peerKey, dir);
    if (!pin) {
      throw new E2eeError("PEER_KEY_MISMATCH", "peer SRIK is not pinned locally; Hub directory keys are not a trust root");
    }
    const srikPub = pin.srik_ed25519_pub;
    if (!dir.gateway_delegation) {
      throw new E2eeError("GATEWAY_DELEGATION_INVALID", "recipient has no current gateway delegation");
    }
    const policy = store.loadPolicy();
    const lastSeen = Number((policy.last_gateway_epoch || {})[peerKey] || 0);
    const gdc = dir.gateway_delegation;
    verifyGatewayDelegation(gdc, srikPub, { lastSeenEpoch: lastSeen });
    policy.last_gateway_epoch = policy.last_gateway_epoch || {};
    policy.last_gateway_epoch[peerKey] = Number(gdc.gateway_epoch);
    store.savePolicy(policy);
    return {
      dir,
      peerKey,
      recipientX25519Pub: gdc.bot_gw_x25519_pub,
      key_epoch: Number(gdc.gateway_epoch),
      to_switch_id: dir.switch_id,
      verification: store.contactStatus(peerKey),
    };
  }

  function localSwitchSrikPub() {
    const srik = store.loadSrik();
    if (srik && srik.srik_ed25519_pub) return srik.srik_ed25519_pub;
    return store.loadPolicy().switch_srik_pub?.srik_ed25519_pub || null;
  }

  function requireSwitchSrikPub() {
    const pub = localSwitchSrikPub();
    if (!pub) {
      throw new E2eeError("E2EE_SIGNATURE_INVALID", "local SRIK or pinned switch SRIK public key is required to verify member certificates");
    }
    return pub;
  }

  async function certifiedMember(botId) {
    const srikPub = requireSwitchSrikPub();
    const dir = await lookupPeerDirectory({ bot_id: botId });
    const cert = verifyMemberCertificate(dir.device_key, srikPub);
    if (cert.bot_id !== botId) {
      throw new E2eeError("E2EE_SIGNATURE_INVALID", "member certificate bot_id does not match the target bot");
    }
    return { dir, cert };
  }

  async function recipientForInternal(toBotId) {
    const { dir, cert } = await certifiedMember(toBotId);
    return {
      dir,
      recipientX25519Pub: cert.x25519_pub,
      key_epoch: Number(cert.membership_epoch || dir.srik_epoch || 1),
      to_switch_id: dir.switch_id,
      sender_pub: cert.ed25519_pub,
    };
  }

  async function sendEncrypted(tool, args) {
    const id = await loadIdentity();
    const device = await publishDeviceKeys();
    const chain = nextSenderChain();
    const messageId = args.client_message_id ? String(args.client_message_id) : newMessageId();
    if (store.hasMessageId(messageId)) {
      throw new E2eeError("E2EE_SIGNATURE_INVALID", "duplicate message_id", { hub_code: "DUPLICATE_MESSAGE" });
    }
    const parts = textParts(args.text);
    const baseFields = {
      from_switch_id: id.switch_id,
      from_user_code: id.user_code,
      from_bot_id: id.bot_id,
      message_id: messageId,
      client_message_id: args.client_message_id || "",
      reply_to_message_id: args.reply_to_message_id || "",
      created_at_sender: new Date().toISOString(),
      sender_seq: chain.sender_seq,
      prev_sender_hash: chain.prev_sender_hash,
      signer_kid: "bot:" + id.bot_id,
    };

    let envelope;
    let method;
    let params;
    if (tool === "terragrad_send_external") {
      if (id.role && id.role !== "gateway") {
        throw new E2eeError("E2EE_REQUIRES_LOCAL_MCP", "only the default gateway sends external E2EE");
      }
      const recip = await recipientForExternal(args.to_user_code);
      const sealed = sealDirectMessage({
        parts,
        recipientX25519Pub: recip.recipientX25519Pub,
        senderEd25519Priv: device.ed25519_priv,
        fields: {
          ...baseFields,
          to_switch_id: recip.to_switch_id,
          to_user_code: args.to_user_code,
          to_bot_id: "",
          channel_id: "",
          sender_gateway_epoch: Number(id.gateway_epoch || 0),
          key_epoch: recip.key_epoch,
        },
      });
      envelope = sealed.envelope;
      method = "message/send";
      params = { target_user_code: args.to_user_code, task_id: args.task_id, envelope };
    } else if (tool === "terragrad_send_internal") {
      const recip = await recipientForInternal(args.to_bot_id);
      const sealed = sealDirectMessage({
        parts,
        recipientX25519Pub: recip.recipientX25519Pub,
        senderEd25519Priv: device.ed25519_priv,
        fields: {
          ...baseFields,
          to_switch_id: recip.to_switch_id,
          to_user_code: "",
          to_bot_id: args.to_bot_id,
          channel_id: "",
          sender_gateway_epoch: 0,
          key_epoch: recip.key_epoch,
        },
      });
      envelope = sealed.envelope;
      method = "message/send";
      params = {
        target_bot_id: args.to_bot_id,
        task_id: args.task_id,
        reply_to_message_id: args.reply_to_message_id,
        client_message_id: args.client_message_id,
        envelope,
      };
    } else {
      const channelId = args.channel_id;
      await ensureChannelKey(channelId);
      const epoch = store.currentChannelEpoch(channelId);
      const ck = store.getChannelKey(channelId, epoch);
      if (!ck || ck.frozen) {
        throw new E2eeError("KEY_ROTATION_REQUIRED", "current channel epoch is frozen or missing; rotate CK_e");
      }
      const sealed = sealChannelMessage({
        parts,
        channelKey: ck.ck,
        senderEd25519Priv: device.ed25519_priv,
        fields: {
          ...baseFields,
          to_switch_id: id.switch_id,
          to_user_code: "",
          to_bot_id: "",
          channel_id: channelId,
          key_epoch: epoch,
        },
      });
      envelope = sealed.envelope;
      method = "channels/post";
      params = {
        channel_id: channelId,
        reply_to_message_id: args.reply_to_message_id,
        mentions: args.mentions,
        client_message_id: args.client_message_id,
        envelope,
      };
    }

    const result = await rpc(method, params);
    commitSenderChain(envelope);
    store.rememberMessageId(envelope.message_id);
    return {
      ...result,
      security_mode: SECURITY_E2EE_V1,
      encryption: SECURITY_E2EE_V1,
      plaintext_available: false,
      message_id: envelope.message_id,
      local_e2ee: true,
    };
  }

  function isExternalEnvelope(envelope, msg) {
    if (msg && (msg.origin === "external" || msg.kind === "external")) return true;
    if (envelope.to_user_code) return true;
    if (envelope.channel_id || envelope.to_bot_id) return false;
    return Boolean(envelope.from_user_code && envelope.sender_gateway_epoch);
  }

  function pinnedPeer(peerKey) {
    if (!peerKey) return null;
    const policy = store.loadPolicy();
    return (policy.pinned_peers || {})[peerKey] || null;
  }

  async function senderPubFor(envelope, msg) {
    if (isExternalEnvelope(envelope, msg)) {
      const peerKey = envelope.from_user_code || msg?.from_user_code || msg?.peer_user_code;
      const pin = pinnedPeer(peerKey);
      if (!pin) {
        throw new E2eeError("PEER_KEY_MISMATCH", "peer SRIK is not pinned locally; Hub-supplied keys are not treated as pinned");
      }
      const dir = await lookupPeerDirectory({ user_code: peerKey });
      assertPinnedPeer(peerKey, dir);
      const gdc = dir.gateway_delegation;
      if (!gdc) throw new E2eeError("GATEWAY_DELEGATION_INVALID", "sender gateway delegation is missing");
      const policy = store.loadPolicy();
      const lastSeen = Number((policy.last_gateway_epoch || {})[peerKey] || 0);
      const rec = verifyGatewayDelegation(gdc, pin.srik_ed25519_pub, { lastSeenEpoch: lastSeen });
      if (envelope.from_bot_id && rec.bot_id && envelope.from_bot_id !== rec.bot_id) {
        throw new E2eeError("GATEWAY_DELEGATION_INVALID", "envelope sender bot does not match the gateway delegation");
      }
      if (envelope.sender_gateway_epoch && Number(envelope.sender_gateway_epoch) !== Number(rec.gateway_epoch)) {
        throw new E2eeError("GATEWAY_DELEGATION_INVALID", "envelope sender_gateway_epoch does not match the delegation");
      }
      policy.last_gateway_epoch = policy.last_gateway_epoch || {};
      policy.last_gateway_epoch[peerKey] = Number(rec.gateway_epoch);
      store.savePolicy(policy);
      return rec.bot_gw_ed25519_pub;
    }

    const srikPub = requireSwitchSrikPub();
    const botId = envelope.from_bot_id || (String(envelope.signer_kid || "").startsWith("bot:") ? envelope.signer_kid.slice(4) : "");
    if (!botId) throw new E2eeError("E2EE_SIGNATURE_INVALID", "internal envelope is missing from_bot_id");
    const dir = await lookupPeerDirectory({ bot_id: botId });
    const cert = verifyMemberCertificate(dir.device_key, srikPub);
    if (cert.bot_id !== botId) {
      throw new E2eeError("E2EE_SIGNATURE_INVALID", "member certificate bot_id does not match the sender");
    }
    if (dir.switch_id && cert.switch_id && dir.switch_id !== cert.switch_id) {
      throw new E2eeError("E2EE_SIGNATURE_INVALID", "member certificate switch_id does not match the directory");
    }
    return cert.ed25519_pub;
  }

  async function decryptMessage(msg) {
    const envelope = msg.envelope;
    if (!envelope || (msg.encryption !== SECURITY_E2EE_V1 && envelope.security_mode !== SECURITY_E2EE_V1)) {
      if (localRequireE2ee() && msg.origin === "external") {
        const peer = msg.from_user_code || msg.peer_user_code;
        const policy = store.loadPolicy();
        if (peer && (policy.seen_e2ee_peers || {})[peer]) {
          return {
            ...msg,
            parts: placeholderParts(),
            plaintext_available: false,
            decrypt_error: { code: "E2EE_DOWNGRADE_DETECTED", message: "peer previously sent e2ee_v1; plaintext rejected" },
          };
        }
      }
      return msg;
    }

    const fail = (err) => ({
      ...msg,
      parts: placeholderParts(),
      encryption: SECURITY_E2EE_V1,
      plaintext_available: false,
      decrypt_error: { code: err.codeName || "E2EE_SIGNATURE_INVALID", message: err.message },
    });

    try {
      const alreadySeen = store.hasMessageId(envelope.message_id);
      const senderPub = await senderPubFor(envelope, msg);
      if (!senderPub) throw new E2eeError("E2EE_SIGNATURE_INVALID", "sender verification key is missing");
      let opened;
      if (envelope.channel_id) {
        await ensureChannelKey(envelope.channel_id, envelope.key_epoch);
        const ck = store.getChannelKey(envelope.channel_id, envelope.key_epoch);
        if (!ck) throw new E2eeError("KEY_ROTATION_REQUIRED", "missing CK_e for channel epoch");
        opened = openChannelMessage({ envelope, channelKey: ck.ck, senderEd25519Pub: senderPub });
      } else {
        const device = store.loadDevice();
        if (!device) throw new E2eeError("E2EE_SIGNATURE_INVALID", "local device key missing");
        opened = openDirectMessage({
          envelope,
          recipientX25519Priv: device.x25519_priv,
          senderEd25519Pub: senderPub,
        });
      }
      if (alreadySeen) {
        return {
          ...msg,
          parts: opened.parts,
          encryption: SECURITY_E2EE_V1,
          plaintext_available: true,
          franking: { k_f: opened.k_f, commitment: envelope.commitment },
          decrypted_locally: true,
          duplicate: true,
        };
      }
      store.rememberMessageId(envelope.message_id);
      if (envelope.to_user_code || msg.origin === "external") {
        const policy = store.loadPolicy();
        policy.seen_e2ee_peers = policy.seen_e2ee_peers || {};
        if (envelope.from_user_code) policy.seen_e2ee_peers[envelope.from_user_code] = true;
        store.savePolicy(policy);
      }
      return {
        ...msg,
        parts: opened.parts,
        encryption: SECURITY_E2EE_V1,
        plaintext_available: true,
        franking: { k_f: opened.k_f, commitment: envelope.commitment },
        decrypted_locally: true,
      };
    } catch (e) {
      return fail(e instanceof E2eeError ? e : new E2eeError("E2EE_SIGNATURE_INVALID", e.message || "decrypt failed"));
    }
  }

  async function decryptToolResult(result) {
    const structured = result?.structuredContent;
    if (!structured || typeof structured !== "object") return result;
    const messages = structured.messages;
    if (!Array.isArray(messages)) return result;
    const out = [];
    for (const m of messages) out.push(await decryptMessage(m));
    const next = { ...structured, messages: out };
    return textResult(next, Boolean(result.isError));
  }

  async function verifyFetchedChannelKey(got, recipientBotId) {
    if (!got || !got.admin_sig || !got.distribution) {
      throw new E2eeError("E2EE_SIGNATURE_INVALID", "channel key distribution or administrator signature is missing");
    }
    const adminKid = String(got.admin_kid || got.distribution.admin_kid || "");
    let adminPub;
    if (adminKid.startsWith("srik:")) {
      adminPub = requireSwitchSrikPub();
    } else if (adminKid.startsWith("bot:")) {
      const adminBotId = adminKid.slice(4);
      const pinnedAdmin = store.loadPolicy().channel_key_admin_bot_id;
      if (!pinnedAdmin || pinnedAdmin !== adminBotId) {
        throw new E2eeError("E2EE_SIGNATURE_INVALID", "bot channel-key administrator is not the locally pinned channel_key_admin_bot_id");
      }
      const { cert } = await certifiedMember(adminBotId);
      adminPub = cert.ed25519_pub;
    } else {
      throw new E2eeError("E2EE_SIGNATURE_INVALID", "channel key administrator kid is missing or invalid");
    }
    const rec = verifyChannelAdminSignature(adminPub, got.admin_sig, {
      ...got.distribution,
      admin_kid: adminKid,
    });
    if (Number(rec.epoch) !== Number(got.epoch) || rec.channel_id !== String(got.channel_id || rec.channel_id)) {
      throw new E2eeError("KEY_ROTATION_REQUIRED", "signed channel distribution does not match the returned epoch");
    }
    const listed = rec.envelopes.find((item) => item.recipient_bot_id === recipientBotId);
    if (!listed) {
      throw new E2eeError("KEY_ROTATION_REQUIRED", "signed distribution has no wrap for this recipient");
    }
    if (listed.enc !== got.enc || listed.wrapped_ck !== got.wrapped_ck) {
      throw new E2eeError("KEY_ROTATION_REQUIRED", "returned CK_e wrap does not match the signed distribution");
    }
    return rec;
  }

  async function ensureChannelKey(channelId, epochWanted) {
    const device = store.loadDevice() || store.ensureDevice((await loadIdentity()).bot_id);
    try {
      const got = await rpc("channels/keys_get", { channel_id: channelId });
      if (epochWanted && Number(got.epoch) !== Number(epochWanted) && store.getChannelKey(channelId, epochWanted)) {
        return;
      }
      await verifyFetchedChannelKey(got, device.bot_id);
      const ck = unwrapChannelKey(device.x25519_priv, got.enc, got.wrapped_ck, {
        channel_id: channelId,
        epoch: got.epoch,
        recipient_bot_id: device.bot_id,
      });
      store.storeChannelKey(channelId, got.epoch, ck, { frozen: false, current: true });
    } catch (e) {
      if (e.hubResult) {
        const code = e.hubResult?.structuredContent?.error?.data?.code
          || e.hubResult?.structuredContent?.error?.code;
        if (code === "KEY_ROTATION_REQUIRED") {
          const cur = store.currentChannelEpoch(channelId);
          if (cur) store.markChannelFrozen(channelId, cur);
        }
      }
      if (e instanceof E2eeError) throw e;
      if (epochWanted && store.getChannelKey(channelId, epochWanted)) return;
      throw e instanceof E2eeError ? e : new E2eeError("KEY_ROTATION_REQUIRED", "unable to fetch current CK_e");
    }
  }

  async function rotateChannelKeys(args) {
    const id = await loadIdentity();
    const srik = store.loadSrik();
    await refreshSrikPublication();
    const srikNow = store.loadSrik();
    const channelId = args.channel_id;
    if (!channelId) throw new E2eeError("KEY_ROTATION_REQUIRED", "channel_id is required");

    let adminKid;
    let signPriv;
    if (args.designated_admin === true) {
      adminKid = "bot:" + id.bot_id;
      const device = await publishDeviceKeys();
      signPriv = device.ed25519_priv;
    } else if (srikNow && srikNow.publication?.status === "confirmed") {
      adminKid = "srik:" + id.switch_id + ":" + srikNow.srik_epoch;
      signPriv = srikNow.srik_ed25519_priv;
    } else {
      throw new E2eeError(
        "E2EE_SIGNATURE_INVALID",
        "CK_e distribution must be signed by the Owner SRIK after confirmation, or by the bot the Owner designated in /console",
      );
    }

    const current = store.currentChannelEpoch(channelId);
    let nextEpoch = 1;
    try {
      const got = await rpc("channels/keys_get", { channel_id: channelId });
      nextEpoch = Number(got.epoch) + 1;
    } catch (e) {
      const code = e.hubResult?.structuredContent?.error?.data?.code;
      if (code === "KEY_ROTATION_REQUIRED") nextEpoch = Math.max(1, current + 1);
      else if (current > 0) nextEpoch = current + 1;
    }
    if (args.epoch && Number(args.epoch) !== nextEpoch && current > 0) {
      // Frozen epochs cannot be republished; always move forward.
      nextEpoch = Math.max(nextEpoch, current + 1);
    }

    const members = Array.isArray(args.member_bot_ids) ? args.member_bot_ids : [];
    if (!members.length) throw new E2eeError("KEY_ROTATION_REQUIRED", "member_bot_ids is required to wrap CK_e");
    const ck = randomBytes(32);
    const envelopes = [];
    for (const botId of members) {
      const { cert } = await certifiedMember(botId);
      const wrap = wrapChannelKey(cert.x25519_pub, ck, { channel_id: channelId, epoch: nextEpoch, recipient_bot_id: botId });
      envelopes.push({ recipient_bot_id: botId, enc: wrap.enc, wrapped_ck: wrap.wrapped_ck });
    }
    envelopes.sort((a, b) => (a.recipient_bot_id < b.recipient_bot_id ? -1 : 1));
    const rec = {
      admin_kid: adminKid,
      channel_id: channelId,
      epoch: nextEpoch,
      switch_id: id.switch_id,
      envelopes,
    };
    const admin_sig = ed25519SignB64(signPriv, canonicalBytes(channelDistCanonical(rec)));
    const published = await rpc("channels/keys_publish", { ...rec, admin_sig });
    if (current) store.markChannelFrozen(channelId, current);
    store.storeChannelKey(channelId, nextEpoch, ck, { frozen: false, current: true });
    return { ...published, epoch: nextEpoch, admin_kid: adminKid, frozen_previous: current || null };
  }

  async function publishGdc(args) {
    const id = await loadIdentity();
    await refreshSrikPublication();
    const srik = store.loadSrik();
    if (!srik || srik.publication?.status !== "confirmed") {
      throw new E2eeError("GATEWAY_DELEGATION_INVALID", "SRIK public keys must be confirmed in /console before publishing a gateway delegation");
    }
    const device = await publishDeviceKeys();
    const now = Date.now();
    const ttlHours = Math.min(168, Math.max(24, Number(args.ttl_hours || 48)));
    const rec = {
      switch_id: id.switch_id,
      bot_id: args.bot_id || id.bot_id,
      gateway_epoch: Number(args.gateway_epoch || id.gateway_epoch || 1),
      bot_gw_x25519_pub: device.x25519_pub,
      bot_gw_ed25519_pub: device.ed25519_pub,
      not_before: new Date(now - 60_000).toISOString(),
      not_after: new Date(now + ttlHours * 3600 * 1000).toISOString(),
      srik_epoch: Number(srik.srik_epoch),
    };
    const policy = store.loadPolicy();
    const last = Number((policy.last_gateway_epoch || {}).self || 0);
    if (rec.gateway_epoch < last) {
      throw new E2eeError("GATEWAY_DELEGATION_INVALID", "gateway_epoch cannot decrease");
    }
    const sig = ed25519SignB64(srik.srik_ed25519_priv, canonicalBytes(gdcCanonical(rec)));
    const result = await rpc("gateway/delegation_publish", { ...rec, sig });
    policy.last_gateway_epoch = policy.last_gateway_epoch || {};
    policy.last_gateway_epoch.self = rec.gateway_epoch;
    store.savePolicy(policy);
    return result;
  }

  async function publishMemberCert(args = {}) {
    const id = await loadIdentity();
    await refreshSrikPublication();
    const srik = store.loadSrik();
    if (!srik || srik.publication?.status !== "confirmed") {
      throw new E2eeError("E2EE_SIGNATURE_INVALID", "SRIK public keys must be confirmed before member certificates");
    }
    const targetBotId = String(args.bot_id || id.bot_id);
    let ed25519Pub;
    let x25519Pub;
    let membershipEpoch = Number(args.membership_epoch || 1);
    if (targetBotId === id.bot_id) {
      const local = store.loadDevice() || store.ensureDevice(id.bot_id);
      const dir = await lookupPeerDirectory({ bot_id: id.bot_id });
      if (dir.device_key && (dir.device_key.ed25519_pub !== local.ed25519_pub || dir.device_key.x25519_pub !== local.x25519_pub)) {
        throw new E2eeError("PEER_KEY_MISMATCH", "Hub directory device keys differ from the local device keys; refusing to certify substituted keys");
      }
      ed25519Pub = local.ed25519_pub;
      x25519Pub = local.x25519_pub;
    } else {
      if (!args.ed25519_pub || !args.x25519_pub) {
        throw new E2eeError("E2EE_SIGNATURE_INVALID", "certifying another bot requires the caller to supply ed25519_pub and x25519_pub");
      }
      const dir = await lookupPeerDirectory({ bot_id: targetBotId });
      if (dir.device_key && (dir.device_key.ed25519_pub !== args.ed25519_pub || dir.device_key.x25519_pub !== args.x25519_pub)) {
        throw new E2eeError("PEER_KEY_MISMATCH", "supplied device keys differ from the Hub directory; refusing to certify");
      }
      ed25519Pub = args.ed25519_pub;
      x25519Pub = args.x25519_pub;
      membershipEpoch = Number(args.membership_epoch || dir.device_key?.membership_epoch || 1);
    }
    const rec = {
      bot_id: targetBotId,
      ed25519_pub: ed25519Pub,
      membership_epoch: membershipEpoch,
      switch_id: id.switch_id,
      x25519_pub: x25519Pub,
    };
    const sig = ed25519SignB64(srik.srik_ed25519_priv, canonicalBytes(memberCertCanonical(rec)));
    return rpc("keys/member_cert_publish", { ...rec, sig });
  }

  async function resolveCertifiedKeys(args, id) {
    const targetBotId = String(args.bot_id || id.bot_id);
    let ed25519Pub;
    let x25519Pub;
    let membershipEpoch = Number(args.membership_epoch || 1);
    if (targetBotId === id.bot_id) {
      const local = store.loadDevice() || store.ensureDevice(id.bot_id);
      const dir = await lookupPeerDirectory({ bot_id: id.bot_id });
      if (dir.device_key && (dir.device_key.ed25519_pub !== local.ed25519_pub || dir.device_key.x25519_pub !== local.x25519_pub)) {
        throw new E2eeError("PEER_KEY_MISMATCH", "Hub directory device keys differ from the local device keys; refusing to certify substituted keys");
      }
      ed25519Pub = local.ed25519_pub;
      x25519Pub = local.x25519_pub;
      membershipEpoch = Number(args.membership_epoch || dir.device_key?.membership_epoch || dir.device_key?.member_cert?.membership_epoch || 1);
    } else {
      if (!args.ed25519_pub || !args.x25519_pub) {
        throw new E2eeError("E2EE_SIGNATURE_INVALID", "certifying another bot requires the caller to supply ed25519_pub and x25519_pub");
      }
      const dir = await lookupPeerDirectory({ bot_id: targetBotId });
      if (dir.device_key && (dir.device_key.ed25519_pub !== args.ed25519_pub || dir.device_key.x25519_pub !== args.x25519_pub)) {
        throw new E2eeError("PEER_KEY_MISMATCH", "supplied device keys differ from the Hub directory; refusing to certify");
      }
      ed25519Pub = args.ed25519_pub;
      x25519Pub = args.x25519_pub;
      membershipEpoch = Number(args.membership_epoch || dir.device_key?.membership_epoch || dir.device_key?.member_cert?.membership_epoch || 1);
    }
    return { targetBotId, ed25519Pub, x25519Pub, membershipEpoch };
  }

  function roleTtlMs(args) {
    const hours = Number(args.ttl_hours == null ? 168 : args.ttl_hours);
    if (!Number.isFinite(hours) || hours <= 0 || hours > 168) {
      throw new E2eeError("MEMBER_ROLE_INVALID", "ttl_hours must be between 1 and 168");
    }
    return Math.min(ROLE_MAX_TTL_MS, Math.round(hours * 3600 * 1000));
  }

  async function publishMemberRole(args = {}) {
    const id = await loadIdentity();
    await refreshSrikPublication();
    const srik = store.loadSrik();
    if (!srik || srik.publication?.status !== "confirmed") {
      throw new E2eeError("MEMBER_ROLE_INVALID", "SRIK public keys must be confirmed before member role declarations");
    }
    const role = String(args.role || "");
    if (role !== "internal" && role !== "gateway") {
      throw new E2eeError("MEMBER_ROLE_INVALID", "role must be internal or gateway");
    }
    const keys = await resolveCertifiedKeys(args, id);
    const now = Date.now();
    const rec = {
      bot_id: keys.targetBotId,
      ed25519_pub: keys.ed25519Pub,
      gateway_epoch: Number(args.gateway_epoch || id.gateway_epoch || 1),
      issued_at: new Date(now).toISOString(),
      membership_epoch: keys.membershipEpoch,
      not_after: new Date(now + roleTtlMs(args)).toISOString(),
      role,
      switch_id: id.switch_id,
      type: MEMBER_ROLE_TYPE,
      x25519_pub: keys.x25519Pub,
    };
    const canonical = memberRoleCanonical(rec);
    const sig = ed25519SignB64(srik.srik_ed25519_priv, canonicalBytes(canonical));
    verifyMemberRole(canonical, sig, srik.srik_ed25519_pub);
    return rpc("keys/member_role_publish", { ...canonical, sig });
  }

  async function publishGatewayState(args = {}) {
    const id = await loadIdentity();
    await refreshSrikPublication();
    const srik = store.loadSrik();
    if (!srik || srik.publication?.status !== "confirmed") {
      throw new E2eeError("GATEWAY_STATE_INVALID", "SRIK public keys must be confirmed before gateway state declarations");
    }
    const now = Date.now();
    const rec = {
      default_bot_id: String(args.default_bot_id || id.default_bot_id || id.bot_id),
      gateway_epoch: Number(args.gateway_epoch || id.gateway_epoch || 1),
      issued_at: new Date(now).toISOString(),
      not_after: new Date(now + roleTtlMs(args)).toISOString(),
      switch_id: id.switch_id,
      type: GATEWAY_STATE_TYPE,
    };
    const canonical = gatewayStateCanonical(rec);
    const sig = ed25519SignB64(srik.srik_ed25519_priv, canonicalBytes(canonical));
    verifyGatewayState(canonical, sig, srik.srik_ed25519_pub);
    return rpc("keys/gateway_state_publish", { ...canonical, sig });
  }

  function verifyInviteLocal(invite, peerUserCode) {
    const parsed = parseInviteFragment(invite);
    if (!parsed.srik) {
      throw new E2eeError("PEER_KEY_MISMATCH", "invite fragment does not contain k= SRIK public keys");
    }
    const peerKey = peerUserCode || parsed.invite_id;
    store.pinPeer(peerKey, {
      srik_ed25519_pub: parsed.srik.srik_ed25519_pub,
      srik_x25519_pub: parsed.srik.srik_x25519_pub,
      fingerprint: parsed.srik.fingerprint,
      invite_id: parsed.invite_id,
      verification_status: "unverified",
      pinned_at: new Date().toISOString(),
      source: "verify-invite",
    });
    return {
      ok: true,
      invite_id: parsed.invite_id,
      pinned: true,
      peer: peerKey,
      fingerprint: parsed.srik.fingerprint,
      verification_status: store.contactStatus(peerKey).verification_status,
      note: "Peer SRIK pinned locally from the invite fragment. Hub verification_status is only a hint. Contacts stay unverified until mutual verify-invite or a Safety Number check.",
    };
  }

  async function handleLocalTool(name, args) {
    switch (name) {
      case "terragrad_e2ee_status": {
        const policy = store.loadPolicy();
        const srik = await refreshSrikPublication();
        return textResult({
          tier: "local_terragrad_mcp",
          zero_knowledge: true,
          remote_mcp_is_e2ee: false,
          remote_mcp_note: "Remote MCP POST /mcp terminates TLS at the Hub and is not a zero-knowledge path.",
          require_e2ee: Boolean(policy.require_e2ee),
          srik,
          device: (() => {
            const d = store.loadDevice();
            return d ? { bot_id: d.bot_id, kid: d.kid, ed25519_pub: d.ed25519_pub, x25519_pub: d.x25519_pub } : null;
          })(),
          pinned_peers: Object.keys(policy.pinned_peers || {}),
          switch_srik_pub: policy.switch_srik_pub || null,
          channel_key_admin_bot_id: policy.channel_key_admin_bot_id || null,
          contacts: policy.contacts || {},
          keystore: store.home,
        });
      }
      case "terragrad_srik_generate":
        return textResult({ ok: true, srik: store.generateSrik(), note: "SRIK private keys stored locally with mode 0600. They are never uploaded." });
      case "terragrad_srik_publish":
        return textResult(await submitSrikPublish({ backup_commitment: args.backup_commitment }));
      case "terragrad_srik_rotate":
        return textResult(await submitSrikPublish({ rotate: true, backup_commitment: args.backup_commitment }));
      case "terragrad_srik_backup":
        return textResult(store.backupSrik(args.passphrase));
      case "terragrad_srik_restore":
        return textResult({ ok: true, srik: store.restoreSrik(args.passphrase, args.path) });
      case "terragrad_srik_confirm_status":
        return textResult(await confirmStatus());
      case "terragrad_keys_publish": {
        const device = await publishDeviceKeys();
        let member = null;
        try { member = await publishMemberCert({ bot_id: device.bot_id }); } catch (e) {
          if (e instanceof E2eeError && e.codeName === "PEER_KEY_MISMATCH") throw e;
          member = null;
        }
        return textResult({
          ok: true,
          kid: "bot:" + device.bot_id,
          ed25519_pub: device.ed25519_pub,
          x25519_pub: device.x25519_pub,
          member_cert: member,
        });
      }
      case "terragrad_member_cert_publish":
        return textResult(await publishMemberCert(args));
      case "terragrad_verify_invite":
        return textResult(verifyInviteLocal(args.invite, args.peer_user_code));
      case "terragrad_set_require_e2ee":
        return textResult({ ok: true, require_e2ee: store.setRequireE2ee(args.require_e2ee).require_e2ee });
      case "terragrad_pin_switch_srik":
        return textResult({ ok: true, ...store.pinSwitchSrik(args), note: "Pinned switch SRIK public key only. The SRIK private key is not stored." });
      case "terragrad_verify_franking":
        return textResult(verifyDisclosedMessage(args));
      case "terragrad_channel_keys_rotate":
        return textResult(await rotateChannelKeys(args));
      case "terragrad_safety_number": {
        const srik = store.loadSrik();
        if (!srik) throw new E2eeError("E2EE_SIGNATURE_INVALID", "local SRIK is not generated");
        const policy = store.loadPolicy();
        const pin = (policy.pinned_peers || {})[args.peer_user_code];
        if (!pin) throw new E2eeError("PEER_KEY_MISMATCH", "peer SRIK is not pinned locally");
        return textResult({
          peer_user_code: args.peer_user_code,
          safety_number: safetyNumber(srik.srik_ed25519_pub, srik.srik_x25519_pub, pin.srik_ed25519_pub, pin.srik_x25519_pub),
          verification_status: store.contactStatus(args.peer_user_code).verification_status,
          note: "Compare this Safety Number out of band. Truncation format is an open item pending Hub/console specification.",
        });
      }
      case "terragrad_mark_safety_verified": {
        store.markVerified(args.peer_user_code, "safety_number");
        try {
          await rpc("contacts/verify_hint", {
            peer_user_code: args.peer_user_code,
            verified: true,
            peer_srik_fingerprint: store.contactStatus(args.peer_user_code).peer_srik_fingerprint,
          });
        } catch { /* hint only */ }
        return textResult({ ok: true, verification_status: "verified" });
      }
      case "terragrad_gateway_delegation_publish":
        return textResult(await publishGdc(args));
      case "terragrad_publish_member_role":
        return textResult(await publishMemberRole(args));
      case "terragrad_publish_gateway_state":
        return textResult(await publishGatewayState(args));
      case "terragrad_pending_list":
        return textResult(await rpc("e2ee/pending_list", {}));
      default:
        return null;
    }
  }

  async function callTool(name, args, fallback) {
    const safeArgs = args && typeof args === "object" && !Array.isArray(args) ? args : {};
    try {
      if (LOCAL_TOOLS.has(name)) {
        if (!hub.hasKey && name !== "terragrad_e2ee_status" && name !== "terragrad_srik_generate"
            && name !== "terragrad_srik_backup" && name !== "terragrad_srik_restore"
            && name !== "terragrad_verify_invite" && name !== "terragrad_set_require_e2ee"
            && name !== "terragrad_pin_switch_srik"
            && name !== "terragrad_verify_franking" && name !== "terragrad_safety_number") {
          return fallback(name, safeArgs);
        }
        return await handleLocalTool(name, safeArgs);
      }

      if (SEND_TOOLS.has(name)) {
        if (localRequireE2ee() && !wantsE2ee(safeArgs)) {
          // require_e2ee forces encryption; plaintext is blocked below if encryption cannot proceed
        }
        if (localRequireE2ee()) {
          if (name === "terragrad_send_external") {
            // Default gateway must not use Remote MCP as an E2EE path; local encryption + /a2a only.
          }
          return textResult(await sendEncrypted(name, safeArgs));
        }
        if (wantsE2ee(safeArgs)) return textResult(await sendEncrypted(name, safeArgs));
        return fallback(name, safeArgs);
      }

      if (name === "terragrad_list_contacts") {
        const result = await fallback(name, safeArgs);
        return overlayContactStatus(result);
      }

      const result = await fallback(name, safeArgs);
      if (READ_TOOLS.has(name) && result && !result.isError) return decryptToolResult(result);
      return result;
    } catch (e) {
      if (e && e.hubResult) return e.hubResult;
      if (e instanceof E2eeError) return e2eeErrorResult(e);
      throw e;
    }
  }

  function overlayContactStatus(result) {
    const structured = result?.structuredContent;
    if (!structured || typeof structured !== "object") return result;
    const list = structured.contacts || structured.items || structured;
    if (!Array.isArray(list)) return result;
    const mapped = list.map((c) => {
      const key = c.user_code || c.peer_user_code || c.to_user_code;
      const st = store.contactStatus(key);
      return { ...c, verification_status: st.verification_status, local_pinned: st.pinned };
    });
    const next = Array.isArray(structured) ? mapped : { ...structured, contacts: mapped };
    return textResult(next, Boolean(result.isError));
  }

  return {
    store,
    callTool,
    verifyInviteLocal,
    localRequireE2ee,
    refreshSrikPublication,
  };
}

export { LOCAL_TOOLS, SEND_TOOLS };
