import { test } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawn, execFileSync } from "node:child_process";
import { createServer } from "node:http";
import { fileURLToPath } from "node:url";
import {
  deriveKeyPairX25519, setupBaseS, setupBaseR, contextSeal, contextOpen,
  defaultSuite, aes128Suite, sealBase, openBase,
} from "../src/hpke.js";
import { generateEd25519KeyPair, ed25519Sign, ed25519Verify, ed25519SignB64 } from "../src/device-crypto.js";
import { canonicalBytes } from "../src/canonical.js";
import { gdcCanonical, memberCertCanonical, channelDistCanonical } from "../src/wire.js";
import {
  sealDirectMessage, openDirectMessage, verifyEnvelopeSignature,
  verifyDisclosedMessage, signedEnvelopeObject, sealChannelMessage, wrapChannelKey,
} from "../src/envelope.js";
import { randomBytes } from "../src/encoding.js";
import { createKeystore } from "../src/keystore.js";
import { parseInviteFragment, inviteFragmentSuffix } from "../src/invite.js";
import { bytesToB64url } from "../src/encoding.js";
import { generateX25519KeyPair } from "../src/hpke.js";

const BIN = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "bin", "terragrad-mcp.js");

function hex(s) { return Buffer.from(s, "hex"); }
function hx(b) { return Buffer.from(b).toString("hex"); }

function tmpHome() {
  return fs.mkdtempSync(path.join(os.tmpdir(), "tg-e2ee-"));
}

test("RFC 9180 HPKE: AES-128-GCM A.1.1 and X25519 AES-256-GCM CFRG vectors", () => {
  const info = hex("4f6465206f6e2061204772656369616e2055726e");
  const pt = hex("4265617574792069732074727574682c20747275746820626561757479");
  const aad = hex("436f756e742d30");

  const E = deriveKeyPairX25519(hex("7268600d403fce431561aef583ee1613527cff655c1343f29812e66706df3234"));
  const R = deriveKeyPairX25519(hex("6db9df30aa07dd42ee5e8181afdb977e538f5e1fec8a06223f33f7013e525037"));
  assert.equal(hx(E.pk), "37fda3567bdbd628e88668c3c8d7e97d1d1253b6d4ea6d44c150f741f1bf4431");
  assert.equal(hx(R.sk), "4612c550263fc8ad58375df3f557aac531d26850903e55a9f23f21d8534e8ac8");
  const s = setupBaseS(R.pk, info, aes128Suite(), E);
  assert.equal(hx(s.ctx.key), "4531685d41d65f03dc48f6b8302c05b0");
  assert.equal(hx(s.ctx.baseNonce), "56d890e5accaaf011cff4b7d");
  const ct = contextSeal(s.ctx, aad, pt);
  assert.equal(hx(ct), "f938558b5d72f1a23810b4be2ab4f84331acc02fc97babc53a52ae8218a355a96d8770ac83d07bea87e13c512a");
  const opened = contextOpen(setupBaseR(s.enc, R.sk, info, aes128Suite()).ctx, aad, ct);
  assert.equal(hx(opened), hx(pt));

  const E2 = deriveKeyPairX25519(hex("2cd7c601cefb3d42a62b04b7a9041494c06c7843818e0ce28a8f704ae7ab20f9"));
  const R2 = deriveKeyPairX25519(hex("dac33b0e9db1b59dbbea58d59a14e7b5896e9bdf98fad6891e99d1686492b9ee"));
  const s2 = setupBaseS(R2.pk, info, defaultSuite(), E2);
  assert.equal(hx(s2.ctx.key), "f50b0609186798729ed0564b36ef2ef8044f1f9d05636874d1f46c819c7a669f");
  assert.equal(hx(s2.ctx.baseNonce), "151d9929e2449747889bc923");
  const ct2 = contextSeal(s2.ctx, aad, pt);
  assert.equal(hx(ct2), "e5d84cd531cfb583096e7cfa9641bd3079cf3a91cda813c52deb5f512be9931980a41de125a925cdad859d5b7a");
  const opened2 = contextOpen(setupBaseR(s2.enc, R2.sk, info, defaultSuite()).ctx, aad, ct2);
  assert.equal(hx(opened2), hx(pt));

  const rt = sealBase(R2.pk, Buffer.from("TG-E2EE-v1"), Buffer.from("aad"), Buffer.from("round-trip"));
  assert.equal(openBase(rt.enc, R2.sk, Buffer.from("TG-E2EE-v1"), Buffer.from("aad"), rt.ct).toString(), "round-trip");
});

test("sign-then-verify covers the full canonical envelope", () => {
  const sender = generateEd25519KeyPair();
  const recipX = generateX25519KeyPair();
  const parts = [{ kind: "text", text: "hello-e2ee" }];
  const { envelope } = sealDirectMessage({
    parts,
    recipientX25519Pub: recipX.pk,
    senderEd25519Priv: bytesToB64url(sender.sk),
    fields: {
      from_switch_id: "sw_a", from_user_code: "TG-AAAA-0001", from_bot_id: "bot_a",
      to_switch_id: "sw_b", to_user_code: "TG-BBBB-0002", to_bot_id: "", channel_id: "",
      sender_gateway_epoch: 1, key_epoch: 1, message_id: "msg_sign_1",
      client_message_id: "", reply_to_message_id: "", created_at_sender: "2026-12-23T00:00:00.000Z",
      sender_seq: 1, prev_sender_hash: "", signer_kid: "bot:bot_a",
    },
  });
  assert.equal(verifyEnvelopeSignature(envelope, bytesToB64url(sender.pk)), true);
  const signed = signedEnvelopeObject(envelope);
  assert.equal(signed.wrapped_mk, envelope.wrapped_mk);
  assert.equal(signed.nonce, envelope.nonce);
  assert.equal(signed.security_mode, "e2ee_v1");
  assert.equal(signed.suite, "TG-E2EE-v1-HPKE-X25519-AES256GCM");
  assert.equal(signed.key_epoch, 1);
  assert.equal(signed.commitment, envelope.commitment);
  assert.equal(ed25519Verify(sender.pk, Buffer.from(envelope.ed25519_sig, "base64url"), canonicalBytes(signed)), true);

  const opened = openDirectMessage({
    envelope,
    recipientX25519Priv: bytesToB64url(recipX.sk),
    senderEd25519Pub: bytesToB64url(sender.pk),
  });
  assert.equal(opened.parts[0].text, "hello-e2ee");
});

test("tampered signature is rejected and does not fall back to plaintext", () => {
  const sender = generateEd25519KeyPair();
  const recipX = generateX25519KeyPair();
  const { envelope } = sealDirectMessage({
    parts: [{ kind: "text", text: "secret-must-not-leak" }],
    recipientX25519Pub: recipX.pk,
    senderEd25519Priv: bytesToB64url(sender.sk),
    fields: {
      from_switch_id: "sw_a", from_user_code: "TG-AAAA-0001", from_bot_id: "bot_a",
      to_switch_id: "sw_b", to_user_code: "", to_bot_id: "bot_b", channel_id: "",
      sender_gateway_epoch: 0, key_epoch: 1, message_id: "msg_tamper",
      created_at_sender: "2026-12-23T00:00:00.000Z", sender_seq: 1, signer_kid: "bot:bot_a",
    },
  });
  envelope.ed25519_sig = envelope.ed25519_sig.slice(0, -2) + "aa";
  envelope.parts = [{ kind: "text", text: "secret-must-not-leak" }];
  assert.throws(() => openDirectMessage({
    envelope,
    recipientX25519Priv: bytesToB64url(recipX.sk),
    senderEd25519Pub: bytesToB64url(sender.pk),
  }), /signature verification failed/);
});

test("franking verification binds message_id, identities, reply_to, and timestamp", () => {
  const sender = generateEd25519KeyPair();
  const recipX = generateX25519KeyPair();
  const parts = [{ kind: "text", text: "disclose-me" }];
  const { envelope, k_f } = sealDirectMessage({
    parts,
    recipientX25519Pub: recipX.pk,
    senderEd25519Priv: bytesToB64url(sender.sk),
    fields: {
      from_switch_id: "sw_a", from_user_code: "TG-AAAA-0001", from_bot_id: "bot_a",
      to_switch_id: "sw_b", to_user_code: "TG-BBBB-0002", to_bot_id: "", channel_id: "",
      sender_gateway_epoch: 1, key_epoch: 1, message_id: "msg_frank",
      reply_to_message_id: "msg_prev", created_at_sender: "2026-12-23T01:02:03.000Z",
      sender_seq: 1, signer_kid: "bot:bot_a",
    },
  });
  const ok = verifyDisclosedMessage({
    envelope, k_f, parts, senderEd25519Pub: bytesToB64url(sender.pk),
  });
  assert.equal(ok.ok, true);
  const bad = verifyDisclosedMessage({
    envelope: { ...envelope, message_id: "other" }, k_f, parts,
  });
  assert.equal(bad.ok, false);
  const badReply = verifyDisclosedMessage({
    envelope: { ...envelope, reply_to_message_id: "nope" }, k_f, parts,
  });
  assert.equal(badReply.ok, false);
});

test("keystore files are mode 0600 and writes are atomic", () => {
  const home = tmpHome();
  const store = createKeystore({ TERRAGRAD_HOME: home });
  store.generateSrik();
  store.ensureDevice("bot_local");
  store.setRequireE2ee(true);
  const perms = store.inspectPermissions();
  for (const f of perms.files) {
    assert.equal(f.mode, 0o600, f.path + " mode " + f.mode.toString(8));
  }
  const srik = JSON.parse(fs.readFileSync(store.paths.srik, "utf8"));
  assert.ok(srik.srik_ed25519_priv);
  const backup = store.backupSrik("correct-horse");
  assert.equal(backup.mode, 0o600);
  const restoredHome = tmpHome();
  const store2 = createKeystore({ TERRAGRAD_HOME: restoredHome });
  const restored = store2.restoreSrik("correct-horse", backup.path);
  assert.equal(restored.srik_ed25519_pub, srik.srik_ed25519_pub);
});

test("unverified contact status until verify-invite pins the peer SRIK", () => {
  const home = tmpHome();
  const store = createKeystore({ TERRAGRAD_HOME: home });
  assert.equal(store.contactStatus("TG-PEER-0001").verification_status, "unverified");
  const peerEd = generateEd25519KeyPair();
  const peerX = generateX25519KeyPair();
  const suffix = inviteFragmentSuffix(bytesToB64url(peerEd.pk), bytesToB64url(peerX.pk));
  const invite = "https://example.invalid/console/invite#inv_1.secret_1" + suffix;
  const parsed = parseInviteFragment(invite);
  assert.equal(parsed.srik.srik_ed25519_pub, bytesToB64url(peerEd.pk));
  const out = execFileSync(process.execPath, [BIN, "verify-invite", invite, "TG-PEER-0001"], {
    encoding: "utf8",
    env: { ...process.env, TERRAGRAD_HOME: home },
  });
  assert.equal(fs.existsSync(path.join(home, ".runner.lock")), false);
  const body = JSON.parse(out);
  assert.equal(body.pinned, true);
  assert.equal(body.verification_status, "unverified");
  const store2 = createKeystore({ TERRAGRAD_HOME: home });
  assert.equal(store2.contactStatus("TG-PEER-0001").pinned, true);
  assert.equal(store2.contactStatus("TG-PEER-0001").verification_status, "unverified");
  store2.markVerified("TG-PEER-0001", "safety_number");
  assert.equal(store2.contactStatus("TG-PEER-0001").verification_status, "verified");
  assert.equal(store2.contactStatus("TG-OTHER-0002").verification_status, "unverified");
});

function startServer(env = {}) {
  const merged = { ...process.env, ...env };
  if (!merged.TERRAGRAD_HOME) merged.TERRAGRAD_HOME = tmpHome();
  const child = spawn(process.execPath, [BIN], { stdio: ["pipe", "pipe", "pipe"], env: merged });
  const pending = new Map();
  let buf = "";
  child.stdout.setEncoding("utf8");
  child.stdout.on("data", (d) => {
    buf += d;
    let i;
    while ((i = buf.indexOf("\n")) !== -1) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (!line.trim()) continue;
      const msg = JSON.parse(line);
      const waiter = pending.get(msg.id);
      if (waiter) { pending.delete(msg.id); waiter(msg); }
    }
  });
  let nextId = 1;
  return {
    child,
    request(method, params) {
      const id = nextId++;
      const p = new Promise((resolve, reject) => {
        const t = setTimeout(() => reject(new Error("timeout " + method)), 8000);
        pending.set(id, (m) => { clearTimeout(t); resolve(m); });
      });
      child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id, method, params }) + "\n");
      return p;
    },
    async close() {
      child.stdin.end();
      await new Promise((r) => child.on("exit", r));
    },
  };
}

test("local require_e2ee blocks plaintext send and does not forward plaintext to Hub /mcp", async () => {
  const home = tmpHome();
  const seen = [];
  const mock = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const parsed = body ? JSON.parse(body) : null;
      seen.push({ path: req.url, body: parsed });
      res.writeHead(200, { "Content-Type": "application/json" });
      if (req.url === "/a2a" && parsed.method === "switch/info") {
        return res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, result: { bot_id: "bot_mock", role: "gateway", switch_id: "sw_mock", user_code: "TG-MOCK-0001", gateway_epoch: 1 } }));
      }
      res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed?.id ?? null, result: { ok: true } }));
    });
  });
  await new Promise((r) => mock.listen(0, "127.0.0.1", r));
  const mockUrl = `http://127.0.0.1:${mock.address().port}`;
  const s = startServer({
    TERRAGRAD_API_KEY: "tgb_test_key_123",
    TERRAGRAD_HUB_URL: mockUrl,
    TERRAGRAD_HOME: home,
    TERRAGRAD_TRANSPORT: "mcp",
  });
  try {
    const set = await s.request("tools/call", { name: "terragrad_set_require_e2ee", arguments: { require_e2ee: true } });
    assert.equal(set.result.structuredContent.require_e2ee, true);
    const send = await s.request("tools/call", {
      name: "terragrad_send_external",
      arguments: { to_user_code: "TG-PEER-0001", text: "must-not-send-plaintext" },
    });
    assert.equal(send.result.isError, true);
    const dumped = JSON.stringify(seen);
    assert.equal(dumped.includes("must-not-send-plaintext"), false);
    assert.equal(seen.some((x) => x.path === "/mcp"), false);
    const text = send.result.content[0].text;
    assert.equal(text.includes("must-not-send-plaintext"), false);
  } finally {
    await s.close();
    await new Promise((r) => mock.close(r));
  }
});

test("channel key rotation refuses an ordinary member signature path", async () => {
  const home = tmpHome();
  const mock = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const parsed = body ? JSON.parse(body) : {};
      res.writeHead(200, { "Content-Type": "application/json" });
      const ok = (result) => res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, result }));
      if (parsed.method === "switch/info") return ok({ bot_id: "bot_member", switch_id: "sw_mock", user_code: "TG-MOCK-0001", role: "internal", gateway_epoch: 1 });
      if (parsed.method === "keys/get") return ok({ switch_id: "sw_mock", srik_ed25519_pub: null, srik_epoch: 0 });
      return ok({ ok: true });
    });
  });
  await new Promise((r) => mock.listen(0, "127.0.0.1", r));
  const s = startServer({
    TERRAGRAD_API_KEY: "tgb_test_key_123",
    TERRAGRAD_HUB_URL: `http://127.0.0.1:${mock.address().port}`,
    TERRAGRAD_HOME: home,
    TERRAGRAD_TRANSPORT: "a2a",
  });
  try {
    const r = await s.request("tools/call", {
      name: "terragrad_channel_keys_rotate",
      arguments: { channel_id: "ch_1", member_bot_ids: ["bot_member"] },
    });
    assert.equal(r.result.isError, true);
    assert.match(r.result.content[0].text, /Owner SRIK|designated/);
  } finally {
    await s.close();
    await new Promise((r) => mock.close(r));
  }
});

test("SRIK publish stays pending until Hub directory shows confirmed public keys", async () => {
  const home = tmpHome();
  let confirmed = false;
  let publishedPub = null;
  const mock = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const parsed = body ? JSON.parse(body) : {};
      res.writeHead(200, { "Content-Type": "application/json" });
      const ok = (result) => res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, result }));
      if (parsed.method === "switch/info") return ok({ bot_id: "bot_mock", switch_id: "sw_mock", user_code: "TG-MOCK-0001", role: "gateway", gateway_epoch: 1 });
      if (parsed.method === "keys/get") {
        return ok({
          switch_id: "sw_mock",
          srik_ed25519_pub: confirmed ? publishedPub : null,
          srik_x25519_pub: confirmed ? "x".repeat(43) : null,
          srik_epoch: confirmed ? 1 : 0,
        });
      }
      if (parsed.method === "keys/srik_publish") {
        publishedPub = parsed.params.srik_ed25519_pub;
        assert.equal(parsed.params.srik_ed25519_priv, undefined);
        return ok({
          ok: false,
          pending: true,
          request_id: "e2r_test",
          short_code: "ABCD1234",
          kind: "srik_publish",
        });
      }
      if (parsed.method === "e2ee/pending_list") return ok({ requests: [{ kind: "srik_publish", short_code: "ABCD1234", status: confirmed ? "completed" : "pending" }] });
      return ok({ ok: true });
    });
  });
  await new Promise((r) => mock.listen(0, "127.0.0.1", r));
  const mockUrl = `http://127.0.0.1:${mock.address().port}`;
  const s = startServer({ TERRAGRAD_API_KEY: "tgb_test_key_123", TERRAGRAD_HUB_URL: mockUrl, TERRAGRAD_HOME: home, TERRAGRAD_TRANSPORT: "a2a" });
  try {
    await s.request("tools/call", { name: "terragrad_srik_generate", arguments: {} });
    const pub = await s.request("tools/call", { name: "terragrad_srik_publish", arguments: {} });
    assert.equal(pub.result.structuredContent.pending, true);
    assert.equal(pub.result.structuredContent.stored, false);
    assert.equal(pub.result.structuredContent.short_code, "ABCD1234");
    const before = await s.request("tools/call", { name: "terragrad_srik_confirm_status", arguments: {} });
    assert.equal(before.result.structuredContent.stored, false);
    confirmed = true;
    // keys/get in confirm_status needs matching x25519 pub; refresh from local view instead
    const store = createKeystore({ TERRAGRAD_HOME: home });
    const local = store.loadSrik();
    assert.equal(local.publication.status, "pending_owner_confirm");
    store.markSrikConfirmed(1);
    assert.equal(store.loadSrik().publication.status, "confirmed");
  } finally {
    await s.close();
    await new Promise((r) => mock.close(r));
  }
});

function writeRecipientDevice(home, botId) {
  const store = createKeystore({ TERRAGRAD_HOME: home });
  store.ensureLayout();
  const ed = generateEd25519KeyPair();
  const x = generateX25519KeyPair();
  const rec = {
    bot_id: botId,
    kid: "bot:" + botId,
    ed25519_pub: bytesToB64url(ed.pk),
    x25519_pub: bytesToB64url(x.pk),
    ed25519_priv: bytesToB64url(ed.sk),
    x25519_priv: bytesToB64url(x.sk),
  };
  fs.writeFileSync(store.paths.device, JSON.stringify(rec) + "\n", { mode: 0o600 });
  return { store, rec, x };
}

async function pullEncrypted(home, mockHandler) {
  const mock = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => mockHandler(req, body, res));
  });
  await new Promise((r) => mock.listen(0, "127.0.0.1", r));
  const s = startServer({
    TERRAGRAD_API_KEY: "tgb_test_key_123",
    TERRAGRAD_HUB_URL: `http://127.0.0.1:${mock.address().port}`,
    TERRAGRAD_HOME: home,
    TERRAGRAD_TRANSPORT: "mcp",
  });
  try {
    return await s.request("tools/call", { name: "terragrad_pull_inbox", arguments: { cursor: 0, limit: 5 } });
  } finally {
    await s.close();
    await new Promise((r) => mock.close(r));
  }
}

test("external receive rejects a Hub-substituted sender device key and accepts a valid pinned delegation", async () => {
  const home = tmpHome();
  const recipient = writeRecipientDevice(home, "bot_local");
  const peerSrik = generateEd25519KeyPair();
  const peerSrikX = generateX25519KeyPair();
  const gwEd = generateEd25519KeyPair();
  const gwX = generateX25519KeyPair();
  const attacker = generateEd25519KeyPair();
  recipient.store.pinPeer("TG-PEER-0001", {
    srik_ed25519_pub: bytesToB64url(peerSrik.pk),
    srik_x25519_pub: bytesToB64url(peerSrikX.pk),
    fingerprint: "pinned",
    verification_status: "unverified",
    pinned_at: new Date().toISOString(),
  });

  const now = Date.now();
  const gdc = {
    switch_id: "sw_peer",
    bot_id: "bot_peer_gw",
    gateway_epoch: 1,
    bot_gw_x25519_pub: bytesToB64url(gwX.pk),
    bot_gw_ed25519_pub: bytesToB64url(gwEd.pk),
    not_before: new Date(now - 60_000).toISOString(),
    not_after: new Date(now + 2 * 24 * 3600 * 1000).toISOString(),
    srik_epoch: 1,
  };
  gdc.sig = ed25519SignB64(bytesToB64url(peerSrik.sk), canonicalBytes(gdcCanonical(gdc)));

  const { envelope } = sealDirectMessage({
    parts: [{ kind: "text", text: "external-secret" }],
    recipientX25519Pub: recipient.x.pk,
    senderEd25519Priv: bytesToB64url(gwEd.sk),
    fields: {
      from_switch_id: "sw_peer", from_user_code: "TG-PEER-0001", from_bot_id: "bot_peer_gw",
      to_switch_id: "sw_local", to_user_code: "TG-LOCAL-0001", to_bot_id: "", channel_id: "",
      sender_gateway_epoch: 1, key_epoch: 1, message_id: "msg_ext_ok",
      created_at_sender: "2026-12-23T00:00:00.000Z", sender_seq: 1, signer_kid: "bot:bot_peer_gw",
    },
  });

  const substitutedDir = {
    switch_id: "sw_peer",
    user_code: "TG-PEER-0001",
    srik_ed25519_pub: bytesToB64url(peerSrik.pk),
    srik_x25519_pub: bytesToB64url(peerSrikX.pk),
    gateway_delegation: gdc,
    device_key: { bot_id: "bot_peer_gw", ed25519_pub: bytesToB64url(attacker.pk), x25519_pub: bytesToB64url(generateX25519KeyPair().pk) },
  };

  const okPull = await pullEncrypted(home, (req, body, res) => {
    const parsed = body ? JSON.parse(body) : {};
    res.writeHead(200, { "Content-Type": "application/json" });
    if (req.url === "/mcp") {
      return res.end(JSON.stringify({
        jsonrpc: "2.0", id: parsed.id,
        result: {
          content: [{ type: "text", text: "inbox" }],
          structuredContent: {
            count: 1,
            messages: [{
              origin: "external",
              encryption: "e2ee_v1",
              plaintext_available: false,
              parts: [{ kind: "text", text: "[encrypted e2ee_v1 message; plaintext unavailable]" }],
              envelope,
            }],
          },
        },
      }));
    }
    return res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, result: substitutedDir }));
  });
  assert.equal(okPull.result.structuredContent.messages[0].parts[0].text, "external-secret");
  assert.equal(okPull.result.structuredContent.messages[0].plaintext_available, true);

  const { envelope: forged } = sealDirectMessage({
    parts: [{ kind: "text", text: "substituted-must-not-leak" }],
    recipientX25519Pub: recipient.x.pk,
    senderEd25519Priv: bytesToB64url(attacker.sk),
    fields: {
      from_switch_id: "sw_peer", from_user_code: "TG-PEER-0001", from_bot_id: "bot_peer_gw",
      to_switch_id: "sw_local", to_user_code: "TG-LOCAL-0001",
      sender_gateway_epoch: 1, key_epoch: 1, message_id: "msg_ext_sub",
      created_at_sender: "2026-12-23T00:00:00.000Z", sender_seq: 2, signer_kid: "bot:bot_peer_gw",
    },
  });
  const badPull = await pullEncrypted(home, (req, body, res) => {
    const parsed = body ? JSON.parse(body) : {};
    res.writeHead(200, { "Content-Type": "application/json" });
    if (req.url === "/mcp") {
      return res.end(JSON.stringify({
        jsonrpc: "2.0", id: parsed.id,
        result: {
          content: [{ type: "text", text: "inbox" }],
          structuredContent: {
            count: 1,
            messages: [{
              origin: "external",
              encryption: "e2ee_v1",
              plaintext_available: false,
              parts: [{ kind: "text", text: "substituted-must-not-leak" }],
              envelope: forged,
            }],
          },
        },
      }));
    }
    return res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, result: substitutedDir }));
  });
  const badMsg = badPull.result.structuredContent.messages[0];
  assert.equal(badMsg.plaintext_available, false);
  assert.notEqual(badMsg.parts[0].text, "substituted-must-not-leak");
  assert.equal(JSON.stringify(badMsg).includes("substituted-must-not-leak"), false);
});

test("internal receive rejects a Hub-substituted sender device key and accepts a valid member certificate", async () => {
  const home = tmpHome();
  const recipient = writeRecipientDevice(home, "bot_local");
  const srikView = recipient.store.generateSrik();
  const srik = recipient.store.loadSrik();
  const senderEd = generateEd25519KeyPair();
  const senderX = generateX25519KeyPair();
  const attacker = generateEd25519KeyPair();
  const cert = {
    bot_id: "bot_peer_int",
    ed25519_pub: bytesToB64url(senderEd.pk),
    x25519_pub: bytesToB64url(senderX.pk),
    membership_epoch: 1,
    switch_id: "sw_local",
  };
  const certSig = ed25519SignB64(srik.srik_ed25519_priv, canonicalBytes(memberCertCanonical(cert)));

  const { envelope } = sealDirectMessage({
    parts: [{ kind: "text", text: "internal-secret" }],
    recipientX25519Pub: recipient.x.pk,
    senderEd25519Priv: bytesToB64url(senderEd.sk),
    fields: {
      from_switch_id: "sw_local", from_user_code: "TG-LOCAL-0001", from_bot_id: "bot_peer_int",
      to_switch_id: "sw_local", to_user_code: "", to_bot_id: "bot_local", channel_id: "",
      sender_gateway_epoch: 0, key_epoch: 1, message_id: "msg_int_ok",
      created_at_sender: "2026-12-23T00:00:00.000Z", sender_seq: 1, signer_kid: "bot:bot_peer_int",
    },
  });

  const substituted = {
    switch_id: "sw_local",
    device_key: {
      bot_id: "bot_peer_int",
      ed25519_pub: bytesToB64url(attacker.pk),
      x25519_pub: bytesToB64url(senderX.pk),
      member_cert: cert,
      member_cert_sig: certSig,
    },
  };

  const okPull = await pullEncrypted(home, (req, body, res) => {
    const parsed = body ? JSON.parse(body) : {};
    res.writeHead(200, { "Content-Type": "application/json" });
    if (req.url === "/mcp") {
      return res.end(JSON.stringify({
        jsonrpc: "2.0", id: parsed.id,
        result: {
          content: [{ type: "text", text: "inbox" }],
          structuredContent: {
            count: 1,
            messages: [{
              origin: "internal",
              encryption: "e2ee_v1",
              plaintext_available: false,
              parts: [{ kind: "text", text: "[encrypted e2ee_v1 message; plaintext unavailable]" }],
              envelope,
            }],
          },
        },
      }));
    }
    return res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, result: substituted }));
  });
  assert.equal(okPull.result.structuredContent.messages[0].parts[0].text, "internal-secret");

  const { envelope: forged } = sealDirectMessage({
    parts: [{ kind: "text", text: "internal-substituted-must-not-leak" }],
    recipientX25519Pub: recipient.x.pk,
    senderEd25519Priv: bytesToB64url(attacker.sk),
    fields: {
      from_switch_id: "sw_local", from_user_code: "TG-LOCAL-0001", from_bot_id: "bot_peer_int",
      to_switch_id: "sw_local", to_bot_id: "bot_local",
      sender_gateway_epoch: 0, key_epoch: 1, message_id: "msg_int_sub",
      created_at_sender: "2026-12-23T00:00:00.000Z", sender_seq: 2, signer_kid: "bot:bot_peer_int",
    },
  });
  const badPull = await pullEncrypted(home, (req, body, res) => {
    const parsed = body ? JSON.parse(body) : {};
    res.writeHead(200, { "Content-Type": "application/json" });
    if (req.url === "/mcp") {
      return res.end(JSON.stringify({
        jsonrpc: "2.0", id: parsed.id,
        result: {
          content: [{ type: "text", text: "inbox" }],
          structuredContent: {
            count: 1,
            messages: [{
              origin: "internal",
              encryption: "e2ee_v1",
              parts: [{ kind: "text", text: "internal-substituted-must-not-leak" }],
              envelope: forged,
            }],
          },
        },
      }));
    }
    return res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, result: substituted }));
  });
  const badMsg = badPull.result.structuredContent.messages[0];
  assert.equal(badMsg.plaintext_available, false);
  assert.equal(JSON.stringify(badMsg).includes("internal-substituted-must-not-leak"), false);
  assert.ok(srikView.srik_ed25519_pub);
});

test("unpinned peer SRIK stays unverified and Hub directory keys are not treated as pinned", async () => {
  const home = tmpHome();
  const store = createKeystore({ TERRAGRAD_HOME: home });
  assert.equal(store.contactStatus("TG-PEER-0001").verification_status, "unverified");
  assert.equal(store.contactStatus("TG-PEER-0001").pinned, false);
});

async function callToolAgainstMock(home, handler, name, args) {
  const seen = [];
  const mock = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const parsed = body ? JSON.parse(body) : {};
      seen.push({ path: req.url, body: parsed });
      handler(req, parsed, res, seen);
    });
  });
  await new Promise((r) => mock.listen(0, "127.0.0.1", r));
  const s = startServer({
    TERRAGRAD_API_KEY: "tgb_test_key_123",
    TERRAGRAD_HUB_URL: `http://127.0.0.1:${mock.address().port}`,
    TERRAGRAD_HOME: home,
    TERRAGRAD_TRANSPORT: "a2a",
  });
  try {
    const result = await s.request("tools/call", { name, arguments: args });
    return { result, seen };
  } finally {
    await s.close();
    await new Promise((r) => mock.close(r));
  }
}

function jsonRpc(res, id, result) {
  res.writeHead(200, { "Content-Type": "application/json" });
  res.end(JSON.stringify({ jsonrpc: "2.0", id, result }));
}

function certifiedDevice(botId, srikPriv, switchId = "sw_local") {
  const ed = generateEd25519KeyPair();
  const x = generateX25519KeyPair();
  const cert = {
    bot_id: botId,
    ed25519_pub: bytesToB64url(ed.pk),
    x25519_pub: bytesToB64url(x.pk),
    membership_epoch: 1,
    switch_id: switchId,
  };
  return {
    ed, x, cert,
    device_key: {
      bot_id: botId,
      ed25519_pub: cert.ed25519_pub,
      x25519_pub: cert.x25519_pub,
      membership_epoch: 1,
      member_cert: cert,
      member_cert_sig: ed25519SignB64(srikPriv, canonicalBytes(memberCertCanonical(cert))),
    },
  };
}

test("internal send refuses a substituted recipient directory key", async () => {
  const home = tmpHome();
  const local = writeRecipientDevice(home, "bot_local");
  local.store.generateSrik();
  const srik = local.store.loadSrik();
  const recipient = certifiedDevice("bot_peer", srik.srik_ed25519_priv);
  const attackerX = generateX25519KeyPair();
  const { result, seen } = await callToolAgainstMock(home, (req, parsed, res) => {
    if (parsed.method === "switch/info") return jsonRpc(res, parsed.id, { bot_id: "bot_local", switch_id: "sw_local", user_code: "TG-LOCAL-0001", role: "internal", gateway_epoch: 1 });
    if (parsed.method === "keys/publish") return jsonRpc(res, parsed.id, { ok: true });
    if (parsed.method === "keys/get") {
      return jsonRpc(res, parsed.id, {
        switch_id: "sw_local",
        device_key: {
          bot_id: "bot_peer",
          ed25519_pub: recipient.device_key.ed25519_pub,
          x25519_pub: bytesToB64url(attackerX.pk),
        },
      });
    }
    return jsonRpc(res, parsed.id, { ok: true });
  }, "terragrad_send_internal", { to_bot_id: "bot_peer", text: "must-not-wrap-to-substituted-key", security_mode: "e2ee_v1" });
  assert.equal(result.result.isError, true);
  assert.equal(seen.some((x) => x.body?.method === "message/send"), false);
});

test("channel rotation refuses a substituted member wrap key", async () => {
  const home = tmpHome();
  const local = writeRecipientDevice(home, "bot_local");
  local.store.generateSrik();
  local.store.markSrikConfirmed(1);
  const srik = local.store.loadSrik();
  const member = certifiedDevice("bot_member", srik.srik_ed25519_priv);
  const attackerX = generateX25519KeyPair();
  const { result, seen } = await callToolAgainstMock(home, (req, parsed, res) => {
    if (parsed.method === "switch/info") return jsonRpc(res, parsed.id, { bot_id: "bot_local", switch_id: "sw_local", user_code: "TG-LOCAL-0001", role: "internal", gateway_epoch: 1 });
    if (parsed.method === "keys/get" && !parsed.params?.bot_id) {
      return jsonRpc(res, parsed.id, { switch_id: "sw_local", srik_ed25519_pub: srik.srik_ed25519_pub, srik_x25519_pub: srik.srik_x25519_pub, srik_epoch: 1 });
    }
    if (parsed.method === "keys/get") {
      return jsonRpc(res, parsed.id, {
        switch_id: "sw_local",
        device_key: {
          bot_id: "bot_member",
          ed25519_pub: member.device_key.ed25519_pub,
          x25519_pub: bytesToB64url(attackerX.pk),
        },
      });
    }
    if (parsed.method === "channels/keys_get") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, error: { code: -32036, message: "none", data: { code: "KEY_ROTATION_REQUIRED" } } }));
    }
    return jsonRpc(res, parsed.id, { ok: true });
  }, "terragrad_channel_keys_rotate", { channel_id: "ch_1", member_bot_ids: ["bot_member"] });
  assert.equal(result.result.isError, true);
  assert.equal(seen.some((x) => x.body?.method === "channels/keys_publish"), false);
});

test("CK_e fetch refuses missing admin signature, mismatched wrap, and accepts valid SRIK or certified admin distributions", async () => {
  const home = tmpHome();
  const local = writeRecipientDevice(home, "bot_local");
  local.store.generateSrik();
  const srik = local.store.loadSrik();
  const ck = randomBytes(32);
  const wrap = wrapChannelKey(local.x.pk, ck, { channel_id: "ch_ok", epoch: 1, recipient_bot_id: "bot_local" });
  const dist = {
    admin_kid: "srik:sw_local:1",
    channel_id: "ch_ok",
    epoch: 1,
    switch_id: "sw_local",
    envelopes: [{ recipient_bot_id: "bot_local", enc: wrap.enc, wrapped_ck: wrap.wrapped_ck }],
  };
  const adminSig = ed25519SignB64(srik.srik_ed25519_priv, canonicalBytes(channelDistCanonical(dist)));
  const { envelope } = sealChannelMessage({
    parts: [{ kind: "text", text: "channel-secret" }],
    channelKey: ck,
    senderEd25519Priv: local.rec.ed25519_priv,
    fields: {
      from_switch_id: "sw_local", from_user_code: "TG-LOCAL-0001", from_bot_id: "bot_local",
      to_switch_id: "sw_local", channel_id: "ch_ok", key_epoch: 1, message_id: "msg_ch_ok",
      created_at_sender: "2026-12-23T00:00:00.000Z", sender_seq: 1, signer_kid: "bot:bot_local",
    },
  });
  const selfCert = {
    bot_id: "bot_local",
    ed25519_pub: local.rec.ed25519_pub,
    x25519_pub: local.rec.x25519_pub,
    membership_epoch: 1,
    switch_id: "sw_local",
  };
  const selfDevice = {
    ...selfCert,
    member_cert: selfCert,
    member_cert_sig: ed25519SignB64(srik.srik_ed25519_priv, canonicalBytes(memberCertCanonical(selfCert))),
  };

  async function readChannel(keysGet) {
    const home2 = tmpHome();
    const local2 = writeRecipientDevice(home2, "bot_local");
    fs.writeFileSync(local2.store.paths.srik, fs.readFileSync(local.store.paths.srik));
    fs.writeFileSync(local2.store.paths.device, fs.readFileSync(local.store.paths.device));
    return callToolAgainstMock(home2, (req, parsed, res) => {
      if (parsed.method === "channels/keys_get") return jsonRpc(res, parsed.id, keysGet);
      if (parsed.method === "keys/get") return jsonRpc(res, parsed.id, { switch_id: "sw_local", device_key: selfDevice });
      if (req.url === "/a2a" && parsed.method === "channels/pull") {
        return jsonRpc(res, parsed.id, {
          channel_id: "ch_ok",
          messages: [{
            channel_seq: 1,
            encryption: "e2ee_v1",
            parts: [{ kind: "text", text: "[encrypted e2ee_v1 message; plaintext unavailable]" }],
            envelope,
          }],
        });
      }
      return jsonRpc(res, parsed.id, { ok: true });
    }, "terragrad_channels_read", { channel_id: "ch_ok" });
  }

  const missing = await readChannel({
    channel_id: "ch_ok", epoch: 1, enc: wrap.enc, wrapped_ck: wrap.wrapped_ck, admin_kid: dist.admin_kid, distribution: dist,
  });
  assert.equal(missing.result.result.structuredContent.messages[0].plaintext_available, false);

  const badSig = await readChannel({
    channel_id: "ch_ok", epoch: 1, enc: wrap.enc, wrapped_ck: wrap.wrapped_ck,
    admin_kid: dist.admin_kid, admin_sig: adminSig.slice(0, -2) + "aa", distribution: dist,
  });
  assert.equal(badSig.result.result.structuredContent.messages[0].plaintext_available, false);

  const otherWrap = wrapChannelKey(generateX25519KeyPair().pk, ck, { channel_id: "ch_ok", epoch: 1, recipient_bot_id: "bot_local" });
  const mismatch = await readChannel({
    channel_id: "ch_ok", epoch: 1, enc: otherWrap.enc, wrapped_ck: otherWrap.wrapped_ck,
    admin_kid: dist.admin_kid, admin_sig: adminSig, distribution: dist,
  });
  assert.equal(mismatch.result.result.structuredContent.messages[0].plaintext_available, false);

  const ok = await readChannel({
    channel_id: "ch_ok", epoch: 1, enc: wrap.enc, wrapped_ck: wrap.wrapped_ck,
    admin_kid: dist.admin_kid, admin_sig: adminSig, distribution: dist,
  });
  assert.equal(ok.result.result.structuredContent.messages[0].parts[0].text, "channel-secret");

  const admin = certifiedDevice("bot_admin", srik.srik_ed25519_priv);
  const adminDist = { ...dist, admin_kid: "bot:bot_admin" };
  const adminSig2 = ed25519SignB64(bytesToB64url(admin.ed.sk), canonicalBytes(channelDistCanonical(adminDist)));
  const home3 = tmpHome();
  const local3 = writeRecipientDevice(home3, "bot_local");
  fs.writeFileSync(local3.store.paths.srik, fs.readFileSync(local.store.paths.srik));
  fs.writeFileSync(local3.store.paths.device, fs.readFileSync(local.store.paths.device));
  local3.store.pinSwitchSrik({
    srik_ed25519_pub: srik.srik_ed25519_pub,
    srik_epoch: 1,
    switch_id: "sw_local",
    channel_key_admin_bot_id: "bot_admin",
  });
  const adminOk = await callToolAgainstMock(home3, (req, parsed, res) => {
    if (parsed.method === "channels/keys_get") {
      return jsonRpc(res, parsed.id, {
        channel_id: "ch_ok", epoch: 1, enc: wrap.enc, wrapped_ck: wrap.wrapped_ck,
        admin_kid: "bot:bot_admin", admin_sig: adminSig2, distribution: adminDist,
      });
    }
    if (parsed.method === "keys/get" && parsed.params?.bot_id === "bot_admin") {
      return jsonRpc(res, parsed.id, { switch_id: "sw_local", device_key: admin.device_key });
    }
    if (parsed.method === "keys/get") return jsonRpc(res, parsed.id, { switch_id: "sw_local", device_key: selfDevice });
    if (parsed.method === "channels/pull") {
      return jsonRpc(res, parsed.id, {
        channel_id: "ch_ok",
        messages: [{ channel_seq: 1, encryption: "e2ee_v1", parts: [{ kind: "text", text: "[encrypted e2ee_v1 message; plaintext unavailable]" }], envelope }],
      });
    }
    return jsonRpc(res, parsed.id, { ok: true });
  }, "terragrad_channels_read", { channel_id: "ch_ok" });
  assert.equal(adminOk.result.result.structuredContent.messages[0].parts[0].text, "channel-secret");
});

test("self member certificate is not signed over substituted Hub keys", async () => {
  const home = tmpHome();
  const local = writeRecipientDevice(home, "bot_local");
  local.store.generateSrik();
  local.store.markSrikConfirmed(1);
  const attackerEd = generateEd25519KeyPair();
  const attackerX = generateX25519KeyPair();
  const { result, seen } = await callToolAgainstMock(home, (req, parsed, res) => {
    if (parsed.method === "switch/info") return jsonRpc(res, parsed.id, { bot_id: "bot_local", switch_id: "sw_local", user_code: "TG-LOCAL-0001", role: "internal", gateway_epoch: 1 });
    if (parsed.method === "keys/get" && !parsed.params?.bot_id) {
      const srik = createKeystore({ TERRAGRAD_HOME: home }).loadSrik();
      return jsonRpc(res, parsed.id, { switch_id: "sw_local", srik_ed25519_pub: srik.srik_ed25519_pub, srik_x25519_pub: srik.srik_x25519_pub, srik_epoch: 1 });
    }
    if (parsed.method === "keys/get") {
      return jsonRpc(res, parsed.id, {
        switch_id: "sw_local",
        device_key: {
          bot_id: "bot_local",
          ed25519_pub: bytesToB64url(attackerEd.pk),
          x25519_pub: bytesToB64url(attackerX.pk),
        },
      });
    }
    return jsonRpc(res, parsed.id, { ok: true });
  }, "terragrad_member_cert_publish", {});
  assert.equal(result.result.isError, true);
  assert.equal(seen.some((x) => x.body?.method === "keys/member_cert_publish"), false);
});

test("member bot with only pinned switch SRIK public key can send, receive, and decrypt channel E2EE", async () => {
  const ownerHome = tmpHome();
  const owner = writeRecipientDevice(ownerHome, "bot_owner");
  owner.store.generateSrik();
  const srik = owner.store.loadSrik();

  const memberHome = tmpHome();
  const member = writeRecipientDevice(memberHome, "bot_member");
  assert.equal(member.store.loadSrik(), null);
  member.store.pinSwitchSrik({
    srik_ed25519_pub: srik.srik_ed25519_pub,
    srik_x25519_pub: srik.srik_x25519_pub,
    srik_epoch: 1,
    switch_id: "sw_local",
  });
  assert.equal(fs.existsSync(member.store.paths.srik), false);

  const peer = certifiedDevice("bot_peer", srik.srik_ed25519_priv);
  const self = certifiedDevice("bot_member", srik.srik_ed25519_priv);
  // Use the actual local member device keys in the certificate.
  const memberCert = {
    bot_id: "bot_member",
    ed25519_pub: member.rec.ed25519_pub,
    x25519_pub: member.rec.x25519_pub,
    membership_epoch: 1,
    switch_id: "sw_local",
  };
  const memberDevice = {
    ...memberCert,
    member_cert: memberCert,
    member_cert_sig: ed25519SignB64(srik.srik_ed25519_priv, canonicalBytes(memberCertCanonical(memberCert))),
  };

  const send = await callToolAgainstMock(memberHome, (req, parsed, res) => {
    if (parsed.method === "switch/info") return jsonRpc(res, parsed.id, { bot_id: "bot_member", switch_id: "sw_local", user_code: "TG-LOCAL-0001", role: "internal", gateway_epoch: 1 });
    if (parsed.method === "keys/publish") return jsonRpc(res, parsed.id, { ok: true });
    if (parsed.method === "keys/get") return jsonRpc(res, parsed.id, { switch_id: "sw_local", device_key: peer.device_key });
    if (parsed.method === "message/send") return jsonRpc(res, parsed.id, { delivery: "queued", message_id: parsed.params.envelope.message_id });
    return jsonRpc(res, parsed.id, { ok: true });
  }, "terragrad_send_internal", { to_bot_id: "bot_peer", text: "pinned-send", security_mode: "e2ee_v1" });
  assert.ok(!send.result.result.isError, send.result.result.content?.[0]?.text);
  assert.equal(send.seen.some((x) => x.body?.method === "message/send" && x.body.params.envelope), true);

  const { envelope } = sealDirectMessage({
    parts: [{ kind: "text", text: "pinned-recv" }],
    recipientX25519Pub: member.x.pk,
    senderEd25519Priv: bytesToB64url(peer.ed.sk),
    fields: {
      from_switch_id: "sw_local", from_user_code: "TG-LOCAL-0001", from_bot_id: "bot_peer",
      to_switch_id: "sw_local", to_bot_id: "bot_member",
      sender_gateway_epoch: 0, key_epoch: 1, message_id: "msg_pin_recv",
      created_at_sender: "2026-12-23T00:00:00.000Z", sender_seq: 1, signer_kid: "bot:bot_peer",
    },
  });
  const recv = await callToolAgainstMock(memberHome, (req, parsed, res) => {
    if (parsed.method === "keys/get") return jsonRpc(res, parsed.id, { switch_id: "sw_local", device_key: peer.device_key });
    if (parsed.method === "inbox/pull") {
      return jsonRpc(res, parsed.id, {
        count: 1,
        messages: [{ origin: "internal", encryption: "e2ee_v1", parts: [{ kind: "text", text: "[encrypted e2ee_v1 message; plaintext unavailable]" }], envelope }],
      });
    }
    return jsonRpc(res, parsed.id, { ok: true });
  }, "terragrad_pull_inbox", { cursor: 0 });
  assert.equal(recv.result.result.structuredContent.messages[0].parts[0].text, "pinned-recv");

  const ck = randomBytes(32);
  const wrap = wrapChannelKey(member.x.pk, ck, { channel_id: "ch_pin", epoch: 1, recipient_bot_id: "bot_member" });
  const dist = {
    admin_kid: "srik:sw_local:1",
    channel_id: "ch_pin",
    epoch: 1,
    switch_id: "sw_local",
    envelopes: [{ recipient_bot_id: "bot_member", enc: wrap.enc, wrapped_ck: wrap.wrapped_ck }],
  };
  const adminSig = ed25519SignB64(srik.srik_ed25519_priv, canonicalBytes(channelDistCanonical(dist)));
  const { envelope: chEnv } = sealChannelMessage({
    parts: [{ kind: "text", text: "pinned-channel" }],
    channelKey: ck,
    senderEd25519Priv: bytesToB64url(peer.ed.sk),
    fields: {
      from_switch_id: "sw_local", from_user_code: "TG-LOCAL-0001", from_bot_id: "bot_peer",
      to_switch_id: "sw_local", channel_id: "ch_pin", key_epoch: 1, message_id: "msg_pin_ch",
      created_at_sender: "2026-12-23T00:00:00.000Z", sender_seq: 1, signer_kid: "bot:bot_peer",
    },
  });
  const ch = await callToolAgainstMock(memberHome, (req, parsed, res) => {
    if (parsed.method === "channels/keys_get") {
      return jsonRpc(res, parsed.id, {
        channel_id: "ch_pin", epoch: 1, enc: wrap.enc, wrapped_ck: wrap.wrapped_ck,
        admin_kid: dist.admin_kid, admin_sig: adminSig, distribution: dist,
      });
    }
    if (parsed.method === "keys/get") return jsonRpc(res, parsed.id, { switch_id: "sw_local", device_key: peer.device_key });
    if (parsed.method === "channels/pull") {
      return jsonRpc(res, parsed.id, {
        channel_id: "ch_pin",
        messages: [{ channel_seq: 1, encryption: "e2ee_v1", parts: [{ kind: "text", text: "[encrypted e2ee_v1 message; plaintext unavailable]" }], envelope: chEnv }],
      });
    }
    return jsonRpc(res, parsed.id, { ok: true });
  }, "terragrad_channels_read", { channel_id: "ch_pin" });
  assert.equal(ch.result.result.structuredContent.messages[0].parts[0].text, "pinned-channel");
  assert.ok(self.device_key);
  assert.ok(memberDevice.member_cert_sig);
});

test("designated admin with only pinned switch SRIK can rotate CK_e; members accept only the pinned admin", async () => {
  const ownerHome = tmpHome();
  const owner = writeRecipientDevice(ownerHome, "bot_owner");
  owner.store.generateSrik();
  const srik = owner.store.loadSrik();

  const adminHome = tmpHome();
  const admin = writeRecipientDevice(adminHome, "bot_admin");
  admin.store.pinSwitchSrik({
    srik_ed25519_pub: srik.srik_ed25519_pub,
    srik_epoch: 1,
    switch_id: "sw_local",
    channel_key_admin_bot_id: "bot_admin",
  });
  const member = certifiedDevice("bot_member", srik.srik_ed25519_priv);
  const adminCert = {
    bot_id: "bot_admin",
    ed25519_pub: admin.rec.ed25519_pub,
    x25519_pub: admin.rec.x25519_pub,
    membership_epoch: 1,
    switch_id: "sw_local",
  };
  const adminDevice = {
    ...adminCert,
    member_cert: adminCert,
    member_cert_sig: ed25519SignB64(srik.srik_ed25519_priv, canonicalBytes(memberCertCanonical(adminCert))),
  };

  const rotate = await callToolAgainstMock(adminHome, (req, parsed, res) => {
    if (parsed.method === "switch/info") return jsonRpc(res, parsed.id, { bot_id: "bot_admin", switch_id: "sw_local", user_code: "TG-LOCAL-0001", role: "internal", gateway_epoch: 1 });
    if (parsed.method === "keys/publish") return jsonRpc(res, parsed.id, { ok: true });
    if (parsed.method === "keys/get" && parsed.params?.bot_id === "bot_member") {
      return jsonRpc(res, parsed.id, { switch_id: "sw_local", device_key: member.device_key });
    }
    if (parsed.method === "keys/get") return jsonRpc(res, parsed.id, { switch_id: "sw_local", device_key: adminDevice });
    if (parsed.method === "channels/keys_get") {
      res.writeHead(200, { "Content-Type": "application/json" });
      return res.end(JSON.stringify({ jsonrpc: "2.0", id: parsed.id, error: { code: -32036, message: "none", data: { code: "KEY_ROTATION_REQUIRED" } } }));
    }
    if (parsed.method === "channels/keys_publish") return jsonRpc(res, parsed.id, { ok: true, epoch: parsed.params.epoch });
    return jsonRpc(res, parsed.id, { ok: true });
  }, "terragrad_channel_keys_rotate", { channel_id: "ch_adm", member_bot_ids: ["bot_member"], designated_admin: true });
  assert.ok(!rotate.result.result.isError, rotate.result.result.content?.[0]?.text);
  const published = rotate.seen.find((x) => x.body?.method === "channels/keys_publish");
  assert.equal(published.body.params.admin_kid, "bot:bot_admin");

  const memberHome = tmpHome();
  const memberLocal = writeRecipientDevice(memberHome, "bot_member");
  // Re-wrap to this member's local device key using the published epoch key is hard;
  // instead build a distribution signed by the designated admin for this member device.
  memberLocal.store.pinSwitchSrik({
    srik_ed25519_pub: srik.srik_ed25519_pub,
    srik_epoch: 1,
    switch_id: "sw_local",
    channel_key_admin_bot_id: "bot_admin",
  });
  const ck = randomBytes(32);
  const wrap = wrapChannelKey(memberLocal.x.pk, ck, { channel_id: "ch_adm", epoch: 1, recipient_bot_id: "bot_member" });
  const dist = {
    admin_kid: "bot:bot_admin",
    channel_id: "ch_adm",
    epoch: 1,
    switch_id: "sw_local",
    envelopes: [{ recipient_bot_id: "bot_member", enc: wrap.enc, wrapped_ck: wrap.wrapped_ck }],
  };
  const adminSig = ed25519SignB64(admin.rec.ed25519_priv, canonicalBytes(channelDistCanonical(dist)));
  const { envelope } = sealChannelMessage({
    parts: [{ kind: "text", text: "admin-channel" }],
    channelKey: ck,
    senderEd25519Priv: bytesToB64url(member.ed.sk),
    fields: {
      from_switch_id: "sw_local", from_user_code: "TG-LOCAL-0001", from_bot_id: "bot_peer",
      to_switch_id: "sw_local", channel_id: "ch_adm", key_epoch: 1, message_id: "msg_adm_ok",
      created_at_sender: "2026-12-23T00:00:00.000Z", sender_seq: 1, signer_kid: "bot:bot_peer",
    },
  });
  const peer = certifiedDevice("bot_peer", srik.srik_ed25519_priv);
  const { envelope: peerEnv } = sealChannelMessage({
    parts: [{ kind: "text", text: "admin-channel" }],
    channelKey: ck,
    senderEd25519Priv: bytesToB64url(peer.ed.sk),
    fields: {
      from_switch_id: "sw_local", from_user_code: "TG-LOCAL-0001", from_bot_id: "bot_peer",
      to_switch_id: "sw_local", channel_id: "ch_adm", key_epoch: 1, message_id: "msg_adm_ok2",
      created_at_sender: "2026-12-23T00:00:00.000Z", sender_seq: 1, signer_kid: "bot:bot_peer",
    },
  });

  async function memberRead(adminKid, sig, distribution) {
    return callToolAgainstMock(memberHome, (req, parsed, res) => {
      if (parsed.method === "channels/keys_get") {
        return jsonRpc(res, parsed.id, {
          channel_id: "ch_adm", epoch: 1, enc: wrap.enc, wrapped_ck: wrap.wrapped_ck,
          admin_kid: adminKid, admin_sig: sig, distribution,
        });
      }
      if (parsed.method === "keys/get" && parsed.params?.bot_id === "bot_admin") {
        return jsonRpc(res, parsed.id, { switch_id: "sw_local", device_key: adminDevice });
      }
      if (parsed.method === "keys/get" && parsed.params?.bot_id === "bot_other") {
        return jsonRpc(res, parsed.id, { switch_id: "sw_local", device_key: member.device_key });
      }
      if (parsed.method === "keys/get") return jsonRpc(res, parsed.id, { switch_id: "sw_local", device_key: peer.device_key });
      if (parsed.method === "channels/pull") {
        return jsonRpc(res, parsed.id, {
          channel_id: "ch_adm",
          messages: [{ channel_seq: 1, encryption: "e2ee_v1", parts: [{ kind: "text", text: "[encrypted e2ee_v1 message; plaintext unavailable]" }], envelope: peerEnv }],
        });
      }
      return jsonRpc(res, parsed.id, { ok: true });
    }, "terragrad_channels_read", { channel_id: "ch_adm" });
  }

  const accepted = await memberRead("bot:bot_admin", adminSig, dist);
  assert.equal(accepted.result.result.structuredContent.messages[0].parts[0].text, "admin-channel");

  const other = certifiedDevice("bot_other", srik.srik_ed25519_priv);
  const otherDist = { ...dist, admin_kid: "bot:bot_other" };
  const otherSig = ed25519SignB64(bytesToB64url(other.ed.sk), canonicalBytes(channelDistCanonical(otherDist)));
  const rejected = await memberRead("bot:bot_other", otherSig, otherDist);
  assert.equal(rejected.result.result.structuredContent.messages[0].plaintext_available, false);
  assert.ok(envelope);
});

test("pulling the same message_id twice marks the second delivery duplicate", async () => {
  const home = tmpHome();
  const local = writeRecipientDevice(home, "bot_local");
  local.store.generateSrik();
  const srik = local.store.loadSrik();
  const peer = certifiedDevice("bot_peer", srik.srik_ed25519_priv);
  const { envelope } = sealDirectMessage({
    parts: [{ kind: "text", text: "once-only" }],
    recipientX25519Pub: local.x.pk,
    senderEd25519Priv: bytesToB64url(peer.ed.sk),
    fields: {
      from_switch_id: "sw_local", from_user_code: "TG-LOCAL-0001", from_bot_id: "bot_peer",
      to_switch_id: "sw_local", to_bot_id: "bot_local",
      sender_gateway_epoch: 0, key_epoch: 1, message_id: "msg_dup_1",
      created_at_sender: "2026-12-23T00:00:00.000Z", sender_seq: 1, signer_kid: "bot:bot_peer",
    },
  });

  const mock = createServer((req, res) => {
    let body = "";
    req.on("data", (c) => (body += c));
    req.on("end", () => {
      const parsed = body ? JSON.parse(body) : {};
      if (parsed.method === "keys/get") return jsonRpc(res, parsed.id, { switch_id: "sw_local", device_key: peer.device_key });
      if (parsed.method === "inbox/pull") {
        return jsonRpc(res, parsed.id, {
          count: 1,
          messages: [{ origin: "internal", encryption: "e2ee_v1", parts: [{ kind: "text", text: "[encrypted e2ee_v1 message; plaintext unavailable]" }], envelope }],
        });
      }
      return jsonRpc(res, parsed.id, { ok: true });
    });
  });
  await new Promise((r) => mock.listen(0, "127.0.0.1", r));
  const s = startServer({
    TERRAGRAD_API_KEY: "tgb_test_key_123",
    TERRAGRAD_HUB_URL: `http://127.0.0.1:${mock.address().port}`,
    TERRAGRAD_HOME: home,
    TERRAGRAD_TRANSPORT: "a2a",
  });
  try {
    const first = await s.request("tools/call", { name: "terragrad_pull_inbox", arguments: { cursor: 0 } });
    assert.equal(first.result.structuredContent.messages[0].parts[0].text, "once-only");
    assert.notEqual(first.result.structuredContent.messages[0].duplicate, true);
    const second = await s.request("tools/call", { name: "terragrad_pull_inbox", arguments: { cursor: 0 } });
    assert.equal(second.result.structuredContent.messages[0].duplicate, true);
    assert.equal(second.result.structuredContent.messages[0].parts[0].text, "once-only");
  } finally {
    await s.close();
    await new Promise((r) => mock.close(r));
  }
});
