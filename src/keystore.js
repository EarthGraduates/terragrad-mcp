// Local keystore under ~/.terragrad (or TERRAGRAD_HOME). Private keys never leave this directory.
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { bytesToB64url, b64urlToBytes, sha256Hex, randomBytes } from "./encoding.js";
import { generateEd25519KeyPair, scryptKey, aes256gcmSeal, aes256gcmOpen } from "./device-crypto.js";
import { generateX25519KeyPair } from "./hpke.js";
import { E2eeError } from "./errors.js";

const FILE_MODE = 0o600;
const DIR_MODE = 0o700;

export function expandHomePrefix(raw, homedir = os.homedir()) {
  const s = String(raw || "");
  if (s === "~") return homedir;
  if (s.startsWith("~/") || s.startsWith("~\\")) return path.join(homedir, s.slice(2));
  return s;
}

export function resolveHome(env = process.env) {
  const raw = (env.TERRAGRAD_HOME || "").trim();
  if (raw) return path.resolve(expandHomePrefix(raw));
  return path.join(os.homedir(), ".terragrad");
}

function ensureDir(dir) {
  fs.mkdirSync(dir, { recursive: true, mode: DIR_MODE });
  try { fs.chmodSync(dir, DIR_MODE); } catch { /* best effort on platforms that ignore mode */ }
}

export function atomicWrite(file, data, mode = FILE_MODE) {
  const dir = path.dirname(file);
  ensureDir(dir);
  const tmp = path.join(dir, "." + path.basename(file) + "." + process.pid + "." + crypto.randomBytes(8).toString("hex") + ".tmp");
  const fd = fs.openSync(tmp, "w", mode);
  try {
    fs.writeFileSync(fd, data);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
  fs.chmodSync(tmp, mode);
  fs.renameSync(tmp, file);
  fs.chmodSync(file, mode);
}

function readJson(file, fallback) {
  try {
    return JSON.parse(fs.readFileSync(file, "utf8"));
  } catch (e) {
    if (e && e.code === "ENOENT") return fallback;
    throw e;
  }
}

function writeJson(file, obj) {
  atomicWrite(file, JSON.stringify(obj, null, 2) + "\n", FILE_MODE);
}

function keyPaths(home) {
  return {
    home,
    keysDir: path.join(home, "keys"),
    srik: path.join(home, "keys", "srik.json"),
    device: path.join(home, "keys", "device.json"),
    channels: path.join(home, "keys", "channels.json"),
    policy: path.join(home, "policy.json"),
    senderChain: path.join(home, "sender-chain.json"),
    seen: path.join(home, "seen-message-ids.json"),
    backups: path.join(home, "backups"),
  };
}

export function createKeystore(env = process.env) {
  const home = resolveHome(env);
  const p = keyPaths(home);

  function ensureLayout() {
    ensureDir(home);
    ensureDir(p.keysDir);
    ensureDir(p.backups);
  }

  function loadSrik() {
    return readJson(p.srik, null);
  }

  function saveSrik(rec) {
    ensureLayout();
    writeJson(p.srik, rec);
  }

  function generateSrik() {
    const ed = generateEd25519KeyPair();
    const x = generateX25519KeyPair();
    const rec = {
      srik_epoch: 1,
      srik_ed25519_pub: bytesToB64url(ed.pk),
      srik_x25519_pub: bytesToB64url(x.pk),
      srik_ed25519_priv: bytesToB64url(ed.sk),
      srik_x25519_priv: bytesToB64url(x.sk),
      publication: { status: "local_only" },
      previous: [],
      created_at: new Date().toISOString(),
    };
    saveSrik(rec);
    return publicSrikView(rec);
  }

  function rotateSrikLocal() {
    const cur = loadSrik();
    if (!cur) throw new E2eeError("E2EE_SIGNATURE_INVALID", "SRIK is not generated locally");
    const ed = generateEd25519KeyPair();
    const x = generateX25519KeyPair();
    const next = {
      srik_epoch: Number(cur.srik_epoch || 1) + 1,
      srik_ed25519_pub: bytesToB64url(ed.pk),
      srik_x25519_pub: bytesToB64url(x.pk),
      srik_ed25519_priv: bytesToB64url(ed.sk),
      srik_x25519_priv: bytesToB64url(x.sk),
      publication: { status: "local_only" },
      previous: [
        {
          srik_epoch: cur.srik_epoch,
          srik_ed25519_pub: cur.srik_ed25519_pub,
          srik_x25519_pub: cur.srik_x25519_pub,
          srik_ed25519_priv: cur.srik_ed25519_priv,
          srik_x25519_priv: cur.srik_x25519_priv,
        },
        ...(cur.previous || []),
      ],
      created_at: new Date().toISOString(),
    };
    saveSrik(next);
    return { current: publicSrikView(next), previous_epoch: cur.srik_epoch };
  }

  function publicSrikView(rec) {
    if (!rec) return null;
    return {
      srik_epoch: rec.srik_epoch,
      srik_ed25519_pub: rec.srik_ed25519_pub,
      srik_x25519_pub: rec.srik_x25519_pub,
      publication: rec.publication || { status: "local_only" },
      fingerprint: sha256Hex(Buffer.concat([
        b64urlToBytes(rec.srik_ed25519_pub),
        b64urlToBytes(rec.srik_x25519_pub),
      ])),
    };
  }

  function markSrikPending(pending) {
    const rec = loadSrik();
    if (!rec) throw new E2eeError("E2EE_SIGNATURE_INVALID", "SRIK is not generated locally");
    rec.publication = {
      status: "pending_owner_confirm",
      kind: pending.kind,
      request_id: pending.request_id,
      short_code: pending.short_code,
      submitted_at: new Date().toISOString(),
    };
    saveSrik(rec);
    return publicSrikView(rec);
  }

  function markSrikConfirmed(hubEpoch) {
    const rec = loadSrik();
    if (!rec) throw new E2eeError("E2EE_SIGNATURE_INVALID", "SRIK is not generated locally");
    rec.publication = {
      status: "confirmed",
      confirmed_at: new Date().toISOString(),
      hub_srik_epoch: hubEpoch ?? rec.srik_epoch,
    };
    saveSrik(rec);
    return publicSrikView(rec);
  }

  function loadDevice() {
    return readJson(p.device, null);
  }

  function ensureDevice(botId) {
    let rec = loadDevice();
    if (rec && rec.bot_id === botId) return rec;
    const ed = generateEd25519KeyPair();
    const x = generateX25519KeyPair();
    rec = {
      bot_id: botId || "",
      kid: botId ? "bot:" + botId : "",
      ed25519_pub: bytesToB64url(ed.pk),
      x25519_pub: bytesToB64url(x.pk),
      ed25519_priv: bytesToB64url(ed.sk),
      x25519_priv: bytesToB64url(x.sk),
      created_at: new Date().toISOString(),
    };
    ensureLayout();
    writeJson(p.device, rec);
    return rec;
  }

  function loadPolicy() {
    return readJson(p.policy, {
      require_e2ee: false,
      pinned_peers: {},
      contacts: {},
      seen_e2ee_peers: {},
      last_gateway_epoch: {},
    });
  }

  function savePolicy(policy) {
    ensureLayout();
    writeJson(p.policy, policy);
  }

  function setRequireE2ee(on) {
    const policy = loadPolicy();
    policy.require_e2ee = Boolean(on);
    savePolicy(policy);
    return policy;
  }

  function pinSwitchSrik(fields) {
    const ed = b64urlToBytes(fields.srik_ed25519_pub);
    if (!ed || ed.length !== 32) {
      throw new E2eeError("E2EE_SIGNATURE_INVALID", "srik_ed25519_pub must be 32-byte base64url");
    }
    if (fields.srik_x25519_pub) {
      const x = b64urlToBytes(fields.srik_x25519_pub);
      if (!x || x.length !== 32) {
        throw new E2eeError("E2EE_SIGNATURE_INVALID", "srik_x25519_pub must be 32-byte base64url");
      }
    }
    const policy = loadPolicy();
    policy.switch_srik_pub = {
      srik_ed25519_pub: fields.srik_ed25519_pub,
      srik_x25519_pub: fields.srik_x25519_pub || "",
      srik_epoch: Number(fields.srik_epoch || 1),
      switch_id: fields.switch_id || "",
      pinned_at: new Date().toISOString(),
    };
    if (fields.channel_key_admin_bot_id) {
      policy.channel_key_admin_bot_id = String(fields.channel_key_admin_bot_id);
    }
    savePolicy(policy);
    return {
      switch_srik_pub: policy.switch_srik_pub,
      channel_key_admin_bot_id: policy.channel_key_admin_bot_id || null,
    };
  }

  function pinPeer(peerKey, pin) {
    const policy = loadPolicy();
    policy.pinned_peers = policy.pinned_peers || {};
    policy.contacts = policy.contacts || {};
    policy.pinned_peers[peerKey] = pin;
    const prev = policy.contacts[peerKey] || {};
    policy.contacts[peerKey] = {
      ...prev,
      verification_status: pin.verification_status || prev.verification_status || "unverified",
      peer_srik_fingerprint: pin.fingerprint,
      pinned_at: pin.pinned_at,
    };
    savePolicy(policy);
    return policy.contacts[peerKey];
  }

  function contactStatus(peerKey) {
    const policy = loadPolicy();
    const c = (policy.contacts || {})[peerKey];
    if (!c) return { verification_status: "unverified", pinned: false };
    const pinned = Boolean((policy.pinned_peers || {})[peerKey]);
    const verified = c.verification_status === "verified" && pinned;
    return {
      verification_status: verified ? "verified" : "unverified",
      pinned,
      peer_srik_fingerprint: c.peer_srik_fingerprint || null,
    };
  }

  function markVerified(peerKey, method) {
    const policy = loadPolicy();
    policy.contacts = policy.contacts || {};
    const c = policy.contacts[peerKey] || {};
    if (!(policy.pinned_peers || {})[peerKey]) {
      throw new E2eeError("PEER_KEY_MISMATCH", "Cannot mark verified before pinning the peer SRIK");
    }
    policy.contacts[peerKey] = {
      ...c,
      verification_status: "verified",
      verified_via: method,
      verified_at: new Date().toISOString(),
    };
    savePolicy(policy);
    return policy.contacts[peerKey];
  }

  function loadSenderChain() {
    return readJson(p.senderChain, { seq: 0, prev_sender_hash: "" });
  }

  function saveSenderChain(chain) {
    ensureLayout();
    writeJson(p.senderChain, chain);
  }

  const SEEN_RETENTION_MS = 24 * 3600 * 1000;

  function migrateSeen(raw) {
    const now = Date.now();
    const records = [];
    const seenIds = new Set();
    if (Array.isArray(raw?.records)) {
      for (const row of raw.records) {
        if (!row || !row.id) continue;
        records.push({ id: String(row.id), seen_at: Number(row.seen_at) || now });
        seenIds.add(String(row.id));
      }
    }
    if (Array.isArray(raw?.ids)) {
      for (const id of raw.ids) {
        const key = String(id);
        if (seenIds.has(key)) continue;
        records.push({ id: key, seen_at: now });
        seenIds.add(key);
      }
    }
    return { records };
  }

  function pruneSeen(data, now = Date.now()) {
    const last = Number(data.last_observed_at || 0);
    if (last && now + 60_000 < last) {
      return data;
    }
    const records = (data.records || []).filter((row) => now - Number(row.seen_at || 0) <= SEEN_RETENTION_MS);
    return { records, last_observed_at: Math.max(now, last) };
  }

  function loadSeen() {
    return migrateSeen(readJson(p.seen, { records: [] }));
  }

  function rememberMessageId(messageId) {
    const now = Date.now();
    const seen = pruneSeen(loadSeen(), now);
    if (seen.records.some((row) => row.id === messageId)) return false;
    seen.records.push({ id: messageId, seen_at: now });
    seen.last_observed_at = now;
    ensureLayout();
    writeJson(p.seen, seen);
    return true;
  }

  function hasMessageId(messageId) {
    const seen = pruneSeen(loadSeen());
    return seen.records.some((row) => row.id === messageId);
  }

  function loadChannels() {
    return readJson(p.channels, { epochs: {} });
  }

  function saveChannels(data) {
    ensureLayout();
    writeJson(p.channels, data);
  }

  function storeChannelKey(channelId, epoch, ckBytes, meta = {}) {
    const data = loadChannels();
    data.epochs[channelId] = data.epochs[channelId] || {};
    data.epochs[channelId][String(epoch)] = {
      ck: bytesToB64url(ckBytes),
      frozen: Boolean(meta.frozen),
      stored_at: new Date().toISOString(),
    };
    if (meta.current !== false) data.current = data.current || {};
    if (meta.current !== false) data.current[channelId] = Number(epoch);
    saveChannels(data);
  }

  function getChannelKey(channelId, epoch) {
    const data = loadChannels();
    const row = data.epochs?.[channelId]?.[String(epoch)];
    if (!row) return null;
    return { ck: b64urlToBytes(row.ck), frozen: Boolean(row.frozen), epoch: Number(epoch) };
  }

  function markChannelFrozen(channelId, epoch) {
    const data = loadChannels();
    if (data.epochs?.[channelId]?.[String(epoch)]) {
      data.epochs[channelId][String(epoch)].frozen = true;
      saveChannels(data);
    }
  }

  function currentChannelEpoch(channelId) {
    const data = loadChannels();
    return Number(data.current?.[channelId] || 0);
  }

  function backupSrik(passphrase) {
    if (!passphrase || String(passphrase).length < 8) {
      throw new E2eeError("E2EE_SIGNATURE_INVALID", "backup passphrase must be at least 8 characters");
    }
    const rec = loadSrik();
    if (!rec) throw new E2eeError("E2EE_SIGNATURE_INVALID", "SRIK is not generated locally");
    const salt = randomBytes(16);
    const nonce = randomBytes(12);
    const key = scryptKey(passphrase, salt);
    const blob = {
      v: 1,
      kdf: "scrypt",
      n: 16384,
      r: 8,
      p: 1,
      salt: bytesToB64url(salt),
      nonce: bytesToB64url(nonce),
      created_at: new Date().toISOString(),
    };
    const pt = Buffer.from(JSON.stringify({
      srik_epoch: rec.srik_epoch,
      srik_ed25519_pub: rec.srik_ed25519_pub,
      srik_x25519_pub: rec.srik_x25519_pub,
      srik_ed25519_priv: rec.srik_ed25519_priv,
      srik_x25519_priv: rec.srik_x25519_priv,
      previous: rec.previous || [],
    }), "utf8");
    blob.ciphertext = bytesToB64url(aes256gcmSeal(key, nonce, pt, Buffer.from("TG-SRIK-BACKUP-v1")));
    const encoded = JSON.stringify(blob) + "\n";
    const commitment = sha256Hex(Buffer.from(encoded, "utf8"));
    ensureLayout();
    const file = path.join(p.backups, "srik-backup-" + rec.srik_epoch + ".json");
    atomicWrite(file, encoded, FILE_MODE);
    rec.last_backup_commitment = commitment;
    saveSrik(rec);
    return { path: file, backup_commitment: commitment, mode: fileMode(file) };
  }

  function restoreSrik(passphrase, backupPath) {
    const file = backupPath || latestBackup();
    if (!file) throw new E2eeError("E2EE_SIGNATURE_INVALID", "no SRIK backup found");
    const encoded = fs.readFileSync(file, "utf8");
    const blob = JSON.parse(encoded);
    const key = scryptKey(passphrase, b64urlToBytes(blob.salt), blob.n || 16384, blob.r || 8, blob.p || 1);
    let pt;
    try {
      pt = aes256gcmOpen(key, b64urlToBytes(blob.nonce), b64urlToBytes(blob.ciphertext), Buffer.from("TG-SRIK-BACKUP-v1"));
    } catch {
      throw new E2eeError("E2EE_SIGNATURE_INVALID", "SRIK backup restore failed");
    }
    const rec = JSON.parse(pt.toString("utf8"));
    rec.publication = { status: "restored_local" };
    rec.restored_at = new Date().toISOString();
    saveSrik(rec);
    return publicSrikView(rec);
  }

  function latestBackup() {
    try {
      const files = fs.readdirSync(p.backups).filter((f) => f.startsWith("srik-backup-") && f.endsWith(".json")).sort();
      if (!files.length) return null;
      return path.join(p.backups, files[files.length - 1]);
    } catch {
      return null;
    }
  }

  function fileMode(file) {
    return fs.statSync(file).mode & 0o777;
  }

  function inspectPermissions() {
    ensureLayout();
    const files = [p.srik, p.device, p.policy, p.channels, p.senderChain, p.seen].filter((f) => fs.existsSync(f));
    return {
      home,
      dir_mode: fs.statSync(p.keysDir).mode & 0o777,
      files: files.map((f) => ({ path: f, mode: fileMode(f) })),
    };
  }

  return {
    home,
    paths: p,
    ensureLayout,
    loadSrik,
    saveSrik,
    generateSrik,
    rotateSrikLocal,
    publicSrikView,
    markSrikPending,
    markSrikConfirmed,
    loadDevice,
    ensureDevice,
    loadPolicy,
    savePolicy,
    setRequireE2ee,
    pinSwitchSrik,
    pinPeer,
    contactStatus,
    markVerified,
    loadSenderChain,
    saveSenderChain,
    rememberMessageId,
    hasMessageId,
    loadChannels,
    storeChannelKey,
    getChannelKey,
    markChannelFrozen,
    currentChannelEpoch,
    backupSrik,
    restoreSrik,
    inspectPermissions,
    fileMode,
  };
}
