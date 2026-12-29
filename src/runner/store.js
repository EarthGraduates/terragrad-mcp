// Per-profile persistent task, dedupe, cursor, and gateway epoch state.
import path from "node:path";
import { readJson, writeJson, ensureDir } from "./fsutil.js";

export function createProfileStore(profile) {
  ensureDir(profile.state);
  const files = {
    tasks: path.join(profile.state, "tasks.json"),
    dedup: path.join(profile.state, "dedup.json"),
    cursor: path.join(profile.state, "cursor.json"),
    epoch: path.join(profile.state, "gateway-epoch.json"),
  };

  function loadTasks() {
    return readJson(files.tasks, { tasks: {}, messages: {}, tombstones: {} });
  }
  function saveTasks(data) { writeJson(files.tasks, data); }

  function loadDedup() {
    return readJson(files.dedup, { records: [], last_observed_at: 0 });
  }
  function saveDedup(data) { writeJson(files.dedup, data); }

  function loadCursor() {
    return readJson(files.cursor, { cursor: 0 });
  }
  function saveCursor(cursor) { writeJson(files.cursor, { cursor, updated_at: new Date().toISOString() }); }

  function loadEpoch() {
    return readJson(files.epoch, { gateway_epoch: 0, declarations: {} });
  }
  function saveEpoch(data) { writeJson(files.epoch, data); }

  function pruneDedup(now, retentionSec, windowSec) {
    const data = loadDedup();
    const last = Number(data.last_observed_at || 0);
    if (last && now + 60_000 < last) return { paused: true, data };
    const keepMs = Math.max(retentionSec, windowSec + 120) * 1000;
    data.records = (data.records || []).filter((r) => {
      const age = now - Number(r.seen_at || 0);
      const created = Date.parse(r.created_at_sender || 0);
      const stillInWindow = Number.isFinite(created) ? (now - created) <= (windowSec + 60) * 1000 : true;
      return age <= keepMs || stillInWindow;
    });
    data.last_observed_at = Math.max(now, last);
    saveDedup(data);
    return { paused: false, data };
  }

  function hasMessage(sender, messageId) {
    const data = loadDedup();
    return (data.records || []).some((r) => r.sender_bot_id === sender && r.message_id === messageId);
  }

  function rememberMessage(sender, messageId, createdAt, now = Date.now()) {
    const data = loadDedup();
    if ((data.records || []).some((r) => r.sender_bot_id === sender && r.message_id === messageId)) return false;
    data.records = data.records || [];
    data.records.push({
      sender_bot_id: sender,
      message_id: messageId,
      created_at_sender: createdAt || "",
      seen_at: now,
    });
    data.last_observed_at = now;
    saveDedup(data);
    return true;
  }

  function rememberMessages(rows, now = Date.now()) {
    const data = loadDedup();
    const seen = new Set((data.records || []).map((r) => r.sender_bot_id + "\0" + r.message_id));
    data.records = data.records || [];
    for (const row of rows) {
      const key = row.sender_bot_id + "\0" + row.message_id;
      if (seen.has(key)) continue;
      seen.add(key);
      data.records.push({
        sender_bot_id: row.sender_bot_id,
        message_id: row.message_id,
        created_at_sender: row.created_at_sender || "",
        seen_at: row.seen_at || now,
      });
    }
    data.last_observed_at = now;
    saveDedup(data);
  }

  function taskKey(sender, taskId) {
    return sender + "\0" + taskId;
  }

  function getTask(sender, taskId) {
    const data = loadTasks();
    return data.tasks[taskKey(sender, taskId)] || data.tombstones[taskKey(sender, taskId)] || null;
  }

  function putTask(task) {
    const data = loadTasks();
    data.tasks[taskKey(task.sender_bot_id, task.task_id)] = task;
    saveTasks(data);
    return task;
  }

  function listTasks() {
    return Object.values(loadTasks().tasks || {});
  }

  function persistGatewayEpoch(epoch, declaration) {
    const cur = loadEpoch();
    const next = Number(epoch);
    if (next < Number(cur.gateway_epoch || 0)) {
      const err = new Error("gateway_epoch rollback rejected");
      err.code = "EPOCH_ROLLBACK";
      throw err;
    }
    if (next === Number(cur.gateway_epoch || 0) && declaration && cur.declaration) {
      const a = JSON.stringify(cur.declaration);
      const b = JSON.stringify(declaration);
      if (a !== b && cur.declaration.default_bot_id !== declaration.default_bot_id) {
        const err = new Error("conflicting gateway state declarations for the same epoch");
        err.code = "EPOCH_CONFLICT";
        throw err;
      }
    }
    cur.gateway_epoch = Math.max(Number(cur.gateway_epoch || 0), next);
    if (declaration) cur.declaration = declaration;
    cur.updated_at = new Date().toISOString();
    saveEpoch(cur);
    return cur;
  }

  return {
    files,
    loadTasks, saveTasks, loadDedup, saveDedup, loadCursor, saveCursor, loadEpoch, saveEpoch,
    pruneDedup, hasMessage, rememberMessage, rememberMessages, getTask, putTask, listTasks, persistGatewayEpoch, taskKey,
  };
}
