import { loadRunnerConfig, validateRunnerConfig } from "./config.js";
import { createProfileStore } from "./store.js";
import { inspectLock } from "./lock.js";

export function runStatus({ configPath, profileName }) {
  const loaded = loadRunnerConfig(configPath);
  const validated = validateRunnerConfig(loaded, { profileName });
  const profiles = [];
  for (const profile of validated.profiles) {
    const store = createProfileStore(profile);
    const tasks = store.listTasks();
    profiles.push({
      name: profile.name,
      bot_id: profile.bot_id,
      cursor: store.loadCursor().cursor,
      gateway_epoch: store.loadEpoch().gateway_epoch,
      lock: inspectLock(profile.home),
      running: tasks.filter((t) => t.status === "running" || t.status === "launching").map((t) => ({
        task_id: t.task_id, sender_bot_id: t.sender_bot_id, status: t.status, run_uuid: t.run_uuid,
      })),
      queued: tasks.filter((t) => t.status === "queued").length,
    });
  }
  return { ok: validated.ok, errors: validated.errors, profiles };
}
