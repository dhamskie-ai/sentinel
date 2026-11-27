// state.js — run state (state.json) + live status (status.json).
// All writes are atomic: write to a temp file, then rename, so a run that
// dies mid-write never leaves a half-written index or state file.
import { existsSync, mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { join, dirname } from 'node:path';

export function atomicWrite(path, content) {
  mkdirSync(dirname(path), { recursive: true });
  const tmp = `${path}.tmp-${process.pid}`;
  writeFileSync(tmp, content, 'utf8');
  renameSync(tmp, path);
}

export function loadJson(path, fallback) {
  if (!existsSync(path)) return fallback;
  try {
    return JSON.parse(readFileSync(path, 'utf8'));
  } catch {
    return fallback;
  }
}

export function defaultState(topics) {
  return {
    topics,
    lastFetch: {},
    counts: { runs: 0, fetched: 0, archived: 0, duplicates: 0, quarantined: 0, skipped: 0 },
    budgetLeft: null,
  };
}

export function loadState(root, topics) {
  return loadJson(join(root, 'state.json'), defaultState(topics));
}

export function saveState(root, state) {
  atomicWrite(join(root, 'state.json'), `${JSON.stringify(state, null, 2)}\n`);
}

export function updateStatus(root, status) {
  const full = { ...status, updatedAt: new Date().toISOString() };
  atomicWrite(join(root, 'status.json'), `${JSON.stringify(full, null, 2)}\n`);
  return full;
}
