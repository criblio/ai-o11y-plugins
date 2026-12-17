// Persistent report queue: held in memory, persisted to one file per session, sent in
// batches with exponential backoff. Every I/O call goes through an injected `io` object:
//
// io.read(path) -> text (rejects when missing)   io.write(path, text)
// io.list(dir)  -> [{ name, kind }]               io.post(url, body) -> { status, ok }

import { toOtlpLogs } from './events.js';

export const QUEUE_LIMIT = 1000;
export const BATCH_SIZE = 100;
export const MAX_BATCHES_PER_FLUSH = 10;
export const BACKOFF_BASE_MS = 5000;
export const BACKOFF_MAX_MS = 5 * 60 * 1000;
/** Another session's file untouched this long is taken over: its session is gone. */
export const STALE_MS = 15 * 60 * 1000;
/** A live session rewrites its file at least this often, so it is never taken for stale. */
export const TOUCH_MS = 5 * 60 * 1000;
const FILE_FORMAT = 1;
const PERMANENT_STATUSES = new Set([400, 413, 422]);

export function createQueueState() {
  return {
    records: [],
    attempts: 0,
    nextAttemptAt: 0,
    dirty: false,
    sending: false,
    owner: undefined,
    previousOwner: undefined,
    path: null,
    lastWriteAt: 0,
    ownFile: null,
    spare: null,
    otlpLogsUrl: null,
  };
}

/**
 * Adds a record, dropping the oldest past QUEUE_LIMIT. Synchronous: hooks call it.
 */
export function enqueue(state, record) {
  state.records.push(record);
  if (state.records.length > QUEUE_LIMIT) state.records.splice(0, state.records.length - QUEUE_LIMIT);
  state.dirty = true;
}

export function backoffDelay(attempts) {
  return Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** Math.max(0, attempts - 1));
}

export function encodeQueueFile(records, nowMs, owner, otlpLogsUrl) {
  const file = { format: FILE_FORMAT, updatedAt: nowMs, owner, records };
  if (typeof otlpLogsUrl === 'string' && otlpLogsUrl) file.otlpLogsUrl = otlpLogsUrl;
  return JSON.stringify(file);
}

/** Returns null when unreadable or invalid. */
export function decodeQueueFile(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (!parsed || parsed.format !== FILE_FORMAT || !Array.isArray(parsed.records)) return null;
  const records = parsed.records.filter(isRecord);
  return {
    updatedAt: Number(parsed.updatedAt) || 0,
    owner: typeof parsed.owner === 'string' ? parsed.owner : undefined,
    otlpLogsUrl: typeof parsed.otlpLogsUrl === 'string' && parsed.otlpLogsUrl ? parsed.otlpLogsUrl : null,
    records,
  };
}

function isRecord(value) {
  return (
    value !== null &&
    typeof value === 'object' &&
    typeof value.timeMs === 'number' &&
    typeof value.body === 'string' &&
    value.attributes !== null &&
    typeof value.attributes === 'object'
  );
}

/** A session without an id gets a random name, so two such sessions never share a file. */
export function queueFileName(sessionId) {
  const safe = sessionId ? String(sessionId).replace(/[^A-Za-z0-9_-]/g, '-') : `session-${randomSuffix()}`;
  return `${safe}.json`;
}

function randomSuffix() {
  return Math.random().toString(16).slice(2, 10).padEnd(8, '0');
}

/**
 * Loads this session's own file (found by name, or by the owner written in it)
 * and takes over the files of sessions that stopped writing STALE_MS ago, emptying
 * each one it takes. Notes `state.ownFile` and `state.spare` so hosts without file
 * deletion can reuse dead sessions' files.
 */
export async function restoreQueue(io, state, where) {
  state.ownFile = null;
  state.spare = null;
  let entries = [];
  try {
    entries = await io.list(where.dir);
  } catch {
    return 0;
  }
  const restored = [];
  let ownUrl = null;
  let staleUrl = null;
  for (const entry of entries) {
    if (!entry || entry.kind !== 'file' || !entry.name.endsWith('.json')) continue;
    const path = `${where.dir}/${entry.name}`;
    let file;
    try {
      file = decodeQueueFile(await io.read(path));
    } catch {
      continue;
    }
    if (!file) continue;
    const isOwn = entry.name === where.ownName || (where.owner !== undefined && file.owner === where.owner);
    if (isOwn) {
      if (!state.ownFile) state.ownFile = entry.name;
      if (file.otlpLogsUrl) ownUrl = file.otlpLogsUrl;
      restored.push(...file.records);
      continue;
    }
    if (where.nowMs - file.updatedAt < STALE_MS) continue;
    if (file.otlpLogsUrl) staleUrl = file.otlpLogsUrl;
    if (file.records.length) {
      restored.push(...file.records);
      try {
        await io.write(path, encodeQueueFile([], where.nowMs, undefined, file.otlpLogsUrl));
      } catch {
        // The records are held in memory now; a second taker only duplicates them.
      }
    }
    if (!state.spare) state.spare = entry.name;
  }
  if (restored.length) {
    restored.sort((a, b) => a.timeMs - b.timeMs);
    state.records = [...restored, ...state.records].slice(-QUEUE_LIMIT);
    state.dirty = true;
  }
  // A URL already learned this session wins. Otherwise keep the one this session
  // saved, then one left by a session that stopped.
  if (!state.otlpLogsUrl) {
    const adopted = ownUrl || staleUrl;
    if (adopted) {
      state.otlpLogsUrl = adopted;
      state.dirty = true;
    }
  }
  return restored.length;
}

/**
 * Picks this session's file after restoreQueue: its own, else a dead session's,
 * else a new one named for the session. A dead session's file is claimed by
 * writing this session's queue into it and reading the owner back; losing the
 * claim to another session writes the queue to the new file instead.
 */
export async function claimQueuePath(io, state, where) {
  state.owner = where.owner;
  const fresh = `${where.dir}/${where.ownName}`;
  if (state.ownFile) state.path = `${where.dir}/${state.ownFile}`;
  else if (!state.spare) state.path = fresh;
  else {
    try {
      state.path = await persistQueue(io, state, `${where.dir}/${state.spare}`, where.nowMs, {
        claim: true,
        fallback: fresh,
      });
    } catch {
      state.path = fresh;
    }
  }
  return state.path;
}

/**
 * Writes the whole queue, and never into a file another session owns: the owner
 * is checked before the write (unless claiming) and read back after it. On a
 * mismatch the queue goes to a fresh, uniquely named file.
 */
export async function persistQueue(io, state, path, nowMs, options = {}) {
  if (state.owner === undefined) {
    await writeQueue(io, state, path, nowMs);
    return path;
  }
  let target = path;
  if (!options.claim && !isOwnedBy(state, await ownerOf(io, target))) target = uniquePath(target, state.owner);
  await writeQueue(io, state, target, nowMs);
  const after = await ownerOf(io, target);
  if (after !== undefined && after !== state.owner) {
    target = options.fallback ?? uniquePath(target, state.owner);
    await writeQueue(io, state, target, nowMs);
  }
  return target;
}

async function writeQueue(io, state, path, nowMs) {
  const snapshot = state.records.slice();
  // Cleared before the write, so a record added during it is written next time.
  state.dirty = false;
  try {
    await io.write(path, encodeQueueFile(snapshot, nowMs, state.owner, state.otlpLogsUrl));
  } catch (error) {
    state.dirty = true;
    throw error;
  }
  state.lastWriteAt = nowMs;
}

/** The owner written in a queue file: undefined when it can't be read, null when it names none. */
async function ownerOf(io, path) {
  let text;
  try {
    text = await io.read(path);
  } catch {
    return undefined;
  }
  const file = decodeQueueFile(text);
  if (!file) return undefined;
  return file.owner === undefined ? null : file.owner;
}

/** A missing or unowned file is free; else it must name this session (or the id it had before). */
function isOwnedBy(state, owner) {
  return owner === undefined || owner === null || owner === state.owner || owner === state.previousOwner;
}

function uniquePath(path, owner) {
  const dir = path.slice(0, path.lastIndexOf('/'));
  return `${dir}/${queueFileName(owner).replace(/\.json$/, '')}-${randomSuffix()}.json`;
}

/**
 * Sends what is due, then writes the file. A failed send backs off; the file is
 * written on every attempt so other sessions see this one is alive.
 */
export async function flushQueue(io, state, options) {
  if (state.sending) return 'busy';
  state.sending = true;
  let status = 'idle';
  try {
    if (state.records.length && options.url && options.nowMs >= state.nextAttemptAt) {
      status = await sendBatches(io, state, options);
    } else if (state.records.length && options.nowMs < state.nextAttemptAt) {
      status = 'waiting';
    }
    const isDue = options.nowMs - state.lastWriteAt >= TOUCH_MS;
    const path = state.path ?? options.path;
    if (path && (state.dirty || status === 'failed' || isDue)) {
      try {
        const written = await persistQueue(io, state, path, options.nowMs);
        if (written !== path) state.path = written;
      } catch {
        // Kept in memory; the next flush writes again.
      }
    }
  } finally {
    state.sending = false;
  }
  return status;
}

async function sendBatches(io, state, options) {
  for (let i = 0; i < MAX_BATCHES_PER_FLUSH && state.records.length; i += 1) {
    const batch = state.records.slice(0, BATCH_SIZE);
    let response;
    try {
      response = await io.post(options.url, JSON.stringify(toOtlpLogs(batch, options.modVersion)));
    } catch {
      response = null;
    }
    const isPermanent = response && !response.ok && PERMANENT_STATUSES.has(response.status);
    if (response && (response.ok || isPermanent)) {
      const sent = new Set(batch);
      state.records = state.records.filter((record) => !sent.has(record));
      state.dirty = true;
      state.attempts = 0;
      state.nextAttemptAt = 0;
      continue;
    }
    state.attempts += 1;
    state.nextAttemptAt = options.nowMs + backoffDelay(state.attempts);
    return 'failed';
  }
  return 'sent';
}
