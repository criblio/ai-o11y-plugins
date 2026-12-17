import { randomBytes } from 'node:crypto';
import {
  closeSync,
  existsSync,
  mkdirSync,
  openSync,
  readdirSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { mkdir, readdir, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import path from 'node:path';
import {
  createQueueState,
  decodeQueueFile,
  encodeQueueFile,
  enqueue,
  queueFileName,
} from '../../policy-core/src/index.js';
import { QUEUE_LOCK_STALE_MS, WORKER_HTTP_TIMEOUT_MS } from './constants.js';

export function atomicWriteFileSync(filePath, content, mode = 0o600) {
  const dir = path.dirname(filePath);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const tmpPath = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
  try {
    writeFileSync(tmpPath, content, { encoding: 'utf8', mode });
    renameSync(tmpPath, filePath);
  } catch (error) {
    try {
      unlinkSync(tmpPath);
    } catch {
      // Ignore cleanup failures.
    }
    throw error;
  }
}

export async function atomicWriteFile(filePath, content, mode = 0o600) {
  const dir = path.dirname(filePath);
  await mkdir(dir, { recursive: true, mode: 0o700 });
  const tmpPath = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
  try {
    await writeFile(tmpPath, content, { encoding: 'utf8', mode });
    await rename(tmpPath, filePath);
  } catch (error) {
    try {
      await unlink(tmpPath);
    } catch {
      // Ignore cleanup failures.
    }
    throw error;
  }
}

export function createFsQueueIo(options = {}) {
  const timeoutMs = options.timeoutMs ?? WORKER_HTTP_TIMEOUT_MS;
  const fetchImpl = options.fetch ?? globalThis.fetch;
  return {
    read: (filePath) => readFile(filePath, 'utf8'),
    write: (filePath, text) => atomicWriteFile(filePath, text, 0o600),
    list: async (dir) => {
      const entries = await readdir(dir, { withFileTypes: true });
      return entries.map((entry) => ({
        name: entry.name,
        kind: entry.isFile() ? 'file' : entry.isDirectory() ? 'dir' : 'other',
      }));
    },
    post: async (url, body) => {
      const response = await fetchImpl(url, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body,
        signal: AbortSignal.timeout(timeoutMs),
      });
      return { status: response.status, ok: response.ok };
    },
  };
}

export function createSourceIo(options = {}) {
  const timeoutMs = options.timeoutMs ?? WORKER_HTTP_TIMEOUT_MS;
  const fetchImpl = options.fetch ?? globalThis.fetch;
  return {
    fetch: async (url, init = {}) => {
      const response = await fetchImpl(url, {
        ...init,
        signal: init.signal ?? AbortSignal.timeout(timeoutMs),
      });
      const text = await response.text();
      return { status: response.status, ok: response.ok, text };
    },
    readFile: (filePath) => readFile(filePath, 'utf8'),
  };
}

function tryAcquireQueueLockSync(lockPath, nowMs) {
  try {
    const fd = openSync(lockPath, 'wx', 0o600);
    writeFileSync(fd, JSON.stringify({ pid: process.pid, at: nowMs }), 'utf8');
    closeSync(fd);
    return true;
  } catch (error) {
    if (!error || error.code !== 'EEXIST') return false;
    try {
      const st = statSync(lockPath);
      if (nowMs - st.mtimeMs > QUEUE_LOCK_STALE_MS) {
        unlinkSync(lockPath);
        const fd = openSync(lockPath, 'wx', 0o600);
        writeFileSync(fd, JSON.stringify({ pid: process.pid, at: nowMs }), 'utf8');
        closeSync(fd);
        return true;
      }
    } catch {
      // Another process took or removed the lock.
    }
    return false;
  }
}

function sleepSync(ms) {
  const array = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(array, 0, 0, ms);
}

/**
 * Acquires a brief exclusive lock in `queueDir` so concurrent hook invocations
 * and the background worker never overwrite each other's queue files.
 */
export function withQueueLockSync(queueDir, fn, options = {}) {
  mkdirSync(queueDir, { recursive: true, mode: 0o700 });
  const lockPath = path.join(queueDir, '.queue.lock');
  const now = options.now ?? Date.now;
  const maxWaitMs = options.maxWaitMs ?? 250;
  const deadline = now() + maxWaitMs;
  let acquired = false;
  while (now() <= deadline) {
    if (tryAcquireQueueLockSync(lockPath, now())) {
      acquired = true;
      break;
    }
    sleepSync(5);
  }
  try {
    return fn(acquired);
  } finally {
    if (acquired) {
      try {
        unlinkSync(lockPath);
      } catch {
        // Ignore unlock error.
      }
    }
  }
}

/**
 * Appends records to the session's persisted queue file (`0600`) using
 * `policy-core`'s queue encoding and `QUEUE_LIMIT` enforcement.
 */
export function appendRecordsToQueue(queueDir, { sessionId, records, otlpLogsUrl, nowMs = Date.now() }) {
  if (!records || records.length === 0) return null;
  const fileName = queueFileName(sessionId);
  const filePath = path.join(queueDir, fileName);
  const owner = sessionId || fileName.replace(/\.json$/, '');

  return withQueueLockSync(
    queueDir,
    (acquired) => {
      const targetPath = acquired
        ? filePath
        : path.join(queueDir, `${fileName.replace(/\.json$/, '')}-${randomBytes(4).toString('hex')}.json`);
      const state = createQueueState();
      let existingUrl = null;
      if (existsSync(targetPath)) {
        try {
          const decoded = decodeQueueFile(readFileSync(targetPath, 'utf8'));
          if (decoded) {
            state.records = decoded.records;
            existingUrl = decoded.otlpLogsUrl;
          }
        } catch {
          // Corrupt file; overwrite cleanly with new records.
        }
      }
      for (const record of records) enqueue(state, record);
      const effectiveUrl = otlpLogsUrl || existingUrl || null;
      atomicWriteFileSync(targetPath, encodeQueueFile(state.records, nowMs, owner, effectiveUrl), 0o600);
      return targetPath;
    },
    { now: () => nowMs },
  );
}

export function listQueueFilesSync(queueDir) {
  if (!existsSync(queueDir)) return [];
  try {
    return readdirSync(queueDir, { withFileTypes: true })
      .filter((entry) => entry.isFile() && entry.name.endsWith('.json'))
      .map((entry) => entry.name)
      .sort();
  } catch {
    return [];
  }
}

export function countPendingQueueRecords(queueDir) {
  let count = 0;
  for (const name of listQueueFilesSync(queueDir)) {
    try {
      const decoded = decodeQueueFile(readFileSync(path.join(queueDir, name), 'utf8'));
      if (decoded) count += decoded.records.length;
    } catch {
      // Ignore unreadable queue files.
    }
  }
  return count;
}

export function hasPendingQueueRecords(queueDir) {
  return countPendingQueueRecords(queueDir) > 0;
}
