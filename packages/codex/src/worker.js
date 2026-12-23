import { spawn } from 'node:child_process';
import { closeSync, existsSync, openSync, readFileSync, unlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import {
  createQueueState,
  decodeQueueFile,
  encodeQueueFile,
  enqueue,
  fetchPolicy,
  flushQueue,
  heartbeatRecord,
  logsUrl,
} from '../../policy-core/src/index.js';
import { applyFetchOutcome, needsWorkerRefresh, readPolicyCache, writePolicyCache } from './cache.js';
import { ensureStateDir, loadConfig } from './config.js';
import { CLIENT, MOD_VERSION, WORKER_HTTP_TIMEOUT_MS, WORKER_LOCK_STALE_MS } from './constants.js';
import {
  appendRecordsToQueue,
  atomicWriteFileSync,
  createFsQueueIo,
  createSourceIo,
  listQueueFilesSync,
  withQueueLockSync,
} from './fsQueueIo.js';
import { resolveCodexVersion, resolveIdentity } from './identity.js';

export const WORKER_LOCK_FILE = 'worker.lock';
const WORKER_QUEUE_FILE = '_worker.json';
const MAX_DRAIN_PASSES = 5;

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error?.code === 'EPERM';
  }
}

function writeLockExclusive(lockPath, payload) {
  const fd = openSync(lockPath, 'wx', 0o600);
  try {
    writeFileSync(fd, JSON.stringify(payload), 'utf8');
  } finally {
    closeSync(fd);
  }
}

/**
 * Acquires an exclusive worker lockfile (`worker.lock`) with PID + timestamp
 * and stale takeover (> 2 minutes or dead PID). Returns a `release()` function
 * or `null` if another live worker holds the lock.
 */
export function acquireWorkerLock(stateDir, nowMs = Date.now()) {
  ensureStateDir(stateDir);
  const lockPath = path.join(stateDir, WORKER_LOCK_FILE);
  const payload = { pid: process.pid, started_at: nowMs };

  try {
    writeLockExclusive(lockPath, payload);
  } catch (error) {
    if (!error || error.code !== 'EEXIST') return null;
    let existing = null;
    try {
      existing = JSON.parse(readFileSync(lockPath, 'utf8'));
    } catch {
      existing = null;
    }
    const startedAt = typeof existing?.started_at === 'number' ? existing.started_at : 0;
    const isStaleTime = nowMs - startedAt > WORKER_LOCK_STALE_MS;
    const isDeadPid = existing?.pid !== undefined ? !isPidAlive(existing.pid) : true;
    if (!isStaleTime && !isDeadPid) return null;

    try {
      unlinkSync(lockPath);
    } catch {
      return null;
    }
    try {
      writeLockExclusive(lockPath, payload);
    } catch {
      return null;
    }
  }

  return function release() {
    try {
      const current = JSON.parse(readFileSync(lockPath, 'utf8'));
      if (current?.pid === payload.pid && current?.started_at === payload.started_at) {
        unlinkSync(lockPath);
      }
    } catch {
      // Lock was already removed or replaced.
    }
  };
}

/**
 * Spawns the CLI `worker` subcommand as a detached background process so hooks
 * return without waiting on network I/O.
 */
export function spawnDetachedWorker({ scriptPath, env = process.env } = {}) {
  const targetScript = scriptPath || process.argv[1];
  if (!targetScript) return false;
  try {
    const child = spawn(process.execPath, [targetScript, 'worker'], {
      detached: true,
      stdio: 'ignore',
      env,
    });
    child.unref();
    return true;
  } catch {
    return false;
  }
}

/**
 * Collects all persisted queue files in `<stateDir>/queue/` into `_worker.json`
 * under a brief lock, then flushes batches (<= 100 records/POST) via `policy-core`'s
 * `flushQueue` without holding the queue lock during network I/O.
 */
export async function drainQueueFiles({
  stateDir,
  otlpUrl = '',
  queueIo,
  now = Date.now,
  maxDurationMs = WORKER_HTTP_TIMEOUT_MS,
}) {
  const queueDir = path.join(stateDir, 'queue');
  const workerPath = path.join(queueDir, WORKER_QUEUE_FILE);
  const io = queueIo ?? createFsQueueIo({ timeoutMs: Math.max(500, Math.min(maxDurationMs, WORKER_HTTP_TIMEOUT_MS)) });
  const deadline = now() + maxDurationMs;

  let lastStatus = 'idle';
  let remainingRecords = 0;

  for (let pass = 0; pass < MAX_DRAIN_PASSES; pass += 1) {
    if (now() >= deadline) break;

    const state = createQueueState();
    state.owner = 'codex-worker';
    state.path = workerPath;

    const collected = withQueueLockSync(
      queueDir,
      () => {
        const files = listQueueFilesSync(queueDir);
        if (files.length === 0) return { records: [], rememberedUrl: null };
        const records = [];
        let rememberedUrl = null;
        for (const name of files) {
          const fullPath = path.join(queueDir, name);
          try {
            const decoded = decodeQueueFile(readFileSync(fullPath, 'utf8'));
            if (decoded) {
              if (decoded.otlpLogsUrl) rememberedUrl = decoded.otlpLogsUrl;
              records.push(...decoded.records);
            }
          } catch {
            // Skip unreadable file.
          }
          if (name !== WORKER_QUEUE_FILE) {
            try {
              unlinkSync(fullPath);
            } catch {
              // Ignore cleanup errors.
            }
          }
        }
        records.sort((a, b) => a.timeMs - b.timeMs);
        for (const record of records) enqueue(state, record);
        state.otlpLogsUrl = rememberedUrl;
        if (state.records.length > 0) {
          atomicWriteFileSync(workerPath, encodeQueueFile(state.records, now(), state.owner, state.otlpLogsUrl), 0o600);
          state.dirty = false;
        } else if (existsSync(workerPath)) {
          try {
            unlinkSync(workerPath);
          } catch {
            // Ignore cleanup errors.
          }
        }
        return { records: state.records, rememberedUrl };
      },
      { now },
    );

    if (collected.records.length === 0) {
      remainingRecords = 0;
      break;
    }

    const effectiveUrl = logsUrl(otlpUrl || state.otlpLogsUrl || '');
    if (!effectiveUrl) {
      lastStatus = 'no_url';
      remainingRecords = state.records.length;
      break;
    }

    const remainingMs = Math.max(100, deadline - now());
    const boundedIo = queueIo
      ? io
      : createFsQueueIo({ timeoutMs: Math.max(250, Math.min(remainingMs, WORKER_HTTP_TIMEOUT_MS)) });

    lastStatus = await flushQueue(boundedIo, state, {
      url: effectiveUrl,
      path: workerPath,
      nowMs: now(),
      modVersion: MOD_VERSION,
    });
    remainingRecords = state.records.length;

    if (remainingRecords === 0) {
      withQueueLockSync(
        queueDir,
        () => {
          if (existsSync(workerPath)) {
            try {
              const current = decodeQueueFile(readFileSync(workerPath, 'utf8'));
              if (!current || current.records.length === 0) unlinkSync(workerPath);
            } catch {
              // Ignore cleanup errors.
            }
          }
        },
        { now },
      );
    }

    if (lastStatus === 'failed' || lastStatus === 'waiting') break;

    const pendingFiles = listQueueFilesSync(queueDir).filter((name) => name !== WORKER_QUEUE_FILE);
    if (pendingFiles.length === 0 && remainingRecords === 0) break;
  }

  return { status: lastStatus, remainingRecords };
}

/**
 * Runs one background worker cycle:
 * 1. Acquires `worker.lock` (exits cleanly if another live worker holds it).
 * 2. Refreshes policy from Search Macro / `policy_file` if missing, stale (>= 30m),
 *    or due for backoff retry (in-memory OAuth token only — never written to disk).
 * 3. Emits an edge-triggered transition heartbeat if `(policy_version, policy_source)`
 *    changed from `cache.last_heartbeat`.
 * 4. Drains all queued OTLP reports to `otlp_endpoint || cache.otlp_logs_url`.
 */
export async function runWorker(options = {}) {
  const now = options.now ?? Date.now;
  const loadedConfig =
    options.loadedConfig ?? loadConfig({ env: options.env, platform: options.platform, homeDir: options.homeDir });
  const { config, stateDir, codexHome, userEmail, userId } = loadedConfig;
  ensureStateDir(stateDir);

  const release = acquireWorkerLock(stateDir, now());
  if (!release) {
    return { ran: false, reason: 'locked', refreshed: false, flushStatus: 'skipped', remainingRecords: 0 };
  }

  try {
    const readResult = readPolicyCache(stateDir);
    let cache = readResult.cache;
    let compiledPolicy = readResult.compiledPolicy;
    let refreshed = false;

    const nowMs = now();
    if (options.forceRefresh || needsWorkerRefresh(cache, nowMs, config.refreshIntervalMs)) {
      refreshed = true;
      const sourceIo = options.sourceIo ?? createSourceIo({ timeoutMs: WORKER_HTTP_TIMEOUT_MS });
      const tokens = { value: null, expiresAt: 0 };
      let loaded;
      try {
        loaded = await fetchPolicy(sourceIo, config, tokens, nowMs);
      } catch (error) {
        loaded = { error };
      }

      const prevHeartbeat = cache.last_heartbeat;
      const applied = applyFetchOutcome(cache, compiledPolicy, loaded, nowMs);
      cache = applied.cache;
      compiledPolicy = applied.compiledPolicy;

      const newVersion = compiledPolicy ? compiledPolicy.version : null;
      const newSource = newVersion === null ? 'none' : cache.policy_source;

      if (
        prevHeartbeat &&
        prevHeartbeat.sent &&
        (newVersion !== prevHeartbeat.policy_version || newSource !== prevHeartbeat.policy_source)
      ) {
        const { identity, transcriptMeta } = resolveIdentity({ userEmail, userId, codexHome });
        const clientVersion = resolveCodexVersion({
          transcriptMeta,
          stateDir,
          execCodexVersion: options.execCodexVersion,
          nowMs,
        });
        const transitionClient = prevHeartbeat.client || CLIENT;
        const record = heartbeatRecord({
          timeMs: nowMs,
          policyVersion: newVersion,
          policySource: newSource,
          client: transitionClient,
          identity,
          sessionId: prevHeartbeat.session_id ?? undefined,
          clientVersion,
          pluginVersion: MOD_VERSION,
        });
        const queueDir = path.join(stateDir, 'queue');
        appendRecordsToQueue(queueDir, {
          sessionId: prevHeartbeat.session_id ?? undefined,
          records: [record],
          otlpLogsUrl: cache.otlp_logs_url,
          nowMs,
        });
        cache = {
          ...cache,
          last_heartbeat: {
            sent: true,
            policy_version: newVersion,
            policy_source: newSource,
            session_id: prevHeartbeat.session_id ?? null,
            client: transitionClient,
          },
        };
      }

      cache = writePolicyCache(stateDir, cache);
    }

    const flush = await drainQueueFiles({
      stateDir,
      otlpUrl: config.otlpEndpoint || cache.otlp_logs_url || '',
      queueIo: options.queueIo,
      now,
      maxDurationMs: options.maxFlushMs ?? WORKER_HTTP_TIMEOUT_MS,
    });

    return {
      ran: true,
      refreshed,
      policyVersion: compiledPolicy ? compiledPolicy.version : null,
      policySource: compiledPolicy ? cache.policy_source : 'none',
      flushStatus: flush.status,
      remainingRecords: flush.remainingRecords,
    };
  } finally {
    release();
  }
}
