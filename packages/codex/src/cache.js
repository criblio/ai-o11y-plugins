import { existsSync, readFileSync } from 'node:fs';
import path from 'node:path';
import {
  backoffDelay,
  compilePolicy,
  nextPolicyState,
  parsePolicyDocument,
  REFRESH_INTERVAL_MS,
} from '../../policy-core/src/index.js';
import { atomicWriteFileSync } from './fsQueueIo.js';

export const POLICY_CACHE_FILE = 'policy-cache.json';
const CACHE_FORMAT = 1;

export function policyCachePath(stateDir) {
  return path.join(stateDir, POLICY_CACHE_FILE);
}

export function emptyCache() {
  return {
    format: CACHE_FORMAT,
    policy: null,
    otlp_logs_url: null,
    policy_source: 'none',
    fetched_at: null,
    last_error: null,
    last_heartbeat: null,
    retry_attempts: 0,
    next_retry_at: 0,
  };
}

/**
 * Reads and validates `<stateDir>/policy-cache.json`.
 * Compiles the cached raw policy document via `policy-core`; any missing, corrupt,
 * or invalid cache yields `compiledPolicy: null` so hooks fail closed.
 */
export function readPolicyCache(stateDir) {
  const filePath = policyCachePath(stateDir);
  if (!existsSync(filePath)) {
    return { exists: false, cache: emptyCache(), compiledPolicy: null };
  }
  let parsed;
  try {
    parsed = JSON.parse(readFileSync(filePath, 'utf8'));
  } catch {
    return { exists: true, cache: emptyCache(), compiledPolicy: null };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { exists: true, cache: emptyCache(), compiledPolicy: null };
  }

  const cache = {
    format: CACHE_FORMAT,
    policy: parsed.policy && typeof parsed.policy === 'object' ? parsed.policy : null,
    otlp_logs_url: typeof parsed.otlp_logs_url === 'string' && parsed.otlp_logs_url ? parsed.otlp_logs_url : null,
    policy_source:
      parsed.policy_source === 'endpoint' || parsed.policy_source === 'file' ? parsed.policy_source : 'none',
    fetched_at: typeof parsed.fetched_at === 'number' && Number.isFinite(parsed.fetched_at) ? parsed.fetched_at : null,
    last_error: typeof parsed.last_error === 'string' ? parsed.last_error : null,
    last_heartbeat: normalizeHeartbeat(parsed.last_heartbeat),
    retry_attempts:
      typeof parsed.retry_attempts === 'number' && Number.isInteger(parsed.retry_attempts) && parsed.retry_attempts >= 0
        ? parsed.retry_attempts
        : 0,
    next_retry_at:
      typeof parsed.next_retry_at === 'number' && Number.isFinite(parsed.next_retry_at) ? parsed.next_retry_at : 0,
  };

  let compiledPolicy = null;
  if (cache.policy !== null) {
    try {
      const validated = parsePolicyDocument(cache.policy);
      compiledPolicy = compilePolicy(validated);
      cache.policy = validated;
    } catch {
      compiledPolicy = null;
      cache.policy = null;
      cache.policy_source = 'none';
    }
  } else {
    cache.policy_source = 'none';
  }

  return { exists: true, cache, compiledPolicy };
}

/**
 * Atomically writes `policy-cache.json` (`0600`), explicitly whitelisting only
 * policy/cache fields so OAuth tokens or secrets can never be persisted to disk.
 */
export function writePolicyCache(stateDir, cache) {
  const safe = {
    format: CACHE_FORMAT,
    policy: cache.policy ?? null,
    otlp_logs_url: typeof cache.otlp_logs_url === 'string' && cache.otlp_logs_url ? cache.otlp_logs_url : null,
    policy_source:
      cache.policy && (cache.policy_source === 'endpoint' || cache.policy_source === 'file')
        ? cache.policy_source
        : 'none',
    fetched_at: typeof cache.fetched_at === 'number' && Number.isFinite(cache.fetched_at) ? cache.fetched_at : null,
    last_error: typeof cache.last_error === 'string' ? cache.last_error : null,
    last_heartbeat: normalizeHeartbeat(cache.last_heartbeat),
    retry_attempts:
      typeof cache.retry_attempts === 'number' && Number.isInteger(cache.retry_attempts) && cache.retry_attempts >= 0
        ? cache.retry_attempts
        : 0,
    next_retry_at:
      typeof cache.next_retry_at === 'number' && Number.isFinite(cache.next_retry_at) ? cache.next_retry_at : 0,
  };
  atomicWriteFileSync(policyCachePath(stateDir), JSON.stringify(safe), 0o600);
  return safe;
}

export function isCacheStale(cache, nowMs = Date.now(), refreshIntervalMs = REFRESH_INTERVAL_MS) {
  if (!cache || cache.fetched_at === null) return true;
  return nowMs - cache.fetched_at >= refreshIntervalMs;
}

export function needsWorkerRefresh(cache, nowMs = Date.now(), refreshIntervalMs = REFRESH_INTERVAL_MS) {
  if (!cache) return true;
  if ((cache.retry_attempts || 0) > 0) {
    return nowMs >= (cache.next_retry_at || 0);
  }
  if (cache.fetched_at === null) return true;
  if (nowMs - cache.fetched_at >= refreshIntervalMs) return true;
  if (!cache.policy) return true;
  return false;
}

/**
 * Applies a `fetchPolicy` result (or `{ error }`) to the cached policy state,
 * preserving the last good policy on refresh failure and clearing it on `{ status: "none" }`.
 */
export function applyFetchOutcome(prevCache, prevCompiled, loaded, nowMs = Date.now()) {
  const previousState = {
    policy: prevCompiled,
    source: prevCompiled ? prevCache.policy_source : 'none',
    lastError: prevCache.last_error,
  };
  const nextState = nextPolicyState(previousState, loaded);

  if ('error' in loaded) {
    const attempts = (prevCache.retry_attempts || 0) + 1;
    return {
      cache: {
        ...prevCache,
        last_error: nextState.lastError,
        retry_attempts: attempts,
        next_retry_at: nowMs + backoffDelay(attempts),
      },
      compiledPolicy: nextState.policy,
    };
  }

  const nextOtlpUrl = loaded.otlpLogsUrl || prevCache.otlp_logs_url || null;

  if (loaded.response.kind === 'none') {
    const attempts = (prevCache.retry_attempts || 0) + 1;
    return {
      cache: {
        ...prevCache,
        policy: null,
        otlp_logs_url: nextOtlpUrl,
        policy_source: 'none',
        fetched_at: nowMs,
        last_error: nextState.lastError,
        retry_attempts: attempts,
        next_retry_at: nowMs + backoffDelay(attempts),
      },
      compiledPolicy: null,
    };
  }

  if (!nextState.policy) {
    // Document failed to compile; keep previous policy and back off.
    const attempts = (prevCache.retry_attempts || 0) + 1;
    return {
      cache: {
        ...prevCache,
        otlp_logs_url: nextOtlpUrl,
        last_error: nextState.lastError,
        retry_attempts: attempts,
        next_retry_at: nowMs + backoffDelay(attempts),
      },
      compiledPolicy: prevCompiled,
    };
  }

  return {
    cache: {
      ...prevCache,
      policy: loaded.response.document,
      otlp_logs_url: nextOtlpUrl,
      policy_source: nextState.source,
      fetched_at: nowMs,
      last_error: null,
      retry_attempts: 0,
      next_retry_at: 0,
    },
    compiledPolicy: nextState.policy,
  };
}

function normalizeHeartbeat(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) return null;
  const policyVersion =
    typeof value.policy_version === 'number' && Number.isSafeInteger(value.policy_version)
      ? value.policy_version
      : null;
  const policySource =
    policyVersion === null
      ? 'none'
      : value.policy_source === 'endpoint' || value.policy_source === 'file'
        ? value.policy_source
        : 'none';
  return {
    sent: value.sent === true,
    policy_version: policyVersion,
    policy_source: policySource,
    session_id: typeof value.session_id === 'string' && value.session_id ? value.session_id : null,
    client: typeof value.client === 'string' && value.client.trim() ? value.client.trim() : null,
  };
}
