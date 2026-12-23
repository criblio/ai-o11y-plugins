import path from 'node:path';
import { evaluate, fetchPolicy, heartbeatRecord, violationRecord } from '../../policy-core/src/index.js';
import { applyFetchOutcome, isCacheStale, needsWorkerRefresh, readPolicyCache, writePolicyCache } from './cache.js';
import { ensureStateDir, loadConfig } from './config.js';
import {
  CLIENT,
  INITIAL_LOAD_TIMEOUT_MS,
  MAX_DIRECT_POST_TOOL_REDACT_CHARS,
  MOD_VERSION,
  NOT_LOADED,
  SESSION_END_FLUSH_TIMEOUT_MS,
} from './constants.js';
import { appendRecordsToQueue, createSourceIo, hasPendingQueueRecords } from './fsQueueIo.js';
import { resolveCodexClient, resolveCodexVersion, resolveIdentity } from './identity.js';
import { acquireWorkerLock, drainQueueFiles, spawnDetachedWorker } from './worker.js';

export const BLOCKING_HOOK_EVENTS = new Set(['UserPromptSubmit', 'PreToolUse', 'PostToolUse']);
const SHELL_COMMAND_TOOLS = new Set(['Bash', 'apply_patch']);

function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

/**
 * Verifies that a redacted `PreToolUse` `tool_input` preserves the structural contract
 * expected by Codex tools:
 * - `Bash` and `apply_patch` must retain a string `command` field.
 * - Object inputs must remain plain objects without losing keys.
 * - Array inputs must remain arrays of the same length.
 * - String inputs must remain strings.
 */
export function isValidRewrittenToolInput(toolName, original, rewritten) {
  if (SHELL_COMMAND_TOOLS.has(toolName)) {
    if (!isPlainObject(rewritten) || typeof rewritten.command !== 'string') return false;
  }
  if (typeof original === 'string') return typeof rewritten === 'string';
  if (Array.isArray(original)) return Array.isArray(rewritten) && rewritten.length === original.length;
  if (isPlainObject(original)) {
    return isPlainObject(rewritten) && Object.keys(rewritten).length === Object.keys(original).length;
  }
  return rewritten === original;
}

function formatMatchedRules(policy, ruleIds) {
  const byId = new Map(policy.rules.map((rule) => [rule.rule_id, rule]));
  return ruleIds
    .map((id) => {
      const rule = byId.get(id);
      return rule && rule.description ? `${id} (${rule.description})` : id;
    })
    .join(', ');
}

function formatBlockReason(policy, violations) {
  const matchedIds = violations
    .filter((v) => v.action === 'redact' || v.action === 'redaction_failed' || v.action === 'block')
    .map((v) => v.rule_id);
  const ids = matchedIds.length > 0 ? matchedIds : violations.map((v) => v.rule_id);
  return `Cribl policy version ${policy.version} blocked this tool result: it matched ${formatMatchedRules(policy, ids)} and the match could not be redacted.`;
}

function buildViolations(violations, { timeMs, surface, policyVersion, client, identity, sessionId, toolName }) {
  return violations.map((violation) =>
    violationRecord({
      timeMs,
      ruleId: violation.rule_id,
      action: violation.action,
      surface,
      policyVersion,
      client: client || CLIENT,
      identity,
      sessionId,
      toolName,
    }),
  );
}

function nonEmpty(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : undefined;
}

function maybeSpawnWorker(spawnFn, options) {
  try {
    spawnFn(options);
  } catch {
    // Background worker spawn is best-effort; records remain durably queued on disk.
  }
}

/**
 * Dispatches one Codex hook event JSON payload and returns `{ exitCode, stdout }`.
 *
 * Strictly enforces reconciled Codex semantics:
 * - Fail closed with `NOT_LOADED` and zero violation events when no policy is loaded.
 * - `UserPromptSubmit` `redact` fails closed (`decision: "block"`) with `action: "redaction_failed"`.
 * - `PreToolUse` `redact` validates rewritten shape and returns `updatedInput`, or fails closed with `deny`.
 * - `PostToolUse` `redact` redacts direct-mode string responses (<= 64 KB) via `continue: false`,
 *   and fails closed with `decision: "block"` for oversized, Code Mode (`parent_tool_use_id != null`),
 *   or non-string responses.
 */
export async function handleHookEvent(event, options = {}) {
  if (!isPlainObject(event)) {
    throw new Error('hook input must be a JSON object');
  }
  const hookEventName = nonEmpty(event.hook_event_name);
  if (!hookEventName) {
    throw new Error('missing hook_event_name');
  }

  const now = options.now ?? Date.now;
  const nowMs = now();
  const loadedConfig =
    options.loadedConfig ?? loadConfig({ env: options.env, platform: options.platform, homeDir: options.homeDir });
  const { config, stateDir, codexHome, userEmail, userId } = loadedConfig;
  ensureStateDir(stateDir);

  const queueDir = path.join(stateDir, 'queue');
  const sessionId = nonEmpty(event.session_id);
  const transcriptPath = nonEmpty(event.transcript_path);
  const spawnFn = options.spawnWorker ?? spawnDetachedWorker;
  const spawnOpts = { scriptPath: options.scriptPath, env: options.env ?? process.env };

  switch (hookEventName) {
    case 'SessionStart':
      return handleSessionStart({
        event,
        config,
        stateDir,
        queueDir,
        codexHome,
        userEmail,
        userId,
        sessionId,
        transcriptPath,
        nowMs,
        sourceIo: options.sourceIo,
        execCodexVersion: options.execCodexVersion,
        spawnFn,
        spawnOpts,
      });

    case 'UserPromptSubmit':
      return handleUserPromptSubmit({
        event,
        refreshIntervalMs: config.refreshIntervalMs,
        stateDir,
        queueDir,
        codexHome,
        userEmail,
        userId,
        sessionId,
        transcriptPath,
        nowMs,
        spawnFn,
        spawnOpts,
      });

    case 'PreToolUse':
      return handlePreToolUse({
        event,
        refreshIntervalMs: config.refreshIntervalMs,
        stateDir,
        queueDir,
        codexHome,
        userEmail,
        userId,
        sessionId,
        transcriptPath,
        nowMs,
        spawnFn,
        spawnOpts,
      });

    case 'PostToolUse':
      return handlePostToolUse({
        event,
        refreshIntervalMs: config.refreshIntervalMs,
        stateDir,
        queueDir,
        codexHome,
        userEmail,
        userId,
        sessionId,
        transcriptPath,
        nowMs,
        spawnFn,
        spawnOpts,
      });

    case 'SessionEnd':
      return handleSessionEnd({
        config,
        stateDir,
        queueIo: options.queueIo,
        now,
      });

    default:
      throw new Error(`unsupported hook_event_name: ${hookEventName}`);
  }
}

async function handleSessionStart({
  event,
  config,
  stateDir,
  queueDir,
  codexHome,
  userEmail,
  userId,
  sessionId,
  transcriptPath,
  nowMs,
  sourceIo,
  execCodexVersion,
  spawnFn,
  spawnOpts,
}) {
  const { identity, transcriptMeta } = resolveIdentity({ userEmail, userId, codexHome, transcriptPath });
  const client = resolveCodexClient({ event, transcriptMeta });
  const clientVersion = resolveCodexVersion({ transcriptMeta, stateDir, execCodexVersion, nowMs });

  let { cache, compiledPolicy } = readPolicyCache(stateDir);

  if (!compiledPolicy) {
    // Cold start: perform one bounded initial fetch (<= 5000ms) with in-memory OAuth token only.
    const io = sourceIo ?? createSourceIo({ timeoutMs: INITIAL_LOAD_TIMEOUT_MS });
    const tokens = { value: null, expiresAt: 0 };
    let loaded;
    try {
      loaded = await fetchPolicy(io, config, tokens, nowMs);
    } catch (error) {
      loaded = { error };
    }
    const applied = applyFetchOutcome(cache, compiledPolicy, loaded, nowMs);
    cache = applied.cache;
    compiledPolicy = applied.compiledPolicy;
  }

  const policyVersion = compiledPolicy ? compiledPolicy.version : null;
  const policySource = policyVersion === null ? 'none' : cache.policy_source;

  cache = writePolicyCache(stateDir, {
    ...cache,
    last_heartbeat: {
      sent: true,
      policy_version: policyVersion,
      policy_source: policySource,
      session_id: sessionId ?? null,
      client,
    },
  });

  const heartbeat = heartbeatRecord({
    timeMs: nowMs,
    policyVersion,
    policySource,
    client,
    identity,
    sessionId,
    clientVersion,
    pluginVersion: MOD_VERSION,
  });

  appendRecordsToQueue(queueDir, {
    sessionId,
    records: [heartbeat],
    otlpLogsUrl: cache.otlp_logs_url,
    nowMs,
  });

  if (isCacheStale(cache, nowMs, config.refreshIntervalMs) || hasPendingQueueRecords(queueDir)) {
    maybeSpawnWorker(spawnFn, spawnOpts);
  }

  return { exitCode: 0, stdout: '' };
}

function handleUserPromptSubmit({
  event,
  refreshIntervalMs,
  stateDir,
  queueDir,
  codexHome,
  userEmail,
  userId,
  sessionId,
  transcriptPath,
  nowMs,
  spawnFn,
  spawnOpts,
}) {
  const { cache, compiledPolicy } = readPolicyCache(stateDir);
  if (!compiledPolicy) {
    if (needsWorkerRefresh(cache, nowMs, refreshIntervalMs)) maybeSpawnWorker(spawnFn, spawnOpts);
    return {
      exitCode: 0,
      stdout: JSON.stringify({ decision: 'block', reason: NOT_LOADED }),
    };
  }

  const promptContent = event.prompt === undefined || event.prompt === null ? '' : event.prompt;
  const verdict = evaluate(compiledPolicy, 'prompt', promptContent, { canRewrite: false });

  if (verdict.violations.length > 0) {
    const { identity, transcriptMeta } = resolveIdentity({ userEmail, userId, codexHome, transcriptPath });
    const client = resolveCodexClient({ event, transcriptMeta });
    const records = buildViolations(verdict.violations, {
      timeMs: nowMs,
      surface: 'prompt',
      policyVersion: compiledPolicy.version,
      client,
      identity,
      sessionId,
    });
    appendRecordsToQueue(queueDir, {
      sessionId,
      records,
      otlpLogsUrl: cache.otlp_logs_url,
      nowMs,
    });
    maybeSpawnWorker(spawnFn, spawnOpts);
  } else if (needsWorkerRefresh(cache, nowMs, refreshIntervalMs) || hasPendingQueueRecords(queueDir)) {
    maybeSpawnWorker(spawnFn, spawnOpts);
  }

  if (verdict.outcome === 'block') {
    const redactionFailedIds = verdict.violations.filter((v) => v.action === 'redaction_failed').map((v) => v.rule_id);
    const hasHardBlock = verdict.violations.some((v) => v.action === 'block');
    const reason =
      !hasHardBlock && redactionFailedIds.length > 0
        ? `Cribl policy version ${compiledPolicy.version} blocked this prompt: ${formatMatchedRules(compiledPolicy, redactionFailedIds)} cannot be redacted in place on Codex.`
        : verdict.reason;
    return {
      exitCode: 0,
      stdout: JSON.stringify({ decision: 'block', reason }),
    };
  }

  return { exitCode: 0, stdout: '' };
}

function handlePreToolUse({
  event,
  refreshIntervalMs,
  stateDir,
  queueDir,
  codexHome,
  userEmail,
  userId,
  sessionId,
  transcriptPath,
  nowMs,
  spawnFn,
  spawnOpts,
}) {
  const { cache, compiledPolicy } = readPolicyCache(stateDir);
  if (!compiledPolicy) {
    if (needsWorkerRefresh(cache, nowMs, refreshIntervalMs)) maybeSpawnWorker(spawnFn, spawnOpts);
    return {
      exitCode: 0,
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: NOT_LOADED,
        },
      }),
    };
  }

  const toolName = nonEmpty(event.tool_name);
  const toolInput = event.tool_input;
  const verdict = evaluate(compiledPolicy, 'tool_input', toolInput);

  let effectiveOutcome = verdict.outcome;
  let effectiveViolations = verdict.violations;
  let effectiveReason = verdict.reason;

  if (effectiveOutcome === 'rewrite' && !isValidRewrittenToolInput(toolName, toolInput, verdict.content)) {
    effectiveOutcome = 'block';
    const redactionFailedIds = verdict.violations.filter((v) => v.action === 'redact').map((v) => v.rule_id);
    effectiveViolations = verdict.violations.map((v) =>
      v.action === 'redact' ? { rule_id: v.rule_id, action: 'redaction_failed' } : v,
    );
    effectiveReason = `Cribl policy version ${compiledPolicy.version} blocked this tool call: it matched ${formatMatchedRules(compiledPolicy, redactionFailedIds)} and the match could not be redacted.`;
  }

  if (effectiveViolations.length > 0) {
    const { identity, transcriptMeta } = resolveIdentity({ userEmail, userId, codexHome, transcriptPath });
    const client = resolveCodexClient({ event, transcriptMeta });
    const records = buildViolations(effectiveViolations, {
      timeMs: nowMs,
      surface: 'tool_input',
      policyVersion: compiledPolicy.version,
      client,
      identity,
      sessionId,
      toolName,
    });
    appendRecordsToQueue(queueDir, {
      sessionId,
      records,
      otlpLogsUrl: cache.otlp_logs_url,
      nowMs,
    });
    maybeSpawnWorker(spawnFn, spawnOpts);
  } else if (needsWorkerRefresh(cache, nowMs, refreshIntervalMs) || hasPendingQueueRecords(queueDir)) {
    maybeSpawnWorker(spawnFn, spawnOpts);
  }

  if (effectiveOutcome === 'block') {
    return {
      exitCode: 0,
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: effectiveReason,
        },
      }),
    };
  }

  if (effectiveOutcome === 'rewrite') {
    return {
      exitCode: 0,
      stdout: JSON.stringify({
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'allow',
          updatedInput: verdict.content,
        },
      }),
    };
  }

  return { exitCode: 0, stdout: '' };
}

function handlePostToolUse({
  event,
  refreshIntervalMs,
  stateDir,
  queueDir,
  codexHome,
  userEmail,
  userId,
  sessionId,
  transcriptPath,
  nowMs,
  spawnFn,
  spawnOpts,
}) {
  const { cache, compiledPolicy } = readPolicyCache(stateDir);
  if (!compiledPolicy) {
    if (needsWorkerRefresh(cache, nowMs, refreshIntervalMs)) maybeSpawnWorker(spawnFn, spawnOpts);
    return {
      exitCode: 0,
      stdout: JSON.stringify({ decision: 'block', reason: NOT_LOADED }),
    };
  }

  const toolName = nonEmpty(event.tool_name);
  const toolResponse = event.tool_response;
  // Direct-mode string tool outputs (<= 64 KB) can redact in place via `continue: false`.
  // Code Mode (`parent_tool_use_id != null`), non-string responses, and oversized rewrites
  // always fail closed with `decision: "block"` (never `continue: false`).
  const isDirectStringResponse = event.parent_tool_use_id == null && typeof toolResponse === 'string';
  const verdict = evaluate(compiledPolicy, 'tool_output', toolResponse, { canRewrite: isDirectStringResponse });

  let effectiveOutcome = verdict.outcome;
  let effectiveViolations = verdict.violations;
  let effectiveReason = verdict.reason;

  if (effectiveOutcome === 'rewrite') {
    if (typeof verdict.content !== 'string' || verdict.content.length > MAX_DIRECT_POST_TOOL_REDACT_CHARS) {
      effectiveOutcome = 'block';
      effectiveViolations = verdict.violations.map((v) =>
        v.action === 'redact' ? { rule_id: v.rule_id, action: 'redaction_failed' } : v,
      );
      effectiveReason = formatBlockReason(compiledPolicy, verdict.violations);
    }
  }

  if (effectiveViolations.length > 0) {
    const { identity, transcriptMeta } = resolveIdentity({ userEmail, userId, codexHome, transcriptPath });
    const client = resolveCodexClient({ event, transcriptMeta });
    const records = buildViolations(effectiveViolations, {
      timeMs: nowMs,
      surface: 'tool_output',
      policyVersion: compiledPolicy.version,
      client,
      identity,
      sessionId,
      toolName,
    });
    appendRecordsToQueue(queueDir, {
      sessionId,
      records,
      otlpLogsUrl: cache.otlp_logs_url,
      nowMs,
    });
    maybeSpawnWorker(spawnFn, spawnOpts);
  } else if (needsWorkerRefresh(cache, nowMs, refreshIntervalMs) || hasPendingQueueRecords(queueDir)) {
    maybeSpawnWorker(spawnFn, spawnOpts);
  }

  if (effectiveOutcome === 'rewrite') {
    return {
      exitCode: 0,
      stdout: JSON.stringify({ continue: false, reason: verdict.content }),
    };
  }

  if (effectiveOutcome === 'block') {
    return {
      exitCode: 0,
      stdout: JSON.stringify({ decision: 'block', reason: effectiveReason }),
    };
  }

  return { exitCode: 0, stdout: '' };
}

async function handleSessionEnd({ config, stateDir, queueIo, now }) {
  const release = acquireWorkerLock(stateDir, now());
  if (!release) {
    // A live detached worker already owns draining the queue.
    return { exitCode: 0, stdout: '' };
  }
  try {
    const { cache } = readPolicyCache(stateDir);
    await drainQueueFiles({
      stateDir,
      otlpUrl: config.otlpEndpoint || cache.otlp_logs_url || '',
      queueIo,
      now,
      maxDurationMs: SESSION_END_FLUSH_TIMEOUT_MS,
    });
  } catch {
    // SessionEnd is best-effort within Codex's 3s hard timeout.
  } finally {
    release();
  }
  return { exitCode: 0, stdout: '' };
}
