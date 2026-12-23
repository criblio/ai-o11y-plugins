// Enforces the Cribl AI Observability policy on prompts and tool calls.
//
// The enforcement hooks (prompt.submit, tool.call) read only the in-memory policy
// and push reports onto an in-memory queue. Fetching the policy, resolving the
// user, and sending or persisting reports run on timers started at session.start.

import {
  applyLogsUrl,
  backoffDelay,
  claimQueuePath,
  createQueueState,
  enqueue,
  evaluate,
  evaluateToolOutput,
  fetchPolicy,
  flushQueue,
  heartbeatRecord,
  initialPolicyState,
  logsUrl,
  nextPolicyState,
  persistQueue,
  queueFileName,
  readConfig,
  REFRESH_INTERVAL_MS,
  restoreQueue,
  violationRecord,
} from './core.bundle.js';
import {
  claudeConfigFile,
  identityFromConfigFile,
  identityFromSession,
  mergeIdentity,
  queueDirectory,
} from './identity.js';

export const CLIENT = 'claude_code';
export const MOD_VERSION = '0.1.2';
export const NOT_LOADED = "Cribl policy hasn't loaded, so this was blocked.";
export const FLUSH_INTERVAL_MS = 5000;
/** The longest the first prompt or tool call waits for the session's first policy load. */
export const INITIAL_LOAD_WAIT_MS = 5000;

/** Tool event keys that are not the tool's arguments. */
const RESERVED_TOOL_KEYS = new Set(['tool', 'tool_use_id', 'agentId', 'consent', 'requestMeta']);

let config = readConfig({});
let policyState = initialPolicyState();
let tokens = { value: null, expiresAt: 0 };
let queue = createQueueState();
let session = { id: undefined, claudeCodeVersion: undefined, identity: {}, queueDir: null, queuePath: null };
let timers = [];
let isRefreshing = false;
/** Failed loads in a row that are being retried on the short backoff, and the timer for the next one. */
let retryAttempts = 0;
let retryTimer = null;
/** Whether the not-loaded toast was shown in the current not-loaded period; reset by a successful load. */
let announced = false;
/** Whether this session has already reported that no logs URL is known. */
let reportsUnconfiguredAnnounced = false;
/** The last heartbeat enqueued in this session, so refreshes only emit on version or source transitions. */
let lastHeartbeat = { sent: false, policyVersion: null, policySource: 'none' };
/**
 * The session's first policy load, which the first prompt or tool call may wait for. It begins when session.start
 * runs and ends when that first attempt finishes, whether it succeeded or not. A hook that gives up waiting marks
 * it so that later hooks block at once instead of each waiting again.
 * @typedef {{ started: boolean, done: boolean, gaveUp: boolean, promise: Promise<void>, settle: () => void }} InitialLoad
 */
/** @type {InitialLoad} */
let initialLoad = newInitialLoad();

/** @returns {InitialLoad} */
function newInitialLoad() {
  let resolve = () => {};
  const promise = new Promise((done) => {
    resolve = done;
  });
  const state = {
    started: false,
    done: false,
    gaveUp: false,
    promise,
    settle: () => {
      state.done = true;
      resolve();
    },
  };
  return state;
}

export function register(on, options) {
  config = readConfig(options);
  policyState = initialPolicyState();
  tokens = { value: null, expiresAt: 0 };
  queue = createQueueState();
  session = { id: undefined, claudeCodeVersion: undefined, identity: {}, queueDir: null, queuePath: null };
  timers = [];
  isRefreshing = false;
  retryAttempts = 0;
  retryTimer = null;
  announced = false;
  reportsUnconfiguredAnnounced = false;
  lastHeartbeat = { sent: false, policyVersion: null, policySource: 'none' };
  initialLoad = newInitialLoad();

  on('session.start', onSessionStart);
  on('session.end', onSessionEnd);
  on('prompt.submit', onPromptSubmit).catch(onPromptSubmitFailed);
  on('tool.call', onToolCall).catch(onToolCallFailed);
}

async function onSessionStart($, e, next) {
  for (const timer of timers) timer.cancel();
  if (retryTimer) retryTimer.cancel();
  retryTimer = null;
  initialLoad.started = true;
  timers = [
    $.clock.after(0, () => initialize($)),
    $.clock.every(config.refreshIntervalMs, () => refreshPolicy($)),
    $.clock.every(FLUSH_INTERVAL_MS, () => flushReports($)),
  ];
  return next(e);
}

async function onSessionEnd($, e, next) {
  // The id read at start can be stale; reports saved now belong to the current one.
  try {
    const id = await $.session.id();
    if (id && id !== session.id) {
      session.id = id;
      queue.previousOwner = queue.owner;
      queue.owner = id;
      queue.dirty = true;
    }
  } catch {
    // Keep the id read at start.
  }
  const path = queue.path ?? session.queuePath;
  if (path && queue.dirty) {
    try {
      queue.path = await persistQueue(queueIo($), queue, path, await clockNow($));
    } catch {
      $.ui.log('could not save unsent Cribl policy reports', { to: 'debug' });
    }
  }
  return next(e);
}

/**
 * Lets the session's first policy load finish before the first prompt or tool call is judged, so a prompt sent as
 * the session opens is checked rather than blocked as "not loaded". This is the only place a hook waits on the
 * network. It waits only while nothing has loaded, only for the load session.start began, and at most
 * INITIAL_LOAD_WAIT_MS once per session. A load that fails or runs out the wait still leaves the hook to block.
 */
async function awaitInitialLoad($) {
  if (policyState.policy || !initialLoad.started || initialLoad.done || initialLoad.gaveUp) return;
  let timer;
  const expired = new Promise((resolve) => {
    timer = $.clock.after(INITIAL_LOAD_WAIT_MS, resolve);
  });
  try {
    await Promise.race([initialLoad.promise, expired]);
  } finally {
    timer.cancel();
  }
  if (!initialLoad.done) initialLoad.gaveUp = true;
}

async function onPromptSubmit($, e, next) {
  await awaitInitialLoad($);
  const policy = policyState.policy;
  if (!policy) return { drop: NOT_LOADED };
  const verdict = evaluate(policy, 'prompt', e.text, { canRewrite: !e.command });
  report(verdict.violations, 'prompt', policy.version);
  if (verdict.outcome === 'block') return { drop: verdict.reason };
  if (verdict.outcome === 'rewrite') {
    await announcePromptRedacted($, verdict.violations);
    return next({ ...e, text: verdict.content });
  }
  return next(e);
}

export async function onPromptSubmitFailed($, e, next) {
  if (next.called) return next(e);
  return { drop: failedReason(next.error) };
}

async function onToolCall($, e, next) {
  await awaitInitialLoad($);
  const inputPolicy = policyState.policy;
  if (!inputPolicy) return { deny: NOT_LOADED };
  const toolName = e.tool;
  const input = evaluate(inputPolicy, 'tool_input', toolArguments(e));
  report(input.violations, 'tool_input', inputPolicy.version, toolName);
  if (input.outcome === 'block') return { deny: input.reason };

  const result = await next(input.outcome === 'rewrite' ? rebuildToolEvent(e, input.content) : e);
  if (!result || result.deny !== undefined) return result;

  const outputPolicy = policyState.policy;
  if (!outputPolicy) return { deny: NOT_LOADED };
  const output = evaluateToolOutput(outputPolicy, result);
  report(output.violations, 'tool_output', outputPolicy.version, toolName);
  if (output.outcome === 'block') return { deny: output.reason };
  if (output.outcome === 'rewrite') {
    // The context entries go back as they came: a hook may not change or drop them.
    const redacted = /** @type {{ result: unknown }} */ (output.content);
    return result.context === undefined
      ? { result: redacted.result }
      : { result: redacted.result, context: result.context };
  }
  return result;
}

export async function onToolCallFailed($, e, next) {
  // A deny after next() has run withholds the tool's result, so this holds either way.
  return { deny: failedReason(next.error) };
}

function failedReason(error) {
  const kind = error && error.kind ? error.kind : 'error';
  return `The Cribl policy check failed (${kind}), so this was blocked.`;
}

function toolArguments(e) {
  const args = {};
  for (const [key, value] of Object.entries(e)) {
    if (!RESERVED_TOOL_KEYS.has(key)) args[key] = value;
  }
  return args;
}

/** The call as the tool will get it: the engine's reserved keys, then the (rewritten) arguments. */
function rebuildToolEvent(e, args) {
  const kept = {};
  for (const [key, value] of Object.entries(e)) {
    if (RESERVED_TOOL_KEYS.has(key)) kept[key] = value;
  }
  return { ...kept, ...args };
}

function report(violations, surface, policyVersion, toolName) {
  const timeMs = Date.now();
  for (const violation of violations) {
    enqueue(
      queue,
      violationRecord({
        timeMs,
        ruleId: violation.rule_id,
        action: violation.action,
        surface,
        policyVersion,
        client: CLIENT,
        identity: session.identity,
        sessionId: session.id,
        toolName,
      }),
    );
  }
}

async function recordHeartbeat($) {
  const policyVersion = policyState.policy ? policyState.policy.version : null;
  const policySource = policyVersion == null ? 'none' : policyState.source;
  enqueue(
    queue,
    heartbeatRecord({
      timeMs: await clockNow($),
      policyVersion,
      policySource,
      client: CLIENT,
      identity: session.identity,
      sessionId: session.id,
      claudeCodeVersion: session.claudeCodeVersion,
      pluginVersion: MOD_VERSION,
    }),
  );
  lastHeartbeat = { sent: true, policyVersion, policySource };
}

async function initialize($) {
  try {
    try {
      session.id = await $.session.id();
    } catch {
      session.id = undefined;
    }
    try {
      session.claudeCodeVersion = (await $.session.version()).version;
    } catch {
      session.claudeCodeVersion = undefined;
    }
    session.identity = await resolveIdentity($);
    // Load the policy first: listing and reading queue files must not delay it.
    await refreshPolicy($);
  } finally {
    // Identity is resolved first on purpose: a prompt held for this load is attributed to the user.
    initialLoad.settle();
  }
  await openQueue($);
  await recordHeartbeat($);
  await flushReports($);
}

async function resolveIdentity($) {
  let fromSession = {};
  try {
    fromSession = identityFromSession(await $.session.identity());
  } catch {
    // Denied to a user-installed mod, or a build without the method.
  }
  let fromFile = {};
  try {
    const path = claudeConfigFile(await $.env.get('CLAUDE_CONFIG_DIR'), await homeDirectory($));
    if (path) fromFile = identityFromConfigFile(await $.fs.read(path));
  } catch {
    // No login record: reports go out without that identity.
  }
  return mergeIdentity(fromSession, fromFile);
}

async function homeDirectory($) {
  return (await $.env.get('HOME')) || (await $.env.get('USERPROFILE'));
}

async function openQueue($) {
  try {
    session.queueDir = queueDirectory(await $.env.get('CLAUDE_CONFIG_DIR'), await homeDirectory($));
  } catch {
    session.queueDir = null;
  }
  if (!session.queueDir) return;
  const ownName = queueFileName(session.id);
  const owner = session.id || ownName.replace(/\.json$/, '');
  queue.owner = owner;
  session.queuePath = `${session.queueDir}/${ownName}`;
  try {
    const nowMs = await clockNow($);
    const where = { dir: session.queueDir, ownName, owner, nowMs };
    const restored = await restoreQueue(queueIo($), queue, where);
    session.queuePath = await claimQueuePath(queueIo($), queue, where);
    if (restored) $.ui.log(`restored ${restored} unsent Cribl policy reports`, { to: 'debug' });
  } catch {
    // Nothing to restore.
  }
}

async function refreshPolicy($) {
  if (isRefreshing) return;
  isRefreshing = true;
  let retry = false;
  try {
    let loaded;
    try {
      loaded = await fetchPolicy(sourceIo($), config, tokens, await clockNow($));
    } catch (error) {
      loaded = { error };
    }
    policyState = nextPolicyState(policyState, loaded);
    if (!('error' in loaded)) applyLogsUrl(queue, loaded.otlpLogsUrl ?? null);
    if (policyState.lastError) $.ui.log(`Cribl policy load: ${policyState.lastError}`, { to: 'debug' });
    // Without a policy everything is blocked, so retry soon; a rejected token is
    // retried soon too, since the next attempt gets a fresh one.
    const authRejected = 'error' in loaded && [401, 403].includes(loaded.error && loaded.error.status);
    retry = !policyState.policy || authRejected;
  } finally {
    isRefreshing = false;
  }
  if (retry) scheduleRetry($);
  else cancelRetry();
  const currentVersion = policyState.policy ? policyState.policy.version : null;
  const currentSource = currentVersion == null ? 'none' : policyState.source;
  if (
    lastHeartbeat.sent &&
    (currentVersion !== lastHeartbeat.policyVersion || currentSource !== lastHeartbeat.policySource)
  ) {
    await recordHeartbeat($);
  }
  await announce($);
}

function scheduleRetry($) {
  if (retryTimer) retryTimer.cancel();
  retryAttempts += 1;
  retryTimer = $.clock.after(backoffDelay(retryAttempts), () => {
    retryTimer = null;
    return refreshPolicy($);
  });
}

function cancelRetry() {
  if (retryTimer) retryTimer.cancel();
  retryTimer = null;
  retryAttempts = 0;
}

async function announcePromptRedacted($, violations) {
  const ruleIds = violations.filter((v) => v.action === 'redact').map((v) => v.rule_id);
  if (ruleIds.length === 0) return;
  try {
    await $.ui.toast(`Cribl policy redacted sensitive content before sending (${ruleIds.join(', ')}).`);
  } catch {
    // No surface to show it on; redaction still applies to the prompt sent to the model.
  }
}

async function announceReportsUnconfigured($) {
  if (reportsUnconfiguredAnnounced) return;
  reportsUnconfiguredAnnounced = true;
  try {
    await $.ui.toast('Cribl policy reports are not being sent because the OTLP logs URL is not configured.');
  } catch {
    // No surface to show it on.
  }
}

/** Tells the user once per not-loaded period that prompts and tool calls are blocked, and when that ends. */
async function announce($) {
  const isLoaded = Boolean(policyState.policy);
  // Shown already in this not-loaded period, or loaded with nothing to take back.
  if (isLoaded !== announced) return;
  announced = !isLoaded;
  const text = isLoaded
    ? `Cribl policy version ${policyState.policy.version} loaded.`
    : `Cribl policy hasn't loaded (${policyState.lastError || 'it has not loaded yet'}), so prompts and tool calls are blocked.`;
  try {
    await $.ui.toast(text);
  } catch {
    // No surface to show it on; the debug log has the reason.
  }
}

async function flushReports($) {
  const url = logsUrl(config.otlpEndpoint || queue.otlpLogsUrl || '');
  if (!url) await announceReportsUnconfigured($);
  await flushQueue(queueIo($), queue, {
    url,
    path: queue.path ?? session.queuePath,
    nowMs: await clockNow($),
    modVersion: MOD_VERSION,
  });
}

async function clockNow($) {
  try {
    return await $.clock.now();
  } catch {
    return Date.now();
  }
}

function sourceIo($) {
  return {
    fetch: (url, init) => $.http.fetch(url, init),
    readFile: (path) => $.fs.read(path),
  };
}

function queueIo($) {
  return {
    read: (path) => $.fs.read(path),
    write: (path, text) => $.fs.write(path, text),
    list: (dir) => $.fs.list(dir),
    post: (url, body) => $.http.fetch(url, { method: 'POST', headers: { 'content-type': 'application/json' }, body }),
  };
}
