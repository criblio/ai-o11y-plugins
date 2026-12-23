// GENERATED FILE — DO NOT EDIT DIRECTLY.
// Built from packages/policy-core/src/index.js via `npm run build` in packages/claude.

// ../policy-core/src/schema.js
var POLICY_SCHEMA_VERSION = 1;
var POLICY_SURFACES = Object.freeze(['prompt', 'tool_input', 'tool_output']);
var POLICY_ACTIONS = Object.freeze(['off', 'detect', 'redact', 'block']);
var DOCUMENT_KEYS = ['schema_version', 'version', 'audience', 'generated_at', 'generated_by', 'rules'];
var RULE_KEYS = ['rule_id', 'description', 'pattern', 'flags', 'context_keywords', 'actions'];
var KEYWORD_KEYS = ['keyword', 'placement'];
var REGEX_FLAGS = /^[dgimsuvy]*$/;
var PolicyError = class extends Error {
  constructor(message) {
    super(message);
    this.name = 'PolicyError';
  }
};
var PolicyValidationError = class extends PolicyError {
  constructor(message) {
    super(message);
    this.name = 'PolicyValidationError';
  }
};
function fail(message) {
  throw new PolicyValidationError(message);
}
function isRecord(value) {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}
function assertKeys(value, allowed, where) {
  const unknown = Object.keys(value).filter((key) => !allowed.includes(key));
  if (unknown.length > 0) fail(`${where} has unknown field(s): ${unknown.join(', ')}`);
}
function parseKeyword(value, where) {
  if (!isRecord(value)) fail(`${where} must be an object`);
  assertKeys(value, KEYWORD_KEYS, where);
  if (typeof value.keyword !== 'string' || !value.keyword) fail(`${where}.keyword must be a non-empty string`);
  if (value.placement === void 0) return { keyword: value.keyword };
  if (typeof value.placement !== 'string') fail(`${where}.placement must be a string`);
  return { keyword: value.keyword, placement: value.placement };
}
function parseActions(value, where) {
  if (!isRecord(value)) fail(`${where} must be an object`);
  assertKeys(value, POLICY_SURFACES, where);
  const actions = {};
  for (const surface of POLICY_SURFACES) {
    const action = value[surface];
    if (typeof action !== 'string' || !POLICY_ACTIONS.includes(action)) {
      fail(`${where}.${surface} must be one of ${POLICY_ACTIONS.join(', ')}`);
    }
    actions[surface] = action;
  }
  return actions;
}
function parseRule(value, index) {
  const where = `rules[${index}]`;
  if (!isRecord(value)) fail(`${where} must be an object`);
  assertKeys(value, RULE_KEYS, where);
  const { rule_id, description, pattern, flags, context_keywords } = value;
  if (typeof rule_id !== 'string' || !rule_id.trim()) fail(`${where}.rule_id must be a non-empty string`);
  if (description !== null && typeof description !== 'string') fail(`${where}.description must be a string or null`);
  if (typeof pattern !== 'string' || !pattern) fail(`${where}.pattern must be a non-empty string`);
  if (typeof flags !== 'string' || !REGEX_FLAGS.test(flags) || new Set(flags).size !== flags.length) {
    fail(`${where}.flags must be distinct JavaScript regex flags`);
  }
  try {
    new RegExp(pattern, flags);
  } catch (error) {
    fail(`${where}.pattern does not compile: ${error instanceof Error ? error.message : String(error)}`);
  }
  if (!Array.isArray(context_keywords)) fail(`${where}.context_keywords must be an array`);
  const actions = parseActions(value.actions, `${where}.actions`);
  if (POLICY_SURFACES.every((surface) => actions[surface] === 'off')) {
    fail(`${where} has every surface off; a saved policy lists only enforced rules`);
  }
  return {
    rule_id,
    description,
    pattern,
    flags,
    context_keywords: context_keywords.map((keyword, i) => parseKeyword(keyword, `${where}.context_keywords[${i}]`)),
    actions,
  };
}
function parsePolicyDocument(value) {
  if (!isRecord(value)) fail('policy document must be an object');
  assertKeys(value, DOCUMENT_KEYS, 'policy document');
  const { schema_version, version, audience, generated_at, generated_by, rules } = value;
  if (schema_version !== POLICY_SCHEMA_VERSION) fail(`schema_version must be ${POLICY_SCHEMA_VERSION}`);
  if (typeof version !== 'number' || !Number.isSafeInteger(version) || version < 1) {
    fail('version must be a positive integer');
  }
  if (audience !== 'org') fail("audience must be 'org'");
  if (typeof generated_at !== 'string' || Number.isNaN(Date.parse(generated_at))) {
    fail('generated_at must be an ISO 8601 timestamp');
  }
  if (generated_by !== null && typeof generated_by !== 'string') fail('generated_by must be a string or null');
  if (!Array.isArray(rules)) fail('rules must be an array');
  const parsed = rules.map(parseRule);
  const seen = /* @__PURE__ */ new Set();
  for (const rule of parsed) {
    if (seen.has(rule.rule_id)) fail(`rule_id ${rule.rule_id} appears more than once`);
    seen.add(rule.rule_id);
  }
  return {
    schema_version: POLICY_SCHEMA_VERSION,
    version,
    audience: 'org',
    generated_at,
    generated_by,
    rules: parsed,
  };
}
var validatePolicyDocument = parsePolicyDocument;

// ../policy-core/src/policy.js
var SURFACES = POLICY_SURFACES;
var ACTIONS = POLICY_ACTIONS;
var STRENGTH = { off: 0, detect: 1, redact: 2, block: 3 };
var MAX_SCAN_DEPTH = 64;
var MAX_SCAN_STRINGS = 5e4;
var MAX_SCAN_CHARS = 2e6;
var ScanLimitError = class extends Error {
  constructor(message) {
    super(message);
    this.name = 'ScanLimitError';
  }
};
var RedactionConflict = class extends Error {
  constructor(message) {
    super(message);
    this.name = 'RedactionConflict';
  }
};
function redactionToken(ruleId) {
  return `[redacted:${ruleId}]`;
}
function parsePolicyResponse(value) {
  if (isObject(value) && value.status === 'none' && !('rules' in value)) return { kind: 'none' };
  return { kind: 'document', document: parsePolicyDocument(value) };
}
function compilePolicy(document) {
  const rules = document.rules.map((rule) => {
    const base = [...new Set(rule.flags)].filter((flag) => flag !== 'g' && flag !== 'y').join('');
    let test;
    let replace;
    try {
      test = new RegExp(rule.pattern, base);
      replace = new RegExp(rule.pattern, `${base}g`);
    } catch (error) {
      throw new PolicyError(
        `rule ${rule.rule_id} does not compile: ${error instanceof Error ? error.message : String(error)}`,
      );
    }
    return { rule_id: rule.rule_id, description: rule.description, actions: { ...rule.actions }, test, replace };
  });
  return { version: document.version, rules };
}
function collectStrings(value, options = {}) {
  const out = [];
  let chars = 0;
  walk(value, 0, options.structural === true);
  return out;
  function add(text) {
    if (out.length >= MAX_SCAN_STRINGS) throw new ScanLimitError('too many strings to scan');
    chars += text.length;
    if (chars > MAX_SCAN_CHARS) throw new ScanLimitError('content is too large to scan');
    out.push(text);
  }
  function walk(node, depth, skipKeys) {
    if (typeof node === 'string') {
      add(node);
      return;
    }
    if (node === null || typeof node !== 'object') return;
    if (depth >= MAX_SCAN_DEPTH) throw new ScanLimitError('content is nested too deeply to scan');
    if (Array.isArray(node)) {
      for (const child of node) walk(child, depth + 1, false);
      return;
    }
    for (const [key, child] of Object.entries(node)) {
      if (!skipKeys) add(key);
      walk(child, depth + 1, false);
    }
  }
}
function redactValue(value, rules, options = {}) {
  return redactNode(value, rules, options.structural === true);
}
function redactNode(value, rules, skipKeys) {
  if (typeof value === 'string') return redactText(value, rules);
  if (value === null || typeof value !== 'object') return value;
  if (Array.isArray(value)) return value.map((item) => redactNode(item, rules, false));
  const names = /* @__PURE__ */ new Set();
  const entries = Object.entries(value).map(([key, item]) => {
    const name = skipKeys ? key : redactText(key, rules);
    if (names.has(name)) throw new RedactionConflict('two keys would be redacted to the same key');
    names.add(name);
    return [name, redactNode(item, rules, false)];
  });
  return Object.fromEntries(entries);
}
function redactText(text, rules) {
  const spans = [];
  rules.forEach((rule, order) => {
    rule.replace.lastIndex = 0;
    for (const match of text.matchAll(rule.replace)) {
      if (match[0].length > 0) spans.push({ start: match.index, end: match.index + match[0].length, order, rule });
    }
  });
  if (!spans.length) return text;
  spans.sort((a, b) => a.start - b.start || a.order - b.order);
  let out = '';
  let cursor = 0;
  let i = 0;
  while (i < spans.length) {
    const first = spans[i];
    let end = first.end;
    let j = i + 1;
    while (j < spans.length && spans[j].start < end) {
      end = Math.max(end, spans[j].end);
      j += 1;
    }
    out += text.slice(cursor, first.start) + redactionToken(first.rule.rule_id);
    cursor = end;
    i = j;
  }
  return out + text.slice(cursor);
}
function matchedSubstrings(rules, strings) {
  const found = /* @__PURE__ */ new Set();
  for (const rule of rules) {
    for (const text of strings) {
      rule.replace.lastIndex = 0;
      for (const match of text.matchAll(rule.replace)) if (match[0]) found.add(match[0]);
    }
  }
  return found;
}
function matchRules(policy, surface, strings, include = (action) => action !== 'off') {
  return policy.rules.filter((rule) => include(rule.actions[surface]) && strings.some((text) => rule.test.test(text)));
}
function evaluate(policy, surface, content, options = {}) {
  const canRewrite = options.canRewrite !== false;
  const label = options.label ?? surfaceLabel(surface);
  const scan = { structural: options.structural === true };
  const matched = matchRules(policy, surface, collectStrings(content, scan));
  if (!matched.length) return { outcome: 'pass', violations: [] };
  const strongest = matched.reduce((best, rule) => Math.max(best, STRENGTH[rule.actions[surface]]), 0);
  const own = (rule) => ({ rule_id: rule.rule_id, action: rule.actions[surface] });
  if (strongest === STRENGTH.block) {
    const blockers = matched.filter((rule) => rule.actions[surface] === 'block');
    return {
      outcome: 'block',
      reason: blockReason(policy.version, label, blockers),
      violations: matched.map(own),
    };
  }
  if (strongest === STRENGTH.redact) {
    const redactors = matched.filter((rule) => rule.actions[surface] === 'redact');
    const target = 'redactTarget' in options ? options.redactTarget : content;
    let redacted;
    let failed = !canRewrite;
    if (!failed) {
      try {
        redacted = redactValue(target, redactors, scan);
        const strong = (action) => action === 'redact' || action === 'block';
        failed = matchRules(policy, surface, collectStrings(redacted, scan), strong).length > 0;
        if (!failed && options.derived) {
          const known = matchedSubstrings(redactors, collectStrings(target, scan));
          const seen = matchedSubstrings(
            redactors,
            options.derived.filter((text) => typeof text === 'string'),
          );
          failed = [...seen].some((text) => !known.has(text));
        }
        if (!failed && options.fixed !== void 0) {
          failed = matchedSubstrings(redactors, collectStrings(options.fixed)).size > 0;
        }
      } catch (error) {
        if (!(error instanceof RedactionConflict)) throw error;
        failed = true;
      }
    }
    if (failed) {
      return {
        outcome: 'block',
        reason: redactionFailedReason(policy.version, label, redactors),
        violations: matched.map((rule) =>
          rule.actions[surface] === 'redact' ? { rule_id: rule.rule_id, action: 'redaction_failed' } : own(rule),
        ),
      };
    }
    return { outcome: 'rewrite', content: redacted, violations: matched.map(own) };
  }
  return { outcome: 'pass', violations: matched.map(own) };
}
function evaluateToolOutput(policy, toolResult) {
  const { text, result, context } = toolResult;
  return evaluate(
    policy,
    'tool_output',
    { text, result, context },
    {
      canRewrite: !toolResult.isError,
      structural: true,
      redactTarget: { result },
      derived: [text],
      fixed: context,
    },
  );
}
function surfaceLabel(surface) {
  if (surface === 'prompt') return 'this prompt';
  if (surface === 'tool_input') return 'this tool call';
  return 'this tool result';
}
function ruleList(rules) {
  return rules.map((rule) => (rule.description ? `${rule.rule_id} (${rule.description})` : rule.rule_id)).join(', ');
}
function blockReason(version, label, rules) {
  return `Cribl policy version ${version} blocked ${label}: it matched ${ruleList(rules)}.`;
}
function redactionFailedReason(version, label, rules) {
  return `Cribl policy version ${version} blocked ${label}: it matched ${ruleList(rules)} and the match could not be redacted.`;
}
function isObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}

// ../policy-core/src/events.js
var SERVICE_NAME = 'cribl-ai-o11y-policy';
var SCOPE_NAME = 'cribl-ai-o11y-policy';
var DEFAULT_CLIENT = 'claude_code';
var VIOLATION_BODY = 'cribl.policy.violation';
var HEARTBEAT_BODY = 'cribl.policy.heartbeat';
function resolveClient(client) {
  return typeof client === 'string' && client.trim() ? client.trim() : DEFAULT_CLIENT;
}
function violationRecord(fields) {
  const attributes = {
    rule_id: fields.ruleId,
    action: fields.action,
    surface: fields.surface,
    policy_version: fields.policyVersion,
    client: resolveClient(fields.client),
    ...identityAttributes(fields.identity, fields.sessionId),
  };
  if (fields.surface !== 'prompt' && fields.toolName) attributes['tool.name'] = fields.toolName;
  return { timeMs: fields.timeMs, body: VIOLATION_BODY, attributes };
}
function heartbeatRecord(fields) {
  const pluginVersion = fields.pluginVersion ?? fields.modVersion;
  const attributes = {
    policy_version: fields.policyVersion ?? 'none',
    client: resolveClient(fields.client),
    ...identityAttributes(fields.identity, fields.sessionId),
    'plugin.version': pluginVersion,
    policy_source: fields.policyVersion == null ? 'none' : fields.policySource,
  };
  if (fields.claudeCodeVersion) attributes['claude_code.version'] = fields.claudeCodeVersion;
  if (fields.clientVersion) attributes['client.version'] = fields.clientVersion;
  return { timeMs: fields.timeMs, body: HEARTBEAT_BODY, attributes };
}
function identityAttributes(identity, sessionId) {
  const attributes = {};
  if (identity && identity.email) attributes['user.email'] = identity.email;
  if (identity && identity.id) attributes['user.id'] = identity.id;
  if (sessionId) attributes['session.id'] = sessionId;
  return attributes;
}
function logsUrl(endpoint) {
  const base = String(endpoint ?? '')
    .trim()
    .replace(/\/+$/, '');
  if (!base) return '';
  if (base.endsWith('/v1/logs')) return base;
  return `${base}/v1/logs`;
}
function toOtlpLogs(records, pluginVersion) {
  return {
    resourceLogs: [
      {
        resource: { attributes: [{ key: 'service.name', value: { stringValue: SERVICE_NAME } }] },
        scopeLogs: [
          {
            scope: { name: SCOPE_NAME, version: pluginVersion },
            logRecords: records.map(encodeRecord),
          },
        ],
      },
    ],
  };
}
function encodeRecord(record) {
  const nanos = `${Math.round(record.timeMs)}000000`;
  const isViolation = record.body === VIOLATION_BODY;
  return {
    timeUnixNano: nanos,
    observedTimeUnixNano: nanos,
    severityNumber: isViolation ? 13 : 9,
    severityText: isViolation ? 'WARN' : 'INFO',
    body: { stringValue: record.body },
    attributes: Object.entries(record.attributes).map(([key, value]) => ({ key, value: encodeValue(value) })),
  };
}
function encodeValue(value) {
  if (typeof value === 'number' && Number.isInteger(value)) return { intValue: String(value) };
  if (typeof value === 'number') return { doubleValue: value };
  return { stringValue: String(value) };
}

// ../policy-core/src/queue.js
var QUEUE_LIMIT = 1e3;
var BATCH_SIZE = 100;
var MAX_BATCHES_PER_FLUSH = 10;
var BACKOFF_BASE_MS = 5e3;
var BACKOFF_MAX_MS = 5 * 60 * 1e3;
var STALE_MS = 15 * 60 * 1e3;
var TOUCH_MS = 5 * 60 * 1e3;
var FILE_FORMAT = 1;
var PERMANENT_STATUSES = /* @__PURE__ */ new Set([400, 413, 422]);
function createQueueState() {
  return {
    records: [],
    attempts: 0,
    nextAttemptAt: 0,
    dirty: false,
    sending: false,
    owner: void 0,
    previousOwner: void 0,
    path: null,
    lastWriteAt: 0,
    ownFile: null,
    spare: null,
    otlpLogsUrl: null,
  };
}
function enqueue(state, record) {
  state.records.push(record);
  if (state.records.length > QUEUE_LIMIT) state.records.splice(0, state.records.length - QUEUE_LIMIT);
  state.dirty = true;
}
function backoffDelay(attempts) {
  return Math.min(BACKOFF_MAX_MS, BACKOFF_BASE_MS * 2 ** Math.max(0, attempts - 1));
}
function encodeQueueFile(records, nowMs, owner, otlpLogsUrl) {
  const file = { format: FILE_FORMAT, updatedAt: nowMs, owner, records };
  if (typeof otlpLogsUrl === 'string' && otlpLogsUrl) file.otlpLogsUrl = otlpLogsUrl;
  return JSON.stringify(file);
}
function decodeQueueFile(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return null;
  }
  if (!parsed || parsed.format !== FILE_FORMAT || !Array.isArray(parsed.records)) return null;
  const records = parsed.records.filter(isRecord2);
  return {
    updatedAt: Number(parsed.updatedAt) || 0,
    owner: typeof parsed.owner === 'string' ? parsed.owner : void 0,
    otlpLogsUrl: typeof parsed.otlpLogsUrl === 'string' && parsed.otlpLogsUrl ? parsed.otlpLogsUrl : null,
    records,
  };
}
function isRecord2(value) {
  return (
    value !== null &&
    typeof value === 'object' &&
    typeof value.timeMs === 'number' &&
    typeof value.body === 'string' &&
    value.attributes !== null &&
    typeof value.attributes === 'object'
  );
}
function queueFileName(sessionId) {
  const safe = sessionId ? String(sessionId).replace(/[^A-Za-z0-9_-]/g, '-') : `session-${randomSuffix()}`;
  return `${safe}.json`;
}
function randomSuffix() {
  return Math.random().toString(16).slice(2, 10).padEnd(8, '0');
}
async function restoreQueue(io, state, where) {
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
    const isOwn = entry.name === where.ownName || (where.owner !== void 0 && file.owner === where.owner);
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
        await io.write(path, encodeQueueFile([], where.nowMs, void 0, file.otlpLogsUrl));
      } catch {}
    }
    if (!state.spare) state.spare = entry.name;
  }
  if (restored.length) {
    restored.sort((a, b) => a.timeMs - b.timeMs);
    state.records = [...restored, ...state.records].slice(-QUEUE_LIMIT);
    state.dirty = true;
  }
  if (!state.otlpLogsUrl) {
    const adopted = ownUrl || staleUrl;
    if (adopted) {
      state.otlpLogsUrl = adopted;
      state.dirty = true;
    }
  }
  return restored.length;
}
async function claimQueuePath(io, state, where) {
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
async function persistQueue(io, state, path, nowMs, options = {}) {
  if (state.owner === void 0) {
    await writeQueue(io, state, path, nowMs);
    return path;
  }
  let target = path;
  if (!options.claim && !isOwnedBy(state, await ownerOf(io, target))) target = uniquePath(target, state.owner);
  await writeQueue(io, state, target, nowMs);
  const after = await ownerOf(io, target);
  if (after !== void 0 && after !== state.owner) {
    target = options.fallback ?? uniquePath(target, state.owner);
    await writeQueue(io, state, target, nowMs);
  }
  return target;
}
async function writeQueue(io, state, path, nowMs) {
  const snapshot = state.records.slice();
  state.dirty = false;
  try {
    await io.write(path, encodeQueueFile(snapshot, nowMs, state.owner, state.otlpLogsUrl));
  } catch (error) {
    state.dirty = true;
    throw error;
  }
  state.lastWriteAt = nowMs;
}
async function ownerOf(io, path) {
  let text;
  try {
    text = await io.read(path);
  } catch {
    return void 0;
  }
  const file = decodeQueueFile(text);
  if (!file) return void 0;
  return file.owner === void 0 ? null : file.owner;
}
function isOwnedBy(state, owner) {
  return owner === void 0 || owner === null || owner === state.owner || owner === state.previousOwner;
}
function uniquePath(path, owner) {
  const dir = path.slice(0, path.lastIndexOf('/'));
  return `${dir}/${queueFileName(owner).replace(/\.json$/, '')}-${randomSuffix()}.json`;
}
async function flushQueue(io, state, options) {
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
      } catch {}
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

// ../policy-core/src/source.js
var DEFAULT_AUTH_URL = 'https://login.cribl.cloud/oauth/token';
var DEFAULT_AUTH_AUDIENCE = 'https://api.cribl.cloud';
var DEFAULT_REFRESH_MINUTES = 30;
var MIN_REFRESH_MINUTES = 5;
var MAX_REFRESH_MINUTES = 1440;
var REFRESH_INTERVAL_MS = DEFAULT_REFRESH_MINUTES * 60 * 1e3;
var DEFAULT_POLICY_MACRO = 'ai_o11y_policy';
var TOKEN_EARLY_MS = 60 * 1e3;
function parseRefreshIntervalMs(value) {
  let num = NaN;
  if (typeof value === 'number') {
    num = value;
  } else if (typeof value === 'string' && value.trim()) {
    num = Number(value.trim());
  }
  if (!Number.isFinite(num) || num <= 0) return REFRESH_INTERVAL_MS;
  const clamped = Math.min(MAX_REFRESH_MINUTES, Math.max(MIN_REFRESH_MINUTES, Math.round(num)));
  return clamped * 60 * 1e3;
}
function readConfig(options) {
  const text = (key, fallback = '') => {
    const value = options && typeof options[key] === 'string' ? options[key].trim() : '';
    return value || fallback;
  };
  return {
    apiUrl: text('cribl_api_url').replace(/\/+$/, ''),
    policyMacro: text('cribl_policy_macro', DEFAULT_POLICY_MACRO),
    clientId: text('cribl_client_id'),
    clientSecret: options && typeof options.cribl_client_secret === 'string' ? options.cribl_client_secret : '',
    authUrl: text('cribl_auth_url', DEFAULT_AUTH_URL),
    authAudience: text('cribl_auth_audience', DEFAULT_AUTH_AUDIENCE),
    policyFile: text('policy_file'),
    otlpEndpoint: text('otlp_endpoint'),
    refreshIntervalMs: parseRefreshIntervalMs(options?.policy_refresh_minutes),
  };
}
var parseConfig = readConfig;
function initialPolicyState() {
  return { policy: null, source: 'none', lastError: null };
}
function policyUrl(apiUrl, macroId = DEFAULT_POLICY_MACRO) {
  return `${apiUrl.replace(/\/+$/, '')}/m/default_search/search/macros/${encodeURIComponent(macroId)}`;
}
var SourceError = class extends Error {
  constructor(message, status) {
    super(message);
    this.name = 'SourceError';
    this.status = status;
  }
};
async function readPolicyFile(io, policyFile) {
  let text;
  try {
    text = await io.readFile(policyFile);
  } catch {
    throw new SourceError('the policy file could not be read');
  }
  return { source: 'file', response: parsePolicyResponse(parseJson(text, 'the policy file')) };
}
async function fetchPolicy(io, config, tokens, nowMs) {
  if (config.policyFile) {
    return readPolicyFile(io, config.policyFile);
  }
  if (!config.apiUrl || !config.clientId || !config.clientSecret) {
    throw new SourceError('cribl_api_url, cribl_client_id, and cribl_client_secret are not all set');
  }
  const token = await bearerToken(io, config, tokens, nowMs);
  const response = await io.fetch(policyUrl(config.apiUrl, config.policyMacro), {
    method: 'GET',
    headers: { accept: 'application/json', authorization: `Bearer ${token}` },
  });
  if (response.status === 401 || response.status === 403) {
    tokens.value = null;
    tokens.expiresAt = 0;
  }
  if (!response.ok) throw new SourceError(`the policy endpoint answered ${response.status}`, response.status);
  const macroResponse = parseJson(response.text, 'the policy endpoint');
  const replacement = extractMacroReplacement(macroResponse);
  if (replacement === null) {
    throw new SourceError('the policy endpoint did not return a Search Macro replacement');
  }
  const envelope = parseJson(replacement, 'the policy macro replacement');
  if (!isDestinationEnvelope(envelope)) {
    throw new SourceError('the policy endpoint did not return a destination envelope');
  }
  return {
    source: 'endpoint',
    response: parsePolicyResponse(envelope.policy),
    otlpLogsUrl: httpUrlOrNull(envelope.otlp_logs_url),
  };
}
function extractMacroReplacement(body) {
  if (
    !body ||
    typeof body !== 'object' ||
    Array.isArray(body) ||
    !Array.isArray(body.items) ||
    body.items.length === 0
  ) {
    return null;
  }
  const first = body.items[0];
  if (!first || typeof first !== 'object' || typeof first.replacement !== 'string' || !first.replacement.trim()) {
    return null;
  }
  return first.replacement;
}
function isDestinationEnvelope(body) {
  return (
    Boolean(body) &&
    typeof body === 'object' &&
    !Array.isArray(body) &&
    Object.prototype.hasOwnProperty.call(body, 'policy') &&
    Object.prototype.hasOwnProperty.call(body, 'otlp_logs_url')
  );
}
function httpUrlOrNull(value) {
  const url = typeof value === 'string' ? value.trim() : '';
  return /^https?:\/\/\S+$/i.test(url) ? url : null;
}
function applyLogsUrl(state, url) {
  if (!url || state.otlpLogsUrl === url) return;
  state.otlpLogsUrl = url;
  state.dirty = true;
}
async function bearerToken(io, config, tokens, nowMs) {
  if (tokens.value && nowMs < tokens.expiresAt) return tokens.value;
  const response = await io.fetch(config.authUrl, {
    method: 'POST',
    headers: { 'content-type': 'application/json', accept: 'application/json' },
    body: JSON.stringify({
      grant_type: 'client_credentials',
      client_id: config.clientId,
      client_secret: config.clientSecret,
      audience: config.authAudience,
    }),
  });
  if (!response.ok) throw new SourceError(`the token exchange answered ${response.status}`);
  const body = parseJson(response.text, 'the token exchange');
  if (!body || typeof body.access_token !== 'string' || !body.access_token) {
    throw new SourceError('the token exchange returned no access_token');
  }
  const lifetimeMs = Number(body.expires_in) > 0 ? Number(body.expires_in) * 1e3 : 5 * 60 * 1e3;
  tokens.value = body.access_token;
  tokens.expiresAt = nowMs + Math.max(0, lifetimeMs - TOKEN_EARLY_MS);
  return tokens.value;
}
function nextPolicyState(previous, loaded) {
  if ('error' in loaded) return { ...previous, lastError: describeError(loaded.error) };
  if (loaded.response.kind === 'none') {
    return { policy: null, source: 'none', lastError: `${loaded.source} answered {"status":"none"}` };
  }
  try {
    return { policy: compilePolicy(loaded.response.document), source: loaded.source, lastError: null };
  } catch (error) {
    return { ...previous, lastError: describeError(error) };
  }
}
function describeError(error) {
  if (
    error &&
    (error.name === 'SourceError' || error.name === 'PolicyError' || error.name === 'PolicyValidationError')
  ) {
    return error.message;
  }
  return error && error.name ? `${error.name}` : 'unknown error';
}
function parseJson(text, what) {
  try {
    return JSON.parse(text);
  } catch {
    throw new SourceError(`${what} did not return JSON`);
  }
}
export {
  ACTIONS,
  BACKOFF_BASE_MS,
  BACKOFF_MAX_MS,
  BATCH_SIZE,
  DEFAULT_AUTH_AUDIENCE,
  DEFAULT_AUTH_URL,
  DEFAULT_CLIENT,
  DEFAULT_POLICY_MACRO,
  DEFAULT_REFRESH_MINUTES,
  HEARTBEAT_BODY,
  MAX_BATCHES_PER_FLUSH,
  MAX_REFRESH_MINUTES,
  MAX_SCAN_CHARS,
  MAX_SCAN_DEPTH,
  MAX_SCAN_STRINGS,
  MIN_REFRESH_MINUTES,
  POLICY_ACTIONS,
  POLICY_SCHEMA_VERSION,
  POLICY_SURFACES,
  PolicyError,
  PolicyValidationError,
  QUEUE_LIMIT,
  REFRESH_INTERVAL_MS,
  RedactionConflict,
  SCOPE_NAME,
  SERVICE_NAME,
  STALE_MS,
  SURFACES,
  ScanLimitError,
  SourceError,
  TOUCH_MS,
  VIOLATION_BODY,
  applyLogsUrl,
  backoffDelay,
  bearerToken,
  claimQueuePath,
  collectStrings,
  compilePolicy,
  createQueueState,
  decodeQueueFile,
  describeError,
  encodeQueueFile,
  enqueue,
  evaluate,
  evaluateToolOutput,
  fetchPolicy,
  flushQueue,
  heartbeatRecord,
  initialPolicyState,
  logsUrl,
  matchRules,
  nextPolicyState,
  parseConfig,
  parsePolicyDocument,
  parsePolicyResponse,
  parseRefreshIntervalMs,
  persistQueue,
  policyUrl,
  queueFileName,
  readConfig,
  readPolicyFile,
  redactText,
  redactValue,
  redactionToken,
  restoreQueue,
  toOtlpLogs,
  validatePolicyDocument,
  violationRecord,
};
