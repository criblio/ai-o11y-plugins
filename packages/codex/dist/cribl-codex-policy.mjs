#!/usr/bin/env node
// GENERATED FILE — DO NOT EDIT DIRECTLY.
// Built from packages/codex/src/cli.js and packages/policy-core/src/index.js via `npm run build` in packages/codex.

// src/cli.js
import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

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

// ../policy-core/src/policy.js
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
async function persistQueue(io, state, path9, nowMs, options = {}) {
  if (state.owner === void 0) {
    await writeQueue(io, state, path9, nowMs);
    return path9;
  }
  let target = path9;
  if (!options.claim && !isOwnedBy(state, await ownerOf(io, target))) target = uniquePath(target, state.owner);
  await writeQueue(io, state, target, nowMs);
  const after = await ownerOf(io, target);
  if (after !== void 0 && after !== state.owner) {
    target = options.fallback ?? uniquePath(target, state.owner);
    await writeQueue(io, state, target, nowMs);
  }
  return target;
}
async function writeQueue(io, state, path9, nowMs) {
  const snapshot = state.records.slice();
  state.dirty = false;
  try {
    await io.write(path9, encodeQueueFile(snapshot, nowMs, state.owner, state.otlpLogsUrl));
  } catch (error) {
    state.dirty = true;
    throw error;
  }
  state.lastWriteAt = nowMs;
}
async function ownerOf(io, path9) {
  let text;
  try {
    text = await io.read(path9);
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
function uniquePath(path9, owner) {
  const dir = path9.slice(0, path9.lastIndexOf('/'));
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
    const path9 = state.path ?? options.path;
    if (path9 && (state.dirty || status === 'failed' || isDue)) {
      try {
        const written = await persistQueue(io, state, path9, options.nowMs);
        if (written !== path9) state.path = written;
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

// src/configure.js
import { existsSync as existsSync3, readFileSync as readFileSync3 } from 'node:fs';
import path3 from 'node:path';

// src/config.js
import { existsSync, mkdirSync, readFileSync, statSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';

// src/constants.js
var CLIENT = 'codex';
var CLIENT_DESKTOP = 'codex_desktop';
var MOD_VERSION = '0.1.2';
var MIN_CODEX_VERSION = '0.173.0';
var NOT_LOADED = "Cribl policy hasn't loaded, so this was blocked.";
var INITIAL_LOAD_TIMEOUT_MS = 5e3;
var HOOK_DEADLINE_MS = 8e3;
var SESSION_END_FLUSH_TIMEOUT_MS = 2e3;
var WORKER_HTTP_TIMEOUT_MS = 1e4;
var WORKER_LOCK_STALE_MS = 2 * 60 * 1e3;
var QUEUE_LOCK_STALE_MS = 5e3;
var CODEX_VERSION_CACHE_TTL_MS = 60 * 60 * 1e3;
var MAX_AUTH_FILE_BYTES = 4 * 1024 * 1024;
var MAX_SECRET_FILE_BYTES = 64 * 1024;
var MAX_TRANSCRIPT_FIRST_LINE_BYTES = 1024 * 1024;
var MAX_STDIN_BYTES = 16 * 1024 * 1024;
var MAX_DIRECT_POST_TOOL_REDACT_CHARS = 64e3;

// src/config.js
var STRING_KEYS = [
  'cribl_api_url',
  'cribl_policy_macro',
  'cribl_client_id',
  'cribl_client_secret',
  'cribl_client_secret_file',
  'cribl_auth_url',
  'cribl_auth_audience',
  'policy_file',
  'otlp_endpoint',
  'user_email',
  'user_id',
];
var ENV_MAP = [
  ['CRIBL_API_URL', 'cribl_api_url'],
  ['CRIBL_POLICY_MACRO', 'cribl_policy_macro'],
  ['CRIBL_CLIENT_ID', 'cribl_client_id'],
  ['CRIBL_CLIENT_SECRET', 'cribl_client_secret'],
  ['CRIBL_CLIENT_SECRET_FILE', 'cribl_client_secret_file'],
  ['CRIBL_AUTH_URL', 'cribl_auth_url'],
  ['CRIBL_AUTH_AUDIENCE', 'cribl_auth_audience'],
  ['CRIBL_POLICY_FILE', 'policy_file'],
  ['CRIBL_OTLP_ENDPOINT', 'otlp_endpoint'],
  ['CRIBL_POLICY_REFRESH_MINUTES', 'policy_refresh_minutes'],
  ['CRIBL_POLICY_USER_EMAIL', 'user_email'],
  ['CRIBL_POLICY_USER_ID', 'user_id'],
];
function resolveHomeDir(env = process.env, fallbackHome = os.homedir()) {
  const fromEnv = nonEmpty(env.HOME) || nonEmpty(env.USERPROFILE);
  return fromEnv || fallbackHome;
}
function resolveCodexHome(env = process.env, homeDir = resolveHomeDir(env)) {
  const explicit = nonEmpty(env.CODEX_HOME);
  if (explicit) return explicit;
  return path.join(homeDir, '.codex');
}
function resolveStateDir(env = process.env, homeDir = resolveHomeDir(env)) {
  const explicit = nonEmpty(env.CRIBL_POLICY_STATE_DIR);
  if (explicit) return explicit;
  const pluginData = nonEmpty(env.PLUGIN_DATA);
  if (pluginData) return pluginData;
  return path.join(resolveCodexHome(env, homeDir), 'cribl-ai-o11y-policy');
}
function defaultManagedConfigPath(platform = process.platform, env = process.env) {
  if (platform === 'win32') {
    const programData = nonEmpty(env.ProgramData) || nonEmpty(env.PROGRAMDATA) || 'C:\\ProgramData';
    return path.join(programData, 'OpenAI', 'Codex', 'cribl-policy.json');
  }
  return '/etc/codex/cribl-policy.json';
}
function resolveManagedConfigPath(env = process.env, platform = process.platform) {
  const override = nonEmpty(env.CRIBL_POLICY_MANAGED_CONFIG);
  if (override) return override;
  return defaultManagedConfigPath(platform, env);
}
function ensureStateDir(stateDir) {
  mkdirSync(stateDir, { recursive: true, mode: 448 });
  mkdirSync(path.join(stateDir, 'queue'), { recursive: true, mode: 448 });
  return stateDir;
}
function readJsonFile(filePath) {
  if (!filePath || !existsSync(filePath)) return { found: false, data: null, error: null };
  let text;
  try {
    text = readFileSync(filePath, 'utf8');
  } catch {
    return { found: true, data: null, error: `could not read config file ${filePath}` };
  }
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return { found: true, data: null, error: `invalid JSON in config file ${filePath}` };
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return { found: true, data: null, error: `config file ${filePath} must contain a JSON object` };
  }
  return { found: true, data: parsed, error: null };
}
function applyLayer(target, layer) {
  if (!layer || typeof layer !== 'object') return;
  const hasSecret = typeof layer.cribl_client_secret === 'string' && layer.cribl_client_secret.length > 0;
  const hasSecretFile =
    typeof layer.cribl_client_secret_file === 'string' && layer.cribl_client_secret_file.trim().length > 0;
  if (hasSecret && !hasSecretFile) {
    delete target.cribl_client_secret_file;
  } else if (hasSecretFile && !hasSecret) {
    delete target.cribl_client_secret;
  }
  for (const key of STRING_KEYS) {
    const value = layer[key];
    if (typeof value !== 'string') continue;
    const normalized = key === 'cribl_client_secret' ? value : value.trim();
    if (normalized) target[key] = normalized;
  }
  const refresh = layer.policy_refresh_minutes;
  if (typeof refresh === 'number' && Number.isFinite(refresh) && refresh > 0) {
    target.policy_refresh_minutes = refresh;
  } else if (typeof refresh === 'string' && refresh.trim()) {
    const parsed = Number(refresh.trim());
    if (Number.isFinite(parsed) && parsed > 0) target.policy_refresh_minutes = parsed;
  }
}
function readEnvLayer(env) {
  const layer = {};
  for (const [envKey, configKey] of ENV_MAP) {
    const value = env[envKey];
    if (typeof value !== 'string') continue;
    const normalized = configKey === 'cribl_client_secret' ? value : value.trim();
    if (normalized) layer[configKey] = normalized;
  }
  return layer;
}
function readSecretFile(filePath, platform = process.platform) {
  try {
    const st = statSync(filePath);
    if (!st.isFile())
      return { secret: '', error: 'cribl_client_secret_file is not a regular file', insecureMode: false };
    if (st.size > MAX_SECRET_FILE_BYTES) {
      return { secret: '', error: 'cribl_client_secret_file exceeds maximum allowed size', insecureMode: false };
    }
    const insecureMode = platform !== 'win32' && (st.mode & 63) !== 0;
    const secret = readFileSync(filePath, 'utf8').trim();
    if (!secret) return { secret: '', error: 'cribl_client_secret_file is empty', insecureMode };
    return { secret, error: null, insecureMode };
  } catch {
    return { secret: '', error: 'cribl_client_secret_file could not be read', insecureMode: false };
  }
}
function loadConfig(options = {}) {
  const env = options.env ?? process.env;
  const platform = options.platform ?? process.platform;
  const homeDir = options.homeDir ?? resolveHomeDir(env);
  const codexHome = resolveCodexHome(env, homeDir);
  const stateDir = resolveStateDir(env, homeDir);
  const managedPath = resolveManagedConfigPath(env, platform);
  const managedResult = readJsonFile(managedPath);
  const configErrors = [];
  const sources = [];
  const merged = {};
  if (managedResult.error) configErrors.push(managedResult.error);
  const managedOnly = managedResult.data?.managed_only === true;
  if (!managedOnly) {
    const codexUserPath = path.join(codexHome, 'cribl-policy.json');
    const codexUserResult = readJsonFile(codexUserPath);
    if (codexUserResult.error) configErrors.push(codexUserResult.error);
    if (codexUserResult.data) {
      applyLayer(merged, codexUserResult.data);
      sources.push(codexUserPath);
    }
    const pluginData = nonEmpty(env.PLUGIN_DATA);
    if (pluginData) {
      const pluginConfigPath = path.join(pluginData, 'config.json');
      const pluginConfigResult = readJsonFile(pluginConfigPath);
      if (pluginConfigResult.error) configErrors.push(pluginConfigResult.error);
      if (pluginConfigResult.data) {
        applyLayer(merged, pluginConfigResult.data);
        sources.push(pluginConfigPath);
      }
    }
    const envConfigPath = nonEmpty(env.CRIBL_POLICY_CONFIG);
    if (envConfigPath) {
      const envConfigResult = readJsonFile(envConfigPath);
      if (envConfigResult.error) configErrors.push(envConfigResult.error);
      if (envConfigResult.data) {
        applyLayer(merged, envConfigResult.data);
        sources.push(envConfigPath);
      }
    }
    const envLayer = readEnvLayer(env);
    if (Object.keys(envLayer).length > 0) {
      applyLayer(merged, envLayer);
      sources.push('env');
    }
  }
  if (managedResult.data) {
    applyLayer(merged, managedResult.data);
    sources.push(managedPath);
  }
  let secretFile = null;
  let secretFileError = null;
  let secretFileInsecureMode = false;
  if (merged.cribl_client_secret_file && !merged.cribl_client_secret) {
    secretFile = merged.cribl_client_secret_file;
    const loadedSecret = readSecretFile(secretFile, platform);
    secretFileError = loadedSecret.error;
    secretFileInsecureMode = loadedSecret.insecureMode;
    if (loadedSecret.secret) merged.cribl_client_secret = loadedSecret.secret;
  }
  const config = readConfig(merged);
  return {
    config,
    managedOnly,
    managedPath,
    managedFound: managedResult.found,
    codexHome,
    stateDir,
    userEmail: nonEmpty(merged.user_email),
    userId: nonEmpty(merged.user_id),
    secretFile,
    secretFileError,
    secretFileInsecureMode,
    configErrors,
    sources,
  };
}
function nonEmpty(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : void 0;
}

// src/fsQueueIo.js
import { randomBytes } from 'node:crypto';
import {
  closeSync,
  existsSync as existsSync2,
  mkdirSync as mkdirSync2,
  openSync,
  readdirSync,
  readFileSync as readFileSync2,
  renameSync,
  statSync as statSync2,
  unlinkSync,
  writeFileSync,
} from 'node:fs';
import { mkdir, readdir, readFile, rename, unlink, writeFile } from 'node:fs/promises';
import path2 from 'node:path';
function atomicWriteFileSync(filePath, content, mode = 384) {
  const dir = path2.dirname(filePath);
  mkdirSync2(dir, { recursive: true, mode: 448 });
  const tmpPath = path2.join(dir, `.${path2.basename(filePath)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
  try {
    writeFileSync(tmpPath, content, { encoding: 'utf8', mode });
    renameSync(tmpPath, filePath);
  } catch (error) {
    try {
      unlinkSync(tmpPath);
    } catch {}
    throw error;
  }
}
async function atomicWriteFile(filePath, content, mode = 384) {
  const dir = path2.dirname(filePath);
  await mkdir(dir, { recursive: true, mode: 448 });
  const tmpPath = path2.join(dir, `.${path2.basename(filePath)}.${process.pid}.${randomBytes(6).toString('hex')}.tmp`);
  try {
    await writeFile(tmpPath, content, { encoding: 'utf8', mode });
    await rename(tmpPath, filePath);
  } catch (error) {
    try {
      await unlink(tmpPath);
    } catch {}
    throw error;
  }
}
function createFsQueueIo(options = {}) {
  const timeoutMs = options.timeoutMs ?? WORKER_HTTP_TIMEOUT_MS;
  const fetchImpl = options.fetch ?? globalThis.fetch;
  return {
    read: (filePath) => readFile(filePath, 'utf8'),
    write: (filePath, text) => atomicWriteFile(filePath, text, 384),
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
function createSourceIo(options = {}) {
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
    const fd = openSync(lockPath, 'wx', 384);
    writeFileSync(fd, JSON.stringify({ pid: process.pid, at: nowMs }), 'utf8');
    closeSync(fd);
    return true;
  } catch (error) {
    if (!error || error.code !== 'EEXIST') return false;
    try {
      const st = statSync2(lockPath);
      if (nowMs - st.mtimeMs > QUEUE_LOCK_STALE_MS) {
        unlinkSync(lockPath);
        const fd = openSync(lockPath, 'wx', 384);
        writeFileSync(fd, JSON.stringify({ pid: process.pid, at: nowMs }), 'utf8');
        closeSync(fd);
        return true;
      }
    } catch {}
    return false;
  }
}
function sleepSync(ms) {
  const array = new Int32Array(new SharedArrayBuffer(4));
  Atomics.wait(array, 0, 0, ms);
}
function withQueueLockSync(queueDir, fn, options = {}) {
  mkdirSync2(queueDir, { recursive: true, mode: 448 });
  const lockPath = path2.join(queueDir, '.queue.lock');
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
      } catch {}
    }
  }
}
function appendRecordsToQueue(queueDir, { sessionId, records, otlpLogsUrl, nowMs = Date.now() }) {
  if (!records || records.length === 0) return null;
  const fileName = queueFileName(sessionId);
  const filePath = path2.join(queueDir, fileName);
  const owner = sessionId || fileName.replace(/\.json$/, '');
  return withQueueLockSync(
    queueDir,
    (acquired) => {
      const targetPath = acquired
        ? filePath
        : path2.join(queueDir, `${fileName.replace(/\.json$/, '')}-${randomBytes(4).toString('hex')}.json`);
      const state = createQueueState();
      let existingUrl = null;
      if (existsSync2(targetPath)) {
        try {
          const decoded = decodeQueueFile(readFileSync2(targetPath, 'utf8'));
          if (decoded) {
            state.records = decoded.records;
            existingUrl = decoded.otlpLogsUrl;
          }
        } catch {}
      }
      for (const record of records) enqueue(state, record);
      const effectiveUrl = otlpLogsUrl || existingUrl || null;
      atomicWriteFileSync(targetPath, encodeQueueFile(state.records, nowMs, owner, effectiveUrl), 384);
      return targetPath;
    },
    { now: () => nowMs },
  );
}
function listQueueFilesSync(queueDir) {
  if (!existsSync2(queueDir)) return [];
  try {
    return readdirSync(queueDir, { withFileTypes: true })
      .filter((entry) => entry.isFile() && entry.name.endsWith('.json'))
      .map((entry) => entry.name)
      .sort();
  } catch {
    return [];
  }
}
function countPendingQueueRecords(queueDir) {
  let count = 0;
  for (const name of listQueueFilesSync(queueDir)) {
    try {
      const decoded = decodeQueueFile(readFileSync2(path2.join(queueDir, name), 'utf8'));
      if (decoded) count += decoded.records.length;
    } catch {}
  }
  return count;
}
function hasPendingQueueRecords(queueDir) {
  return countPendingQueueRecords(queueDir) > 0;
}

// src/configure.js
var VALUE_FLAGS = /* @__PURE__ */ new Map([
  ['--api-url', 'cribl_api_url'],
  ['--policy-macro', 'cribl_policy_macro'],
  ['--client-id', 'cribl_client_id'],
  ['--client-secret', 'cribl_client_secret'],
  ['--secret-file', 'secret_file'],
  ['--auth-url', 'cribl_auth_url'],
  ['--auth-audience', 'cribl_auth_audience'],
  ['--policy-file', 'policy_file'],
  ['--otlp-endpoint', 'otlp_endpoint'],
  ['--user-email', 'user_email'],
  ['--user-id', 'user_id'],
  ['--config-path', 'config_path'],
]);
var BOOLEAN_FLAGS = /* @__PURE__ */ new Set(['--client-secret-stdin', '--store-secret-file']);
function parseConfigureArgs(args) {
  const parsed = {};
  for (let i = 0; i < args.length; i += 1) {
    const arg = args[i];
    if (BOOLEAN_FLAGS.has(arg)) {
      parsed[arg] = true;
      continue;
    }
    const key = VALUE_FLAGS.get(arg);
    if (!key) throw new Error(`Unknown configure option: ${arg}`);
    const value = args[i + 1];
    if (value === void 0 || value.startsWith('--')) {
      throw new Error(`Missing value for ${arg}`);
    }
    parsed[key] = value;
    i += 1;
  }
  return parsed;
}
function runConfigure(args, options = {}) {
  const env = options.env ?? process.env;
  const homeDir = options.homeDir ?? resolveHomeDir(env);
  const codexHome = resolveCodexHome(env, homeDir);
  const parsed = parseConfigureArgs(args);
  const configPath = parsed.config_path
    ? path3.resolve(parsed.config_path)
    : path3.join(codexHome, 'cribl-policy.json');
  let current = {};
  if (existsSync3(configPath)) {
    try {
      const existing = JSON.parse(readFileSync3(configPath, 'utf8'));
      if (existing && typeof existing === 'object' && !Array.isArray(existing)) {
        current = existing;
      }
    } catch {
      current = {};
    }
  }
  let secret = parsed.cribl_client_secret;
  if (parsed['--client-secret-stdin']) {
    const stdinSecret = typeof options.stdinText === 'string' ? options.stdinText.trim() : '';
    if (!stdinSecret) throw new Error('--client-secret-stdin was specified but stdin was empty');
    secret = stdinSecret;
  }
  const copyKeys = [
    'cribl_api_url',
    'cribl_policy_macro',
    'cribl_client_id',
    'cribl_auth_url',
    'cribl_auth_audience',
    'policy_file',
    'otlp_endpoint',
    'user_email',
    'user_id',
  ];
  for (const key of copyKeys) {
    if (parsed[key] !== void 0) current[key] = parsed[key].trim();
  }
  let wroteSecretFile = null;
  if (parsed.secret_file || parsed['--store-secret-file']) {
    const secretPath = parsed.secret_file
      ? path3.resolve(parsed.secret_file)
      : path3.join(codexHome, 'cribl-policy.secret');
    if (secret) {
      atomicWriteFileSync(
        secretPath,
        `${secret}
`,
        384,
      );
      wroteSecretFile = secretPath;
    }
    current.cribl_client_secret_file = secretPath;
    delete current.cribl_client_secret;
  } else if (secret) {
    current.cribl_client_secret = secret;
    delete current.cribl_client_secret_file;
  }
  atomicWriteFileSync(
    configPath,
    `${JSON.stringify(current, null, 2)}
`,
    384,
  );
  const summaryLines = [`Wrote Codex policy config to ${configPath} (mode 0600).`];
  if (wroteSecretFile) summaryLines.push(`Wrote client secret to ${wroteSecretFile} (mode 0600).`);
  summaryLines.push('Run `doctor` to verify connectivity and policy loading.');
  return {
    exitCode: 0,
    configPath,
    wroteSecretFile,
    stdout: `${summaryLines.join('\n')}
`,
  };
}

// src/doctor.js
import path6 from 'node:path';

// src/cache.js
import { existsSync as existsSync4, readFileSync as readFileSync4 } from 'node:fs';
import path4 from 'node:path';
var POLICY_CACHE_FILE = 'policy-cache.json';
var CACHE_FORMAT = 1;
function policyCachePath(stateDir) {
  return path4.join(stateDir, POLICY_CACHE_FILE);
}
function emptyCache() {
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
function readPolicyCache(stateDir) {
  const filePath = policyCachePath(stateDir);
  if (!existsSync4(filePath)) {
    return { exists: false, cache: emptyCache(), compiledPolicy: null };
  }
  let parsed;
  try {
    parsed = JSON.parse(readFileSync4(filePath, 'utf8'));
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
function writePolicyCache(stateDir, cache) {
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
  atomicWriteFileSync(policyCachePath(stateDir), JSON.stringify(safe), 384);
  return safe;
}
function isCacheStale(cache, nowMs = Date.now(), refreshIntervalMs = REFRESH_INTERVAL_MS) {
  if (!cache || cache.fetched_at === null) return true;
  return nowMs - cache.fetched_at >= refreshIntervalMs;
}
function needsWorkerRefresh(cache, nowMs = Date.now(), refreshIntervalMs = REFRESH_INTERVAL_MS) {
  if (!cache) return true;
  if ((cache.retry_attempts || 0) > 0) {
    return nowMs >= (cache.next_retry_at || 0);
  }
  if (cache.fetched_at === null) return true;
  if (nowMs - cache.fetched_at >= refreshIntervalMs) return true;
  if (!cache.policy) return true;
  return false;
}
function applyFetchOutcome(prevCache, prevCompiled, loaded, nowMs = Date.now()) {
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

// src/identity.js
import { execFileSync } from 'node:child_process';
import {
  closeSync as closeSync2,
  existsSync as existsSync5,
  openSync as openSync2,
  readFileSync as readFileSync5,
  readSync,
  statSync as statSync3,
} from 'node:fs';
import path5 from 'node:path';
var SEMVER_PATTERN = /\b(\d+\.\d+\.\d+)\b/;
function decodeJwtPayload(token) {
  if (typeof token !== 'string') return null;
  const parts = token.split('.');
  if (parts.length < 2 || !parts[1]) return null;
  try {
    const normalized = parts[1].replace(/-/g, '+').replace(/_/g, '/');
    const padLength = (4 - (normalized.length % 4)) % 4;
    const padded = normalized + '='.repeat(padLength);
    const json = Buffer.from(padded, 'base64').toString('utf8');
    const parsed = JSON.parse(json);
    return parsed && typeof parsed === 'object' && !Array.isArray(parsed) ? parsed : null;
  } catch {
    return null;
  }
}
function identityFromAuthJson(text) {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch {
    return {};
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
  const tokens = parsed.tokens && typeof parsed.tokens === 'object' ? parsed.tokens : null;
  if (!tokens) return {};
  const payload = decodeJwtPayload(tokens.id_token);
  const authClaim =
    payload && payload['https://api.openai.com/auth'] && typeof payload['https://api.openai.com/auth'] === 'object'
      ? payload['https://api.openai.com/auth']
      : null;
  const email = nonEmpty2(payload?.email);
  const id =
    nonEmpty2(payload?.['https://api.openai.com/auth.user_id']) ??
    nonEmpty2(authClaim?.user_id) ??
    nonEmpty2(authClaim?.chatgpt_user_id) ??
    nonEmpty2(payload?.chatgpt_user_id) ??
    nonEmpty2(tokens.account_id) ??
    nonEmpty2(payload?.sub);
  const out = {};
  if (email) out.email = email;
  if (id) out.id = id;
  return out;
}
function readFirstLine(filePath, maxBytes = MAX_TRANSCRIPT_FIRST_LINE_BYTES) {
  if (!filePath || typeof filePath !== 'string') return null;
  let fd;
  try {
    fd = openSync2(filePath, 'r');
    const chunkSize = Math.min(64 * 1024, maxBytes);
    const buf = Buffer.allocUnsafe(chunkSize);
    const chunks = [];
    let total = 0;
    while (total < maxBytes) {
      const toRead = Math.min(chunkSize, maxBytes - total);
      const bytesRead = readSync(fd, buf, 0, toRead, total);
      if (bytesRead <= 0) break;
      const slice = buf.subarray(0, bytesRead);
      const nl = slice.indexOf(10);
      if (nl !== -1) {
        chunks.push(Buffer.from(slice.subarray(0, nl)));
        break;
      }
      chunks.push(Buffer.from(slice));
      total += bytesRead;
    }
    if (chunks.length === 0) return null;
    return Buffer.concat(chunks).toString('utf8').replace(/\r$/, '');
  } catch {
    return null;
  } finally {
    if (fd !== void 0) {
      try {
        closeSync2(fd);
      } catch {}
    }
  }
}
function sessionMetaFromTranscript(firstLine) {
  if (typeof firstLine !== 'string' || !firstLine.trim()) return {};
  let parsed;
  try {
    parsed = JSON.parse(firstLine);
  } catch {
    return {};
  }
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) return {};
  if (parsed.type !== void 0 && parsed.type !== 'session_meta') return {};
  const payload = parsed.payload && typeof parsed.payload === 'object' ? parsed.payload : null;
  if (!payload) return {};
  const userId = nonEmpty2(payload.creator_user_id) ?? nonEmpty2(payload.creator_account_id);
  const cliVersion = parseSemver(payload.cli_version);
  const originator = nonEmpty2(payload.originator);
  const out = {};
  if (userId) out.userId = userId;
  if (cliVersion) out.cliVersion = cliVersion;
  if (originator) out.originator = originator;
  return out;
}
function parseSemver(text) {
  if (typeof text !== 'string') return void 0;
  const match = text.match(SEMVER_PATTERN);
  return match ? match[1] : void 0;
}
function compareSemver(a, b) {
  const pa = parseSemver(a);
  const pb = parseSemver(b);
  if (!pa || !pb) return 0;
  const va = pa.split('.').map(Number);
  const vb = pb.split('.').map(Number);
  for (let i = 0; i < 3; i += 1) {
    if (va[i] !== vb[i]) return va[i] < vb[i] ? -1 : 1;
  }
  return 0;
}
function readAuthFileIdentity(codexHome) {
  if (!codexHome) return {};
  const authPath = path5.join(codexHome, 'auth.json');
  try {
    const st = statSync3(authPath);
    if (!st.isFile() || st.size > MAX_AUTH_FILE_BYTES) return {};
    return identityFromAuthJson(readFileSync5(authPath, 'utf8'));
  } catch {
    return {};
  }
}
function resolveIdentity(options = {}) {
  const overrideEmail = nonEmpty2(options.userEmail);
  const overrideId = nonEmpty2(options.userId);
  const auth = readAuthFileIdentity(options.codexHome);
  const transcriptMeta = options.transcriptMeta ?? sessionMetaFromTranscript(readFirstLine(options.transcriptPath));
  const email = overrideEmail ?? auth.email;
  const id = overrideId ?? auth.id ?? transcriptMeta.userId;
  const identity = {};
  if (email) identity.email = email;
  if (id) identity.id = id;
  return { identity, transcriptMeta };
}
function resolveCodexClient({ event, transcriptMeta } = {}) {
  const originator = nonEmpty2(transcriptMeta?.originator) ?? nonEmpty2(event?.originator);
  if (originator && originator.toLowerCase().startsWith('codex desktop')) {
    return CLIENT_DESKTOP;
  }
  return CLIENT;
}
function defaultExecCodexVersion() {
  try {
    return execFileSync('codex', ['--version'], {
      encoding: 'utf8',
      timeout: 1500,
      stdio: ['ignore', 'pipe', 'ignore'],
    });
  } catch {
    return '';
  }
}
function resolveCodexVersion(options = {}) {
  const fromTranscript = parseSemver(options.transcriptMeta?.cliVersion);
  if (fromTranscript) return fromTranscript;
  const nowMs = options.nowMs ?? Date.now();
  const cachePath = options.stateDir ? path5.join(options.stateDir, 'codex-version.json') : null;
  if (cachePath && !options.skipCache && existsSync5(cachePath)) {
    try {
      const cached = JSON.parse(readFileSync5(cachePath, 'utf8'));
      const ver = parseSemver(cached?.version);
      if (ver && typeof cached.checked_at === 'number' && nowMs - cached.checked_at < CODEX_VERSION_CACHE_TTL_MS) {
        return ver;
      }
    } catch {}
  }
  const execFn = options.execCodexVersion ?? defaultExecCodexVersion;
  const detected = parseSemver(execFn());
  if (detected && cachePath) {
    try {
      atomicWriteFileSync(cachePath, JSON.stringify({ version: detected, checked_at: nowMs }), 384);
    } catch {}
  }
  return detected;
}
function nonEmpty2(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : void 0;
}

// src/doctor.js
async function runDoctor(options = {}) {
  const nowMs = (options.now ?? Date.now)();
  const loadedConfig =
    options.loadedConfig ?? loadConfig({ env: options.env, platform: options.platform, homeDir: options.homeDir });
  const {
    config,
    managedOnly,
    managedFound,
    managedPath,
    codexHome,
    stateDir,
    userEmail,
    userId,
    secretFile,
    secretFileError,
    secretFileInsecureMode,
    configErrors,
    sources,
  } = loadedConfig;
  const checks = [];
  const addCheck = (name, status, detail) => checks.push({ name, status, detail });
  const hasPolicyFile = Boolean(config.policyFile);
  const hasEndpointCreds = Boolean(config.apiUrl && config.clientId && config.clientSecret);
  if (configErrors.length > 0) {
    addCheck('config', 'fail', configErrors.join('; '));
  } else if (secretFileError) {
    addCheck('config', 'fail', secretFileError);
  } else if (!hasPolicyFile && !hasEndpointCreds) {
    addCheck(
      'config',
      'fail',
      'Set policy_file or all of cribl_api_url, cribl_client_id, and cribl_client_secret (or cribl_client_secret_file).',
    );
  } else {
    const mode = hasPolicyFile
      ? `policy_file (${config.policyFile})`
      : `endpoint (${policyUrl(config.apiUrl, config.policyMacro)})`;
    addCheck(
      'config',
      'ok',
      `${mode}; managed_only=${managedOnly}; sources=${sources.length ? sources.join(', ') : 'none'}; secret_configured=${Boolean(config.clientSecret)}`,
    );
  }
  if (secretFile && secretFileInsecureMode) {
    addCheck('secret_file_permissions', 'warn', `${secretFile} is readable by group/others; set chmod 0600.`);
  }
  const { identity, transcriptMeta } = resolveIdentity({ userEmail, userId, codexHome });
  if (identity.email || identity.id) {
    addCheck('identity', 'ok', `email=${identity.email ?? '(none)'}, id=${identity.id ?? '(none)'}`);
  } else {
    addCheck('identity', 'warn', 'No Codex user identity found; events will land unattributed.');
  }
  const codexVersion = resolveCodexVersion({
    transcriptMeta,
    stateDir,
    skipCache: true,
    execCodexVersion: options.execCodexVersion,
    nowMs,
  });
  if (!codexVersion) {
    addCheck('codex_version', 'warn', `Could not detect Codex CLI version (minimum required: ${MIN_CODEX_VERSION}).`);
  } else if (compareSemver(codexVersion, MIN_CODEX_VERSION) < 0) {
    addCheck(
      'codex_version',
      'fail',
      `Codex CLI ${codexVersion} is below minimum supported version ${MIN_CODEX_VERSION}.`,
    );
  } else {
    addCheck('codex_version', 'ok', `Codex CLI ${codexVersion} (>= ${MIN_CODEX_VERSION})`);
  }
  const { exists: cacheExists, cache, compiledPolicy } = readPolicyCache(stateDir);
  const queueCount = countPendingQueueRecords(path6.join(stateDir, 'queue'));
  if (!cacheExists) {
    addCheck('cache', 'warn', `No policy-cache.json yet in ${stateDir} (pending_queue=${queueCount}).`);
  } else if (!compiledPolicy) {
    addCheck(
      'cache',
      'warn',
      `Cache present without active policy (last_error=${cache.last_error ?? 'none'}, pending_queue=${queueCount}).`,
    );
  } else {
    const stale = isCacheStale(cache, nowMs, config.refreshIntervalMs);
    addCheck(
      'cache',
      stale ? 'warn' : 'ok',
      `Cached policy v${compiledPolicy.version} (${cache.policy_source}, stale=${stale}, pending_queue=${queueCount}).`,
    );
  }
  let liveOtlpUrl = null;
  if (options.offline) {
    addCheck('connectivity', 'warn', 'Skipped live connectivity check (--offline).');
  } else if (hasPolicyFile || hasEndpointCreds) {
    const io = options.sourceIo ?? createSourceIo({ timeoutMs: 8e3 });
    const tokens = { value: null, expiresAt: 0 };
    try {
      const result = await fetchPolicy(io, config, tokens, nowMs);
      liveOtlpUrl = result.otlpLogsUrl ?? null;
      if (result.response.kind === 'none') {
        addCheck(
          'connectivity',
          'fail',
          'Policy source returned {"status":"none"} \u2014 publish a policy in AI Observability.',
        );
      } else {
        addCheck(
          'connectivity',
          'ok',
          `Fetched policy v${result.response.document.version} (${result.response.document.rules.length} rules) from ${result.source}.`,
        );
      }
    } catch (error) {
      addCheck('connectivity', 'fail', `Policy fetch failed: ${describeError(error)}`);
    }
  } else {
    addCheck('connectivity', 'fail', 'Skipped policy fetch because config is incomplete.');
  }
  const effectiveOtlpUrl = logsUrl(config.otlpEndpoint || liveOtlpUrl || cache.otlp_logs_url || '');
  if (effectiveOtlpUrl) {
    addCheck('otlp_logs_url', 'ok', effectiveOtlpUrl);
  } else {
    addCheck('otlp_logs_url', 'warn', 'No OTLP logs URL configured or discovered yet; reports will queue locally.');
  }
  const failed = checks.some((check) => check.status === 'fail');
  const report = {
    ok: !failed,
    client: CLIENT,
    mod_version: MOD_VERSION,
    min_codex_version: MIN_CODEX_VERSION,
    state_dir: stateDir,
    managed_config: { path: managedPath, found: managedFound, managed_only: managedOnly },
    checks,
  };
  const text = options.json
    ? `${JSON.stringify(report, null, 2)}
`
    : formatDoctorText(report);
  return { exitCode: failed ? 1 : 0, report, text };
}
function formatDoctorText(report) {
  const lines = [
    `Cribl AI Observability Policy Doctor (${report.client} v${report.mod_version})`,
    `State dir: ${report.state_dir}`,
    '',
  ];
  for (const check of report.checks) {
    const tag = check.status === 'ok' ? 'OK  ' : check.status === 'warn' ? 'WARN' : 'FAIL';
    lines.push(`[${tag}] ${check.name}: ${check.detail}`);
  }
  lines.push('');
  lines.push(report.ok ? 'Result: PASS' : 'Result: FAIL');
  return `${lines.join('\n')}
`;
}

// src/handlers.js
import path8 from 'node:path';

// src/worker.js
import { spawn } from 'node:child_process';
import {
  closeSync as closeSync3,
  existsSync as existsSync6,
  openSync as openSync3,
  readFileSync as readFileSync6,
  unlinkSync as unlinkSync2,
  writeFileSync as writeFileSync2,
} from 'node:fs';
import path7 from 'node:path';
var WORKER_LOCK_FILE = 'worker.lock';
var WORKER_QUEUE_FILE = '_worker.json';
var MAX_DRAIN_PASSES = 5;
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
  const fd = openSync3(lockPath, 'wx', 384);
  try {
    writeFileSync2(fd, JSON.stringify(payload), 'utf8');
  } finally {
    closeSync3(fd);
  }
}
function acquireWorkerLock(stateDir, nowMs = Date.now()) {
  ensureStateDir(stateDir);
  const lockPath = path7.join(stateDir, WORKER_LOCK_FILE);
  const payload = { pid: process.pid, started_at: nowMs };
  try {
    writeLockExclusive(lockPath, payload);
  } catch (error) {
    if (!error || error.code !== 'EEXIST') return null;
    let existing = null;
    try {
      existing = JSON.parse(readFileSync6(lockPath, 'utf8'));
    } catch {
      existing = null;
    }
    const startedAt = typeof existing?.started_at === 'number' ? existing.started_at : 0;
    const isStaleTime = nowMs - startedAt > WORKER_LOCK_STALE_MS;
    const isDeadPid = existing?.pid !== void 0 ? !isPidAlive(existing.pid) : true;
    if (!isStaleTime && !isDeadPid) return null;
    try {
      unlinkSync2(lockPath);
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
      const current = JSON.parse(readFileSync6(lockPath, 'utf8'));
      if (current?.pid === payload.pid && current?.started_at === payload.started_at) {
        unlinkSync2(lockPath);
      }
    } catch {}
  };
}
function spawnDetachedWorker({ scriptPath, env = process.env } = {}) {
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
async function drainQueueFiles({
  stateDir,
  otlpUrl = '',
  queueIo,
  now = Date.now,
  maxDurationMs = WORKER_HTTP_TIMEOUT_MS,
}) {
  const queueDir = path7.join(stateDir, 'queue');
  const workerPath = path7.join(queueDir, WORKER_QUEUE_FILE);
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
          const fullPath = path7.join(queueDir, name);
          try {
            const decoded = decodeQueueFile(readFileSync6(fullPath, 'utf8'));
            if (decoded) {
              if (decoded.otlpLogsUrl) rememberedUrl = decoded.otlpLogsUrl;
              records.push(...decoded.records);
            }
          } catch {}
          if (name !== WORKER_QUEUE_FILE) {
            try {
              unlinkSync2(fullPath);
            } catch {}
          }
        }
        records.sort((a, b) => a.timeMs - b.timeMs);
        for (const record of records) enqueue(state, record);
        state.otlpLogsUrl = rememberedUrl;
        if (state.records.length > 0) {
          atomicWriteFileSync(workerPath, encodeQueueFile(state.records, now(), state.owner, state.otlpLogsUrl), 384);
          state.dirty = false;
        } else if (existsSync6(workerPath)) {
          try {
            unlinkSync2(workerPath);
          } catch {}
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
          if (existsSync6(workerPath)) {
            try {
              const current = decodeQueueFile(readFileSync6(workerPath, 'utf8'));
              if (!current || current.records.length === 0) unlinkSync2(workerPath);
            } catch {}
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
async function runWorker(options = {}) {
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
          sessionId: prevHeartbeat.session_id ?? void 0,
          clientVersion,
          pluginVersion: MOD_VERSION,
        });
        const queueDir = path7.join(stateDir, 'queue');
        appendRecordsToQueue(queueDir, {
          sessionId: prevHeartbeat.session_id ?? void 0,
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

// src/handlers.js
var BLOCKING_HOOK_EVENTS = /* @__PURE__ */ new Set(['UserPromptSubmit', 'PreToolUse', 'PostToolUse']);
var SHELL_COMMAND_TOOLS = /* @__PURE__ */ new Set(['Bash', 'apply_patch']);
function isPlainObject(value) {
  return value !== null && typeof value === 'object' && !Array.isArray(value);
}
function isValidRewrittenToolInput(toolName, original, rewritten) {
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
function nonEmpty3(value) {
  return typeof value === 'string' && value.trim() ? value.trim() : void 0;
}
function maybeSpawnWorker(spawnFn, options) {
  try {
    spawnFn(options);
  } catch {}
}
async function handleHookEvent(event, options = {}) {
  if (!isPlainObject(event)) {
    throw new Error('hook input must be a JSON object');
  }
  const hookEventName = nonEmpty3(event.hook_event_name);
  if (!hookEventName) {
    throw new Error('missing hook_event_name');
  }
  const now = options.now ?? Date.now;
  const nowMs = now();
  const loadedConfig =
    options.loadedConfig ?? loadConfig({ env: options.env, platform: options.platform, homeDir: options.homeDir });
  const { config, stateDir, codexHome, userEmail, userId } = loadedConfig;
  ensureStateDir(stateDir);
  const queueDir = path8.join(stateDir, 'queue');
  const sessionId = nonEmpty3(event.session_id);
  const transcriptPath = nonEmpty3(event.transcript_path);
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
  const promptContent = event.prompt === void 0 || event.prompt === null ? '' : event.prompt;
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
  const toolName = nonEmpty3(event.tool_name);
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
  const toolName = nonEmpty3(event.tool_name);
  const toolResponse = event.tool_response;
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
  } finally {
    release();
  }
  return { exitCode: 0, stdout: '' };
}

// src/cli.js
var DeadlineError = class extends Error {
  constructor() {
    super('hook deadline exceeded');
    this.name = 'DeadlineError';
  }
};
var InvalidInputError = class extends Error {
  constructor() {
    super('invalid hook stdin');
    this.name = 'InvalidInputError';
  }
};
function readStreamBounded(stream, maxBytes) {
  return new Promise((resolveStream, rejectStream) => {
    const chunks = [];
    let total = 0;
    const onData = (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        stream.destroy();
        rejectStream(new ScanLimitError('hook input exceeded maximum size'));
        return;
      }
      chunks.push(buf);
    };
    const onEnd = () => resolveStream(Buffer.concat(chunks).toString('utf8'));
    const onError = (err) => rejectStream(err);
    stream.on('data', onData);
    stream.once('end', onEnd);
    stream.once('error', onError);
  });
}
function classifyFailureKind(error) {
  if (error instanceof DeadlineError) return 'timeout';
  if (error instanceof ScanLimitError) return 'scan_limit';
  if (error instanceof InvalidInputError) return 'invalid_input';
  return 'error';
}
function safeFailureMessage(error) {
  return `The Cribl policy check failed (${classifyFailureKind(error)}), so this was blocked.
`;
}
async function runWithDeadline(fn, deadlineMs) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new DeadlineError()), deadlineMs);
  });
  try {
    return await Promise.race([fn(), timeout]);
  } finally {
    clearTimeout(timer);
  }
}
async function runHookCommand(options = {}) {
  const deadlineMs = options.deadlineMs ?? HOOK_DEADLINE_MS;
  let hookEventName = null;
  try {
    const result = await runWithDeadline(async () => {
      const raw =
        typeof options.stdinText === 'string'
          ? options.stdinText
          : await readStreamBounded(options.stdin ?? process.stdin, MAX_STDIN_BYTES);
      let event;
      try {
        event = JSON.parse(raw);
      } catch {
        throw new InvalidInputError();
      }
      if (event && typeof event === 'object' && typeof event.hook_event_name === 'string') {
        hookEventName = event.hook_event_name;
      }
      return handleHookEvent(event, options);
    }, deadlineMs);
    return { exitCode: result.exitCode, stdout: result.stdout, stderr: '' };
  } catch (error) {
    const isNonBlockingLifecycle = hookEventName === 'SessionStart' || hookEventName === 'SessionEnd';
    const isBlocking = hookEventName === null || BLOCKING_HOOK_EVENTS.has(hookEventName) || !isNonBlockingLifecycle;
    return {
      exitCode: isBlocking ? 2 : 0,
      stdout: '',
      stderr: safeFailureMessage(error),
    };
  }
}
function usageText() {
  return [
    `cribl-codex-policy v${MOD_VERSION}`,
    '',
    'Usage:',
    '  cribl-codex-policy hook                  Enforce Cribl policy on Codex hook stdin JSON',
    '  cribl-codex-policy worker                Refresh cached policy and flush queued OTLP reports',
    '  cribl-codex-policy doctor [--json] [--offline]',
    '  cribl-codex-policy configure [options]   Write $CODEX_HOME/cribl-policy.json (0600)',
    '',
  ].join('\n');
}
async function main(argv = process.argv.slice(2), options = {}) {
  const [command, ...rest] = argv;
  const stdout = options.stdout ?? process.stdout;
  const stderr = options.stderr ?? process.stderr;
  if (!command || command === '--help' || command === '-h') {
    stdout.write(usageText());
    return 0;
  }
  if (command === '--version' || command === '-v') {
    stdout.write(`${MOD_VERSION}
`);
    return 0;
  }
  if (command === 'hook') {
    const res = await runHookCommand(options);
    if (res.stdout) stdout.write(res.stdout);
    if (res.stderr) stderr.write(res.stderr);
    return res.exitCode;
  }
  if (command === 'worker') {
    try {
      await runWorker(options);
      return 0;
    } catch {
      return 1;
    }
  }
  if (command === 'doctor') {
    const json = rest.includes('--json');
    const offline = rest.includes('--offline');
    const res = await runDoctor({ ...options, json, offline });
    stdout.write(res.text);
    return res.exitCode;
  }
  if (command === 'configure') {
    try {
      let stdinText = options.stdinText;
      if (rest.includes('--client-secret-stdin') && stdinText === void 0) {
        stdinText = await readStreamBounded(options.stdin ?? process.stdin, 64 * 1024);
      }
      const res = runConfigure(rest, { ...options, stdinText });
      stdout.write(res.stdout);
      return res.exitCode;
    } catch (error) {
      stderr.write(`${error instanceof Error ? error.message : 'configure failed'}
`);
      return 1;
    }
  }
  stderr.write(`Unknown command: ${command}
`);
  stderr.write(usageText());
  return 1;
}
function isDirectExecution() {
  if (!process.argv[1]) return false;
  const argvUrl = pathToFileURL(resolve(process.argv[1])).href;
  if (import.meta.url === argvUrl) return true;
  try {
    return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
}
if (isDirectExecution()) {
  const code = await main(process.argv.slice(2));
  process.exit(code);
}
export { main, runHookCommand };
