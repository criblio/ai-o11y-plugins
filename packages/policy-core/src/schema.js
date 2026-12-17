/**
 * The canonical org-wide enforcement policy document contract shared by
 * Policy Management (`ai-o11y`), the Claude Code plugin (`cribl-ai-o11y-policy-claude`),
 * and future client policy enforcement plugins (such as Codex).
 */

export const POLICY_SCHEMA_VERSION = 1;
export const POLICY_SURFACES = Object.freeze(['prompt', 'tool_input', 'tool_output']);
export const POLICY_ACTIONS = Object.freeze(['off', 'detect', 'redact', 'block']);

const DOCUMENT_KEYS = ['schema_version', 'version', 'audience', 'generated_at', 'generated_by', 'rules'];
const RULE_KEYS = ['rule_id', 'description', 'pattern', 'flags', 'context_keywords', 'actions'];
const KEYWORD_KEYS = ['keyword', 'placement'];
const REGEX_FLAGS = /^[dgimsuvy]*$/;

export class PolicyError extends Error {
  constructor(message) {
    super(message);
    this.name = 'PolicyError';
  }
}

export class PolicyValidationError extends PolicyError {
  constructor(message) {
    super(message);
    this.name = 'PolicyValidationError';
  }
}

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
  if (value.placement === undefined) return { keyword: value.keyword };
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

/** Validates an untrusted value as a policy document, throwing `PolicyValidationError` on any mismatch. */
export function parsePolicyDocument(value) {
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
  const seen = new Set();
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

export const validatePolicyDocument = parsePolicyDocument;
