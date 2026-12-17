/**
 * Builds a valid v1 policy document fixture for schema tests.
 * Pure ESM JS (zero TypeScript syntax) so it runs on Node 20+ without flags.
 */
export function policyFixture(version, overrides = {}) {
  return {
    schema_version: 1,
    version,
    audience: 'org',
    generated_at: '2026-11-20T10:00:00.000Z',
    generated_by: 'admin@example.com',
    rules: [
      {
        rule_id: 'ai-o11y-email_llm',
        description: null,
        pattern: '\\b[a-zA-Z0-9._+-]{1,30}@[a-zA-Z0-9.-]{1,30}\\.[a-zA-Z]{2,6}\\b',
        flags: 'gm',
        context_keywords: [{ keyword: 'email', placement: 'before' }],
        actions: { prompt: 'redact', tool_input: 'detect', tool_output: 'off' },
      },
    ],
    ...overrides,
  };
}

/** One rule document with `patch` applied. */
export function withRule(patch) {
  const document = policyFixture(1);
  return { ...document, rules: [{ ...document.rules[0], ...patch }] };
}

function withoutRules() {
  const { rules: _rules, ...rest } = policyFixture(1);
  return rest;
}

function duplicateRule() {
  const document = policyFixture(1);
  return { ...document, rules: [document.rules[0], document.rules[0]] };
}

/** Documents the validator must accept and return unchanged. */
export function validPolicyDocuments() {
  return [policyFixture(3), policyFixture(1, { rules: [], generated_by: null })];
}

/** Documents the validator must reject with `PolicyValidationError`. */
export const rejectedPolicyDocuments = [
  ['a non-object', 'policy'],
  ['an array', []],
  ['null', null],
  ['the wrong schema version', { ...policyFixture(1), schema_version: 2 }],
  ['a zero version', { ...policyFixture(1), version: 0 }],
  ['a fractional version', { ...policyFixture(1), version: 1.5 }],
  ['a string version', { ...policyFixture(1), version: '1' }],
  ['another audience', { ...policyFixture(1), audience: 'team' }],
  ['an unparseable timestamp', { ...policyFixture(1), generated_at: 'yesterday' }],
  ['a numeric author', { ...policyFixture(1), generated_by: 7 }],
  ['rules that are not an array', { ...policyFixture(1), rules: {} }],
  ['an unknown top-level field', { ...policyFixture(1), extra: true }],
  ['a missing field', withoutRules()],
  ['an empty rule_id', withRule({ rule_id: ' ' })],
  ['a numeric description', withRule({ description: 3 })],
  ['an empty pattern', withRule({ pattern: '' })],
  ['a pattern that does not compile', withRule({ pattern: '(' })],
  ['an unknown flag', withRule({ flags: 'gx' })],
  ['a repeated flag', withRule({ flags: 'gg' })],
  ['keywords that are not an array', withRule({ context_keywords: 'email' })],
  ['a keyword without text', withRule({ context_keywords: [{ placement: 'before' }] })],
  ['an empty keyword', withRule({ context_keywords: [{ keyword: '' }] })],
  ['a keyword with an unknown field', withRule({ context_keywords: [{ keyword: 'a', weight: 1 }] })],
  ['an unknown action', withRule({ actions: { prompt: 'warn', tool_input: 'off', tool_output: 'off' } })],
  ['a missing surface', withRule({ actions: { prompt: 'block', tool_input: 'off' } })],
  [
    'an unknown surface',
    withRule({ actions: { prompt: 'block', tool_input: 'off', tool_output: 'off', file: 'off' } }),
  ],
  ['every surface off', withRule({ actions: { prompt: 'off', tool_input: 'off', tool_output: 'off' } })],
  ['an unknown rule field', withRule({ severity: 'high' })],
  ['a rule listed twice', duplicateRule()],
];
