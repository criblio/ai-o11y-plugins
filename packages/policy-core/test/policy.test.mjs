import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  collectStrings,
  compilePolicy,
  evaluate,
  evaluateToolOutput,
  MAX_SCAN_CHARS,
  MAX_SCAN_DEPTH,
  parsePolicyDocument,
  parsePolicyResponse,
  PolicyError,
  PolicyValidationError,
  RedactionConflict,
  redactionToken,
  redactText,
  redactValue,
  ScanLimitError,
  validatePolicyDocument,
} from '../src/policy.js';
import {
  FIXTURE_POLICY,
  OVERLAP_CASE,
  OVERLAP_POLICY,
  PROMPT_CASES,
  REDACTION_FAILED_CASES,
  REDACTION_FAILED_POLICY,
  RULE_IDS,
  SLASH_COMMAND_CASE,
  TOOL_INPUT_CASES,
  TOOL_OUTPUT_CASES,
} from './fixtures/anchor.js';

const policy = compilePolicy(parsePolicyDocument(FIXTURE_POLICY));

function decisionsOf(verdict, surface) {
  return verdict.violations.map((v) => [surface, v.action, v.rule_id]);
}

function argsOf(input) {
  const { tool: _, ...args } = input;
  return args;
}

for (const c of PROMPT_CASES) {
  test(`anchor ${c.id}: prompt "${c.text}"`, () => {
    const verdict = evaluate(policy, 'prompt', c.text);
    assert.equal(verdict.outcome, c.outcome);
    assert.deepEqual(decisionsOf(verdict, 'prompt'), c.decisions);
    if (c.outcome === 'rewrite') assert.equal(verdict.content, c.expected);
    if (c.outcome === 'block') assert.match(verdict.reason, new RegExp(RULE_IDS.AWS));
  });
}

for (const c of TOOL_INPUT_CASES) {
  test(`anchor ${c.id}: tool input ${c.input.tool}`, () => {
    const verdict = evaluate(policy, 'tool_input', argsOf(c.input));
    assert.equal(verdict.outcome, c.outcome);
    assert.deepEqual(decisionsOf(verdict, 'tool_input'), c.decisions);
    if (c.outcome === 'rewrite') assert.deepEqual({ tool: c.input.tool, ...verdict.content }, c.expected);
  });
}

for (const c of TOOL_OUTPUT_CASES) {
  test(`anchor ${c.id}: tool output ${JSON.stringify(c.result)}`, () => {
    const verdict = evaluateToolOutput(policy, { text: c.text ?? c.result, result: c.result });
    assert.equal(verdict.outcome, c.outcome);
    assert.deepEqual(decisionsOf(verdict, 'tool_output'), c.decisions);
    if (c.outcome === 'rewrite') assert.deepEqual(verdict.content, { result: c.expected });
  });
}

test('anchor R1: a redaction token that re-matches a rule fails closed', () => {
  const strict = compilePolicy(validatePolicyDocument(REDACTION_FAILED_POLICY));
  for (const c of REDACTION_FAILED_CASES) {
    const verdict = evaluate(strict, c.surface, c.text);
    assert.equal(verdict.outcome, c.outcome);
    assert.deepEqual(decisionsOf(verdict, c.surface), c.decisions);
    assert.match(verdict.reason, /could not be redacted/);
  }
});

test('anchor R2: a slash command cannot be rewritten, so a redact fails closed', () => {
  const verdict = evaluate(policy, 'prompt', SLASH_COMMAND_CASE.text, { canRewrite: false });
  assert.equal(verdict.outcome, SLASH_COMMAND_CASE.outcome);
  assert.deepEqual(decisionsOf(verdict, 'prompt'), SLASH_COMMAND_CASE.decisions);
});

test('a block reason names rule ids and descriptions, never the matched text', () => {
  const verdict = evaluate(policy, 'prompt', 'AKIAIOSFODNN7EXAMPLE and ada@example.com');
  assert.equal(
    verdict.reason,
    `Cribl policy version 7 blocked this prompt: it matched ${RULE_IDS.AWS} (AWS access key ID).`,
  );
  assert.equal(verdict.reason.includes('AKIAIOSFODNN7EXAMPLE'), false);
  assert.equal(verdict.reason.includes('ada@example.com'), false);
});

test('a tool error result is never rewritten: redact fails closed', () => {
  const verdict = evaluate(
    policy,
    'tool_output',
    { text: 'ada@example.com', result: 'ada@example.com' },
    { canRewrite: false, redactTarget: { result: 'ada@example.com' } },
  );
  assert.equal(verdict.outcome, 'block');
  assert.deepEqual(verdict.violations, [{ rule_id: RULE_IDS.EMAIL, action: 'redaction_failed' }]);
});

test('compile strips g and y for matching and keeps g for replacing', () => {
  const compiled = compilePolicy(
    validatePolicyDocument({
      ...FIXTURE_POLICY,
      rules: [{ ...FIXTURE_POLICY.rules[0], flags: 'gmy' }],
    }),
  );
  const [rule] = compiled.rules;
  assert.equal(rule.test.flags, 'm');
  assert.equal(rule.replace.flags, 'gm');
  // Without g, repeated tests keep no lastIndex state.
  assert.equal(rule.test.test('a@b.co'), true);
  assert.equal(rule.test.test('a@b.co'), true);
});

test('context keywords are carried but not enforced (D4)', () => {
  // The email rule lists "email" as a keyword; a match without it still counts.
  const verdict = evaluate(policy, 'prompt', 'ping ada@example.com');
  assert.deepEqual(verdict.violations, [{ rule_id: RULE_IDS.EMAIL, action: 'redact' }]);
  assert.deepEqual(policy.rules[0].actions, FIXTURE_POLICY.rules[0].actions);
});

test('parsePolicyResponse tells {status:"none"} from a document', () => {
  assert.deepEqual(parsePolicyResponse({ status: 'none' }), { kind: 'none' });
  assert.equal(parsePolicyResponse(FIXTURE_POLICY).kind, 'document');
});

test('validation rejects every malformed field with PolicyValidationError (a PolicyError)', () => {
  const bad = [
    null,
    [],
    { ...FIXTURE_POLICY, schema_version: 2 },
    { ...FIXTURE_POLICY, version: 0 },
    { ...FIXTURE_POLICY, version: 1.5 },
    { ...FIXTURE_POLICY, audience: 'team' },
    { ...FIXTURE_POLICY, generated_at: 5 },
    { ...FIXTURE_POLICY, generated_at: 'yesterday' },
    { ...FIXTURE_POLICY, generated_by: 5 },
    { ...FIXTURE_POLICY, extra: true },
    { ...FIXTURE_POLICY, rules: {} },
    { ...FIXTURE_POLICY, rules: [{ ...FIXTURE_POLICY.rules[0], rule_id: '' }] },
    { ...FIXTURE_POLICY, rules: [{ ...FIXTURE_POLICY.rules[0], rule_id: ' ' }] },
    { ...FIXTURE_POLICY, rules: [{ ...FIXTURE_POLICY.rules[0], description: 3 }] },
    { ...FIXTURE_POLICY, rules: [{ ...FIXTURE_POLICY.rules[0], pattern: '' }] },
    { ...FIXTURE_POLICY, rules: [{ ...FIXTURE_POLICY.rules[0], pattern: '(' }] },
    { ...FIXTURE_POLICY, rules: [{ ...FIXTURE_POLICY.rules[0], flags: 'gx' }] },
    { ...FIXTURE_POLICY, rules: [{ ...FIXTURE_POLICY.rules[0], flags: 'gg' }] },
    { ...FIXTURE_POLICY, rules: [{ ...FIXTURE_POLICY.rules[0], severity: 'high' }] },
    { ...FIXTURE_POLICY, rules: [{ ...FIXTURE_POLICY.rules[0], context_keywords: [{}] }] },
    { ...FIXTURE_POLICY, rules: [{ ...FIXTURE_POLICY.rules[0], context_keywords: [{ keyword: '' }] }] },
    { ...FIXTURE_POLICY, rules: [{ ...FIXTURE_POLICY.rules[0], context_keywords: [{ keyword: 'a', weight: 1 }] }] },
    { ...FIXTURE_POLICY, rules: [{ ...FIXTURE_POLICY.rules[0], actions: { prompt: 'block' } }] },
    {
      ...FIXTURE_POLICY,
      rules: [{ ...FIXTURE_POLICY.rules[0], actions: { prompt: 'off', tool_input: 'off', tool_output: 'off' } }],
    },
    {
      ...FIXTURE_POLICY,
      rules: [{ ...FIXTURE_POLICY.rules[0], actions: { ...FIXTURE_POLICY.rules[0].actions, prompt: 'warn' } }],
    },
    { ...FIXTURE_POLICY, rules: [FIXTURE_POLICY.rules[0], FIXTURE_POLICY.rules[0]] },
  ];
  for (const value of bad) {
    assert.throws(() => validatePolicyDocument(value), PolicyValidationError);
    assert.throws(() => validatePolicyDocument(value), PolicyError);
  }
});

test('one rule that does not compile rejects the whole policy', () => {
  const broken = {
    ...FIXTURE_POLICY,
    rules: [...FIXTURE_POLICY.rules, { ...FIXTURE_POLICY.rules[0], rule_id: 'x', pattern: '(' }],
  };
  assert.throws(() => validatePolicyDocument(broken), /rules\[3\]\.pattern does not compile/);
});

test('collectStrings throws past the depth limit instead of skipping content', () => {
  let deep = 'ada@example.com';
  for (let i = 0; i < MAX_SCAN_DEPTH + 1; i += 1) deep = { next: deep };
  assert.throws(() => collectStrings(deep), ScanLimitError);
  assert.throws(() => evaluate(policy, 'tool_input', deep), ScanLimitError);
});

test('redactValue keeps the shape and replaces only strings', () => {
  const rules = policy.rules.filter((rule) => rule.rule_id === RULE_IDS.EMAIL);
  const value = { a: ['x ada@example.com', 3, true, null], b: { c: 'bob@example.org' } };
  assert.deepEqual(redactValue(value, rules), {
    a: [`x ${redactionToken(RULE_IDS.EMAIL)}`, 3, true, null],
    b: { c: redactionToken(RULE_IDS.EMAIL) },
  });
});

test('anchor P9: overlapping redact rules leave one token and no partial match', () => {
  const overlap = compilePolicy(validatePolicyDocument(OVERLAP_POLICY));
  const verdict = evaluate(overlap, 'prompt', OVERLAP_CASE.text);
  assert.equal(verdict.outcome, 'rewrite');
  assert.equal(verdict.content, OVERLAP_CASE.expected);
  assert.deepEqual(decisionsOf(verdict, 'prompt'), OVERLAP_CASE.decisions);
  assert.equal(verdict.content.includes('hunter2'), false);
  assert.equal(verdict.content.includes('alice'), false);
});

test('redactText merges overlaps, keeps adjacent matches apart, and takes the earliest rule on a tie', () => {
  const rule = (rule_id, pattern) => {
    const [compiled] = compilePolicy(
      validatePolicyDocument({
        ...FIXTURE_POLICY,
        rules: [{ ...FIXTURE_POLICY.rules[0], rule_id, pattern, flags: 'g' }],
      }),
    ).rules;
    return compiled;
  };
  const ab = rule('ab', 'ab+');
  const bc = rule('bc', 'bc');
  const wide = rule('wide', 'xabbbc');
  assert.equal(redactText('xabbbcx', [ab, bc]), 'x[redacted:ab]x');
  assert.equal(redactText('ab bc', [ab, bc]), '[redacted:ab] [redacted:bc]');
  assert.equal(redactText('abbc', [ab, bc]), '[redacted:ab]');
  assert.equal(redactText('abbc', [bc, ab]), '[redacted:ab]');
  assert.equal(redactText('xabbbcx', [ab, wide]), '[redacted:wide]x');
  assert.equal(redactText('xabbbcx', [wide, ab]), '[redacted:wide]x');
  const ab2 = rule('ab2', 'ab');
  assert.equal(redactText('ab', [ab, ab2]), '[redacted:ab]');
  assert.equal(redactText('ab', [ab2, ab]), '[redacted:ab2]');
  assert.equal(redactText('abab', [ab]), '[redacted:ab][redacted:ab]');
});

test('object keys are scanned like values, and a structural wrapper skips only its own keys', () => {
  const value = { 'ada@example.com': { inner: 'x' }, list: [{ 'bob@example.org': 1 }] };
  assert.deepEqual(collectStrings(value), ['ada@example.com', 'inner', 'x', 'list', 'bob@example.org']);
  assert.deepEqual(collectStrings({ result: value, text: 't' }, { structural: true }), [
    'ada@example.com',
    'inner',
    'x',
    'list',
    'bob@example.org',
    't',
  ]);
});

test('redactValue renames matching keys and refuses keys that would collapse into one', () => {
  const rules = policy.rules.filter((rule) => rule.rule_id === RULE_IDS.EMAIL);
  assert.deepEqual(redactValue({ 'ada@example.com': { 'bob@example.org': 1 }, other: 2 }, rules), {
    [redactionToken(RULE_IDS.EMAIL)]: { [redactionToken(RULE_IDS.EMAIL)]: 1 },
    other: 2,
  });
  assert.throws(() => redactValue({ 'ada@example.com': 1, 'bob@example.org': 2 }, rules), RedactionConflict);
  // A key of "__proto__" is an own key, not a prototype assignment.
  const proto = JSON.parse('{"__proto__": "ada@example.com"}');
  const copy = redactValue(proto, rules);
  assert.equal(Object.getPrototypeOf(copy), Object.prototype);
  assert.equal(Object.keys(copy)[0], '__proto__');
});

test('a block rule on an object key blocks in every surface that blocks it', () => {
  const value = { nested: { list: [{ AKIAIOSFODNN7EXAMPLE: 'x' }] } };
  assert.equal(evaluate(policy, 'tool_input', value).outcome, 'block');
  assert.equal(evaluateToolOutput(policy, { text: 'ok', result: value }).outcome, 'block');
});

test('the tool-result wrapper keys are not content: a rule on "result" does not fire on them', () => {
  const wordRule = compilePolicy(
    validatePolicyDocument({
      ...FIXTURE_POLICY,
      rules: [{ ...FIXTURE_POLICY.rules[0], rule_id: 'w', pattern: 'result|context|text', flags: 'g' }],
    }),
  );
  assert.equal(evaluateToolOutput(wordRule, { text: 'ok', result: 'ok', context: ['ok'] }).outcome, 'pass');
  assert.equal(evaluateToolOutput(wordRule, { text: 'ok', result: { text: 'ok' } }).outcome, 'rewrite');
});

test('context entries go on unchanged, so a redact match in them fails closed; text-only matches do too', () => {
  const inContext = evaluateToolOutput(policy, { text: 'ok', result: 'ok', context: ['also bob@example.org'] });
  assert.equal(inContext.outcome, 'block');
  assert.deepEqual(inContext.violations, [{ rule_id: RULE_IDS.EMAIL, action: 'redaction_failed' }]);
  const clean = evaluateToolOutput(policy, { text: 'ada@example.com', result: 'ada@example.com', context: ['fine'] });
  assert.equal(clean.outcome, 'rewrite');
  assert.deepEqual(clean.content, { result: `${redactionToken(RULE_IDS.EMAIL)}` });
  assert.equal(
    evaluateToolOutput(policy, { text: 'ok', result: 'ok', context: ['AKIAIOSFODNN7EXAMPLE'] }).outcome,
    'block',
  );
  const extra = evaluateToolOutput(policy, { text: 'ada@example.com bob@example.org', result: 'ada@example.com' });
  assert.equal(extra.outcome, 'block');
  assert.deepEqual(extra.violations, [{ rule_id: RULE_IDS.EMAIL, action: 'redaction_failed' }]);
  const error = evaluateToolOutput(policy, { text: 'ada@example.com', result: 'ada@example.com', isError: true });
  assert.equal(error.outcome, 'block');
});

test('scanning stops at a total character cap, counting keys and values', () => {
  const edge = 'a'.repeat(MAX_SCAN_CHARS);
  assert.doesNotThrow(() => collectStrings(edge));
  assert.throws(() => collectStrings(`${edge}a`), ScanLimitError);
  assert.throws(() => collectStrings({ [edge]: 'a' }), ScanLimitError);
  assert.throws(
    () => collectStrings(['a'.repeat(MAX_SCAN_CHARS / 2 + 1), 'a'.repeat(MAX_SCAN_CHARS / 2)]),
    ScanLimitError,
  );
  assert.throws(() => evaluate(policy, 'prompt', `${edge}a`), ScanLimitError);
});
