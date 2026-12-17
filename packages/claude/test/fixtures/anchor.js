// The hand-listed anchor for track B. Written before the implementation: every
// case names its input and the (surface, action, rule_id) decisions the mod must
// make, plus what Claude Code must receive. Both test suites assert these.

const EMAIL = 'ai-o11y-email_llm';
const AWS = 'ai-o11y-aws_access_key_id_v1_llm';
const SSN = 'ai-o11y-us_ssn_llm';
const TOKEN = 'test-redacted_word';
const URL_CREDENTIALS = 'ai-o11y-url_credentials_llm';

export const RULE_IDS = { EMAIL, AWS, SSN, TOKEN, URL_CREDENTIALS };

export const NOT_LOADED = "Cribl policy hasn't loaded, so this was blocked.";

/**
 * Coverage of every surface × action a saved policy can carry. A rule with every
 * surface off is rejected, so these cases do not include one:
 *   prompt       detect=ssn    redact=email  block=aws
 *   tool_input   detect=email  redact=ssn    block=aws
 *   tool_output  detect=ssn    redact=email  block=aws
 * P5, T4, and O4 are an address that no saved rule matches.
 */
export const FIXTURE_POLICY = {
  schema_version: 1,
  version: 7,
  audience: 'org',
  generated_at: '2026-11-20T18:00:00.000Z',
  generated_by: 'admin@example.com',
  rules: [
    {
      rule_id: EMAIL,
      description: 'Email address',
      pattern: '\\b[a-zA-Z0-9._+-]{1,30}@[a-zA-Z0-9.-]{1,30}\\.[a-zA-Z]{2,6}\\b',
      flags: 'gm',
      context_keywords: [{ keyword: 'email', placement: 'before' }],
      actions: { prompt: 'redact', tool_input: 'detect', tool_output: 'redact' },
    },
    {
      rule_id: AWS,
      description: 'AWS access key ID',
      pattern: '\\b((?:AKIA|ABIA|ACCA|ASIA)[0-9A-Z]{16})\\b',
      flags: 'gm',
      context_keywords: [],
      actions: { prompt: 'block', tool_input: 'block', tool_output: 'block' },
    },
    {
      rule_id: SSN,
      description: 'US Social Security number',
      pattern: '\\b\\d{3}-\\d{2}-\\d{4}\\b',
      flags: 'gm',
      context_keywords: [{ keyword: 'ssn' }],
      actions: { prompt: 'detect', tool_input: 'redact', tool_output: 'detect' },
    },
  ],
};

/** A second policy whose second rule matches the redaction token itself. */
export const REDACTION_FAILED_POLICY = {
  schema_version: 1,
  version: 3,
  audience: 'org',
  generated_at: '2026-11-20T18:00:00.000Z',
  generated_by: null,
  rules: [
    {
      rule_id: EMAIL,
      description: 'Email address',
      pattern: '\\b[a-zA-Z0-9._+-]{1,30}@[a-zA-Z0-9.-]{1,30}\\.[a-zA-Z]{2,6}\\b',
      flags: 'gm',
      context_keywords: [],
      actions: { prompt: 'redact', tool_input: 'redact', tool_output: 'redact' },
    },
    {
      rule_id: TOKEN,
      description: 'Matches the redaction token itself',
      pattern: 'redacted',
      flags: 'g',
      context_keywords: [],
      actions: { prompt: 'redact', tool_input: 'redact', tool_output: 'redact' },
    },
  ],
};

/**
 * Two redact rules whose matches overlap: the URL rule matches the whole
 * `https://user:pass@host`, and the email rule matches `pass@host` inside it.
 */
export const OVERLAP_POLICY = {
  schema_version: 1,
  version: 5,
  audience: 'org',
  generated_at: '2026-11-20T18:00:00.000Z',
  generated_by: null,
  rules: [
    {
      rule_id: EMAIL,
      description: 'Email address',
      pattern: '\\b[a-zA-Z0-9._+-]{1,30}@[a-zA-Z0-9.-]{1,30}\\.[a-zA-Z]{2,6}\\b',
      flags: 'gm',
      context_keywords: [],
      actions: { prompt: 'redact', tool_input: 'redact', tool_output: 'redact' },
    },
    {
      rule_id: URL_CREDENTIALS,
      description: 'URL with credentials',
      pattern: 'https?://[^\\s/@]+:[^\\s/@]+@[^\\s/]+',
      flags: 'gm',
      context_keywords: [],
      actions: { prompt: 'redact', tool_input: 'redact', tool_output: 'redact' },
    },
  ],
};

/** Under OVERLAP_POLICY: one merged span, one token (the rule that starts it), both rules reported. */
export const OVERLAP_CASE = {
  id: 'P9',
  text: 'connect to https://alice:hunter2@db.example.com/x now',
  expected: `connect to [redacted:${URL_CREDENTIALS}]/x now`,
  decisions: [
    ['prompt', 'redact', EMAIL],
    ['prompt', 'redact', URL_CREDENTIALS],
  ],
};

/**
 * outcome:
 *   pass      the content goes on unchanged
 *   rewrite   the content goes on as `expected`
 *   block     the prompt is dropped / the call denied / the result withheld
 * decisions: one per matched rule, each with that rule's own action on the
 * surface (redaction_failed replaces redact when a redaction can't be applied).
 */
export const PROMPT_CASES = [
  { id: 'P1', text: 'please refactor the parser', outcome: 'pass', decisions: [] },
  {
    id: 'P2',
    text: 'email ada@example.com about it',
    outcome: 'rewrite',
    expected: `email [redacted:${EMAIL}] about it`,
    decisions: [['prompt', 'redact', EMAIL]],
  },
  {
    id: 'P3',
    text: 'my key is AKIAIOSFODNN7EXAMPLE',
    outcome: 'block',
    decisions: [['prompt', 'block', AWS]],
  },
  {
    id: 'P4',
    text: 'ssn 123-45-6789 on file',
    outcome: 'pass',
    decisions: [['prompt', 'detect', SSN]],
  },
  { id: 'P5', text: 'server 10.0.0.1 is down', outcome: 'pass', decisions: [] },
  {
    id: 'P6',
    text: 'send AKIAIOSFODNN7EXAMPLE to ada@example.com, ssn 123-45-6789',
    outcome: 'block',
    decisions: [
      ['prompt', 'redact', EMAIL],
      ['prompt', 'block', AWS],
      ['prompt', 'detect', SSN],
    ],
  },
  {
    id: 'P7',
    text: 'cc ada@example.com and bob@example.org',
    outcome: 'rewrite',
    expected: `cc [redacted:${EMAIL}] and [redacted:${EMAIL}]`,
    decisions: [['prompt', 'redact', EMAIL]],
  },
  {
    id: 'P8',
    text: 'ssn 123-45-6789 for ada@example.com',
    outcome: 'rewrite',
    expected: `ssn 123-45-6789 for [redacted:${EMAIL}]`,
    decisions: [
      ['prompt', 'redact', EMAIL],
      ['prompt', 'detect', SSN],
    ],
  },
];

export const TOOL_INPUT_CASES = [
  {
    id: 'T1',
    input: { tool: 'Bash', command: 'echo ada@example.com' },
    outcome: 'pass',
    decisions: [['tool_input', 'detect', EMAIL]],
  },
  {
    id: 'T2',
    input: { tool: 'Bash', command: 'grep 123-45-6789 db.csv' },
    outcome: 'rewrite',
    expected: { tool: 'Bash', command: `grep [redacted:${SSN}] db.csv` },
    decisions: [['tool_input', 'redact', SSN]],
  },
  {
    id: 'T3',
    input: { tool: 'Bash', command: 'aws configure set aws_access_key_id AKIAIOSFODNN7EXAMPLE' },
    outcome: 'block',
    decisions: [['tool_input', 'block', AWS]],
  },
  {
    id: 'T4',
    input: { tool: 'Write', file_path: 'notes.md', content: 'host 10.0.0.1' },
    outcome: 'pass',
    decisions: [],
  },
  {
    id: 'T5',
    input: { tool: 'Write', file_path: 'notes.md', content: 'rows', meta: { owners: ['x 123-45-6789'] } },
    outcome: 'rewrite',
    expected: {
      tool: 'Write',
      file_path: 'notes.md',
      content: 'rows',
      meta: { owners: [`x [redacted:${SSN}]`] },
    },
    decisions: [['tool_input', 'redact', SSN]],
  },
  {
    // A block rule matching an object key must block, not just one matching a value.
    id: 'T6',
    input: { tool: 'Write', file_path: 'notes.md', content: 'rows', headers: { AKIAIOSFODNN7EXAMPLE: 'x' } },
    outcome: 'block',
    decisions: [['tool_input', 'block', AWS]],
  },
  {
    // A redact rule matching an object key renames the key.
    id: 'T7',
    input: { tool: 'Write', file_path: 'notes.md', content: 'rows', counts: { '123-45-6789': 3 } },
    outcome: 'rewrite',
    expected: { tool: 'Write', file_path: 'notes.md', content: 'rows', counts: { [`[redacted:${SSN}]`]: 3 } },
    decisions: [['tool_input', 'redact', SSN]],
  },
  {
    // Two keys that would be renamed to the same key can't be rewritten safely.
    id: 'T8',
    input: { tool: 'Write', file_path: 'notes.md', content: 'rows', counts: { '123-45-6789': 1, '987-65-4321': 2 } },
    outcome: 'block',
    decisions: [['tool_input', 'redaction_failed', SSN]],
  },
];

/** The call itself is clean (Read users.csv); `result` is what the tool returns. */
export const TOOL_OUTPUT_CASES = [
  {
    id: 'O1',
    result: 'contact: ada@example.com',
    outcome: 'rewrite',
    expected: `contact: [redacted:${EMAIL}]`,
    decisions: [['tool_output', 'redact', EMAIL]],
  },
  {
    id: 'O2',
    result: 'ssn 123-45-6789',
    outcome: 'pass',
    decisions: [['tool_output', 'detect', SSN]],
  },
  {
    id: 'O3',
    result: 'AKIAIOSFODNN7EXAMPLE',
    outcome: 'block',
    decisions: [['tool_output', 'block', AWS]],
  },
  { id: 'O4', result: '10.0.0.1', outcome: 'pass', decisions: [] },
  {
    // The email is an object key of a structured result; `text` is how core renders it.
    id: 'O5',
    result: { 'ada@example.com': { role: 'admin' } },
    text: '{"ada@example.com":{"role":"admin"}}',
    outcome: 'rewrite',
    expected: { [`[redacted:${EMAIL}]`]: { role: 'admin' } },
    decisions: [['tool_output', 'redact', EMAIL]],
  },
  {
    // A non-string result with the match only in `text`: nothing to rewrite, so it fails closed.
    id: 'O6',
    result: 42,
    text: 'ledger total for ada@example.com: 42',
    outcome: 'block',
    decisions: [['tool_output', 'redaction_failed', EMAIL]],
  },
];

/** Under REDACTION_FAILED_POLICY the redaction token re-matches, so it fails closed. */
export const REDACTION_FAILED_CASES = [
  {
    id: 'R1',
    surface: 'prompt',
    text: 'mail ada@example.com',
    outcome: 'block',
    decisions: [['prompt', 'redaction_failed', EMAIL]],
  },
];

/** Under FIXTURE_POLICY a slash command's text can't be rewritten, so a redact fails closed. */
export const SLASH_COMMAND_CASE = {
  id: 'R2',
  text: '/review ada@example.com',
  command: { name: 'review', args: 'ada@example.com' },
  outcome: 'block',
  decisions: [['prompt', 'redaction_failed', EMAIL]],
};

/** Strings that must never leave the mod in a report or the persisted queue. */
export const SECRETS = [
  'ada@example.com',
  'bob@example.org',
  'AKIAIOSFODNN7EXAMPLE',
  '123-45-6789',
  '987-65-4321',
  'hunter2',
];
