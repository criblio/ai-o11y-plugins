import { expect, mock, test } from 'claude-code/testing';
import { FLUSH_INTERVAL_MS, INITIAL_LOAD_WAIT_MS, MOD_VERSION } from '../hooks/register.js';
import { encodeQueueFile, MAX_SCAN_CHARS, REFRESH_INTERVAL_MS } from '../hooks/core.bundle.js';
import {
  FIXTURE_POLICY,
  NOT_LOADED,
  OVERLAP_CASE,
  OVERLAP_POLICY,
  PROMPT_CASES,
  REDACTION_FAILED_CASES,
  REDACTION_FAILED_POLICY,
  RULE_IDS,
  SECRETS,
  SLASH_COMMAND_CASE,
  TOOL_INPUT_CASES,
  TOOL_OUTPUT_CASES,
} from './fixtures/anchor.js';

const POLICY_FILE = '/policies/current.json';
const OTLP_ENDPOINT = 'https://default.tenant.example.com:20001/v1/logs';
const FILE_OPTIONS = { options: { policy_file: POLICY_FILE, otlp_endpoint: OTLP_ENDPOINT } };
const ENDPOINT_OPTIONS = {
  options: {
    cribl_api_url: 'https://tenant.example.com/api/v1',
    cribl_client_id: 'client-id',
    cribl_client_secret: 'client-secret',
    otlp_endpoint: OTLP_ENDPOINT,
  },
};
const LOGIN = JSON.stringify({ userID: 'device-1', oauthAccount: { emailAddress: 'dev@example.com' } });
const QUEUE_DIR = '/home/dev/.claude/cribl-ai-o11y-policy/queue';
const START = 1_700_000_000_000;
const FOREVER = 10 ** 12;

type Host = {
  clock: any;
  posts: Array<{ url: string; body: any }>;
  files: Map<string, string>;
  toolInputs: any[];
  toasts: string[];
  /** Mods API calls in the order the mod made them, as "name:detail". */
  calls: string[];
  sessionId: { current: string };
};

/**
 * Stubs every mods API call the mod makes. `otlp` answers the collector,
 * `endpoint` answers the token exchange and the policy GET.
 */
function host(
  on: any,
  setup: {
    policy?: unknown;
    otlp?: any;
    endpoint?: any;
    toolResult?: any;
    files?: Record<string, string>;
    /** Answers `$.session.id()`; absent means the call is refused. */
    sessionId?: string | null;
  } = {},
): Host {
  const clock = mock.clock(on, { now: START });
  mock.env(on, { HOME: '/home/dev' });
  const posts: Host['posts'] = [];
  const toolInputs: any[] = [];
  const toasts: string[] = [];
  const calls: string[] = [];
  const sessionId = { current: setup.sessionId === undefined ? 'session-1' : (setup.sessionId as string) };
  const files = new Map<string, string>(Object.entries(setup.files ?? {}));
  files.set(POLICY_FILE, JSON.stringify(setup.policy ?? FIXTURE_POLICY));
  files.set('/home/dev/.claude.json', LOGIN);

  on('ui.log', () => ({ value: undefined }));
  on('ui.toast', ($: any, e: any) => {
    toasts.push(e.text);
    return { value: undefined };
  });
  on('session.id', () => (sessionId.current ? { value: sessionId.current } : { deny: 'no session id' }));
  on('session.version', () => ({ value: { version: '2.1.330' } }));
  on('session.identity', () => ({ deny: 'refused for a user mod' }));
  on(
    'fs.read',
    ($: any, e: any) => (
      calls.push(`fs.read:${e.path}`),
      files.has(e.path) ? { value: files.get(e.path) } : { deny: 'ENOENT' }
    ),
  );
  on('fs.write', ($: any, e: any) => {
    files.set(e.path, e.text);
    return { value: undefined };
  });
  on('fs.list', ($: any, e: any) => ({
    ...(calls.push(`fs.list:${e.path}`), {}),
    value: [...files.keys()]
      .filter((path) => path.startsWith(`${e.path}/`))
      .map((path) => ({ name: path.slice(e.path.length + 1), kind: 'file', size: 0, mtimeMs: 0, isLink: false })),
  }));
  on('http.fetch', async ($: any, e: any) => {
    calls.push(`http.fetch:${e.url}`);
    if (e.url.endsWith('/v1/logs')) {
      posts.push({ url: e.url, body: JSON.parse(e.init.body) });
      return setup.otlp ? setup.otlp(clock) : { value: { status: 200, ok: true, headers: {}, text: '' } };
    }
    if (setup.endpoint) return setup.endpoint(e, clock);
    return { deny: 'no network in this test' };
  });
  on('session.start', () => ({ cwd: '/work' }));
  on('prompt.submit', ($: any, e: any) => ({ text: e.text }));
  on('tool.call', ($: any, e: any) => {
    toolInputs.push(e);
    return setup.toolResult ? setup.toolResult(e) : { result: 'ok', text: 'ok' };
  });
  return { clock, posts, files, toolInputs, toasts, calls, sessionId };
}

async function startSession($: any, h: Host) {
  await $.session.start({ surface: 'terminal', isInteractive: true, cwd: '/work' });
  await h.clock.settle();
}

/** Every log record posted so far, as { body, attributes }. */
function logs(h: Host) {
  return h.posts.flatMap((post) =>
    post.body.resourceLogs[0].scopeLogs[0].logRecords.map((record: any) => ({
      body: record.body.stringValue,
      attributes: Object.fromEntries(record.attributes.map((a: any) => [a.key, Object.values(a.value)[0]])),
    })),
  );
}

function decisions(h: Host) {
  return logs(h)
    .filter((log) => log.body === 'cribl.policy.violation')
    .map((log) => [log.attributes.surface, log.attributes.action, log.attributes.rule_id]);
}

async function flush(h: Host) {
  await h.clock.advance(FLUSH_INTERVAL_MS);
}

function expectNoSecrets(h: Host) {
  const sent =
    JSON.stringify(h.posts) + JSON.stringify([...h.files.entries()].filter(([path]) => path.startsWith(QUEUE_DIR)));
  for (const secret of SECRETS) expect(sent.includes(secret)).toBe(false);
}

/** The tool's own arguments: without `tool` and the `tool_use_id` the engine stamps. */
function argsOf(input: any) {
  const { tool: _, tool_use_id: __, ...args } = input;
  return args;
}

// ── Never fetched ────────────────────────────────────────────────────────────

test(
  'before session.start, prompts are dropped and tool calls denied',
  { options: { otlp_endpoint: OTLP_ENDPOINT } },
  async ($, on) => {
    const h = host(on);
    expect(await $.prompt.submit({ text: 'hello' })).toEqual({ drop: NOT_LOADED });
    expect(await $.tool.call({ tool: 'Bash', command: 'ls' })).toEqual({ deny: NOT_LOADED });
    expect(h.toolInputs).toHaveLength(0);
  },
);

test(
  'a first fetch that never answers holds the first prompt for the wait limit, then blocks everything',
  ENDPOINT_OPTIONS,
  async ($, on) => {
    const h = host(on, {
      endpoint: async (e: any, clock: any) => {
        await clock.sleep(FOREVER);
        return { value: { status: 200, ok: true, headers: {}, text: '{}' } };
      },
    });
    await startSession($, h);
    const first = $.prompt.submit({ text: 'hello' });
    await h.clock.advance(INITIAL_LOAD_WAIT_MS);
    expect(await first).toEqual({ drop: NOT_LOADED });
    // The wait is spent: nothing else in the session waits again.
    expect(await $.prompt.submit({ text: 'hello again' })).toEqual({ drop: NOT_LOADED });
    expect(await $.tool.call({ tool: 'Read', file_path: 'a.txt' })).toEqual({ deny: NOT_LOADED });
    expect(h.toolInputs).toHaveLength(0);
  },
);

test('a failed fetch leaves everything blocked, and the heartbeat says none', ENDPOINT_OPTIONS, async ($, on) => {
  const h = host(on, { endpoint: () => ({ value: { status: 503, ok: false, headers: {}, text: '' } }) });
  await startSession($, h);
  expect(await $.prompt.submit({ text: 'hello' })).toEqual({ drop: NOT_LOADED });
  await flush(h);
  const [heartbeat] = logs(h);
  expect(heartbeat.body).toBe('cribl.policy.heartbeat');
  expect(heartbeat.attributes.policy_version).toBe('none');
  expect(heartbeat.attributes.policy_source).toBe('none');
});

test(
  'a custom policy macro id is the one the policy is read from',
  {
    options: { ...ENDPOINT_OPTIONS.options, cribl_policy_macro: 'custom_policy_macro' },
  },
  async ($, on) => {
    const urls: string[] = [];
    const h = host(on, {
      endpoint: (e: any) => {
        urls.push(e.url);
        return e.url.endsWith('/oauth/token')
          ? { value: { status: 200, ok: true, headers: {}, text: '{"access_token":"tok","expires_in":3600}' } }
          : policyAnswer(FIXTURE_POLICY);
      },
    });
    await startSession($, h);
    expect(urls[1]).toBe('https://tenant.example.com/api/v1/m/default_search/search/macros/custom_policy_macro');
    expect((await $.prompt.submit({ text: 'my key is AKIAIOSFODNN7EXAMPLE' })).drop).toMatch(/^Cribl policy version 7/);
  },
);

test(
  'a policy macro id with a slash is URL-encoded in the macro path',
  {
    options: { ...ENDPOINT_OPTIONS.options, cribl_policy_macro: 'team/ai_o11y_policy' },
  },
  async ($, on) => {
    const urls: string[] = [];
    const h = host(on, {
      endpoint: (e: any) => {
        urls.push(e.url);
        return e.url.endsWith('/oauth/token')
          ? { value: { status: 200, ok: true, headers: {}, text: '{"access_token":"tok","expires_in":3600}' } }
          : { value: { status: 503, ok: false, headers: {}, text: '' } };
      },
    });
    await startSession($, h);
    expect(urls).toContain('https://tenant.example.com/api/v1/m/default_search/search/macros/team%2Fai_o11y_policy');
  },
);

test('{status:"none"} from the endpoint counts as never loaded', ENDPOINT_OPTIONS, async ($, on) => {
  const h = host(on, {
    endpoint: (e: any) =>
      e.url.endsWith('/oauth/token')
        ? { value: { status: 200, ok: true, headers: {}, text: '{"access_token":"tok","expires_in":3600}' } }
        : policyAnswer({ status: 'none' }),
  });
  await startSession($, h);
  expect(await $.prompt.submit({ text: 'hello' })).toEqual({ drop: NOT_LOADED });
  expect(await $.tool.call({ tool: 'Bash', command: 'ls' })).toEqual({ deny: NOT_LOADED });
});

test('the endpoint path loads the policy with a bearer token and enforces it', ENDPOINT_OPTIONS, async ($, on) => {
  const seen: any[] = [];
  const h = host(on, {
    endpoint: (e: any) => {
      seen.push(e);
      return e.url.endsWith('/oauth/token')
        ? { value: { status: 200, ok: true, headers: {}, text: '{"access_token":"tok","expires_in":3600}' } }
        : policyAnswer(FIXTURE_POLICY);
    },
  });
  await startSession($, h);
  expect(seen[1].url).toBe('https://tenant.example.com/api/v1/m/default_search/search/macros/ai_o11y_policy');
  expect(seen[1].init.headers.authorization).toBe('Bearer tok');
  const answer = await $.prompt.submit({ text: 'my key is AKIAIOSFODNN7EXAMPLE' });
  expect(answer.drop).toMatch(RULE_IDS.AWS);
  await flush(h);
  expect(logs(h)[0].attributes.policy_source).toBe('endpoint');
});

// ── The anchor: every surface × action ───────────────────────────────────────

for (const c of PROMPT_CASES) {
  test(`anchor ${c.id}: prompt`, FILE_OPTIONS, async ($, on) => {
    const h = host(on);
    await startSession($, h);
    const answer = await $.prompt.submit({ text: c.text });
    if (c.outcome === 'block') {
      expect(answer.drop).toMatch(/^Cribl policy version 7 blocked this prompt/);
    } else {
      expect(answer.text).toBe(c.outcome === 'rewrite' ? c.expected : c.text);
    }
    await flush(h);
    expect(decisions(h)).toEqual(c.decisions);
    expectNoSecrets(h);
  });
}

for (const c of TOOL_INPUT_CASES) {
  test(`anchor ${c.id}: tool input`, FILE_OPTIONS, async ($, on) => {
    const h = host(on);
    await startSession($, h);
    const answer = await $.tool.call(c.input as any);
    if (c.outcome === 'block') {
      expect(answer.deny).toMatch(/^Cribl policy version 7 blocked this tool call/);
      expect(h.toolInputs).toHaveLength(0);
    } else {
      expect(answer.result).toBe('ok');
      const ran = argsOf(h.toolInputs[0]);
      expect(ran).toEqual(argsOf(c.outcome === 'rewrite' ? c.expected : c.input));
    }
    await flush(h);
    expect(decisions(h)).toEqual(c.decisions);
    for (const log of logs(h).filter((l) => l.body === 'cribl.policy.violation')) {
      expect(log.attributes['tool.name']).toBe(c.input.tool);
    }
    expectNoSecrets(h);
  });
}

for (const c of TOOL_OUTPUT_CASES) {
  test(`anchor ${c.id}: tool output`, FILE_OPTIONS, async ($, on) => {
    const h = host(on, { toolResult: () => ({ result: c.result, text: c.text ?? c.result }) });
    await startSession($, h);
    const answer = await $.tool.call({ tool: 'Read', file_path: 'users.csv' } as any);
    expect(h.toolInputs).toHaveLength(1);
    if (c.outcome === 'block') {
      expect(answer.deny).toMatch(/^Cribl policy version 7 blocked this tool result/);
    } else if (c.outcome === 'rewrite') {
      expect(answer).toEqual({ result: c.expected });
    } else {
      expect(answer.result).toEqual(c.result);
    }
    await flush(h);
    expect(decisions(h)).toEqual(c.decisions);
    expectNoSecrets(h);
  });
}

test(
  'anchor R1: a redaction that re-matches a rule drops the prompt',
  { options: { policy_file: POLICY_FILE, otlp_endpoint: OTLP_ENDPOINT } },
  async ($, on) => {
    const h = host(on, { policy: REDACTION_FAILED_POLICY });
    await startSession($, h);
    const [c] = REDACTION_FAILED_CASES;
    const answer = await $.prompt.submit({ text: c.text });
    expect(answer.drop).toMatch(/could not be redacted/);
    await flush(h);
    expect(decisions(h)).toEqual(c.decisions);
  },
);

test('anchor R2: a slash command that needs a redaction is dropped', FILE_OPTIONS, async ($, on) => {
  const h = host(on);
  await startSession($, h);
  const answer = await $.prompt.submit({ text: SLASH_COMMAND_CASE.text, command: SLASH_COMMAND_CASE.command } as any);
  expect(answer.drop).toMatch(/could not be redacted/);
  await flush(h);
  expect(decisions(h)).toEqual(SLASH_COMMAND_CASE.decisions);
});

test('a tool error whose output needs a redaction is withheld', FILE_OPTIONS, async ($, on) => {
  const h = host(on, {
    toolResult: () => ({ isError: true, result: 'no user ada@example.com', text: 'no user ada@example.com' }),
  });
  await startSession($, h);
  const answer = await $.tool.call({ tool: 'Bash', command: 'lookup' } as any);
  expect(answer.deny).toMatch(/could not be redacted/);
  await flush(h);
  expect(decisions(h)).toEqual([['tool_output', 'redaction_failed', RULE_IDS.EMAIL]]);
});

// ── Fail closed ──────────────────────────────────────────────────────────────

function nested(depth: number, leaf: unknown) {
  let value: any = leaf;
  for (let i = 0; i < depth; i += 1) value = { next: value };
  return value;
}

test('a scan that throws on the tool input denies the call before it runs', FILE_OPTIONS, async ($, on) => {
  const h = host(on);
  await startSession($, h);
  const answer = await $.tool.call({ tool: 'mcp__db__query', payload: nested(80, 'x') } as any);
  expect(answer).toEqual({ deny: 'The Cribl policy check failed (throw), so this was blocked.' });
  expect(h.toolInputs).toHaveLength(0);
});

test('a scan that throws on the tool result withholds the result', FILE_OPTIONS, async ($, on) => {
  const h = host(on, { toolResult: () => ({ result: nested(80, 'x') }) });
  await startSession($, h);
  const answer = await $.tool.call({ tool: 'mcp__db__query', sql: 'select 1' } as any);
  expect(h.toolInputs).toHaveLength(1);
  expect(answer).toEqual({ deny: 'The Cribl policy check failed (throw), so this was blocked.' });
});

// ── No network on the hook path ──────────────────────────────────────────────

test('hooks answer while every network call hangs', FILE_OPTIONS, async ($, on) => {
  const h = host(on, {
    otlp: async (clock: any) => {
      await clock.sleep(FOREVER);
      return { value: { status: 200, ok: true, headers: {}, text: '' } };
    },
  });
  await startSession($, h);
  // The heartbeat send is now stuck; detect and redact still answer at once.
  expect(h.posts).toHaveLength(1);
  expect((await $.prompt.submit({ text: 'ssn 123-45-6789 on file' })).text).toBe('ssn 123-45-6789 on file');
  expect((await $.tool.call({ tool: 'Bash', command: 'echo ada@example.com' } as any)).result).toBe('ok');
  expect((await $.prompt.submit({ text: 'my key is AKIAIOSFODNN7EXAMPLE' })).drop).toMatch(RULE_IDS.AWS);
});

// ── Reports ──────────────────────────────────────────────────────────────────

test('one heartbeat per session start, attributed from the login record', FILE_OPTIONS, async ($, on) => {
  const h = host(on);
  await startSession($, h);
  await flush(h);
  const heartbeats = logs(h).filter((l) => l.body === 'cribl.policy.heartbeat');
  expect(heartbeats).toHaveLength(1);
  expect(heartbeats[0].attributes).toEqual({
    policy_version: '7',
    client: 'claude_code',
    'user.email': 'dev@example.com',
    'user.id': 'device-1',
    'session.id': 'session-1',
    'mod.version': MOD_VERSION,
    policy_source: 'file',
    'claude_code.version': '2.1.330',
  });
  expect(h.posts[0].body.resourceLogs[0].resource.attributes).toEqual([
    { key: 'service.name', value: { stringValue: 'cribl-ai-o11y-policy' } },
  ]);
});

test('unsent reports are written to the queue file and retried with backoff', FILE_OPTIONS, async ($, on) => {
  const h = host(on, { otlp: () => ({ value: { status: 503, ok: false, headers: {}, text: '' } }) });
  await startSession($, h);
  await $.prompt.submit({ text: 'email ada@example.com about it' });
  await flush(h);
  const saved = JSON.parse(h.files.get(`${QUEUE_DIR}/session-1.json`) ?? '{}');
  expect(saved.records.map((r: any) => r.body)).toEqual(['cribl.policy.heartbeat', 'cribl.policy.violation']);
  expectNoSecrets(h);
  const attempts = h.posts.length;
  await flush(h);
  expect(h.posts.length).toBe(attempts);
  await h.clock.advance(60_000);
  expect(h.posts.length).toBeGreaterThan(attempts);
});

test('a restart sends the reports a stopped session left behind', FILE_OPTIONS, async ($, on) => {
  const leftover = {
    timeMs: START - 60 * 60 * 1000,
    body: 'cribl.policy.violation',
    attributes: {
      rule_id: RULE_IDS.EMAIL,
      action: 'redact',
      surface: 'prompt',
      policy_version: 6,
      client: 'claude_code',
      'session.id': 'old',
    },
  };
  const stalePath = `${QUEUE_DIR}/old.json`;
  const h = host(on, { files: { [stalePath]: encodeQueueFile([leftover], START - 60 * 60 * 1000) } });
  await startSession($, h);
  const sent = logs(h);
  expect(sent.some((l) => l.attributes['session.id'] === 'old' && l.attributes.policy_version === '6')).toBe(true);
  expect(JSON.parse(h.files.get(stalePath) ?? '{}').records).toEqual([]);
});

test('session.end saves reports that have not been sent yet', FILE_OPTIONS, async ($, on) => {
  const h = host(on, {
    otlp: async (clock: any) => {
      await clock.sleep(FOREVER);
      return { value: { status: 200, ok: true, headers: {}, text: '' } };
    },
  });
  on('session.end', () => ({ sessionId: 'session-1' }));
  await startSession($, h);
  await $.prompt.submit({ text: 'ssn 123-45-6789 on file' });
  await $.session.end({ reason: 'prompt_input_exit' } as any);
  const saved = JSON.parse(h.files.get(`${QUEUE_DIR}/session-1.json`) ?? '{}');
  expect(saved.records.some((r: any) => r.attributes.rule_id === RULE_IDS.SSN)).toBe(true);
});

// ── Refresh ──────────────────────────────────────────────────────────────────

test('the policy refreshes on the interval and hooks enforce the new copy', FILE_OPTIONS, async ($, on) => {
  const h = host(on);
  await startSession($, h);
  expect((await $.prompt.submit({ text: 'ssn 123-45-6789' })).text).toBe('ssn 123-45-6789');
  const v8 = {
    ...FIXTURE_POLICY,
    version: 8,
    rules: FIXTURE_POLICY.rules.map((rule) =>
      rule.rule_id === RULE_IDS.SSN ? { ...rule, actions: { ...rule.actions, prompt: 'block' } } : rule,
    ),
  };
  h.files.set(POLICY_FILE, JSON.stringify(v8));
  await h.clock.advance(REFRESH_INTERVAL_MS);
  expect((await $.prompt.submit({ text: 'ssn 123-45-6789' })).drop).toMatch(/^Cribl policy version 8 blocked/);
});

test('a refresh that fails keeps enforcing the last copy', FILE_OPTIONS, async ($, on) => {
  const h = host(on);
  await startSession($, h);
  h.files.set(POLICY_FILE, 'not json');
  await h.clock.advance(REFRESH_INTERVAL_MS);
  expect((await $.prompt.submit({ text: 'my key is AKIAIOSFODNN7EXAMPLE' })).drop).toMatch(/^Cribl policy version 7/);
});

// ── Overlapping rules, structured results, the size cap ──────────────────────

test('anchor P9: overlapping redact rules leave one token and no partial match', FILE_OPTIONS, async ($, on) => {
  const h = host(on, { policy: OVERLAP_POLICY });
  await startSession($, h);
  const answer = await $.prompt.submit({ text: OVERLAP_CASE.text });
  expect(answer.text).toBe(OVERLAP_CASE.expected);
  await flush(h);
  expect(decisions(h)).toEqual(OVERLAP_CASE.decisions);
  expectNoSecrets(h);
});

test(
  'a structured result is redacted in its keys and values; context entries are returned as they came',
  FILE_OPTIONS,
  async ($, on) => {
    const result = { rows: [{ owner: 'ada@example.com', 'bob@example.org': 1 }], count: 2 };
    const h = host(on, { toolResult: () => ({ result, text: JSON.stringify(result), context: ['note: 3 rows'] }) });
    await startSession($, h);
    const answer = await $.tool.call({ tool: 'mcp__db__query', sql: 'select 1' } as any);
    const token = `[redacted:${RULE_IDS.EMAIL}]`;
    expect(answer).toEqual({ result: { rows: [{ owner: token, [token]: 1 }], count: 2 }, context: ['note: 3 rows'] });
  },
);

test(
  'a redact match inside context entries, which cannot be changed, withholds the result',
  FILE_OPTIONS,
  async ($, on) => {
    const h = host(on, { toolResult: () => ({ result: 'ok', text: 'ok', context: ['mail ada@example.com'] }) });
    await startSession($, h);
    expect((await $.tool.call({ tool: 'mcp__db__query' } as any)).deny).toMatch(/could not be redacted/);
    await flush(h);
    expect(decisions(h)).toEqual([['tool_output', 'redaction_failed', RULE_IDS.EMAIL]]);
  },
);

test('a non-string result with nothing to match passes through unchanged', FILE_OPTIONS, async ($, on) => {
  const h = host(on, { toolResult: () => ({ result: 42, text: '42' }) });
  await startSession($, h);
  expect((await $.tool.call({ tool: 'mcp__db__count' } as any)).result).toBe(42);
});

test('a prompt too large to scan is dropped by the .catch', FILE_OPTIONS, async ($, on) => {
  const h = host(on);
  await startSession($, h);
  const answer = await $.prompt.submit({ text: 'a'.repeat(MAX_SCAN_CHARS + 1) });
  expect(answer).toEqual({ drop: 'The Cribl policy check failed (throw), so this was blocked.' });
});

test('a tool input or result too large to scan is denied by the .catch', FILE_OPTIONS, async ($, on) => {
  const huge = 'a'.repeat(MAX_SCAN_CHARS + 1);
  const h = host(on, { toolResult: (e: any) => ({ result: e.command === 'big-out' ? huge : 'ok', text: 'ok' }) });
  await startSession($, h);
  expect(await $.tool.call({ tool: 'Bash', command: huge } as any)).toEqual({
    deny: 'The Cribl policy check failed (throw), so this was blocked.',
  });
  expect(h.toolInputs).toHaveLength(0);
  expect(await $.tool.call({ tool: 'Bash', command: 'big-out' } as any)).toEqual({
    deny: 'The Cribl policy check failed (throw), so this was blocked.',
  });
  expect(h.toolInputs).toHaveLength(1);
});

// ── Loading: retry, and what the user is told ────────────────────────────────

const TOKEN_OK = { value: { status: 200, ok: true, headers: {}, text: '{"access_token":"tok","expires_in":3600}' } };
function policyAnswer(policy: unknown, url: string | null = null) {
  return {
    value: {
      status: 200,
      ok: true,
      headers: {},
      text: JSON.stringify({
        items: [{ id: 'ai_o11y_policy', replacement: JSON.stringify({ policy, otlp_logs_url: url }) }],
        count: 1,
      }),
    },
  };
}

const POLICY_OK = policyAnswer(FIXTURE_POLICY);
const FAIL_503 = { value: { status: 503, ok: false, headers: {}, text: '' } };

test(
  'a failed first load retries on a short doubling backoff, not the 30-minute interval',
  ENDPOINT_OPTIONS,
  async ($, on) => {
    let gets = 0;
    const h = host(on, {
      endpoint: (e: any) => {
        if (e.url.endsWith('/oauth/token')) return TOKEN_OK;
        gets += 1;
        return gets < 3 ? FAIL_503 : POLICY_OK;
      },
    });
    await startSession($, h);
    expect(gets).toBe(1);
    expect(await $.prompt.submit({ text: 'hello' })).toEqual({ drop: NOT_LOADED });
    await h.clock.advance(4_999);
    expect(gets).toBe(1);
    await h.clock.advance(1); // 5 s after the first failure
    await h.clock.settle();
    expect(gets).toBe(2);
    await h.clock.advance(9_999);
    expect(gets).toBe(2);
    await h.clock.advance(1); // 10 s after the second
    await h.clock.settle();
    expect(gets).toBe(3);
    expect((await $.prompt.submit({ text: 'my key is AKIAIOSFODNN7EXAMPLE' })).drop).toMatch(
      /^Cribl policy version 7 blocked/,
    );
    // Loaded: the retries stop, and the 30-minute interval takes over.
    await h.clock.advance(REFRESH_INTERVAL_MS - 20_000);
    expect(gets).toBe(3);
  },
);

// ── The first prompt of a session ────────────────────────────────────────────

/** The token answers at once; the policy takes `ms` to arrive. */
function slowPolicy(ms: number) {
  return async (e: any, clock: any) => {
    if (e.url.endsWith('/oauth/token')) return TOKEN_OK;
    await clock.sleep(ms);
    return POLICY_OK;
  };
}

test('a prompt sent while the first load is running waits for it and is enforced', ENDPOINT_OPTIONS, async ($, on) => {
  const h = host(on, { endpoint: slowPolicy(800) });
  await startSession($, h);
  const prompt = $.prompt.submit({ text: 'my key is AKIAIOSFODNN7EXAMPLE' });
  await h.clock.advance(800);
  expect((await prompt).drop).toMatch(/^Cribl policy version 7 blocked/);
  // The held prompt's violation carries the identity resolved before the load.
  await flush(h);
  const violation = logs(h).find((log) => log.body === 'cribl.policy.violation');
  expect(violation?.attributes['user.email']).toBe('dev@example.com');
});

test('a tool call sent while the first load is running waits for it and runs', ENDPOINT_OPTIONS, async ($, on) => {
  const h = host(on, { endpoint: slowPolicy(800) });
  await startSession($, h);
  const call = $.tool.call({ tool: 'Bash', command: 'ls' });
  await h.clock.advance(800);
  expect((await call).result).toBe('ok');
  expect(h.toolInputs).toHaveLength(1);
});

test('the wait ends with the load, not at the wait limit', ENDPOINT_OPTIONS, async ($, on) => {
  const h = host(on, { endpoint: slowPolicy(300) });
  await startSession($, h);
  const prompt = $.prompt.submit({ text: 'hello' });
  await h.clock.advance(300);
  expect(await prompt).toEqual({ text: 'hello' });
});

test('a load that fails does not hold the first prompt', ENDPOINT_OPTIONS, async ($, on) => {
  const h = host(on, {
    endpoint: async (e: any, clock: any) => {
      if (e.url.endsWith('/oauth/token')) return TOKEN_OK;
      await clock.sleep(300);
      return FAIL_503;
    },
  });
  await startSession($, h);
  const prompt = $.prompt.submit({ text: 'hello' });
  await h.clock.advance(300);
  expect(await prompt).toEqual({ drop: NOT_LOADED });
  // The attempt is over, so a later prompt answers at once while the retry is still waiting.
  expect(await $.prompt.submit({ text: 'hello' })).toEqual({ drop: NOT_LOADED });
});

test('once a policy is held, a hanging refresh never holds a hook', ENDPOINT_OPTIONS, async ($, on) => {
  let gets = 0;
  const h = host(on, {
    endpoint: async (e: any, clock: any) => {
      if (e.url.endsWith('/oauth/token')) return TOKEN_OK;
      gets += 1;
      if (gets === 1) return POLICY_OK;
      await clock.sleep(FOREVER);
      return POLICY_OK;
    },
  });
  await startSession($, h);
  await h.clock.advance(REFRESH_INTERVAL_MS);
  expect(gets).toBe(2);
  expect((await $.prompt.submit({ text: 'my key is AKIAIOSFODNN7EXAMPLE' })).drop).toMatch(/^Cribl policy version 7/);
});

test('the user is told once that the policy has not loaded, and again when it has', ENDPOINT_OPTIONS, async ($, on) => {
  let gets = 0;
  const h = host(on, {
    endpoint: (e: any) => {
      if (e.url.endsWith('/oauth/token')) return TOKEN_OK;
      gets += 1;
      return gets < 4 ? FAIL_503 : POLICY_OK;
    },
  });
  await startSession($, h);
  await h.clock.advance(5_000 + 10_000 + 20_000);
  await h.clock.settle();
  expect(gets).toBe(4);
  expect(h.toasts).toEqual([
    "Cribl policy hasn't loaded (the policy endpoint answered 503), so prompts and tool calls are blocked.",
    'Cribl policy version 7 loaded.',
  ]);
});

test(
  'the not-loaded toast shows once per not-loaded period, even when the reason changes',
  ENDPOINT_OPTIONS,
  async ($, on) => {
    let gets = 0;
    const answers = [FAIL_503, { value: { status: 502, ok: false, headers: {}, text: '' } }, POLICY_OK];
    const none = policyAnswer({ status: 'none' });
    const h = host(on, {
      endpoint: (e: any) => {
        if (e.url.endsWith('/oauth/token')) return TOKEN_OK;
        gets += 1;
        return answers[gets - 1] ?? none;
      },
    });
    await startSession($, h); // 503
    await h.clock.advance(5_000); // 502: a new reason, same period
    await h.clock.settle();
    await h.clock.advance(10_000); // loaded
    await h.clock.settle();
    expect(gets).toBe(3);
    expect(h.toasts).toEqual([
      "Cribl policy hasn't loaded (the policy endpoint answered 503), so prompts and tool calls are blocked.",
      'Cribl policy version 7 loaded.',
    ]);
    // The 30-minute refresh gets {status:"none"}: a new period, so one new toast; its retries add none.
    await h.clock.advance(REFRESH_INTERVAL_MS - 15_000);
    await h.clock.settle();
    await h.clock.advance(5_000 + 10_000);
    await h.clock.settle();
    expect(gets).toBe(6);
    expect(h.toasts).toHaveLength(3);
    expect(h.toasts[2]).toBe(
      'Cribl policy hasn\'t loaded (endpoint answered {"status":"none"}), so prompts and tool calls are blocked.',
    );
  },
);

test(
  'a rejected token is retried on the short backoff with a fresh token, and the last copy keeps enforcing',
  ENDPOINT_OPTIONS,
  async ($, on) => {
    let gets = 0;
    let tokens = 0;
    const h = host(on, {
      endpoint: (e: any) => {
        if (e.url.endsWith('/oauth/token')) {
          tokens += 1;
          return TOKEN_OK;
        }
        gets += 1;
        return gets === 2 ? { value: { status: 401, ok: false, headers: {}, text: '' } } : POLICY_OK;
      },
    });
    await startSession($, h);
    expect([gets, tokens]).toEqual([1, 1]);
    await h.clock.advance(REFRESH_INTERVAL_MS); // the refresh is rejected
    await h.clock.settle();
    expect([gets, tokens]).toEqual([2, 1]);
    expect((await $.prompt.submit({ text: 'my key is AKIAIOSFODNN7EXAMPLE' })).drop).toMatch(
      /^Cribl policy version 7 blocked/,
    );
    await h.clock.advance(5_000);
    await h.clock.settle();
    expect([gets, tokens]).toEqual([3, 2]);
  },
);

const DISCOVERED_LOGS_URL = 'https://default.main.myorg.cribl.cloud:20001/v1/logs';
const ENDPOINT_CREDENTIALS = {
  options: {
    cribl_api_url: 'https://tenant.example.com/api/v1',
    cribl_client_id: 'client-id',
    cribl_client_secret: 'client-secret',
  },
};

/** Answers the token exchange, and the Search Macro request with the destination envelope. */
function discoveryEndpoint(e: any) {
  if (e.url.endsWith('/oauth/token')) return TOKEN_OK;
  expect(e.url).toMatch(/\/m\/default_search\/search\/macros\/ai_o11y_policy$/);
  return policyAnswer(FIXTURE_POLICY, DISCOVERED_LOGS_URL);
}

test('reports go to the logs URL the policy endpoint reports', ENDPOINT_CREDENTIALS, async ($, on) => {
  const h = host(on, {
    endpoint: discoveryEndpoint,
  });
  await startSession($, h);
  expect(h.posts.length).toBeGreaterThan(0);
  expect(h.posts.every((post) => post.url === DISCOVERED_LOGS_URL)).toBe(true);
  expect([...h.files.values()].some((text) => text.includes(DISCOVERED_LOGS_URL))).toBe(true);
});

test('otlp_endpoint overrides the URL the policy endpoint reports', ENDPOINT_OPTIONS, async ($, on) => {
  const h = host(on, {
    endpoint: discoveryEndpoint,
  });
  await startSession($, h);
  expect(h.posts.length).toBeGreaterThan(0);
  expect(h.posts.every((post) => post.url === OTLP_ENDPOINT)).toBe(true);
});

test('a refresh that fails keeps the logs URL already learned', ENDPOINT_CREDENTIALS, async ($, on) => {
  let up = true;
  const h = host(on, {
    endpoint: (e: any) =>
      up || e.url.endsWith('/oauth/token')
        ? discoveryEndpoint(e)
        : { value: { status: 503, ok: false, headers: {}, text: '' } },
  });
  await startSession($, h);
  up = false;
  await h.clock.advance(REFRESH_INTERVAL_MS);
  await h.clock.settle();
  await $.prompt.submit({ text: 'email ada@example.com about it' });
  await flush(h);
  expect(h.posts.length).toBeGreaterThan(1);
  expect(h.posts.every((post) => post.url === DISCOVERED_LOGS_URL)).toBe(true);
});

test('a saved logs URL delivers reports when the policy endpoint is down', ENDPOINT_CREDENTIALS, async ($, on) => {
  const leftover = {
    timeMs: START - 60 * 60 * 1000,
    body: 'cribl.policy.violation',
    attributes: {
      rule_id: RULE_IDS.EMAIL,
      action: 'redact',
      surface: 'prompt',
      policy_version: 6,
      client: 'claude_code',
      'session.id': 'old',
    },
  };
  const h = host(on, {
    files: {
      [`${QUEUE_DIR}/old.json`]: encodeQueueFile([leftover], START - 60 * 60 * 1000, 'old', DISCOVERED_LOGS_URL),
    },
    endpoint: () => ({ value: { status: 503, ok: false, headers: {}, text: '' } }),
  });
  await startSession($, h);
  expect(h.posts.some((post) => post.url === DISCOVERED_LOGS_URL)).toBe(true);
  expect(logs(h).some((log) => log.attributes['session.id'] === 'old')).toBe(true);
});

test('the policy loads before any queue file is listed or read', FILE_OPTIONS, async ($, on) => {
  const h = host(on, { files: { [`${QUEUE_DIR}/old.json`]: encodeQueueFile([], 0, 'old') } });
  await startSession($, h);
  const loadedAt = h.calls.indexOf(`fs.read:${POLICY_FILE}`);
  const listedAt = h.calls.findIndex((call) => call.startsWith('fs.list:'));
  expect(loadedAt).toBeGreaterThanOrEqual(0);
  expect(listedAt).toBeGreaterThan(loadedAt);
});

// ── Queue files ──────────────────────────────────────────────────────────────

function queueFiles(h: Host) {
  return [...h.files.keys()].filter((path) => path.startsWith(`${QUEUE_DIR}/`));
}

test('a session with no id writes a random queue file, never unknown.json', FILE_OPTIONS, async ($, on) => {
  const h = host(on, { sessionId: null });
  await startSession($, h);
  await flush(h);
  const files = queueFiles(h);
  expect(files).toHaveLength(1);
  expect(files[0]).toMatch(/\/session-[0-9a-f]{8}\.json$/);
});

test("a new session reuses a dead session's emptied queue file instead of adding one", FILE_OPTIONS, async ($, on) => {
  const old = `${QUEUE_DIR}/old.json`;
  const h = host(on, { files: { [old]: encodeQueueFile([], 0, 'old') } });
  await startSession($, h);
  await flush(h);
  expect(queueFiles(h)).toEqual([old]);
  expect(JSON.parse(h.files.get(old) ?? '{}').owner).toBe('session-1');
});

test('session.end re-reads the session id for the reports it saves', FILE_OPTIONS, async ($, on) => {
  const h = host(on, { otlp: () => ({ value: { status: 503, ok: false, headers: {}, text: '' } }) });
  on('session.end', () => ({ sessionId: 'session-2' }));
  await startSession($, h);
  h.sessionId.current = 'session-2';
  await $.session.end({ reason: 'prompt_input_exit' } as any);
  const saved = JSON.parse(h.files.get(`${QUEUE_DIR}/session-1.json`) ?? '{}');
  expect(saved.owner).toBe('session-2');
  expect(saved.records.length).toBeGreaterThan(0);
});

// ── NUG-1344: Edge-triggered heartbeats on policy version/source transitions ─

function heartbeatsOf(h: Host) {
  return logs(h)
    .filter((log) => log.body === 'cribl.policy.heartbeat')
    .map((log) => ({
      policy_version: log.attributes.policy_version,
      policy_source: log.attributes.policy_source,
    }));
}

test(
  'NUG-1344: failed startup emits none heartbeat, then 5s retry emits follow-up heartbeat for loaded version',
  ENDPOINT_OPTIONS,
  async ($, on) => {
    const v1 = { ...FIXTURE_POLICY, version: 1 };
    let gets = 0;
    const h = host(on, {
      endpoint: (e: any) => {
        if (e.url.endsWith('/oauth/token')) return TOKEN_OK;
        gets += 1;
        return gets === 1 ? FAIL_503 : policyAnswer(v1);
      },
    });
    await startSession($, h);
    expect(heartbeatsOf(h)).toEqual([{ policy_version: 'none', policy_source: 'none' }]);

    await h.clock.advance(5_000);
    await h.clock.settle();
    await flush(h);
    expect(heartbeatsOf(h)).toEqual([
      { policy_version: 'none', policy_source: 'none' },
      { policy_version: '1', policy_source: 'endpoint' },
    ]);
  },
);

test(
  'NUG-1344: 30-minute refresh loading a new policy version emits a follow-up heartbeat',
  ENDPOINT_OPTIONS,
  async ($, on) => {
    const v1 = { ...FIXTURE_POLICY, version: 1 };
    const v2 = { ...FIXTURE_POLICY, version: 2 };
    let gets = 0;
    const h = host(on, {
      endpoint: (e: any) => {
        if (e.url.endsWith('/oauth/token')) return TOKEN_OK;
        gets += 1;
        return gets === 1 ? policyAnswer(v1) : policyAnswer(v2);
      },
    });
    await startSession($, h);
    expect(heartbeatsOf(h)).toEqual([{ policy_version: '1', policy_source: 'endpoint' }]);

    await h.clock.advance(REFRESH_INTERVAL_MS);
    await h.clock.settle();
    await flush(h);
    expect(heartbeatsOf(h)).toEqual([
      { policy_version: '1', policy_source: 'endpoint' },
      { policy_version: '2', policy_source: 'endpoint' },
    ]);
  },
);

test(
  'NUG-1344: 30-minute refresh returning the same policy version does not emit a duplicate heartbeat',
  ENDPOINT_OPTIONS,
  async ($, on) => {
    const v1 = { ...FIXTURE_POLICY, version: 1 };
    let gets = 0;
    const h = host(on, {
      endpoint: (e: any) => {
        if (e.url.endsWith('/oauth/token')) return TOKEN_OK;
        gets += 1;
        return policyAnswer(v1);
      },
    });
    await startSession($, h);
    expect(gets).toBe(1);
    expect(heartbeatsOf(h)).toEqual([{ policy_version: '1', policy_source: 'endpoint' }]);

    await h.clock.advance(REFRESH_INTERVAL_MS);
    await h.clock.settle();
    await flush(h);
    expect(gets).toBe(2);
    expect(heartbeatsOf(h)).toEqual([{ policy_version: '1', policy_source: 'endpoint' }]);
  },
);

test(
  'NUG-1344: 30-minute refresh failure keeps current policy and does not emit a duplicate heartbeat',
  ENDPOINT_OPTIONS,
  async ($, on) => {
    const v1 = { ...FIXTURE_POLICY, version: 1 };
    let gets = 0;
    const h = host(on, {
      endpoint: (e: any) => {
        if (e.url.endsWith('/oauth/token')) return TOKEN_OK;
        gets += 1;
        return gets === 1 ? policyAnswer(v1) : FAIL_503;
      },
    });
    await startSession($, h);
    expect(heartbeatsOf(h)).toEqual([{ policy_version: '1', policy_source: 'endpoint' }]);

    await h.clock.advance(REFRESH_INTERVAL_MS);
    await h.clock.settle();
    await flush(h);
    expect(gets).toBe(2);
    expect(heartbeatsOf(h)).toEqual([{ policy_version: '1', policy_source: 'endpoint' }]);
  },
);

test(
  'NUG-1344: 30-minute refresh returning {status:"none"} clears policy and emits a none heartbeat',
  ENDPOINT_OPTIONS,
  async ($, on) => {
    const v1 = { ...FIXTURE_POLICY, version: 1 };
    let gets = 0;
    const h = host(on, {
      endpoint: (e: any) => {
        if (e.url.endsWith('/oauth/token')) return TOKEN_OK;
        gets += 1;
        return gets === 1 ? policyAnswer(v1) : policyAnswer({ status: 'none' });
      },
    });
    await startSession($, h);
    expect(heartbeatsOf(h)).toEqual([{ policy_version: '1', policy_source: 'endpoint' }]);

    await h.clock.advance(REFRESH_INTERVAL_MS);
    await h.clock.settle();
    await flush(h);
    expect(heartbeatsOf(h)).toEqual([
      { policy_version: '1', policy_source: 'endpoint' },
      { policy_version: 'none', policy_source: 'none' },
    ]);
  },
);

test(
  'prompt redaction shows a toast naming only redacted rule IDs and never the matched text',
  FILE_OPTIONS,
  async ($, on) => {
    const h = host(on);
    await startSession($, h);
    const answer = await $.prompt.submit({ text: 'ssn 123-45-6789 for ada@example.com' });
    expect(answer.text).toBe(`ssn 123-45-6789 for [redacted:${RULE_IDS.EMAIL}]`);
    expect(h.toasts).toEqual([`Cribl policy redacted sensitive content before sending (${RULE_IDS.EMAIL}).`]);
    expect(h.toasts[0]).not.toContain('ada@example.com');
    expect(h.toasts[0]).not.toContain(RULE_IDS.SSN);
  },
);
