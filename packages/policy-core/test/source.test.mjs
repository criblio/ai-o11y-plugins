import assert from 'node:assert/strict';
import { test } from 'node:test';
import { createQueueState } from '../src/queue.js';
import { PolicyValidationError } from '../src/schema.js';
import {
  applyLogsUrl,
  DEFAULT_AUTH_AUDIENCE,
  DEFAULT_AUTH_URL,
  DEFAULT_POLICY_MACRO,
  describeError,
  fetchPolicy,
  initialPolicyState,
  nextPolicyState,
  parseConfig,
  parsePolicyResponse,
  policyUrl,
  readConfig,
  readPolicyFile,
} from '../src/source.js';
import { FIXTURE_POLICY } from './fixtures/anchor.js';

const OPTIONS = {
  cribl_api_url: 'https://tenant.example.com/api/v1/',
  cribl_client_id: 'client-id',
  cribl_client_secret: 'client-secret',
};

function macroBody(envelope, id = DEFAULT_POLICY_MACRO) {
  return JSON.stringify({
    items: [{ id, replacement: typeof envelope === 'string' ? envelope : JSON.stringify(envelope) }],
    count: 1,
  });
}

function endpointIo(
  policyAnswer,
  tokenAnswer = { status: 200, ok: true, text: '{"access_token":"tok","expires_in":3600}' },
) {
  const calls = [];
  return {
    calls,
    async fetch(url, init) {
      calls.push({ url, init });
      return url === DEFAULT_AUTH_URL ? tokenAnswer : policyAnswer;
    },
    async readFile() {
      throw new Error('no files here');
    },
  };
}

test('otlp_endpoint has no default and keeps a configured logs URL', () => {
  assert.equal(readConfig(OPTIONS).otlpEndpoint, '');
  assert.equal(parseConfig, readConfig);
  const config = readConfig({ ...OPTIONS, otlp_endpoint: '  https://default.tenant.example.com:20001/v1/logs  ' });
  assert.equal(config.otlpEndpoint, 'https://default.tenant.example.com:20001/v1/logs');
});

test('readConfig fills the defaults and trims the API URL', () => {
  const config = readConfig(OPTIONS);
  assert.equal(config.apiUrl, 'https://tenant.example.com/api/v1');
  assert.equal(config.policyMacro, DEFAULT_POLICY_MACRO);
  assert.equal(config.authUrl, DEFAULT_AUTH_URL);
  assert.equal(config.authAudience, DEFAULT_AUTH_AUDIENCE);
  assert.equal(config.otlpEndpoint, '');
  assert.equal(config.refreshIntervalMs, 30 * 60 * 1000);
  assert.equal(
    policyUrl(config.apiUrl),
    'https://tenant.example.com/api/v1/m/default_search/search/macros/ai_o11y_policy',
  );
});

test('readConfig parses and clamps policy_refresh_minutes to [5, 1440] with 30m default', () => {
  assert.equal(readConfig({ ...OPTIONS, policy_refresh_minutes: 120 }).refreshIntervalMs, 120 * 60 * 1000);
  assert.equal(readConfig({ ...OPTIONS, policy_refresh_minutes: '60' }).refreshIntervalMs, 60 * 60 * 1000);
  assert.equal(readConfig({ ...OPTIONS, policy_refresh_minutes: 1 }).refreshIntervalMs, 5 * 60 * 1000);
  assert.equal(readConfig({ ...OPTIONS, policy_refresh_minutes: 9999 }).refreshIntervalMs, 1440 * 60 * 1000);
  assert.equal(readConfig({ ...OPTIONS, policy_refresh_minutes: 0 }).refreshIntervalMs, 30 * 60 * 1000);
  assert.equal(readConfig({ ...OPTIONS, policy_refresh_minutes: -10 }).refreshIntervalMs, 30 * 60 * 1000);
  assert.equal(readConfig({ ...OPTIONS, policy_refresh_minutes: 'invalid' }).refreshIntervalMs, 30 * 60 * 1000);
});

test('the endpoint path exchanges client credentials, then GETs the Search Macro with the token', async () => {
  const io = endpointIo({
    status: 200,
    ok: true,
    text: macroBody({ policy: FIXTURE_POLICY, otlp_logs_url: null }),
  });
  const tokens = { value: null, expiresAt: 0 };
  const config = readConfig({ ...OPTIONS, cribl_auth_audience: 'https://api.example.com' });
  const loaded = await fetchPolicy(io, config, tokens, 0);
  assert.equal(loaded.source, 'endpoint');
  assert.equal(loaded.response.kind, 'document');
  const [exchange, get] = io.calls;
  assert.equal(exchange.init.method, 'POST');
  assert.deepEqual(JSON.parse(exchange.init.body), {
    grant_type: 'client_credentials',
    client_id: 'client-id',
    client_secret: 'client-secret',
    audience: 'https://api.example.com',
  });
  assert.equal(get.url, 'https://tenant.example.com/api/v1/m/default_search/search/macros/ai_o11y_policy');
  assert.equal(get.init.headers.authorization, 'Bearer tok');

  await fetchPolicy(io, config, tokens, 60_000);
  assert.equal(io.calls.filter((c) => c.url === DEFAULT_AUTH_URL).length, 1);
  await fetchPolicy(io, config, tokens, 3600_000);
  assert.equal(io.calls.filter((c) => c.url === DEFAULT_AUTH_URL).length, 2);
});

test('a 401 from the endpoint drops the cached token', async () => {
  const io = endpointIo({ status: 401, ok: false, text: '' });
  const tokens = { value: null, expiresAt: 0 };
  await assert.rejects(fetchPolicy(io, readConfig(OPTIONS), tokens, 0), (error) => {
    assert.match(error.message, /answered 401/);
    assert.equal(error.status, 401);
    return true;
  });
  assert.equal(tokens.value, null);
});

test('errors never carry the client secret', async () => {
  const io = endpointIo({ status: 200, ok: true, text: '' }, { status: 403, ok: false, text: 'client-secret' });
  await assert.rejects(fetchPolicy(io, readConfig(OPTIONS), { value: null, expiresAt: 0 }, 0), (error) => {
    assert.equal(String(error.message).includes('client-secret'), false);
    return true;
  });
});

test('missing credentials fail without a request', async () => {
  const io = endpointIo({ status: 200, ok: true, text: '{}' });
  await assert.rejects(fetchPolicy(io, readConfig({}), { value: null, expiresAt: 0 }, 0), /not all set/);
  assert.equal(io.calls.length, 0);
});

test('the policy and logs URL are read from the Search Macro replacement envelope', async () => {
  const url = 'https://default.main.myorg.cribl.cloud:20001/v1/logs';
  const load = (text) =>
    fetchPolicy(endpointIo({ status: 200, ok: true, text }), readConfig(OPTIONS), { value: null, expiresAt: 0 }, 0);

  const io = endpointIo({
    status: 200,
    ok: true,
    text: macroBody({ policy: FIXTURE_POLICY, otlp_logs_url: url }),
  });
  const loaded = await fetchPolicy(io, readConfig(OPTIONS), { value: null, expiresAt: 0 }, 0);
  assert.equal(io.calls[1].url, 'https://tenant.example.com/api/v1/m/default_search/search/macros/ai_o11y_policy');
  assert.equal(loaded.response.kind, 'document');
  assert.equal(loaded.otlpLogsUrl, url);

  const none = await load(macroBody({ policy: { status: 'none' }, otlp_logs_url: null }));
  assert.equal(none.response.kind, 'none');
  assert.equal(none.otlpLogsUrl, null);

  assert.equal((await load(macroBody({ policy: FIXTURE_POLICY, otlp_logs_url: 'not a url' }))).otlpLogsUrl, null);
});

test('missing or non-string macro replacement fails closed', async () => {
  for (const text of [
    '{}',
    '{"items":[]}',
    '{"items":[{}]}',
    '{"items":[{"replacement":""}]}',
    '{"items":[{"replacement":123}]}',
  ]) {
    await assert.rejects(
      fetchPolicy(endpointIo({ status: 200, ok: true, text }), readConfig(OPTIONS), { value: null, expiresAt: 0 }, 0),
      /Search Macro replacement/,
    );
  }
});

test('invalid JSON inside macro replacement fails closed', async () => {
  await assert.rejects(
    fetchPolicy(
      endpointIo({ status: 200, ok: true, text: macroBody('not json') }),
      readConfig(OPTIONS),
      { value: null, expiresAt: 0 },
      0,
    ),
    /did not return JSON/,
  );
});

test('a policy document on its own is rejected: the macro replacement must contain the destination envelope', async () => {
  for (const envelope of [FIXTURE_POLICY, { status: 'none' }, { policy: { status: 'none' } }]) {
    await assert.rejects(
      fetchPolicy(
        endpointIo({ status: 200, ok: true, text: macroBody(envelope) }),
        readConfig(OPTIONS),
        { value: null, expiresAt: 0 },
        0,
      ),
      /destination envelope/,
    );
  }
});

test('an envelope whose policy is invalid is rejected with PolicyValidationError and described cleanly', async () => {
  await assert.rejects(
    fetchPolicy(
      endpointIo({
        status: 200,
        ok: true,
        text: macroBody({ policy: { ...FIXTURE_POLICY, extra: 1 }, otlp_logs_url: null }),
      }),
      readConfig(OPTIONS),
      { value: null, expiresAt: 0 },
      0,
    ),
    (error) => {
      assert.ok(error instanceof PolicyValidationError);
      assert.match(describeError(error), /unknown field/);
      return true;
    },
  );
});

test('a reported logs URL is remembered, and a null or failed answer keeps it', () => {
  const state = createQueueState();
  const url = 'https://default.main.myorg.cribl.cloud:20001/v1/logs';
  applyLogsUrl(state, url);
  assert.equal(state.otlpLogsUrl, url);
  assert.equal(state.dirty, true);

  state.dirty = false;
  applyLogsUrl(state, null);
  applyLogsUrl(state, url);
  assert.equal(state.otlpLogsUrl, url);
  assert.equal(state.dirty, false);

  const next = 'https://default.main.myorg.cribl.cloud:20002/v1/logs';
  applyLogsUrl(state, next);
  assert.equal(state.otlpLogsUrl, next);
});

test('policy_file overrides the endpoint (D7) and readPolicyFile works standalone', async () => {
  const io = endpointIo({ status: 500, ok: false, text: '' });
  io.readFile = async (path) => {
    assert.equal(path, '/policies/current.json');
    return JSON.stringify(FIXTURE_POLICY);
  };
  const loaded = await fetchPolicy(
    io,
    readConfig({ ...OPTIONS, policy_file: '/policies/current.json' }),
    { value: null, expiresAt: 0 },
    0,
  );
  assert.equal(loaded.source, 'file');
  assert.equal(io.calls.length, 0);

  const direct = await readPolicyFile(io, '/policies/current.json');
  assert.equal(direct.source, 'file');
  assert.equal(direct.response.kind, 'document');
  assert.deepEqual(parsePolicyResponse({ status: 'none' }), { kind: 'none' });
});

test('a load replaces the copy; a failure keeps the last copy', () => {
  const loaded = nextPolicyState(initialPolicyState(), {
    source: 'endpoint',
    response: { kind: 'document', document: FIXTURE_POLICY },
  });
  assert.equal(loaded.policy.version, 7);
  assert.equal(loaded.source, 'endpoint');
  const failed = nextPolicyState(loaded, { error: new Error('boom') });
  assert.equal(failed.policy, loaded.policy);
  assert.equal(failed.lastError, 'Error');
  const uncompilable = nextPolicyState(loaded, {
    source: 'endpoint',
    response: {
      kind: 'document',
      document: { ...FIXTURE_POLICY, version: 8, rules: [{ ...FIXTURE_POLICY.rules[0], pattern: '(' }] },
    },
  });
  assert.equal(uncompilable.policy.version, 7);
});

test('{status:"none"} counts as never loaded, so hooks fail closed', () => {
  const loaded = nextPolicyState(initialPolicyState(), {
    source: 'endpoint',
    response: { kind: 'document', document: FIXTURE_POLICY },
  });
  const none = nextPolicyState(loaded, { source: 'endpoint', response: { kind: 'none' } });
  assert.equal(none.policy, null);
  assert.equal(none.source, 'none');
});

test('the macro id defaults to ai_o11y_policy and a custom id builds the policy URL from it', async () => {
  assert.equal(readConfig(OPTIONS).policyMacro, 'ai_o11y_policy');
  assert.equal(readConfig({ ...OPTIONS, cribl_policy_macro: '  ' }).policyMacro, 'ai_o11y_policy');
  const config = readConfig({ ...OPTIONS, cribl_policy_macro: 'custom_policy_macro' });
  assert.equal(config.policyMacro, 'custom_policy_macro');
  assert.equal(
    policyUrl(config.apiUrl, config.policyMacro),
    'https://tenant.example.com/api/v1/m/default_search/search/macros/custom_policy_macro',
  );
  const io = endpointIo({
    status: 200,
    ok: true,
    text: macroBody({ policy: FIXTURE_POLICY, otlp_logs_url: null }, 'custom_policy_macro'),
  });
  await fetchPolicy(io, config, { value: null, expiresAt: 0 }, 0);
  assert.equal(io.calls[1].url, 'https://tenant.example.com/api/v1/m/default_search/search/macros/custom_policy_macro');
});

test('a macro id with reserved characters is encoded as one path segment', async () => {
  assert.equal(
    policyUrl('https://t.example.com/api/v1/', 'a/b'),
    'https://t.example.com/api/v1/m/default_search/search/macros/a%2Fb',
  );
  assert.equal(
    policyUrl('https://t.example.com/api/v1', '../x?y#z'),
    'https://t.example.com/api/v1/m/default_search/search/macros/..%2Fx%3Fy%23z',
  );
  const config = readConfig({ ...OPTIONS, cribl_policy_macro: 'team/ai o11y' });
  const io = endpointIo({
    status: 200,
    ok: true,
    text: macroBody({ policy: FIXTURE_POLICY, otlp_logs_url: null }, 'team/ai o11y'),
  });
  await fetchPolicy(io, config, { value: null, expiresAt: 0 }, 0);
  assert.equal(io.calls[1].url, 'https://tenant.example.com/api/v1/m/default_search/search/macros/team%2Fai%20o11y');
});
