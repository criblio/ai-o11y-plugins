import assert from 'node:assert/strict';
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { test } from 'node:test';
import {
  compareSemver,
  decodeJwtPayload,
  identityFromAuthJson,
  parseSemver,
  resolveCodexClient,
  resolveCodexVersion,
  resolveIdentity,
  sessionMetaFromTranscript,
} from '../src/identity.js';

function makeJwt(payload) {
  const header = Buffer.from(JSON.stringify({ alg: 'RS256', typ: 'JWT' })).toString('base64url');
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  return `${header}.${body}.signature`;
}

function makeTempDir() {
  return mkdtempSync(path.join(os.tmpdir(), 'cribl-codex-id-'));
}

test('decodeJwtPayload decodes base64url JWT payloads and rejects malformed tokens', () => {
  const jwt = makeJwt({ email: 'ada@example.com', sub: 'user-1' });
  assert.deepEqual(decodeJwtPayload(jwt), { email: 'ada@example.com', sub: 'user-1' });
  assert.equal(decodeJwtPayload('not-a-jwt'), null);
  assert.equal(decodeJwtPayload(null), null);
});

test('identityFromAuthJson extracts email and id from OpenAI JWT claims and account_id fallbacks', () => {
  const flatAuth = JSON.stringify({
    tokens: {
      id_token: makeJwt({
        email: 'ada@example.com',
        'https://api.openai.com/auth.user_id': 'user-flat-1',
        chatgpt_user_id: 'cgpt-1',
        sub: 'sub-1',
      }),
      account_id: 'acct-1',
    },
  });
  assert.deepEqual(identityFromAuthJson(flatAuth), { email: 'ada@example.com', id: 'user-flat-1' });

  const nestedAuth = JSON.stringify({
    tokens: {
      id_token: makeJwt({
        email: 'grace@example.com',
        'https://api.openai.com/auth': { user_id: 'user-nested-2' },
      }),
    },
  });
  assert.deepEqual(identityFromAuthJson(nestedAuth), { email: 'grace@example.com', id: 'user-nested-2' });

  const fallbackAccount = JSON.stringify({
    tokens: {
      id_token: makeJwt({ email: 'linus@example.com', sub: 'sub-3' }),
      account_id: 'acct-3',
    },
  });
  assert.deepEqual(identityFromAuthJson(fallbackAccount), { email: 'linus@example.com', id: 'acct-3' });

  const fallbackSub = JSON.stringify({
    tokens: { id_token: makeJwt({ sub: 'sub-only' }) },
  });
  assert.deepEqual(identityFromAuthJson(fallbackSub), { id: 'sub-only' });
});

test('resolveIdentity follows precedence: operator overrides > auth.json (<= 4MiB) > transcript session_meta; never uses $USER', () => {
  const root = makeTempDir();
  try {
    const codexHome = path.join(root, '.codex');
    mkdirSync(codexHome, { recursive: true });
    const transcriptPath = path.join(root, 'rollout.jsonl');
    writeFileSync(
      transcriptPath,
      `${JSON.stringify({
        type: 'session_meta',
        payload: { creator_user_id: 'transcript-uid', cli_version: '0.178.0' },
      })}\n{"type":"event","payload":"ignored line 2"}\n`,
    );

    // 1. Transcript fallback when auth.json is absent
    const fromTranscript = resolveIdentity({ codexHome, transcriptPath });
    assert.deepEqual(fromTranscript.identity, { id: 'transcript-uid' });
    assert.equal(fromTranscript.transcriptMeta.cliVersion, '0.178.0');

    // 2. auth.json wins over transcript
    writeFileSync(
      path.join(codexHome, 'auth.json'),
      JSON.stringify({
        tokens: {
          id_token: makeJwt({ email: 'auth@example.com', chatgpt_user_id: 'auth-uid' }),
        },
      }),
    );
    const fromAuth = resolveIdentity({ codexHome, transcriptPath });
    assert.deepEqual(fromAuth.identity, { email: 'auth@example.com', id: 'auth-uid' });

    // 3. Operator overrides win over auth.json
    const fromOverride = resolveIdentity({
      userEmail: 'override@example.com',
      userId: 'override-uid',
      codexHome,
      transcriptPath,
    });
    assert.deepEqual(fromOverride.identity, { email: 'override@example.com', id: 'override-uid' });

    // 4. auth.json > 4 MiB is skipped cleanly
    const hugeAuthHome = path.join(root, '.codex-huge');
    mkdirSync(hugeAuthHome, { recursive: true });
    writeFileSync(path.join(hugeAuthHome, 'auth.json'), 'x'.repeat(4 * 1024 * 1024 + 16));
    const skippedHuge = resolveIdentity({ codexHome: hugeAuthHome });
    assert.deepEqual(skippedHuge.identity, {});

    // 5. No sources => empty object (never $USER / os.userInfo().username)
    const empty = resolveIdentity({ codexHome: path.join(root, 'missing') });
    assert.deepEqual(empty.identity, {});
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('resolveCodexVersion prefers transcript cli_version and caches codex --version fallback', () => {
  const root = makeTempDir();
  try {
    let calls = 0;
    const execCodexVersion = () => {
      calls += 1;
      return 'codex-cli 0.179.2\n';
    };

    // Transcript wins without spawning codex --version
    assert.equal(
      resolveCodexVersion({
        transcriptMeta: sessionMetaFromTranscript(
          JSON.stringify({ type: 'session_meta', payload: { cli_version: '0.178.0' } }),
        ),
        stateDir: root,
        execCodexVersion,
        nowMs: 1000,
      }),
      '0.178.0',
    );
    assert.equal(calls, 0);

    // Fallback runs once and caches
    assert.equal(resolveCodexVersion({ stateDir: root, execCodexVersion, nowMs: 1000 }), '0.179.2');
    assert.equal(resolveCodexVersion({ stateDir: root, execCodexVersion, nowMs: 2000 }), '0.179.2');
    assert.equal(calls, 1);

    assert.equal(parseSemver('codex 0.173.0-beta'), '0.173.0');
    assert.equal(compareSemver('0.172.9', '0.173.0'), -1);
    assert.equal(compareSemver('0.173.0', '0.173.0'), 0);
    assert.equal(compareSemver('0.178.0', '0.173.0'), 1);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test('resolveCodexClient detects codex_desktop from Codex Desktop originator vs codex for CLI', () => {
  const desktopMeta = sessionMetaFromTranscript(
    JSON.stringify({
      type: 'session_meta',
      payload: { originator: 'Codex Desktop', cli_version: '0.178.0' },
    }),
  );
  assert.equal(desktopMeta.originator, 'Codex Desktop');
  assert.equal(resolveCodexClient({ transcriptMeta: desktopMeta }), 'codex_desktop');

  // Case-insensitive prefix match on transcriptMeta.originator
  assert.equal(resolveCodexClient({ transcriptMeta: { originator: 'codex desktop/1.2.3' } }), 'codex_desktop');

  // Fallback to event.originator when transcriptMeta has no originator
  assert.equal(resolveCodexClient({ event: { originator: 'Codex Desktop' }, transcriptMeta: {} }), 'codex_desktop');
  assert.equal(resolveCodexClient({ event: { originator: 'CODEX DESKTOP app' } }), 'codex_desktop');

  // CLI and missing originators resolve to 'codex'
  const cliMeta = sessionMetaFromTranscript(
    JSON.stringify({
      type: 'session_meta',
      payload: { originator: 'codex_cli_rs', cli_version: '0.178.0' },
    }),
  );
  assert.equal(cliMeta.originator, 'codex_cli_rs');
  assert.equal(resolveCodexClient({ transcriptMeta: cliMeta }), 'codex');
  assert.equal(resolveCodexClient({ event: { originator: 'codex_cli_rs' } }), 'codex');
  assert.equal(resolveCodexClient({}), 'codex');
  assert.equal(resolveCodexClient(), 'codex');
});
