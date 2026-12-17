import assert from 'node:assert/strict';
import { test } from 'node:test';
import {
  claudeConfigFile,
  identityFromConfigFile,
  identityFromSession,
  mergeIdentity,
  queueDirectory,
} from '../hooks/identity.js';

const LOGIN = JSON.stringify({
  userID: 'abc123device',
  oauthAccount: { emailAddress: 'dev@example.com', accountUuid: 'acct-1' },
});

test('the login record gives Claude Code telemetry user.email and user.id', () => {
  assert.deepEqual(mergeIdentity({}, identityFromConfigFile(LOGIN)), { email: 'dev@example.com', id: 'abc123device' });
});

test('a session identity answer wins on email', () => {
  const session = identityFromSession({
    kind: 'claude.ai',
    email: 'org@example.com',
    accountId: 'acct-2',
    isVerified: true,
  });
  assert.deepEqual(mergeIdentity(session, identityFromConfigFile(LOGIN)), {
    email: 'org@example.com',
    id: 'abc123device',
  });
  assert.deepEqual(mergeIdentity(session, {}), { email: 'org@example.com', id: 'acct-2' });
});

test('a denied identity answer and a missing login record send no identity', () => {
  assert.deepEqual(identityFromSession({ deny: 'refused for a user mod' }), {});
  assert.deepEqual(identityFromSession(undefined), {});
  assert.deepEqual(identityFromConfigFile('not json'), {});
  assert.deepEqual(mergeIdentity({}, {}), {});
});

test('contextEmail is the last email fallback', () => {
  assert.deepEqual(mergeIdentity(identityFromSession({ kind: 'api-key', contextEmail: 'ctx@example.com' }), {}), {
    email: 'ctx@example.com',
  });
});

test('paths follow CLAUDE_CONFIG_DIR, else the home directory', () => {
  assert.equal(claudeConfigFile('/cfg/', '/home/dev'), '/cfg/.claude.json');
  assert.equal(claudeConfigFile(undefined, '/home/dev'), '/home/dev/.claude.json');
  assert.equal(claudeConfigFile(undefined, undefined), null);
  assert.equal(queueDirectory('/cfg', '/home/dev'), '/cfg/cribl-ai-o11y-policy/queue');
  assert.equal(queueDirectory(undefined, '/home/dev'), '/home/dev/.claude/cribl-ai-o11y-policy/queue');
  assert.equal(queueDirectory(undefined, undefined), null);
});
