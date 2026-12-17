import assert from 'node:assert/strict';
import { test } from 'node:test';
import { onPromptSubmitFailed, onToolCallFailed } from '../hooks/register.js';

// The `.catch` handlers get `next` with `called` and `error.kind`. A hook that runs
// past its time limit reaches them with kind 'timeout'; the test kit cannot make a
// hook run long, so the handlers are called directly with that shape.

function fakeNext({ called, kind }) {
  const next = async (e) => ({ passedOn: e });
  next.called = called;
  next.error = { kind };
  return next;
}

const E = { text: 'hello' };

for (const kind of ['throw', 'timeout']) {
  test(`prompt catch drops the prompt when the check ${kind === 'throw' ? 'threw' : 'timed out'} before next`, async () => {
    const answer = await onPromptSubmitFailed({}, E, fakeNext({ called: false, kind }));
    assert.deepEqual(answer, { drop: `The Cribl policy check failed (${kind}), so this was blocked.` });
  });

  test(`tool catch denies when the check ${kind === 'throw' ? 'threw' : 'timed out'}, before or after next`, async () => {
    for (const called of [false, true]) {
      const answer = await onToolCallFailed({}, E, fakeNext({ called, kind }));
      assert.deepEqual(answer, { deny: `The Cribl policy check failed (${kind}), so this was blocked.` });
    }
  });
}

test('prompt catch after next already ran passes the original prompt on, not a second scan', async () => {
  const next = fakeNext({ called: true, kind: 'timeout' });
  assert.deepEqual(await onPromptSubmitFailed({}, E, next), { passedOn: E });
});

test('a catch without an error kind still blocks', async () => {
  const next = async () => ({});
  next.called = false;
  assert.deepEqual(await onPromptSubmitFailed({}, E, next), {
    drop: 'The Cribl policy check failed (error), so this was blocked.',
  });
});
