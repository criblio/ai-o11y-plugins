import assert from 'node:assert/strict';
import { test } from 'node:test';
import { violationRecord } from '../src/events.js';
import {
  BACKOFF_BASE_MS,
  BACKOFF_MAX_MS,
  backoffDelay,
  BATCH_SIZE,
  claimQueuePath,
  createQueueState,
  decodeQueueFile,
  encodeQueueFile,
  enqueue,
  flushQueue,
  persistQueue,
  QUEUE_LIMIT,
  queueFileName,
  restoreQueue,
  STALE_MS,
  TOUCH_MS,
} from '../src/queue.js';

const DIR = '/home/dev/.cribl-ai-o11y-policy/queue';
const URL = 'https://default.tenant.example.com:20001/v1/logs';

/** A fake fs and collector: files in a Map, posts answered by `answer`. */
function fakeIo(answer = () => ({ status: 200, ok: true })) {
  const files = new Map();
  const posts = [];
  return {
    files,
    posts,
    async read(path) {
      if (!files.has(path)) throw new Error('ENOENT');
      return files.get(path);
    },
    async write(path, text) {
      files.set(path, text);
    },
    async list(dir) {
      return [...files.keys()]
        .filter((path) => path.startsWith(`${dir}/`))
        .map((path) => ({ name: path.slice(dir.length + 1), kind: 'file' }));
    },
    async post(url, body) {
      posts.push({ url, body: JSON.parse(body) });
      return answer(posts.length);
    },
  };
}

function record(n) {
  return violationRecord({
    timeMs: n,
    ruleId: `rule-${n}`,
    action: 'detect',
    surface: 'prompt',
    policyVersion: 1,
    identity: {},
    sessionId: 's',
  });
}

test('a missing logs URL does not post and keeps the reports queued', async () => {
  const io = fakeIo();
  const state = createQueueState();
  enqueue(state, record(1));
  assert.equal(
    await flushQueue(io, state, {
      url: '',
      path: `${DIR}/${queueFileName('session-a')}`,
      nowMs: 1000,
      modVersion: '0',
    }),
    'idle',
  );
  assert.equal(io.posts.length, 0);
  assert.equal(state.records.length, 1);
});

test('a failed send persists the queue, which a restart restores and sends', async () => {
  const down = fakeIo(() => ({ status: 503, ok: false }));
  const before = createQueueState();
  enqueue(before, record(1));
  enqueue(before, record(2));
  const path = `${DIR}/${queueFileName('session-a')}`;
  assert.equal(await flushQueue(down, before, { url: URL, path, nowMs: 1000, modVersion: '0' }), 'failed');
  assert.deepEqual(
    decodeQueueFile(down.files.get(path)).records.map((r) => r.attributes.rule_id),
    ['rule-1', 'rule-2'],
  );
  assert.equal(before.nextAttemptAt, 1000 + BACKOFF_BASE_MS);

  const up = fakeIo();
  up.files.set(path, down.files.get(path));
  const after = createQueueState();
  assert.equal(await restoreQueue(up, after, { dir: DIR, ownName: queueFileName('session-a'), nowMs: 2000 }), 2);
  assert.equal(await flushQueue(up, after, { url: URL, path, nowMs: 2000, modVersion: '0' }), 'sent');
  const sent = up.posts[0].body.resourceLogs[0].scopeLogs[0].logRecords;
  assert.equal(sent.length, 2);
  assert.deepEqual(decodeQueueFile(up.files.get(path)).records, []);
});

test('backoff doubles to a ceiling and a send waits for it', async () => {
  assert.equal(backoffDelay(1), BACKOFF_BASE_MS);
  assert.equal(backoffDelay(2), BACKOFF_BASE_MS * 2);
  assert.equal(backoffDelay(30), BACKOFF_MAX_MS);
  const io = fakeIo(() => ({ status: 500, ok: false }));
  const state = createQueueState();
  enqueue(state, record(1));
  await flushQueue(io, state, { url: URL, path: null, nowMs: 0, modVersion: '0' });
  assert.equal(await flushQueue(io, state, { url: URL, path: null, nowMs: 1, modVersion: '0' }), 'waiting');
  assert.equal(io.posts.length, 1);
  await flushQueue(io, state, { url: URL, path: null, nowMs: BACKOFF_BASE_MS, modVersion: '0' });
  assert.equal(io.posts.length, 2);
  assert.equal(state.attempts, 2);
});

test('a rejected fetch counts as a failed send', async () => {
  const io = fakeIo();
  io.post = async () => {
    throw new Error('connection refused');
  };
  const state = createQueueState();
  enqueue(state, record(1));
  assert.equal(await flushQueue(io, state, { url: URL, path: null, nowMs: 0, modVersion: '0' }), 'failed');
  assert.equal(state.records.length, 1);
});

test('a malformed-payload status drops the batch instead of retrying forever', async () => {
  const io = fakeIo(() => ({ status: 400, ok: false }));
  const state = createQueueState();
  enqueue(state, record(1));
  await flushQueue(io, state, { url: URL, path: null, nowMs: 0, modVersion: '0' });
  assert.equal(state.records.length, 0);
});

test('sends in batches and keeps records queued during a send', async () => {
  const io = fakeIo();
  const state = createQueueState();
  for (let i = 0; i < BATCH_SIZE + 5; i += 1) enqueue(state, record(i));
  const originalPost = io.post;
  io.post = async (url, body) => {
    if (io.posts.length === 0) enqueue(state, record(9999));
    return originalPost(url, body);
  };
  await flushQueue(io, state, { url: URL, path: null, nowMs: 0, modVersion: '0' });
  const sizes = io.posts.map((p) => p.body.resourceLogs[0].scopeLogs[0].logRecords.length);
  assert.deepEqual(sizes, [BATCH_SIZE, 6]);
  assert.equal(state.records.length, 0);
});

test('the queue keeps the newest QUEUE_LIMIT records', () => {
  const state = createQueueState();
  for (let i = 0; i < QUEUE_LIMIT + 3; i += 1) enqueue(state, record(i));
  assert.equal(state.records.length, QUEUE_LIMIT);
  assert.equal(state.records[0].attributes.rule_id, 'rule-3');
});

test("another session's file is taken over only once it is stale, then emptied", async () => {
  const io = fakeIo();
  const other = `${DIR}/${queueFileName('session-b')}`;
  io.files.set(other, encodeQueueFile([record(5)], 0));
  const fresh = createQueueState();
  assert.equal(await restoreQueue(io, fresh, { dir: DIR, ownName: 'mine.json', nowMs: STALE_MS - 1 }), 0);
  const stale = createQueueState();
  assert.equal(await restoreQueue(io, stale, { dir: DIR, ownName: 'mine.json', nowMs: STALE_MS }), 1);
  assert.deepEqual(decodeQueueFile(io.files.get(other)).records, []);
});

test('an unreadable or foreign queue file is ignored', async () => {
  const io = fakeIo();
  io.files.set(`${DIR}/a.json`, 'not json');
  io.files.set(`${DIR}/b.json`, JSON.stringify({ format: 99, records: [record(1)] }));
  io.files.set(`${DIR}/c.json`, JSON.stringify({ format: 1, updatedAt: 0, records: [{ junk: true }] }));
  const state = createQueueState();
  assert.equal(await restoreQueue(io, state, { dir: DIR, ownName: 'mine.json', nowMs: STALE_MS * 2 }), 0);
  assert.equal(await restoreQueue(fakeIo(), state, { dir: '/missing', ownName: 'x.json', nowMs: 0 }), 0);
});

test('queue file names are filesystem-safe', () => {
  assert.equal(queueFileName('ab/../c d'), 'ab----c-d.json');
});

test('a session without an id gets a random file name, never a shared one', () => {
  const names = new Set([undefined, '', null].flatMap(() => [queueFileName(undefined), queueFileName('')]));
  assert.equal(names.size, 6);
  for (const name of names) assert.match(name, /^session-[0-9a-f]{8}\.json$/);
  assert.equal(names.has('unknown.json'), false);
});

test('a reloaded session finds its file by the owner written in it, even under another name', async () => {
  const io = fakeIo();
  io.files.set(`${DIR}/adopted.json`, encodeQueueFile([record(3)], 10, 'session-a'));
  const state = createQueueState();
  const where = { dir: DIR, ownName: 'session-a.json', owner: 'session-a', nowMs: 20 };
  assert.equal(await restoreQueue(io, state, where), 1);
  assert.equal(state.ownFile, 'adopted.json');
  assert.equal(await claimQueuePath(io, state, where), `${DIR}/adopted.json`);
});

test("a new session reuses a dead session's emptied file instead of adding another", async () => {
  const io = fakeIo();
  io.files.set(`${DIR}/dead-1.json`, encodeQueueFile([], 0, 'dead-1'));
  io.files.set(`${DIR}/live.json`, encodeQueueFile([], STALE_MS, 'live'));
  const state = createQueueState();
  const where = { dir: DIR, ownName: 'new.json', owner: 'new', nowMs: STALE_MS + 1 };
  await restoreQueue(io, state, where);
  assert.equal(state.spare, 'dead-1.json');
  assert.equal(await claimQueuePath(io, state, where), `${DIR}/dead-1.json`);
  assert.equal(decodeQueueFile(io.files.get(`${DIR}/dead-1.json`)).owner, 'new');
  assert.equal(io.files.has(`${DIR}/new.json`), false);
  assert.equal(io.files.size, 2);
});

test('records taken from a dead session move to the file this session adopts', async () => {
  const io = fakeIo();
  io.files.set(`${DIR}/dead.json`, encodeQueueFile([record(5)], 0, 'dead'));
  const state = createQueueState();
  const where = { dir: DIR, ownName: 'new.json', owner: 'new', nowMs: STALE_MS };
  assert.equal(await restoreQueue(io, state, where), 1);
  const path = await claimQueuePath(io, state, where);
  assert.equal(path, `${DIR}/dead.json`);
  assert.deepEqual(
    decodeQueueFile(io.files.get(path)).records.map((r) => r.timeMs),
    [5],
  );
  assert.equal(io.files.size, 1);
});

test('a file another session claimed first is not taken: this session writes its own', async () => {
  const io = fakeIo();
  io.files.set(`${DIR}/dead.json`, encodeQueueFile([], 0, 'dead'));
  const write = io.write.bind(io);
  io.write = async (path, text) => {
    await write(path, text);
    if (path.endsWith('dead.json')) io.files.set(path, encodeQueueFile([], STALE_MS, 'rival'));
  };
  const state = createQueueState();
  const where = { dir: DIR, ownName: 'new.json', owner: 'new', nowMs: STALE_MS };
  await restoreQueue(io, state, where);
  assert.equal(await claimQueuePath(io, state, where), `${DIR}/new.json`);
});

test('an idle session rewrites its file every TOUCH_MS so it is never taken for dead', async () => {
  const io = fakeIo();
  const state = createQueueState();
  const options = { url: URL, path: `${DIR}/mine.json`, modVersion: '0.1.0' };
  await flushQueue(io, state, { ...options, nowMs: 1_000_000 });
  const first = io.files.get(options.path);
  assert.ok(first, 'the first flush writes the file');
  io.files.delete(options.path);
  await flushQueue(io, state, { ...options, nowMs: 1_000_000 + TOUCH_MS - 1 });
  assert.equal(io.files.has(options.path), false);
  await flushQueue(io, state, { ...options, nowMs: 1_000_000 + TOUCH_MS });
  assert.equal(decodeQueueFile(io.files.get(options.path)).updatedAt, 1_000_000 + TOUCH_MS);
  assert.ok(TOUCH_MS < STALE_MS);
});

test('a record added while the file is being written is written next time', async () => {
  const io = fakeIo();
  const state = createQueueState();
  enqueue(state, record(1));
  const write = io.write.bind(io);
  io.write = async (path, text) => {
    enqueue(state, record(2));
    await write(path, text);
  };
  await persistQueue(io, state, `${DIR}/mine.json`, 5);
  assert.equal(state.dirty, true);
});

/** The fake fs, with every read and write yielding first, so concurrent callers interleave. */
function yieldingIo(answer) {
  const io = fakeIo(answer);
  const read = io.read.bind(io);
  const write = io.write.bind(io);
  const turn = () => new Promise((resolve) => setImmediate(resolve));
  io.read = async (path) => {
    await turn();
    return read(path);
  };
  io.write = async (path, text) => {
    await turn();
    return write(path, text);
  };
  return io;
}

function savedByOwner(io) {
  const byOwner = new Map();
  for (const text of io.files.values()) {
    const file = decodeQueueFile(text);
    if (!file || !file.records.length) continue;
    const times = byOwner.get(file.owner) ?? [];
    times.push(...file.records.map((r) => r.timeMs));
    byOwner.set(
      file.owner,
      times.sort((x, y) => x - y),
    );
  }
  return byOwner;
}

for (const order of ['at the same moment', 'one right after the other']) {
  test(`two sessions claiming the same dead file ${order} lose no report`, async () => {
    const io = yieldingIo(() => ({ status: 503, ok: false }));
    io.files.set(`${DIR}/dead.json`, encodeQueueFile([], 0, 'dead'));
    const a = createQueueState();
    const b = createQueueState();
    const whereA = { dir: DIR, ownName: 'a.json', owner: 'a', nowMs: STALE_MS };
    const whereB = { dir: DIR, ownName: 'b.json', owner: 'b', nowMs: STALE_MS };
    await restoreQueue(io, a, whereA);
    await restoreQueue(io, b, whereB);
    assert.equal(a.spare, 'dead.json');
    assert.equal(b.spare, 'dead.json');
    enqueue(a, record(1));
    enqueue(b, record(2));
    if (order === 'at the same moment') {
      await Promise.all([claimQueuePath(io, a, whereA), claimQueuePath(io, b, whereB)]);
    } else {
      await claimQueuePath(io, a, whereA);
      await claimQueuePath(io, b, whereB);
    }
    enqueue(a, record(3));
    enqueue(b, record(4));
    const flush = (state) => flushQueue(io, state, { url: URL, path: null, nowMs: STALE_MS + 1, modVersion: '0.1.0' });
    await Promise.all([flush(a), flush(b)]);
    assert.notEqual(a.path, b.path);
    const saved = savedByOwner(io);
    assert.deepEqual(saved.get('a'), [1, 3]);
    assert.deepEqual(saved.get('b'), [2, 4]);
    assert.equal(decodeQueueFile(io.files.get(a.path)).owner, 'a');
    assert.equal(decodeQueueFile(io.files.get(b.path)).owner, 'b');
  });
}

test('a write never lands in a file another session owns: it moves to a fresh unique file', async () => {
  const io = fakeIo();
  const state = createQueueState();
  const where = { dir: DIR, ownName: 'a.json', owner: 'a', nowMs: 0 };
  await restoreQueue(io, state, where);
  await claimQueuePath(io, state, where);
  enqueue(state, record(1));
  io.files.set(`${DIR}/a.json`, encodeQueueFile([record(9)], 10, 'b'));
  await flushQueue(io, state, { url: '', path: null, nowMs: 20, modVersion: '0.1.0' });
  assert.match(state.path, /\/a-[0-9a-f]{8}\.json$/);
  assert.deepEqual(
    decodeQueueFile(io.files.get(`${DIR}/a.json`)).records.map((r) => r.timeMs),
    [9],
  );
  assert.deepEqual(
    decodeQueueFile(io.files.get(state.path)).records.map((r) => r.timeMs),
    [1],
  );
});

test('a session whose id changed keeps writing the file it already owns', async () => {
  const io = fakeIo();
  const state = createQueueState();
  const where = { dir: DIR, ownName: 'a.json', owner: 'a', nowMs: 0 };
  await claimQueuePath(io, state, where);
  enqueue(state, record(1));
  await flushQueue(io, state, { url: '', path: null, nowMs: 1, modVersion: '0.1.0' });
  state.previousOwner = state.owner;
  state.owner = 'a2';
  state.dirty = true;
  await flushQueue(io, state, { url: '', path: null, nowMs: 2, modVersion: '0.1.0' });
  assert.equal(state.path, `${DIR}/a.json`);
  assert.equal(decodeQueueFile(io.files.get(`${DIR}/a.json`)).owner, 'a2');
});

test('a queue file keeps the logs URL, and an older file without one still loads', () => {
  const url = 'https://default.main.myorg.cribl.cloud:20001/v1/logs';
  const saved = decodeQueueFile(encodeQueueFile([record(1)], 5, 'session-a', url));
  assert.equal(saved.otlpLogsUrl, url);
  assert.equal(saved.records.length, 1);
  assert.equal(decodeQueueFile(encodeQueueFile([record(1)], 5, 'session-a')).otlpLogsUrl, null);
});

test('restore keeps a saved logs URL and does not replace one already learned', async () => {
  const url = 'https://default.main.myorg.cribl.cloud:20001/v1/logs';
  const learned = 'https://default.main.myorg.cribl.cloud:20002/v1/logs';
  const io = fakeIo();
  io.files.set(`${DIR}/session-a.json`, encodeQueueFile([record(1)], 0, 'session-a', url));
  const where = { dir: DIR, ownName: 'session-a.json', owner: 'session-a', nowMs: STALE_MS + 1 };

  const kept = createQueueState();
  await restoreQueue(io, kept, where);
  assert.equal(kept.otlpLogsUrl, url);

  const already = createQueueState();
  already.otlpLogsUrl = learned;
  await restoreQueue(io, already, where);
  assert.equal(already.otlpLogsUrl, learned);
});
