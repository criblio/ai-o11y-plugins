import { realpathSync } from 'node:fs';
import { resolve } from 'node:path';
import { pathToFileURL } from 'node:url';
import { ScanLimitError } from '../../policy-core/src/index.js';
import { runConfigure } from './configure.js';
import { HOOK_DEADLINE_MS, MAX_STDIN_BYTES, MOD_VERSION } from './constants.js';
import { runDoctor } from './doctor.js';
import { BLOCKING_HOOK_EVENTS, handleHookEvent } from './handlers.js';
import { runWorker } from './worker.js';

class DeadlineError extends Error {
  constructor() {
    super('hook deadline exceeded');
    this.name = 'DeadlineError';
  }
}

class InvalidInputError extends Error {
  constructor() {
    super('invalid hook stdin');
    this.name = 'InvalidInputError';
  }
}

function readStreamBounded(stream, maxBytes) {
  return new Promise((resolveStream, rejectStream) => {
    const chunks = [];
    let total = 0;
    const onData = (chunk) => {
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      total += buf.length;
      if (total > maxBytes) {
        stream.destroy();
        rejectStream(new ScanLimitError('hook input exceeded maximum size'));
        return;
      }
      chunks.push(buf);
    };
    const onEnd = () => resolveStream(Buffer.concat(chunks).toString('utf8'));
    const onError = (err) => rejectStream(err);
    stream.on('data', onData);
    stream.once('end', onEnd);
    stream.once('error', onError);
  });
}

function classifyFailureKind(error) {
  if (error instanceof DeadlineError) return 'timeout';
  if (error instanceof ScanLimitError) return 'scan_limit';
  if (error instanceof InvalidInputError) return 'invalid_input';
  return 'error';
}

function safeFailureMessage(error) {
  return `The Cribl policy check failed (${classifyFailureKind(error)}), so this was blocked.\n`;
}

async function runWithDeadline(fn, deadlineMs) {
  let timer;
  const timeout = new Promise((_, reject) => {
    timer = setTimeout(() => reject(new DeadlineError()), deadlineMs);
  });
  try {
    return await Promise.race([fn(), timeout]);
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Runs the `hook` subcommand with an internal deadline and top-level fail-closed safety net.
 * Any exception on a blocking hook (`UserPromptSubmit`, `PreToolUse`, `PostToolUse`, or
 * unparseable stdin) writes a safe metadata-only message to stderr and exits with code 2.
 */
export async function runHookCommand(options = {}) {
  const deadlineMs = options.deadlineMs ?? HOOK_DEADLINE_MS;
  let hookEventName = null;

  try {
    const result = await runWithDeadline(async () => {
      const raw =
        typeof options.stdinText === 'string'
          ? options.stdinText
          : await readStreamBounded(options.stdin ?? process.stdin, MAX_STDIN_BYTES);
      let event;
      try {
        event = JSON.parse(raw);
      } catch {
        throw new InvalidInputError();
      }
      if (event && typeof event === 'object' && typeof event.hook_event_name === 'string') {
        hookEventName = event.hook_event_name;
      }
      return handleHookEvent(event, options);
    }, deadlineMs);

    return { exitCode: result.exitCode, stdout: result.stdout, stderr: '' };
  } catch (error) {
    const isNonBlockingLifecycle = hookEventName === 'SessionStart' || hookEventName === 'SessionEnd';
    const isBlocking = hookEventName === null || BLOCKING_HOOK_EVENTS.has(hookEventName) || !isNonBlockingLifecycle;
    return {
      exitCode: isBlocking ? 2 : 0,
      stdout: '',
      stderr: safeFailureMessage(error),
    };
  }
}

function usageText() {
  return [
    `cribl-codex-policy v${MOD_VERSION}`,
    '',
    'Usage:',
    '  cribl-codex-policy hook                  Enforce Cribl policy on Codex hook stdin JSON',
    '  cribl-codex-policy worker                Refresh cached policy and flush queued OTLP reports',
    '  cribl-codex-policy doctor [--json] [--offline]',
    '  cribl-codex-policy configure [options]   Write $CODEX_HOME/cribl-policy.json (0600)',
    '',
  ].join('\n');
}

export async function main(argv = process.argv.slice(2), options = {}) {
  const [command, ...rest] = argv;
  const stdout = options.stdout ?? process.stdout;
  const stderr = options.stderr ?? process.stderr;

  if (!command || command === '--help' || command === '-h') {
    stdout.write(usageText());
    return 0;
  }
  if (command === '--version' || command === '-v') {
    stdout.write(`${MOD_VERSION}\n`);
    return 0;
  }

  if (command === 'hook') {
    const res = await runHookCommand(options);
    if (res.stdout) stdout.write(res.stdout);
    if (res.stderr) stderr.write(res.stderr);
    return res.exitCode;
  }

  if (command === 'worker') {
    try {
      await runWorker(options);
      return 0;
    } catch {
      return 1;
    }
  }

  if (command === 'doctor') {
    const json = rest.includes('--json');
    const offline = rest.includes('--offline');
    const res = await runDoctor({ ...options, json, offline });
    stdout.write(res.text);
    return res.exitCode;
  }

  if (command === 'configure') {
    try {
      let stdinText = options.stdinText;
      if (rest.includes('--client-secret-stdin') && stdinText === undefined) {
        stdinText = await readStreamBounded(options.stdin ?? process.stdin, 64 * 1024);
      }
      const res = runConfigure(rest, { ...options, stdinText });
      stdout.write(res.stdout);
      return res.exitCode;
    } catch (error) {
      stderr.write(`${error instanceof Error ? error.message : 'configure failed'}\n`);
      return 1;
    }
  }

  stderr.write(`Unknown command: ${command}\n`);
  stderr.write(usageText());
  return 1;
}

function isDirectExecution() {
  if (!process.argv[1]) return false;
  const argvUrl = pathToFileURL(resolve(process.argv[1])).href;
  if (import.meta.url === argvUrl) return true;
  try {
    return import.meta.url === pathToFileURL(realpathSync(process.argv[1])).href;
  } catch {
    return false;
  }
}

if (isDirectExecution()) {
  const code = await main(process.argv.slice(2));
  process.exit(code);
}
