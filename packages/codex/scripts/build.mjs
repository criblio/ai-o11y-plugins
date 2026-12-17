#!/usr/bin/env node
import { chmodSync, existsSync, mkdirSync, readFileSync, statSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as esbuild from 'esbuild';
import * as prettier from 'prettier';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
export const PLUGIN_ROOT = resolve(SCRIPT_DIR, '..');
export const REPO_ROOT = resolve(PLUGIN_ROOT, '../..');
export const CLI_ENTRY = join(PLUGIN_ROOT, 'src/cli.js');
export const BUNDLE_PATH = join(PLUGIN_ROOT, 'dist/cribl-codex-policy.mjs');

const GENERATED_BANNER = [
  '#!/usr/bin/env node',
  '// GENERATED FILE — DO NOT EDIT DIRECTLY.',
  '// Built from packages/codex/src/cli.js and packages/policy-core/src/index.js via `npm run build` in packages/codex.',
].join('\n');

const IMPORT_SPECIFIER_PATTERN = /^\s*import\s+(?:[^'"]+\s+from\s+)?['"]([^'"]+)['"]/gm;
const DYNAMIC_IMPORT_PATTERN = /\bimport\(\s*['"]([^'"]+)['"]\s*\)/g;
const REQUIRE_PATTERN = /\brequire\(\s*['"]([^'"]+)['"]\s*\)/g;

/**
 * Verifies that every import/require specifier in the generated bundle is a `node:*` builtin.
 */
export function assertOnlyNodeBuiltinImports(source) {
  for (const pattern of [IMPORT_SPECIFIER_PATTERN, DYNAMIC_IMPORT_PATTERN, REQUIRE_PATTERN]) {
    pattern.lastIndex = 0;
    for (const match of source.matchAll(pattern)) {
      const specifier = match[1];
      if (!specifier.startsWith('node:')) {
        throw new Error(`Generated dist/cribl-codex-policy.mjs must not contain non-node:* import: ${specifier}`);
      }
    }
  }
}

/**
 * Deterministically bundles `src/cli.js` + `packages/policy-core/src/index.js`
 * into a single self-contained Node 20+ ESM CLI formatted with the repo's Prettier config.
 */
export async function renderCodexBundle() {
  const result = await esbuild.build({
    entryPoints: [CLI_ENTRY],
    absWorkingDir: PLUGIN_ROOT,
    bundle: true,
    format: 'esm',
    platform: 'node',
    target: 'node20',
    write: false,
    legalComments: 'none',
    banner: { js: GENERATED_BANNER },
  });

  if (result.outputFiles.length !== 1) {
    throw new Error(`Expected 1 esbuild output file, got ${result.outputFiles.length}`);
  }

  const raw = result.outputFiles[0].text;
  assertOnlyNodeBuiltinImports(raw);

  const prettierConfig = JSON.parse(readFileSync(join(REPO_ROOT, '.prettierrc'), 'utf8'));
  const formatted = await prettier.format(raw, { ...prettierConfig, filepath: BUNDLE_PATH });
  assertOnlyNodeBuiltinImports(formatted);
  return formatted;
}

async function main() {
  const args = process.argv.slice(2);
  const checkOnly = args.includes('--check');
  if (args.length > 1 || (args.length === 1 && !checkOnly)) {
    console.error('Usage: node scripts/build.mjs [--check]');
    process.exitCode = 1;
    return;
  }

  const expected = await renderCodexBundle();

  if (checkOnly) {
    if (!existsSync(BUNDLE_PATH)) {
      console.error('dist/cribl-codex-policy.mjs is missing. Run `npm run build` in packages/codex.');
      process.exitCode = 1;
      return;
    }
    const actual = readFileSync(BUNDLE_PATH, 'utf8');
    if (actual !== expected) {
      console.error(
        'dist/cribl-codex-policy.mjs is out of sync with src/ or packages/policy-core. Run `npm run build` in packages/codex.',
      );
      process.exitCode = 1;
      return;
    }
    if (process.platform !== 'win32' && (statSync(BUNDLE_PATH).mode & 0o111) === 0) {
      console.error('dist/cribl-codex-policy.mjs must have executable mode (0755). Run `npm run build`.');
      process.exitCode = 1;
      return;
    }
    console.log('dist/cribl-codex-policy.mjs is up to date.');
    return;
  }

  mkdirSync(dirname(BUNDLE_PATH), { recursive: true });
  writeFileSync(BUNDLE_PATH, expected, { encoding: 'utf8', mode: 0o755 });
  chmodSync(BUNDLE_PATH, 0o755);
  console.log('Wrote dist/cribl-codex-policy.mjs');
}

const isCli = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isCli) {
  await main();
}
