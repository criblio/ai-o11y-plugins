#!/usr/bin/env node
import { existsSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import * as esbuild from 'esbuild';
import * as prettier from 'prettier';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
export const PLUGIN_ROOT = resolve(SCRIPT_DIR, '..');
export const REPO_ROOT = resolve(PLUGIN_ROOT, '../..');
export const CORE_ENTRY = resolve(PLUGIN_ROOT, '../policy-core/src/index.js');
export const BUNDLE_PATH = join(PLUGIN_ROOT, 'hooks/core.bundle.js');

const GENERATED_BANNER = [
  '// GENERATED FILE — DO NOT EDIT DIRECTLY.',
  '// Built from packages/policy-core/src/index.js via `npm run build` in packages/claude.',
].join('\n');

const EXTERNAL_IMPORT_PATTERN = /^\s*import\s+(?:[^'"]+\s+from\s+)?['"][^'"]+['"]/m;

/**
 * Deterministically bundles `packages/policy-core` into a self-contained ESM
 * module formatted with the repository's Prettier config.
 */
export async function renderCoreBundle() {
  const result = await esbuild.build({
    entryPoints: [CORE_ENTRY],
    absWorkingDir: PLUGIN_ROOT,
    bundle: true,
    format: 'esm',
    platform: 'neutral',
    mainFields: ['module', 'main'],
    target: 'es2022',
    write: false,
    legalComments: 'none',
    banner: { js: GENERATED_BANNER },
  });

  if (result.outputFiles.length !== 1) {
    throw new Error(`Expected 1 esbuild output file, got ${result.outputFiles.length}`);
  }

  const raw = result.outputFiles[0].text;
  if (EXTERNAL_IMPORT_PATTERN.test(raw)) {
    throw new Error('Generated core.bundle.js must not contain external imports');
  }

  const prettierConfig = JSON.parse(readFileSync(join(REPO_ROOT, '.prettierrc'), 'utf8'));
  return prettier.format(raw, { ...prettierConfig, filepath: BUNDLE_PATH });
}

async function main() {
  const args = process.argv.slice(2);
  const checkOnly = args.includes('--check');
  if (args.length > 1 || (args.length === 1 && !checkOnly)) {
    console.error('Usage: node scripts/build-core.mjs [--check]');
    process.exitCode = 1;
    return;
  }

  const expected = await renderCoreBundle();

  if (checkOnly) {
    if (!existsSync(BUNDLE_PATH)) {
      console.error('hooks/core.bundle.js is missing. Run `npm run build` in packages/claude.');
      process.exitCode = 1;
      return;
    }
    const actual = readFileSync(BUNDLE_PATH, 'utf8');
    if (actual !== expected) {
      console.error(
        'hooks/core.bundle.js is out of sync with packages/policy-core. Run `npm run build` in packages/claude.',
      );
      process.exitCode = 1;
      return;
    }
    console.log('hooks/core.bundle.js is up to date.');
    return;
  }

  writeFileSync(BUNDLE_PATH, expected, 'utf8');
  console.log('Wrote hooks/core.bundle.js');
}

const isCli = process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href;
if (isCli) {
  await main();
}
