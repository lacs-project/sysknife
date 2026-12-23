/**
 * setup-args.test.mjs
 *
 * index.js read its flags by asking whether each known one was present and
 * never looked at the rest. A misspelled flag was dropped without a word, so
 * `--uninstall --purge --dryrun` (for `--dry-run`) deleted the audit database
 * instead of previewing, and `--frobnicate` ran the whole wizard. `--help`
 * promises exit 2 for invalid arguments; these tests hold it to that, before
 * either the uninstall or the wizard touches anything (issue #957).
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const entry = path.join(path.resolve(__dirname, '..'), 'sysknife-setup.js');
const { argsError } = createRequire(import.meta.url)('../setup-args.js');

function withHome(fn) {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'sysknife-setup-args-'));
  try {
    return fn(home);
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
}

function runSetup(home, args) {
  const env = { ...process.env, HOME: home };
  // The audit database path follows these, so the test pins it under HOME.
  for (const name of ['XDG_STATE_HOME', 'XDG_CONFIG_HOME', 'SYSKNIFE_DATABASE_PATH']) delete env[name];
  return spawnSync(process.execPath, [entry, ...args], {
    cwd: home,
    encoding: 'utf8',
    timeout: 30_000,
    env,
  });
}

function seedDatabase(home) {
  const db = path.join(home, '.local', 'state', 'sysknife', 'daemon.sqlite');
  fs.mkdirSync(path.dirname(db), { recursive: true });
  fs.writeFileSync(db, 'audit');
  return db;
}

test('a misspelled --dry-run stops the purge before it deletes anything', () => {
  withHome((home) => {
    const db = seedDatabase(home);
    const res = runSetup(home, ['--uninstall', '--purge', '--dryrun']);
    assert.equal(res.status, 2, `expected exit 2, got ${res.status}: ${res.stdout}${res.stderr}`);
    assert.match(res.stderr, /unknown argument: --dryrun/);
    assert.ok(fs.existsSync(db), 'the audit database must survive a rejected command line');
  });
});

test('the correctly spelled --dry-run still previews the purge', () => {
  withHome((home) => {
    const db = seedDatabase(home);
    const res = runSetup(home, ['--uninstall', '--purge', '--dry-run']);
    assert.equal(res.status, 0, res.stderr);
    assert.match(res.stdout, /would remove/);
    assert.ok(fs.existsSync(db));
  });
});

test('an unknown flag stops the wizard before it writes config', () => {
  withHome((home) => {
    const res = runSetup(home, ['--claude', '--no-prompts', '--daemon-mode=skip', '--no-binary', '--frobnicate']);
    assert.equal(res.status, 2, `expected exit 2, got ${res.status}: ${res.stdout}${res.stderr}`);
    assert.match(res.stderr, /unknown argument: --frobnicate/);
    assert.match(res.stderr, /--help/, 'points at the list of valid options');
    assert.ok(!fs.existsSync(path.join(home, '.mcp.json')), 'nothing may be written');
  });
});

test('every unknown argument is named, positional ones included', () => {
  withHome((home) => {
    const res = runSetup(home, ['claude', '--purgee', '--help']);
    assert.equal(res.status, 2, res.stdout);
    assert.match(res.stderr, /unknown arguments: claude, --purgee/);
  });
});

test('--daemon-mode with a space names the "=" form', () => {
  assert.match(argsError(['--claude', '--daemon-mode', 'system']), /--daemon-mode=system/);
  assert.match(argsError(['--claude', '']), /unknown argument: ""/);
});

test('--purge and --dry-run are refused without --uninstall', () => {
  // The wizard has no dry run: `sysknife-setup --dry-run` would install for real.
  for (const flag of ['--purge', '--dry-run']) {
    withHome((home) => {
      const res = runSetup(home, ['--claude', '--no-prompts', '--daemon-mode=skip', '--no-binary', flag]);
      assert.equal(res.status, 2, `${flag}: expected exit 2, got ${res.status}: ${res.stdout}${res.stderr}`);
      assert.match(res.stderr, new RegExp(`${flag} only works with --uninstall`));
      assert.ok(!fs.existsSync(path.join(home, '.mcp.json')), `${flag}: nothing may be written`);
    });
  }
});

test('every option the help lists gets past the check', () => {
  withHome((home) => {
    const res = runSetup(home, ['--help']);
    assert.equal(res.status, 0, res.stderr);
    const listed = [...res.stdout.matchAll(/^ {2}(-[-a-z]+)/gm)].map((m) => m[1]);
    assert.ok(listed.length >= 11, `found the options in --help: ${listed}`);
    for (const flag of listed) {
      const arg = flag === '--daemon-mode' ? '--daemon-mode=skip' : flag;
      assert.equal(argsError(['--uninstall', arg]), null, `${arg} is rejected`);
    }
    assert.equal(runSetup(home, ['-h']).status, 0);
  });
});
