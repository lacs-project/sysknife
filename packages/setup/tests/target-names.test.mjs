import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import { createRequire } from 'node:module';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { initGitRepo, wizardEnv, writeBootstrap } from './wizard-harness.mjs';

const require = createRequire(import.meta.url);
const { uniqueTargetNames } = require('../target-names.js');

for (const names of [
  ['vm1', 'vm1', 'vm1'],
  ['vm1', 'vm1-2', 'vm1'],
  ['vm1', 'vm1', 'vm1-2'],
  ['a', 'a', 'a-2', 'a-3', 'a'],
]) {
  test(`${JSON.stringify(names)} gets one distinct name per target`, () => {
    const out = uniqueTargetNames(names);
    assert.equal(out.length, names.length);
    assert.equal(new Set(out).size, names.length, JSON.stringify(out));
  });
}

test('a typed name is never taken by a generated one', () => {
  assert.deepEqual(uniqueTargetNames(['vm1', 'vm1', 'vm1-2']), ['vm1', 'vm1-3', 'vm1-2']);
  assert.deepEqual(uniqueTargetNames(['vm1', 'vm1-2', 'vm1']), ['vm1', 'vm1-2', 'vm1-3']);
});

test('names without duplicates come back unchanged', () => {
  assert.deepEqual(uniqueTargetNames(['web', 'db', 'cache']), ['web', 'db', 'cache']);
});

test('three targets named vm1 give three servers in .mcp.json', () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'sysknife-setup-names-'));
  try {
    initGitRepo(cwd);
    const bootstrap = writeBootstrap(cwd, ['--claude', '--no-binary', '--daemon-mode=skip']);
    const sockets = ['a', 'b', 'c'].map((s) => path.join(cwd, `${s}.sock`));
    // provider, no key, model (default), then per VM: socket, "Add another VM?";
    // then a name for each VM.
    const input = [
      'anthropic', '', '',
      sockets[0], 'y', sockets[1], 'y', sockets[2], 'n',
      'vm1', 'vm1', 'vm1',
    ].join('\n') + '\n';
    const result = spawnSync(process.execPath, [bootstrap], {
      cwd, encoding: 'utf8', input, timeout: 30_000, env: wizardEnv(cwd),
    });
    const output = `${result.stdout}${result.stderr}`;
    assert.ok(result.status === 0 || result.status === 3, output);

    const servers = JSON.parse(fs.readFileSync(path.join(cwd, '.mcp.json'), 'utf8')).mcpServers;
    const keys = Object.keys(servers).filter((k) => k.startsWith('sysknife-'));
    assert.equal(keys.length, 3, `${JSON.stringify(keys)}\n${output}`);
    assert.deepEqual(new Set(keys.map((k) => servers[k].env.SYSKNIFE_SOCKET)), new Set(sockets));
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
});
