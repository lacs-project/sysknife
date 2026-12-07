// Multi-VM naming deduplicates labels into MCP server keys. Two duplicate
// labels were handled, but a third one collapsed back onto the same suffixed
// key as the second, so the last target silently replaced an earlier one in
// .mcp.json. The socket asserts are what make that loss visible.
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { setupDir, wizardEnv } from './wizard-harness.mjs';

test('three targets with the same name keep three distinct server keys', () => {
  const cwd = fs.mkdtempSync(path.join(os.tmpdir(), 'sysknife-setup-duplicate-names-'));
  const sockets = ['a', 'b', 'c'].map((suffix) => path.join(cwd, `target-${suffix}.sock`));
  // Prompt order: provider, model, socket/add-another pairs, then one name per
  // target. Blank lines take the wizard's defaults.
  const input = [
    '',
    '',
    sockets[0], 'y',
    sockets[1], 'y',
    sockets[2], 'n',
    'vm1', 'vm1', 'vm1',
  ].join('\n') + '\n';

  try {
    const result = spawnSync(process.execPath, [
      path.join(setupDir, 'index.js'),
      '--claude', '--no-binary', '--daemon-mode=skip',
    ], {
      cwd,
      encoding: 'utf8',
      input,
      timeout: 60_000,
      env: wizardEnv(cwd),
    });
    const output = `${result.stdout}${result.stderr}`;
    assert.equal(result.status, 3, output);

    const config = JSON.parse(fs.readFileSync(path.join(cwd, '.mcp.json'), 'utf8'));
    assert.deepEqual(
      Object.keys(config.mcpServers).sort(),
      ['sysknife-vm1', 'sysknife-vm1-2', 'sysknife-vm1-3'],
      `every target needs its own server key:\n${output}`,
    );
    assert.deepEqual(
      Object.values(config.mcpServers).map((server) => server.env.SYSKNIFE_SOCKET).sort(),
      [...sockets].sort(),
      `no target may be dropped from the config:\n${output}`,
    );
  } finally {
    fs.rmSync(cwd, { recursive: true, force: true });
  }
});
