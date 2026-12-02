/**
 * install-binary.test.mjs
 *
 * Unit tests for install-binary.js using the Node built-in test runner.
 * Run with: node --test packages/setup/tests/install-binary.test.mjs
 *
 * All tests are offline — no real network calls are made.
 */

import { test } from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { createRequire } from 'node:module';
import fsp from 'node:fs/promises';
import os from 'node:os';
import { spawn } from 'node:child_process';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(import.meta.url);

// Import the module under test via CJS require (it's a CJS module).
const {
  verifySha256,
  detectPlatform,
  isOnPath,
  stageForPrivilegedInstall,
  installBinaryIfMissing,
  writeBinary,
  writeBinaries,
  restartDaemonIfActive,
} = require('../install-binary.js');

// ---------------------------------------------------------------------------
// stageForPrivilegedInstall — the payload `sudo install` copies from
// ---------------------------------------------------------------------------

// `sudo install` copies these bytes to /usr/local/bin as root, mode 0755, so
// whatever sits at the staging path when the copy runs becomes the sysknife
// binary. The old path was `${os.tmpdir()}/sysknife-install-${process.pid}-...`
// at mode 0644: a predictable name in a world-writable directory. Any local user
// could pre-create it, let the installer write through it, then overwrite the
// contents before the sudo — a root trojan for anyone who can guess a pid.
test('privileged install staging is unguessable and private', async () => {
  const a = await stageForPrivilegedInstall(Buffer.from('payload-a'));
  const b = await stageForPrivilegedInstall(Buffer.from('payload-b'));
  try {
    // Same process, so same pid: a pid-derived name would collide here.
    assert.notEqual(a.dir, b.dir, 'staging directory must not be predictable');

    const dirMode = (await fsp.stat(a.dir)).mode & 0o777;
    assert.equal(
      dirMode, 0o700,
      `staging dir must be 0700 so no other user can enter it, got 0${dirMode.toString(8)}`
    );

    const fileMode = (await fsp.stat(a.file)).mode & 0o777;
    assert.equal(
      fileMode, 0o600,
      `staged payload must be 0600, got 0${fileMode.toString(8)}`
    );

    assert.equal(a.file, path.join(a.dir, path.basename(a.file)),
      'the staged file must live inside its own staging dir, not beside it');
    assert.equal((await fsp.readFile(a.file)).toString(), 'payload-a');
  } finally {
    await fsp.rm(a.dir, { recursive: true, force: true });
    await fsp.rm(b.dir, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// verifySha256 tests
// ---------------------------------------------------------------------------

test('verifySha256 accepts correct hash', () => {
  const data   = Buffer.from('hello sysknife\n');
  const hex    = crypto.createHash('sha256').update(data).digest('hex');
  const sums   = `${hex}  sysknife-v0.2.4-linux-x86_64\n`;
  // Must not throw
  assert.doesNotThrow(() => verifySha256(data, sums, 'sysknife-v0.2.4-linux-x86_64'));
});

test('verifySha256 rejects wrong hash', () => {
  const data   = Buffer.from('hello sysknife\n');
  const sums   = `${'00'.repeat(32)}  sysknife-v0.2.4-linux-x86_64\n`;
  assert.throws(
    () => verifySha256(data, sums, 'sysknife-v0.2.4-linux-x86_64'),
    /SHA256 mismatch/
  );
});

test('verifySha256 fails-closed on missing filename', () => {
  const data   = Buffer.from('hello\n');
  const sums   = `${'aa'.repeat(32)}  other-file.tar.gz\n`;
  assert.throws(
    () => verifySha256(data, sums, 'sysknife-v0.2.4-linux-x86_64'),
    /not found in sha256sums/
  );
});

test('verifySha256 is case-insensitive on hex', () => {
  const data   = Buffer.from('case test');
  const hex    = crypto.createHash('sha256').update(data).digest('hex').toUpperCase();
  const sums   = `${hex}  mybin\n`;
  assert.doesNotThrow(() => verifySha256(data, sums, 'mybin'));
});

test('verifySha256 tolerates a CRLF-terminated sums file', () => {
  const data = Buffer.from('crlf sums test');
  const hex  = crypto.createHash('sha256').update(data).digest('hex');
  // Windows-style line endings: every line ends with \r\n, not just \n.
  const sums = `${hex}  sysknife-v0.2.4-linux-x86_64\r\n`;
  assert.doesNotThrow(() => verifySha256(data, sums, 'sysknife-v0.2.4-linux-x86_64'));
});

// ---------------------------------------------------------------------------
// detectPlatform tests
// ---------------------------------------------------------------------------

test('detectPlatform returns arch/os on linux x64/arm64', () => {
  // We're running on linux; just assert the shape is correct.
  if (process.platform !== 'linux') {
    // On non-linux the function throws — that's the correct behaviour tested elsewhere.
    return;
  }
  const p = detectPlatform();
  assert.ok(p.arch === 'x86_64' || p.arch === 'aarch64', `unexpected arch: ${p.arch}`);
  assert.equal(p.os, 'linux');
});

// ---------------------------------------------------------------------------
// isOnPath tests
// ---------------------------------------------------------------------------

test('isOnPath returns true for a dir that is on PATH', async () => {
  // /usr/bin is almost certainly on PATH on any Linux machine running tests
  assert.equal(isOnPath('/usr/bin'), true);
});

test('isOnPath returns false for an arbitrary tmp directory', async () => {
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'sk-test-'));
  assert.equal(isOnPath(tmpDir), false);
  await fsp.rm(tmpDir, { recursive: true });
});

// ---------------------------------------------------------------------------
// Fixture sanity — fake-release.json is parseable and has expected assets
// ---------------------------------------------------------------------------

test('fake-release.json fixture has expected asset names', async () => {
  const fixturesDir = path.join(__dirname, 'fixtures');
  const release = JSON.parse(
    await fsp.readFile(path.join(fixturesDir, 'fake-release.json'), 'utf8')
  );

  const names = release.assets.map(a => a.name);
  assert.ok(names.includes('sysknife-v0.2.4-linux-x86_64'));
  assert.ok(names.includes('sysknife-daemon-v0.2.4-linux-x86_64'));
  assert.ok(names.includes('sha256sums-linux-x86_64.txt'));
});

// ---------------------------------------------------------------------------
// Full mock-install integration test
// ---------------------------------------------------------------------------

test('full mock install: download → verify → write binary', async () => {
  // Build a tiny "binary" and its sha256sums.
  const fakeCliContent    = Buffer.from('#!/bin/sh\necho sysknife mock\n');
  const fakeDaemonContent = Buffer.from('#!/bin/sh\necho sysknife-daemon mock\n');
  const arch              = 'x86_64';
  const version           = 'v0.2.4';
  const cliName           = `sysknife-${version}-linux-${arch}`;
  const daemonName        = `sysknife-daemon-${version}-linux-${arch}`;

  const cliHex    = crypto.createHash('sha256').update(fakeCliContent).digest('hex');
  const daemonHex = crypto.createHash('sha256').update(fakeDaemonContent).digest('hex');
  const sumsText  = `${cliHex}  ${cliName}\n${daemonHex}  ${daemonName}\n`;

  // Verify both (the core security path).
  assert.doesNotThrow(() => verifySha256(fakeCliContent,    sumsText, cliName));
  assert.doesNotThrow(() => verifySha256(fakeDaemonContent, sumsText, daemonName));

  // Write to a temp dir to simulate the install step.
  const tmpDir = await fsp.mkdtemp(path.join(os.tmpdir(), 'sk-install-'));
  try {
    const cliDest    = path.join(tmpDir, 'sysknife');
    const daemonDest = path.join(tmpDir, 'sysknife-daemon');

    await fsp.writeFile(cliDest,    fakeCliContent,    { mode: 0o755 });
    await fsp.writeFile(daemonDest, fakeDaemonContent, { mode: 0o755 });

    const cliStat    = await fsp.stat(cliDest);
    const daemonStat = await fsp.stat(daemonDest);

    // Verify executability bits (owner execute = 0o100)
    assert.ok((cliStat.mode    & 0o100) !== 0, 'sysknife should be executable');
    assert.ok((daemonStat.mode & 0o100) !== 0, 'sysknife-daemon should be executable');

    // Verify content round-trips
    const cliRead    = await fsp.readFile(cliDest);
    const daemonRead = await fsp.readFile(daemonDest);
    assert.ok(fakeCliContent.equals(cliRead),    'cli content mismatch');
    assert.ok(fakeDaemonContent.equals(daemonRead), 'daemon content mismatch');
  } finally {
    await fsp.rm(tmpDir, { recursive: true });
  }
});

// ---------------------------------------------------------------------------
// --no-binary must still name a binary that exists
// ---------------------------------------------------------------------------

test('--no-binary uses an installed binary instead of a hardcoded path', async () => {
  // It returned '/usr/local/bin/sysknife' unconditionally. The caller derives
  // the daemon path from it and writes it into the systemd unit, so a user who
  // built into ~/.local/bin got ExecStart pointing at nothing and a unit that
  // crash-looped on status=203/EXEC. Reproduced on a clean 24.04 VM.
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'sysknife-nobin-'));
  const fake = path.join(tmp, 'sysknife');
  fs.writeFileSync(fake, '#!/bin/sh\n', { mode: 0o755 });

  const prevPath = process.env.PATH;
  process.env.PATH = `${tmp}:${prevPath}`;
  try {
    const result = await installBinaryIfMissing({
      ask: async () => '',
      noPrompts: true,
      noBinary: true,
    });
    assert.equal(
      result.path,
      fake,
      'the probe should find the binary on PATH rather than assuming /usr/local/bin',
    );
    assert.equal(result.installed, false, '--no-binary must not report an install');
  } finally {
    process.env.PATH = prevPath;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

// ---------------------------------------------------------------------------
// Re-running setup over a binary that is executing (#563)
// ---------------------------------------------------------------------------

// The user unit is enabled with Restart=on-failure, so after any install the
// daemon is normally running from the file the wizard is about to replace.
// open(O_TRUNC) on a running executable fails with ETXTBSY on Linux, and the
// wizard exits mid-upgrade. This copies process.execPath rather than /bin/sleep:
// on hosts with the Rust coreutils /bin/sleep is a multicall binary that exits at
// once under another name, and a test built on it passes against the unfixed code.
test('writeBinary replaces an executable that is running', async () => {
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'sk-etxtbsy-'));
  const dest = path.join(tmp, 'sysknife-daemon');
  let child;
  try {
    await fsp.copyFile(process.execPath, dest);
    await fsp.chmod(dest, 0o755);
    child = spawn(dest, ['-e', 'setTimeout(() => {}, 10000)'], { stdio: 'ignore' });
    await new Promise((resolve, reject) => {
      child.once('spawn', resolve);
      child.once('error', reject);
    });

    await writeBinary(Buffer.from('new'), dest);

    assert.equal((await fsp.readFile(dest)).toString(), 'new');
    assert.equal(child.exitCode, null, 'the running process must keep running');
    assert.equal(child.signalCode, null, 'the running process must not be signalled');
    assert.deepEqual(await fsp.readdir(tmp), ['sysknife-daemon'], 'no .new file may remain');
  } finally {
    if (child && child.exitCode === null && child.signalCode === null) {
      const exited = new Promise((resolve) => child.once('exit', resolve));
      child.kill('SIGKILL');
      await exited;
    }
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

// A release with a new CLI and an old daemon, or the reverse, is worse than a
// failed upgrade. The daemon destination sits under a regular file so mkdir
// fails with ENOTDIR; a read-only directory would give EACCES instead and take
// the sudo fallback.
test('a failed daemon write leaves the installed CLI untouched and no .new file', async () => {
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'sk-paired-'));
  const cliDest = path.join(tmp, 'bin', 'sysknife');
  const blocker = path.join(tmp, 'blocker');
  const daemonDest = path.join(blocker, 'bin', 'sysknife-daemon');
  try {
    await fsp.mkdir(path.dirname(cliDest));
    await fsp.writeFile(cliDest, 'old-cli', { mode: 0o755 });
    await fsp.writeFile(blocker, 'not a directory');

    await assert.rejects(
      writeBinaries([
        { data: Buffer.from('new-cli'), destPath: cliDest },
        { data: Buffer.from('new-daemon'), destPath: daemonDest },
      ]),
      (e) => e.code === 'ENOTDIR',
    );

    assert.equal((await fsp.readFile(cliDest)).toString(), 'old-cli');
    assert.deepEqual(await fsp.readdir(path.dirname(cliDest)), ['sysknife']);
    assert.equal((await fsp.readFile(blocker)).toString(), 'not a directory');
  } finally {
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

test('writeBinaries installs both files at 0755 under a strict umask and replaces a stale .new', async () => {
  const tmp = await fsp.mkdtemp(path.join(os.tmpdir(), 'sk-pair-ok-'));
  const cliDest = path.join(tmp, 'sysknife');
  const daemonDest = path.join(tmp, 'sysknife-daemon');
  const previousUmask = process.umask(0o077);
  try {
    await fsp.writeFile(cliDest, 'old-cli', { mode: 0o755 });
    await fsp.writeFile(`${cliDest}.new`, 'stale', { mode: 0o600 });

    await writeBinaries([
      { data: Buffer.from('new-cli'), destPath: cliDest },
      { data: Buffer.from('new-daemon'), destPath: daemonDest },
    ]);

    assert.equal((await fsp.readFile(cliDest)).toString(), 'new-cli');
    assert.equal((await fsp.readFile(daemonDest)).toString(), 'new-daemon');
    assert.equal((await fsp.stat(cliDest)).mode & 0o777, 0o755);
    assert.equal((await fsp.stat(daemonDest)).mode & 0o777, 0o755);
    assert.deepEqual((await fsp.readdir(tmp)).sort(), ['sysknife', 'sysknife-daemon']);
  } finally {
    process.umask(previousUmask);
    await fsp.rm(tmp, { recursive: true, force: true });
  }
});

// The replaced daemon file is only a new inode: the running process keeps the
// old code until the unit restarts, so the wizard restarts an active user unit
// and says so when it cannot.
test('restartDaemonIfActive restarts an active user unit without a shell', () => {
  const calls = [];
  const run = (cmd, args) => {
    calls.push([cmd, ...args]);
    return { status: 0 };
  };
  assert.equal(restartDaemonIfActive(run), 'restarted');
  assert.deepEqual(calls, [
    ['systemctl', '--user', 'is-active', '--quiet', 'sysknife-daemon'],
    ['systemctl', '--user', 'restart', 'sysknife-daemon'],
  ]);
});

test('restartDaemonIfActive leaves an inactive or unavailable unit alone', () => {
  const calls = [];
  const inactive = (cmd, args) => {
    calls.push(args);
    return { status: 3 };
  };
  assert.equal(restartDaemonIfActive(inactive), 'inactive');
  assert.equal(calls.length, 1, 'an inactive unit must not be restarted');

  const missing = () => ({ status: null, error: Object.assign(new Error('spawn systemctl ENOENT'), { code: 'ENOENT' }) });
  assert.equal(restartDaemonIfActive(missing), 'inactive');
});

test('restartDaemonIfActive reports a failed restart instead of throwing', () => {
  const run = (cmd, args) => ({ status: args.includes('restart') ? 1 : 0 });
  assert.equal(restartDaemonIfActive(run), 'failed');
});
