#!/usr/bin/env node
'use strict';

/**
 * install-binary.js — prebuilt SysKnife binary installer
 *
 * Contract:
 *   installBinaryIfMissing(opts) → Promise<{ installed: boolean, path: string }>
 *
 *   opts.ask(question, defaultVal)  — async prompt helper from index.js
 *   opts.noPrompts                  — boolean; accept all defaults silently
 *   opts.noBinary                   — boolean; skip download entirely
 *
 * This module uses only Node built-ins: https, crypto, fs/promises, path, os,
 * child_process.  No new npm dependencies are added.
 *
 * Security: every downloaded binary is SHA256-verified against the companion
 * sha256sums-linux-<arch>.txt before it is written to disk.  A mismatch is a
 * hard error — the partial file is deleted and the function throws.
 */

const https        = require('node:https');
const crypto       = require('node:crypto');
const fsp          = require('node:fs/promises');
const fs           = require('node:fs');
const path         = require('node:path');
const os           = require('node:os');
const { execFileSync, spawnSync } = require('node:child_process');

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/** GitHub API endpoint for the latest sysknife release. */
const RELEASES_API = 'https://api.github.com/repos/lacs-project/sysknife/releases/latest';

/** User-agent required by GitHub API. */
const USER_AGENT = 'sysknife-setup/0.1 (node)';

// Two endpoints, two media types, and they are not interchangeable.
//
// The releases *metadata* endpoint answers `Accept: application/octet-stream`
// with **HTTP 415 Unsupported Media Type**, so asking for it there fails every
// install before a single byte is downloaded. Asset downloads, in contrast,
// require the octet-stream type to get the file rather than its JSON envelope.
// Verified against the live API: json → 200, octet-stream → 415.
const GITHUB_JSON_ACCEPT = 'application/vnd.github+json';
const ASSET_ACCEPT = 'application/octet-stream';

/**
 * Default install path when XDG_BIN_HOME is not set and ~/.local/bin is not
 * on PATH.  We prefer ~/.local/bin over /usr/local/bin so that the common
 * case requires no sudo.
 */
const DEFAULT_LOCAL_BIN = path.join(os.homedir(), '.local', 'bin');

// ---------------------------------------------------------------------------
// Terminal helpers (mirror the ones in index.js — no shared module dep)
// ---------------------------------------------------------------------------

const ESC = '\x1b[';
const G = `${ESC}32m`;
const Y = `${ESC}33m`;
const R = `${ESC}31m`;
const B = `${ESC}1m`;
const D = `${ESC}2m`;
const X = `${ESC}0m`;

function ok(msg)   { console.log(`  ${G}✓${X}  ${msg}`); }
function warn(msg) { console.log(`  ${Y}⚠${X}  ${msg}`); }
function step(msg) { console.log(`  ${D}→${X}  ${msg}`); }
function err(msg)  { console.log(`  ${R}✗${X}  ${msg}`); }

// ---------------------------------------------------------------------------
// Platform detection
// ---------------------------------------------------------------------------

/**
 * Detect host arch and map Node's names to GitHub release asset suffixes.
 * Throws a descriptive error for unsupported platforms so the wizard fails
 * early rather than silently writing nothing.
 *
 * @returns {{ arch: string, os: string }} e.g. { arch: 'x86_64', os: 'linux' }
 */
function detectPlatform() {
  if (process.platform !== 'linux') {
    throw new Error(
      `SysKnife is Linux-only; see https://github.com/lacs-project/sysknife for cross-distro plans.\n` +
      `  Detected platform: ${process.platform}`
    );
  }

  const archMap = { x64: 'x86_64', arm64: 'aarch64' };
  const arch = archMap[process.arch];
  if (!arch) {
    throw new Error(
      `Unsupported architecture: ${process.arch}. ` +
      `SysKnife ships prebuilts for x86_64 and aarch64 only.`
    );
  }

  return { arch, os: 'linux' };
}

// ---------------------------------------------------------------------------
// PATH helpers
// ---------------------------------------------------------------------------

/** Return true if `dir` appears anywhere in PATH. */
function isOnPath(dir) {
  const pathDirs = (process.env.PATH || '').split(':').map(p => p.replace(/\/$/, ''));
  return pathDirs.includes(dir.replace(/\/$/, ''));
}

/**
 * Emit shell-specific advice for adding a directory to PATH.
 * Detects shell from SHELL env or falls back to bash.
 */
function printAddToPathAdvice(dir) {
  const shell = path.basename(process.env.SHELL || 'bash');
  console.log();
  warn(`${dir} is not on your PATH.`);
  if (shell === 'fish') {
    step(`fish: fish_add_path ${dir}`);
  } else if (shell === 'zsh') {
    step(`zsh:  echo 'export PATH="${dir}:$PATH"' >> ~/.zshrc && source ~/.zshrc`);
  } else {
    step(`bash: echo 'export PATH="${dir}:$PATH"' >> ~/.bashrc && source ~/.bashrc`);
  }
}

// ---------------------------------------------------------------------------
// Choose install directory
// ---------------------------------------------------------------------------

/**
 * Ask the user where to install the binaries.
 *
 * Priority:
 *   1. XDG_BIN_HOME if set
 *   2. ~/.local/bin if writable (no sudo, preferred)
 *   3. /usr/local/bin (sudo required)
 *
 * @param {Function} ask      - async prompt function
 * @param {boolean}  noPrompts
 * @returns {Promise<string>} absolute directory path
 */
async function chooseInstallDir(ask, noPrompts) {
  // XDG_BIN_HOME takes precedence when set.
  if (process.env.XDG_BIN_HOME) {
    const xdg = process.env.XDG_BIN_HOME;
    step(`Using XDG_BIN_HOME: ${xdg}`);
    return xdg;
  }

  const localBin = DEFAULT_LOCAL_BIN;
  let localWritable = false;
  try {
    await fsp.mkdir(localBin, { recursive: true });
    await fsp.access(localBin, fs.constants.W_OK);
    localWritable = true;
  } catch {
    localWritable = false;
  }

  const defaultDir = localWritable ? localBin : '/usr/local/bin';

  if (noPrompts) {
    return defaultDir;
  }

  console.log();
  console.log(`  ${B}Binary install location${X}`);
  console.log(`    1) ${localBin}  ${D}(no sudo, default when writable)${X}`);
  console.log(`    2) /usr/local/bin  ${D}(sudo required)${X}`);
  console.log();

  const answer = await ask('Install location (1 / 2 or full path)', defaultDir === localBin ? '1' : '2');
  if (answer === '1') return localBin;
  if (answer === '2') return '/usr/local/bin';
  // Allow user to type a custom path
  return answer.startsWith('~') ? answer.replace('~', os.homedir()) : answer;
}

// ---------------------------------------------------------------------------
// HTTP helpers
// ---------------------------------------------------------------------------

/**
 * Perform an HTTPS GET and return the full response body as a Buffer.
 * Follows up to 5 redirects.  Rejects on HTTP errors.
 *
 * @param {string} url
 * @param {{ accept?: string, redirectsLeft?: number }} [opts]
 *        `accept` defaults to {@link ASSET_ACCEPT}; metadata requests must pass
 *        {@link GITHUB_JSON_ACCEPT} or GitHub answers HTTP 415.
 * @returns {Promise<Buffer>}
 */
function fetchBuffer(url, opts = {}) {
  const accept = opts.accept || ASSET_ACCEPT;
  const redirectsLeft = opts.redirectsLeft === undefined ? 5 : opts.redirectsLeft;
  return new Promise((resolve, reject) => {
    const req = https.get(url, {
      headers: {
        'User-Agent': USER_AGENT,
        Accept: accept,
      },
    }, (res) => {
      if (res.statusCode === 301 || res.statusCode === 302 || res.statusCode === 307 || res.statusCode === 308) {
        if (redirectsLeft <= 0) { reject(new Error('Too many redirects')); return; }
        req.destroy();
        resolve(fetchBuffer(res.headers.location, { accept, redirectsLeft: redirectsLeft - 1 }));
        return;
      }
      if (res.statusCode !== 200) {
        reject(new Error(`HTTP ${res.statusCode} fetching ${url}`));
        return;
      }
      const chunks = [];
      res.on('data', c => chunks.push(c));
      res.on('end',  () => resolve(Buffer.concat(chunks)));
      res.on('error', reject);
    });
    req.on('error', reject);
  });
}

/**
 * Perform an HTTPS GET with progress reporting.
 * Overwrites a progress line in a terminal; captured logs get at most one
 * progress row per second, plus the final byte count.
 *
 * @param {string} url
 * @param {string} label  - short label shown in the progress line
 * @returns {Promise<Buffer>}
 */
function fetchWithProgress(url, label, redirectsLeft = 5) {
  return new Promise((resolve, reject) => {
    const req = https.get(url, {
      headers: {
        'User-Agent': USER_AGENT,
        Accept: 'application/octet-stream',
      },
    }, (res) => {
      if (res.statusCode === 301 || res.statusCode === 302 || res.statusCode === 307 || res.statusCode === 308) {
        if (redirectsLeft <= 0) { reject(new Error('Too many redirects')); return; }
        req.destroy();
        resolve(fetchWithProgress(res.headers.location, label, redirectsLeft - 1));
        return;
      }
      if (res.statusCode !== 200) {
        reject(new Error(`HTTP ${res.statusCode} fetching ${url}`));
        return;
      }

      const total = parseInt(res.headers['content-length'] || '0', 10);
      const chunks = [];
      let received = 0;
      const isTTY = process.stdout.isTTY;
      let lastProgressAt = null;

      const reportProgress = () => {
        const recMb = (received / 1_048_576).toFixed(1);
        const totMb = total ? (total / 1_048_576).toFixed(1) : '?';
        process.stdout.write(`${isTTY ? '\r' : ''}  ${D}↓${X}  ${label}: [ ${recMb} MB / ${totMb} MB ]${isTTY ? '' : '\n'}`);
      };

      res.on('data', (chunk) => {
        chunks.push(chunk);
        received += chunk.length;
        const now = Date.now();
        if (isTTY || lastProgressAt === null || now - lastProgressAt >= 1000) {
          reportProgress();
          lastProgressAt = now;
        }
      });

      res.on('end', () => {
        if (isTTY) process.stdout.write('\n');
        else reportProgress();
        resolve(Buffer.concat(chunks));
      });

      res.on('error', reject);
    });
    req.on('error', reject);
  });
}

// ---------------------------------------------------------------------------
// GitHub release helpers
// ---------------------------------------------------------------------------

/**
 * Fetch release metadata from the GitHub Releases API.
 * Returns parsed JSON or throws on network / parse error.
 *
 * @param {string} [url] override for testing
 * @returns {Promise<object>}
 */
// `fetch` is injectable so the Accept header this sends can be asserted
// offline; see tests/release-metadata.test.mjs. Production always uses the
// default.
async function fetchLatestRelease(url = RELEASES_API, fetch = fetchBuffer) {
  const buf = await fetch(url, { accept: GITHUB_JSON_ACCEPT });
  return JSON.parse(buf.toString('utf8'));
}

/**
 * Pick the download URL for a named asset from a release.
 *
 * @param {object} release  - parsed GitHub release object
 * @param {string} name     - exact asset filename
 * @returns {string | null}
 */
function assetUrl(release, name) {
  const asset = (release.assets || []).find(a => a.name === name);
  return asset ? asset.browser_download_url : null;
}

// ---------------------------------------------------------------------------
// SHA256 verification
// ---------------------------------------------------------------------------

/**
 * Verify `data` against an entry in a sha256sums file.
 * The sums file format is:  <hex>  <filename>
 *
 * Throws if the filename is not found in the sums file or if the hash
 * does not match (fails-closed: a missing entry is treated as a failure).
 *
 * @param {Buffer} data        - file content to verify
 * @param {string} sumsText    - full text of the sha256sums file
 * @param {string} filename    - asset filename to look up
 */
/**
 * Look up `filename`'s digest in a `sha256sums` file, or return null when the
 * file does not mention it.
 *
 * Used for the out-of-band pin: an operator points
 * `SYSKNIFE_PINNED_SHA256SUMS` at a checksum file they trust, and every asset
 * is then required to match both that file and the release's own.
 */
function digestFor(sumsText, filename) {
  const entry = sumsText
    .split('\n')
    .map(l => l.replace(/\r$/, ''))
    .filter(l => l.trim())
    .find(l => l.endsWith(`  ${filename}`) || l.endsWith(`\t${filename}`));
  return entry ? entry.split(/\s+/)[0].toLowerCase() : null;
}

/**
 * Look up `filename`'s digest in an operator-supplied pin file, or throw.
 *
 * `digestFor` returns null for an asset the file does not name, which is the
 * right answer to "is it in there". It is the wrong thing to hand to the gate:
 * asset names carry the release tag, so a pin file written for one release
 * names nothing in the next, and passing that null on skips the check instead
 * of failing it — silently disabling a control the operator switched on, which
 * is exactly what the malformed-digest branch in verifySha256 refuses to do.
 *
 * `sourcePath` is in the message because the operator's next move is to edit
 * that file, and because "unpinned" and "pinned against the wrong file" need
 * to be told apart.
 */
function pinnedDigestFor(sumsText, filename, sourcePath) {
  const pinned = digestFor(sumsText, filename);
  if (pinned === null) {
    throw new Error(
      `Pinned digests were requested, but ${sourcePath} does not name "${filename}". ` +
      `Asset names carry the release tag, so a pin file written for an earlier release ` +
      `will not name this one. Add the digest for "${filename}" or unset ` +
      `SYSKNIFE_PINNED_SHA256SUMS. Refusing to install rather than ignore the pin.`
    );
  }
  return pinned;
}

/**
 * Build the per-asset pin lookup the download path hands to `verifySha256`.
 *
 * This is a named function rather than a closure at the call site so the wiring
 * itself is testable. The defect this whole path fixes was a call site handing
 * the gate a value the lookup never refused; a test that only calls
 * `pinnedDigestFor` proves the lookup throws and proves nothing about what the
 * installer asks. Reverting this to `digestFor` has to fail a test.
 *
 * No pin file loaded means no pin, which is `undefined` — the one value
 * `verifySha256` treats as unpinned. `null` deliberately is not.
 */
function pinLookup(pinnedSumsText, pinnedSumsPath) {
  return (asset) =>
    (pinnedSumsText ? pinnedDigestFor(pinnedSumsText, asset, pinnedSumsPath) : undefined);
}

function verifySha256(data, sumsText, filename, opts = {}) {
  const lines = sumsText
    .split('\n')
    .map(l => l.replace(/\r$/, '')) // tolerate CRLF-terminated sums files
    .filter(l => l.trim());
  const entry = lines.find(l => l.endsWith(`  ${filename}`) || l.endsWith(`\t${filename}`));
  if (!entry) {
    throw new Error(
      `SHA256 verification failed: "${filename}" not found in sha256sums file. ` +
      `Refusing to install unverified binary.`
    );
  }
  const expected = entry.split(/\s+/)[0].toLowerCase();
  const actual   = crypto.createHash('sha256').update(data).digest('hex').toLowerCase();
  if (actual !== expected) {
    throw new Error(
      `SHA256 mismatch for ${filename}!\n` +
      `  Expected: ${expected}\n` +
      `  Got:      ${actual}\n` +
      `Refusing to install — binary may be corrupted or tampered with.`
    );
  }

  // Out-of-band pin. The release checksum and the release binary share one
  // trust root, so agreement between them says nothing about whether the
  // release itself is authentic. An operator who obtained the digest
  // independently — from the signed git tag, an internal mirror, or a
  // config-management value — can require it here.
  if (opts.pinnedSha256 !== undefined) {
    const pinned = String(opts.pinnedSha256).trim().toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(pinned)) {
      // Never treat an unusable pin as "no pin": that would silently disable a
      // control the operator deliberately switched on. `null` counts as
      // unusable — it is what a lookup returns when the pin file does not name
      // the asset, and it used to fall through this guard as though unpinned.
      // Only `undefined`, meaning no pin was requested at all, skips the gate.
      throw new Error(
        `Pinned SHA256 for ${filename} is not a valid digest: ${JSON.stringify(opts.pinnedSha256)}. ` +
        `Expected 64 hex characters. Refusing to install rather than ignore the pin.`
      );
    }
    if (pinned !== actual) {
      throw new Error(
        `Pinned SHA256 mismatch for ${filename}!\n` +
        `  Pinned:   ${pinned}\n` +
        `  Release:  ${actual}\n` +
        `The release verifies against its own checksum file, so this means the pin is ` +
        `stale or this release is not the artefact you pinned. Refusing to install.`
      );
    }
  }

  return actual;
}

// ---------------------------------------------------------------------------
// Write binary to disk
// ---------------------------------------------------------------------------

/**
 * Stage `data` where `sudo install` can copy it from, without giving any other
 * local user a chance to substitute it first.
 *
 * `sudo install` copies these bytes to the destination as root, mode 0755, so
 * whatever sits at this path when the copy runs becomes the sysknife binary.
 * Staging at a pid-derived name in the world-writable temp directory therefore
 * handed out a root trojan to anyone who could guess a pid: pre-create the file,
 * let the installer write through it, overwrite the contents before the sudo.
 * `mkdtemp` closes that by construction — the directory name is unguessable and
 * it is created 0700, so no other unprivileged user can enter it, let alone
 * replace what is inside.
 *
 * The caller owns the returned directory and must remove it.
 *
 * @param {Buffer} data
 * @returns {Promise<{ dir: string, file: string }>}
 */
async function stageForPrivilegedInstall(data) {
  const dir = await fsp.mkdtemp(path.join(os.tmpdir(), 'sysknife-install-'));
  const file = path.join(dir, 'sysknife');
  await fsp.writeFile(file, data, { mode: 0o600 });
  return { dir, file };
}

/**
 * Stage `data` beside `destPath` as `destPath.new` (mode 0o755) without touching
 * `destPath`, and return the two steps that finish or abandon the install.
 *
 * Writing straight to `destPath` opens it with O_TRUNC, which Linux refuses with
 * ETXTBSY while the file is executing, and the user daemon normally is. Renaming
 * a finished file over it is allowed: the running process keeps the old inode.
 *
 * If the directory is not writable (EACCES/EPERM), the payload is staged in a
 * private temp directory instead and `commit` runs `sudo install`, which
 * replaces the destination rather than truncating it.
 *
 * @param {Buffer} data
 * @param {string} destPath  absolute path
 * @returns {Promise<{ commit: () => Promise<void>, discard: () => Promise<void> }>}
 */
async function stageBinary(data, destPath) {
  const tmpPath = `${destPath}.new`;
  const removeTmp = () => fsp.rm(tmpPath, { force: true }).catch(() => {});

  try {
    await fsp.mkdir(path.dirname(destPath), { recursive: true });
    // A leftover from an interrupted run, or a file someone planted at the
    // predictable name, must not be written through: remove it, then create
    // exclusively.
    await fsp.rm(tmpPath, { force: true });
    await fsp.writeFile(tmpPath, data, { mode: 0o755, flag: 'wx' });
    // The mode passed to open() is masked by the umask; set it outright.
    await fsp.chmod(tmpPath, 0o755);
  } catch (e) {
    await removeTmp();
    if (e.code !== 'EACCES' && e.code !== 'EPERM') throw e;

    step(`Writing to ${destPath} requires elevated privileges, sudo may prompt.`);
    const staged = await stageForPrivilegedInstall(data);
    const discard = () => fsp.rm(staged.dir, { recursive: true, force: true });
    return {
      commit: async () => {
        try {
          execFileSync(
            'sudo',
            ['install', '-o', 'root', '-g', 'root', '-m', '755', staged.file, destPath],
            { stdio: 'inherit' }
          );
        } finally {
          await discard();
        }
      },
      discard,
    };
  }

  return {
    commit: () => fsp.rename(tmpPath, destPath),
    discard: removeTmp,
  };
}

/**
 * Write `data` to `destPath` as an executable file (mode 0o755), replacing a
 * running executable safely. Creates the destination directory if needed.
 *
 * @param {Buffer} data
 * @param {string} destPath  absolute path
 */
async function writeBinary(data, destPath) {
  const staged = await stageBinary(data, destPath);
  try {
    await staged.commit();
  } catch (e) {
    await staged.discard();
    throw e;
  }
}

/**
 * Install several binaries as one step: every file is staged before any is
 * renamed into place, so a failure while staging leaves every installed file as
 * it was and never mixes releases. Nothing staged is left behind on error.
 *
 * A failure during the renames themselves (not expected once staging has
 * succeeded in the same directory) or during a `sudo install` can still leave
 * earlier files replaced.
 *
 * @param {{ data: Buffer, destPath: string }[]} files
 */
async function writeBinaries(files) {
  const staged = [];
  try {
    for (const { data, destPath } of files) {
      staged.push(await stageBinary(data, destPath));
    }
    for (const s of staged) {
      await s.commit();
    }
  } catch (e) {
    for (const s of staged) {
      await s.discard();
    }
    throw e;
  }
}

/**
 * Restart the sysknife-daemon user unit when it is running, so it executes the
 * binary that was just installed. Replacing the file does not touch the running
 * process, which keeps the old code until it restarts.
 *
 * No shell is involved. An inactive unit, a missing systemctl or a host without
 * a user manager all read as "not running here" and print nothing.
 *
 * @param {Function} [runCommand]  spawnSync-compatible, injectable for tests
 * @returns {'restarted' | 'inactive' | 'failed'}
 */
function restartDaemonIfActive(runCommand = spawnSync) {
  const active = runCommand(
    'systemctl', ['--user', 'is-active', '--quiet', 'sysknife-daemon'],
    { stdio: 'ignore', timeout: 10_000 }
  );
  if (active.error || active.status !== 0) return 'inactive';

  const restarted = runCommand(
    'systemctl', ['--user', 'restart', 'sysknife-daemon'],
    { stdio: 'inherit', timeout: 30_000 }
  );
  if (!restarted.error && restarted.status === 0) {
    ok('Restarted sysknife-daemon so it runs the new binary');
    return 'restarted';
  }
  warn('sysknife-daemon is still running the previous binary.');
  step('Restart it with:  systemctl --user restart sysknife-daemon');
  return 'failed';
}

// ---------------------------------------------------------------------------
// Public API
// ---------------------------------------------------------------------------

/**
 * Main entry point called by index.js.
 *
 * Detects whether sysknife is already installed, asks the user whether to
 * reuse or reinstall, and downloads + verifies + installs prebuilts when
 * needed.
 *
 * @param {{ ask: Function, noPrompts: boolean, noBinary: boolean }} opts
 * @returns {Promise<{ installed: boolean, path: string }>}
 *   installed — true if a binary was freshly installed
 *   path      — absolute path to the sysknife binary (existing or new)
 */
/**
 * Where a `sysknife` binary already lives, or null.
 *
 * PATH first, because that is what the user's shell would run, then the two
 * locations the wizard and the Makefile install to. Used by the `--no-binary`
 * path so the systemd unit names a binary that exists.
 */
function findInstalledBinary() {
  try {
    const onPath = execFileSync('which', ['sysknife'], { stdio: ['pipe', 'pipe', 'pipe'] })
      .toString().trim();
    if (onPath && fs.existsSync(onPath)) return onPath;
  } catch {
    // not on PATH; fall through to the well-known locations
  }
  for (const candidate of [
    path.join(os.homedir(), '.local', 'bin', 'sysknife'),
    '/usr/local/bin/sysknife',
  ]) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

async function installBinaryIfMissing(opts) {
  const { ask, noPrompts = false, noBinary = false } = opts;

  // --no-binary skips the download, not the question of where the binary is.
  //
  // This used to return a hardcoded /usr/local/bin/sysknife regardless of what
  // was installed. The caller derives the daemon path from it and writes it into
  // the systemd unit, so anyone who built from source into ~/.local/bin — or who
  // ran the wizard once without --no-binary and again with it — got
  // `ExecStart=/usr/local/bin/sysknife-daemon` pointing at nothing, and a unit
  // that crash-loops on `status=203/EXEC` every five seconds. Observed on a
  // clean 24.04 VM with both binaries sitting in ~/.local/bin.
  //
  // The download path already probes for an existing install. Skipping the
  // download is no reason to skip the probe.
  if (noBinary) {
    const found = findInstalledBinary();
    if (found) {
      step(`--no-binary: skipping prebuilt download; using the sysknife already at ${found}.`);
      return { installed: false, path: found };
    }
    warn('--no-binary: skipping prebuilt download, and no sysknife was found on PATH,');
    warn('in ~/.local/bin or in /usr/local/bin.');
    step('Build from source and install it to /usr/local/bin, or the service will');
    step('fail to start with status=203/EXEC.');
    return { installed: false, path: '/usr/local/bin/sysknife' };
  }

  // Platform gate — bail early on non-Linux / unsupported arch.
  let platform;
  try {
    platform = detectPlatform();
  } catch (e) {
    err(e.message);
    process.exit(1);
  }

  const { arch } = platform;

  // --- Probe for existing binary ---
  let existingPath = null;
  try {
    existingPath = execFileSync('which', ['sysknife'], { stdio: ['pipe', 'pipe', 'pipe'] })
      .toString().trim();
  } catch {
    // not in PATH — that's fine, we'll install it
  }

  if (existingPath) {
    ok(`Found existing sysknife at ${existingPath}`);
    if (noPrompts) {
      step('Using existing binary (--no-prompts).');
      return { installed: false, path: existingPath };
    }
    const ans = await ask(`Use existing ${existingPath}?`, 'Y');
    if (ans.toLowerCase().startsWith('y') || ans === '') {
      return { installed: false, path: existingPath };
    }
    // User chose to reinstall — fall through to download.
  }

  // --- Idempotence: check default install paths even if not on PATH ---
  const xdgBin = process.env.XDG_BIN_HOME;
  const candidatePaths = [
    xdgBin ? path.join(xdgBin, 'sysknife') : null,
    path.join(DEFAULT_LOCAL_BIN, 'sysknife'),
    '/usr/local/bin/sysknife',
  ].filter(Boolean);

  for (const candidate of candidatePaths) {
    try {
      await fsp.access(candidate, fs.constants.X_OK);
      ok(`Found sysknife at ${candidate} (not on PATH)`);
      if (!noPrompts) {
        const ans = await ask(`Reinstall?`, 'N');
        if (!ans.toLowerCase().startsWith('y')) {
          return { installed: false, path: candidate };
        }
      } else {
        return { installed: false, path: candidate };
      }
    } catch {
      // not there
    }
  }

  // --- Fetch latest release metadata ---
  step('Fetching latest release from GitHub…');
  let release;
  try {
    release = await fetchLatestRelease();
  } catch (e) {
    err(`Failed to fetch release metadata: ${e.message}`);
    err('Check your internet connection or install manually:');
    step('https://github.com/lacs-project/sysknife/releases/latest');
    process.exit(1);
  }

  const version = release.tag_name || 'unknown';
  ok(`Latest release: ${version}`);

  // Asset names follow: sysknife-vX.Y.Z-linux-<arch>
  const cliAsset     = `sysknife-${version}-linux-${arch}`;
  const daemonAsset  = `sysknife-daemon-${version}-linux-${arch}`;
  const sumsAsset    = `sha256sums-linux-${arch}.txt`;

  const cliUrl     = assetUrl(release, cliAsset);
  const daemonUrl  = assetUrl(release, daemonAsset);
  const sumsUrl    = assetUrl(release, sumsAsset);

  if (!cliUrl || !daemonUrl || !sumsUrl) {
    err(`Could not find expected release assets for linux-${arch}.`);
    err(`Assets expected:`);
    step(cliAsset);
    step(daemonAsset);
    step(sumsAsset);
    err('Install manually from: https://github.com/lacs-project/sysknife/releases/latest');
    process.exit(1);
  }

  // --- Choose install directory ---
  const installDir = await chooseInstallDir(ask, noPrompts);

  // --- Download sha256sums first (small — no progress needed) ---
  step(`Downloading ${sumsAsset}…`);
  let sumsData;
  try {
    sumsData = await fetchBuffer(sumsUrl);
  } catch (e) {
    err(`Failed to download sha256sums: ${e.message}`);
    process.exit(1);
  }
  const sumsText = sumsData.toString('utf8');

  // Optional out-of-band pin: a checksum file the operator trusts, obtained
  // independently of this download. Every asset must then match both it and the
  // release's own sums file. An unreadable pin is fatal — a security control the
  // operator switched on must never degrade to a no-op.
  const pinnedSumsPath = process.env.SYSKNIFE_PINNED_SHA256SUMS;
  let pinnedSumsText = null;
  if (pinnedSumsPath) {
    try {
      pinnedSumsText = fs.readFileSync(pinnedSumsPath, 'utf8');
      // Says what has happened, not what will. Enforcement is reported per
      // asset below, once a digest has actually been found and matched.
      ok(`Loaded pinned digests from ${pinnedSumsPath}`);
    } catch (e) {
      err(`SYSKNIFE_PINNED_SHA256SUMS is set but ${pinnedSumsPath} could not be read: ${e.message}`);
      process.exit(1);
    }
  }
  const pinFor = pinLookup(pinnedSumsText, pinnedSumsPath);

  // --- Download and verify sysknife CLI ---
  console.log();
  let cliBuf;
  try {
    cliBuf = await fetchWithProgress(cliUrl, cliAsset);
  } catch (e) {
    err(`Failed to download ${cliAsset}: ${e.message}`);
    process.exit(1);
  }

  try {
    const digest = verifySha256(cliBuf, sumsText, cliAsset, { pinnedSha256: pinFor(cliAsset) });
    // Print the digest rather than only "verified": a checksum nobody can see
    // cannot be cross-checked against a signed tag or an internal mirror. The
    // "pinned" marker is printed only on this line, after the pin was found and
    // matched, so it can never appear for an asset that went unpinned.
    ok(`SHA256 verified${pinnedSumsText ? ' (pinned)' : ''}: ${cliAsset}  ${digest}`);
  } catch (e) {
    err(e.message);
    process.exit(1);
  }

  // --- Download and verify sysknife-daemon ---
  let daemonBuf;
  try {
    daemonBuf = await fetchWithProgress(daemonUrl, daemonAsset);
  } catch (e) {
    err(`Failed to download ${daemonAsset}: ${e.message}`);
    process.exit(1);
  }

  try {
    const digest = verifySha256(daemonBuf, sumsText, daemonAsset, { pinnedSha256: pinFor(daemonAsset) });
    // Print the digest rather than only "verified": a checksum nobody can see
    // cannot be cross-checked against a signed tag or an internal mirror.
    ok(`SHA256 verified${pinnedSumsText ? ' (pinned)' : ''}: ${daemonAsset}  ${digest}`);
  } catch (e) {
    err(e.message);
    process.exit(1);
  }

  // --- Write to disk ---
  const cliDest    = path.join(installDir, 'sysknife');
  const daemonDest = path.join(installDir, 'sysknife-daemon');

  try {
    await writeBinaries([
      { data: cliBuf,    destPath: cliDest },
      { data: daemonBuf, destPath: daemonDest },
    ]);
    ok(`Installed ${cliDest}`);
    ok(`Installed ${daemonDest}`);
  } catch (e) {
    err(`Install failed: ${e.message}`);
    process.exit(1);
  }

  restartDaemonIfActive();

  if (!isOnPath(installDir)) {
    printAddToPathAdvice(installDir);
  }

  return { installed: true, path: cliDest };
}

module.exports = {
  installBinaryIfMissing,
  detectPlatform,
  verifySha256,
  digestFor,
  pinnedDigestFor,
  pinLookup,
  isOnPath,
  stageForPrivilegedInstall,
  writeBinary,
  writeBinaries,
  restartDaemonIfActive,
  fetchLatestRelease,
  GITHUB_JSON_ACCEPT,
  ASSET_ACCEPT,
};
