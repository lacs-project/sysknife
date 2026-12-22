'use strict';

/**
 * setup-args.js — the command-line check for sysknife-setup.
 *
 * index.js reads each flag by asking whether it is present, so on its own it
 * never notices an argument it does not know. A misspelled `--dry-run` was
 * dropped and `--uninstall --purge --dryrun` deleted the audit database. This
 * runs before anything else in index.js and turns such a command line into the
 * exit 2 that `--help` documents.
 */

const OPTIONS = [
  '--claude', '--cursor', '--codex', '--all', '--no-binary', '--no-prompts',
  '--uninstall', '--purge', '--dry-run', '--help', '-h',
];

// Meaningful only for --uninstall. The wizard has no dry run, so accepting
// `--dry-run` there would install for real.
const UNINSTALL_ONLY = ['--purge', '--dry-run'];

/**
 * The reason `argv` (without node and the script) is not a valid command line,
 * or null when it is. `--daemon-mode=` values are left to parseDaemonMode.
 */
function argsError(argv) {
  // parseDaemonMode reads only the `=` form, so `--daemon-mode system` would
  // otherwise be reported as an unknown argument `system`.
  if (argv.includes('--daemon-mode')) {
    return 'sysknife-setup: write --daemon-mode=system, --daemon-mode=user or --daemon-mode=skip, with "="';
  }
  const unknown = argv.filter((a) => !OPTIONS.includes(a) && !a.startsWith('--daemon-mode='));
  if (unknown.length > 0) {
    const label = unknown.length === 1 ? 'argument' : 'arguments';
    const names = unknown.map((a) => (a === '' ? '""' : a)).join(', ');
    return `sysknife-setup: unknown ${label}: ${names} (see sysknife-setup --help)`;
  }
  if (!argv.includes('--uninstall')) {
    const stray = UNINSTALL_ONLY.find((a) => argv.includes(a));
    if (stray) return `sysknife-setup: ${stray} only works with --uninstall`;
  }
  return null;
}

module.exports = { argsError };
