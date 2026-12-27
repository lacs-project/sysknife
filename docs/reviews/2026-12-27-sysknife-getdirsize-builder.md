# Builder receipt — sysknife GetDirSize (#984)

- **Status:** done
- **Commit / branch:** `feat/get-dir-size` @ `9f04997` (rebased on `origin/main` `8d536ee`), pushed to fork `charbeljc/sysknife`
- **Pull request:** [lacs-project/sysknife#985](https://github.com/lacs-project/sysknife/pull/985) — **draft**, opened at the scrum-master's request; refs #984 (no `Closes` until ready). Final comment carries this receipt path.
- **Ticket:** upstream [lacs-project/sysknife#984](https://github.com/lacs-project/sysknife/issues/984)

## Changed files

- `crates/sysknife-types/src/lib.rs` — `GetDirSize` in `KNOWN_ACTION_NAMES`
- `crates/sysknife-daemon/src/actions/mod.rs` — closed mechanism catalogue gains `ActionMechanism::DirSize`
- `crates/sysknife-daemon/src/actions/filesystem.rs` — `dir_size_spec` + native sizing walk (symlink-safe, bounded, glob excludes) + unit tests
- `crates/sysknife-daemon/src/executor.rs` — param allowlist, `build_action_spec` arm (path/depth/top_n validation), `execute_buffered_spec` arm (walk on `spawn_blocking`)
- `crates/sysknife-daemon/src/dispatcher.rs` — describe rendering `dirsize <path>`
- `crates/sysknife-daemon/src/preview.rs` — read-only preview profile entry
- `crates/sysknife-brain/src/planning_tools/propose_plan.rs` — `KNOWN_ACTIONS` description
- `crates/sysknife-brain/src/prompt.rs` — planner Low-risk action list
- `apps/sysknife-cli/src/mcp_server.rs` — MCP direct read-only tool `sysknife_get_dir_size` + classification drift counts
- `apps/sysknife-cli/src/cli.rs` — `sysknife get-dir-size` subcommand (path, `--max-depth`, `--top-n`, `--exclude`)
- `apps/sysknife-cli/src/main.rs` — dispatch + daemon-pin mode
- `apps/sysknife-cli/src/runner.rs` — `run_get_dir_size` (human table / `--json` passthrough, failure envelope on stdout)
- `apps/sysknife-cli/tests/cli_smoke.rs` — help lists subcommand; `--json` failure envelope on stdout
- `crates/sysknife-daemon/tests/action_consistency.rs`, `tests/action_reference_doc.rs`, `tests/execute_spec.rs` — drift-test matches + executor-path tests
- `docs/action-reference.md` — regenerated from the catalogue (generator-owned)
- `docs/cli.md` — subcommand section
- `changelog.d/get-dir-size.md` — release fragment

## Verification

- `cargo nextest run --workspace --locked --exclude sysknife-shell` → **2343 run, 2343 passed, 0 failed, 9 skipped** (skips are the documented no-daemon e2e stories)
- `cargo clippy -p sysknife-daemon -p sysknife-cli -p sysknife-brain -p sysknife-types --all-features --all-targets --locked -- -D warnings` → no issues
- `cargo fmt --all --check` → clean
- `UPDATE_ACTION_REFERENCE=1 cargo test -p sysknife-daemon --test action_reference_doc` → 9 passed (regenerated reference)
- Manual: `sysknife mcp-server` `tools/list` exposes `sysknife_get_dir_size`; `sysknife --json get-dir-size /tmp` against a dead socket prints `{"ok":false,...}` on stdout with exit 4
- Walk guarantees covered by unit tests: nested sizing + entry counts, depth bounds listing not measurement, top_n ordering, excludes prune whole dirs, symlinks counted never followed (file and directory targets), symlinked root canonicalized, missing root errors, JSON shape, glob matcher (`*`, `?`, `**`)

## Caveats

- aldebaran lacks the GUI platform libraries (webkit2gtk/javascriptcoregtk-4.1) and sudo is unavailable, so `sysknife-shell` is excluded from every check above. The documented CONTRIBUTING.md fallback applies; `tests/evidence/workspace-tests.json` and the prose evidence files were left untouched. **A maintainer must run the full suite and regenerate the evidence before merge** (16 tests added; the baseline check will name the delta).
- No live-daemon happy-path test: the daemon needs root/system install. The walk is covered daemon-side (`execute_spec`) and the CLI→daemon wire by existing `query_action` tests plus the manual checks above.
- Planner E2E stories (live LLM) not run; the `prompt.rs` change is additive to a Low-risk inventory list.
- `a_planning_timeout_does_not_claim_an_execution_failure` flaked once under parallel load (timing-sensitive; passes in isolation and in the final full run — pre-existing on main).
- Adjacent finding: `/` on aldebaran hit 100% during this work from this worktree's own 20 GiB `target/` (cleaned; 98% after). The fleet-GC scenario #984 describes is live on this host.

## Upstream gaps

- Issue #984 names a third face "Monty binding": no Monty binding exists anywhere in this repo (searched crates, apps, docs). Shipped faces: daemon + MCP + CLI. If Monty is a real consumer, it needs its own ticket against that project.
- `sysknife get-dir-size` is the first dedicated CLI subcommand for a read action (all others are intent-planner or MCP-only). Kept because the issue specifies it; generalizing the pattern to other read actions is a maintainer decision.
- Evidence regeneration (test counts) is blocked on the missing GUI libraries — see caveats.
