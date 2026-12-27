# Release process

SysKnife releases are intentionally tag-driven and one way. npm and crates.io
versions cannot be replaced after publication, so a tag is pushed only after
the [release-readiness checklist](release-readiness.md) is complete.

## Version numbering

SysKnife is in the `0.y.z` series. Cargo and npm both treat the leftmost non-zero
component as the compatibility unit, so while the leading zero stands the middle
digit carries breaking changes and the last one carries everything else:

| Change | Bump | Example |
|---|---|---|
| Removing or renaming a public item, changing a signature, changing behaviour a caller relied on | `0.y` | v0.9.0 removed `PRODUCTION_LISTEN_URI` and three dead re-exports |
| Compatible additions, fixes, dependency bumps | `0.y.z` | a new action, a bug fix, a security patch |

A consumer writing `sysknife-core = "0.8"` accepts 0.8.1 and refuses 0.9.0. That
is the whole reason a removal has to move the middle digit: shipping it as a patch
hands the breakage to everyone pinned to the series, and
[the Cargo book](https://doc.rust-lang.org/cargo/reference/semver.html) classifies
removing a public item, a `pub use` re-export included, as a major change.

Behaviour counts, not only types. v0.9.0 also made `sysknife-setup` refuse a
malformed `.mcp.json` that earlier versions overwrote, so a run that used to
succeed now exits 1. No signature changed and it is still a compatibility break.

### Public enums stay exhaustive

Adding a variant to a `pub enum` that is not `#[non_exhaustive]` is a major change
under [Cargo's rules](https://doc.rust-lang.org/cargo/reference/semver.html#enum-variant-new),
because a downstream `match` stops compiling. In the `0.y` series that moves the
middle digit. `BindingOutcome` gained `NotChecked` in
[#289](https://github.com/lacs-project/sysknife/pull/289), so that change ships in
0.10.0 rather than 0.9.2.

Marking those enums `#[non_exhaustive]` would make every later variant free, and
this project deliberately does not. `sysknife-cli` matches `BindingOutcome` across
a crate boundary in every place it reports one, and the compiler refusing to build
until each of those readers has an arm is a guard the codebase relies on by
design. `audit_chain.rs`
argues the same point about the signing-generation tag, where an `if let` chain
would have let a new generation encode byte-identically to `LegacyV1`.

That PR is the evidence it works. Adding one variant forced both the MCP report
and the CLI JSON writer to decide what to print, which is why both files are in
that diff. Under a wildcard arm the new state would have reached an operator as
silence, on a tool whose whole job is saying what it does not know.

So the trade is deliberate: a variant costs a minor bump and buys a compile error
instead of a silent gap.

### After 1.0.0

Once the public API is declared stable the digits take their usual
[SemVer](https://semver.org/) meaning: MAJOR for breaking changes, MINOR for
compatible features, PATCH for fixes.

1.0.0 is not a maturity badge and it is not scheduled. Three things have to be
true first, so the switch is a decision rather than a mood:

1. The daemon protocol is settled. The wire enums and `ChainRow` still gain
   fields, and `chain_version` exists because the encoding is expected to move.
2. The action catalogue naming is settled. [#237](https://github.com/lacs-project/sysknife/issues/237)
   splits the Ubuntu-only actions out of `DEBIAN_ONLY_ACTIONS` and
   [#239](https://github.com/lacs-project/sysknife/issues/239) adds nftables
   vocabulary. Both rename or re-scope public items.
3. Something outside this repository depends on the library crates. Today the only
   reverse dependencies of `sysknife-core` on crates.io are `sysknife-brain`,
   `sysknife-daemon` and `sysknife-cli`, all pinned to the same version, so there
   is no outside consumer to stabilise for yet.

Until then, expect a minor bump whenever a release removes or renames something.

## What the workflow publishes

Pushing a tag matching `vMAJOR.MINOR.PATCH` on `main` starts
`.github/workflows/release.yml`, and
[`release-cut`](#cut-a-release-from-the-actions-page) creates such a tag and
starts the same workflow. It:

1. Verifies the tag against every Cargo and npm package version.
2. Builds `sysknife` and `sysknife-daemon` on native Linux x86_64 and aarch64
   runners.
3. Generates SPDX SBOMs, checksums, and GitHub artifact attestations, and
   keeps the signed SLSA provenance of each architecture as a
   `sysknife-<tag>-linux-<arch>.intoto.jsonl` file.
4. Publishes `sysknife-setup` to npm through trusted publishing (OIDC).
5. Publishes the public Rust crates to crates.io in dependency order.
6. Creates the GitHub Release and uploads the binaries, SBOMs, checksums, and
   the `*.intoto.jsonl` provenance bundles.

Publication is never silently skipped. The release is created only after both
registries accept the packages.

## One-time repository setup

Before the first tag:

- Configure an npm trusted publisher for package `sysknife-setup`, repository
  `lacs-project/sysknife`, workflow `release.yml`, and the exact GitHub owner.
  The npm job uses Node 24 and `id-token: write`; no long-lived `NPM_TOKEN` is
  used. See [npm trusted publishing](https://docs.npmjs.com/trusted-publishers/).
- Add `CARGO_REGISTRY_TOKEN` as a GitHub Actions secret. Restrict the token to
  only the SysKnife crates where crates.io token scopes allow it.
- Protect `main` with a ruleset requiring the CI, E2E, and Postgres contract
  checks, at least one approval, resolved review conversations, and no force
  pushes. See [GitHub rulesets](https://docs.github.com/repositories/configuring-branches-and-merges-in-your-repository/managing-rulesets/about-rulesets).
- Enable private vulnerability reporting and immutable releases in repository
  settings before announcing the project.
- Confirm the GitHub Actions runners and action versions used by the release
  workflow are available to the repository.

## Rehearse without publishing

Run the manual `release-rehearsal` workflow on the exact commit intended for
release. It packages every public crate, packs the npm installer, builds native
binaries, smoke-tests the CLI, and emits checksums without contacting a
registry or creating a release.

The same check is available locally:

```bash
scripts/release_rehearsal.sh --check
scripts/release_rehearsal.sh --full --output dist/rehearsal
```

`release_rehearsal.sh` deliberately refuses `--publish`.

## Cut a release

Use a clean, reviewed `main` checkout. Replace `v0.2.5` with the intended
version.

Push the release tag only after the `ci` workflow has completed successfully for
the exact commit on `main`. Release preflight refuses a missing, pending, or
failed run; if it starts too early, rerun the failed release workflow after CI
finishes.

```bash
scripts/bump_version.sh 0.2.5
cargo nextest run --workspace --locked
scripts/release_rehearsal.sh --full --output dist/rehearsal

git tag -s v0.2.5 -m "SysKnife v0.2.5"
git push origin v0.2.5
```

`bump_version.sh` writes the version to every site in `release-versions.json`,
folds the changelog fragments into `## [Unreleased]`, rolls that section into a
dated heading, and then runs
`check_release_versions.sh` itself, so it reports success only when the checker
agrees. Doing it by hand is what the registry exists to stop: on 2026-09-22 a
global `sed` of `0.17.0` to `0.18.0` also rewrote the third-party crate
`hashbrown 0.17.0`, a version that does not exist at its recorded checksum, and
the rehearsal failed with `cannot update the lock file`. The script never edits
a lockfile as text; `cargo` regenerates it and the script refuses if any
package outside the workspace moved.

The bump prepares manifest, JSON, lockfile and changelog changes in a temporary
copy, then installs them only after every step succeeds. A failed lock refresh
leaves the original release tree untouched, and so do the fragments. The
consistency check also verifies each workspace package in `Cargo.lock` and the
latest release heading in `CHANGELOG.md`; an already-current version is accepted
only when those agree.

The version check requires every internal path dependency to carry an inline
`version` matching the workspace release. Removing that field is an error even
when all remaining visible pins match.

Adding a crate or a manifest means adding it to `release-versions.json` and
nothing else. `tests/release/version-sites.test.sh` derives the expected set
from the tree, so a manifest carrying the release version and missing from the
registry fails that test rather than being silently skipped at the next bump.

The tag pattern does not accept prerelease suffixes. Do not move or reuse a
published tag. If publication partly fails, diagnose and rerun the workflow on
the same commit; do not publish a different tree under the same version.

Tags pushed by hand are signed; `release-cut` tags are not. SSH signing is
configured per repository so it cannot leak into unrelated work:

```bash
ssh-keygen -t ed25519 -f ~/.ssh/git-signing -C "sysknife git signing"
gh ssh-key add ~/.ssh/git-signing.pub --type signing --title "git signing (sysknife)"
git config gpg.format ssh
git config user.signingkey ~/.ssh/git-signing.pub
git config tag.gpgsign true
```

Verify before pushing: `git tag -v v0.2.15` must report a good signature. An
unverifiable tag on a published release is worse than an unsigned one.

### Cut a release from the Actions page

The `release-cut` workflow tags a release when no checkout with a signing key is
at hand. The release commit, with its version bump and changelog, must already be
on `main`.

1. Open **Actions**, choose **release-cut**, and select **Run workflow**. Leave
   **Use workflow from** on `main`.
2. Enter the version without a `v`, such as `0.34.0`, and the full 40-character
   SHA of the release commit. Select **Run workflow**.

It creates nothing unless all of these hold:

- the commit is on `main` and its `ci` push run succeeded;
- every version site holds the version, `changelog.d/` has no fragment,
  `## [Unreleased]` is empty and the version's changelog section is not;
- both package registries answer, the MCP Registry manifest is coherent, and
  `release.yml` at that commit can be dispatched.

It then creates an annotated tag with the message `SysKnife vX.Y.Z` and starts
`release.yml` on it. That run publishes as it does for a hand-pushed tag, and on
this path it replaces the generated release notes with the `CHANGELOG.md`
section. A green `release-cut` run means `release.yml` was started, so follow the
link in its summary to see the release finish.

The tag is **not signed**, because the workflow holds no signing key, and
`git tag -v` reports no signature. Push a signed tag by hand when a release needs
one.

After a failure, run `release-cut` again with the same inputs. It keeps an
annotated tag that already names the commit and refuses a tag that names another.
It starts no second `release.yml` run while one is going or after one has
succeeded. When `release.yml` failed, **Re-run failed jobs** on that run is the
shorter retry; its build artifacts are kept for one day.

Run `release-cut` soon after the release commit merges. GitHub can refuse the tag
push with ``without `workflows` permission`` when files under
`.github/workflows/` have changed on `main` since that commit. Nothing is created
then; push a signed tag by hand.

### Changelog fragments

Each pull request that changes production code adds `changelog.d/<slug>.md`
(format and template in [changelog.d/README.md](https://github.com/lacs-project/sysknife/blob/main/changelog.d/README.md)), and
`scripts/check_changelog_fragment.sh` refuses one that does not. The bump is the
only thing that writes them into `CHANGELOG.md`. It runs the fold first, in the
temporary copy:

1. It reads each fragment, and stops naming the file when one is malformed.
2. It expands `{pr}` to `[#N](https://github.com/lacs-project/sysknife/pull/N)`.
   N is the number in the subject of the commit that added the fragment: `(#N)`
   at the end of a squash merge, or `Merge pull request #N` on a merge commit. It
   stops naming the file when the subject has neither. An entry that already
   carries a link to its pull request is left as written.
3. It appends each entry to the matching `###` block of `## [Unreleased]`, with the
   blocks in the order Added, Changed, Fixed, Security and the entries inside a
   block by pull request number. Entries already written under `## [Unreleased]`
   stay where they are.
4. It deletes the fragment files. A fragment whose body is `none: <reason>` is
   deleted and writes nothing.

The bump refuses a fragment that is not committed, because the temporary copy
holds tracked files only and the entry would be left out of the release.

## Manual steps after publication

One directory listing cannot be updated from CI, so the release workflow files a
checklist issue titled `Post-release manual steps for <tag>` and assigns it to
whoever pushed the tag or ran `release-cut`. It carries the exact commands and the real checksum read
from that release's `sha256sums-linux-x86_64.txt`. New checklists carry the
`documentation` and `maintainer-only` labels. If the release job is rerun for the
same tag, it keeps the existing checklist instead of creating a duplicate; when
a later release runs, older open checklists are closed with a comment naming the
superseding tag.

- **Glama build spec.** The admin form is browser-only. Only the build steps
  change per release, to the new binary URL and checksum. Leave the
  `mcp-proxy --` prefix in the CMD arguments alone; that is how Glama exposes a
  stdio server over HTTP.

This does not block anyone installing the release. It affects discovery only, so
it is not a release blocker, which is exactly why it needs a ticket rather than a
line in a log nobody reads.

The **official MCP Registry** publish used to sit on that list and no longer
does. The `publish-registry` job runs after `publish-crates` and authenticates
with GitHub Actions OIDC. That ordering is required, because the registry
validator reads the *published* crate's rendered README for the `mcp-name:`
marker, and the OIDC identity is required for a different reason: see
[the registry notes](mcp-registry.md#authentication-namespace-comes-from-the-identity).

## Registry details

### npm

`packages/setup/package.json` runs its `prepublishOnly` smoke test before
upload. For a local package inspection:

```bash
cd packages/setup
npm pack --dry-run
```

Trusted publishing requires the npm package's publisher configuration to
match the GitHub repository and workflow exactly. Grant `id-token: write` per
job, never at the workflow level. Three jobs hold it today: `build` (build
provenance attestations), `publish-npm` (trusted publishing) and
`publish-registry` (MCP Registry OIDC). `attestations: write` belongs to `build`
alone; the `release` job only uploads files, so it holds `contents: write` and
cannot sign anything. `tests/release/release-provenance.test.sh` pins both.

### crates.io

The public crates are published in dependency order:

```text
sysknife-proto
sysknife-core
sysknife-types
sysknife-brain
sysknife-daemon
sysknife-cli
```

The private `sysknife-daemon-test` and desktop shell crates are not published.

## Verify the published release

After the workflow succeeds:

```bash
npx sysknife-setup --help

gh attestation verify sysknife-vX.Y.Z-linux-x86_64 \
  --repo lacs-project/sysknife
sha256sum --check sha256sums-linux-x86_64.txt
```

### Verify a download against the provenance asset

Each release also carries its SLSA build provenance as a release asset, one file
per architecture, named `sysknife-vX.Y.Z-linux-<arch>.intoto.jsonl`. It covers
both `sysknife` and `sysknife-daemon` for that architecture. The asset exists so
a download can be checked without asking the GitHub API which attestations
exist, and because
[OpenSSF Scorecard](https://github.com/ossf/scorecard/blob/main/docs/checks.md#signed-releases)
reads release assets, not the attestations page, when it scores signed releases.

```bash
gh release download vX.Y.Z --repo lacs-project/sysknife \
  --pattern 'sysknife-*-linux-x86_64' \
  --pattern 'sysknife-*-linux-x86_64.intoto.jsonl'

gh attestation verify sysknife-vX.Y.Z-linux-x86_64 \
  --repo lacs-project/sysknife \
  --bundle sysknife-vX.Y.Z-linux-x86_64.intoto.jsonl
gh attestation verify sysknife-daemon-vX.Y.Z-linux-x86_64 \
  --repo lacs-project/sysknife \
  --bundle sysknife-vX.Y.Z-linux-x86_64.intoto.jsonl
```

A successful run means the file's digest appears in a provenance statement that
GitHub signed for a build of `lacs-project/sysknife` by `release.yml` at that
tag. A file that was changed after the build fails with a non-zero exit status.
Add `--signer-workflow lacs-project/sysknife/.github/workflows/release.yml` to
require the workflow explicitly. The same command without `--bundle` fetches the
attestation from GitHub instead.

Before announcing a release, list its assets and confirm both
`*.intoto.jsonl` files are there:

```bash
gh release view vX.Y.Z --repo lacs-project/sysknife --json assets --jq '.assets[].name'
```

Also perform a clean install, `sysknife doctor`, one preview/approve/execute
cycle, and uninstall on the supported OS image before announcing the release.
The workflow creates the GitHub release as public, not as a draft, after npm
and crates.io have already published, so these checks gate the announcement,
not the publication.
