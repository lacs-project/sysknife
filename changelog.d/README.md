# Changelog fragments

A pull request that changes production code adds one file here. The author
writes the release note, the reviewer comments on its wording like any other
line, and the release bump folds every fragment into `CHANGELOG.md`.
`README.md` is this page and is not a fragment.

## Write one

Name the file for the change: `changelog.d/<short-slug>.md`. The name is free,
because you do not know the pull request number yet. The first line is the
section. The rest is the entry, in the shape of the entries in `CHANGELOG.md`:

```
Fixed

- **One sentence naming what the user sees.** ({pr}) What was wrong, what the
  change does, and the issue it closes (closes
  [#123](https://github.com/lacs-project/sysknife/issues/123)). Thanks to
  [@someone](https://github.com/someone).
```

- The section is exactly one of `Added`, `Changed`, `Fixed` or `Security`.
- Write `({pr})` where an entry in `CHANGELOG.md` has `([#123](.../pull/123))`.
  The bump replaces `{pr}` with `[#N](https://github.com/lacs-project/sysknife/pull/N)`.
  An entry that already carries a link to its pull request is left as written.
- Say what the user sees, in the present tense, and name the flag, exit code,
  file or message. A reader of the release notes has not read the diff.
- An outside contributor ends the entry with `Thanks to [@handle](https://github.com/handle).`,
  as the entries in `CHANGELOG.md` do. The reviewer adds the line when the author
  leaves it out.
- One entry per file. A pull request with two user-visible changes adds two
  files.
- No heading inside the entry. The bump owns the headings.

## When there is nothing to write

A change a user cannot see still adds a fragment, so the omission is a choice
the reviewer can read. The body is `none:` and a reason:

```
Changed

none: internal rename, nothing a user can see
```

The section on the first line still has to be one of the four. The bump removes
a `none:` fragment and writes nothing for it.

## Which changes need a fragment

`scripts/check_changelog_fragment.sh BASE HEAD` asks for a fragment when the
diff `BASE...HEAD` touches a production path. A path counts on either side of a
rename, and a deleted file counts. The production paths are:

| Pattern | Example |
|---|---|
| `crates/*/src/**` | `crates/sysknife-brain/src/planner.rs` |
| `crates/*/proto/**` | `crates/sysknife-proto/proto/sysknife/v1/sysknife.proto` |
| `crates/*/build.rs` | `crates/sysknife-proto/build.rs` |
| `apps/*/src/**` | `apps/sysknife-cli/src/runner.rs` |
| `packages/**` | `packages/setup/index.js` |
| `packaging/**` | `packaging/sysknife-daemon.service` |

Tests, docs, scripts, workflows and Cargo manifests are outside the list, so a
change that stays outside it needs no fragment. One exception sits inside the list: a
`packages/*/package.json` whose only change is its `version` line is the release
bump and needs none. Any other change to that file, a new `bin` or a dependency,
still needs one. The list lives in the
`production` array in `scripts/check_changelog_fragment.sh`. Change it there
and in this table.

The check runs on pull requests in the `docs-and-hygiene` job. Run it before you
push:

```sh
git fetch https://github.com/lacs-project/sysknife.git main
bash scripts/check_changelog_fragment.sh FETCH_HEAD HEAD
```

It exits 0 when nothing is owed, 1 when it refuses, and 2 when it could not
read the range. It checks every fragment the pull request adds, because the
bump refuses a fragment it cannot fold.

## What the release does with them

`scripts/bump_version.sh` runs `scripts/release_versions.py bump`, which reads
the fragments in the temporary copy of the tree that `docs/release.md` describes:

1. It parses each fragment and stops, naming the file, when one is malformed.
2. It reads the pull request number of each `{pr}` from the subject of the commit
   that added the fragment: `(#N)` at the end of a squash merge, or
   `Merge pull request #N` on a merge commit. When neither is there it stops and
   names the file.
3. It appends each entry to the matching `###` block of `## [Unreleased]`, in the
   order Added, Changed, Fixed, Security, and by pull request number inside a
   block. A section with no block yet gets one.
4. It rolls `## [Unreleased]` into the dated release heading and deletes the
   fragment files.

A failure in any later step leaves the fragments and `CHANGELOG.md` untouched.
