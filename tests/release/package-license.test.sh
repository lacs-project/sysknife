#!/usr/bin/env bash
#
# package-license.test.sh — every package we publish must carry the licence
# text, not only a `license = "MIT"` field.
#
# crates.io and npm build each tarball from the package's own directory. The
# LICENSE file sits at the repository root, outside all of them, so
# sysknife-cli-0.28.0.crate and sysknife-setup@0.28.0 shipped without a
# licence file. MIT asks for the notice in every copy, and OpenSSF Baseline
# OSPS-LE-03.02 asks for it alongside the released assets.
#
# Reads `cargo metadata` for the publishable crates and packages/setup for npm;
# each must hold a LICENSE identical to the root one, and no include/exclude
# rule may drop it. Those rules are read the way Cargo reads them,
# gitignore-style, so `/LICENSE` anchors like Cargo anchors it. No network.
set -euo pipefail

ROOT="${SYSKNIFE_ROOT:-$(cd "$(dirname "$0")/../.." && pwd)}"

ROOT="$ROOT" python3 - <<'PY'
import json
import os
import re
import subprocess
import sys
import tomllib
from pathlib import Path

root = Path(os.environ["ROOT"])
failures = []

license_text = (root / "LICENSE").read_bytes() if (root / "LICENSE").is_file() else b""
if not license_text.strip():
    print("FAIL: the root LICENSE is missing or empty; nothing to compare against")
    sys.exit(1)

try:
    result = subprocess.run(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--locked"],
        cwd=root, capture_output=True, text=True, check=True,
    )
    packages = json.loads(result.stdout)["packages"]
except (subprocess.CalledProcessError, json.JSONDecodeError, KeyError, OSError) as exc:
    print(f"FAIL: cargo metadata could not be read: {exc}")
    sys.exit(1)

crates = [p for p in packages if p.get("publish") != []]
if not crates:
    print("FAIL: cargo metadata reported no publishable crates; refusing an empty check")
    sys.exit(1)

def _segment_regex(segment):
    # One path segment of a gitignore glob: `*` and `?` stay inside the
    # segment, a backslash makes the next character literal, and `[...]`
    # classes keep their members literal. A `]` right after `[` or `[!`
    # belongs to the class, and an unclosed `[` is a literal.
    out = []
    i = 0
    while i < len(segment):
        ch = segment[i]
        if ch == "\\" and i + 1 < len(segment):
            i += 1
            out.append(re.escape(segment[i]))
        elif ch == "*":
            out.append("[^/]*")
        elif ch == "?":
            out.append("[^/]")
        elif ch == "[":
            start = i + 1
            negate = start < len(segment) and segment[start] in "!^"
            if negate:
                start += 1
            end = segment.find("]", start + 1)
            if end == -1:
                out.append(re.escape(ch))
            else:
                members = "".join(c if c == "-" else re.escape(c) for c in segment[start:end])
                out.append("[" + ("^" if negate else "") + members + "]")
                i = end
        else:
            out.append(re.escape(ch))
        i += 1
    return "".join(out)

def _segments_match(path_segs, pattern_segs):
    if not pattern_segs:
        return not path_segs
    head = pattern_segs[0]
    if head == "**":
        if len(pattern_segs) == 1:
            # A trailing `/**` matches everything inside, never the
            # directory itself: gitignore reads `LICENSE/**` as the
            # contents of a LICENSE directory, not a file named LICENSE.
            return bool(path_segs)
        # `**` spans zero or more whole path segments.
        return any(_segments_match(path_segs[k:], pattern_segs[1:]) for k in range(len(path_segs) + 1))
    if not path_segs or not re.fullmatch(_segment_regex(head), path_segs[0]):
        return False
    return _segments_match(path_segs[1:], pattern_segs[1:])

def gitignore_match(path, pattern):
    # Cargo reads package.include/package.exclude as gitignore-style
    # patterns relative to the package root: a leading `/` anchors to the
    # root, `**` spans directories, and `*`/`?` never cross a `/`.
    # fnmatch gets this wrong in both directions — `/LICENSE` never matches
    # a bare `LICENSE`, and its `*` crosses `/`. A trailing `/` marks a
    # directory, which a file path never is. A leading `!` re-includes in
    # gitignore, so it can never drop the file on its own; leave it to the
    # patterns around it rather than guess. Matching is case-sensitive,
    # like git, on every platform. Trailing whitespace is dropped unless a
    # backslash escapes it, as Cargo drops it.
    while pattern[-1:].isspace() and pattern[-2:-1] != "\\":
        pattern = pattern[:-1]
    if pattern.startswith("!") or pattern.endswith("/"):
        return False
    # Any `/` in the pattern anchors it to the package root — including a
    # leading one — so compute the anchor before stripping that marker
    # away; the matcher is only ever called with the root-level `LICENSE`,
    # but nested paths must not silently match an anchored pattern.
    anchored = "/" in pattern
    pattern = pattern.lstrip("/")
    if not pattern:
        return False
    path_segs = path.split("/")
    pattern_segs = pattern.split("/")
    starts = [0] if anchored else range(len(path_segs))
    return any(_segments_match(path_segs[k:], pattern_segs) for k in starts)

# Pin the matcher to the gitignore rules Cargo applies, including the
# anchored form that fnmatch silently failed on (#842).
matcher_cases = [
    ("LICENSE", True),
    ("/LICENSE", True),
    ("**/LICENSE", True),
    ("/*", True),
    ("/**", True),
    ("/src/**", False),
    ("LICENSE/**", False),
    ("*.md", False),
    ("LICENSE*/", False),
    ("li?ense", False),
    # Cargo strips unescaped trailing whitespace and honours backslash escapes,
    # and a `]` right after `[` is a literal in the class. Each verdict below
    # was checked against `cargo package --list`.
    ("LICENSE ", True),
    ("LICENSE\\ ", False),
    ("\\LICENSE", True),
    ("\\#LICENSE", False),
    ("LICEN[]S]E", True),
    ("LICEN[!]S]E", False),
    ("LICEN[!X]E", True),
    ("LICEN[!S]E", False),
    ("LICEN[\\w]E", False),
]
for matcher_pattern, matcher_expected in matcher_cases:
    if gitignore_match("LICENSE", matcher_pattern) is not matcher_expected:
        failures.append(
            f"package-license matcher: {matcher_pattern!r} -> "
            f"{gitignore_match('LICENSE', matcher_pattern)}, expected {matcher_expected}"
        )

# The checker only ever matches the root-level `LICENSE`, but pin the
# anchoring rules for nested paths too, so the next reader cannot reuse
# the matcher on them under wrong assumptions: a pattern holding a `/`
# anchors to the package root, a bare one matches at any depth.
nested_cases = [
    ("sub/LICENSE", "LICENSE", True),
    ("sub/LICENSE", "/LICENSE", False),
    ("sub/LICENSE", "**/LICENSE", True),
    # An escaped trailing space stays part of the name.
    ("NOTE ", "NOTE\\ ", True),
    ("NOTE ", "NOTE ", False),
]
for nested_path, nested_pattern, nested_expected in nested_cases:
    if gitignore_match(nested_path, nested_pattern) is not nested_expected:
        failures.append(
            f"package-license nested matcher: {nested_pattern!r} on {nested_path!r} -> "
            f"{gitignore_match(nested_path, nested_pattern)}, expected {nested_expected}"
        )

def check_copy(label, directory):
    copy = directory / "LICENSE"
    if not copy.is_file():
        failures.append(f"{label}: no LICENSE in {directory.relative_to(root)}/, so the published package carries none")
    elif copy.read_bytes() != license_text:
        failures.append(f"{label}: {copy.relative_to(root)} differs from the root LICENSE")

for crate in crates:
    manifest = Path(crate["manifest_path"])
    check_copy(crate["name"], manifest.parent)
    package = tomllib.loads(manifest.read_text()).get("package", {})
    include = package.get("include")
    if include is not None and not any(gitignore_match("LICENSE", pattern) for pattern in include):
        failures.append(f"{crate['name']}: package.include does not list LICENSE")
    if any(gitignore_match("LICENSE", pattern) for pattern in package.get("exclude", [])):
        failures.append(f"{crate['name']}: package.exclude drops LICENSE")

# npm always packs a top-level LICENSE, whatever `files` says.
npm_dir = root / "packages" / "setup"
manifest = json.loads((npm_dir / "package.json").read_text())
if manifest.get("private"):
    failures.append("packages/setup is marked private; this check expected the published npm package")
check_copy(manifest.get("name", "packages/setup"), npm_dir)

if failures:
    for failure in failures:
        print(f"FAIL: {failure}")
    sys.exit(1)

print(f"package-license: {len(crates)} crates and the npm package each ship the root LICENSE")
PY
