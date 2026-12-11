#!/usr/bin/env bash
# Guards sysknife-sshd-option-edit's effective-value check.
#
# The helper wrote its drop-in, validated the config with `sshd -t` and
# reported success. sshd keeps the first value it reads, and Ubuntu cloud
# images ship 50-cloud-init.conf, which is read before 60-sysknife-*.conf; the
# operator was told password login was off while `sshd -T` still said yes
# (lacs-project/sysknife#559). The helper now reads the effective value back
# with `sshd -T` and rolls back, non-zero, when it differs.
#
# Scratch-tree test: no root, no sshd, no writes outside a temp directory.
# DROPIN_DIR, SSHD and SYSTEMCTL point at the temp tree and a stub sshd.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="${1:-$ROOT/packaging/sysknife-sshd-option-edit}"

[ -f "$SCRIPT" ] || { echo "FAIL: $SCRIPT not found"; exit 1; }

python3 - "$SCRIPT" <<'PY'
import contextlib
import io
import importlib.util
import os
import sys
import tempfile
from importlib.machinery import SourceFileLoader

script = sys.argv[1]

# A stub sshd: `-t` accepts, `-T` reproduces sshd's first-obtained-value rule
# over the drop-ins in lexical order, with lowercased keywords. The scratch
# directory and the failure mode are baked in, because the helper runs the stub
# with the restore-in-progress environment, not the one the test set.
STUB = r'''#!/usr/bin/env python3
import os
import sys

DROPIN = %(dropin)r
MODE = %(mode)r

args = sys.argv[1:]
if "-t" in args:
    sys.exit(0)
if "-T" not in args:
    sys.exit(2)
if MODE == "fail":
    sys.exit(1)
seen = {}
for name in sorted(os.listdir(DROPIN)):
    if not name.endswith(".conf"):
        continue
    with open(os.path.join(DROPIN, name), encoding="utf-8", errors="replace") as fh:
        for line in fh:
            stripped = line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            parts = stripped.split(None, 1)
            if len(parts) == 2:
                seen.setdefault(parts[0].lower(), parts[1].strip().lower())
if MODE != "missing":
    for key in sorted(seen):
        print(key, seen[key])
'''

_counter = [0]


def load(env_patch):
    """Import the helper with the patched environment (it reads it at import)."""
    saved = dict(os.environ)
    os.environ.update(env_patch)
    try:
        _counter[0] += 1
        name = "sshd_option_edit_%d" % _counter[0]
        loader = SourceFileLoader(name, script)
        spec = importlib.util.spec_from_loader(name, loader)
        mod = importlib.util.module_from_spec(spec)
        loader.exec_module(mod)
        return mod
    finally:
        os.environ.clear()
        os.environ.update(saved)


def run(files, mode="ok", option="PasswordAuthentication", value="no"):
    root = tempfile.mkdtemp(prefix="sshd-option-edit-")
    bindir = os.path.join(root, "bin")
    dropin = os.path.join(root, "sshd_config.d")
    os.makedirs(bindir)
    os.makedirs(dropin)
    stub = os.path.join(bindir, "sshd")
    with open(stub, "w") as fh:
        fh.write(STUB % {"dropin": dropin, "mode": mode})
    os.chmod(stub, 0o755)
    ctl = os.path.join(bindir, "systemctl")
    with open(ctl, "w") as fh:
        fh.write("#!/bin/sh\nexit 0\n")
    os.chmod(ctl, 0o755)
    for name, text in files.items():
        with open(os.path.join(dropin, name), "w") as fh:
            fh.write(text)

    mod = load(
        {
            "DROPIN_DIR": dropin,
            "SSHD": stub,
            "SYSTEMCTL": ctl,
        }
    )
    saved_argv = sys.argv
    sys.argv = ["sshd-option-edit", "--option", option, "--value", value]
    stderr = io.StringIO()
    code = 0
    try:
        with contextlib.redirect_stderr(stderr), contextlib.redirect_stdout(
            io.StringIO()
        ):
            mod.main()
    except SystemExit as exc:
        code = exc.code if isinstance(exc.code, int) else 1
    finally:
        sys.argv = saved_argv

    ours = os.path.join(dropin, "60-sysknife-%s.conf" % option.lower())
    body = ""
    if os.path.exists(ours):
        with open(ours) as fh:
            body = fh.read()
    return code, body, stderr.getvalue(), dropin


failures = []

# 1. Control: nothing else sets the option, so the drop-in takes effect and the
#    helper reports success. A fix that fails every write is not a fix.
code, body, err, _ = run({})
if code != 0:
    failures.append("control run exited %r: %s" % (code, err.strip()))
if body != "PasswordAuthentication no\n":
    failures.append("control run wrote %r" % body)

# 2. The bug: 50-cloud-init.conf is read first and keeps the old value. The
#    helper must notice, roll back and fail.
code, body, err, dropin = run(
    {"50-cloud-init.conf": "PasswordAuthentication yes\n"}
)
if code == 0:
    failures.append("shadowed by 50-cloud-init.conf and still reported success")
if body:
    failures.append("shadowed run left %r in place" % body)
if "50-cloud-init.conf" not in err:
    failures.append("shadowed run did not name the winning file: %r" % err.strip())
leftovers = sorted(os.listdir(dropin))
if leftovers != ["50-cloud-init.conf"]:
    failures.append("shadowed run left %r behind" % leftovers)

# 3. A helper that cannot read the effective value has the same bug one step
#    later, so an unreadable answer must also roll back and fail.
for mode, label in (("fail", "sshd -T failed"), ("missing", "sshd -T omitted the option")):
    code, body, err, _ = run({}, mode=mode)
    if code == 0:
        failures.append("%s and still reported success" % label)
    if body:
        failures.append("%s left %r in place" % (label, body))

if failures:
    for failure in failures:
        print("FAIL: " + failure, file=sys.stderr)
    sys.exit(1)
print("sshd-option-edit: effective-value checks passed")
PY
