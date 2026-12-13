#!/usr/bin/env bash
# Guards sysknife-sshd-option-edit: a drop-in that parses is not an option that
# took effect.
#
# `sshd -t` only proves the file is valid. sshd keeps the first value it reads
# for most keywords, and sshd_config includes sshd_config.d/*.conf in lexical
# order, so an earlier drop-in (Ubuntu's 50-cloud-init.conf sets
# `PasswordAuthentication yes`) wins over the 60-sysknife- file the helper
# writes. The helper must ask sshd for the effective value, and roll back with a
# non-zero exit when that value is not the one requested.
#
# No root and no sshd: DROPIN_DIR, SSHD and SYSTEMCTL point at a scratch tree,
# and the sshd stub answers `-t` with 0 and `-T` the way sshd prints it — the
# first value of each keyword across the drop-ins in sorted order, lowercased.
# The real `sshd -T -f` test needs sshd installed, so it belongs in CI.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SCRIPT="$ROOT/packaging/sysknife-sshd-option-edit"

[ -f "$SCRIPT" ] || { echo "FAIL: $SCRIPT not found"; exit 1; }

python3 - "$SCRIPT" <<'PY'
import contextlib
import importlib.util
import io
import os
import sys
import tempfile
from importlib.machinery import SourceFileLoader

script = sys.argv[1]
loader = SourceFileLoader("sshd_option_edit", script)
spec = importlib.util.spec_from_loader("sshd_option_edit", loader)
mod = importlib.util.module_from_spec(spec)
loader.exec_module(mod)

failures = []

SSHD_STUB = """#!/usr/bin/env python3
import os
import sys

dropins = {dropins!r}
mode = os.environ.get("SSHD_STUB_MODE", "ok")
arg = sys.argv[1] if len(sys.argv) > 1 else ""

if arg == "-t":
    sys.exit(0)
if arg != "-T":
    sys.exit(2)
if mode == "error":
    sys.exit(1)
if mode == "missing":
    print("permitrootlogin without-password")
    sys.exit(0)

seen = {{}}
for name in sorted(os.listdir(dropins)):
    if not name.endswith(".conf"):
        continue
    with open(os.path.join(dropins, name)) as fh:
        for line in fh:
            parts = line.split()
            if len(parts) >= 2 and parts[0].lower() not in seen:
                seen[parts[0].lower()] = parts[1].lower()
for keyword, value in seen.items():
    print(f"{{keyword}} {{value}}")
sys.exit(0)
"""

SYSTEMCTL_STUB = "#!/bin/sh\nexit 0\n"


def make_tree(tmp):
    dropins = os.path.join(tmp, "sshd_config.d")
    os.makedirs(dropins, exist_ok=True)
    sshd = os.path.join(tmp, "sshd")
    with open(sshd, "w") as fh:
        fh.write(SSHD_STUB.format(dropins=dropins))
    os.chmod(sshd, 0o755)
    systemctl = os.path.join(tmp, "systemctl")
    with open(systemctl, "w") as fh:
        fh.write(SYSTEMCTL_STUB)
    os.chmod(systemctl, 0o755)
    return dropins, sshd, systemctl


def run(dropins, sshd, systemctl, option, value):
    mod.DROPIN_DIR = dropins
    mod.SSHD = sshd
    mod.SYSTEMCTL = systemctl
    sys.argv = [script, "--option", option, "--value", value]
    err = io.StringIO()
    try:
        with contextlib.redirect_stderr(err):
            mod.main()
    except SystemExit as exc:
        return (0 if exc.code is None else exc.code), err.getvalue()
    except Exception as exc:  # a traceback is not an exit status; report it as one
        return 99, err.getvalue() + repr(exc)
    return 0, err.getvalue()


def dropin_path(dropins, option):
    return os.path.join(dropins, "60-sysknife-%s.conf" % option.lower())


def case_control(tmp):
    """Good case: nothing earlier sets the option, so the 60- file wins."""
    dropins, sshd, systemctl = make_tree(tmp)
    rc, message = run(dropins, sshd, systemctl, "PasswordAuthentication", "no")
    path = dropin_path(dropins, "PasswordAuthentication")
    if rc != 0:
        failures.append("control: a clean set exited %s (%s)" % (rc, message.strip()))
    if not os.path.exists(path):
        failures.append("control: %s was not left in place" % path)
    elif open(path).read().strip() != "PasswordAuthentication no":
        failures.append("control: %s says %r" % (path, open(path).read().strip()))


def case_override(tmp):
    """An earlier 50- drop-in wins: roll back, fail, and name the winner."""
    dropins, sshd, systemctl = make_tree(tmp)
    winner = os.path.join(dropins, "50-cloud-init.conf")
    with open(winner, "w") as fh:
        fh.write("PasswordAuthentication yes\n")
    rc, message = run(dropins, sshd, systemctl, "PasswordAuthentication", "no")
    if rc == 0:
        failures.append("override: the helper exited 0 while 50-cloud-init.conf won")
    if os.path.exists(dropin_path(dropins, "PasswordAuthentication")):
        failures.append("override: the 60- drop-in was left behind after the rollback")
    if "50-cloud-init.conf" not in message:
        failures.append("override: the message names no winning file: %r" % message.strip())


def case_missing_binary(tmp):
    """No sshd binary: the effective value cannot be read, so fail and roll back."""
    dropins, sshd, systemctl = make_tree(tmp)
    rc, message = run(dropins, os.path.join(tmp, "no-such-sshd"), systemctl,
                      "PasswordAuthentication", "no")
    if rc == 0:
        failures.append("missing binary: the helper exited 0 without sshd")
    if os.path.exists(dropin_path(dropins, "PasswordAuthentication")):
        failures.append("missing binary: the 60- drop-in was left behind")


def case_sshd_T_fails(tmp):
    """`sshd -T` itself fails: an unreadable value must not read as success."""
    dropins, sshd, systemctl = make_tree(tmp)
    os.environ["SSHD_STUB_MODE"] = "error"
    try:
        rc, message = run(dropins, sshd, systemctl, "PasswordAuthentication", "no")
    finally:
        os.environ.pop("SSHD_STUB_MODE", None)
    if rc == 0:
        failures.append("sshd -T error: the helper exited 0")
    if os.path.exists(dropin_path(dropins, "PasswordAuthentication")):
        failures.append("sshd -T error: the 60- drop-in was left behind")


def case_sshd_T_silent(tmp):
    """`sshd -T` prints no line for the option: same failure, same rollback."""
    dropins, sshd, systemctl = make_tree(tmp)
    os.environ["SSHD_STUB_MODE"] = "missing"
    try:
        rc, message = run(dropins, sshd, systemctl, "PasswordAuthentication", "no")
    finally:
        os.environ.pop("SSHD_STUB_MODE", None)
    if rc == 0:
        failures.append("sshd -T silent: the helper exited 0")
    if os.path.exists(dropin_path(dropins, "PasswordAuthentication")):
        failures.append("sshd -T silent: the 60- drop-in was left behind")


for case in (case_control, case_override, case_missing_binary,
             case_sshd_T_fails, case_sshd_T_silent):
    with tempfile.TemporaryDirectory(prefix="sysknife-sshd-option-") as tmp:
        case(tmp)

if failures:
    for failure in failures:
        print("FAIL: " + failure)
    sys.exit(1)

print("ok: sysknife-sshd-option-edit checks the effective sshd value and rolls back")
PY
