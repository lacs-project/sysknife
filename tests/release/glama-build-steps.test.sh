#!/usr/bin/env bash
# Runs scripts/glama-build-steps.json, the text the maintainer pastes into
# Glama's build-spec form, against a local stand-in for GitHub Releases.
#
# The form is browser-only, so the pasted steps must keep working for every later
# release without an edit: they name no version and no checksum, install what the
# newest release publishes, and stop the build when the download does not match
# that release's sha256sums file.
#
# The steps run one `sh -c` at a time, as Docker runs each RUN line, and curl is
# the real one. Its config sends every connection to the local server and trusts
# only that server's certificate, so no request can leave this machine.
set -euo pipefail

repo_root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=github.com \
    -addext subjectAltName=DNS:github.com \
    -keyout "$work/key.pem" -out "$work/cert.pem" 2>/dev/null

python3 - "$repo_root/scripts/glama-build-steps.json" "$work" <<'PYTHON'
import hashlib
import http.server
import json
import os
from pathlib import Path
import re
import ssl
import subprocess
import sys
import threading

steps_file, work = Path(sys.argv[1]), Path(sys.argv[2])
steps_text = steps_file.read_text(encoding="utf-8")
steps = json.loads(steps_text)

RELEASES = "/lacs-project/sysknife/releases"
SUMS = "sha256sums-linux-x86_64.txt"


def fail(message):
    sys.exit(f"FAIL: {message}")


def check(condition, message, log=""):
    if not condition:
        fail(f"{message}\n{log}" if log else message)


check(steps and all(isinstance(step, str) and "\n" not in step for step in steps),
      "the build steps must be a JSON array of one-line commands")
pinned = re.search(r"v?[0-9]+\.[0-9]+\.[0-9]+|[0-9a-f]{64}", steps_text)
check(pinned is None,
      f"the build steps pin {pinned and pinned[0]}, so a release would need the form edited again")
check("/app/sysknife" in steps_text,
      "the form's CMD arguments start /app/sysknife, so the steps must install it there")


def binary(name, version):
    return f'#!/bin/sh\necho "{name} {version}"\n'.encode()


def release(version, *, listed=("sysknife", "sysknife-daemon"), published=None):
    """Assets of one release. `listed` is what the sums file names; `published`
    is what can be downloaded, which defaults to the same files."""
    files = {f"{name}-v{version}-linux-x86_64": binary(name, version) for name in listed}
    sums = "".join(f"{hashlib.sha256(body).hexdigest()}  {asset}\n"
                   for asset, body in files.items())
    assets = dict(files if published is None else published)
    assets[SUMS] = sums.encode()
    return assets


releases = {}
latest = None
publish_after_sums = []  # a tag that becomes latest once a sums file is served


class FakeGitHub(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        global latest
        if self.path.startswith(f"{RELEASES}/latest/download/"):
            asset = self.path.rsplit("/", 1)[1]
            self.send_response(302)
            self.send_header("Location", f"https://github.com{RELEASES}/download/{latest}/{asset}")
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        body = None
        if self.path.startswith(f"{RELEASES}/download/"):
            tag, _, asset = self.path[len(f"{RELEASES}/download/"):].partition("/")
            body = releases.get(tag, {}).get(asset)
        if body is None:
            self.send_error(404)
            return
        if self.path.endswith(f"/{SUMS}") and publish_after_sums:
            latest = publish_after_sums.pop()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), FakeGitHub)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(work / "cert.pem", work / "key.pem")
server.socket = tls.wrap_socket(server.socket, server_side=True)
threading.Thread(target=server.serve_forever, daemon=True).start()

home = work / "home"
home.mkdir()
(home / ".curlrc").write_text(
    f'cacert = "{work / "cert.pem"}"\n'
    f'connect-to = "::127.0.0.1:{server.server_address[1]}"\n'
    'noproxy = "*"\n',
    encoding="utf-8",
)
env = {"PATH": os.environ["PATH"], "HOME": str(home), "CURL_HOME": str(home)}


def build(name):
    """Run the steps in a fresh root; /app and /tmp are moved under it."""
    root = work / name
    (root / "app").mkdir(parents=True)
    (root / "tmp").mkdir()
    log = ""
    for step in steps:
        step = re.sub(r"(?<![\w.])/(app|tmp)/", lambda match: f"{root}/{match[1]}/", step)
        done = subprocess.run(["/bin/sh", "-c", step], env=env, capture_output=True,
                              text=True, timeout=60)
        log += done.stdout + done.stderr
        if done.returncode != 0:
            return False, root / "app" / "sysknife", log
    return True, root / "app" / "sysknife", log


def expect_install(scenario, version):
    ok, installed, log = build(scenario)
    check(ok, f"{scenario}: the build failed", log)
    check(installed.is_file(), f"{scenario}: /app/sysknife was not installed", log)
    check(installed.read_bytes() == binary("sysknife", version),
          f"{scenario}: /app/sysknife is not the {version} CLI binary", log)
    check(os.access(installed, os.X_OK), f"{scenario}: /app/sysknife is not executable", log)
    check(f"sysknife {version}" in log,
          f"{scenario}: the build log does not show the installed version", log)


def expect_refusal(scenario, reason):
    ok, installed, log = build(scenario)
    check(not ok, f"{scenario}: the build succeeded", log)
    check(not installed.exists(), f"{scenario}: an unverified /app/sysknife was left behind", log)
    check(reason in log, f"{scenario}: failed for another reason than {reason!r}", log)


releases["v9.9.9"] = release("9.9.9")
latest = "v9.9.9"
expect_install("current-release", "9.9.9")

releases["v10.0.0"] = release("10.0.0")
latest = "v10.0.0"
expect_install("next-release-without-an-edit", "10.0.0")

# The binary comes from the tag the sums file named, not from "latest" again.
releases["v10.1.0"] = release("10.1.0")
latest = "v10.0.0"
publish_after_sums.append("v10.1.0")
expect_install("release-published-mid-build", "10.0.0")

releases["v10.0.1"] = release("10.0.1", published={
    "sysknife-v10.0.1-linux-x86_64": binary("tampered", "10.0.1")})
latest = "v10.0.1"
expect_refusal("tampered-binary", "FAILED")

releases["v10.0.2"] = release("10.0.2", listed=("sysknife-daemon",))
latest = "v10.0.2"
expect_refusal("no-cli-checksum", "404")

releases["v10.0.3"] = {}
latest = "v10.0.3"
expect_refusal("no-checksum-file", "404")

releases["v10.0.4"] = release("10.0.4", published={})
latest = "v10.0.4"
expect_refusal("binary-not-uploaded", "404")

server.shutdown()
print("Glama build steps: installs the newest release, refuses an unverified one.")
PYTHON
