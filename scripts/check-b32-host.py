# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 NC Software Engineering
#
# This file is part of privatale-cli.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.

"""Synthetic two-profile CLI scenario. Report only fixed stage names."""

from contextlib import ExitStack, closing
from functools import partial
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import signal
import sqlite3
import ssl
import subprocess
import sys
import tempfile
import threading
import time


def require(condition):
    if not condition:
        raise ValueError("host check failed")


def stop(child):
    child.terminate()
    try:
        child.wait(timeout=5)
    except subprocess.TimeoutExpired:
        child.kill()
        child.wait()
    for stream in (child.stdin, child.stdout):
        if stream is not None:
            stream.close()


def tls_files(root):
    def openssl(*args):
        subprocess.run(["openssl", *args], cwd=root, check=True, timeout=15,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    for name in ("ca", "other"):
        openssl("req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-days", "1", "-subj", f"/CN=B32 fixture {name}",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-keyout", f"{name}.key", "-out", f"{name}.pem")
    openssl("req", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-subj", "/CN=127.0.0.1", "-keyout", "leaf.key", "-out", "leaf.csr")
    (root / "leaf.ext").write_text("subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "1", "-extfile", "leaf.ext", "-out", "leaf.pem")


class Host(HTTPServer):
    v2 = False

    def handle_error(self, request, client_address):
        self.failed = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def exchange(self):
        host = self.server
        path = self.path.partition("?")[0]
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if not host.v2 and path.startswith(("/sync/v2/", "/blobs/v2/")):
            status, response = 404, b"{}"
        else:
            host.bridge.stdin.write(json.dumps([self.command, self.path, token, list(body)]) + "\n")
            host.bridge.stdin.flush()
            status, payload = json.loads(host.bridge.stdout.readline())
            response = bytes(payload)
        if status == 200 and self.command == "GET" and path.endswith("/pull") and token == host.b_token:
            ids = [item["docId"].replace("-", "") for item in json.loads(response)["items"]]
            host.b_pulls.append((path, ids))
        self.send_response(status)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    do_GET = do_POST = do_PUT = do_DELETE = exchange


def queue(root, profile):
    mailbox = root / profile / "data" / profile / "modules/test-record/mailbox.db"
    with closing(sqlite3.connect(mailbox.as_uri() + "?mode=ro", uri=True)) as db:
        return [doc.hex() for (doc,) in db.execute("SELECT doc FROM outbox")]


def scenario(root, stack, cli, bridge_path, stage):
    stage("isolated TLS host and agents")
    tls_files(root)
    tokens = {p: secrets.token_hex(24) for p in ("a", "b")}
    for p, token in tokens.items():
        (root / f"{p}.token").write_text(token)
    bridge = subprocess.Popen([bridge_path, root / "a.token", root / "b.token"],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True)
    stack.callback(stop, bridge)
    host = stack.enter_context(Host(("127.0.0.1", 0), Handler))
    host.bridge, host.b_token, host.b_pulls, host.failed = bridge, tokens["b"], [], False
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "leaf.pem", root / "leaf.key")
    host.socket = tls.wrap_socket(host.socket, server_side=True)
    thread = threading.Thread(target=host.serve_forever)
    thread.start()
    stack.callback(thread.join)
    stack.callback(host.shutdown)

    for dirname in ("home", "config", "cache", "tmp"):
        (root / dirname).mkdir(mode=0o700)
    # Do not inherit production credentials, proxy settings or the user's XDG paths.
    env = {"PATH": os.defpath, "HOME": str(root / "home"),
           "XDG_CONFIG_HOME": str(root / "config"), "XDG_CACHE_HOME": str(root / "cache"),
           "TMPDIR": str(root / "tmp"), "RUST_MIN_STACK": "262144"}
    commands = {}
    for p in tokens:
        dirs = [root / p / name for name in ("data", "keys", "run")]
        for directory in dirs:
            directory.mkdir(parents=True, mode=0o700)
        commands[p] = [cli, "--profile", p, "--data-dir", dirs[0], "--key-dir", dirs[1],
                       "--runtime-dir", dirs[2]]

    run = partial(subprocess.run, env=env, cwd=root, stdout=subprocess.PIPE,
                  stderr=subprocess.PIPE, timeout=60)

    def pv(profile, *args, stdin=b"", error=None, expect_upgrade_warning=None):
        result = run([*commands[profile], *args], input=stdin)
        if expect_upgrade_warning is not None:
            warning = "обновете всички устройства, които използват test-record".encode()
            require((warning in result.stderr) == expect_upgrade_warning)
        if error is None:
            require(result.returncode == 0)
        else:
            require(result.returncode != 0 and error in result.stderr.splitlines())
        return result.stdout

    # Start the foreground agents ourselves so cleanup can reap exactly those children.
    for p in tokens:
        child = subprocess.Popen([*commands[p], "agent", "run", "--timeout-seconds", "900"],
                                 env=env, cwd=root, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        stack.callback(stop, child)
        deadline = time.monotonic() + 5
        while run([*commands[p], "status"]).returncode:
            require(child.poll() is None and time.monotonic() < deadline)
            time.sleep(0.025)

    def account(p, action, ca="ca.pem"):
        return ("account", action, "--headless", "--password-stdin",
                "--server", f"https://127.0.0.1:{host.server_port}",
                "--ca", root / ca, "--token-file", root / f"{p}.token")

    password = secrets.token_hex(24).encode() + b"\n"
    stage("profile A enrollment and confirmation")
    code = pv("a", *account("a", "create"), stdin=password)
    pv("a", "unlock", "--password-stdin", stdin=password)
    pv("a", "account", "confirm", "--code-stdin", stdin=code)
    stage("CA validation with unrelated root")
    pv("b", *account("b", "join", "other.pem"), "--code-stdin",
       stdin=password + code, error=b"E_SYNC_TLS")
    stage("profile B enrollment with trusted root")
    pv("b", *account("b", "join"), "--code-stdin", stdin=password + code)
    pv("b", "unlock", "--password-stdin", stdin=password)

    def record_id(p, *args, **kwargs):
        result = pv(p, *args, **kwargs).decode().strip()
        require(re.fullmatch(r"[0-9a-f]{32}", result) is not None)
        return result

    def journal(p, ids):
        require(sorted(row["id"] for row in json.loads(pv(p, "list"))) == sorted(ids))

    stage("v1 journal delivery and original module ID queued")
    first = record_id("a", "add", "--date", "2026-11-26", stdin=b"Synthetic first journal\n")
    original = record_id("a", "test-record-add", "2026-11-26", expect_upgrade_warning=True)
    pv("a", "sync", error=b"E_MODULES_UNSUPPORTED", expect_upgrade_warning=True)
    require(queue(root, "a") == [original])
    require(json.loads(pv("b", "sync", expect_upgrade_warning=False))["applied"] == 1)
    require([(path, ids) for path, ids in host.b_pulls if ids] == [("/sync/v1/pull", [first])])
    journal("a", [first])
    journal("b", [first])
    require(pv("a", "show", first) == pv("b", "show", first))

    stage("v2 delivery by original ID and empty queues")
    # The CLI only syncs existing module databases. B's distinct local seed
    # creates that database; it must not be mistaken for A's incoming record.
    seed = record_id("b", "test-record-add", "2026-11-27")
    require(seed != original and queue(root, "b") == [seed])
    host.v2 = True  # Keep the same HTTPS listener and the same MemoryServer state.
    require(json.loads(pv("a", "sync"))["modules"]["test-record"]["pushed"] == 1)
    require(queue(root, "a") == [])
    offset = len(host.b_pulls)
    result = json.loads(pv("b", "sync"))
    pulls = [(path, ids) for path, ids in host.b_pulls[offset:] if ids]
    require(len(pulls) == 1 and re.fullmatch(r"/sync/v2/[0-9a-f-]{36}/pull", pulls[0][0])
            and pulls[0][1] == [original, seed])
    module = result["modules"]["test-record"]
    require(module["received"] == module["applied"] == 2 and module["quarantined"] == 0)
    require(result["main"]["applied"] == 0)
    require(queue(root, "b") == [])
    journal("a", [first])
    journal("b", [first])

    stage("another isolated v1 journal sync with v2 enabled")
    second = record_id("a", "add", "--date", "2026-11-27", stdin=b"Synthetic next journal\n")
    require(json.loads(pv("a", "sync"))["main"]["pushed"] == 1)
    offset = len(host.b_pulls)
    result = json.loads(pv("b", "sync"))
    require(result["main"]["applied"] == 1 and result["modules"]["test-record"]["applied"] == 0)
    require([(path, ids) for path, ids in host.b_pulls[offset:] if ids] == [("/sync/v1/pull", [second])])
    for p in tokens:
        journal(p, [first, second])
    require(pv("a", "show", second) == pv("b", "show", second) and not host.failed)


def main():
    def interrupted(_signum, _frame):
        raise InterruptedError

    for sig in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
        signal.signal(sig, interrupted)
    os.umask(0o077)
    current = "temporary fixture setup"

    def stage(label):
        nonlocal current
        current = label

    try:
        # A short base path avoids Linux Unix socket path-length limits.
        with tempfile.TemporaryDirectory(prefix="pt-b32-", dir="/tmp") as tmp, ExitStack() as stack:
            scenario(Path(tmp), stack, *sys.argv[1:], stage)
            stage("fixture cleanup")
    except Exception as exc:
        # Report the failed fixture line, never exception text or subprocess output.
        trace = exc.__traceback__
        line = trace.tb_lineno
        while trace is not None:
            if trace.tb_frame.f_code.co_filename == __file__ and trace.tb_frame.f_code.co_name != "require":
                line = trace.tb_lineno
            trace = trace.tb_next
        print(f"FAIL: {current} (line {line})", file=sys.stderr)
        return 1
    print("PASS: TLS CA validation; v1 journal and queued original module ID; "
          "unique v2 B pull by original ID and applied summary; empty queues; "
          "journal isolation and second v1 sync")
    return 0


if __name__ == "__main__":
    sys.exit(main())
