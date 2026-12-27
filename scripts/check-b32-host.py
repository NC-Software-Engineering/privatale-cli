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
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import select
import secrets
import shutil
import signal
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import uuid
import zlib
from urllib.parse import parse_qs, urlsplit


FORMAT_PATH = "/sync/v1/account-format"


# Parts of a scenario that could not run here. A run with entries must not
# be counted as a full pass.
UNVERIFIED = []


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

    # All subjects are supplied by the fixture. Minimal container images may
    # ship the openssl executable without its distribution's req defaults.
    (root / "req.cnf").write_text("[req]\ndistinguished_name=dn\n[dn]\n")
    for name in ("ca", "other"):
        openssl("req", "-config", "req.cnf", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256",
                "-nodes", "-days", "1", "-subj", f"/CN=B32 fixture {name}",
                "-addext", "basicConstraints=critical,CA:TRUE",
                "-addext", "keyUsage=critical,keyCertSign,cRLSign",
                "-addext", "subjectKeyIdentifier=hash",
                "-keyout", f"{name}.key", "-out", f"{name}.pem")
    openssl("req", "-config", "req.cnf", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:P-256", "-nodes",
            "-subj", "/CN=127.0.0.1", "-keyout", "leaf.key", "-out", "leaf.csr")
    (root / "leaf.ext").write_text(
        "subjectAltName=IP:127.0.0.1\nextendedKeyUsage=serverAuth\n"
        "authorityKeyIdentifier=keyid:always\n")
    openssl("x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key",
            "-CAcreateserial", "-days", "1", "-extfile", "leaf.ext", "-out", "leaf.pem")
    # Exercise strict chain validation even on older Python versions.
    openssl("verify", "-x509_strict", "-purpose", "sslserver", "-verify_ip", "127.0.0.1",
            "-CAfile", "ca.pem", "leaf.pem")


class Host(HTTPServer):
    v2 = False
    finance = False
    refuse_media_confirmation = False

    def handle_error(self, request, client_address):
        self.failed = True


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def exchange(self):
        host = self.server
        path = self.path.partition("?")[0]
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")
        if getattr(host, "hold_round", None) is not None:
            arrived, resume = host.hold_round
            host.hold_round = None
            arrived.set()
            require(resume.wait(8))
        host.paths.append(path)
        host.methods.append(self.command)
        body = self.rfile.read(int(self.headers.get("Content-Length", "0")))
        if self.command == "GET" and path == FORMAT_PATH and getattr(host, "format_status", None):
            status, response = host.format_status, b'{}'
        elif self.command == "GET" and path == FORMAT_PATH and hasattr(host, "format_override"):
            status, response = 200, json.dumps(host.format_override).encode()
        elif path == "/sync/v1/pull" and getattr(host,"pull_error",0):
            status, response = host.pull_error, b'{"error":"invalid_request"}'
        elif host.refuse_media_confirmation and path.startswith("/blobs/v2/") and path.endswith("/commit"):
            status, response = 503, b'{"error":"contention"}'
        elif host.fail_blob_read and self.command == "GET" and path.startswith("/blobs/v2/"):
            status, response = 503, b"{}"
        elif host.fail_stream_list and path == "/sync/v2/streams":
            status, response = 503, b"{}"
        elif not host.v2 and path.startswith(("/sync/v2/", "/blobs/v2/")):
            status, response = 404, b"{}"
        else:
            host.bridge.stdin.write(json.dumps([self.command, self.path, token, list(body)]) + "\n")
            host.bridge.stdin.flush()
            status, payload = json.loads(host.bridge.stdout.readline())
            response = bytes(payload)
            if path == "/keys/v1/envelopes" and self.command == "PUT" and hasattr(host,"rotation_recipients"):
                host.rotation_recipients.extend(e["recipientId"] for e in json.loads(body)["envelopes"]
                                                if e["keyVersion"] == 2 and e["recipientType"] == "device")
            if self.command == "POST" and path == FORMAT_PATH and status == 200:
                host.published_format = json.loads(body)["record"]["ciphertext"]
            if (host.crash_before_pull_reply is not None and token == host.b_token
                    and path.startswith("/sync/v2/") and path.endswith("/pull")
                    and status == 200 and json.loads(response)["items"]):
                host.crash_before_pull_reply.kill()
                host.crash_before_pull_reply = None
                return
            if host.finance and status == 200 and path.startswith("/sync/v2/") and path.endswith("/push"):
                items = json.loads(body)["items"]
                host.max_wire = max(host.max_wire, *(len(json.dumps(it, separators=(",", ":")).encode()) for it in items))
                host.fin_results.extend(json.loads(response)["results"])
                if host.crash_after_push is not None:
                    host.crash_after_push.kill()
                    host.crash_after_push = None
                    return
            if self.command == "POST" and path == "/sync/v1/snapshot" and status == 200 and host.watch_initial:
                reply = json.loads(response)
                host.initial_replies.append((reply["itemId"], reply["seq"], reply["status"]))
                if host.lose_initial_reply:
                    host.lose_initial_reply = False
                    status, response = 503, b'{"error":"contention"}'
            if host.lose_confirm and self.command == "PUT" and path == "/keys/v1/envelopes" and status == 204:
                host.lose_confirm = False
                status, response = 503, b'{"error":"contention"}'
        if status == 200 and self.command == "GET" and path.endswith("/pull") and token == host.b_token:
            ids = [item["docId"].replace("-", "") for item in json.loads(response)["items"]]
            host.b_pulls.append((path, ids))
        if token != host.b_token and path.startswith("/sync/v2/"):
            if status == 410 and path.endswith("/pull"):
                since = int(parse_qs(urlsplit(self.path).query)["since"][0])
                error = json.loads(response)
                host.expired.append((path, since, error["error"], error["minSeq"]))
            elif status == 200 and path.endswith("/checkpoint"):
                page = json.loads(response)
                ids = [item["docId"].replace("-", "") for item in page["snapshots"]]
                host.checkpoints.append((path, page["covers"], ids))
        if host.watch_initial:
            # Exclude tokens, query strings, identifiers and request/response bodies.
            operation = path.rsplit("/", 1)[-1]
            if operation not in {"snapshot", "pull", "push", "ack", "streams", "devices",
                                 "account-format", "envelopes", "commit", "checkpoint"}:
                operation = "other"
            print(f"B32 initial sync: {self.command} {operation} {status}", flush=True)
        if hasattr(host, "observe"):
            host.observe(self.path.encode(), body, response)
        self.send_response(status)
        self.send_header("Content-Length", str(len(response)))
        self.end_headers()
        self.wfile.write(response)

    do_GET = do_POST = do_PUT = do_DELETE = exchange


class PersistentHandler(Handler):
    protocol_version = "HTTP/1.1"


def queue(root, profile):
    mailbox = root / profile / "data" / profile / "modules/test-record/mailbox.db"
    with closing(sqlite3.connect(mailbox.as_uri() + "?mode=ro", uri=True)) as db:
        return [doc.hex() for (doc,) in db.execute("SELECT doc FROM outbox")]


def pending_state(root, profile):
    mailbox = root / profile / "data" / profile / "modules/test-record/mailbox.db"
    with closing(sqlite3.connect(mailbox.as_uri() + "?mode=ro", uri=True)) as db:
        return (db.execute("SELECT item, doc, ciphertext FROM outbox ORDER BY item").fetchall(),
                db.execute("SELECT floor FROM transport WHERE id=1").fetchone())


OUTPUT = Path(__file__).resolve().parents[1] / "crates/privatale-cli/tests/output"
# Values that differ between runs, replaced as in crates/privatale-cli/tests/cli.rs.
TIMES = ("createdAt", "lastBackupAt", "purgeEligibleAt", "expires", "time", "lastSeenAt",
         "durationMs")
HEX_TOKEN = re.compile(r"(?<![0-9A-Za-z])[0-9a-f]+(?:-[0-9a-f]+)*(?![0-9A-Za-z])")


class Transcript:
    """The account and sync counterpart of the offline transcript in cli.rs."""

    def __init__(self, replacements):
        self.parts = []
        self.names = {}
        self.replacements = replacements

    def name(self, kind, raw):
        if raw not in self.names:
            n = sum(name.startswith(f"<{kind} ") for name in self.names.values()) + 1
            self.names[raw] = f"<{kind} {n}>"
        return self.names[raw]

    def token(self, match):
        groups = [len(group) for group in match.group().split("-")]
        kind = ("id" if groups == [32] else "sha" if groups == [64] else
                "device" if groups == [8, 4, 4, 4, 12] else
                "code" if groups == [4] * 16 else None)
        return self.name(kind, match.group()) if kind else match.group()

    def normalize(self, text):
        for raw, name in self.replacements:
            text = text.replace(raw, name)
        text = text.replace(time.strftime("%Y-%m-%d", time.gmtime()), "<today>")
        for key in TIMES:
            # Plain and JSON-escaped keys; names, objects and null stay.
            text = re.sub(r'(\\?"' + key + r'\\?":)([^,}\]\n\\<"{\[][^,}\]\n\\]*)',
                          lambda m: m.group(1) + ("null" if m.group(2) == "null" else "<time>"), text)
        return HEX_TOKEN.sub(self.token, text)

    def block(self, label, data):
        if not data:
            return
        text = self.normalize(data.decode())
        self.parts.append(f"{label}:\n")
        self.parts.extend(("|" if line == "\n" else "| ") + line
                          for line in text.splitlines(keepends=True))
        if not text.endswith("\n"):
            self.parts.append("\n(no newline at end)\n")

    def compare(self, file):
        text = "".join(self.parts)
        target = os.environ.get("PRIVATALE_WRITE_OUTPUT")
        if target:
            (Path(target) / file).write_text(text)
            return
        expected = (OUTPUT / file).read_text()
        if expected != text:
            line = next((i for i, (a, b) in enumerate(zip(expected.splitlines(), text.splitlines()))
                         if a != b), min(len(expected.splitlines()), len(text.splitlines())))
            # Contents stay out of the log, like every other failure here.
            print(f"{file} differs at line {line + 1}. If the change is intended, run with "
                  f"PRIVATALE_WRITE_OUTPUT=<directory>, review the new file and replace "
                  f"crates/privatale-cli/tests/output/{file}.", file=sys.stderr)
            require(False)


def output_scenario(root, commands, env, run, account, password, server, offline):
    """Records account and sync commands against the in-memory server."""
    t = Transcript([(password.decode().strip(), "<password>"), (server, "<server>"),
                    (str(root), "<root>")])
    t.parts.append("Each command also gets --data-dir, --key-dir and --runtime-dir of its profile.\n\n")

    def step(profile, *args, stdin=b"", error=None, extra_env=None, rows=False):
        result = run([*commands[profile], *args], input=stdin,
                     env=dict(env, **(extra_env or {})))
        last = result.stderr.splitlines()[-1:]
        if (result.returncode == 0) != (error is None) or (error and last != [error.encode()]):
            # Only fixed error codes may leave the synthetic profile.
            codes = re.findall(rb"^E_[A-Z0-9_]+$", result.stderr, re.M)
            print(f"CLI failure at line {sys._getframe(1).f_lineno}: exit={result.returncode} "
                  f"expected={error or 'success'} codes=" + ",".join(c.decode() for c in codes),
                  file=sys.stderr)
            require(False)
        out = result.stdout
        line = "$ privatale --profile " + profile + " " + " ".join(str(a) for a in args)
        if extra_env:
            line += "  (" + ", ".join(f"{k}={v}" for k, v in extra_env.items()) + ")"
        t.parts.append(t.normalize(line) + "\n")
        t.block("stdin", stdin)
        if rows and out:
            # The server lists devices by their random IDs. Order them by the
            # profile that owns them; at most one device has no known profile.
            value = json.loads(out)
            items = value["result"] if isinstance(value, dict) else value
            compact = json.dumps(value, separators=(",", ":"), ensure_ascii=False)
            require(compact.encode() + b"\n" == out)
            owners = {}
            for owner in ("a", "b", "c"):
                config = root / owner / "data" / owner / "profile.json"
                device = json.loads(config.read_bytes()).get("device") if config.exists() else None
                if device:
                    owners[str(uuid.UUID(bytes=bytes(device)))] = owner
            require(sum(row["id"] not in owners for row in items) <= 1)
            items.sort(key=lambda row: owners.get(row["id"], "z"))
            out = json.dumps(value, separators=(",", ":"), ensure_ascii=False).encode() + b"\n"
            t.parts.append("(rows reordered by the recorder: devices of profiles a, b and c)\n")
        t.block("stdout", out)
        t.block("stderr", result.stderr)
        t.parts.append(f"exit {result.returncode}\n\n")
        return result.stdout.decode().strip()

    def both(profile, *args, **kwargs):
        step(profile, *args, **kwargs)
        return step(profile, "--json", *args, **kwargs)

    def section(title):
        t.parts.append(f"## {title}\n\n")

    section("Account")
    code = step("a", *account("a", "create"), stdin=password).encode() + b"\n"
    both("a", "status")
    step("a", "unlock", "--password-stdin", stdin=password)
    step("a", "account", "confirm", "--code-stdin", stdin=b"0000\n", error="E_RECOVERY_CODE")
    step("a", "account", "confirm", "--code-stdin", stdin=code)
    step("a", "--json", "status")
    step("b", "--json", *account("b", "join", "other.pem"), "--code-stdin",
         stdin=password + code, error="E_SYNC_TLS")
    step("b", "--json", *account("b", "join"), "--code-stdin", stdin=password + code)
    step("b", "unlock", "--password-stdin", stdin=password)
    step("b", "--json", "status")

    section("Devices")
    step("a", "devices", rows=True)
    devices = json.loads(step("a", "--json", "devices", rows=True))
    devices = devices["result"] if isinstance(devices, dict) else devices
    other, = [row["id"] for row in devices if not row["this"]]

    section("Sync")
    both("a", "sync-waiting")
    first = step("a", "add", "--date", "2026-02-01", stdin=b"First synced entry\n")
    both("a", "sync-waiting")
    step("a", "sync")
    step("b", "--json", "sync")
    step("b", "show", first)
    step("b", "sync")
    both("a", "journal-disable")
    both("a", "journal-enable")
    step("a", "lock")
    step("a", "sync", "--scheduled")
    step("a", "sync", error="E_LOCKED")
    step("a", "unlock", "--password-stdin", stdin=password)

    section("Purge against a concurrent edit")
    purged = step("a", "add", "--date", "2026-02-02", stdin=b"Purge candidate\n")
    step("a", "sync")
    step("b", "sync")
    editor = root / "output-edit.sh"
    editor.write_text('printf "B: offline edit\\n" >>"$1"\n')
    step("b", "edit", purged, extra_env={"VISUAL": f"sh {editor}"})
    step("a", "rm", purged)
    step("a", "purge", purged, "--yes")
    step("a", "sync")
    step("b", "sync")
    both("b", "notices")
    step("b", "--json", "list", "--since", "2026-02-01")
    both("b", "sync-reviews")
    step("a", "sync")

    section("Forget with an account")
    forgotten = step("a", "add", "--date", "2026-02-03", stdin=b"Forget candidate\n")
    step("a", "sync")
    step("b", "sync")
    step("a", "forget", forgotten)
    step("a", "--json", "sync-waiting")
    step("a", "--json", "sync")
    step("b", "sync")

    section("Link an offline profile to the account")
    recovery = offline("c")
    step("c", "unlock", "--password-stdin", stdin=password)
    step("c", "profile", "confirm", "--code-stdin", stdin=recovery)
    step("c", "add", "--date", "2026-02-04", stdin=b"Offline entry before the link\n")
    link = [arg for arg in account("c", "link") if arg != "--headless"]
    step("c", *link, "--existing", "--code-stdin", stdin=password + b"0000\n",
         error="E_RECOVERY_CODE")
    step("c", *link, "--existing", "--code-stdin", stdin=password + code)
    step("c", "account", "link-confirm", "--password-stdin", "--code-stdin",
         stdin=password + code)
    step("c", "unlock", "--password-stdin", stdin=password)
    step("c", "--json", "status")
    step("c", "journal-enable")
    step("c", "sync")
    step("a", "sync")
    step("a", "--json", "list", "--since", "2026-02-04")
    step("a", "devices", rows=True)
    # Reproduce a legacy profile which never saved a device binding.
    # Current servers supply one during sync. Keep the sealed file intact.
    binding = root / "a" / "data" / "a" / "device-binding.pte"
    saved = binding.with_suffix(".held")
    binding.rename(saved)
    try:
        step("a", "account", "takeover", "--token-file", root / "a.token",
             error="E_BINDING_REQUIRED")
    finally:
        saved.rename(binding)

    section("Key rotation and revocation")
    step("a", "rotate-key")
    step("a", "--json", "rotate-key")
    step("a", "revoke", other, error="E_CONFIRM_REQUIRED")
    step("a", "revoke", other, "--yes")
    step("a", "--json", "devices", rows=True)
    step("b", "sync", error="E_SYNC_DEVICE")
    t.compare("account.txt")


def mcp_scenario(stack, root, base, env, pv, stage):
    def cli(*args, **kwargs):
        return pv("a", *args, **kwargs)

    def serve(grant):
        child = subprocess.Popen([*base, "mcp", "serve", "--grant", grant], cwd=root,
                                 env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                 stderr=subprocess.PIPE, text=True, bufsize=1)
        stack.callback(stop, child)
        seq = 0

        def rpc(method, params=None, error=None):
            nonlocal seq
            seq += 1
            child.stdin.write(json.dumps({"jsonrpc": "2.0", "id": seq, "method": method,
                                          "params": params or {}}) + "\n")
            child.stdin.flush()
            require(select.select([child.stdout], [], [], 10)[0])
            reply = json.loads(child.stdout.readline())
            require(reply["id"] == seq and reply["jsonrpc"] == "2.0")
            if error is not None:
                if "result" in reply:
                    require(reply["result"].get("isError") is True
                            and reply["result"]["content"][0]["text"] == error)
                else:
                    require(reply["error"]["message"] == error)
                return None
            return reply["result"]

        rpc("initialize", {"protocolVersion": "2025-03-26", "capabilities": {},
                           "clientInfo": {"name": "synthetic", "version": "1"}})
        def call(name, args, error=None):
            reply = rpc("tools/call", {"name": name, "arguments": args}, error)
            return reply["content"][0]["text"] if reply else None
        return child, rpc, call

    tag = json.loads(cli("tags", "create", "--json", stdin=b"synthetic"))["id"]
    marker = secrets.token_hex(18)
    body = ("# Grant example\n\nBlue kite " + marker).encode()
    doc = cli("add", "--tag", "synthetic", "--date", "2026-01-03", stdin=body).decode().strip()
    outside = cli("add", "--date", "2026-01-03", stdin=b"Blue kite").decode().strip()
    cli("add", "--tag", "synthetic", "--date", "2026-02-01", stdin=b"Blue kite")
    trashed = cli("add", "--tag", "synthetic", "--date", "2026-01-03", stdin=b"Blue kite").decode().strip()
    cli("rm", trashed)
    required = ["--module", "journal", "--tag", tag, "--since", "2026-01-01",
                "--until", "2026-01-31", "--expires", "1h"]
    for key in ["--module", "--expires", "--tools"]:
        options = [*required, "--tools", "read"]
        i = options.index(key)
        del options[i:i + 2]
        cli("mcp", "grant", *options, "--yes", error=b"E_USAGE")
    grant = cli("mcp", "grant", *required, "--tools", "find,read,propose_entry,propose_edit", "--yes").decode().strip()
    child, rpc, call = serve(grant)
    tools = rpc("tools/list")["tools"]
    require({t["name"] for t in tools} == {"find", "read", "propose_entry", "propose_edit"})
    # Production agents and clients set PR_SET_DUMPABLE=0. On a regular host,
    # reading another process's descriptor symlinks requires a privileged
    # observer even when both processes belong to this test user.
    if os.geteuid() == 0 or os.environ.get("PRIVATALE_TEST_MCP_PROC") == "1":
        stage("MCP process descriptors, network sockets and foreign UID")
        prefix = [] if os.geteuid() == 0 else ["sudo", "-n", "--"]
        def observe(*args):
            return subprocess.check_output([*prefix, *args], text=True, timeout=5)
        proc = Path("/proc") / str(child.pid)
        fds = observe("ls", "-1", str(proc / "fd")).split()
        targets = {observe("readlink", str(proc / "fd" / fd)).strip() for fd in fds}
        network = set()
        for table in ("tcp", "tcp6", "udp", "udp6"):
            for row in observe("cat", str(proc / "net" / table)).splitlines()[1:]:
                network.add("socket:[" + row.split()[9] + "]")
        require(not targets & network and not any("state.db" in f or "mailbox.db" in f for f in targets))
        require(all(not f.startswith("socket:[") for f in targets))
        probe = ("import errno,socket,sys\ns=socket.socket(socket.AF_UNIX)\n"
                 "try: s.connect(sys.argv[1])\n"
                 "except OSError as e: sys.exit(0 if e.errno==errno.EACCES else 1)\n"
                 "sys.exit(1)")
        socket_path = Path(base[base.index("--runtime-dir") + 1]) / "a.sock"
        require(socket_path.is_socket())
        if os.geteuid() == 0:
            status = subprocess.run(["/usr/bin/python3", "-I", "-c", probe, str(socket_path)],
                                    user=65534, group=65534, extra_groups=[], timeout=5)
        else:
            status = subprocess.run(["sudo", "-n", "-u", "nobody", "--", "/usr/bin/python3",
                                     "-I", "-c", probe, str(socket_path)], timeout=5)
        require(status.returncode == 0)
        print("PASS: MCP descriptor and foreign-UID inspection")
    else:
        UNVERIFIED.append("privileged /proc descriptor and foreign-UID inspection")
        print("UNVERIFIED: " + UNVERIFIED[-1] + " (run as root or set PRIVATALE_TEST_MCP_PROC=1)")
    reason = {"reason": "synthetic check"}
    found = json.loads(call("find", {**reason, "query": '"Blue kite" tag:synthetic'}))
    require(len(found) == 1 and found[0]["date"] == "2026-01-03"
            and found[0]["tags"] == ["synthetic"] and doc not in json.dumps(found))
    n = found[0]["number"]
    require(call("read", {**reason, "target": n}) == body.decode())
    require(call("read", {**reason, "target": "journal/" + doc, "mode": "outline"}).startswith("# Grant example"))
    call("read", {"target": n}, "E_REASON")
    call("read", {**reason, "target": "journal/" + outside}, "E_GRANT")
    _, _, second = serve(grant)
    second("read", {**reason, "target": n}, "E_GRANT")
    require(cli("show", doc, "--grant", grant, stdin=b"cli reason") == body)
    cli("show", outside, "--grant", grant, stdin=b"cli reason", error=b"E_GRANT")
    cli("show", doc, "--grant", grant, error=b"E_REASON")
    require(len(json.loads(cli("list", "--grant", grant, stdin=b"list reason"))) == 1)
    rd, wr = os.pipe()
    try:
        os.write(wr, b"separate reason"); os.close(wr); wr = -1
        rows = json.loads(cli("search", "--grant", grant, "--reason-fd", str(rd),
                              stdin=b'"Blue kite"', pass_fds=(rd,)))
        require(len(rows) == 1)
    finally:
        os.close(rd)
        if wr >= 0:
            os.close(wr)

    # Keep a real scoped reader waiting on stdin while inspecting its public
    # arguments. Write the reason only after the process has started.
    private_reason = secrets.token_hex(18)
    waiting = subprocess.Popen([*base, "show", doc, "--grant", grant], cwd=root,
                               env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
    stack.callback(stop, waiting)
    cmdline = Path(f"/proc/{waiting.pid}/cmdline").read_bytes()
    require(grant.encode() in cmdline and private_reason.encode() not in cmdline)
    shown, _ = waiting.communicate(private_reason.encode(), timeout=10)
    require(waiting.returncode == 0 and shown == body)

    stage("atomic proposal acceptance, stale revision, denied and audited tools")
    readonly = cli("mcp", "grant", "--module", "journal", "--tools", "read", "--expires", "1d", "--yes").decode().strip()
    _, ro, no_write = serve(readonly)
    require([t["name"] for t in ro("tools/list")["tools"]] == ["read"])
    no_write("propose_edit", {**reason, "target": "journal/" + doc, "find": "kite", "replace": "sail"}, "E_GRANT")
    call("propose_edit", {**reason, "target": n, "find": "absent", "replace": "sail"}, "E_FIND_MATCH")
    patch = {**reason, "target": n, "find": "kite", "replace": "sail"}
    proposal = json.loads(call("propose_edit", patch))["proposal"]
    stale = json.loads(call("propose_edit", patch))["proposal"]
    require(cli("show", doc) == body)
    cli("mcp", "accept", str(proposal), "--yes")
    require(cli("show", doc) == body.replace(b"kite", b"sail"))
    cli("mcp", "accept", str(stale), "--yes", error=b"E_STALE_REVISION")
    cli("mcp", "reject", str(stale))
    new = json.loads(call("propose_entry", {**reason, "markdown": "New page", "date": "2026-01-04"}))["proposal"]
    require(json.loads(call("find", {**reason, "query": "New"})) == [])
    cli("mcp", "accept", str(new), "--yes")
    require(len(json.loads(call("find", {**reason, "query": "New"}))) == 1)
    cli("mcp", "revoke", readonly)
    no_write("read", {**reason, "target": "journal/" + doc}, "E_GRANT")
    log = cli("mcp", "log", "--grant", grant)
    require(marker.encode() not in log and b"E_REASON" in log and b"E_GRANT" in log)
    state = root / "a/data/a/store/state.db"
    require(marker.encode() not in state.read_bytes())
    revision = json.loads(cli("show", doc, "--json", "--fields", "revision"))["revision"]
    replacement = ("edit", doc, "--find", "--replace", "--if-revision", str(revision))
    cli(*replacement, stdin=json.dumps({"find": "absent", "replace": "x"}).encode(), error=b"E_FIND_MATCH")
    cli(*replacement, stdin=json.dumps({"find": "sail", "replace": "glider"}).encode())
    require(cli("show", doc) == body.replace(b"kite", b"glider"))
    cli(*replacement, stdin=b'{"find":"glider","replace":"kite"}', error=b"E_STALE_REVISION")
    expiring = cli("mcp", "grant", "--module", "journal", "--tools", "read",
                   "--expires", "1s", "--yes").decode().strip()
    deadline = time.monotonic() + 1.1
    while time.monotonic() < deadline:
        time.sleep(0.05)
    cli("show", doc, "--grant", expiring, stdin=b"time check", error=b"E_GRANT")
    stage("locking invalidates stdio session")
    cli("lock")
    call("read", {**reason, "target": n}, "E_LOCKED")
    require(child.wait(timeout=5) == 0)


def scenario(root, runtime_root, stack, cli, bridge_path, stage, legacy=None):
    mcp = legacy == "--mcp"
    journal_export = legacy == "--journal-export"
    markdown_links = legacy == "--markdown-links"
    tree = legacy == "--tree"
    tree_link = legacy == "--tree-link"
    tags = legacy == "--tags"
    sensitive = legacy == "--sensitive-fields"
    legacy_recovery = legacy == "--legacy-recovery"
    self_revoke = legacy == "--self-revoke" or legacy_recovery
    format_gate = legacy == "--format-gate"
    backup = legacy == "--backup"
    selection = legacy == "--selection"
    stale_module = legacy == "--stale-module"
    three = legacy == "--three-modules"
    throttle = legacy == "--throttle"
    timer = legacy == "--schedule"
    doctor = legacy == "--doctor"
    memlock = legacy == "--memlock"
    search = legacy == "--search"
    integration = legacy == "--integration"
    standalone = legacy == "--privatecon"
    relations = legacy == "--contact-links" or standalone
    contacts = legacy == "--contacts" or relations
    finance = legacy in ("--finance", "--finance-bench")
    bench = legacy == "--finance-bench"
    calendar = legacy == "--calendar"
    link_modules = legacy == "--link-modules"
    link = legacy == "--link" or link_modules or tree_link
    replay = legacy == "--confirm-retry"
    outputs = legacy == "--outputs"
    web_peer = legacy == "--web-peer"
    if web_peer or outputs or mcp or sensitive or self_revoke or journal_export or markdown_links or tree or tags or format_gate or backup or selection or stale_module or three or replay or link or calendar or finance or contacts or integration or search or memlock or doctor or timer or throttle:
        legacy = None
    stage("isolated TLS host and agents")
    tls_files(root)
    tokens = {p: secrets.token_hex(24) for p in ("a", "b")}
    if format_gate or outputs or web_peer:
        tokens["c"] = secrets.token_hex(24)
    if integration or backup or tags:
        tokens["work"] = secrets.token_hex(24)
    for p, token in tokens.items():
        (root / f"{p}.token").write_text(token)
    quota_file = root / "test-quota"
    bridge_env = {}
    if legacy:
        quota_file.write_text(str(64 * 1024 * 1024))
        bridge_env["B32_TEST_QUOTA_FILE"] = str(quota_file)
    bridge = subprocess.Popen([bridge_path, root / "a.token", root / "b.token",
                               *([root / "c.token"] if format_gate or outputs or web_peer else []),
                               *(["--other-owner",root/"work.token"] if integration or backup or tags else [])],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, text=True, env=bridge_env)
    stack.callback(stop, bridge)
    host = stack.enter_context(Host(("127.0.0.1", 0), PersistentHandler if finance or contacts or integration or memlock or timer or throttle or link_modules else Handler))
    host.bridge, host.b_token, host.b_pulls, host.failed = bridge, tokens["b"], [], False
    host.expired, host.checkpoints = [], []
    host.paths = []
    host.methods = []
    host.crash_before_pull_reply = None
    host.finance = finance
    host.fin_results = []
    host.max_wire = 0
    host.crash_after_push = None
    host.watch_initial = False
    host.initial_replies = []
    host.lose_initial_reply = False
    host.lose_confirm = replay
    host.fail_blob_read = False
    host.fail_stream_list = False
    tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    tls.load_cert_chain(root / "leaf.pem", root / "leaf.key")
    host.socket = tls.wrap_socket(host.socket, server_side=True)
    def serve():
        thread = threading.Thread(target=host.serve_forever)
        thread.start()
        stack.callback(thread.join)
        stack.callback(host.shutdown)
        return thread

    if not link:
        thread = serve()

    for dirname in ("home", "config", "cache", "tmp"):
        (root / dirname).mkdir(mode=0o700)
    # Do not inherit production credentials, proxy settings or the user's XDG paths.
    env = {"PATH": os.defpath, "HOME": str(root / "home"),
           "XDG_CONFIG_HOME": str(root / "config"), "XDG_CACHE_HOME": str(root / "cache"),
           "TMPDIR": str(root / "tmp"), "RUST_MIN_STACK": "262144"}
    commands = {}
    for p in [*tokens, *(["local"] if tags else [])]:
        dirs = [root / p / "data", root / p / "keys", runtime_root / p]
        for directory in dirs:
            directory.mkdir(parents=True, mode=0o700)
        commands[p] = [legacy if legacy and p == "b" else cli, "--profile", p, "--data-dir", dirs[0], "--key-dir", dirs[1],
                       "--runtime-dir", dirs[2]]

    run = partial(subprocess.run, env=env, cwd=root, stdout=subprocess.PIPE,
                  stderr=subprocess.PIPE, timeout=60)

    def pv(profile, *args, stdin=b"", error=None, expect_upgrade_warning=None, pass_fds=()):
        result = run([*commands[profile], *args], input=stdin, pass_fds=pass_fds, timeout=600 if bench else 60)
        succeeded = result.returncode == 0
        if (error is None and not succeeded) or (error is not None and
                (succeeded or error not in result.stderr.splitlines())):
            # The caller line identifies even commands nested in fixture helpers.
            # Only fixed error codes may leave the synthetic profile.
            codes = re.findall(rb"^E_[A-Z0-9_]+$", result.stderr, re.M)
            caller = sys._getframe(1).f_lineno
            print(f"CLI failure at line {caller}: exit={result.returncode} " +
                  "expected=" + (error.decode() if error else "success") +
                  " codes=" + ",".join(code.decode() for code in codes), file=sys.stderr)
        if expect_upgrade_warning is not None:
            label = args[args.index("--module") + 1] if "--module" in args else "test-record"
            warning = f"update all devices that use {label}.".encode()
            require((warning in result.stderr) == expect_upgrade_warning)
        if error is None:
            if (tags or tree or tree_link) and result.returncode:
                codes = re.findall(rb"^E_[A-Z_]+$", result.stderr, re.M)
                stage(f"CLI {profile} {next(arg for arg in args if arg != '--json')} " +
                      ",".join(code.decode() for code in codes))
            if backup and result.returncode:
                codes = re.findall(rb"^E_[A-Z_]+$", result.stderr, re.M)
                stage(f"backup {profile} at scenario line {sys._getframe(1).f_lineno} " + ",".join(code.decode() for code in codes))
            if finance and result.returncode:
                codes = re.findall(rb"^E_[A-Z_]+$", result.stderr, re.M)
                operation = next((arg for arg in args if arg in ("sync","get","add","balance","enable","disable","modules-release","show","account","transfer","resolve","correct")), "cli")
                stage(f"financial {profile} {operation} " + ",".join(code.decode() for code in codes))
            require(result.returncode == 0)
        else:
            require(result.returncode != 0 and error in result.stderr.splitlines())
            if error == b"E_FORMAT_OUTDATED":
                require(b"update" in result.stderr.lower())
        return result.stdout

    # Start the foreground agents ourselves so cleanup can reap exactly those children.
    def start_agent(p, timeout=900):
        # An unnamed file cannot block the agent the way an unread pipe could.
        errors = stack.enter_context(tempfile.TemporaryFile())
        child = subprocess.Popen([*commands[p], "agent", "run", "--timeout-seconds", str(timeout)],
                                 env=env, cwd=root, stdin=subprocess.DEVNULL,
                                 stdout=subprocess.DEVNULL, stderr=errors)
        stack.callback(stop, child)
        deadline = time.monotonic() + 5
        # A status invocation also prepares the profile directories. Wait for
        # the foreground agent to finish creating them before polling its IPC.
        runtime = Path(commands[p][commands[p].index("--runtime-dir") + 1])
        endpoint = runtime / f"{p}.sock"
        while not endpoint.exists() or run([*commands[p], "status"]).returncode:
            exited = child.poll()
            if exited is not None or time.monotonic() >= deadline:
                errors.seek(0)
                # Only fixed error codes may leave the synthetic profile.
                codes = re.findall(rb"^E_[A-Z0-9_]+$", errors.read(), re.M)
                print(f"Agent did not start: exit={exited} codes=" +
                      ",".join(code.decode() for code in codes), file=sys.stderr)
                require(False)
            time.sleep(0.025)

        return child

    agents = {p: start_agent(p) for p in commands}

    def account(p, action, ca="ca.pem"):
        return ("account", action, "--headless", "--password-stdin",
                "--server", f"https://127.0.0.1:{host.server_port}",
                "--ca", root / ca, "--token-file", root / f"{p}.token")

    password = secrets.token_hex(24).encode() + b"\n"
    def offline(p):
        rd,wr=os.pipe()
        try:
            pv(p,"profile","init","--headless","--password-stdin","--recovery-code-fd",str(wr),stdin=password,pass_fds=(wr,))
            return os.read(rd,256)
        finally:
            os.close(rd); os.close(wr)
    if web_peer:
        import runpy
        stage("browser and CLI exchange")
        host.v2 = True
        peer = Path(__file__).resolve().parents[1] / "tests/web/peer.py"
        runpy.run_path(str(peer))["serve"](host, pv, account, password, tokens, root)
        require(not host.failed)
        return
    if outputs:
        stage("account and sync command output")
        output_scenario(root, commands, env, run, account, password,
                        f"https://127.0.0.1:{host.server_port}", offline)
        require(not host.failed)
        return
    if mcp:
        recovery = offline("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        pv("a", "profile", "confirm", "--code-stdin", stdin=recovery)
        stage("journal grant scope and synthetic stdio client")
        mcp_scenario(stack, root, commands["a"], env, pv, stage)
        return
    if sensitive:
        recovery = offline("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        pv("a", "profile", "confirm", "--code-stdin", stdin=recovery)
        for label in ("contacts", "finance"):
            pv("a", label, "enable")
        names = {label: secrets.token_hex(16) for label in ("contacts", "finance")}
        person = json.loads(pv("a", "--json", "contacts", "create", stdin=names["contacts"].encode()))["id"]
        account_id = json.loads(pv("a", "--json", "finance", "account", names["finance"],
                                   "--currency", "EUR", "--scale", "2"))["id"]
        for label, record in (("contacts", person), ("finance", account_id)):
            canary = names[label].encode()
            grant = pv("a", "mcp", "grant", "--module", label, "--tools", "read,find",
                       "--expires", "1h", "--yes").decode().strip()
            flags = {"stdin": b"synthetic projection check"}
            if label == "finance":
                pv("a", "show", f"{label}/{record}", "--grant", grant, error=b"E_GRANT", **flags)
            else:
                require(canary not in pv("a", "show", f"{label}/{record}", "--grant", grant, **flags))
            for command in (("show", record), ("list",)):
                require(canary not in pv("a", "--json", label, *command))
                require(canary in pv("a", "--json", label, "--show-sensitive", *command))
        for reveal in (False, True):
            dest = root / ("revealed.json" if reveal else "redacted.json")
            flags = ["--include-sensitive"] if reveal else []
            pv("a", "export", "--json", "--yes", "--single-file", dest, *flags)
            raw = dest.read_bytes()
            require(all((name.encode() in raw) == reveal for name in names.values()))
            omitted = json.loads(raw)["manifest"]["omittedSensitive"]
            require(omitted == 0 if reveal else omitted >= 2)
        return
    if doctor:
        stage("offline doctor with absent, locked and open profile")
        unused = root / "unused"
        args = [cli, "--profile", "absent", "--data-dir", unused/"data",
                "--key-dir", unused/"keys", "--runtime-dir", unused/"run", "doctor"]
        result = run(args)
        require(result.returncode == 0 and not unused.exists())
        absent = json.loads(result.stdout)
        require(absent["profile"] == "E_PATH" and absent["journalQueued"] is None)
        recovery=offline("a")
        def report(*args):
            return json.loads(pv("a","doctor",*args))
        locked = report("--log")
        require(locked["agent"]=="locked" and locked["keyStore"]=="headless"
                and locked["journalQueued"] is None and locked["log"]=="skipped")
        pv("a","unlock","--password-stdin",stdin=password)
        pv("a","profile","confirm","--code-stdin",stdin=recovery)
        row = report()
        require(row["sqlcipher"]=="ok" and row["schema"]=="ok" and row["journalQueued"]==0)
        pv("a","doctor","--preview",error=b"E_NOT_FOUND")
        require(report("--log")["log"]=="saved")
        raw,digest=pv("a","doctor","--preview").splitlines()
        require(all(set(phase)=={"phase","durationMs","code"} for phase in json.loads(raw)))
        export=root/"report.json"
        pv("a","doctor","--export",export,"--confirm","wrong",error=b"E_STALE_REVISION")
        require(not export.exists())
        pv("a","doctor","--export",export,"--confirm",digest.decode())
        require(export.read_bytes()==raw)
        pv("a","doctor","--export",export,"--confirm",digest.decode(),error=b"E_EXISTS")
        pv("a","lock")
        pv("a","doctor","--preview",error=b"E_LOCKED")
        os.chmod(root/"a"/"keys",0o755)
        permissions=report()
        require(permissions["vaultDirectory"]=="E_PERMISSIONS" and any("0700" in h for h in permissions["hints"]))
        require(not host.paths)
        os.chmod(root/"a"/"keys",0o700)
        vault=root/"a"/"keys"/"a.json"
        os.chmod(vault,0o644)
        require(report()["vaultFile"]=="E_PERMISSIONS")
        os.chmod(vault,0o600)
        stop(agents["a"])
        missing_agent=report()
        require(missing_agent["agent"]=="E_AGENT_UNAVAILABLE" and missing_agent["hints"])
        return
    if markdown_links:
        stage("terminal Markdown links across the offline target lifecycle")
        recovery = offline("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        pv("a", "profile", "confirm", "--code-stdin", stdin=recovery)
        canary = b"private target text"
        target = pv("a", "add", stdin=canary).strip()
        address = b"journal/" + target
        missing = b"contacts/" + target
        source = b"[label\x1b](privatale:" + address + b") and [missing](privatale:" + missing + b")"
        entry = pv("a", "add", stdin=source).strip().decode()
        original = pv("a", "--json", "show", entry)

        def verify_view(state):
            # Keep the slave open while reading the bounded synthetic output.
            master, slave = os.openpty()
            try:
                result = run([*commands["a"], "show", entry], stdout=slave)
                require(result.returncode == 0)
                os.set_blocking(master, False)
                output = os.read(master, 4096)
            finally:
                os.close(master)
                os.close(slave)
            require(b"[" + address + b": " + state + b"]" in output)
            require(b"[" + missing + b": unknown]" in output)
            require(canary not in output and b"\x1b" not in output)
            require(pv("a", "show", entry) == source)
            require(pv("a", "--json", "show", entry) == original)

        verify_view(b"active")
        pv("a", "rm", target)
        verify_view(b"trashed")
        pv("a", "trash", "restore", target)
        verify_view(b"active")
        pv("a", "rm", target)
        pv("a", "purge", target, "--yes")
        verify_view(b"purged")
        require(not host.paths)
        return
    if search:
        stage("offline FTS5 search with a locked profile, updates and deletion")
        recovery=offline("a")
        pv("a","unlock","--password-stdin",stdin=password)
        pv("a","profile","confirm","--code-stdin",stdin=recovery)
        doc=pv("a","add","--date","2026-11-25",stdin=b"synthetic old phrase").decode().strip()
        def hits(text):
            return json.loads(pv("a","--json","search",stdin=text.encode()))["ids"]
        require(hits("old phrase")==[doc])
        def query(text):
            return json.loads(pv("a","--json","search","--query",stdin=text.encode()))["ids"]
        def add(text, *date):
            return json.loads(pv("a","add","--json",*date,stdin=text.encode()))["id"]
        period = add("лятна синя ваканция OR NEAR", "--date", "2000/2010")
        month = add("лятна топла ваканция", "--date", "2005-07")
        undated = add(f"ваканция [период](privatale:journal/{period})",
                      "--undated", "--parent", period, "--tag", "Лято")
        require(query("date:none tag:Лято вакан*") == [undated])
        require(f"privatale:journal/{period}".encode() in pv("a", "show", undated))
        require(json.loads(pv("a","list","--json","--tree","--parent",period))["items"][0]["id"] == undated)
        require(set(query("вакан* лятна date:2005")) == {month,period})
        require(query('date:2005-06-01 "синя ваканция"') == [period])
        require(query('ваканция -син* -tag:missing date:2005/2006') == [month])
        require(query('лятна -"топла ваканция"') == [period])
        require(query("date:none вакан*") == [undated])
        require(query("tag:missing") == [] and query("лятна OR NEAR") == [period])
        require(query("лятна ^") == [] and query("лятна :") == [])
        require(hits("лятна ваканция") == [] and hits("синя ваканция") == [period])
        for expr, message in [('я "x', 'UnclosedQuote at byte 3'),
                              ('я tag:', 'MissingValue at byte 7'),
                              ('я xyz:x', 'UnknownFilter at byte 3'),
                              ('я ва*к', 'InvalidWildcard at byte 7')]:
            result = run([*commands["a"], "search", "--query"], input=expr.encode())
            require(result.returncode == 2 and message.encode() in result.stderr)
        agents["a"].kill()
        agents["a"].wait(timeout=5)
        agents["a"]=start_agent("a")
        pv("a","search",stdin=b"old",error=b"E_LOCKED")
        pv("a","unlock","--password-stdin",stdin=password)
        require(hits("old")==[doc])
        editor=root/"write-edit.sh"
        editor.write_text('printf %s "new term" > "$1"\n')
        require(run([*commands["a"],"edit",doc],env=dict(env,VISUAL="/bin/sh "+str(editor))).returncode==0)
        require(hits("old")==[] and hits("new term")==[doc])
        pv("a","rm",doc)
        require(hits("new term")==[] and doc not in query("-missing"))
        pv("a","purge",doc,"--yes")
        require(hits("new term")==[] and not host.paths)
        stage("unavailable contacts leave the independent journal readable")
        pv("a", "contacts", "enable")
        pv("a", "contacts", "create", stdin=b"Synthetic")
        pv("a", "lock")
        db = root / "a/data/a/modules/contacts/state.db"
        require(db.is_file() and not (db.parent / ".pre-migration").exists())
        db.write_bytes(b"damaged synthetic database")
        report = pv("a", "unlock", "--password-stdin", stdin=password)
        require(b"contacts unavailable" in report and hits("синя ваканция") == [period])
        pv("a", "contacts", "list", error=b"E_RESTORE_REQUIRED")
        return
    if calendar:
        stage("calendar across restart and 10,001 same-day records")
        recovery=offline("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        pv("a","profile","confirm","--code-stdin",stdin=recovery)
        stage("partial dates, overlap, undated entries and date-only edits")
        def add_date(*args):
            return json.loads(pv("a","add","--json",*args,stdin=b"Period example"))["id"]
        def date_rows(*args):
            return json.loads(pv("a","list","--json","--fields","id,date",*args))["items"]
        period = add_date("--date","2000/2010")
        month = add_date("--date","2005-06")
        day = add_date("--date","2005-06-12")
        annual = add_date("--date","2005")
        empty = add_date("--undated")
        for year in range(2000,2011):
            require(period in [r["id"] for r in date_rows("--since",str(year),"--until",str(year))])
        require([r["id"] for r in date_rows("--since","2005-06","--until","2005-06")] == [period,annual,month,day])
        require(date_rows("--undated")==[{"id":empty,"date":""}])
        require(json.loads(pv("a","--json","search","--query",stdin=b"date:none"))["ids"]==[empty])
        require(empty not in json.loads(pv("a","--json","search",stdin=b"Period example"))["ids"])
        pv("a","edit",empty,"--date","2005-06-12")
        require(date_rows("--undated")==[] and pv("a","show",empty).strip()==b"Period example")
        pv("a","edit",empty,"--undated")
        require(date_rows("--undated")==[{"id":empty,"date":""}])
        # Creation time breaks ties on full dates; page and ordinary list agree.
        same_day = [add_date("--date", "1998-01-02")]
        # createdAt has whole-second precision.
        time.sleep(1.05)
        same_day.append(add_date("--date", "1998-01-02"))
        require(date_rows("--since","1998-01-02","--until","1998-01-02") ==
                [{"id":doc,"date":"1998-01-02"} for doc in same_day])
        require([row["id"] for row in json.loads(pv("a","list")) if row["id"] in same_day] == same_day)
        literal=json.loads(pv("a","add","--json","--date","2000-01-01",stdin=b"date:none"))["id"]
        require(json.loads(pv("a","--json","search",stdin=b"date:none"))["ids"]==[literal])
        editor=root/"write-undated.sh"
        editor.write_text('printf %s "undated new" > "$1"\n')
        new=run([*commands["a"],"--json","new","--undated"],env=dict(env,VISUAL="/bin/sh "+str(editor)))
        require(new.returncode==0 and json.loads(new.stdout)["id"] in [r["id"] for r in date_rows("--undated")])
        for bad in ("2010/2000","2005-13","2005/"):
            pv("a","edit",empty,"--date",bad,error=b"E_DATE")
        stage("calendar across restart and 10,001 same-day records")
        ids = set()
        for _ in range(10001):
            row = json.loads(pv("a", "add", "--json", "--tag", "sample", "--date", "2026-11-10", stdin=b"Synthetic"))
            require(row["saved"] == "local")
            ids.add(row["id"])
        stop(agents["a"])
        agents["a"] = start_agent("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        args = ["list", "--json", "--fields", "id,date", "--since", "2026-11-10",
                "--until", "2026-11-10", "--tag", "sample", "--limit", "1000"]
        seen = []
        cursor = []
        while True:
            page = json.loads(pv("a", *args, *cursor))
            require(all(set(row) == {"id","date"} and row["date"] == "2026-11-10" for row in page["items"]))
            seen.extend(row["id"] for row in page["items"])
            if page["nextCursor"] is None:
                break
            require(len(page["items"]) == 1000)
            cursor = ["--cursor", page["nextCursor"]]
        require(len(seen) == len(ids) == 10001 and set(seen) == ids)
        require(not host.paths)
        return
    if link:
        stage("link offline journal and photo to a new vault")
        host.v2 = True
        def enroll(p, existing=False, code=b""):
            args = list(account(p, "link"))
            args.remove("--headless")
            if existing:
                args.extend(["--existing", "--code-stdin"])
            return pv(p, *args, stdin=password + code)
        def confirm(p, code, error=None):
            return pv(p, "account", "link-confirm", "--password-stdin", "--code-stdin", stdin=password+code, error=error)
        offline_codes = {}
        for p in ("a","b"):
            recovery=offline(p)
            offline_codes[p] = recovery
            pv(p,"unlock","--password-stdin",stdin=password)
            pv(p,"profile","confirm","--code-stdin",stdin=recovery)
        if tree_link:
            stage("link an offline journal with an undated editor-created child")
            parent = pv("a", "add", "--date", "2026-11-25", stdin=b"offline parent").decode().strip()
            editor = root / "write-child.sh"
            editor.write_text('printf %s "offline child" > "$1"\n')
            created = run([*commands["a"], "--json", "new", "--undated", "--parent", parent],
                          env=dict(env, VISUAL="/bin/sh " + str(editor)))
            require(created.returncode == 0)
            child = json.loads(created.stdout)["id"]
            def linked_tree():
                return json.loads(pv("a", "list", "--json", "--tree",
                                     "--fields", "id,parent,depth"))["items"]
            before = linked_tree()
            require(before == [{"id": parent, "parent": None, "depth": 0},
                               {"id": child, "parent": parent, "depth": 1}])
            require(not host.paths)
            serve()
            new_code = enroll("a")
            require(confirm("a", new_code).strip() == b"linked")
            pv("a", "unlock", "--password-stdin", stdin=password)
            require(linked_tree() == before and not host.failed)
            return
        if link_modules:
            pv("a", "finance", "enable")
            pv("a", "contacts", "enable")
            account_id = json.loads(pv("a", "--json", "finance", "account", "Cash", "--currency", "EUR", "--scale", "2"))["id"]
            posting = json.loads(pv("a", "--json", "finance", "income", account_id, "1.25"))["id"]
            person = json.loads(pv("a", "--json", "contacts", "create", stdin=b"Offline Example"))["id"]
        doc = pv("a","add","--date","2026-11-25",*(["--tag","Работа"] if link_modules else []),stdin=b"offline text").decode().strip()
        grant = pv("a", "mcp", "grant", "--module", "journal", "--tools", "read,propose_entry",
                   "--expires", "1h", "--yes").decode().strip()
        require(pv("a", "show", doc, "--grant", grant, stdin=b"offline access") == b"offline text")
        require(b"offline access" in pv("a", "mcp", "log", "--grant", grant))
        setup = {"protocolVersion": "2025-03-26", "capabilities": {},
                 "clientInfo": {"name": "link-test", "version": "1"}}
        proposal = {"name": "propose_entry", "arguments": {
            "reason": "before link", "markdown": "pending offline proposal"}}
        requests = [("initialize", setup), ("tools/call", proposal)]
        messages = b"".join(json.dumps({"jsonrpc": "2.0", "id": n, "method": method,
                                        "params": params}).encode() + b"\n"
                            for n, (method, params) in enumerate(requests, 1))
        replies = pv("a", "mcp", "serve", "--grant", grant, stdin=messages).splitlines()
        require(len(replies) == 2 and not json.loads(replies[1])["result"].get("isError"))
        require(len(json.loads(pv("a", "mcp", "proposals"))) == 1)
        # A valid synthetic grayscale PNG large enough to exercise the file path.
        def chunk(kind, body):
            return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", zlib.crc32(kind + body))
        pixels = (b"\0" + bytes(range(256))) * 512
        photo = root / "photo.png"
        photo.write_bytes(b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 256, 512, 8, 0, 0, 0, 0))
                          + chunk(b"IDAT", zlib.compress(pixels, level=0)) + chunk(b"IEND", b""))
        aid = pv("a","attachment","add",doc,photo,"--mime","image/png").decode().strip()
        stop(agents["a"])
        serve()
        agents["a"] = start_agent("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        page = json.loads(pv("a", "list", "--json", "--fields", "id,date",
                             "--since", "2026-11-25", "--until", "2026-11-25"))
        require(page["items"] == [{"id": doc, "date": "2026-11-25"}])
        require(pv("a", "show", doc).strip() == b"offline text")
        recovered = root / "offline.png"
        pv("a", "attachment", "get", doc, aid, "--out", recovered)
        require(recovered.read_bytes() == photo.read_bytes())
        require(pv("a", "sync", "--scheduled").strip() == b"waiting")
        require(not host.paths)
        before = json.loads(pv("a","list"))[0]
        vault = root / "a" / "keys" / "a.json"
        mark = len(host.paths)
        code = enroll("a")
        require(host.paths[mark:] == ["/keys/v1/enrollment"])
        wrong = (b"0" if code[:1]!=b"0" else b"1")+code[1:]
        confirm("a", wrong, error=b"E_RECOVERY_CODE")
        host.lose_confirm = True
        confirm("a", code, error=b"E_SYNC_UNAVAILABLE")
        require(not host.lose_confirm)
        stop(agents["a"])
        agents["a"] = start_agent("a")
        pv("a","unlock","--password-stdin",stdin=password)
        require(json.loads(pv("a","list"))[0] == before)
        pv("a","attachment","get",doc,aid,"--out",root/"before.png")
        require((root/"before.png").read_bytes()==photo.read_bytes())
        if link_modules:
            # Directly link a disposable offline source with no remembered floor,
            # as on versions predating the account-format record.
            old_vault = json.loads(vault.read_bytes())
            old_vault.pop("account_format")
            vault.write_text(json.dumps(old_vault))
            (root / "a/data/a/format-floor.pte").unlink()
        require(confirm("a", code).strip()==b"linked")
        active = ".link-" + json.loads(vault.read_bytes())["activeGeneration"]
        offline_root = root / "a/data/a"
        if link_modules:
            seal_tool = Path(bridge_path).with_name("b32-format-record")
            decoded = run([seal_tool, offline_root / active / "a/profile.json", "read",
                           host.published_format], input=password)
            require(decoded.returncode == 0 and decoded.stdout.strip() == b"5")
        require({p.name for p in offline_root.glob(".link-*")} == {active})
        require({p.name for p in vault.parent.glob(".link-*")} == {active})
        require(not any((offline_root / n).exists() for n in ("store", "modules", "media", "recovery.pte", "profile.json")))
        require(not (vault.parent / "a.offline-vault").exists())
        agents["a"].kill()
        agents["a"].wait(timeout=5)
        agents["a"] = start_agent("a")
        require(confirm("a", code).strip()==b"linked")
        pv("a","unlock","--password-stdin",stdin=password)
        pv("a", "profile", "verify-recovery", "--code-stdin", stdin=offline_codes["a"], error=b"E_RECOVERY_CODE")
        pv("a", "profile", "verify-recovery", "--code-stdin", stdin=code)
        require(json.loads(pv("a", "mcp", "proposals")) == [])
        require(json.loads(pv("a", "mcp", "grants")) == [])
        require(json.loads(pv("a", "mcp", "log", "--grant", grant)) == [])
        pv("a", "show", doc, "--grant", grant, stdin=b"after link", error=b"E_GRANT")
        linked_backup = root / "linked.ptb"
        pv("a", "backup", "create", "--out", linked_backup)
        pv("a", "backup", "verify", linked_backup, "--code-stdin", stdin=code)
        pv("a", "backup", "verify", linked_backup, "--code-stdin",
           stdin=offline_codes["a"], error=b"E_BACKUP_AUTH")
        require(not json.loads(pv("a", "--json", "status"))["recoveryMissing"])
        require(json.loads(pv("a","list"))[0] == before)
        pv("a","attachment","get",doc,aid,"--out",root/"after.png")
        require((root/"after.png").read_bytes()==photo.read_bytes())
        mark = len(host.paths)
        pv("a","sync")
        require(not any(path.startswith(("/sync/","/blobs/")) for path in host.paths[mark:] if path != FORMAT_PATH))
        stage("select journal and send one initial snapshot")
        pv("a","journal-enable")
        host.watch_initial = True
        host.lose_initial_reply = True
        pv("a", "sync", error=b"E_SYNC_UNAVAILABLE")
        require(not host.lose_initial_reply and len(host.initial_replies) == 1
                and host.initial_replies[0][2] == "stored")
        stage("replay the stored journal snapshot after agent restart")
        stop(agents["a"])
        agents["a"] = start_agent("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        pv("a", "sync")
        host.watch_initial = False
        first, retried = host.initial_replies
        require(first[:2] == retried[:2] and first[2] == "stored" and retried[2] == "duplicate")
        require(host.paths[mark:].count("/sync/v1/snapshot") == 2 and "/sync/v1/push" not in host.paths[mark:])
        stage("link another offline profile to the initialized vault")
        second = pv("b","add","--date","2026-11-26",*(["--tag","Работа "] if link_modules else []),stdin=b"second text").decode().strip()
        args = list(account("b","link"))
        args.remove("--headless")
        mark=len(host.paths)
        pv("b",*args,"--existing","--code-stdin",stdin=password+wrong,error=b"E_RECOVERY_CODE")
        require(host.paths[mark:]==["/keys/v1/enrollment"])
        require(enroll("b", True, code).strip()==b"prepared")
        confirm("b",code)
        pv("b","unlock","--password-stdin",stdin=password)
        pv("b", "profile", "verify-recovery", "--code-stdin", stdin=offline_codes["b"], error=b"E_RECOVERY_CODE")
        pv("b", "profile", "verify-recovery", "--code-stdin", stdin=code)
        pv("b","journal-enable")
        pv("b","sync")
        require(b"offline text" in pv("b","show",doc))
        pv("b","attachment","get",doc,aid,"--out",root/"second.png")
        require((root/"second.png").read_bytes()==photo.read_bytes())
        pv("a","sync")
        require(b"second text" in pv("a","show",second))
        if link_modules:
            stage("linked modules retain their documents across retry and replication")
            for device in ("a", "b"):
                pv(device, "finance", "enable")
                pv(device, "contacts", "enable")
            for device in ("a", "b", "a", "b"):
                pv(device, "sync")
            for device in ("a", "b"):
                rows = json.loads(pv(device, "list", "--json", "--tag", "Работа"))["items"]
                require({row["id"] for row in rows} == {doc, second})
                found = json.loads(pv(device, "search", "--json", "--query", stdin="tag:Работа".encode()))
                require(set(found["ids"]) == {doc, second})
                tags_page = json.loads(pv(device, "--json", "tags", "list"))["items"]
                copies = [row for row in tags_page if row["name"] == "Работа"]
                require(len(copies) == 2 and sum(row["aliasOf"] is None for row in copies) == 1)
                people = json.loads(pv(device, "--json", "contacts", "list"))["items"]
                require([row["id"] for row in people] == [person])
                contact = json.loads(pv(device, "--json", "contacts", "show", person))
                require(list(contact["fields"]["name"].values()) == ["Offline Example"])
                balance = json.loads(pv(device, "--json", "finance", "balance", account_id))
                require(balance["account"] == account_id and balance["currency"] == "EUR"
                        and balance["balance"] == "1.25")
                financial = json.loads(pv(device, "--json", "finance", "show", posting))
                require(financial["id"] == posting and financial["value"] == "1.25")
        require(not host.failed)
        return
    stage("profile A enrollment and confirmation")
    code = pv("a", *account("a", "create"), stdin=password)
    pv("a", "unlock", "--password-stdin", stdin=password)
    if not standalone:
        pv("a", "profile", "verify-recovery", "--code-stdin", stdin=code)
        require(not json.loads(pv("a", "--json", "status"))["recoveryMissing"])
    if format_gate:
        stage("unconfirmed enrollment cannot publish the account format")
        pv("a", "test-record-add", "2026-12-01")
        pv("a", "test-record-disable")
        result = json.loads(pv("a", "modules-release", "--sync", "test-record"))
        require(result["test-record"]["reason"] == "E_NOT_CONFIRMED")
        require(("POST", FORMAT_PATH) not in zip(host.methods, host.paths))
    if replay:
        pv("a", "account", "confirm", "--code-stdin", stdin=code, error=b"E_SYNC_UNAVAILABLE")
        require(not host.lose_confirm)
        stop(agents["a"])
        agents["a"] = start_agent("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
    pv("a", "account", "confirm", "--code-stdin", stdin=code)
    if self_revoke:
        stage("last device revokes its bound session through the client API")
        helper = Path(bridge_path).with_name("b32-format-record")
        profile = root / "a/data/a/profile.json"
        result = run([helper, profile, "self-revoke", f"https://127.0.0.1:{host.server_port}",
                      root / "ca.pem", root / "a.token"], input=password)
        require(result.returncode == 0)
        pv("a","sync",error=b"E_SYNC_DEVICE")
    stage("CA validation with unrelated root")
    pv("b", *account("b", "join", "other.pem"), "--code-stdin",
       stdin=password + code, error=b"E_SYNC_TLS")
    stage("profile B enrollment with trusted root")
    pv("b", *account("b", "join"), "--code-stdin", stdin=password + code)
    pv("b", "unlock", "--password-stdin", stdin=password)
    if not legacy and not standalone:
        pv("b", "profile", "verify-recovery", "--code-stdin", stdin=code)
        require(not json.loads(pv("b", "--json", "status"))["recoveryMissing"])

    def record_id(p, *args, **kwargs):
        result = pv(p, *args, **kwargs).decode().strip()
        require(re.fullmatch(r"[0-9a-f]{32}", result) is not None)
        return result

    def journal(p, ids):
        require(sorted(row["id"] for row in json.loads(pv(p, "list"))) == sorted(ids))

    if self_revoke:
        stage("joining device rotates once before its first upload")
        def rotation():
            rows = json.loads(pv("b","devices"))
            revoked, = [r for r in rows if r["status"] == "revoked"]
            return revoked["rotation"]
        require(rotation() == "pending")
        record_id("b","add","--date","2026-12-03",stdin=b"first joined-device entry")
        if legacy_recovery:
            offset = len(host.paths)
            pv("b", "sync", error=b"E_RECOVERY_KEY")
            require("/sync/v1/push" not in host.paths[offset:])
            pv("b", "profile", "add-recovery", "--code-stdin", stdin=code)
        host.rotation_recipients = []
        offset = len(host.paths)
        pv("b","sync")
        calls = list(zip(host.methods[offset:], host.paths[offset:]))
        require(calls.index(("PUT","/keys/v1/envelopes")) < calls.index(("POST","/sync/v1/push")))
        b_config = json.loads((root / "b/data/b/profile.json").read_bytes())
        require(host.rotation_recipients == [str(uuid.UUID(bytes=bytes(b_config["device"])))])
        require(rotation() == "completed")
        offset = len(host.paths)
        pv("b","sync")
        require(("PUT","/keys/v1/envelopes") not in zip(host.methods[offset:],host.paths[offset:]))
        require(not host.failed)
        return
    if journal_export:
        stage("journal export on a second device with uncached attachment")
        marker = secrets.token_hex(24).encode()
        target = record_id("a", "add", "--undated", stdin=marker)
        source = record_id("a", "add", "--undated",
                           stdin=f"[Target](privatale:journal/{target})".encode())
        original = root / "example.txt"
        payload = secrets.token_bytes(80)
        original.write_bytes(payload)
        aid = record_id("a", "attachment", "add", target, original)
        original.unlink()
        pv("a", "sync")
        pv("b", "sync")
        stage("journal backlink over agent IPC")
        row = json.loads(pv("b", "--json", "--fields", "backlinks", "show", target))
        require(row == {"backlinks": [{"id": f"journal/{source}", "state": "active"}]})
        local = json.loads(pv("b", "doctor", "--deep"))["modules"]["journal"]
        require(local["status"] == "ok" and local["checks"]["blobsNotCached"] >= 1)
        stage("journal export fetches the authenticated blob")
        offset = len(host.paths)
        destination = root / "export"
        pv("b", "export", "--json", destination, "--yes", "--attachments")
        requests = zip(host.methods[offset:], host.paths[offset:], strict=True)
        require(any(method == "GET" and path.startswith("/blobs/v1/") and "/chunks/" in path
                    for method, path in requests))
        record = json.loads((destination / f"{target}.json").read_bytes())
        require(record["attachments"] == [{"id": aid, "fileName": original.name}])
        require((destination / f"{target}-{aid}.bin").read_bytes() == payload)
        stage("journal export private modes and plaintext confined to destination")
        require(destination.stat().st_mode & 0o777 == 0o700)
        require(all(p.stat().st_mode & 0o777 == 0o600 for p in destination.iterdir()))
        for path in root.rglob("*"):
            if destination not in path.parents and path.is_file() and not path.is_symlink():
                data = path.read_bytes()
                require(marker not in data and payload not in data)
        require(not host.failed)
        return

    if tree:
        host.v2 = True
        def nodes(device, *args):
            rows = json.loads(pv(device, "list", "--json", "--tree", *args))["items"]
            return {r["id"]: (r["parent"], r["parentState"], r["depth"]) for r in rows}
        def sync(*devices):
            for device in devices:
                pv(device, "sync")
        stage("journal parent assignment and cycle rejection without revision change")
        top = record_id("a", "add", "--date", "2026-11-25", stdin=b"root")
        child = record_id("a", "add", "--undated", "--parent", top, stdin=b"child")
        pv("a", "add", "--parent", "nothex", stdin=b"child", error=b"E_ID")
        pv("a", "list", "--parent", "nothex", error=b"E_ID")
        pv("a", "move", child, "--parent", "nothex", error=b"E_ID")
        editor = root / "parent-preflight.sh"
        marker = editor.with_suffix(".sh.opened")
        editor.write_text('touch "$0.opened"\nprintf %s "draft" > "$1"\n')
        def reject_before_editor(parent, code):
            result = run([*commands["a"], "new", "--parent", parent],
                         env=dict(env, VISUAL="/bin/sh " + str(editor)))
            require(result.returncode != 0 and code in result.stderr.splitlines() and not marker.exists())
        reject_before_editor("nothex", b"E_ID")
        reject_before_editor("a" * 32, b"E_NOT_FOUND")
        pv("a", "rm", top)
        reject_before_editor(top, b"E_DELETED")
        pv("a", "trash", "restore", top)
        flat = pv("a", "list")
        row, = json.loads(flat)
        require(row["id"] == top and row["date"] == "2026-11-25" and not row["deleted"]
                and not row["needsReview"] and isinstance(row["revision"], int)
                and set(row) == {"id", "date", "deleted", "needsReview", "revision"})
        pv("a", "move", top, "--parent", child, error=b"E_PARENT_CYCLE")
        require(pv("a", "list") == flat)
        require(nodes("a", "--parent", top) == {child: (top, "active", 1)})
        pv("a", "move", child, "--root")
        require(nodes("a")[child] == (None, None, 0))
        sync("a", "b")
        stage("concurrent journal cycle converges across replicas and backup restore")
        pv("a", "move", top, "--parent", child)
        pv("b", "move", child, "--parent", top)
        sync("a", "b", "a", "b")
        low, high = sorted([top, child])
        expected = {low: (None, "active", 0), high: (low, "active", 1)}
        require(nodes("a") == nodes("b") == expected)
        for device in ("a", "b"):
            rows = json.loads(pv(device, "list", "--json", "--tree", "--fields", "id,storedParent"))["items"]
            require({r["id"]: r["storedParent"] for r in rows} == {low: high, high: low})
        archive = root / "tree.ptb"
        pv("a", "backup", "create", "--out", archive)
        commands["restored"] = [cli, "--profile", "restored", *commands["a"][3:]]
        pv("restored", "--json", "restore", archive, "--headless", "--password-stdin",
           "--code-stdin", stdin=password + code)
        agents["restored"] = start_agent("restored")
        pv("restored", "unlock", "--password-stdin", stdin=password)
        require(nodes("restored") == expected)
        stage("trash, restore and purge preserve the surviving child's reference")
        pv("a", "rm", low)
        require(nodes("a") == {high: (None, "trashed", 0)})
        pv("a", "trash", "restore", low)
        require(nodes("a") == expected)
        pv("a", "rm", low)
        pv("a", "purge", low, "--yes")
        sync("a", "b", "a", "b")
        for device in ("a", "b"):
            require(nodes(device, "--parent", low) == {high: (None, "unknown", 0)})
        return
    if tags:
        host.v2 = True
        def tag(device, *args, name=None):
            data = name.encode() if name is not None else b""
            return json.loads(pv(device, "--json", "tags", *args, stdin=data))
        def sync(*devices):
            for device in devices:
                pv(device, "sync")
        stage("accountless catalogue, locked profile and unknown ID")
        local_code = offline("local")
        pv("local", "unlock", "--password-stdin", stdin=password)
        pv("local", "profile", "confirm", "--code-stdin", stdin=local_code)
        mark = len(host.paths)
        local_id = tag("local", "create", name="Day trip")["id"]
        require(tag("local", "show", local_id)["name"] == "Day trip")
        pv("local", "lock")
        pv("local", "tags", "show", local_id, error=b"E_LOCKED")
        require(len(host.paths) == mark)
        stage("late inherited selection and checkpoint with a queued local edit")
        pv("a", "journal-disable")
        tracked = tag("b", "create", name="Original")["id"]
        sync("b", "a")
        require(tag("a", "show", tracked)["status"] == "unknown")
        pv("a", "journal-enable")
        sync("a")
        require(tag("a", "show", tracked)["name"] == "Original")
        pv("a", "journal-disable")
        tag("a", "disable")
        tag("a", "rename", tracked, name="Unsent")
        stop(agents["a"])
        agents["a"] = start_agent("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        require(tag("a", "show", tracked)["name"] == "Unsent")
        for n in range(203):
            tag("b", "rename", tracked, name=f"Renamed {n}")
        outcome = json.loads(pv("b", "sync"))["modules"]["tags"]
        require(outcome["compacted"] > 0)
        sync("b")
        host.expired.clear()
        host.checkpoints.clear()
        pv("a", "journal-enable")
        sync("a", "b", "a")
        require(host.expired and any(tracked in ids for _, _, ids in host.checkpoints))
        require(tag("a", "show", tracked) == tag("b", "show", tracked))
        stage("offline duplicate names, concurrent parent cycles and canonical rename")
        first = tag("a", "create", name="  Family   trip  ")["id"]
        second = tag("b", "create", name="Family trip")["id"]
        require(first != second)
        tagged = [record_id(d,"add","--tag"," Family  trip ",stdin=b"tagged entry") for d in ("a","b")]
        winner, alias = sorted([first, second])
        sync("a", "b", "a", "b")
        for device in ("a", "b"):
            require(tag(device, "show", alias)["aliasOf"] == winner)
        page = tag("a", "list", "--limit", "1")
        require(len(page["items"]) == 1 and page["nextCursor"] == page["items"][0]["id"])
        require(tag("a", "list", "--cursor", page["nextCursor"])["items"][0]["id"] > page["nextCursor"])
        pv("a", "tags", "show", "nothex", error=b"E_ID")
        before_rename = tag("a", "list")
        taken = tag("a", "show", tracked)["name"]
        for source in (winner, alias):
            pv("a", "tags", "rename", source, stdin=("  " + taken + "  ").encode(),
               error=b"E_TAG_NAME_TAKEN")
        require(tag("a", "list") == before_rename)
        sync("a", "b")
        require(tag("b", "list") == before_rename)
        tag("a", "rename", alias, name="Vacation")
        sync("a", "b")
        require(tag("b", "show", alias)["name"] == "Vacation")
        for name in ("Vacation","Family trip"):
            term = f'tag:"{name}"'
            for expr, expected in [(term, set(tagged)), (f"entry {term}", set(tagged)),
                                   (f"entry -{term}", set())]:
                found = json.loads(pv("b","--json","search","--query",stdin=expr.encode()))["ids"]
                require(set(found) == expected)
            rows=json.loads(pv("a","list","--json","--tag",name))["items"]
            require({r["id"] for r in rows} == set(tagged))
        tag("a", "move", winner, "--parent", tracked)
        tag("b", "move", tracked, "--parent", winner)
        sync("a", "b", "a")
        for device in ("a", "b"):
            low, high = sorted([winner,tracked])
            require(tag(device, "show", low)["parent"] is None)
            require(tag(device, "show", high)["parent"] == low)
        stage("restore the catalogue and its aliases from an encrypted backup")
        archive = root / "tags.ptb"
        pv("b", "backup", "create", "--out", archive)
        commands["restored"] = [cli, "--profile", "restored", *commands["b"][3:]]
        report = json.loads(pv("restored", "--json", "restore", archive, "--headless",
                               "--password-stdin", "--code-stdin", stdin=password + code))
        require(report["restored"] and "tags" in report["modules"])
        agents["restored"] = start_agent("restored")
        pv("restored", "unlock", "--password-stdin", stdin=password)
        require(tag("restored", "show", alias) == tag("b", "show", alias))
        stage("dependent modules, owner isolation, purge and fresh identity")
        pv("a", "tags", "disable", error=b"E_MODULE_REQUIRED")
        pv("a", "journal-disable")
        pv("a", "finance", "enable")
        pv("a", "tags", "disable", error=b"E_MODULE_REQUIRED")
        require(json.loads(pv("a","modules-release","tags"))["tags"]["reason"] == "E_MODULE_REQUIRED")
        work_code = pv("work", *account("work", "create"), stdin=password)
        pv("work", "unlock", "--password-stdin", stdin=password)
        pv("work", "account", "confirm", "--code-stdin", stdin=work_code)
        sync("work")
        require(tag("work", "show", winner)["status"] == "unknown")
        tag("a","delete",winner)
        tag("a","purge",winner,"--yes")
        sync("a","b")
        require(tag("b","show",winner)["status"] == "unknown")
        require(tag("b","show",alias)["status"] == "unknown")
        fresh = tag("b", "create", name="Vacation")["id"]
        require(fresh not in (winner, alias))
        sync("b", "a")
        pv("a", "finance", "disable")
        tag("a", "disable")
        released = json.loads(pv("a", "modules-release", "--sync", "tags"))
        require(released["tags"]["status"] == "released")
        require(tag("a", "show", fresh)["status"] == "unknown")
        pv("a", "journal-enable")
        require(tag("a", "show", fresh)["name"] == "Vacation")
        require(not host.failed)
        return
    if format_gate:
        stage("open a pre-gate vault with the exact fields from 0ff32c3")
        pv("a", "lock")
        legacy_vault = root / "a/keys/a.json"
        vault = json.loads(legacy_vault.read_bytes())
        legacy_fields = ("credential", "path", "dev", "inode", "marker_envelope")
        legacy_vault.write_text(json.dumps({"version": 1, **{k: vault[k] for k in legacy_fields}}))
        (root / "a/data/a/recovery.pte").unlink()
        (root / "a/data/a/format-floor.pte").unlink(missing_ok=True)
        pv("a", "unlock", "--password-stdin", stdin=password)
        stage("migrated journal: both clients can write, read and synchronize")
        host.v2 = True
        doc = record_id("a", "add", "--date", "2026-11-30", stdin=b"agreed format")
        pv("a", "contacts", "enable")
        contact = json.loads(pv("a", "--json", "contacts", "create", stdin=b"Format reader"))["id"]
        pv("a", "sync")
        pv("b", "sync")
        journal("b", [doc])
        pv("b", "lock")
        host.format_status = 401
        pv("b", "unlock", "--password-stdin", stdin=password)
        mark = len(host.paths)
        pv("b", "sync", error=b"E_SYNC_AUTH")
        require(host.methods[mark:] == ["GET"])
        queued = record_id("b", "add", "--date", "2026-12-01", stdin=b"pending locally")
        host.format_status = None
        pv("c", *account("c", "join"), "--code-stdin", stdin=password + code)
        pv("c", "unlock", "--password-stdin", stdin=password)
        module_doc = record_id("c", "test-record-add", "2026-12-01")
        pv("c", "test-record-disable")
        require(queue(root, "c") == [module_doc])
        profile_path = root / "a/data/a/profile.json"
        device_id = uuid.UUID(bytes=bytes(json.loads(profile_path.read_bytes())["device"]))
        seal_tool = Path(bridge_path).with_name("b32-format-record")

        def fixture_record(minimum):
            result = run([seal_tool, profile_path, str(minimum)], input=password)
            require(result.returncode == 0)
            return {"keyVersion": 1, "ciphertext": result.stdout.decode("ascii")}

        def exchange_format(method, payload=None):
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.load_verify_locations(cafile=root / "ca.pem")
            with closing(http.client.HTTPSConnection("127.0.0.1", host.server_port,
                                                     context=context, timeout=5)) as connection:
                headers = {"Authorization": "Bearer " + tokens["a"], "Content-Type": "application/json"}
                connection.request(method, f"{FORMAT_PATH}?deviceId={device_id}",
                                   body=json.dumps(payload).encode() if payload is not None else None,
                                   headers=headers)
                response = connection.getresponse()
                return response.status, json.loads(response.read())

        stage("authenticated raise and stale compare-and-set conflict")
        status, initial = exchange_format("GET")
        require(status == 200 and initial["revision"] == 1 and initial["record"]["keyVersion"] == 1)
        decoded = run([seal_tool, profile_path, "read", initial["record"]["ciphertext"]], input=password)
        require(decoded.returncode == 0 and decoded.stdout.strip() == b"5")
        # The wrapper supplies an older-capability build to exercise the
        # transition before the synthetic writer raises it a second time.
        zero_cli = os.environ.get("PRIVATALE_TEST_FORMAT_ZERO_CLI")
        if zero_cli:
            stop(agents["b"])
            commands["b"][0] = zero_cli
            agents["b"] = start_agent("b")
            pv("b", "unlock", "--password-stdin", stdin=password)
            pv("b", "add", "--date", "2026-12-01", stdin=b"refused", error=b"E_FORMAT_OUTDATED")
            mark = len(host.paths)
            pv("b", "sync", error=b"E_FORMAT_OUTDATED")
            require(all(method == "GET" for method in host.methods[mark:]))
            require(pv("b", "show", queued).strip() == b"pending locally")
            stop(agents["b"])
            commands["b"][0] = cli
            agents["b"] = start_agent("b")
            pv("b", "unlock", "--password-stdin", stdin=password)
        future = fixture_record("next")
        status, raised = exchange_format("POST", {"expectedRevision": initial["revision"], "record": future})
        require(status == 200 and raised == {"revision": 2, "record": future})
        lower = fixture_record("baseline")
        require(exchange_format("POST", {"expectedRevision": 0, "record": lower})[0] == 409)
        require(exchange_format("GET") == (200, raised))

        stage("rotation checks the format before mutating the account")
        mark = len(host.paths)
        pv("b", "rotate-key", error=b"E_FORMAT_OUTDATED")
        require(list(zip(host.methods[mark:], host.paths[mark:])) == [("GET", FORMAT_PATH)])

        stage("sync checks before sending any queued item")
        mark = len(host.paths)
        pv("b", "sync", error=b"E_FORMAT_OUTDATED")
        require(list(zip(host.methods[mark:], host.paths[mark:])) == [("GET", FORMAT_PATH)])
        journal("b", [doc, queued])
        require(pv("b", "show", queued).strip() == b"pending locally")
        pv("b", "add", "--date", "2026-12-01", stdin=b"refused", error=b"E_FORMAT_OUTDATED")

        stage("a paused module release checks before sending pending changes")
        mark = len(host.paths)
        pv("c", "modules-release", "--sync", "test-record", error=b"E_FORMAT_OUTDATED")
        require(list(zip(host.methods[mark:], host.paths[mark:])) == [("GET", FORMAT_PATH)])
        require(queue(root, "c") == [module_doc])

        stage("unlock discovers the new floor before the first local edit")
        pv("a", "lock")

        def journal_databases():
            store = root / "a/data/a/store"
            return {name: hashlib.sha256((store / name).read_bytes()).digest()
                    for name in ("state.db", "mailbox.db")}

        before = journal_databases()
        pv("a", "unlock", "--password-stdin", stdin=password)
        pv("a", "rm", doc, error=b"E_FORMAT_OUTDATED")
        journal("a", [doc])
        require(pv("a", "show", doc).strip() == b"agreed format")
        mark = len(host.paths)
        contacts_page = json.loads(pv("a", "--json", "contacts", "list"))["items"]
        require([item["id"] for item in contacts_page] == [contact])
        person = json.loads(pv("a", "--json", "contacts", "show", contact))
        require(list(person["fields"]["name"].values()) == ["Format reader"])
        require(len(host.paths) == mark and journal_databases() == before)

        stage("floor survives agent restart, replay, disappearance and tampering")
        forged = dict(future)
        text = forged["ciphertext"]
        forged["ciphertext"] = text[:-6] + ("A" if text[-6] != "A" else "B") + text[-5:]
        # Losing the optional vault field must not undo the authenticated floor.
        vault_path = root / "b/keys/b.json"
        current_vault = json.loads(vault_path.read_bytes())
        del current_vault["account_format"]
        vault_path.write_text(json.dumps(current_vault))
        for reply in ({"revision": 0, "record": None}, initial, {"revision": 3, "record": lower}, {"revision": 4, "record": forged}):
            host.format_override = reply
            stop(agents["b"])
            agents["b"] = start_agent("b")
            pv("b", "unlock", "--password-stdin", stdin=password)
            pv("b", "rm", queued, error=b"E_FORMAT_OUTDATED")
            journal("b", [doc, queued])
        require(not host.failed)
        return
    if backup:
        stage("account backup on two devices and pending history guards")
        host.v2 = True
        pv("a", "contacts", "enable")
        contact = json.loads(pv("a", "--json", "contacts", "create", stdin=b"Backup Example"))["id"]
        pv("a", "finance", "enable")
        finance_account = json.loads(pv("a", "--json", "finance", "account", "Cash",
                                        "--currency", "EUR", "--scale", "2"))["id"]
        attachment = root / "backup-attachment.txt"
        attachment.write_bytes(b"synthetic attachment from an account profile")
        restore_root = root / "backup-preview"
        network = len(host.paths)
        originals = {}
        for device in ("a", "b"):
            require((root / device / "data" / device / "recovery.pte").is_file())
            # Same account and recovery code, independent local vault receipts.
            require(json.loads(pv(device, "--json", "status"))["lastBackupAt"] is None)
            doc = record_id(device, "add", "--date", "2026-11-30", stdin=b"synthetic account entry")
            aid = pv(device, "attachment", "add", doc, attachment).decode().strip()
            destination = root / f"{device}.ptb"
            receipt = json.loads(pv(device, "--json", "backup", "create", "--out", destination))
            info = json.loads(pv(device, "--json", "backup", "info", destination, "--code-stdin",
                                 stdin=code))
            expected_modules = ["contacts", "finance", "journal"] if device == "a" else ["journal"]
            require(info["modules"] == expected_modules and info["documentCount"] == len(expected_modules)
                    and info["createdAt"] == receipt["createdAt"])
            verification = json.loads(pv(device, "--json", "backup", "verify", destination, "--code-stdin",
                                         stdin=code))
            require(verification["verified"] and verification["modules"] == expected_modules
                    and verification["documentCount"] == len(expected_modules)
                    and verification["includedAttachmentCount"] == 1
                    and not verification["omittedAttachments"])
            preview = run([cli, "--json", "--data-dir", restore_root / "data",
                           "--key-dir", restore_root / "keys", "--runtime-dir", restore_root / "run",
                           "restore", destination, "--dry-run", "--code-stdin", "--profile", "new"],
                          input=code)
            require(preview.returncode == 0)
            require(json.loads(preview.stdout) == dict(verification, dryRun=True, profile="new"))
            require(not restore_root.exists())
            require(len(host.paths) == network)
            if device == "b":
                pv(device, "lock")
                pv(device, "profile", "restore", "--password-stdin", stdin=password)
                pv(device, "unlock", "--password-stdin", stdin=password)
                # Restoring this account profile preserves the account. Its
                # unlock checks the gate; backup operations stay offline.
                require(list(zip(host.methods[network:], host.paths[network:]))
                        == [("GET", FORMAT_PATH)])
                network = len(host.paths)
                restored_status = json.loads(pv(device, "--json", "status"))
                require(restored_status["lastBackupId"] == receipt["backupId"]
                        and restored_status["lastBackupAt"] == receipt["createdAt"])
            originals[device] = (doc, aid)
        require(len(host.paths) == network)

        stage("restore pre- and post-rotation archives")
        older_doc, older_aid = originals["a"]
        data_root = root / "a/data"
        original_profile = json.loads((data_root / "a/profile.json").read_bytes())
        original_blob, = (p for p in (data_root / "a/media" / older_doc).iterdir()
                          if re.fullmatch("[0-9a-f]{32}", p.name))
        # Populate the previous layout, then let the production migrator
        # create and verify the actual pair used by the recovery rehearsal.
        stop(agents["a"])
        legacy_pair = root / "synthetic-layout-three"
        fixture = Path(cli).parent / "examples/b32-legacy-pair"
        require(run([fixture, data_root / "a", legacy_pair], input=password).returncode == 0)
        store = data_root / "a/store"
        for name in ("state.db", "mailbox.db"):
            shutil.copyfile(legacy_pair / name, store / name)
        agents["a"] = start_agent("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        retained = store / ".pre-migration"
        require((retained / "version").read_text().strip() == "3")
        previous_pair = root / "pre-migration-pair"
        previous_pair.mkdir(mode=0o700)
        for name in ("state.db", "mailbox.db"):
            shutil.copy2(retained / name, previous_pair / name)
        pv("a", "rotate-key")
        editor = root / "backup-edit.sh"
        editor.write_text('printf %s "edited after rotation" > "$1"\n')
        edited = run([*commands["a"], "edit", older_doc], env=dict(env, VISUAL="/bin/sh " + str(editor)))
        require(edited.returncode == 0)
        new_doc = record_id("a", "add", "--date", "2005-06/2006", stdin=b"after rotation")
        new_contact = json.loads(pv("a", "--json", "contacts", "create", stdin=b"After Rotation"))["id"]
        pv("a", "finance", "income", finance_account, "1.25")
        newer = root / "after-rotation.ptb"
        pv("a", "backup", "create", "--out", newer)

        def restore_profile(name, archive):
            commands[name] = [cli, "--profile", name, *commands["a"][3:]]
            before = len(host.paths)
            report = json.loads(pv(name, "--json", "restore", archive, "--headless",
                                   "--password-stdin", "--code-stdin", stdin=password + code))
            require(report["restored"] and report["profile"] == name and not report["dryRun"])
            agents[name] = start_agent(name)
            pv(name, "unlock", "--password-stdin", stdin=password)
            pv(name, "profile", "verify-recovery", "--code-stdin", stdin=code)
            pv(name, "sync", error=b"E_NO_ACCOUNT")
            require(len(host.paths) == before)
            return report

        for name, archive, after_rotation in (("older", root / "a.ptb", False), ("newer", newer, True)):
            report = restore_profile(name, archive)
            require(report["modules"] == ["contacts", "finance", "journal"])
            restored_profile = json.loads((data_root / name / "profile.json").read_bytes())
            require(restored_profile["owner"] == original_profile["owner"])
            require(all(restored_profile[field] != original_profile[field]
                        for field in ("device", "store_id", "credential")))
            restored_blob = data_root / name / "media" / older_doc / original_blob.name
            require(restored_blob.read_bytes() == original_blob.read_bytes())
            if after_rotation:
                require({"id": new_doc, "date": "2005-06/2006"} in json.loads(pv(name,"list","--json","--fields","id,date"))["items"])
            expected_text = b"edited after rotation" if after_rotation else b"synthetic account entry"
            require(pv(name, "show", older_doc).strip() == expected_text)
            journal(name, [older_doc, new_doc] if after_rotation else [older_doc])
            people = json.loads(pv(name, "--json", "contacts", "list"))["items"]
            require({person["id"] for person in people} == ({contact, new_contact} if after_rotation else {contact}))
            balance = json.loads(pv(name, "--json", "finance", "balance", finance_account))
            require(balance["balance"] == ("1.25" if after_rotation else "0.00"))
            out = root / f"{name}-attachment.txt"
            pv(name, "attachment", "get", older_doc, older_aid, "--out", out)
            require(out.read_bytes() == attachment.read_bytes())

        stage("archive a rolled-back account database offline and restore it into a new profile")
        stop(agents["a"])
        rollback = root / "migration-recovery"
        scratch_profile = rollback / "data/recovered"
        scratch_profile.mkdir(parents=True, mode=0o700)
        (rollback / "data").chmod(0o700)
        for name in ("profile.json", "recovery.pte"):
            shutil.copy2(data_root / "a" / name, scratch_profile / name)
        for name in ("modules", "media"):
            shutil.copytree(data_root / "a" / name, scratch_profile / name)
        shutil.copytree(previous_pair, scratch_profile / "store")
        agents["a"] = start_agent("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        commands["recovered"] = [cli, "--profile", "recovered", "--data-dir", rollback / "data",
                                 "--key-dir", rollback / "keys", "--runtime-dir", runtime_root / "recovered"]
        before = len(host.paths)
        agents["recovered"] = start_agent("recovered")
        pv("recovered", "profile", "restore", "--password-stdin", "--code-stdin", stdin=password + code)
        pv("recovered", "unlock", "--password-stdin", stdin=password)
        pv("recovered", "sync", error=b"E_NO_ACCOUNT")
        recovered_archive = root / "before-migration.ptb"
        pv("recovered", "backup", "create", "--out", recovered_archive)
        require(restore_profile("from-migration", recovered_archive)["includedAttachmentCount"] == 1)
        journal("from-migration", [older_doc])
        require(pv("from-migration", "show", older_doc).strip() == b"synthetic account entry")
        restored_media = root / "migration-recovered-attachment.txt"
        pv("from-migration", "attachment", "get", older_doc, older_aid, "--out", restored_media)
        require(restored_media.read_bytes() == attachment.read_bytes())
        require(len(host.paths) == before)

        stage("deny original owner and link restored omissions to another owner")
        mark = len(host.paths)
        link_a = list(account("a", "link"))
        link_a.remove("--headless")
        pv("older", *link_a, "--existing", "--code-stdin", stdin=password + code,
           error=b"E_RESTORE_SAME_ACCOUNT")
        require(host.paths[mark:] == ["/keys/v1/enrollment"] and host.methods[mark:] == ["GET"])

        omitted = root / "account-omitted.ptb"
        pv("a", "backup", "create", "--out", omitted, "--no-attachments")
        report = restore_profile("omitted", omitted)
        require(report["omittedAttachmentCount"] == 1 and report["includedAttachmentCount"] == 0)
        link_other = list(account("work", "link"))
        link_other.remove("--headless")
        linked_code = pv("omitted", *link_other, stdin=password)
        require(pv("omitted", "account", "link-confirm", "--password-stdin", "--code-stdin",
                   stdin=password + linked_code).strip() == b"linked")
        pv("omitted", "unlock", "--password-stdin", stdin=password)
        require(pv("omitted", "show", older_doc).strip() == b"edited after rotation")
        require(older_aid.encode() in pv("omitted", "--json", "attachment", "list", older_doc))

        stage("archive canaries before account history removal")
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tests" / "oracles"))
        from check_backup_vectors import decrypt_cli_archive

        forgotten = b"accountforgottenarchivecanary"
        purged = b"accountpurgedarchivecanary"
        current = b"surviving account text"
        forget_id = record_id("a", "add", "--date", "2026-12-01", stdin=forgotten)
        purge_id = record_id("b", "add", "--date", "2026-12-01", stdin=purged)
        for device in ("a", "b", "a"):
            pv(device, "sync")
        before = root / "account-before-removal.ptb"
        # Replicated documents can point to media this device has not fetched.
        pv("a", "backup", "create", "--out", before, "--allow-missing")
        saved = before.read_bytes()
        payload = decrypt_cli_archive(code, before)
        require(forgotten in payload and purged in payload)
        editor.write_text('printf %s "surviving account text" > "$1"\n')
        edited = run([*commands["a"], "edit", forget_id], env=dict(env, VISUAL="/bin/sh " + str(editor)))
        require(edited.returncode == 0)
        require(pv("a", "show", forget_id).strip() == current)

        def create(device, name):
            archive = root / f"{name}.ptb"
            receipt = json.loads(pv(device, "--json", "backup", "create", "--out", archive,
                                    "--allow-missing"))
            return archive, receipt

        ordinary, a_receipt = create("a", "account-before-forget")
        require(forgotten in decrypt_cli_archive(code, ordinary))
        _, b_receipt = create("b", "account-before-purge")
        stage("pending history blocks new account backups")
        network = len(host.paths)
        for device, operation, doc, receipt in (
            ("a", "forget", forget_id, a_receipt), ("b", "purge", purge_id, b_receipt)
        ):
            if operation == "forget":
                require(pv(device, "forget", doc).strip() == b"forget-pending")
            else:
                pv(device, "rm", doc)
                pv(device, "purge", doc, "--yes")
            rejected = root / f"{device}-pending.ptb"
            pv(device, "backup", "create", "--out", rejected, "--allow-missing",
               error=b"E_BACKUP_PENDING_HISTORY")
            status = json.loads(pv(device, "--json", "status"))
            require(not rejected.exists() and status["lastBackupId"] == receipt["backupId"]
                    and status["lastBackupAt"] == receipt["createdAt"])
        require(len(host.paths) == network)

        stage("confirmed history removal cleans account archives on both devices")
        for device in ("a", "b", "a"):
            pv(device, "sync")
        for device in ("a", "b"):
            after, _ = create(device, f"{device}-after-removal")
            require(after.read_bytes()[5:21] == saved[5:21])
            payload = decrypt_cli_archive(code, after)
            require(forgotten not in payload and purged not in payload and current in payload
                    and bytes.fromhex(purge_id) not in payload)
            name = f"{device}-privacy"
            restore_profile(name, after)
            require(pv(name, "show", forget_id).strip() == current
                    and purge_id.encode() not in pv(name, "list"))
            mailbox = root / device / "data" / device / "store" / "mailbox.db"
            with closing(sqlite3.connect(mailbox.as_uri() + "?mode=ro", uri=True)) as db:
                # Empty routing records can remain for conflict diagnostics.
                for table in ("outbox", "inbox", "waiting", "unverified", "quarantine", "snapshot_inflight"):
                    row = db.execute(
                        f"SELECT count(*) FROM {table} WHERE length(ciphertext)>0 AND "
                        "(doc=?1 OR (doc=?2 AND epoch<?3))",
                        (bytes.fromhex(purge_id), bytes.fromhex(forget_id), (2).to_bytes(8, "big")),
                    ).fetchone()
                    require(row == (0,))

        stage("old archive still restores with its original recovery code")
        pv("a", "backup", "verify", before, "--code-stdin", stdin=linked_code, error=b"E_BACKUP_AUTH")
        restore_profile("before-privacy", before)
        require(pv("before-privacy", "show", forget_id).strip() == forgotten
                and pv("before-privacy", "show", purge_id).strip() == purged
                and before.read_bytes() == saved)
        return
    if throttle:
        stage("bounded scheduled retry after controlled HTTP 429")
        records = {}
        for i in range(24):
            body = f"synthetic throttle {i}".encode()
            records[record_id("a", "add", "--date", "2026-01-01", stdin=body)] = body
        require(len(records) == 24)
        pv("a", "sync")
        host.b_pulls.clear()
        start = time.monotonic()
        mark = len(host.paths)
        host.pull_error = 429
        pv("b", "sync", "--scheduled", error=b"E_SYNC_UNAVAILABLE")
        attempts = host.paths[mark:].count("/sync/v1/pull")
        require(attempts == 1)
        journal("b", [])
        host.pull_error = 0
        mark = len(host.paths)
        pv("b", "sync", "--scheduled")
        require("/sync/v1/pull" not in host.paths[mark:])
        while not host.b_pulls:
            require(time.monotonic() - start < 100)
            time.sleep(2)
            pv("b", "sync", "--scheduled")
        elapsed = time.monotonic() - start
        recovery_paths = host.paths[mark:]
        require(recovery_paths.count("/sync/v1/pull") == 1)
        require(sorted(i for _, ids in host.b_pulls for i in ids) == sorted(records))
        journal("b", records)
        for doc, body in records.items():
            require(pv("b", "show", doc).rstrip(b"\n") == body)
        pv("b", "sync")
        require(sum(len(ids) for _, ids in host.b_pulls) == len(records))
        print(json.dumps(dict(records=len(records), throttledPulls=attempts,
                              recoveryHttpRequests=len(recovery_paths),
                              recoveryPulls=recovery_paths.count("/sync/v1/pull"), catchupSeconds=round(elapsed,2))))
        return

    if timer:
        stage("manual and scheduled round share the running agent round")
        pv("a","lock")
        before = len(host.paths)
        require(pv("a","sync","--scheduled").strip()==b"waiting" and len(host.paths)==before)
        pv("a","unlock","--password-stdin",stdin=password)
        for first,second in [(["--scheduled"],[]),([],["--scheduled"])]:
            arrived,resume=threading.Event(),threading.Event()
            host.hold_round=arrived,resume
            with subprocess.Popen([*commands["a"],"sync",*first],env=env,stdout=subprocess.PIPE,
                                  stderr=subprocess.PIPE) as child:
                try:
                    require(arrived.wait(8))
                    require(pv("a","sync",*second).strip()==b"running")
                    child.kill()
                    child.wait(timeout=5)
                    require(pv("a","sync",*second).strip()==b"running")
                finally:
                    resume.set()
            pv("a","status")
        doc=record_id("a","add","--date","2026-11-25",stdin=b"scheduled edit")
        pv("a","sync","--scheduled")
        pv("b","sync")
        pv("a","sync","--scheduled")
        pv("b","sync")
        require(pv("b","show",doc).strip()==b"scheduled edit")
        require(sum(ids.count(doc) for _,ids in host.b_pulls)==1)
        stage("transient and persistent journal failures survive restart and manual retry")
        for status,code in [(503,b"E_SYNC_UNAVAILABLE"),(400,b"E_SYNC_PROTOCOL")]:
            host.pull_error=status
            pv("a","sync","--scheduled",error=code)
            host.pull_error=0
            stop(agents["a"])
            agents["a"]=start_agent("a")
            pv("a","unlock","--password-stdin",stdin=password)
            before=len(host.paths)
            pv("a","sync","--scheduled")
            require("/sync/v1/pull" not in host.paths[before:])
            pv("a","sync")
            before=len(host.paths)
            pv("a","sync","--scheduled")
            require("/sync/v1/pull" in host.paths[before:])
        stage("scheduled work and passive diagnostics respect the human inactivity timeout")
        stop(agents["a"])
        agents["a"]=start_agent("a",4)
        pv("a","unlock","--password-stdin",stdin=password)
        deadline=time.monotonic()+12
        while time.monotonic()<deadline:
            state=json.loads(pv("a","doctor"))["agent"]
            if state=="locked":
                break
            pv("a","sync","--scheduled")
            time.sleep(.4)
        require(state=="locked" and pv("a","sync","--scheduled").strip()==b"waiting")
        return

    if memlock:
        import random
        stage("effective agent limits and locked pages during full record exchange")
        status_paths = [Path(f"/proc/{child.pid}/status") for child in agents.values()]
        for status_path in status_paths:
            limits = status_path.with_name("limits").read_text()
            require(re.search(r"^Max locked memory\s+67108864\s+67108864\s+bytes", limits, re.M))
        samples = []
        done = threading.Event()
        def sample_locked():
            while not done.is_set():
                for path in status_paths:
                    samples.append(int(re.search(r"^VmLck:\s+(\d+) kB", path.read_text(), re.M)[1]))
                done.wait(.005)
        monitor = threading.Thread(target=sample_locked)
        monitor.start()
        try:
            body = random.Random(6).randbytes(512*1024).hex().encode()
            doc = record_id("a", "add", "--date", "2026-11-25", stdin=body)
            pv("a", "sync")
            pv("b", "sync")
            require(pv("b", "show", doc).strip() == body)
        finally:
            done.set()
            monitor.join()
        require(0 < max(samples) <= 65536)
        print(f"agent limits 67108864/67108864 bytes; 1048576 bytes delivered; peak VmLck {max(samples)} KiB")
        return

    if replay:
        stage("independent device reads the record after confirmation retry")
        doc = record_id("a", "add", "--date", "2026-11-26", stdin=b"confirmed once")
        pv("a", "sync")
        require(json.loads(pv("b", "sync"))["applied"] == 1)
        require(b"confirmed once" in pv("b", "show", doc))
        require(not host.failed)
        return

    if integration:
        host.v2 = True
        def contact(device,*args,value=None):
            return json.loads(pv(device,"--json","contacts",*args,stdin=value.encode() if value else b""))
        def follow(device, source, *args):
            return json.loads(pv(device,"test-record-open-contact",source,*args))
        def sync(*devices):
            for device in devices:
                pv(device,"sync")
        period = record_id("a", "add", "--date", "2000/2010", stdin=b"interval")
        undated = record_id("a", "add", "--undated", stdin=b"undated")
        sync("a", "b")
        require({"id": period, "date": "2000/2010"} in json.loads(pv("b","list","--json","--fields","id,date"))["items"])
        require({"id": undated, "date": ""} in json.loads(pv("b","list","--undated","--json","--fields","id,date"))["items"])
        stage("different owners and local selection")
        work_code = pv("work",*account("work","create"),stdin=password)
        pv("work","unlock","--password-stdin",stdin=password)
        pv("work","account","confirm","--code-stdin",stdin=work_code)
        for device in tokens:
            pv(device,"test-record-enable")
        contact("a","enable")
        person=contact("a","create",value="Private Example")["id"]
        task=record_id("a","test-record-add","2026-11-25","--contact",person)
        missing=record_id("a","test-record-add","2026-11-25","--contact","ab"*16)
        sync("a","b","work")
        pv("work","test-record-open-contact",task,error=b"E_NOT_FOUND")
        mark=len(host.paths)
        require(follow("b",task)=={"status":"not-enabled"})
        require(follow("b",task)=={"status":"not-enabled"} and mark==len(host.paths))
        require(follow("b",task,"--enable")["contact"]["id"]==person)
        require(follow("b",missing)=={"status":"missing"})
        pv("b","lock")
        pv("b","test-record-open-contact",task,error=b"E_LOCKED")
        require(follow("a",task)["status"]=="available")
        pv("b","unlock","--password-stdin",stdin=password)
        contact("b","disable")
        mark=len(host.paths)
        require(follow("b",task)=={"status":"disabled"} and len(host.paths)==mark)
        require(follow("b",task,"--enable")["status"]=="available")
        stage("late financial selection and group release")
        def fin(device,*args):
            return json.loads(pv(device,"--json","finance",*args))
        fin("a","enable")
        acct=fin("a","account","Cash","--currency","EUR","--scale","2")["id"]
        summary=json.loads(pv("a","sync"))
        require(set(summary["modules"])=={"finance","contacts","test-record"})
        mark=len(host.paths)
        require(set(json.loads(pv("b","sync"))["modules"])=={"contacts","test-record"})
        fin("b","enable")
        sync("b")
        require(fin("b","show",acct)["value"]=="Cash")
        fin("b","disable")
        fin("b","expense",acct,"1")
        contact("b","disable")
        group=json.loads(pv("b","modules-release","--all"))
        require(group=={"contacts":{"status":"released"},"finance":{"status":"skipped","reason":"unsent_changes"}})
        require(json.loads(pv("work","modules-release"))=={})
        require(follow("b",task,"--enable")["status"]=="available")
        stage("offline contact edits survive restart and expired cursor")
        other=contact("b","create",value="Another Example")["id"]
        sync("b","a")
        contact("a","set",person,"phone",value="+1 202 555 0101")
        contact("a","set",person,"email",value="first@example.invalid")
        contact("b","set",person,"email",value="second@example.invalid")
        contact("a","disable")
        agents["a"].kill()
        agents["a"].wait(timeout=5)
        agents["a"]=start_agent("a")
        pv("a","unlock","--password-stdin",stdin=password)
        # Every live contact must have a snapshot before covers can advance.
        for document in (person,other):
            for n in range(203):
                contact("b","set",document,"name",value=f"Example {n}")
            outcome=json.loads(pv("b","sync"))["modules"]["contacts"]
            require(outcome["compacted"]>0)
            sync("b")
        mark=len(host.paths)
        require("contacts" not in json.loads(pv("a","sync"))["modules"])
        disabled_count=len(host.paths)-mark
        host.expired.clear()
        host.checkpoints.clear()
        contact("a","enable")
        sync("a","b")
        require(any(other in ids for _,_,ids in host.checkpoints) and host.expired)
        contact_path=host.checkpoints[-1][0].rsplit("/",1)[0]
        require(not any(path.startswith(contact_path) for path in host.paths[mark:mark+disabled_count]))
        for device in ("a","b"):
            require(list(contact(device,"show",other)["fields"]["name"].values())==["Example 202"])
            require(list(contact(device,"show",person)["fields"]["phone"].values())==["+1 202 555 0101"])
        stage("concurrent resolutions after checkpoint preserve both review choices")
        sync("a","b","a")
        def email_heads(device):
            return contact(device,"show",person)["fields"]["email"]
        heads=email_heads("a")
        require(email_heads("b")==heads and set(heads.values())=={"first@example.invalid","second@example.invalid"})
        for device,choice in zip(("a","b"),sorted(heads)):
            contact(device,"resolve",person,"email","--choose",choice,"--heads",",".join(heads))
        sync("b","a","b")
        resolved=email_heads("a")
        require(email_heads("b")==resolved and set(resolved.values())==set(heads.values()) and set(resolved).isdisjoint(heads))
        contact("a","resolve",person,"email","--choose",min(resolved),"--heads",",".join(resolved))
        sync("a","b")
        require(email_heads("a")==email_heads("b") and len(email_heads("b"))==1)
        contact("a","delete",person)
        sync("a","b")
        require(follow("b",task)=={"status":"deleted"})
        contact("a", "restore", person)
        sync("a", "b")
        require(follow("b", task)["status"] == "available")
        require(json.loads(pv("b","test-record-show",task))["body"]=="test-record")
        stage("journal trash restore propagates to the peer")
        deleted = record_id("a", "add", "--date", "2026-11-26", stdin=b"synthetic journal restore")
        sync("a", "b")
        before = int(time.time())
        pv("a", "rm", deleted)
        after = int(time.time())
        sync("a", "b")
        row, = json.loads(pv("b", "trash", "list", "--json"))["items"]
        retention = 30 * 24 * 60 * 60
        require(row["id"] == deleted and row["deleted"]
                and before + retention <= row["purgeEligibleAt"] <= after + retention)
        pv("a", "trash", "restore", deleted)
        sync("a", "b", "a", "b")
        require(b"synthetic journal restore" in pv("b", "show", deleted))
        require(json.loads(pv("b", "trash", "list", "--json"))["items"] == [])
        require(not next(row for row in json.loads(pv("b", "list")) if row["id"] == deleted)["deleted"])
        require(not host.failed)
        return

    def module_export(label, name, attachments=False):
        oracle = Path(__file__).resolve().parents[1] / "tests/oracles/export_json_v1_oracle.py"
        folder = root / (name+"-directory")
        single = root / (name+"-bundle")
        options = ["--json", "export", "--yes", "--module", label]
        if attachments:
            options.append("--attachments")
        pv("a", *options, folder)
        pv("a", *options, "--include-sensitive", "--single-file", single)
        require(run([sys.executable, "-I", oracle, folder, single]).returncode == 0)
        data = json.loads(single.read_bytes())
        require(data["manifest"] == json.loads((folder/"manifest.json").read_bytes()))
        for row in data.get("entriesByModule", {}).get(label, []):
            require(row == json.loads((folder/label/(row["id"]+".json")).read_bytes()))
        for name, blob in data["files"].items():
            require((folder/name).read_bytes() == bytes.fromhex(blob))
        return data

    if contacts:
        host.v2 = True

        def contact(device, *args, value=None, error=None):
            output = pv(device, "--json", "contacts", *args,
                        stdin=value.encode() if value is not None else b"", error=error)
            return json.loads(output) if output else None

        def restart(device):
            agents[device].wait(timeout=5)
            agents[device] = start_agent(device)
            pv(device, "unlock", "--password-stdin", stdin=password)

        if relations:
            stage("contact relationships across two profiles")
            for device in tokens:
                if not standalone:
                    pv(device,"journal-disable")
                contact(device,"enable")
            person, other = [contact("a","create",value=name)["id"] for name in ("Casey Example","Riley Example")]
            def exchange(sender, receiver):
                pv(sender,"sync")
                pv(receiver,"sync")
            contact("a","link",person,other)
            exchange("a","b")
            require(contact("b","show",person)["links"]=={other:"available"})
            require(contact("b","list","--tag","contact-"+other)["items"] == [])
            contact("b","unlink",person,other)
            exchange("b","a")
            require(contact("a","show",person)["links"]=={})
            contact("a","link",person,other)
            exchange("a","b")
            contact("b","delete",other)
            exchange("b","a")
            for device in tokens:
                row=contact(device,"show",person)
                require(row["links"]=={other:"deleted"} and not row["deleted"])
                require(contact(device,"show",other)["deleted"])
            if standalone:
                require(run([*commands["a"],"add"]).returncode != 0)
                require(not any(path.startswith(("/sync/v1/","/blobs/v1/")) and path not in ("/sync/v1/account", FORMAT_PATH) for path in host.paths))
            require(not host.failed)
            return

        stage("contact initialization and independent fields")
        for device in tokens:
            pv(device, "journal-disable")
            contact(device, "enable")
        person = contact("a", "create", value="Casey Example")["id"]
        pv("a", "sync")
        pv("b", "sync")
        email, phone = "casey@example.invalid", "+1 202 555 0100"
        before = len(host.paths)
        contact("a", "set", person, "email", value=email)
        contact("b", "set", person, "phone", value=phone)
        require(len(host.paths) == before)
        for device in ("a", "b", "a"):
            pv(device, "sync")
        merged = contact("a", "show", person)
        require(contact("a","show",person,"--show-sensitive") == merged)
        listed = contact("a","list","--show-sensitive")["items"]
        require(listed == contact("a","list")["items"])
        require(merged == contact("b", "show", person) and not merged["needsReview"])
        require(list(merged["fields"]["email"].values()) == [email]
                and list(merged["fields"]["phone"].values()) == [phone])

        stage("concurrent email choices across interrupted pull and restart")
        emails = {"a":"left@example.invalid", "b":"right@example.invalid"}
        before = len(host.paths)
        for device, value in emails.items():
            contact(device, "set", person, "email", value=value)
        require(len(host.paths) == before)
        pv("a", "sync")
        host.crash_before_pull_reply = agents["b"]
        require(run([*commands["b"], "sync"]).returncode != 0 and host.crash_before_pull_reply is None)
        restart("b")
        for device in ("b", "a", "b"):
            pv(device, "sync")
        conflict = contact("a", "show", person)
        for device in tokens:
            agents[device].kill()
            restart(device)
            before = len(host.paths)
            row = contact(device, "show", person)
            require(row == conflict and row["needsReview"])
            require(set(row["fields"]["email"].values()) == set(emails.values())
                    and list(row["fields"]["phone"].values()) == [phone])
            require([(r["id"],r["needsReview"]) for r in contact(device,"list")["items"]] == [(person,True)])
            require(len(host.paths) == before)
        stage("explicit choice with stale review rejected")
        export = module_export("contacts", "concurrent-contacts")
        records = {r["id"]: r for r in export["entriesByModule"]["contacts"]}
        require(records[person]["fields"] == conflict["fields"] and records[person]["needsReview"])
        choices = conflict["fields"]["email"]
        selected = next(key for key,value in choices.items() if value == emails["b"])
        contact("a","set",person,"email",value="stale@example.invalid",error=b"E_CONFLICT")
        contact("a","resolve",person,"email","--choose",selected,"--heads",selected,error=b"E_CONFLICT")
        contact("a","resolve",person,"email","--choose",selected,"--heads",",".join(choices))
        for device in tokens:
            pv(device,"sync")
            row = contact(device,"show",person)
            require(not row["needsReview"] and list(row["fields"]["email"].values()) == [emails["b"]]
                    and list(row["fields"]["phone"].values()) == [phone])
        stage("contact restore preserves fields and outgoing links")
        related = contact("a", "create", value="Related Example")["id"]
        contact("a", "link", person, related)
        expected = contact("a", "show", person)
        contact("a", "delete", person)
        pv("a", "sync")
        pv("b", "sync")
        require(contact("b", "show", person)["deleted"])
        contact("b", "restore", person)
        contact("b", "restore", person)
        pv("b", "sync")
        pv("a", "sync")
        require(contact("a", "show", person) == expected == contact("b", "show", person))
        require(not host.failed)
        return

    if finance:
        stage("financial accounts and exact transfer")
        host.v2 = True
        def fin(p, *args, **kw):
            data = pv(p, "--json", "finance", *args, **kw)
            return json.loads(data) if data else None

        for device in tokens:
            fin(device, "enable")
        def new_account(name, currency):
            return fin("a", "account", name, "--currency", currency, "--scale", "2")["id"]
        left, right = new_account("A", "EUR"), new_account("B", "EUR")
        usd = new_account("C", "USD")
        fin("a", "transfer", left, usd, "10", error=b"E_CURRENCY")
        if not bench:
            pv("a","sync")
            pv("b","sync")
            host.fin_results.clear()
        transfer = fin("a", "transfer", left, right, "10")["id"]
        if bench:
            stage("3,000 small financial postings and peer catch-up")
            for _ in range(3000):
                fin("a", "income", left, "0.01")
            pv("a", "sync")
            sampled = []
            done = threading.Event()
            def sample():
                while not done.is_set():
                    for child in agents.values():
                        status = Path(f"/proc/{child.pid}/status").read_text()
                        sampled.append(int(re.search(r"^VmLck:\s+(\d+) kB", status, re.M)[1]))
                    done.wait(.025)
            monitor = threading.Thread(target=sample)
            monitor.start()
            try:
                began = time.monotonic()
                result = json.loads(pv("b", "sync"))
                elapsed = time.monotonic() - began
            finally:
                done.set()
                monitor.join()
            applied = result["modules"]["finance"]["applied"]
            print(f"records={applied} round_seconds={elapsed:.3f} ms_per_record={1000*elapsed/applied:.3f} "
                  f"max_wire_bytes={host.max_wire} peak_sampled_locked_KiB={max(sampled)}", flush=True)
            require(applied == 3004 and elapsed/applied <= .1 and 0 < host.max_wire <= 65536
                    and 0 < max(sampled) <= 65536)
            require(fin("b", "balance", left)["balance"] == "20.00")
            return

        stage("agent death after remote commit and duplicate on retry")
        host.crash_after_push = agents["a"]
        require(run([*commands["a"], "sync"]).returncode != 0 and host.crash_after_push is None)
        agents["a"].wait(timeout=5)
        agents["a"] = start_agent("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        pv("a", "sync")
        stored = {(r["itemId"],r["seq"]) for r in host.fin_results if r["status"]=="stored"}
        duplicate = {(r["itemId"],r["seq"]) for r in host.fin_results if r["status"]=="duplicate"}
        require(len(stored)==1 and duplicate == stored)
        pv("b", "sync")
        def balances(p, amount):
            require(fin(p,"balance",left)["balance"] == "-" + amount)
            require(fin(p,"balance",right)["balance"] == amount)
        for device in tokens:
            balances(device,"10.00")
        stage("opposite local arrival order and explicit selection")
        mark = len(host.paths)
        tips = [fin(device,"correct",transfer,value,"--base",transfer)["agreedVersion"]
                for device,value in (("a","12"),("b","15"))]
        require(len(host.paths)==mark)
        for device in ("b","a","b"):
            pv(device,"sync")
        for device in tokens:
            row = fin(device,"show",transfer)
            require(row["needsReview"] and row["agreedVersion"]==transfer
                    and {h["value"] for h in row["heads"]}=={"12.00","15.00"})
            balances(device,"10.00")
        require(fin("a","show",transfer,"--show-sensitive") == fin("a","show",transfer))
        require(fin("a","balance",left,"--show-sensitive") == fin("a","balance",left))
        listed = fin("a","list","--show-sensitive")["items"]
        require(listed == fin("a","list")["items"])
        export = module_export("finance", "concurrent-finance")
        records = {r["id"]: r for r in export["entriesByModule"]["finance"]}
        require(records[transfer]["heads"] == sorted(tips) and records[transfer]["agreedVersion"] == transfer)
        require({records[transfer]["versions"][tip]["value"] for tip in tips} == {"12.00", "15.00"})
        fin("a","resolve",transfer,"--choose",tips[0],"--heads",tips[0],error=b"E_CONFLICT")
        fin("a","resolve",transfer,"--choose",tips[0],"--heads",",".join(tips))
        for device in tokens:
            pv(device,"sync")
            balances(device,"12.00")
            require(not fin(device,"show",transfer)["needsReview"])
        stage("financial expense with an encrypted receipt and local release")
        expense = fin("a","--tag","receipt","--date","2026-01-04","expense",left,"0.01")["id"]
        items = fin("a","list","--tag","receipt","--since","2026-01-04","--until","2026-01-04")["items"]
        require([row["id"] for row in items]==[expense])
        receipt = root/"synthetic-receipt"
        receipt.write_bytes(b"synthetic receipt\x00\xff")
        def attach(device, *args):
            return pv(device,"attachment","--module","finance",*args)
        aid = attach("a","add",expense,receipt).decode().strip()
        data = module_export("finance", "expense-receipt", attachments=True)
        require(data["files"]["finance/"+expense+"-"+aid+".bin"] == receipt.read_bytes().hex())
        fin("a","disable")
        disabled = module_export("finance", "disabled-finance")
        require(disabled["manifest"]["disabledModules"] == ["finance"] and not disabled.get("entriesByModule"))
        require(json.loads(pv("a","modules-release","finance"))["finance"]["reason"]=="unsent_changes")
        preview=json.loads(pv("a","modules-release","--sizes"))
        require(set(preview)=={"finance"} and preview["finance"]["localBytes"]>receipt.stat().st_size)
        # Stop just this fixture's listening socket. Keep the same bridge state
        # and restore the same TLS endpoint after the offline attempt.
        host.shutdown()
        thread.join()
        host.server_close()
        try:
            unavailable=json.loads(pv("a","modules-release","--sync","finance"))["finance"]
            require(unavailable["status"]=="skipped" and fin("a","show",expense)["value"]=="0.01")
        finally:
            listener=socket.socket(host.address_family,host.socket_type)
            host.socket=tls.wrap_socket(listener,server_side=True)
            host.server_bind()
            host.server_activate()
            thread=threading.Thread(target=host.serve_forever)
            thread.start()
            stack.callback(thread.join)
            stack.callback(host.shutdown)
        host.fail_stream_list=True
        refused=json.loads(pv("a","modules-release","--sync","finance"))["finance"]
        require(refused["status"]=="skipped" and fin("a","show",expense)["value"]=="0.01")
        host.fail_stream_list=False
        host.refuse_media_confirmation = True
        refused=json.loads(pv("a","modules-release","--sync","finance"))["finance"]
        require(refused["status"]=="skipped")
        require(fin("a","show",expense)["value"]=="0.01")
        attach("a","get",expense,aid,"--out",root/"retained")
        require((root/"retained").read_bytes()==receipt.read_bytes())
        host.refuse_media_confirmation = False
        result=json.loads(pv("a","modules-release","--sync","finance"))["finance"]
        stage("financial release " + result.get("reason",result["status"]))
        require(result["status"]=="released")
        require("finance" not in json.loads(pv("a","sync")).get("modules",{}))
        pv("b","sync")
        require(fin("b","balance",left)["balance"]=="-12.01")
        attach("b","get",expense,aid,"--out",root/"receipt-b")
        require((root/"receipt-b").read_bytes()==receipt.read_bytes())
        fin("a","enable")
        attach("a","get",expense,aid,"--out",root/"receipt-a")
        require((root/"receipt-a").read_bytes()==receipt.read_bytes())
        fin("a","disable")
        host.refuse_media_confirmation=True
        reconfirm=json.loads(pv("a","modules-release","--sync","finance"))["finance"]
        require(reconfirm=={"status":"skipped","reason":"E_RELEASE_FILE"})
        require(fin("a","show",expense)["value"]=="0.01")
        require(not host.failed)
        return

    if three:
        stage("three independent selections and mixed group release")
        host.v2 = True
        labels = ["test-record", "test-record-2", "test-record-3"]
        docs = {label: record_id("a", "test-record-add", "2026-11-26", "--module", label, expect_upgrade_warning=True)
                for label in labels}
        require(set(json.loads(pv("a", "sync"))["modules"]) == set(labels))
        for label in labels[:2]:
            pv("b", "test-record-enable", "--module", label)
        offset = len(host.paths)
        result = json.loads(pv("b", "sync"))["modules"]
        require(set(result) == set(labels[:2]))
        require(all(row["applied"] == 1 and row["parked"] == 0 for row in result.values()))
        early = host.paths[offset:]
        require(not (root / "b/data/b/modules" / labels[2]).exists())
        pv("b", "test-record-enable", "--module", labels[2])
        result = json.loads(pv("b", "sync"))["modules"]
        require(result[labels[2]]["applied"] == 1 and result[labels[2]]["parked"] == 0)
        third_pull, = [path for path, ids in host.b_pulls if docs[labels[2]] in ids]
        require(not any(third_pull.rsplit("/", 1)[0] in path for path in early))
        for label in labels:
            require(json.loads(pv("b", "test-record-show", docs[label], "--module", label))["body"] == "test-record")
        for label in labels[:2]:
            pv("a", "test-record-disable", "--module", label)
        doc = docs[labels[1]]
        revision = json.loads(pv("a", "test-record-show", doc, "--module", labels[1]))["revision"]
        pv("a", "test-record-edit", doc, "--revision", str(revision), "--module", labels[1], stdin=b"held")
        offset = len(host.paths)
        require(set(json.loads(pv("a", "modules-release"))) == set(labels[:2]))
        require(json.loads(pv("b", "modules-release")) == {})
        require(len(host.paths) == offset)
        result = json.loads(pv("a", "modules-release", "--all"))
        require(result == {labels[0]: {"status": "released"},
                           labels[1]: {"status": "skipped", "reason": "unsent_changes"}})
        second_pull, = [path for path, ids in host.b_pulls if doc in ids]
        require(not any(second_pull.rsplit("/", 1)[0] in path for path in host.paths[offset:]))
        require(json.loads(pv("a", "test-record-show", doc, "--module", labels[1]))["body"] == "held")
        stage("release of a clean paused module with the HTTPS listener stopped")
        pv("a", "test-record-disable", "--module", labels[2])
        host.shutdown()
        host.server_close()
        offline = json.loads(pv("a", "modules-release", labels[2]))[labels[2]]
        require(offline["status"] == "skipped" and offline["reason"])
        require(json.loads(pv("a", "test-record-show", docs[labels[2]], "--module", labels[2]))["body"] == "test-record")
        require(not host.failed)
        return

    if stale_module:
        stage("restored module directory with an unattempted edit")
        host.v2 = True
        doc = record_id("a", "test-record-add", "2026-11-26", "--with-file")
        stop(agents["a"])
        directory = root / "a/data/a/modules/test-record"
        backup = root / "old-module"
        shutil.copytree(directory, backup)
        agents["a"] = start_agent("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        pv("a", "sync")
        revision = json.loads(pv("a", "test-record-show", doc))["revision"]
        pv("a", "test-record-edit", doc, "--revision", str(revision), stdin=b"later revision")
        pv("a", "sync")
        record_id("b", "test-record-add", "2026-11-27")
        pv("b", "sync")
        require(json.loads(pv("b", "test-record-show", doc))["body"] == "later revision")
        stop(agents["a"])
        directory.rename(root / "current-module")
        backup.rename(directory)
        agents["a"] = start_agent("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        offset = len(host.paths)
        pv("a", "sync", error=b"E_RESTORE_REQUIRED")
        require("/sync/v2/streams" in host.paths[offset:])
        require(all(method == "GET" for method, path in zip(host.methods[offset:], host.paths[offset:])
                    if "/v2/" in path))
        require(queue(root, "a") == [doc])
        require(json.loads(pv("b", "test-record-show", doc))["body"] == "later revision")
        require(not host.failed)
        return

    if selection:
        stage("paused journal after restart and independent profile locks")
        host.v2 = True
        pv("a", "journal-disable")
        doc = record_id("a", "add", "--date", "2026-11-26", stdin=b"queued journal")
        module = record_id("a", "test-record-add", "2026-11-26")
        pv("a", "lock")
        pv("a", "show", doc, error=b"E_LOCKED")
        journal("b", [])
        stop(agents["a"])
        agents["a"] = start_agent("a")
        pv("a", "unlock", "--password-stdin", stdin=password)
        offset = len(host.paths)
        summary = json.loads(pv("a", "sync"))
        paths = host.paths[offset:]
        require(summary["main"]["pushed"] == 0 and summary["modules"]["test-record"]["pushed"] == 1)
        require(not any(path.startswith(("/sync/v1/", "/blobs/v1/")) for path in paths if path != FORMAT_PATH))
        require("/keys/v1/envelopes" in paths and "/devices/v1/binding" in paths)
        for agent in agents.values():
            status = Path(f"/proc/{agent.pid}/status").read_text()
            locked = int(re.search(r"^VmLck:\s+(\d+) kB", status, re.M).group(1))
            require(0 < locked <= 65536)
        pv("b", "sync")
        journal("b", [])
        require(b"queued journal" in pv("a", "show", doc))
        pv("a", "journal-enable")
        require(json.loads(pv("a", "sync"))["main"]["pushed"] == 1)
        require(json.loads(pv("a", "sync"))["main"]["pushed"] == 0)
        require(json.loads(pv("b", "sync"))["applied"] == 1)
        require(pv("b", "show", doc) == pv("a", "show", doc))
        require(json.loads(pv("a", "test-record-show", module))["body"] == "test-record")
        require(not host.failed)
        return

    if legacy:
        stage("historical journal client against shared log quota")
        host.v2 = True
        module_doc = record_id("a", "test-record-add", "2026-11-26")
        mailbox = root / "a/data/a/modules/test-record/mailbox.db"
        with closing(sqlite3.connect(mailbox.as_uri() + "?mode=ro", uri=True)) as db:
            item_size, = db.execute("SELECT length(ciphertext) FROM outbox").fetchone()
        quota_file.write_text(str(item_size))
        require(json.loads(pv("a", "sync"))["modules"]["test-record"]["pushed"] == 1)
        offset = len(host.paths)
        old_doc = record_id("b", "add", "--date", "2026-11-27", stdin=b"legacy queued text")
        pv("b", "sync", error=b"E_SYNC_QUOTA")
        require(b"legacy queued text" in pv("b", "show", old_doc))
        journal("b", [old_doc])
        quota_file.write_text(str(64 * 1024 * 1024))
        require(json.loads(pv("b", "sync"))["pushed"] == 1)
        require(json.loads(pv("b", "sync"))["pushed"] == 0)
        require(not any("/v2/" in path for path in host.paths[offset:]))
        require(json.loads(pv("a", "sync"))["main"]["applied"] == 1)
        require(pv("a", "show", old_doc) == pv("b", "show", old_doc))
        require(json.loads(pv("a", "test-record-show", module_doc))["body"] == "test-record")
        require(not host.failed)
        return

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

    def require_no_module_exchange(offset):
        # The selected journal discovers the inherited tags catalog at account scope.
        requests = zip(host.methods[offset:], host.paths[offset:], strict=True)
        require(all((method, path) == ("GET", "/sync/v2/streams")
                    for method, path in requests if "/v2/" in path))

    stage("disabled module survives agent restart with an unsent edit")
    def saved(p):
        return json.loads(pv(p, "test-record-show", original))

    before = saved("b")
    pv("a", "test-record-edit", original, "--revision", str(saved("a")["revision"]),
       stdin=b"Unsent module edit")
    require(queue(root, "a") == [original])
    pending = pending_state(root, "a")
    offset = len(host.paths)
    pv("a", "test-record-disable")
    stop(agents["a"])
    agents["a"] = start_agent("a")
    pv("a", "unlock", "--password-stdin", stdin=password)
    third = record_id("a", "add", "--date", "2026-11-28", stdin=b"Journal while disabled")
    require(json.loads(pv("a", "sync"))["pushed"] == 1)
    require(json.loads(pv("a", "sync"))["pushed"] == 0)
    require("/sync/v1/push" in host.paths[offset:])
    require_no_module_exchange(offset)
    require(pending_state(root, "a") == pending)
    result = json.loads(pv("b", "sync"))
    require(result["main"]["applied"] == 1 and result["modules"]["test-record"]["received"] == 0)
    require(pv("a", "show", third) == pv("b", "show", third) and saved("b") == before)

    pv("a", "test-record-check-release", error=b"E_RELEASE_PENDING")
    require(pending_state(root, "a") == pending)

    stage("group release skips pending edits before making a request")
    offset = len(host.paths)
    blocked = {"test-record": {"status": "skipped", "reason": "unsent_changes"}}
    require(json.loads(pv("a", "modules-release")) == blocked)
    require(json.loads(pv("a", "modules-release", "--all")) == blocked)
    require(json.loads(pv("b", "modules-release")) == {})
    require(len(host.paths) == offset and pending_state(root, "a") == pending)

    stage("paused edits fold into one change after restart")
    for body in (b"intermediate edit", b"final paused edit"):
        pv("a", "test-record-edit", original, "--revision", str(saved("a")["revision"]), stdin=body)
        require(queue(root, "a") == [original])
    stage("re-enabled module delivers exactly one edit")
    offset = len(host.b_pulls)
    pv("a", "test-record-enable")
    require(json.loads(pv("a", "sync"))["modules"]["test-record"]["pushed"] == 1)
    module = json.loads(pv("b", "sync"))["modules"]["test-record"]
    require(module["received"] == module["applied"] == 1 and queue(root, "a") == [])
    after = saved("b")
    require(after["body"] == "final paused edit" and after["revision"] == before["revision"] + 1)
    require(json.loads(pv("a", "sync"))["modules"]["test-record"]["pushed"] == 0)
    module = json.loads(pv("b", "sync"))["modules"]["test-record"]
    require(module["received"] == module["applied"] == 0 and saved("b") == after)
    require([(path, ids) for path, ids in host.b_pulls[offset:] if ids] == [(pulls[0][0], [original])])
    stage("paused changes survive restart and the other device's compaction")
    baseline = after["body"]
    cursor = json.loads(pv("a", "sync"))["modules"]["test-record"]["cursor"]
    pv("a", "test-record-disable")
    for prefix in ("local ", "local merged "):
        pv("a", "test-record-edit", original, "--revision", str(saved("a")["revision"]),
           stdin=(prefix + baseline).encode())
    pending = pending_state(root, "a")
    require(queue(root, "a") == [original])
    stop(agents["a"])

    # Compact both live documents so no early Change pins the stream's covers.
    # Use the ordinary 200-change threshold and bounded push batches.
    compacted = 0
    stems = {doc: json.loads(pv("b", "test-record-show", doc))["body"] for doc in (seed, original)}
    for start in range(1, 202, 32):
        for doc, stem in stems.items():
            revision = json.loads(pv("b", "test-record-show", doc))["revision"]
            for n in range(start, min(start + 32, 202)):
                pv("b", "test-record-edit", doc, "--revision", str(revision),
                   stdin=f"{stem} remote {n}".encode())
                revision += 1
        compacted += json.loads(pv("b", "sync"))["modules"]["test-record"]["compacted"]
    # Pull the first snapshot before the second document can cover its sequence.
    compacted += json.loads(pv("b", "sync"))["modules"]["test-record"]["compacted"]
    suffix = " remote 201"
    require(compacted == 2 and saved("b")["body"] == baseline + suffix)

    agents["a"] = start_agent("a")
    pv("a", "unlock", "--password-stdin", stdin=password)
    require(pending_state(root, "a") == pending and saved("a")["body"] == "local merged " + baseline)
    offset = len(host.paths)
    pv("a", "sync")
    require_no_module_exchange(offset)
    host.expired.clear()
    host.checkpoints.clear()
    pv("a", "test-record-enable")
    resumed = json.loads(pv("a", "sync"))["modules"]["test-record"]
    require(resumed["pushed"] == resumed["resets"] == 1 and resumed["quarantined"] == 0)
    module_pull = pulls[0][0]
    checkpoint_path = module_pull.removesuffix("/pull") + "/checkpoint"
    require(len(host.checkpoints) == 1)
    path, covers, ids = host.checkpoints[0]
    require(path == checkpoint_path and original in ids and cursor < covers <= resumed["cursor"])
    require(host.expired == [(module_pull, cursor, "cursor_expired", covers)])
    expected = "local merged " + baseline + suffix
    require(saved("a")["body"] == expected and queue(root, "a") == [])
    pv("b", "sync")
    require(saved("b")["body"] == expected)
    for profile_id in ("a", "b"):
        steady = json.loads(pv(profile_id, "sync"))["modules"]["test-record"]
        require(steady["pushed"] == steady["received"] == steady["resets"] == 0)
    pv("a", "test-record-disable")
    require(pv("a", "test-record-check-release").strip() == b"ready")
    require(saved("a")["body"] == expected)
    stage("durable release marker and recovery")
    revision = str(saved("a")["revision"])
    require(pv("a", "test-record-begin-release").strip() == b"releasing")
    pv("a", "test-record-edit", original, "--revision", revision, stdin=b"too late",
       error=b"E_RELEASE_IN_PROGRESS")
    agents["a"].kill()
    agents["a"].wait(timeout=5)
    stage("invalid release MAC cancels without deleting the record")
    mailbox = root / "a/data/a/modules/test-record/mailbox.db"
    with closing(sqlite3.connect(mailbox)) as db:
        require(db.execute("UPDATE module_release SET mac=zeroblob(32)").rowcount == 1)
        db.commit()
    agents["a"] = start_agent("a")
    require(b"release cancelled" in pv("a", "unlock", "--password-stdin", stdin=password))
    require(saved("a")["body"] == expected)
    pv("a", "test-record-edit", original, "--revision", revision, stdin=b"after cancellation")
    require(queue(root, "a") == [original])
    stage("unlock completes a valid marked release")
    pv("a", "test-record-enable")
    pv("a", "sync")
    pv("b", "sync")
    require(saved("b")["body"] == "after cancellation")
    pv("a", "test-record-disable")
    pv("a", "test-record-begin-release")
    agents["a"].kill()
    agents["a"].wait(timeout=5)
    agents["a"] = start_agent("a")
    require(b"test-record released" in pv("a", "unlock", "--password-stdin", stdin=password))
    require(not mailbox.parent.exists())
    require(pv("a", "test-record-release").strip() == b"released")
    pv("a", "test-record-add", "2026-11-25", error=b"E_MODULE_RELEASED")
    offset = len(host.paths)
    pv("a", "sync")
    require_no_module_exchange(offset)
    require(pv("a", "show", third) == pv("b", "show", third))
    require(saved("b")["body"] == "after cancellation")

    stage("explicit release completes in a single command")
    pv("b", "test-record-disable")
    offset = len(host.paths)
    require(json.loads(pv("a", "modules-release")) == {})
    require(json.loads(pv("b", "modules-release")) == {"test-record": {"status": "ready"}})
    require(len(host.paths) == offset)
    host.fail_stream_list = True
    refused = json.loads(pv("b", "modules-release", "--all"))["test-record"]
    require(refused["status"] == "skipped" and refused["reason"])
    require(saved("b")["body"] == "after cancellation")
    host.fail_stream_list = False
    require(json.loads(pv("b", "modules-release", "test-record")) == {"test-record": {"status": "released"}})
    require(json.loads(pv("b", "modules-release", "--all")) == {})
    pv("b", "test-record-enable")
    pv("b", "test-record-disable")
    require(pv("b", "test-record-release").strip() == b"released")
    require(not (root / "b/data/b/modules/test-record").exists())
    stage("matching release progress restores the record and its file")
    pv("a", "test-record-enable")
    require(saved("a")["body"] == "after cancellation")
    attached = record_id("a", "test-record-add", "2026-11-25", "--with-file")
    pv("a", "sync")
    module_dir = mailbox.parent
    blob, = (module_dir / "media" / attached).iterdir()
    ciphertext = blob.read_bytes()
    def pair_id():
        with closing(sqlite3.connect(mailbox.as_uri() + "?mode=ro", uri=True)) as db:
            return db.execute("SELECT pair_id FROM identity").fetchone()[0]

    old_pair = pair_id()
    pv("a", "test-record-disable")
    pv("a", "test-record-release")
    require(not module_dir.exists())
    # Save the released profile of this device. Its later successful push
    # will make this exact receipt stale, with the same real HTTPS server.
    stop(agents["a"])
    profile = root / "a/data/a"
    released_copy = root / "released-profile"
    shutil.copytree(profile / "store", released_copy)
    agents["a"] = start_agent("a")
    pv("a", "unlock", "--password-stdin", stdin=password)
    host.fail_blob_read = True
    pv("a", "test-record-enable", error=b"E_RELEASE_FILE")
    host.fail_blob_read = False
    require(not module_dir.exists())
    pv("a", "test-record-add", "2026-11-25", error=b"E_MODULE_RELEASED")
    offset = len(host.paths)
    pv("a", "test-record-enable")
    paths = host.paths[offset:]
    require(any(p.startswith("/blobs/v2/") and "/chunks/" in p for p in paths))
    require(not any(p.endswith(("/push", "/commit", "/ack")) for p in paths))
    require(set(host.methods[offset:]) == {"GET"})
    require(pair_id() != old_pair and blob.read_bytes() == ciphertext)
    record = json.loads(pv("a", "test-record-show", attached))
    require(record["body"] == "test-record")
    # Replay a crash after directory publication and before receipt consumption.
    # Keep the published database and reinstate only the saved receipt-bearing journal.
    new_pair = pair_id()
    stop(agents["a"])
    def restore_journal():
        # The vault binds the inode of state.db. Restore the bytes in place
        # while the agent is down, preserving this profile's actual binding.
        journal_dir = profile / "store"
        require(set(p.name for p in journal_dir.iterdir()) == set(p.name for p in released_copy.iterdir()))
        for backup in released_copy.iterdir():
            shutil.copyfile(backup, journal_dir / backup.name)

    restore_journal()
    agents["a"] = start_agent("a")
    pv("a", "unlock", "--password-stdin", stdin=password)
    pv("a", "test-record-enable")
    require(pair_id() == new_pair and blob.read_bytes() == ciphertext)
    pv("a", "test-record-edit", attached, "--revision", str(record["revision"]), stdin=b"later write")
    require(json.loads(pv("a", "sync"))["modules"]["test-record"]["pushed"] == 1)

    stage("a newer own-device push stops enable before the first write")
    stop(agents["a"])
    module_dir.rename(root / "advanced-module")
    restore_journal()
    agents["a"] = start_agent("a")
    pv("a", "unlock", "--password-stdin", stdin=password)
    offset = len(host.paths)
    pv("a", "test-record-enable", error=b"E_RELEASE_DEVICE_AHEAD")
    require(list(zip(host.methods[offset:], host.paths[offset:]))
            == [("GET", FORMAT_PATH), ("GET", "/sync/v2/streams")])
    require(not module_dir.exists() and not list(module_dir.parent.glob(".rebuild-*")))
    pv("a", "test-record-add", "2026-11-25", error=b"E_MODULE_RELEASED")
    require(not host.failed)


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
        # The agent accepts only a tmpfs runtime directory, and /tmp may be on disk.
        with (tempfile.TemporaryDirectory(prefix="pt-b32-", dir="/tmp") as tmp,
              tempfile.TemporaryDirectory(prefix="pt-b32-", dir="/dev/shm") as runtime,
              ExitStack() as stack):
            scenario(Path(tmp), Path(runtime), stack, sys.argv[1], sys.argv[2], stage, *sys.argv[3:])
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
    if sys.argv[3:] in (["--mcp"], ["--self-revoke"], ["--sensitive-fields"], ["--legacy-recovery"], ["--journal-export"], ["--tree"], ["--tree-link"], ["--markdown-links"]):
        if UNVERIFIED:
            print("PASS except UNVERIFIED: " + sys.argv[3] + " (" + "; ".join(UNVERIFIED) + ")")
        else:
            print("PASS: " + sys.argv[3])
        return 0
    if sys.argv[3:] == ["--web-peer"]:
        return 0
    if sys.argv[3:] == ["--outputs"]:
        if os.environ.get("PRIVATALE_WRITE_OUTPUT"):
            print("RECORDED: account and sync command output (review before replacing the file)")
        else:
            print("PASS: account and sync command output matches the recorded transcript")
        return 0
    if sys.argv[3:] == ["--tags"]:
        print("PASS: offline tags, aliases, parent cycles, checkpoint recovery, dependent selection and owner isolation")
        return 0
    if sys.argv[3:] == ["--format-gate"]:
        print("PASS: authenticated account format, CAS conflict, read-only clients and durable floor")
        return 0
    if sys.argv[3:] == ["--backup"]:
        print("PASS: account backups, pre/post-rotation restore, offline migration recovery, account link fence, device-local receipts and confirmed history removal")
        return 0
    if sys.argv[3:] == ["--throttle"]:
        print("PASS: controlled HTTP 429 and scheduled catch-up")
        return 0
    if sys.argv[3:] == ["--schedule"]:
        print("PASS: locked timer, overlapping rounds, killed caller and one delivery")
        return 0
    if sys.argv[3:] == ["--doctor"]:
        print("PASS: offline diagnostics and confirmed bounded log export")
        return 0
    if sys.argv[3:] == ["--memlock"]:
        print("PASS: service memory budget on both agents")
        return
    if sys.argv[3:] == ["--search"]:
        print("PASS: encrypted local FTS5, restart, lock and deletion with zero network")
        return 0
    if sys.argv[3:] == ["--integration"]:
        print("PASS: module selection, scoped contact links, owner isolation, group release and checkpoint catch-up")
        return 0
    if sys.argv[3:] == ["--privatecon"]:
        print("PASS: standalone contacts on two profiles without journal traffic")
        return 0
    if sys.argv[3:] == ["--contact-links"]:
        print("PASS: contact link, unlink and deleted target on two profiles")
        return 0
    if sys.argv[3:] == ["--contacts"]:
        print("PASS: independent contact fields, durable competing edits, interrupted pull and synchronized choice")
        return 0
    if sys.argv[3:] in (["--finance"], ["--finance-bench"]):
        print("PASS: " + sys.argv[3])
        return 0
    if sys.argv[3:] == ["--calendar"]:
        print("PASS: 10,001 offline calendar entries, keyset pages, tag, explicit fields, restart, zero network")
        return 0
    if sys.argv[3:] == ["--link-modules"]:
        print("PASS: linked offline finance and contacts after interrupted publication and peer sync")
        return 0
    if sys.argv[3:] == ["--link"]:
        print("PASS: offline owner migration, restart before and after publication, selected initial snapshots and photos")
        return 0
    if sys.argv[3:] == ["--confirm-retry"]:
        print("PASS: persisted recovery key authenticated after lost confirmation and agent restart")
        return 0
    if sys.argv[3:] == ["--three-modules"]:
        print("PASS: three streams, complete late selection and mixed group release")
        return 0
    if sys.argv[3:] == ["--stale-module"]:
        print("PASS: restored module refused before upload, remote record preserved")
        return 0
    if sys.argv[3:] == ["--selection"]:
        print("PASS: paused journal restart, account key exchange, module delivery and profile isolation")
        return 0
    if len(sys.argv) == 4:
        print("PASS: historical CLI journal isolation, shared quota refusal and durable retry")
        return 0
    print("PASS: TLS CA validation; v1 journal and queued original module ID; "
          "unique v2 B pull by original ID and applied summary; empty queues; "
          "journal isolation; expired cursor and merged edit after checkpoint; disabled stream restart and exactly-once edit delivery; invalid MAC cancellation; durable release, matching-progress file recovery and newer-device-write refusal")
    return 0


if __name__ == "__main__":
    sys.exit(main())
