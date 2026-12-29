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
"""Private pipes carry test instructions. Only sync traffic reaches the TLS host."""
import http.client
import json
import ssl
import sys
from pathlib import Path


def serve(host, pv, account, password, tokens, root):
    seen = []
    markers = []

    def observe(*frames):
        seen.extend(frames)

    host.observe = observe
    tls = ssl.create_default_context(cafile=str(root / "ca.pem"))

    def cli(*args, stdin=b""):
        return pv("b", *args, stdin=stdin).decode()

    def dispatch(q):
        action = q["action"]
        if action == "scale":
            # The scale test scans each HTTP exchange in the fixture server.
            # Do not keep a second copy of the entire synthetic account.
            host.observe = lambda *frames: None
            return True
        if action == "relay":
            conn = http.client.HTTPSConnection("127.0.0.1", host.server_port, context=tls, timeout=60)
            try:
                conn.request(q["method"], q["path"], bytes(q["body"]), {
                    "Authorization": "Bearer " + tokens[q["slot"]], "Content-Type": (
                        "application/octet-stream" if "/chunks/" in q["path"] else "application/json")})
                response = conn.getresponse()
                return [response.status, list(response.read())]
            finally:
                conn.close()
        if action == "join":
            markers.extend(v.encode() for v in q["markers"])
            cli(*account("b", "join"), "--code-stdin", stdin=password + q["code"].encode() + b"\n")
            cli("unlock", "--password-stdin", stdin=password)
            # Current clients persist a binding and accept same-session retries.
            cli("sync")
            cli("account", "takeover", "--token-file", root / "b.token")
            cli("account", "takeover", "--token-file", root / "b.token")
        elif action == "add":
            args = ["add", "--date", q["date"]]
            if "parent" in q:
                args.extend(["--parent", q["parent"]])
            if "tag" in q:
                args.extend(["--tag", q["tag"]])
            return cli(*args, stdin=q["body"].encode()).strip()
        elif action == "enable-modules":
            for label in ("contacts", "finance"):
                cli(label, "enable")
        elif action == "module":
            def view(*args, stdin=b""):
                return json.loads(cli("--json", *args, stdin=stdin))
            op = q["op"]
            if op == "contact-create":
                return view("contacts", "create", stdin=q["name"].encode())
            if op == "finance-account":
                return view("finance", "account", q["name"], "--currency", q["currency"],
                            "--scale", str(q["scale"]))
            if op == "finance-posting":
                return view("finance", "income", q["credit"], q["amount"])
            if op in ("contact-show", "finance-show"):
                return view("contacts" if op == "contact-show" else "finance", "show", q["id"])
            if op == "contact-set":
                cli("contacts", "set", q["id"], q["field"], stdin=q["value"].encode())
            elif op == "finance-correct":
                cli("finance", "correct", q["id"], q["value"], "--base", q["base"])
            else:
                raise ValueError("unexpected module operation")
        elif action == "archives":
            archive = root / "browser.ptb"
            archive.write_bytes(bytes(q["backup"]))
            code = q["code"].encode()
            cli("backup", "verify", archive, "--code-stdin", stdin=code + b"\n")
            sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "oracles"))
            from check_backup_vectors import decrypt_cli_archive
            from export_json_v1_oracle import read
            if not decrypt_cli_archive(code, archive):
                raise ValueError("empty backup")
            export = root / "browser.json"
            export.write_bytes(bytes(q["export"]))
            read(export)
            return True
        elif action == "media":
            path = root / "from-browser.bin"
            cli("attachment", "get", q["id"], q["attachment"], "--out", path)
            if path.read_bytes() != markers[0] * 5000:
                raise ValueError("media mismatch")
            source = root / "from-cli.bin"
            source.write_bytes(markers[0] * 4000)
            aid = cli("attachment", "add", q["id"], source).strip()
            cli("sync")
            return aid
        elif action == "sync":
            cli("sync")
        elif action == "read":
            return cli("show", q["id"]).rstrip("\n")
        elif action == "state":
            return json.loads(cli("--json", "show", q["id"]))
        elif action == "children":
            return json.loads(cli("--json", "list", "--parent", q["id"]))["items"]
        elif action == "search":
            return json.loads(cli("--json", "search", "--query", stdin=q["query"].encode()))["ids"]
        elif action == "date":
            cli("edit", q["id"], "--date", q["date"])
        elif action == "edit":
            rev = json.loads(cli("--json", "show", q["id"]))["revision"]
            cli("edit", q["id"], "--find", "--replace", "--if-revision", str(rev),
                stdin=json.dumps({"find": q["find"], "replace": q["replace"]}).encode())
        elif action == "forget":
            cli("forget", q["id"])
        elif action == "reviews":
            return json.loads(cli("sync-reviews"))
        elif action == "resolve":
            cli("resolve-sync-review", q["source"], "--sequence", str(q["sequence"]),
                "--revision", str(q["revision"]), "--choice", "accept-remote", "--yes")
        elif action == "verify":
            if not markers or not seen or any(m in part for m in markers for part in seen):
                raise ValueError("wire canary")
        else:
            raise ValueError("unknown fixture command")
        return True

    print(json.dumps({"ready": True}), flush=True)
    for line in sys.stdin:
        try:
            result = dispatch(json.loads(line))
        except Exception as exc:
            # Never include arguments, tokens, response bodies or exception text.
            trace = exc.__traceback__
            while trace.tb_next and trace.tb_next.tb_frame.f_code.co_filename == __file__:
                trace = trace.tb_next
            category = "TLS verification" if isinstance(exc, ssl.SSLCertVerificationError) else "command"
            print(f"Web peer {category} failed at peer.py line {trace.tb_lineno}", file=sys.stderr)
            raise
        print(json.dumps(result), flush=True)
