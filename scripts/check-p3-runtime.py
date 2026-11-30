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
"""Real local Linux clients/agents, synthetic data only, no live keyring/network."""
import json
import os
import re
from pathlib import Path
import secrets
import shutil
import signal
import socket
import stat
import struct
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
BINARY = ROOT / "target/release/privatale"
PASSWORD = secrets.token_hex(24).encode()
BODY = "# Synthetic локален сценарий\n\nHello **world** 🦀\n".encode()
checked = 0


def require(condition, label):
    global checked
    if not condition:
        raise AssertionError(label)  # Never emit journal/password-bearing values.
    checked += 1


# Four-byte big-endian length followed by exactly that many payload bytes.
def read_frame(recv, max_length):
    def exact(size):
        data = bytearray()
        while len(data) < size:
            part = recv(size - len(data))
            if not part:
                raise AssertionError("truncated synthetic RPC")
            data.extend(part)
        return data

    length, = struct.unpack("!I", exact(4))
    require(length <= max_length, "bounded reply")
    return exact(length)


with tempfile.TemporaryDirectory(prefix="privatale-p3-case-") as scratch, tempfile.TemporaryDirectory(prefix="privatale-p3-case-", dir="/dev/shm") as runtime:
    scratch, runtime = Path(scratch), Path(runtime)
    data, vault = scratch / "data", scratch / "vault"
    env = dict(os.environ, DBUS_SESSION_BUS_ADDRESS="unix:path=/nonexistent-privatale-test-bus")
    args = [str(BINARY), "--data-dir", str(data), "--key-dir", str(vault), "--runtime-dir", str(runtime)]
    owned = {}

    def run(*command, profile="a", payload=None, success=True, extra=None, pass_fds=()):
        result = subprocess.run(args + ["--profile", profile, *command], input=payload, pass_fds=pass_fds, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(env, **(extra or {})), timeout=120)
        require(PASSWORD not in result.stdout + result.stderr, "password output refusal")
        require((result.returncode == 0) == success, "command exit: " + command[0] + " " + ",".join(x.decode() for x in re.findall(rb"^E_[A-Z_]+$", result.stderr, re.M)))
        return result

    def rpc(op, **fields):
        message = dict(version=1, headless=False, op=op, id="", body="", date="", revision=None, password="")
        message.update(fields)
        packet = json.dumps(message).encode()
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(str(runtime / "a.sock"))
            sock.sendall(struct.pack("!I", len(packet)) + packet)
            return json.loads(read_frame(sock.recv, 2 * 1024 * 1024))

    def pid(profile="a"):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(str(runtime / (profile + ".sock")))
            process, user, _ = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            require(user == os.getuid(), "agent peer uid")
            if process not in owned:
                owned[process] = os.pidfd_open(process)
            return process

    def stop(profile="a"):
        run("agent", "stop", profile=profile)
        for _ in range(100):
            if not (runtime / (profile + ".sock")).exists():
                return
            time.sleep(.02)
        raise AssertionError("agent stop completion")

    try:
        # Explicit backend, no implicit credential fallback, passwords never argv.
        rd,wr=os.pipe()
        try:
            channel=("--recovery-code-fd",str(wr))
            run("profile","init","--headless","--password-stdin",*channel,payload=b"password1234\n",pass_fds=(wr,),success=False)
            run("profile","init","--headless","--password-stdin",*channel,payload=PASSWORD+b"\n",pass_fds=(wr,))
            recovery=os.read(rd,256)
            run("profile","init",*channel,profile="ss",pass_fds=(wr,),success=False)
        finally:
            os.close(rd); os.close(wr)
        require(not (data / "ss" / "profile.json").exists(), "no silent headless fallback")
        pid("ss")
        stop("ss")
        stop()
        run("agent", "start", "--timeout-seconds", "3")
        pid()
        require(run("status").stdout.strip() == b"locked", "initial lock")
        locked = run("add", "--json", payload=BODY, success=False)
        require(locked.returncode == 3 and not locked.stdout and b"privatale unlock" in locked.stderr, "locked exit and hint")
        run("unlock", "--password-stdin", payload=b"different-test-passphrase\n", success=False)
        run("unlock", "--password-stdin", payload=PASSWORD + b"\n")
        run("profile","confirm","--code-stdin",payload=recovery)
        document = run("add", "--date", "2026-11-12", payload=BODY).stdout.decode().strip()
        require(len(document) == 32 and document[12] == "4" and document[16] in "89ab", "CSPRNG UUIDv4")
        require(run("show", document).stdout == BODY, "exact Markdown")
        rows = json.loads(run("list").stdout)
        require(len(rows) == 1 and rows[0]["date"] == "2026-11-12" and not rows[0]["deleted"], "list metadata")
        require(json.loads(run("show", document, "--json", "--fields", "id").stdout) == {"id": document}, "metadata projection")
        require(json.loads(run("show", document, "--json", "--fields", "text").stdout) == {"text": BODY.decode()}, "explicit Markdown projection")
        invalid = run("add", "--json", "--fields", "password", payload=BODY, success=False)
        require(invalid.returncode == 2 and not invalid.stdout, "invalid field before saving")
        writer = scratch / "editor.py"
        writer.write_text("import sys\nwith open(sys.argv[1], 'r+b') as f:\n f.seek(0); f.write('Edited синтетично 🦀\\n'.encode()); f.truncate()\n")
        editor = {"VISUAL": "python3 " + str(writer)}
        run("edit", document, extra=editor)
        edited = "Edited синтетично 🦀\n".encode()
        require(run("show", document).stdout == edited, "editor save")
        opened = rpc("begin-edit", id=document)
        require(opened["ok"], "editor revision snapshot")
        committed = rpc("edit", id=document, revision=opened["revision"], body="Concurrent synthetic\n")
        require(committed["ok"], "concurrent local commit")
        rejected = rpc("edit", id=document, revision=opened["revision"], body="stale edit must not overwrite")
        require(not rejected["ok"] and rejected["code"] == "E_STALE_REVISION", "stale editor rejected atomically")
        require(run("show", document).stdout == b"Concurrent synthetic\n", "newer state preserved")
        run("edit", document, extra=editor)
        run("edit", document, extra={"VISUAL": "/bin/false"}, success=False)
        require(run("show", document).stdout == edited, "failed editor keeps original")
        blocker = scratch / "blocking-editor.py"
        ready = scratch / "editor.ready"
        blocker.write_text("from pathlib import Path\nimport time\nPath(__file__).with_name('editor.ready').write_text('ready')\ntime.sleep(60)\n")
        pending = subprocess.Popen(args + ["--profile", "a", "edit", document], stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=dict(env, VISUAL="python3 " + str(blocker)))
        pending_fd = os.pidfd_open(pending.pid)
        try:
            for _ in range(100):
                if ready.exists():
                    break
                time.sleep(.02)
            require(ready.exists(), "actual editor child started")
            signal.pidfd_send_signal(pending_fd, signal.SIGTERM)
            stdout, stderr = pending.communicate(timeout=5)
            require(pending.returncode != 0 and PASSWORD not in stdout + stderr, "interrupted editor refuses save")
        finally:
            if pending.poll() is None:
                signal.pidfd_send_signal(pending_fd, signal.SIGKILL)
                pending.wait(timeout=5)
            os.close(pending_fd)
        require(run("show", document).stdout == edited, "interrupted editor keeps original")
        require(all(p.suffix == ".sock" for p in runtime.iterdir()), "anonymous plaintext temps, no names")
        run("lock")
        run("show", document, success=False)
        run("unlock", "--password-stdin", payload=PASSWORD + b"\n")
        require(run("show", document).stdout == edited, "reopen encrypted state")
        # Active writer lock is held even while locked; restore cannot race it.
        run("profile", "restore", "--password-stdin", payload=PASSWORD + b"\n", success=False)
        stop()
        # A present invalid vault must never be treated as a missing vault.
        vault_file=vault/'a.json'; original=vault_file.read_bytes()
        import hashlib
        def snapshot():
            return {f.relative_to(data/'a'):hashlib.sha256(f.read_bytes()).digest() for f in (data/'a').rglob('*') if f.is_file()}
        stable=snapshot(); bad=json.loads(original); bad['recovery'][-1]^=1
        mismatch=json.loads(original); mismatch['inode']+=1
        for value in (b'{',json.dumps(bad).encode(),json.dumps(mismatch).encode()):
            vault_file.write_bytes(value)
            run('profile','restore','--password-stdin',payload=PASSWORD+b'\n',success=False)
            require(snapshot()==stable and vault_file.read_bytes()==value,'invalid vault rejected before profile mutation')
        vault_file.write_bytes(original)
        run('profile','restore','--password-stdin',payload=PASSWORD+b'\n')
        # Byte-copying the profile does NOT copy its external OS marker.
        shutil.copytree(data / "a", data / "b")
        run("unlock", "--password-stdin", profile="b", payload=PASSWORD + b"\n", success=False)
        pid("b")
        stop("b")
        before = json.loads((data / "b/profile.json").read_text())
        run("profile", "restore", "--password-stdin", profile="b", payload=PASSWORD + b"\n")
        after = json.loads((data / "b/profile.json").read_text())
        require(before["device"] != after["device"] and before["credential"] != after["credential"], "restore rotates identity and marker")
        run("unlock", "--password-stdin", profile="b", payload=PASSWORD + b"\n")
        pid("b")
        require(run("show", document, profile="b").stdout == edited, "restored profile preserves content before key recovery")
        require((data / 'a/recovery.pte').read_bytes() == (data / 'b/recovery.pte').read_bytes(), 'restore preserves recovery envelope')
        require(json.loads(run('--json','status',profile='b').stdout)['recoveryMissing'], 'copied profile lacks backup writer keys')
        created=run('add',profile='b',payload=b'synthetic copy write')
        require(run('show',created.stdout.decode().strip(),profile='b').stdout == b'synthetic copy write', 'copy writable before key recovery')
        run('profile','confirm','--code-stdin',profile='b',payload=recovery)
        require(not json.loads(run('--json','status',profile='b').stdout)['recoveryMissing'], 'original code restores backup writer keys')
        new_password = secrets.token_hex(24).encode() + b"\n"
        root_b = data / "b"
        snapshot_b = lambda: {f.relative_to(root_b): f.read_bytes() for f in root_b.rglob("*") if f.is_file()}
        run("lock", profile="b")
        before_files, before_vault = snapshot_b(), (vault / "b.json").read_bytes()
        wrong_code = (b"0" if recovery[:1] != b"0" else b"1") + recovery[1:]
        bad = run("profile", "restore", "--password-stdin", "--code-stdin",
                  profile="b", payload=new_password + wrong_code, success=False)
        require(b"E_UNLOCK" in bad.stderr and snapshot_b() == before_files
                and (vault / "b.json").read_bytes() == before_vault, "wrong recovery code leaves profile intact")
        run("profile", "restore", "--password-stdin", "--code-stdin",
            profile="b", payload=new_password + recovery)
        run("unlock", "--password-stdin", profile="b", payload=PASSWORD + b"\n", success=False)
        run("unlock", "--password-stdin", profile="b", payload=new_password)
        require(run("show", document, profile="b").stdout == edited, "code restore preserves journal content")
        before_files, before_vault = snapshot_b(), (vault / "b.json").read_bytes()
        run("profile", "verify-recovery", "--code-stdin", profile="b", payload=recovery)
        require(snapshot_b() == before_files and (vault / "b.json").read_bytes() == before_vault,
                "code verification leaves profile intact")
        rd, wr = os.pipe()
        os.close(rd)
        try:
            run("profile", "add-recovery", "--recovery-code-fd", str(wr),
                profile="b", pass_fds=(wr,), success=False)
        finally:
            os.close(wr)
        require(snapshot_b() == before_files and (vault / "b.json").read_bytes() == before_vault,
                "failed code delivery leaves profile intact")
        rd, wr = os.pipe()
        try:
            rotated = run("profile", "add-recovery", "--recovery-code-fd", str(wr),
                          profile="b", pass_fds=(wr,))
            replacement = os.read(rd, 256)
        finally:
            os.close(rd)
            os.close(wr)
        require(replacement and replacement != recovery and replacement.strip() not in rotated.stdout + rotated.stderr,
                "replacement code stays on its own descriptor")
        run("profile", "verify-recovery", "--code-stdin", profile="b", payload=recovery, success=False)
        run("profile", "verify-recovery", "--code-stdin", profile="b", payload=replacement)
        writer.write_text("import pathlib,sys; pathlib.Path(sys.argv[1]).write_bytes(b'Recovered edit')\n")
        run("edit", document, profile="b", extra=editor)
        require(run("show", document, profile="b").stdout == b"Recovered edit", "code-restored note can be edited")
        run("unlock", "--password-stdin", payload=PASSWORD + b"\n")
        pid()
        require(run("show", document).stdout == edited, "original profile unaffected")
        run("rm", document, profile="b")
        require(json.loads(run("list", profile="b").stdout)[0]["deleted"], "persisted tombstone")
        require(not json.loads(run("list").stdout)[0]["deleted"], "profiles isolated")
        marker = b"synthetic trash body canary"
        item = run("add", "--date", "2026-01-01", "--tag", "trash-fixture", payload=marker).stdout.decode().strip()
        source = scratch / "attachment.bin"
        source.write_bytes(b"synthetic attachment")
        attachment = run("attachment", "add", item, str(source)).stdout.decode().strip()
        old_revision = rpc("trash-revision", id=item)["revision"]
        run("rm", item)
        second = run("add", "--date", "2026-01-02", "--tag", "trash-fixture",
                     payload=b"synthetic second trash entry").stdout.decode().strip()
        run("rm", second)
        stale = rpc("trash-restore", id=item, revision=old_revision)
        require(not stale["ok"] and stale["code"] == "E_STALE_REVISION", "restore rejects stale revisions")
        plain = run("trash", "list").stdout
        full_json = run("trash", "list", "--json").stdout
        page = json.loads(run("trash", "list", "--json", "--fields", "id,revision",
                              "--tag", "trash-fixture", "--limit", "1").stdout)
        require(marker not in plain and json.loads(plain)["items"][0]["id"] == item,
                "trashed pipe metadata has no document content")
        require(marker not in full_json and "text" not in json.loads(full_json)["items"][0],
                "unprojected trash JSON has no document content")
        require(len(page["items"]) == 1 and set(page["items"][0]) == {"id", "revision"}
                and page["items"][0]["id"] == item and isinstance(page["nextCursor"], str),
                "trash list respects filters and projection")
        next_page = json.loads(run("trash", "list", "--json", "--tag", "trash-fixture", "--limit", "1",
                                   "--cursor", page["nextCursor"]).stdout)
        require([row["id"] for row in next_page["items"]] == [second] and next_page["nextCursor"] is None,
                "trash keyset cursor advances without repeating entries")
        run("purge", second, "--yes")
        run("trash", "restore", item)
        restored = rpc("trash-revision", id=item)["revision"]
        run("trash", "restore", item)
        require(rpc("trash-revision", id=item)["revision"] == restored, "repeat restore keeps the same revision")
        require(run("show", item).stdout == marker, "restored journal body preserved")
        active_page = json.loads(run("list", "--json", "--tag", "trash-fixture").stdout)
        require(len(active_page["items"]) == 1 and not active_page["items"][0]["deleted"], "tag and live state preserved")
        output = scratch / "exported-attachment"
        run("attachment", "get", item, attachment, "--out", str(output))
        require(output.read_bytes() == source.read_bytes(), "restored attachment preserved")
        require(json.loads(run("trash", "list").stdout)["items"] == [], "restored entry leaves the trash")
        run("rm", item)
        run("purge", item, "--yes")
        for missing, code in ((item, b"E_PURGED"), ("aa" * 16, b"E_NOT_FOUND")):
            result = run("trash", "restore", missing, success=False)
            require(code in result.stderr.splitlines(), "purged and unknown entries have fixed errors")
        # Status must not keep a key lease alive.
        stop()
        run("agent", "start", "--timeout-seconds", "1")
        pid()
        run("unlock", "--password-stdin", payload=PASSWORD + b"\n")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as slow:
            slow.connect(str(runtime / "a.sock"))
            slow.sendall(b"\0")
            time.sleep(.6)
            slow.sendall(b"\0")
            time.sleep(.6)
            require(run("status").stdout.strip() == b"locked", "slowloris cannot extend key deadline")
        for _ in range(5):
            run("status")
            time.sleep(.1)
        require(run("status").stdout.strip() == b"locked", "idle timeout wipes active keys")
        run("show", document, success=False)
        # Only synthetic ciphertext/config belongs on persistent app paths.
        for root in [data, vault]:
            for path in root.rglob("*"):
                if path.is_file():
                    content = path.read_bytes()
                    require(BODY not in content and edited not in content and PASSWORD not in content, "no persistent plaintext/key password")
                    require(stat.S_IMODE(path.stat().st_mode) == 0o600, "file permissions")
        # Abrupt agent kill releases kernel locks; stale socket is safely replaced.
        process = pid()
        signal.pidfd_send_signal(owned[process], signal.SIGKILL)
        time.sleep(.1)
        run("agent", "start")
        pid()
        run("unlock", "--password-stdin", payload=PASSWORD + b"\n")
        require(run("show", document).stdout == edited, "real killed-agent restart")
        # A malformed/oversized request cannot consume the process or reveal keys.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.connect(str(runtime / "a.sock"))
            sock.sendall(struct.pack("!I", 2**32 - 1))
            deadline = time.monotonic() + 3

            def recv_fragment(size):
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise TimeoutError("bounded IPC")
                sock.settimeout(remaining)
                # Exercise short reads of both prefix and body on the real reply.
                return sock.recv(min(size, 2))

            response = read_frame(recv_fragment, 10 * 1024 * 1024)  # secure::MAX_FRAME
            error = json.loads(response)
            require(not error["ok"] and error["code"] == "E_LIMIT" and PASSWORD not in response, "bounded IPC")
        require(run("status").returncode == 0, "agent survives malformed client")
        stop()
        stop("b")
    finally:
        # Only PIDs authenticated by our own isolated socket are eligible.
        for name in ["a", "b", "ss"]:
            if (runtime / (name + ".sock")).exists():
                subprocess.run(args + ["--profile", name, "agent", "stop"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, env=env)
        for descriptor in owned.values():
            try:
                signal.pidfd_send_signal(descriptor, signal.SIGTERM)
            except ProcessLookupError:
                pass
            finally:
                os.close(descriptor)

print("PASS: isolated local CLI/agent lifecycle, restore, editor, timeout, crash, IPC;", checked, "checks")
