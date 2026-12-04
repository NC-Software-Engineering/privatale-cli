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
import fcntl
import hashlib
import json
import os
import re
from pathlib import Path
import secrets
import select
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import termios
import time

from linux_pidfd import pidfd_open, pidfd_send_signal

ROOT = Path(__file__).resolve().parents[1]
BINARY = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve() / "release/privatale"
PASSWORD = secrets.token_hex(24).encode()
BODY = "# Synthetic локален сценарий\n\nHello **world** 🦀\n".encode()
checked = 0


def require(condition, label):
    global checked
    if not condition:
        raise AssertionError(label)  # Never emit journal/password-bearing values.
    checked += 1


def offline_backups(run, args, env, scratch, runtime, data, vault, doc, first_id, recovery):
    def status():
        return json.loads(run("--json", "status").stdout)

    def create(path, *options):
        return json.loads(run("--json", "backup", "create", "--out", str(path), *options).stdout)

    def details(path):
        return json.loads(run("--json", "backup", "info", str(path), "--code-stdin",
                              payload=recovery).stdout)

    media_dir = data / "a" / "media" / doc
    blob, = (p for p in media_dir.iterdir() if re.fullmatch("[0-9a-f]{32}", p.name))
    second = scratch / "second.bin"
    second.write_bytes(b"second synthetic attachment")
    second_id = run("attachment", "add", doc, str(second)).stdout.decode().strip()
    destination = scratch / "full.ptb"
    require(status()["lastBackupAt"] is None, "no previous backup on device")
    receipt = create(destination)
    saved = destination.read_bytes()
    require(receipt["backupId"] == hashlib.sha256(saved).hexdigest(), "receipt identifies the published bytes")
    public = json.loads(run("--json", "backup", "info", str(destination)).stdout)
    require(set(public) == {"version", "size", "codeId"} and public["version"] == 1
            and public["size"] == len(saved) and public["codeId"] == saved[5:21].hex(),
            "public backup header omits inventory and date")
    # Two journal entries and the trash-fixture tag catalogue document.
    expected_documents = 3

    def verify_and_preview(path, excluded):
        refs = sorted((doc, item) for item in excluded)
        for args in (("backup", "verify"), ("restore", "--dry-run")):
            result = run("--json", *args, str(path), "--code-stdin", profile="preview", payload=recovery)
            report = json.loads(result.stdout)
            reported = sorted((item["documentId"], item["blobId"]) for item in report["omittedAttachments"])
            require(report["verified"] and report["documentCount"] == expected_documents, "verified document inventory")
            require(reported == refs
                    and all(item["module"] == "journal" for item in report["omittedAttachments"])
                    and report["includedAttachmentCount"] == 2 - len(refs), "verified attachment inventory")
            if args[0] == "restore":
                require(report["dryRun"] and report["profile"] == "preview", "dry-run names the new profile")
            require(not (data / "preview").exists() and not (runtime / "preview.sock").exists(),
                    "verification and preview do not initialize a profile or contact an agent")

    verify_and_preview(destination, [])
    summary = details(destination)
    require(summary["createdAt"] == receipt["createdAt"] and {"journal", "tags"}.issubset(summary["modules"])
            and summary["documentCount"] == expected_documents and summary["attachmentCount"] == 2
            and summary["omittedAttachmentCount"] == 0, "authenticated offline inventory")
    require(stat.S_IMODE(destination.stat().st_mode) == 0o600, "owner-only published backup")
    failed = run("backup", "create", "--out", str(destination), success=False)
    require(b"E_EXISTS" in failed.stderr.splitlines() and destination.read_bytes() == saved,
            "existing backup is never replaced")
    run("lock")
    require("lastBackupAt" not in status() and "lastBackupId" not in status(),
            "locked status hides backup receipt")
    run("unlock", "--password-stdin", payload=PASSWORD + b"\n")
    reopened = status()
    require(reopened["lastBackupId"] == receipt["backupId"] and reopened["lastBackupAt"] == receipt["createdAt"],
            "backup receipt survives relock and refused overwrite")

    # Simulate the creating process exiting after encryption and before publication.
    directory = scratch / "interrupted-create"
    directory.mkdir(mode=0o700)
    message = dict(version=1, headless=False, op="backup-create", id="", body="",
                   date="", revision=None, password="")
    frame = json.dumps(message).encode()
    fd = os.open(directory, os.O_TMPFILE | os.O_RDWR, 0o600)
    def handoff(link_before_disconnect=False):
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as client:
            client.settimeout(30)
            client.connect(str(runtime / "a.sock"))
            socket.send_fds(client, [struct.pack("!I", len(frame))], [fd])
            client.sendall(frame)
            reply = json.loads(read_frame(client.recv, 2 * 1024 * 1024))
            if link_before_disconnect:
                require(reply["ok"], "ciphertext ready for link")
                dirfd = os.open(directory, os.O_DIRECTORY)
                try:
                    os.link(f"/proc/self/fd/{fd}", "unacknowledged.ptb", dst_dir_fd=dirfd)
                    os.fsync(dirfd)
                finally:
                    os.close(dirfd)
            return reply

    try:
        os.lseek(fd, 17, os.SEEK_SET)
        require(handoff()["code"] == "E_FILE" and os.fstat(fd).st_size == 0,
                "positioned unnamed output refuses before writing")
        os.lseek(fd, 0, os.SEEK_SET)
        require(handoff()["ok"] and os.fstat(fd).st_size > 53, "unpublished ciphertext completed")
    finally:
        os.close(fd)
    require(not list(directory.iterdir()) and status()["lastBackupId"] == receipt["backupId"],
            "disconnected caller publishes neither a file nor a new receipt")
    fd = os.open(directory, os.O_TMPFILE | os.O_RDWR, 0o600)
    try:
        handoff(link_before_disconnect=True)
    finally:
        os.close(fd)
    require((directory / "unacknowledged.ptb").is_file() and status()["lastBackupId"] == receipt["backupId"],
            "linked file without publication acknowledgment does not replace the last success")

    skipped = scratch / "without.ptb"
    create(skipped, "--no-attachments")
    verify_and_preview(skipped, [p.name for p in media_dir.iterdir() if re.fullmatch("[0-9a-f]{32}", p.name)])
    skipped_info = details(skipped)
    require(skipped_info["attachmentCount"] == 2 and skipped_info["omittedAttachmentCount"] == 2,
            "explicitly excluded attachment remains in authenticated manifest")
    away = scratch / "missing-synthetic-ciphertext"
    blob.rename(away)
    try:
        missing = scratch / "missing.ptb"
        failed = run("backup", "create", "--out", str(missing), success=False)
        require(b"E_MEDIA_MISSING" in failed.stderr.splitlines() and not missing.exists(),
                "a missing blob aborts before publication")
        create(missing, "--allow-missing")
        verify_and_preview(missing, [blob.name])
        missing_info = details(missing)
        require(missing_info["attachmentCount"] == 2 and missing_info["omittedAttachmentCount"] == 1,
                "missing local ciphertext is explicitly omitted")
    finally:
        away.rename(blob)
    # A present but damaged attachment must fail even with --allow-missing.
    original = blob.read_bytes()
    try:
        blob.write_bytes(original[:-1] + bytes([original[-1] ^ 1]))
        refused = scratch / "corrupt-media.ptb"
        run("backup", "create", "--out", str(refused), "--allow-missing", success=False)
        require(not refused.exists(), "corrupt ciphertext cannot become an authenticated omission")
    finally:
        blob.write_bytes(original)
    damaged = scratch / "damaged.ptb"
    damaged.write_bytes(saved[:-1] + bytes([saved[-1] ^ 1]))
    failed = run("--json", "backup", "info", str(damaged), "--code-stdin", payload=recovery, success=False)
    require(not failed.stdout and recovery.strip() not in failed.stderr,
            "damaged backup discloses no authenticated summary")

    def restore_command(archive):
        return ("restore", str(archive), "--headless", "--password-stdin", "--code-stdin")

    secrets_in = PASSWORD + b"\n" + recovery
    failed = run(*restore_command(damaged), profile="bad-archive", payload=secrets_in, success=False)
    require(b"E_BACKUP_AUTH" in failed.stderr.splitlines() and not (data / "bad-archive").exists()
            and not (vault / "bad-archive.json").exists(), "damaged archive is never published")

    preview = json.loads(run("--json", "restore", str(missing), "--dry-run", "--code-stdin",
                             profile="selected", payload=recovery).stdout)
    report = json.loads(run("--json", *restore_command(missing), profile="selected", payload=secrets_in).stdout)
    require(report == dict(preview, dryRun=False, restored=True), "restore preserves the exact preview inventory")
    require((data / "selected" / "recovery.pte").is_file(), "new profile has same-code recovery")
    run(*restore_command(destination), profile="selected", payload=secrets_in, success=False)
    run("unlock", "--password-stdin", profile="selected", payload=PASSWORD + b"\n")
    try:
        run("profile", "verify-recovery", "--code-stdin", profile="selected", payload=recovery)
        output = scratch / "recovered-attachment"
        run("attachment", "get", doc, second_id, "--out", str(output), profile="selected")
        require(output.read_bytes() == second.read_bytes(), "available media is recovered")
        attachments = json.loads(run("--json", "attachment", "list", doc, profile="selected").stdout)["result"]
        require({row["id"]: row["local"] for row in attachments} == {first_id: False, second_id: True},
                "omitted attachment reference is retained")
        require(not (data / "selected" / "media" / doc / blob.name).exists(), "omitted media remains absent")
    finally:
        run("agent", "stop", profile="selected")

    # A large synthetic attachment keeps the worker busy after the staging
    # directory appears so the parent can be killed before publication.
    large = scratch / "crash-attachment"
    with large.open("wb") as stream:
        stream.truncate(48 * 1024 * 1024)
    run("attachment", "add", doc, str(large))
    slow = scratch / "crash.ptb"
    create(slow)
    command = [*args, "--profile", "interrupted", *restore_command(slow)]
    with subprocess.Popen(command, env=env, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE) as frontend:
        try:
            frontend.stdin.write(secrets_in)
            frontend.stdin.close()
            children = Path(f"/proc/{frontend.pid}/task/{frontend.pid}/children")
            draft = data / ".restore-interrupted"
            for _ in range(5000):
                if draft.exists():
                    break
                if frontend.poll() is not None:
                    raise AssertionError("restore worker exited before interruption")
                time.sleep(0.002)
            require(draft.exists(), "restore has written a private draft")
            child, = children.read_text().split()
            worker = pidfd_open(int(child))
            try:
                frontend.kill()
                frontend.wait(timeout=10)
                require(bool(select.select([worker], [], [], 10)[0]), "restore worker dies with frontend")
            finally:
                os.close(worker)
        finally:
            if frontend.poll() is None:
                frontend.kill()
    require(not (data / "interrupted").exists() and not (vault / "interrupted.json").exists(),
            "interruption leaves no usable profile")
    run("agent", "start", profile="interrupted", success=False)
    require(not (data / "interrupted").exists(), "agent start preserves the interrupted restore")
    run(*restore_command(destination), profile="interrupted", payload=secrets_in)
    require((data / "interrupted" / "profile.json").is_file() and not draft.exists()
            and not (vault / ".restore-interrupted").exists(), "retry replaces and cleans the interrupted draft")


def offline_backup_privacy(run, scratch, recovery, replacement, writer, editor):
    sys.path.insert(0, str(ROOT / "tests" / "oracles"))
    from check_backup_vectors import decrypt_cli_archive

    forgotten = b"offlineforgottenarchivecanary"
    purged = b"offlinepurgedarchivecanary"
    current = b"surviving offline text"
    forget_id = run("add", "--date", "2026-01-03", payload=forgotten).stdout.decode().strip()
    purge_id = run("add", "--date", "2026-01-03", payload=purged).stdout.decode().strip()

    def create(name):
        archive = scratch / f"{name}.ptb"
        run("backup", "create", "--out", str(archive))
        return archive

    def restore(name, archive):
        run("restore", str(archive), "--headless", "--password-stdin", "--code-stdin",
            profile=name, payload=PASSWORD + b"\n" + recovery)
        run("unlock", "--password-stdin", profile=name, payload=PASSWORD + b"\n")

    attachment = scratch / "offline-purge-file"
    attachment.write_bytes(b"synthetic purge attachment")
    run("attachment", "add", purge_id, str(attachment))
    before = create("offline-before-removal")
    saved = before.read_bytes()
    payload = decrypt_cli_archive(recovery, before)
    require(forgotten in payload and purged in payload, "positive decrypted backup canaries")
    writer.write_text(f"import pathlib,sys; pathlib.Path(sys.argv[1]).write_bytes({current!r})\n")
    run("edit", forget_id, extra=editor)
    require(run("show", forget_id).stdout == current, "edit hides the old text")
    require(forgotten in decrypt_cli_archive(recovery, create("offline-before-forget")),
            "ordinary edits retain old text in the logical backup")

    run("forget", forget_id)
    run("rm", purge_id)
    run("purge", purge_id, "--yes")
    require(not (scratch / "data/a/media" / purge_id).exists(), "offline purge removes local encrypted media")
    after = create("offline-after-removal")
    require(after.read_bytes()[5:21] == saved[5:21],
            "archives written under the same code retain their public code ID")
    payload = decrypt_cli_archive(recovery, after)
    require(forgotten not in payload and purged not in payload and current in payload
            and bytes.fromhex(purge_id) not in payload, "applied removal cleans decrypted offline backup")

    restore("offline-after", after)
    try:
        require(run("show", forget_id, profile="offline-after").stdout == current
                and purge_id.encode() not in run("list", profile="offline-after").stdout,
                "offline restore preserves the new epoch and omits the purged record")
    finally:
        run("agent", "stop", profile="offline-after")

    refused = run("backup", "verify", str(before), "--code-stdin", payload=replacement, success=False)
    require(b"E_BACKUP_AUTH" in refused.stderr.splitlines(),
            "a valid replacement code cannot open an old backup")
    restore("offline-before", before)
    try:
        require(run("show", forget_id, profile="offline-before").stdout == forgotten
                and run("show", purge_id, profile="offline-before").stdout == purged
                and before.read_bytes() == saved,
                "the original code still restores the original immutable backup")
    finally:
        run("agent", "stop", profile="offline-before")


def migration_backups(run, stop, pid, data, document):
    profile = data / "a"
    store = profile / "store"
    report_without_copy = {"present": False, "versions": []}
    journal_layout = 8
    journal_copy = {"present": True, "versions": [journal_layout]}

    def report(*command):
        response = run(*command)
        require(os.fsencode(profile) not in response.stdout + response.stderr,
                "migration diagnostics contain no path")
        return json.loads(response.stdout)

    def seed_copy(pair, schema):
        # Seed maintenance metadata on a stopped synthetic store.
        # The core tests exercise actual v1→v2 migration and authentication.
        copy = pair / ".pre-migration"
        copy.mkdir(mode=0o700)
        for name in ("state.db", "mailbox.db"):
            shutil.copyfile(pair / name, copy / name)
            (copy / name).chmod(0o600)
        version = copy / "version"
        version.write_text(f"{schema}\n")
        version.chmod(0o600)
        return copy

    require(report("status", "--json", "--fields", "migrationBackup")
            == {"migrationBackup": report_without_copy}, "status projects an absent migration copy")
    run("contacts", "enable")
    run("--json", "search", payload=b"synthetic")
    run("--json", "--fields", "backlinks", "show", document)
    disposable = run("add", "--date", "2026-01-03",
                     payload=b"synthetic migration purge target").stdout.decode().strip()
    deep = report("doctor", "--deep")
    require(deep["status"] == "checked" and {"contacts", "journal"} <= deep["modules"].keys(),
            "deep doctor inspects journal and installed contacts")
    require(deep["modules"]["journal"]["status"] == "ok",
            "a newly added entry can await lazy search and backlink indexing")
    require(deep["modules"]["journal"]["checks"]["documents"] > 0 and
            deep["modules"]["journal"]["databases"][0]["cipherIntegrityCheck"] == "ok" and
            "synthetic migration purge target" not in json.dumps(deep),
            "deep doctor verifies encrypted state without content")
    run("lock")
    require(report("doctor", "--deep") == {"status": "unchecked"}, "locked deep doctor reads no data")
    stop()

    pending = store / ".pre-migration.pending"
    pending.mkdir(mode=0o700)
    require(report("doctor")["migrationBackup"] == report_without_copy,
            "doctor ignores incomplete unpublished migration copy")
    pending.rmdir()
    module_copy = seed_copy(profile / "modules" / "contacts", 1)
    require(report("doctor")["migrationBackup"] == {"present": True, "versions": [1]},
            "doctor reports retained module copy without running agent")
    shutil.rmtree(module_copy)

    old = seed_copy(store, 1)
    run("unlock", "--password-stdin", payload=PASSWORD + b"\n")
    pid()
    require(not old.exists(), "successful unlock retires a prior schema copy")
    stop()

    copy = seed_copy(store, journal_layout)
    require(report("doctor")["migrationBackup"] == journal_copy,
            "doctor reports retained journal copy without running agent")
    run("agent", "start")
    pid()
    locked = report("status", "--json")
    require(locked == {"status": "locked", "migrationBackup": journal_copy},
            "locked status permits migration metadata only")
    require(run("status").stdout == b"locked\n", "plain status stays stable")
    (copy / "version").write_bytes(b"invalid migration version\n")
    require(report("doctor")["migrationBackup"] == {"status": "E_MIGRATION_BACKUP"},
            "malformed copy metadata is unavailable")
    (copy / "version").write_text(f"{journal_layout}\n")

    run("unlock", "--password-stdin", payload=PASSWORD + b"\n")
    require(report("status", "--json")["migrationBackup"] == journal_copy,
            "failed migration copy remains until successful migration or removal")
    extra = copy / "unrecognized"
    extra.write_bytes(b"fixture that must survive refusal")
    refused = run("forget", document, success=False)
    require(b"E_MIGRATION_BACKUP" in refused.stderr.splitlines()
            and extra.read_bytes() == b"fixture that must survive refusal",
            "privacy transition refuses when a migration copy cannot be safely removed")
    extra.unlink()
    require(run("forget", document).stdout == b"forgotten\n" and not copy.exists(),
            "applied forget removes retained migration copy")
    stop()

    copy = seed_copy(store, journal_layout)
    run("unlock", "--password-stdin", payload=PASSWORD + b"\n")
    pid()
    run("rm", disposable)
    require(copy.is_dir(), "soft deletion retains migration copy")
    run("purge", disposable, "--yes")
    require(not copy.exists() and report("doctor")["migrationBackup"] == report_without_copy,
            "purge removes retained migration copy")


def all_module_archive(run, scratch, document, recovery):
    modules = {"journal", "contacts", "finance", "tags"}
    run("finance", "enable")
    account = json.loads(run("--json", "finance", "account", "Cash",
                             "--currency", "EUR", "--scale", "2").stdout)["id"]
    person = json.loads(run("--json", "contacts", "create", payload=b"Synthetic person").stdout)["id"]
    dest = scratch / "all-modules-export"
    run("export", "--json", str(dest), "--yes")
    manifest = json.loads((dest / "manifest.json").read_bytes())
    require(document in manifest["records"] and person in manifest["modules"]["contacts"]
            and account in manifest["modules"]["finance"] and manifest["modules"]["tags"],
            "one profile exports journal, contacts, finance and tag records")
    archive = scratch / "all-modules.ptb"
    run("backup", "create", "--out", str(archive))
    info = json.loads(run("--json", "backup", "info", str(archive), "--code-stdin", payload=recovery).stdout)
    require(set(info["modules"]) == modules, "authenticated backup covers the same four modules")
    verified = json.loads(run("--json", "backup", "verify", str(archive), "--code-stdin", payload=recovery).stdout)
    require(verified["verified"] and verified["documentCount"] == info["documentCount"],
            "all-module backup verifies")
    restored = "all-modules-restored"
    run("restore", str(archive), "--headless", "--password-stdin", "--code-stdin",
        profile=restored, payload=PASSWORD + b"\n" + recovery)
    try:
        run("unlock", "--password-stdin", profile=restored, payload=PASSWORD + b"\n")
        restored_dest = scratch / "restored-all-modules-export"
        run("export", "--json", str(restored_dest), "--yes", profile=restored)
        restored_manifest = json.loads((restored_dest / "manifest.json").read_bytes())
        require(all(restored_manifest[field] == manifest[field] for field in ("records", "modules")),
                "restored backup contains every exported document ID in its original module")
    finally:
        run("agent", "stop", profile=restored)
    report = json.loads(run("doctor", "--deep").stdout)
    require(report["status"] == "checked" and all(report["modules"][label]["status"] == "ok"
            for label in modules), "deep doctor checks the same four module stores")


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
                owned[process] = pidfd_open(process)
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
        init = ["profile", "init", "--headless", "--password-stdin"]
        refused = subprocess.run([*args, "--profile", "no-output", *init],
                                 input=PASSWORD + b"\n", capture_output=True, env=env,
                                 start_new_session=True, timeout=30)
        require(refused.returncode and b"E_RECOVERY_OUTPUT" in refused.stderr.splitlines()
                and not (data / "no-output" / "profile.json").exists(), "init requires a code channel")

        run("agent", "start", profile="tty")
        pid("tty")
        master, slave = os.openpty()
        try:
            def controlling_tty():
                os.setsid()
                fcntl.ioctl(slave, termios.TIOCSCTTY, 0)
            created = subprocess.run([*args, "--profile", "tty", *init], input=PASSWORD + b"\n",
                                     capture_output=True, env=env, pass_fds=(slave,),
                                     preexec_fn=controlling_tty, timeout=120)
            require(created.returncode == 0 and created.stdout == b"created\n", "TTY init result")
            os.set_blocking(master, False)
            terminal = os.read(master, 8192).splitlines()
            require(len(terminal) == 2 and b"Losing the code" in terminal[0]
                    and re.fullmatch(rb"[0-9a-f]{4}(?:-[0-9a-f]{4}){15}", terminal[1])
                    and terminal[1] not in created.stderr, "single TTY warning and code")
        finally:
            os.close(slave)
            os.close(master)
        stop("tty")

        rd,wr=os.pipe()
        try:
            channel=("--recovery-code-fd",str(wr))
            run("profile","init","--headless","--password-stdin",*channel,payload=b"password1234\n",pass_fds=(wr,),success=False)
            created = run("--json", *init, *channel, payload=PASSWORD+b"\n", pass_fds=(wr,))
            recovery=os.read(rd,256)
            require(json.loads(created.stdout) == {"result": "created"}
                    and re.fullmatch(rb"[0-9a-f]{4}(?:-[0-9a-f]{4}){15}\n", recovery)
                    and b"Losing the code" in created.stderr
                    and recovery.strip() not in created.stderr, "separate code channel for JSON init")
            require(stat.S_IMODE((data / "a/recovery.pte").stat().st_mode) == 0o600,
                    "headless recovery file permissions")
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
        blocked_backup = scratch / "unconfirmed.ptb"
        blocked = run("backup", "create", "--out", str(blocked_backup), success=False)
        require(b"E_PROFILE_CONFIRM_REQUIRED" in blocked.stderr.splitlines() and not blocked_backup.exists(),
                "unconfirmed offline profile cannot publish a backup")
        for command in [("add",), ("new",), ("edit", "ab" * 16)]:
            denied = run(*command, payload=BODY, success=False, extra={"VISUAL": "/bin/false"})
            require(b"E_PROFILE_CONFIRM_REQUIRED" in denied.stderr.splitlines(),
                    "confirmation required for " + command[0])
        canary = recovery.strip()
        confirm_args = [*args, "--profile", "a", "profile", "confirm", "--code-stdin"]
        with subprocess.Popen(confirm_args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.PIPE, env=env) as client:
            require(canary not in Path(f"/proc/{client.pid}/cmdline").read_bytes()
                    and all(canary not in os.fsencode(key + "=" + value) for key, value in env.items()),
                    "recovery code absent from confirmation argv and launch environment")
            stdout, stderr = client.communicate(recovery, timeout=120)
            require(client.returncode == 0 and canary not in stdout + stderr, "silent confirmation code")
        wrong = run("profile", "verify-recovery", "--code-stdin", payload=canary + b"x\n", success=False)
        for result in (wrong, run("doctor", "--log"), run("doctor", "--preview")):
            require(canary not in result.stdout + result.stderr, "no recovery code in diagnostics or errors")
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
        pending_fd = pidfd_open(pending.pid)
        try:
            for _ in range(100):
                if ready.exists():
                    break
                time.sleep(.02)
            require(ready.exists(), "actual editor child started")
            pidfd_send_signal(pending_fd, signal.SIGTERM)
            stdout, stderr = pending.communicate(timeout=5)
            require(pending.returncode != 0 and PASSWORD not in stdout + stderr, "interrupted editor refuses save")
        finally:
            if pending.poll() is None:
                pidfd_send_signal(pending_fd, signal.SIGKILL)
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
        blocked_backup = scratch / "restored-without-writer.ptb"
        blocked = run("backup", "create", "--out", str(blocked_backup), profile="b", success=False)
        require(b"E_RECOVERY_MISSING" in blocked.stderr.splitlines() and not blocked_backup.exists(),
                "recovered documents remain usable while backup requires the recovery code")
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
        offline_backups(run, args, env, scratch, runtime, data, vault, item, attachment, recovery)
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
        offline_backup_privacy(run, scratch, recovery, replacement, writer, editor)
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
                    require(canary not in content, "no recovery code in persistent files")
                    require(stat.S_IMODE(path.stat().st_mode) == 0o600, "file permissions")
        # Abrupt agent kill releases kernel locks; stale socket is safely replaced.
        process = pid()
        pidfd_send_signal(owned[process], signal.SIGKILL)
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
        migration_backups(run, stop, pid, data, document)
        all_module_archive(run, scratch, document, recovery)
        stop()
        stop("b")
    finally:
        # Only PIDs authenticated by our own isolated socket are eligible.
        for name in ["a", "b", "ss"]:
            if (runtime / (name + ".sock")).exists():
                subprocess.run(args + ["--profile", name, "agent", "stop"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=5, env=env)
        for descriptor in owned.values():
            try:
                pidfd_send_signal(descriptor, signal.SIGTERM)
            except ProcessLookupError:
                pass
            finally:
                os.close(descriptor)

print("PASS: isolated local CLI/agent lifecycle, restore, editor, timeout, crash, IPC;", checked, "checks")
