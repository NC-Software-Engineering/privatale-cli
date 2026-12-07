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
"""Actual encrypted Secret Service on a PRIVATE Unix bus and synthetic keyring."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
TARGET = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")).resolve()
BINARY = Path(os.environ.get("P3_TEST_BINARY", TARGET / "release/privatale"))
BROKER = TARGET / "release/examples/p3-test-bus"
DAEMON = ROOT / ".tools/bin/oo7-daemon"
if not DAEMON.is_file():
    raise SystemExit("Missing pinned isolated test provider: run scripts/install-oo7-daemon.sh")
with tempfile.TemporaryDirectory(prefix="privatale-p3-ss-") as base, tempfile.TemporaryDirectory(prefix="privatale-p3-ss-", dir="/dev/shm") as ram:
    base, ram = Path(base), Path(ram)
    home = base / "home"
    home.mkdir(mode=0o700)
    env = dict(os.environ, HOME=str(home), XDG_DATA_HOME=str(home / "data"), XDG_CONFIG_HOME=str(home / "config"), XDG_RUNTIME_DIR=str(ram), DBUS_SESSION_BUS_ADDRESS="unix:path=" + str(ram / "bus"))
    args = [str(BINARY), "--data-dir", str(base / "app"), "--key-dir", str(base / "vault"), "--runtime-dir", str(ram / "app")]
    body = b"# Synthetic isolated Secret Service fixture\n"
    broker = provider = agent = None
    with (base / "broker.log").open("wb") as broker_log, (base / "provider.log").open("wb") as provider_log:
        try:
            broker = subprocess.Popen([str(BROKER), str(ram / "bus")], stdout=broker_log, stderr=broker_log, env=env)
            for _ in range(100):
                if (ram / "bus").exists():
                    break
                if broker.poll() is not None:
                    raise AssertionError("isolated broker failed")
                time.sleep(.05)
            provider = subprocess.Popen([str(DAEMON), "--login"], stdin=subprocess.PIPE, stdout=provider_log, stderr=provider_log, env=env)
            provider.stdin.write(secrets.token_hex(24).encode())
            provider.stdin.close()
            time.sleep(1)

            agent_log = (base / "agent.log").open("wb")
            agent = subprocess.Popen(args + ["agent", "run"], stdout=agent_log, stderr=agent_log, env=dict(env, RUST_MIN_STACK="262144"))
            for _ in range(100):
                if (ram / "app/default.sock").exists():
                    break
                time.sleep(.05)

            def run(*command, payload=None, success=True, pass_fds=()):
                result = subprocess.run(args + list(command), input=payload, pass_fds=pass_fds, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, timeout=120)
                if (result.returncode == 0) != success:
                    agent_log.flush()
                    for line in (base / "agent.log").read_text().splitlines():
                        if line.startswith(("E_MLOCK_VERIFY_UNLOCKED bytes=", "E_MLOCK_VERIFY_DROPPABLE bytes=", "E_MLOCK_RANGE errno=", "E_MLOCK_SUMMARY ", "E_MLOCK_UNSTABLE ")) or line in {"E_MLOCK", "E_MLOCK_RANGE", "E_MLOCK_VERIFY_UNLOCKED", "E_MEMORY", "E_STORE", "E_SECRET_SERVICE", "E_KEY_WRAP", "E_INTERNAL", "E_PROFILE"}:
                            print(line)
                    raise AssertionError("isolated Secret Service command: " + command[0])
                return result

            rd, wr = os.pipe()
            try:
                created = run("profile", "init", "--recovery-code-fd", str(wr), pass_fds=(wr,))
                code = os.read(rd, 256).strip()
            finally:
                os.close(rd)
                os.close(wr)
            assert code and created.stdout == b"created\n" and code not in created.stderr
            assert b"Losing the code" in created.stderr
            assert (base / "app/default/recovery.pte").stat().st_mode & 0o777 == 0o600
            if json.loads(run("doctor").stdout)["keyStore"] != "ok":
                raise AssertionError("service readiness")
            run("unlock")
            blocked = run("add", payload=body, success=False)
            assert b"E_PROFILE_CONFIRM_REQUIRED" in blocked.stderr
            run("profile", "confirm", "--code-stdin", payload=b"wrong\n", success=False)
            run("profile", "confirm", "--code-stdin", payload=code + b"\n")
            document = run("add", payload=body).stdout.decode().strip()
            if run("show", document).stdout != body:
                raise AssertionError("isolated provider content")
            run("lock")
            run("show", document, success=False)
            run("unlock")
            if run("show", document).stdout != body:
                raise AssertionError("isolated provider reopen")
            run("agent", "stop")
            time.sleep(.1)
            run("unlock")
            if run("show", document).stdout != body:
                raise AssertionError("isolated provider agent restart")
            archive = base / "desktop.ptb"
            run("backup", "create", "--out", str(archive))
            run("agent", "stop")
            agent_log.flush()
            assert code not in (base / "agent.log").read_bytes()
            # Stop the provider: the selected backend must NOT become headless.
            provider.terminate()
            provider.wait(timeout=10)
            time.sleep(.1)
            run("unlock", success=False)
            diagnosis=json.loads(run("doctor").stdout)
            if diagnosis["keyStore"] != "E_SECRET_SERVICE" or not any("bus" in hint for hint in diagnosis["hints"]):
                raise AssertionError("missing service readiness")
            restore = ("--json", "--profile", "copy", "restore", str(archive), "--code-stdin")
            failed = run(*restore, payload=code + b"\n", success=False)
            assert b"E_SECRET_SERVICE" in failed.stderr.splitlines() and not failed.stdout
            assert not (base / "app/copy").exists()

            # A fresh provider home has no original keyring item.
            empty_home = base / "empty-keyring"
            empty_home.mkdir(mode=0o700)
            provider_env = dict(env, HOME=str(empty_home), XDG_DATA_HOME=str(empty_home / "data"),
                                XDG_CONFIG_HOME=str(empty_home / "config"))
            provider = subprocess.Popen([str(DAEMON), "--login"], stdin=subprocess.PIPE,
                                        stdout=provider_log, stderr=provider_log, env=provider_env)
            provider.stdin.write(secrets.token_hex(24).encode())
            provider.stdin.close()
            time.sleep(1)
            run("unlock", success=False)
            run("profile", "restore", "--code-stdin", payload=code + b"\n")
            run("unlock")
            assert run("show", document).stdout == body
            run("profile", "verify-recovery", "--code-stdin", payload=code + b"\n")
            added = run("add", payload=b"synthetic after keyring loss").stdout.decode().strip()
            assert run("show", added).stdout == b"synthetic after keyring loss"
            # Retry a desktop restore with the original code once the
            # chosen provider is ready again.
            copied = run(*restore, payload=code + b"\n")
            assert json.loads(copied.stdout)["profile"] == "copy"
            assert code not in copied.stdout + copied.stderr
            assert not (base / "app/.restore-copy").exists()
            assert not (base / "vault/.restore-copy").exists()
            run("--profile", "copy", "unlock")
            assert run("--profile", "copy", "show", document).stdout == body
            run("--profile", "copy", "profile", "verify-recovery", "--code-stdin", payload=code + b"\n")
            run("agent", "stop")
        finally:
            subprocess.run(args + ["--profile", "copy", "agent", "stop"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=5)
            subprocess.run(args + ["agent", "stop"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=env, timeout=5)
            for process in [agent, provider, broker]:
                if process is not None and process.poll() is None:
                    process.terminate()
                    try:
                        process.wait(timeout=10)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)
print("PASS: real isolated encrypted Secret Service set/get/relock/restart/no-fallback/code restore and backup restore")
