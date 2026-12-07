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
"""Run the shell examples of the public documents as they are written.

Every fenced `sh` or `bash` block in a tracked Markdown file must be listed in
EXAMPLES. A listed example either runs here, unchanged, or names the reason it
cannot run in an offline check. A block that is not listed fails the check, so
an example cannot be added or renamed without that decision.

Usage: check-doc-examples.py [PATH-TO-privatale]
The release binary must exist; scripts/check-p3.sh builds it. The agents that
the examples start need a memlock limit of at least 64 MiB.
"""
import os
import pty
import re
import resource
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
BLOCK = re.compile(r"^```(sh|bash)\n(.*?)^```", re.S | re.M)
PASSWORD = "Synthetic-check-2026!"
CHECKS = "it runs complete check scripts; run those scripts directly"
NETWORK = "it installs tools or reads advisories from the network"

# Keyed by file and the first line of the block.
#   {}            run as written in an empty home directory
#   profile       first create and unlock a synthetic profile of this name
#                 ("" is the default profile); `setup` adds commands for it
#   needs         tools the example calls besides privatale; a missing tool
#                 leaves the example unverified, not passed
#   terminal      the line typed at the example's confirmation prompt
#   skip          the reason the example does not run here
EXAMPLES = {
    ("AGENTS.md", "set -eu"): {},
    ("CONTRIBUTING.md", "python3 scripts/bootstrap-tools.py"): {"skip": NETWORK},
    ("CONTRIBUTING.md",
     "cargo install --locked --version 0.7.1 --root .tools --no-default-features "
     "--features native_crypto --bin oo7-daemon oo7-daemon"): {"skip": NETWORK},
    ("README.md", "cargo fetch --locked"): {"skip": NETWORK},
    ("README.md", "python3 scripts/bootstrap-tools.py"): {"skip": NETWORK},
    ("README.md", 'sudo systemd-run --unit=privatale-agent-demo --uid="$(id -un)" \\'):
        {"skip": "it needs sudo and a systemd service manager"},
    ("docs/architecture/adding-a-module.md", "bash scripts/check-b32-host.sh --privatecon"):
        {"skip": CHECKS},
    ("docs/architecture/p2-local-state.md", "bash scripts/check-p2.sh"): {"skip": CHECKS},
    ("docs/architecture/p3-linux-cli.md", "("): {},
    ("docs/architecture/p3-linux-cli.md",
     "left=$(privatale --json finance account Cash --currency EUR --scale 2 | jq -r .id)"):
        {"profile": "", "setup": [["finance", "enable"]], "needs": ["jq"]},
    ("docs/architecture/p3-linux-cli.md", "bash scripts/check-b32-host.sh --finance"):
        {"skip": CHECKS},
    ("docs/architecture/p3-linux-cli.md",
     "id=$(printf '%s' 'Casey Example' | privatale --json contacts create | jq -r .id)"):
        {"skip": "it ends with a sync, which needs an account on a sync server"},
    ("docs/architecture/p3-linux-cli.md",
     "privatale --profile synthetic mcp grant --module journal --since 2026-01-01 "
     "--until 2026-01-31 --expires 1h --tools find,read,propose_edit"):
        {"profile": "synthetic", "terminal": "yes"},
    ("docs/architecture/prototype.md", 'export PATH="$HOME/.cargo/bin:$PATH"'): {"skip": CHECKS},
    ("docs/architecture/prototype.md", "node tests/web/browser-server.mjs"):
        {"skip": "it starts a server that runs until it is stopped"},
    ("docs/architecture/search-query-v1.md",
     "printf '%s\\n' 'tag:\"Лятна почивка\" date:2026 \"на море\" плаж* -дъжд' "
     "| privatale --json search --query"): {"profile": ""},
    ("platforms/android-media-test/README.md", "bash scripts/check-android-media.sh"):
        {"skip": "it needs a connected Android device"},
    ("platforms/web/vendor/README.md",
     "python3 scripts/vendor_integrity.py --npm-archive sqlite-wasm-3.54.1-build1.tgz"):
        {"skip": "it needs the published archive, which is downloaded first"},
}


def examples():
    """Yield (file, line, shell, text) for each shell block of the tracked documents."""
    files = subprocess.check_output(["git", "ls-files", "-z", "*.md"], cwd=ROOT).split(b"\0")
    for name in sorted(f.decode() for f in files if f):
        if name.startswith("vendor/"):
            continue
        text = (ROOT / name).read_text(encoding="utf-8")
        for match in BLOCK.finditer(text):
            yield name, text.count("\n", 0, match.start()) + 1, match.group(1), match.group(2)


def codes(stderr):
    """Only the fixed codes: an example's other output is not repeated here."""
    found = re.findall(r"^E_[A-Z_]+$", stderr.decode(errors="replace"), re.M)
    return ", ".join(found) or "no fixed code"


class Sandbox:
    """An empty home, runtime and working directory with the binary in reach."""

    def __init__(self, binary):
        self.base = Path(tempfile.mkdtemp(prefix="privatale-doc-examples-"))
        self.runtime = Path(tempfile.mkdtemp(prefix="privatale-doc-examples-", dir="/dev/shm"))
        self.work = self.base / "work"
        for part in ("home", "tmp", "bin", "work/target/release"):
            (self.base / part).mkdir(parents=True, mode=0o700)
        # The walkthroughs call target/release/privatale; the short examples call privatale.
        (self.work / "target/release/privatale").symlink_to(binary)
        (self.base / "bin/privatale").symlink_to(binary)
        self.env = {
            "PATH": f"{self.base / 'bin'}:/usr/local/bin:/usr/bin:/bin",
            "HOME": str(self.base / "home"),
            "XDG_RUNTIME_DIR": str(self.runtime),
            "TMPDIR": str(self.base / "tmp"),
            "LANG": "C.UTF-8",
        }
        self.profiles = []
        self.before = set(os.listdir("/dev/shm"))

    def privatale(self, profile, *args, stdin="", pass_fds=()):
        selector = ["--profile", profile] if profile else []
        return subprocess.run(["privatale", *selector, *args], cwd=self.work, env=self.env,
                              input=stdin.encode(), capture_output=True, pass_fds=pass_fds,
                              timeout=120)

    def profile(self, name, setup):
        """Create, unlock and confirm a headless synthetic profile."""
        self.profiles.append(name)
        read_fd, write_fd = os.pipe()
        try:
            created = self.privatale(name, "profile", "init", "--headless", "--password-stdin",
                                     "--recovery-code-fd", str(write_fd),
                                     stdin=PASSWORD + "\n", pass_fds=(write_fd,))
            os.close(write_fd)
            write_fd = -1
            code = os.read(read_fd, 4096).decode().strip()
        finally:
            os.close(read_fd)
            if write_fd >= 0:
                os.close(write_fd)
        steps = [(created, "profile init")]
        if created.returncode == 0:
            steps += [
                (self.privatale(name, "unlock", "--password-stdin", stdin=PASSWORD + "\n"),
                 "unlock"),
                (self.privatale(name, "profile", "confirm", "--code-stdin", stdin=code + "\n"),
                 "profile confirm"),
            ]
            steps += [(self.privatale(name, *command), " ".join(command)) for command in setup]
        for result, step in steps:
            if result.returncode != 0:
                return f"preparing the profile failed at `{step}`: {codes(result.stderr)}"
        return None

    def run(self, shell, text, terminal):
        """Run the block unchanged. `-e` stops at the first failing command."""
        command = [shell, "-e", "-c", text]
        if terminal is None:
            return subprocess.run(command, cwd=self.work, env=self.env, stdin=subprocess.DEVNULL,
                                  capture_output=True, timeout=600)
        master, slave = pty.openpty()
        try:
            child = subprocess.Popen(command, cwd=self.work, env=self.env, stdin=slave,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            os.write(master, (terminal + "\n").encode())
            out, err = child.communicate(timeout=600)
        finally:
            os.close(slave)
            os.close(master)
        return subprocess.CompletedProcess(command, child.returncode, out, err)

    def close(self):
        for name in self.profiles:
            self.privatale(name, "agent", "stop")
        # The walkthroughs make their own runtime directory in /dev/shm.
        for name in set(os.listdir("/dev/shm")) - self.before:
            path = Path("/dev/shm") / name
            if (name.startswith(("privatale-example.", "privatale-guide."))
                    and path.stat().st_uid == os.getuid()):
                shutil.rmtree(path, ignore_errors=True)
        shutil.rmtree(self.base, ignore_errors=True)
        shutil.rmtree(self.runtime, ignore_errors=True)


def main():
    default = Path(os.environ.get("CARGO_TARGET_DIR", ROOT / "target")) / "release/privatale"
    binary = Path(sys.argv[1]) if len(sys.argv) > 1 else default
    binary = binary if binary.is_absolute() else Path.cwd() / binary
    if len(sys.argv) > 2 or not (binary.is_file() and os.access(binary, os.X_OK)):
        print("FAIL: build the release binary first (see scripts/check-p3.sh) or pass its path",
              file=sys.stderr)
        return 1
    soft = resource.getrlimit(resource.RLIMIT_MEMLOCK)[0]
    if soft != resource.RLIM_INFINITY and soft < 64 * 1024 * 1024:
        print("FAIL: the examples start agents, which need a memlock limit of at least 64 MiB",
              file=sys.stderr)
        return 1

    found = list(examples())
    keys = [(name, text.split("\n", 1)[0]) for name, _, _, text in found]
    failed = False
    for key in sorted(set(keys)):
        if keys.count(key) != 1:
            print(f"FAIL: {key[0]} has two examples that start with the same line: {key[1]}")
            failed = True
    for (name, line, _, _), key in zip(found, keys):
        if key not in EXAMPLES:
            print(f"FAIL: {name}:{line} is not listed in EXAMPLES")
            failed = True
    for key in sorted(set(EXAMPLES) - set(keys)):
        print(f"FAIL: EXAMPLES lists an example that {key[0]} no longer has: {key[1]}")
        failed = True
    if failed:
        return 1

    ran, skipped, unverified = 0, 0, []
    for (name, line, shell, text), key in zip(found, keys):
        entry = EXAMPLES[key]
        where = f"{name}:{line}"
        if "skip" in entry:
            print(f"NOT RUN: {where}: {entry['skip']}")
            skipped += 1
            continue
        missing = [tool for tool in entry.get("needs", []) if shutil.which(tool) is None]
        if missing:
            unverified.append(f"{where} needs {', '.join(missing)}")
            print("UNVERIFIED: " + unverified[-1])
            continue
        sandbox = Sandbox(binary)
        try:
            problem = None
            if "profile" in entry:
                problem = sandbox.profile(entry["profile"], entry.get("setup", []))
            if problem is None:
                result = sandbox.run(shell, text, entry.get("terminal"))
                if result.returncode != 0:
                    problem = f"exit status {result.returncode}: {codes(result.stderr)}"
        except subprocess.TimeoutExpired:
            problem = "it did not finish in time"
        finally:
            sandbox.close()
        if problem:
            print(f"FAIL: {where}: {problem}")
            failed = True
        else:
            print(f"RAN: {where}")
            ran += 1
    if failed:
        return 1
    summary = f"{ran} documentation examples ran as written, {skipped} are listed as not run here"
    if unverified:
        print(f"PASS except UNVERIFIED: {summary} ({'; '.join(unverified)})")
    else:
        print("PASS: " + summary)
    return 0


if __name__ == "__main__":
    sys.exit(main())
