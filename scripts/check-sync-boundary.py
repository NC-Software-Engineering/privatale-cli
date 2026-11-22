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
"""The sync runtime and the sync store's general parts name no record model.

Outside its tests, comments and string literals, `privatale-sync` may not name the diary
module or the Markdown code, and the general files of the sync store may not
name `Entry` (they still use the packet and notice-reason types).
An optional argument is the tree to check (default: this repository).
"""
from pathlib import Path
import re
import sys

ROOT = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).resolve().parent.parent
RUNTIME = re.compile(r"\bdocuments\b|\bmarkdown\b")
TEXT = re.compile(r'"(?:\\.|[^"\\])*"')
STORE = re.compile(r"\bEntry\b")
STORE_FILES = ["sync.rs", "sync/history.rs", "sync/review.rs"]


def code(path):
    """Numbered code lines outside the file's own test module and comments."""
    inside = False
    for n, line in enumerate(path.read_text().splitlines(), 1):
        if inside:
            inside = line != "}"
        elif line == "mod tests {":
            inside = True
        elif line != "mod tests;" and not line.lstrip().startswith("//"):
            yield n, TEXT.sub('""', line.split(" // ")[0])


found = []
runtime = sorted((ROOT / "crates/privatale-sync/src").rglob("*.rs"))
store = [ROOT / "crates/privatale-core/src/native_store" / f for f in STORE_FILES]
if not runtime or not all(p.is_file() for p in store):
    sys.exit("sync boundary: expected source files are missing")
for rule, paths in ((RUNTIME, runtime), (STORE, store)):
    for path in paths:
        found += [f"{path.relative_to(ROOT)}:{n}" for n, line in code(path) if rule.search(line)]
if found:
    print("\n".join(found), file=sys.stderr)
    sys.exit("sync boundary: a record model is named outside the tests")
print(f"PASS sync boundary: {len(runtime) + len(store)} files name no record model")
