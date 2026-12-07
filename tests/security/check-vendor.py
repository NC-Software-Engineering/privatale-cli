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
"""Mutation tests for the third-party integrity boundary (no network)."""
import json
from pathlib import Path
import shutil
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))
from vendor_integrity import verified_vendor_files, verified_web_vendor_files


def reject(root):
    try:
        verified_vendor_files(root)
    except (ValueError, FileNotFoundError):
        return
    raise AssertionError("corrupted/unlisted vendor input passed verification")


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    shutil.copytree(ROOT / "vendor", root / "vendor")
    assert len(verified_vendor_files(root)) == 242
    source = root / "vendor/loro-internal/src/version.rs"
    original = source.read_bytes()
    source.write_bytes(original + b"\n// changed\n")
    reject(root)
    source.write_bytes(original)
    source.unlink()
    reject(root)
    source.write_bytes(original)
    extra = root / "vendor/loro-internal/unlisted.rs"
    extra.write_text("// not in the published inventory\n")
    reject(root)
    extra.unlink()
    extra.symlink_to(source)
    reject(root)
    extra.unlink()
    manifest = root / "vendor/provenance.json"
    original_manifest = manifest.read_bytes()
    data = json.loads(original_manifest)
    data["packages"]["loro-internal"]["version"] = "0.0.0"
    manifest.write_text(json.dumps(data))
    reject(root)
    manifest.write_bytes(original_manifest)
    assert len(verified_vendor_files(root)) == 242
    storage = root / "storage"
    (root / "vendor").rename(storage)
    (root / "vendor").symlink_to(storage, target_is_directory=True)
    reject(root)
    (root / "vendor").unlink()
    storage.rename(root / "vendor")
    assert len(verified_vendor_files(root)) == 242

def reject_web(root):
    try:
        verified_web_vendor_files(root)
    except (ValueError, FileNotFoundError, KeyError):
        return
    raise AssertionError("corrupted/unlisted browser vendor input passed verification")


with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    shutil.copytree(ROOT / "platforms/web/vendor", root / "platforms/web/vendor")
    shutil.copytree(ROOT / "LICENSES", root / "LICENSES")
    assert len(verified_web_vendor_files(root)) == 3
    binary = root / "platforms/web/vendor/sqlite-wasm/sqlite3.wasm"
    original = binary.read_bytes()
    binary.write_bytes(original[:1000] + bytes([original[1000] ^ 1]) + original[1001:])
    reject_web(root)
    binary.write_bytes(original + b"\0")
    reject_web(root)
    binary.unlink()
    reject_web(root)
    binary.write_bytes(original)
    extra = root / "platforms/web/vendor/sqlite-wasm/unlisted.mjs"
    extra.write_text("// not in the published inventory\n")
    reject_web(root)
    extra.unlink()
    extra.symlink_to(binary)
    reject_web(root)
    extra.unlink()
    manifest = root / "platforms/web/vendor/provenance.json"
    original_manifest = manifest.read_bytes()
    for field, value in [("version", "0.0.0"), ("license", "MIT"), ("name", "sqlite-wasm")]:
        data = json.loads(original_manifest)
        data["packages"]["sqlite-wasm"][field] = value
        manifest.write_text(json.dumps(data))
        reject_web(root)
    data = json.loads(original_manifest)
    del data["packages"]["sqlite-wasm"]["files"]["sqlite3-opfs-async-proxy.js"]
    manifest.write_text(json.dumps(data))
    reject_web(root)
    manifest.write_bytes(original_manifest)
    (root / "LICENSES/Apache-2.0.txt").unlink()
    reject_web(root)

print("PASS: vendor baseline plus byte mutation, missing, unlisted, symlink (file/root) and version negative cases")
