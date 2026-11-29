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
"""Verify the complete, explicitly approved third-party source inventory.

With --archives, also verify original crates.io archives and every retained
upstream byte. No extraction, network access, or manifest regeneration.
"""
import argparse
import hashlib
import json
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[1]
APPROVED = {
    "loro-internal": ("1.17.1", {"Cargo.toml", "src/version.rs"}),
    "serde_columnar": ("0.3.14", {"Cargo.toml"}),
}


def digest(data):
    return hashlib.sha256(data).hexdigest()


def verified_vendor_files(root=ROOT, archives=None):
    vendor = root / "vendor"
    if not vendor.is_dir() or vendor.is_symlink():
        raise ValueError("unsafe vendor root")
    manifest = json.loads((vendor / "provenance.json").read_text())
    if manifest["schema"] != 1 or set(manifest["packages"]) != set(APPROVED):
        raise ValueError("unexpected vendor package inventory")
    expected = {Path("vendor/provenance.json"), Path("vendor/README.md")}
    verified = set()
    for name, (version, changes) in APPROVED.items():
        package = manifest["packages"][name]
        if package["version"] != version or set(package["modified"]) != changes:
            raise ValueError("unapproved vendor version or patch surface")
        changed = set()
        for rel, record in package["files"].items():
            path = Path("vendor") / name / rel
            if Path(rel).is_absolute() or ".." in Path(rel).parts:
                raise ValueError("unsafe vendor path")
            target = root / path
            if not target.is_file() or target.is_symlink():
                raise ValueError(f"missing or unsafe vendor file: {path}")
            if digest(target.read_bytes()) != record["sha256"]:
                raise ValueError(f"vendor integrity mismatch: {path}")
            if "upstream" in record and record["upstream"] != record["sha256"]:
                changed.add(rel)
            expected.add(path)
            verified.add(path)
        if changed != changes:
            raise ValueError("unexpected modified vendor source")
        if archives is not None:
            archive = archives / f"{name}-{version}.crate"
            if digest(archive.read_bytes()) != package["archive_sha256"]:
                raise ValueError("upstream archive integrity mismatch")
            upstream_files = set()
            with tarfile.open(archive, "r:gz") as stream:
                for member in stream.getmembers():
                    if member.isdir():
                        continue
                    prefix = f"{name}-{version}/"
                    if not member.isfile() or not member.name.startswith(prefix):
                        raise ValueError("unsafe archive member")
                    rel = member.name[len(prefix):]
                    upstream_files.add(rel)
                    if rel in package["omitted"]:
                        continue
                    record = package["files"][rel]
                    if digest(stream.extractfile(member).read()) != record["upstream"]:
                        raise ValueError("upstream source integrity mismatch")
            retained = {rel for rel, rec in package["files"].items() if "upstream" in rec}
            # Cargo adds .cargo-ok after unpacking; it is not an archive member.
            omitted = set(package["omitted"]) - {".cargo-ok", ".cargo-checksum.json"}
            if retained & omitted or upstream_files != retained | omitted:
                raise ValueError("upstream archive inventory mismatch")
    actual = {p.relative_to(root) for p in vendor.rglob("*") if p.is_file() or p.is_symlink()}
    if actual != expected or any((root / p).is_symlink() for p in actual):
        raise ValueError("unlisted or missing vendor material")
    return verified


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path)
    args = parser.parse_args()
    verified_vendor_files(archives=args.archives)
    print("PASS: vendor inventory, original notices and approved patch surface")
