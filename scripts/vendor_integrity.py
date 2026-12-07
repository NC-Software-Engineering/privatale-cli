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
upstream byte. With --npm-archive, also verify the published npm archive of the
browser SQLite build. No extraction, network access, or manifest regeneration.
"""
import argparse
import base64
import hashlib
import json
from pathlib import Path
import tarfile

ROOT = Path(__file__).resolve().parents[1]
APPROVED = {
    "loro-internal": ("1.17.1", {"Cargo.toml", "src/version.rs"}),
    "serde_columnar": ("0.3.14", {"Cargo.toml"}),
}
# Unmodified published files for the browser; nothing here is patched.
WEB_APPROVED = {
    "sqlite-wasm": (
        "@sqlite.org/sqlite-wasm",
        "3.54.1-build1",
        "Apache-2.0",
        {"index.mjs", "sqlite3.wasm", "sqlite3-opfs-async-proxy.js"},
    ),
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


def verified_web_vendor_files(root=ROOT, npm_archive=None):
    """Return the browser third-party files after checking every byte."""
    vendor = root / "platforms/web/vendor"
    if not vendor.is_dir() or vendor.is_symlink():
        raise ValueError("unsafe web vendor root")
    manifest = json.loads((vendor / "provenance.json").read_text())
    if manifest["schema"] != 1 or set(manifest["packages"]) != set(WEB_APPROVED):
        raise ValueError("unexpected web vendor package inventory")
    base = Path("platforms/web/vendor")
    expected = {base / "provenance.json", base / "README.md"}
    verified = set()
    for directory, (name, version, license_id, names) in WEB_APPROVED.items():
        package = manifest["packages"][directory]
        if (package["name"], package["version"], package["license"]) != (name, version, license_id):
            raise ValueError("unapproved web vendor version or license")
        if set(package["files"]) != names:
            raise ValueError("unexpected web vendor file list")
        if not (root / package["license_file"]).is_file():
            raise ValueError("missing web vendor license text")
        for rel, record in package["files"].items():
            path = base / directory / rel
            target = root / path
            if not target.is_file() or target.is_symlink():
                raise ValueError(f"missing or unsafe web vendor file: {path}")
            data = target.read_bytes()
            if len(data) != record["size"] or digest(data) != record["sha256"]:
                raise ValueError(f"web vendor integrity mismatch: {path}")
            expected.add(path)
            verified.add(path)
        if npm_archive is not None:
            data = npm_archive.read_bytes()
            algorithm, _, value = package["archive_integrity"].partition("-")
            if algorithm != "sha512" or hashlib.sha512(data).digest() != base64.b64decode(value):
                raise ValueError("npm archive integrity mismatch")
            if digest(data) != package["archive_sha256"]:
                raise ValueError("npm archive integrity mismatch")
            retained = {record["archive_path"]: record for record in package["files"].values()}
            members = set()
            with tarfile.open(npm_archive, "r:gz") as stream:
                for member in stream.getmembers():
                    if not member.isfile() or not member.name.startswith("package/"):
                        raise ValueError("unsafe npm archive member")
                    rel = member.name[len("package/"):]
                    members.add(rel)
                    if rel in retained and digest(stream.extractfile(member).read()) != retained[rel]["sha256"]:
                        raise ValueError("npm archive source integrity mismatch")
            if members != set(retained) | set(package["omitted"]):
                raise ValueError("npm archive inventory mismatch")
    actual = {p.relative_to(root) for p in vendor.rglob("*") if p.is_file() or p.is_symlink()}
    if actual != expected or any((root / p).is_symlink() for p in actual):
        raise ValueError("unlisted or missing web vendor material")
    return verified


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--archives", type=Path)
    parser.add_argument("--npm-archive", type=Path)
    args = parser.parse_args()
    verified_vendor_files(archives=args.archives)
    verified_web_vendor_files(npm_archive=args.npm_archive)
    print("PASS: vendor inventory, original notices and approved patch surface")
