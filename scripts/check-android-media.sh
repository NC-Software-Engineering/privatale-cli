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
# Android media test host, local checks only (no device, no downloads, no
# signing): the JNI binding through a desktop JVM, then, when an Android SDK
# with platform 35 and build-tools 35.0.0 is installed, a compile-only check
# of the host against android.jar, dexing and the manifest/resources link.
# The arm64 native build and every device step need tools this script never
# fetches (Android NDK, the aarch64-linux-android Rust target).
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
[ "$(uname -s)" = Linux ] || { echo 'Linux required' >&2; exit 1; }
command -v javac >/dev/null && command -v java >/dev/null || { echo 'JDK 17+ required' >&2; exit 1; }
host=platforms/android-media-test
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

cargo build --locked --offline -p privatale-core --example android-media
javac --release 17 -Xlint:all -Werror -d "$work/host" \
  "$host/src/com/privatale/mediatest/MediaVault.java" \
  "$host/host-check/com/privatale/mediatest/HostCheck.java"
java -Xcheck:jni -Djava.library.path=target/debug/examples -cp "$work/host" com.privatale.mediatest.HostCheck \
  2>&1 | tee "$work/host.log"
# -Xcheck:jni only warns; any warning is a failure here.
if grep -q 'WARNING in native method' "$work/host.log"; then
  echo 'FAIL: JNI check warning' >&2; exit 1
fi

sdk=${ANDROID_HOME:-${ANDROID_SDK_ROOT:-}}
platform="$sdk/platforms/android-35/android.jar"
tools="$sdk/build-tools/35.0.0"
if [ -z "$sdk" ] || [ ! -f "$platform" ] || [ ! -x "$tools/d8" ] || [ ! -x "$tools/aapt2" ]; then
  echo 'NOT RUN: Android compile-only check (no SDK platform 35 / build-tools 35.0.0)'
  echo 'PASS android-media binding in a desktop JVM; Android host not compiled'
  exit 0
fi
# android.jar is the only Java library here (lambda stubs as the official build adds them).
javac -source 8 -target 8 -bootclasspath "$platform:$tools/core-lambda-stubs.jar" -Xlint:all,-options -Werror \
  -d "$work/classes" "$host"/src/com/privatale/mediatest/*.java
mkdir -p "$work/dex"
"$tools/d8" --min-api 31 --lib "$platform" --output "$work/dex" $(find "$work/classes" -name '*.class')
"$tools/aapt2" compile --dir "$host/res" -o "$work/res.zip"
"$tools/aapt2" link -I "$platform" --manifest "$host/AndroidManifest.xml" --min-sdk-version 31 \
  --target-sdk-version 35 --version-code 1 --version-name 0.1 -o "$work/resources.apk" "$work/res.zip"
manifest=$("$tools/aapt2" dump xmltree --file AndroidManifest.xml "$work/resources.apk")
grep -q 'allowBackup(0x01010280)=false' <<<"$manifest"
grep -q 'fullBackupContent(0x010104eb)=false' <<<"$manifest"
grep -q 'dataExtractionRules' <<<"$manifest"
[ "$(grep -c 'exported(0x01010010)=true' <<<"$manifest")" -eq 1 ] || { echo 'FAIL: more than the launcher is exported' >&2; exit 1; }
# Backup and device transfer each exclude all nine domains.
rules="$host/res/xml/data_extraction_rules.xml"
expected='database device_database device_file device_root device_sharedpref external file root sharedpref'
for section in cloud-backup device-transfer; do
  domains=$(sed -n "/<$section>/,/<\/$section>/p" "$rules" | grep -o 'exclude domain="[a-z_]*" path="\."' \
    | sed 's/exclude domain="\([a-z_]*\)".*/\1/' | sort -u | tr '\n' ' ' | sed 's/ $//')
  [ "$domains" = "$expected" ] || { echo "FAIL: $section does not exclude exactly every domain" >&2; exit 1; }
done
if grep -q '<include' "$rules"; then echo 'FAIL: backup include rule' >&2; exit 1; fi
# (`! grep` would not stop a `set -e` script.)
if grep -Eq 'permission\.(INTERNET|READ_|WRITE_|MANAGE_)' <<<"$manifest"; then
  echo 'FAIL: network or storage permission in the manifest' >&2; exit 1
fi
[ "$(grep -c 'uses-permission' <<<"$manifest")" -eq 3 ] || { echo 'FAIL: unexpected permissions' >&2; exit 1; }
echo 'PASS android-media binding in a desktop JVM; Android host compiles, dexes and links (not built for arm64, not run on a device)'
