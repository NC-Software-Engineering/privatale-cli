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
# Builds the Android media test host as an UNSIGNED, aligned debug APK at
# "$1" (a path that must not exist). Needs ANDROID_HOME (platform 35,
# build-tools 35.0.0) and ANDROID_NDK (r27+); fetches nothing. Signing with a
# throwaway test key is a separate step (apksigner), never part of this repo.
set -euo pipefail
cd "$(dirname "$0")/.."
export PATH="$HOME/.cargo/bin:$PATH"
out=${1:?usage: build-android-media-apk.sh <out.apk>}
[ ! -e "$out" ] || { echo "refusing to overwrite $out" >&2; exit 1; }
sdk=${ANDROID_HOME:?ANDROID_HOME required}
ndk=${ANDROID_NDK:?ANDROID_NDK required}
platform="$sdk/platforms/android-35/android.jar"
tools="$sdk/build-tools/35.0.0"
bin="$ndk/toolchains/llvm/prebuilt/linux-x86_64/bin"
target_dir=${CARGO_TARGET_DIR:-target}
host=platforms/android-media-test
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

manifest="$host/AndroidManifest.xml"
sources=("$host"/src/com/privatale/mediatest/*.java)
resources="$host/res"
features=()
if [[ ${2:-} == --journal ]]; then
    manifest="$host/journal/AndroidManifest.xml"
    sources=("$host/src/com/privatale/mediatest/KeyGate.java" "$host/journal/JournalActivity.java")
    resources="$work/res"
    cp -r "$host/res" "$resources"
    cp "$host/journal/res/xml/journal_network.xml" "$resources/xml/"
    features=(--features native-store)
    export ANDROID_NDK_ROOT="$ndk" PATH="$bin:$PATH"
    export CC_aarch64_linux_android="$bin/aarch64-linux-android31-clang"
    export CXX_aarch64_linux_android="$bin/aarch64-linux-android31-clang++" AR_aarch64_linux_android="$bin/llvm-ar"
elif [[ $# != 1 ]]; then
    echo 'usage: build-android-media-apk.sh <out.apk> [--journal]' >&2
    exit 2
fi
CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$bin/aarch64-linux-android31-clang" \
  cargo build --locked --offline --release -p privatale-core --example android-media "${features[@]}" --target aarch64-linux-android
mkdir -p "$work/apk/lib/arm64-v8a" "$work/classes"
"$bin/llvm-strip" --strip-unneeded -o "$work/apk/lib/arm64-v8a/libandroid_media.so" \
  "$target_dir/aarch64-linux-android/release/examples/libandroid_media.so"

javac -source 8 -target 8 -bootclasspath "$platform:$tools/core-lambda-stubs.jar" -Xlint:all,-options -Werror \
  -d "$work/classes" "${sources[@]}"
"$tools/d8" --release --min-api 31 --lib "$platform" --output "$work/apk" $(find "$work/classes" -name '*.class')
"$tools/aapt2" compile --dir "$resources" -o "$work/res.zip"
# --debug-mode: a debuggable test build, so run-as can list the app's files.
"$tools/aapt2" link -I "$platform" --manifest "$manifest" --min-sdk-version 31 \
  --target-sdk-version 35 --version-code 1 --version-name 0.1 --debug-mode -o "$work/base.apk" "$work/res.zip"
# Native library stored (uncompressed): the manifest sets extractNativeLibs="false".
(cd "$work/apk" && zip -q -0 "$work/base.apk" lib/arm64-v8a/libandroid_media.so && zip -q "$work/base.apk" classes.dex)
"$tools/zipalign" -P 16 -f 4 "$work/base.apk" "$out"
"$tools/zipalign" -c -P 16 4 "$out"
echo "PASS unsigned aligned APK: $out (sign it with a throwaway test key before install)"
