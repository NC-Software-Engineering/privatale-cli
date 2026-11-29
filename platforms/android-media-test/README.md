# Android media test host

A minimal Android app that runs the Rust core on a phone with synthetic test
data. It is a test host, not a product client: no AndroidX, no Gradle, no
network permission, only framework APIs (AndroidKeyStore, `BiometricPrompt`,
Camera2, `AudioRecord`).

It checks three things on a real device:

1. **Biometric unlock.** A 32-byte media key is wrapped by an AndroidKeyStore
   AES-256-GCM key (StrongBox when the device has it) that needs a strong
   biometric for every single use (`setUserAuthenticationParameters(0,
   AUTH_BIOMETRIC_STRONG)`), an unlocked device (`setUnlockedDeviceRequired`)
   and is invalidated by a new biometric enrollment. Only the wrapped key is
   stored. The app holds the plain key in one direct buffer while it is
   unlocked and in the foreground; screen off, going to the background or Lock
   zero it. On the way it also passes through the Keystore cipher's result
   array (zeroed at once), Keystore and binder internals (not under the app's
   control), and each open stream's derived key in native memory until the
   stream finishes or is dropped.
2. **Photo and audio straight into encrypted files.** A still image arrives
   in the camera's in-memory `ImageReader` buffer and a 5-second 48 kHz mono
   PCM stream in an `AudioRecord` buffer; each is sealed from there into a
   core `blob_v1` media stream (64 KiB authenticated records) in the app's
   private `files/media/` directory. No plaintext file is written, nothing goes
   through `MediaStore` or shared storage, and the app has no storage
   permission. An unfinished stream is a `<blob>.part` file holding only
   ciphertext; it is removed on failure and swept at the next start.
3. **What is on disk.** Inventory walks the app's credential- and
   device-protected data directories and its app-specific external, media and
   OBB directories: only the wrapped key, the document id (`files/doc.id`,
   not a secret) and complete sealed streams (core header and exact length)
   may exist; anything else, a symlink or a part file fails it. It does not
   query MediaStore (the app has no permission to read it and never writes
   to it). Verify all authenticates every stream in `files/media/` with the
   key after a new biometric unlock, also after a restart; nothing to verify
   is a failure. Backup and device-to-device transfer exclude
   everything (`allowBackup="false"`, `dataExtractionRules`).

Every step writes one value-free JSON line to logcat (tag `MEDIATEST`) and to
the screen: status, a fixed reason, lengths and counts, never keys, ids,
digests or content.

## Layout

| Path | What |
| --- | --- |
| `src/com/privatale/mediatest/MediaVault.java` | JNI wrapper of the core binding; plain Java, also runs in a desktop JVM |
| `src/com/privatale/mediatest/KeyGate.java` | AndroidKeyStore wrapping key and the wrapped media key |
| `src/com/privatale/mediatest/MediaActivity.java` | Buttons, biometric prompts, camera, microphone, inventory |
| `host-check/com/privatale/mediatest/HostCheck.java` | Desktop JVM check of the binding through real JNI calls |
| `AndroidManifest.xml`, `res/xml/data_extraction_rules.xml` | Permissions (camera, microphone, biometric only) and backup exclusions |
| `../../crates/privatale-core/examples/android-media.rs` | The binding: a `cdylib` over `blob_v1` |

## Local checks

```sh
bash scripts/check-android-media.sh
```

This builds the binding for the host, runs `HostCheck` in a desktop JVM with
`-Xcheck:jni` (every record boundary around 64 KiB, an existing file never
replaced, too many or too few bytes, abort, wrong key or document, a flipped,
missing or extra byte, bad arguments, bounded sessions, the part-file sweep)
and, when an Android SDK with platform 35 and build-tools 35.0.0 is present,
compiles the host against `android.jar` alone, dexes it and links the
manifest and resources. It does not build the arm64 library, sign an APK or
touch a device.

## Device run

Not automated. Each step needs the device owner's approval, and the arm64
build needs two tools the checks never fetch: the Android NDK (a linker for
`aarch64-linux-android`) and the Rust standard library for that target.

1. Build an unsigned, aligned debug APK (fetches nothing; needs
   `ANDROID_HOME` with platform 35 and build-tools 35.0.0, and `ANDROID_NDK`):
   `bash scripts/build-android-media-apk.sh <out.apk>`. It stores the stripped
   arm64 library uncompressed (`extractNativeLibs="false"`), aligns for 16 KiB
   pages (`zipalign -P 16`) and is debuggable so `run-as` works. Sign it with
   a throwaway test key (`apksigner`), kept outside the repository.
2. Install it as `com.privatale.mediatest` (a separate app; nothing else on
   the phone is read or changed).
3. On the phone: Enroll (biometric), Unlock (biometric), Photo and Audio
   (camera and microphone prompts on first use; point the camera at a blank
   surface and record silence or a test tone), Inventory, Lock, Unlock,
   Verify all. Also: Photo while locked (refused), cancel the prompt (no key),
   screen off during Audio (stream dropped), force-stop during Audio then
   start again (the sweep removes the encrypted part).
4. Collect the `MEDIATEST` logcat lines. Optionally copy `files/media/` out
   with `run-as` (debuggable test build only) to confirm on the host that the
   files are sealed streams; delete the copies afterwards.
5. Clean up with `adb uninstall com.privatale.mediatest`: it removes the
   app's files and its AndroidKeyStore keys.

## Limits

- The record store (an SQLCipher database) is not part of this host; the
  media key is wrapped directly by the Keystore key.
- Audio has a fixed length known up front (5 s of PCM, sealed as one
  stream); a recording of open length would be sealed in segments.
- The still capture has no preview, so exposure may be poor; the content
  does not matter for the check.
- The check script covers the host build and the desktop JVM run; the arm64
  build needs the Android NDK and the `aarch64-linux-android` Rust target:

  ```sh
  CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$NDK/toolchains/llvm/prebuilt/linux-x86_64/bin/aarch64-linux-android31-clang" \
    cargo build --locked --offline --release -p privatale-core --example android-media --target aarch64-linux-android
  ```
- It shows nothing about iOS, background sync or a locked phone's mailbox.

## Offline journal variant

Use `bash scripts/build-android-media-apk.sh <new-unsigned.apk> --journal` for a separate build of the same test package. This build compiles the shared native store with SQLCipher and bundled OpenSSL for arm64. The activity has no camera or microphone access. It uses the test Keystore gate and a synthetic PNG. The media-only build above retains its original manifest and permissions. Populate the locked Cargo cache before the offline build.

On an authorized disposable device installation, start `python3 platforms/android-media-test/journal/observe.py` on the host. Map a free device loopback port with `adb reverse --no-rebind tcp:0 tcp:<printed-host-port>`. Supply the returned device port to `adb shell am start -W -n com.privatale.mediatest/.JournalActivity --ei port <device-port> --ez create true`. Enroll and unlock on the device. Wait for `create-pass` in the activity process's PTJOURNAL log.

Force-stop only this package, launch again with `--ez create false`, and unlock. A fresh process opens the original profile, finds the dated record, compares its Markdown and each authenticated PNG byte, then evaluates the same scheduled-sync gate as the Linux agent. A complete run has `reopen-pass` and exactly four observer lines after the port: /control/create/before, /control/create/after, /control/reopen/before, /control/reopen/after. Any other line fails the zero-request criterion. The controls intentionally reach the same endpoint during both phases. Remove only this port mapping and this run's installation when done.
