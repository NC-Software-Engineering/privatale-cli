// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 NC Software Engineering
//
// This file is part of privatale-cli.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published
// by the Free Software Foundation, version 3.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program. If not, see <https://www.gnu.org/licenses/>.
package com.privatale.mediatest;

import android.Manifest;
import android.app.Activity;
import android.content.BroadcastReceiver;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.graphics.ImageFormat;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.hardware.camera2.CameraCaptureSession;
import android.hardware.camera2.CameraCharacteristics;
import android.hardware.camera2.CameraDevice;
import android.hardware.camera2.CameraManager;
import android.hardware.camera2.CaptureRequest;
import android.hardware.camera2.params.OutputConfiguration;
import android.hardware.camera2.params.SessionConfiguration;
import android.hardware.camera2.params.StreamConfigurationMap;
import android.media.AudioFormat;
import android.media.AudioRecord;
import android.media.Image;
import android.media.ImageReader;
import android.media.MediaRecorder;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.os.Handler;
import android.os.HandlerThread;
import android.util.Log;
import android.util.Size;
import android.widget.Button;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;
import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.Executor;
import java.util.function.Consumer;
import javax.crypto.Cipher;

/**
 * Test host for the Rust core on Android, with synthetic data only: biometric
 * unlock of the media key, a photo and an audio stream sealed directly into
 * the core's encrypted media files (no plaintext file, no gallery), and value
 * free evidence lines on logcat (tag {@code MEDIATEST}) and on screen.
 */
public final class MediaActivity extends Activity {
    private static final String TAG = "MEDIATEST";
    private static final int RATE = 48_000;
    private static final int AUDIO_SECONDS = 5;
    private static final byte[] OWNER = filled(0xa7);
    private static final SecureRandom RANDOM = new SecureRandom();

    /** The plain media key, only while unlocked; zeroed by {@link #lock}. Guarded by itself. */
    private final ByteBuffer key = ByteBuffer.allocateDirect(32);
    /** Synthetic document id of this install, kept in {@code files/doc.id} (not a secret). */
    private byte[] doc;
    private volatile boolean unlocked;
    private File media;
    private KeyGate gate;
    private TextView out;
    private HandlerThread worker;
    private Handler handler;
    private Executor background;

    private final BroadcastReceiver screenOff = new BroadcastReceiver() {
        @Override
        public void onReceive(Context context, Intent intent) {
            lock("screen-off");
        }
    };

    private static byte[] filled(int value) {
        byte[] b = new byte[16];
        Arrays.fill(b, (byte) value);
        return b;
    }

    private static byte[] random(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        return b;
    }

    private static ByteBuffer direct(byte[] bytes) {
        ByteBuffer b = ByteBuffer.allocateDirect(bytes.length);
        b.put(bytes).flip();
        return b;
    }

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        media = new File(getFilesDir(), "media");
        if (!media.isDirectory() && !media.mkdirs()) {
            throw new IllegalStateException("media dir");
        }
        gate = new KeyGate(getFilesDir());
        try {
            doc = documentId(new File(getFilesDir(), "doc.id"));
        } catch (IOException e) {
            throw new IllegalStateException("doc id");
        }
        worker = new HandlerThread("mediatest");
        worker.start();
        handler = new Handler(worker.getLooper());
        background = handler::post;
        registerReceiver(screenOff, new IntentFilter(Intent.ACTION_SCREEN_OFF), Context.RECEIVER_NOT_EXPORTED);

        LinearLayout column = new LinearLayout(this);
        column.setOrientation(LinearLayout.VERTICAL);
        String[] names = {"Enroll", "Unlock", "Photo", "Audio", "Verify all", "Inventory", "Lock", "Forget"};
        Runnable[] actions = {this::enroll, this::unlock, this::photo, this::audio, this::verifyAll,
            this::inventory, () -> lock("button"), this::forget};
        for (int i = 0; i < names.length; i++) {
            Button b = new Button(this);
            b.setText(names[i]);
            Runnable action = actions[i];
            b.setOnClickListener(v -> action.run());
            column.addView(b);
        }
        out = new TextView(this);
        column.addView(out);
        ScrollView scroll = new ScrollView(this);
        scroll.addView(column);
        // Android 15 draws apps edge to edge: keep the buttons clear of the
        // status bar, the camera cutout and the navigation bar.
        scroll.setOnApplyWindowInsetsListener((view, insets) -> {
            android.graphics.Insets bars = insets.getInsets(
                    android.view.WindowInsets.Type.systemBars() | android.view.WindowInsets.Type.displayCutout());
            view.setPadding(bars.left, bars.top, bars.right, bars.bottom);
            return insets;
        });
        setContentView(scroll);

        // An interrupted earlier run may have left unfinished (encrypted) parts;
        // streams still open in this process (an older instance) are kept.
        try {
            report("{\"step\":\"sweep\",\"removed\":" + MediaVault.sweep(media.getPath()) + "}");
        } catch (RuntimeException e) {
            fail("sweep", code(e));
        }
    }

    private static byte[] documentId(File file) throws IOException {
        if (file.isFile()) {
            byte[] id = java.nio.file.Files.readAllBytes(file.toPath());
            if (id.length != 16) {
                throw new IOException("doc id");
            }
            return id;
        }
        byte[] id = random(16);
        java.nio.file.Files.write(file.toPath(), id, java.nio.file.StandardOpenOption.CREATE_NEW);
        return id;
    }

    @Override
    protected void onStop() {
        super.onStop();
        lock("background");
    }

    @Override
    protected void onDestroy() {
        unregisterReceiver(screenOff);
        worker.quitSafely();
        super.onDestroy();
    }

    private void report(String json) {
        Log.i(TAG, json);
        runOnUiThread(() -> out.append(json + "\n"));
    }

    private void fail(String step, String reason) {
        report("{\"step\":\"" + step + "\",\"status\":\"FAIL\",\"reason\":\"" + reason + "\"}");
    }

    private static String code(Exception e) {
        String m = e.getMessage();
        return e instanceof IllegalStateException && m != null && m.matches("E_[A-Z]+") ? m : e.getClass().getSimpleName();
    }

    /** Shows a strong-biometric prompt bound to {@code cipher}; runs {@code then} with the authorized cipher. */
    private void prompt(String step, Cipher cipher, Consumer<Cipher> then) {
        BiometricPrompt p = new BiometricPrompt.Builder(this)
                .setTitle("Media test: " + step)
                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                .setNegativeButton("Cancel", getMainExecutor(), (dialog, which) -> fail(step, "canceled"))
                .build();
        p.authenticate(new BiometricPrompt.CryptoObject(cipher), new CancellationSignal(), getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        then.accept(result.getCryptoObject().getCipher());
                    }

                    @Override
                    public void onAuthenticationError(int error, CharSequence ignored) {
                        fail(step, "biometric-error-" + error);
                    }
                });
    }

    private void enroll() {
        try {
            if (gate.enrolled()) {
                report("{\"step\":\"enroll\",\"status\":\"PASS\",\"already\":true}");
                return;
            }
            boolean strongBox = KeyGate.createKey();
            prompt("enroll", KeyGate.wrapCipher(), authorized -> {
                try {
                    gate.store(authorized);
                    report("{\"step\":\"enroll\",\"status\":\"PASS\",\"strongBox\":" + strongBox + "}");
                } catch (Exception e) {
                    fail("enroll", code(e));
                }
            });
        } catch (Exception e) {
            fail("enroll", code(e));
        }
    }

    private void unlock() {
        try {
            prompt("unlock", gate.unwrapCipher(), authorized -> {
                try {
                    synchronized (key) {
                        gate.unwrap(authorized, key);
                        unlocked = true;
                    }
                    report("{\"step\":\"unlock\",\"status\":\"PASS\"}");
                } catch (Exception e) {
                    synchronized (key) {
                        KeyGate.wipe(key);
                    }
                    fail("unlock", code(e));
                }
            });
        } catch (Exception e) {
            fail("unlock", code(e));
        }
    }

    private void lock(String why) {
        boolean was;
        synchronized (key) {
            was = unlocked;
            unlocked = false;
            KeyGate.wipe(key);
        }
        if (was) {
            report("{\"step\":\"lock\",\"reason\":\"" + why + "\"}");
        }
    }

    private boolean ready(String step, String permission) {
        if (!unlocked) {
            report("{\"step\":\"" + step + "\",\"status\":\"REFUSED\",\"reason\":\"locked\"}");
            return false;
        }
        if (checkSelfPermission(permission) != PackageManager.PERMISSION_GRANTED) {
            requestPermissions(new String[] {permission}, 1);
            report("{\"step\":\"" + step + "\",\"status\":\"WAITING\",\"reason\":\"permission\"}");
            return false;
        }
        return true;
    }

    private byte[] ids() {
        byte[] ids = new byte[48];
        System.arraycopy(OWNER, 0, ids, 0, 16);
        System.arraycopy(doc, 0, ids, 16, 16);
        byte[] blob = random(16);
        System.arraycopy(blob, 0, ids, 32, 16);
        return ids;
    }

    /** Verifies a sealed file against the SHA-256 of what was sealed (kept only in memory). */
    private void verified(String step, byte[] ids, byte[] sha, long length) {
        ByteBuffer got = ByteBuffer.allocateDirect(32);
        long n;
        synchronized (key) {
            if (!unlocked) {
                report("{\"step\":\"" + step + "\",\"status\":\"REFUSED\",\"reason\":\"locked\"}");
                return;
            }
            n = MediaVault.verify(key, direct(ids), media.getPath(), got);
        }
        byte[] digest = new byte[32];
        got.get(digest);
        boolean match = n == length && MessageDigest.isEqual(digest, sha);
        report("{\"step\":\"" + step + "\",\"status\":\"" + (match ? "PASS" : "FAIL") + "\",\"bytes\":" + length
                + ",\"verified\":" + match + "}");
    }

    private void photo() {
        if (!ready("photo", Manifest.permission.CAMERA)) {
            return;
        }
        handler.post(() -> {
            try {
                CameraManager cameras = getSystemService(CameraManager.class);
                String id = null;
                for (String c : cameras.getCameraIdList()) {
                    Integer facing = cameras.getCameraCharacteristics(c).get(CameraCharacteristics.LENS_FACING);
                    if (facing != null && facing == CameraCharacteristics.LENS_FACING_BACK) {
                        id = c;
                        break;
                    }
                }
                if (id == null) {
                    fail("photo", "no-camera");
                    return;
                }
                StreamConfigurationMap map = cameras.getCameraCharacteristics(id)
                        .get(CameraCharacteristics.SCALER_STREAM_CONFIGURATION_MAP);
                Size size = null;
                for (Size s : map.getOutputSizes(ImageFormat.JPEG)) {
                    if (s.getWidth() >= 640 && (size == null || s.getWidth() * s.getHeight() < size.getWidth() * size.getHeight())) {
                        size = s;
                    }
                }
                if (size == null) {
                    fail("photo", "no-size");
                    return;
                }
                ImageReader reader = ImageReader.newInstance(size.getWidth(), size.getHeight(), ImageFormat.JPEG, 1);
                try {
                cameras.openCamera(id, background, new CameraDevice.StateCallback() {
                    @Override
                    public void onOpened(CameraDevice device) {
                        reader.setOnImageAvailableListener(r -> {
                            try (Image image = r.acquireLatestImage()) {
                                if (image == null) {
                                    fail("photo", "no-image");
                                } else {
                                    // The JPEG stays in this (direct) camera buffer: sealed from here.
                                    sealBuffer("photo", image.getPlanes()[0].getBuffer());
                                }
                            } finally {
                                device.close();
                                reader.close();
                            }
                        }, handler);
                        capture(device, reader);
                    }

                    @Override
                    public void onDisconnected(CameraDevice device) {
                        device.close();
                        reader.close();
                    }

                    @Override
                    public void onError(CameraDevice device, int error) {
                        device.close();
                        reader.close();
                        fail("photo", "camera-error-" + error);
                    }
                });
                } catch (Exception e) {
                    reader.close();
                    throw e;
                }
            } catch (Exception e) {
                fail("photo", code(e));
            }
        });
    }

    private void capture(CameraDevice device, ImageReader reader) {
        try {
            SessionConfiguration config = new SessionConfiguration(SessionConfiguration.SESSION_REGULAR,
                    List.of(new OutputConfiguration(reader.getSurface())), background,
                    new CameraCaptureSession.StateCallback() {
                        @Override
                        public void onConfigured(CameraCaptureSession session) {
                            try {
                                CaptureRequest.Builder request = device.createCaptureRequest(CameraDevice.TEMPLATE_STILL_CAPTURE);
                                request.addTarget(reader.getSurface());
                                session.capture(request.build(), null, handler);
                            } catch (Exception e) {
                                device.close();
                                reader.close();
                                fail("photo", code(e));
                            }
                        }

                        @Override
                        public void onConfigureFailed(CameraCaptureSession session) {
                            device.close();
                            reader.close();
                            fail("photo", "configure");
                        }
                    });
            device.createCaptureSession(config);
        } catch (Exception e) {
            device.close();
            reader.close();
            fail("photo", code(e));
        }
    }

    /** Starts a stream with the key, or returns 0 when the app is locked. */
    private long begin(byte[] ids, long length) {
        synchronized (key) {
            return unlocked ? MediaVault.begin(key, direct(ids), length, media.getPath()) : 0;
        }
    }

    private void sealBuffer(String step, ByteBuffer buffer) {
        try {
            int offset = buffer.position();
            int length = buffer.remaining();
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            sha.update(buffer.duplicate());
            byte[] ids = ids();
            long s = begin(ids, length);
            if (s == 0) {
                report("{\"step\":\"" + step + "\",\"status\":\"REFUSED\",\"reason\":\"locked\"}");
                return;
            }
            try {
                MediaVault.write(s, buffer, offset, length);
            } catch (RuntimeException e) {
                try {
                    MediaVault.abort(s);
                } catch (RuntimeException ignored) {
                    // A failed write already dropped the stream; keep its code.
                }
                throw e;
            }
            MediaVault.finish(s);
            verified(step, ids, sha.digest(), length);
        } catch (Exception e) {
            fail(step, code(e));
        }
    }

    private void audio() {
        if (!ready("audio", Manifest.permission.RECORD_AUDIO)) {
            return;
        }
        handler.post(this::record);
    }

    private void record() {
        long body = (long) AUDIO_SECONDS * RATE * 2;
        ByteBuffer chunk = ByteBuffer.allocateDirect(16_384);
        AudioRecord recorder = null;
        long s = 0;
        try {
            int min = AudioRecord.getMinBufferSize(RATE, AudioFormat.CHANNEL_IN_MONO, AudioFormat.ENCODING_PCM_16BIT);
            recorder = new AudioRecord(MediaRecorder.AudioSource.MIC, RATE, AudioFormat.CHANNEL_IN_MONO,
                    AudioFormat.ENCODING_PCM_16BIT, Math.max(min, chunk.capacity()));
            MessageDigest sha = MessageDigest.getInstance("SHA-256");
            byte[] ids = ids();
            s = begin(ids, body);
            if (s == 0) {
                report("{\"step\":\"audio\",\"status\":\"REFUSED\",\"reason\":\"locked\"}");
                return;
            }
            recorder.startRecording();
            long done = 0;
            while (done < body) {
                if (!unlocked) {
                    MediaVault.abort(s);
                    s = 0;
                    report("{\"step\":\"audio\",\"status\":\"REFUSED\",\"reason\":\"locked-during-capture\"}");
                    return;
                }
                chunk.clear();
                int want = (int) Math.min(chunk.capacity(), body - done);
                int n = recorder.read(chunk, want, AudioRecord.READ_BLOCKING);
                if (n <= 0) {
                    MediaVault.abort(s);
                    s = 0;
                    fail("audio", "read-" + n);
                    return;
                }
                ByteBuffer part = chunk.duplicate();
                part.limit(n);
                sha.update(part);
                // PCM goes from the recorder's buffer into the sealed stream.
                MediaVault.write(s, chunk, 0, n);
                done += n;
            }
            recorder.stop();
            MediaVault.finish(s);
            s = 0;
            verified("audio", ids, sha.digest(), body);
        } catch (Exception e) {
            if (s != 0) {
                try {
                    MediaVault.abort(s);
                } catch (RuntimeException ignored) {
                    // The stream already failed and was dropped.
                }
            }
            fail("audio", code(e));
        } finally {
            if (recorder != null) {
                recorder.release();
            }
            KeyGate.wipe(chunk);
        }
    }

    /** Authenticates every complete stream in {@code media/} (this install's document). */
    private void verifyAll() {
        if (!unlocked) {
            report("{\"step\":\"verify\",\"status\":\"REFUSED\",\"reason\":\"locked\"}");
            return;
        }
        handler.post(() -> {
            int passed = 0;
            int total = 0;
            File[] files = media.listFiles();
            for (File f : files == null ? new File[0] : files) {
                String name = f.getName();
                if (!name.matches("[0-9a-f]{32}")) {
                    continue;
                }
                total++;
                byte[] ids = new byte[48];
                System.arraycopy(OWNER, 0, ids, 0, 16);
                System.arraycopy(doc, 0, ids, 16, 16);
                for (int i = 0; i < 16; i++) {
                    ids[32 + i] = (byte) Integer.parseInt(name.substring(2 * i, 2 * i + 2), 16);
                }
                synchronized (key) {
                    if (!unlocked) {
                        break;
                    }
                    try {
                        MediaVault.verify(key, direct(ids), media.getPath(), ByteBuffer.allocateDirect(32));
                        passed++;
                    } catch (RuntimeException e) {
                        // Counted below; the code is not needed here.
                    }
                }
            }
            // Nothing to verify is not a pass.
            boolean ok = total > 0 && passed == total;
            report("{\"step\":\"verify\",\"status\":\"" + (ok ? "PASS" : "FAIL") + "\",\"files\":" + total
                    + ",\"passed\":" + passed + "}");
        });
    }

    /**
     * Every file under the app's credential- and device-protected data
     * directories and its app-specific external, media and OBB directories,
     * without decrypting anything: only the wrapped key, the document id and
     * complete sealed streams (core header and exact length) may exist. Part
     * files, symlinks, any other file, anything outside internal storage and
     * streams that are not sealed are counted. MediaStore is not queried (the
     * app has no permission to read it and never writes to it).
     */
    private void inventory() {
        handler.post(() -> {
            // files, unexpected, parts, external, notSealed, framework cache
            int[] counts = new int[6];
            walk(getDataDir(), counts, true);
            walk(createDeviceProtectedStorageContext().getDataDir(), counts, false);
            List<File> external = new ArrayList<>();
            external.addAll(Arrays.asList(getExternalFilesDirs(null)));
            external.addAll(Arrays.asList(getExternalCacheDirs()));
            external.addAll(Arrays.asList(getExternalMediaDirs()));
            external.addAll(Arrays.asList(getObbDirs()));
            for (File f : external) {
                if (f != null) {
                    int before = counts[0];
                    walk(f, counts, false);
                    counts[3] += counts[0] - before;
                }
            }
            boolean clean = counts[1] == 0 && counts[2] == 0 && counts[3] == 0 && counts[4] == 0;
            report("{\"step\":\"inventory\",\"status\":\"" + (clean ? "PASS" : "FAIL") + "\",\"files\":" + counts[0]
                    + ",\"unexpected\":" + counts[1] + ",\"parts\":" + counts[2] + ",\"external\":" + counts[3]
                    + ",\"notSealed\":" + counts[4] + ",\"frameworkCache\":" + counts[5] + "}");
        });
    }

    private void walk(File dir, int[] counts, boolean internal) {
        File[] entries = dir.listFiles();
        if (entries == null) {
            return;
        }
        for (File f : entries) {
            if (java.nio.file.Files.isSymbolicLink(f.toPath())) {
                counts[0]++;
                counts[1]++;
                continue;
            }
            if (f.isDirectory()) {
                walk(f, counts, internal);
                continue;
            }
            counts[0]++;
            String name = f.getName();
            boolean own = internal && f.getParentFile().equals(getFilesDir());
            boolean wrapped = own && (name.equals("media-key.wrapped") || name.equals("doc.id"));
            boolean stream = internal && f.getParentFile().equals(media) && name.matches("[0-9a-f]{32}");
            if (framework(f)) {
                counts[5]++;
            } else if (name.endsWith(".part")) {
                counts[2]++;
            } else if (!wrapped && !stream) {
                counts[1]++;
            }
            if (stream && !sealed(f)) {
                counts[4]++;
            }
        }
    }

    /**
     * Files the framework itself writes for every app, at their exact places:
     * the GPU shader caches (code cache or device-protected cache) and the
     * ActivityThread id counter. Counted apart, not a failure.
     */
    private boolean framework(File f) {
        String name = f.getName();
        File parent = f.getParentFile();
        boolean shaders = name.equals("com.android.opengl.shaders_cache") || name.equals("com.android.skia.shaders_cache");
        File deCache = createDeviceProtectedStorageContext().getCacheDir();
        return shaders && (parent.equals(getCodeCacheDir()) || parent.equals(deCache))
                || name.equals("android.app.ActivityThread.IDS.xml") && parent.equals(new File(getDataDir(), "shared_prefs"));
    }

    /**
     * A complete sealed media stream: the core's header (PTB1, class 1, padded
     * length) and exactly the length that implies. Plaintext JPEG or PCM
     * cannot pass this; full authentication is {@link #verifyAll}.
     */
    private static boolean sealed(File f) {
        byte[] head = new byte[45];
        try (InputStream in = new FileInputStream(f)) {
            int got = 0;
            while (got < head.length) {
                int n = in.read(head, got, head.length - got);
                if (n < 0) {
                    return false;
                }
                got += n;
            }
        } catch (IOException e) {
            return false;
        }
        if (head[0] != 'P' || head[1] != 'T' || head[2] != 'B' || head[3] != '1' || head[4] != 1) {
            return false;
        }
        long padded = ByteBuffer.wrap(head, 37, 8).order(java.nio.ByteOrder.LITTLE_ENDIAN).getLong();
        if (padded < 256 || padded > 5_033_164_800L) {
            return false;
        }
        long records = (padded + 65_535) / 65_536;
        return f.length() == 45 + padded + 40 * records;
    }

    private void forget() {
        lock("forget");
        try {
            gate.destroy();
            File[] files = media.listFiles();
            int removed = 0;
            if (files != null) {
                for (File f : files) {
                    removed += f.delete() ? 1 : 0;
                }
            }
            report("{\"step\":\"forget\",\"status\":\"PASS\",\"removed\":" + removed + "}");
        } catch (Exception e) {
            fail("forget", code(e));
        }
    }
}
