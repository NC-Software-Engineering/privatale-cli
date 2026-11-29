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

import android.app.Activity;
import android.hardware.biometrics.BiometricManager;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Bundle;
import android.os.CancellationSignal;
import android.util.Log;
import android.widget.Button;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.Proxy;
import java.net.URL;
import java.nio.ByteBuffer;
import javax.crypto.Cipher;

/** Disposable offline journal acceptance host. Only connects to the device loopback. */
public final class JournalActivity extends Activity {
    static { System.loadLibrary("android_media"); }
    private static native boolean round(String dir, ByteBuffer key, boolean create);
    private KeyGate gate;
    private Button button;
    private boolean create;
    private int port;
    private CancellationSignal prompt;

    @Override public void onCreate(Bundle state) {
        super.onCreate(state);
        gate = new KeyGate(getFilesDir());
        port = getIntent().getIntExtra("port", 0);
        create = getIntent().getBooleanExtra("create", false);
        button = new Button(this);
        button.setText(create ? "Create synthetic journal" : "Reopen synthetic journal");
        setContentView(button);
        button.setOnClickListener(v -> begin());
        if (port < 1 || port > 65535) finish();
    }

    private void begin() {
        button.setEnabled(false);
        try {
            if (!gate.enrolled()) {
                if (!create) throw new IllegalStateException();
                KeyGate.createKey();
                authenticate(true);
            } else {
                authenticate(false);
            }
        } catch (Exception e) { fail("keystore"); }
    }

    private void authenticate(boolean enroll) throws Exception {
        String action = enroll ? "Enroll journal" : "Unlock journal";
        Cipher cipher = enroll ? KeyGate.wrapCipher() : gate.unwrapCipher();
        prompt = new CancellationSignal();
        new BiometricPrompt.Builder(this).setTitle(action)
            .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
            .setNegativeButton("Cancel", getMainExecutor(), (d, i) -> fail("cancel"))
            .build().authenticate(new BiometricPrompt.CryptoObject(cipher), prompt, getMainExecutor(),
                new BiometricPrompt.AuthenticationCallback() {
                    @Override public void onAuthenticationError(int code, CharSequence ignored) {
                        fail("biometric");
                    }
                    @Override public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult result) {
                        prompt = null;
                        try {
                            Cipher authorized = result.getCryptoObject().getCipher();
                            if (enroll) {
                                gate.store(authorized);
                                button.setEnabled(true);
                                button.setText("Unlock journal");
                                Log.i("PTJOURNAL", "enrolled");
                                return;
                            }
                            ByteBuffer key = ByteBuffer.allocateDirect(32);
                            try {
                                gate.unwrap(authorized, key);
                                new Thread(() -> exercise(key), "journal-test").start();
                            } catch (Exception e) { KeyGate.wipe(key); throw e; }
                        } catch (Exception e) { fail("unlock"); }
                    }
                });
        Log.i("PTJOURNAL", enroll ? "prompt-enroll" : "prompt-unlock");
    }

    private void request(String path) throws IOException {
        URL url = new URL("http", "127.0.0.1", port, path);
        HttpURLConnection c = (HttpURLConnection) url.openConnection(Proxy.NO_PROXY);
        try {
            c.setInstanceFollowRedirects(false);
            c.setConnectTimeout(4000);
            c.setReadTimeout(4000);
            if (c.getResponseCode() != 204) throw new IOException();
        } finally { c.disconnect(); }
    }

    private void exercise(ByteBuffer key) {
        String phase = create ? "create" : "reopen";
        String stage = "control-before";
        try {
            request("/control/" + phase + "/before");
            stage = "store";
            // Resolve the framework-owned alias before appending store paths.
            // SQLite still rejects symlinks in or below the profile directory.
            boolean waits = round(getFilesDir().getCanonicalPath(), key, create);
            KeyGate.wipe(key);
            if (!waits) {
                request("/sync");
                throw new IllegalStateException();
            }
            stage = "control-after";
            request("/control/" + phase + "/after");
            Log.i("PTJOURNAL", phase + "-pass");
            runOnUiThread(() -> button.setText(phase + " PASS"));
        } catch (Exception e) { fail(stage); }
        finally { KeyGate.wipe(key); }
    }

    private void fail(String stage) {
        Log.i("PTJOURNAL", "failed-" + stage);
        runOnUiThread(() -> { button.setText("Retry " + stage); button.setEnabled(true); });
    }

    @Override protected void onStop() {
        super.onStop();
        if (prompt != null) prompt.cancel();
    }
}
