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

import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import android.security.keystore.StrongBoxUnavailableException;
import java.io.File;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.file.Files;
import java.nio.file.StandardOpenOption;
import java.security.GeneralSecurityException;
import java.security.KeyStore;
import java.util.Arrays;
import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/**
 * The media key at rest: 32 random bytes wrapped by an AndroidKeyStore
 * AES-256-GCM key that needs a strong biometric for every use and an
 * unlocked device. Only the wrapped form is stored (app-private, excluded
 * from backup); the plain key exists only in a direct buffer while the app
 * is unlocked and in the foreground.
 */
final class KeyGate {
    static final String ALIAS = "mediatest-wrap-v1";
    private static final String STORE = "AndroidKeyStore";
    private static final String MODE = "AES/GCM/NoPadding";
    private final File wrapped;

    KeyGate(File dir) {
        this.wrapped = new File(dir, "media-key.wrapped");
    }

    boolean enrolled() throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        return store.containsAlias(ALIAS) && wrapped.isFile();
    }

    /** Creates the wrapping key; StrongBox when the device has it. Returns whether it is StrongBox. */
    static boolean createKey() throws GeneralSecurityException {
        try {
            generate(true);
            return true;
        } catch (StrongBoxUnavailableException e) {
            generate(false);
            return false;
        }
    }

    private static void generate(boolean strongBox) throws GeneralSecurityException {
        KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(
                        ALIAS, KeyProperties.PURPOSE_ENCRYPT | KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256)
                .setUserAuthenticationRequired(true)
                // 0 seconds: every single use needs its own biometric prompt.
                .setUserAuthenticationParameters(0, KeyProperties.AUTH_BIOMETRIC_STRONG)
                .setUnlockedDeviceRequired(true)
                .setInvalidatedByBiometricEnrollment(true)
                .setIsStrongBoxBacked(strongBox)
                .build();
        KeyGenerator generator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, STORE);
        generator.init(spec);
        generator.generateKey();
    }

    private static SecretKey key() throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        return (SecretKey) store.getKey(ALIAS, null);
    }

    /** A cipher that wraps a new media key once a biometric prompt authorizes it. */
    static Cipher wrapCipher() throws GeneralSecurityException, IOException {
        Cipher c = Cipher.getInstance(MODE);
        c.init(Cipher.ENCRYPT_MODE, key());
        return c;
    }

    /** A cipher that unwraps the stored media key once a biometric prompt authorizes it. */
    Cipher unwrapCipher() throws GeneralSecurityException, IOException {
        byte[] stored = Files.readAllBytes(wrapped.toPath());
        if (stored.length != 12 + 32 + 16) {
            throw new GeneralSecurityException("format");
        }
        Cipher c = Cipher.getInstance(MODE);
        c.init(Cipher.DECRYPT_MODE, key(), new GCMParameterSpec(128, stored, 0, 12));
        return c;
    }

    /** Wraps fresh random bytes with an authorized cipher and stores only the wrapped form. */
    void store(Cipher authorized) throws GeneralSecurityException, IOException {
        byte[] plain = new byte[32];
        new java.security.SecureRandom().nextBytes(plain);
        try {
            // The Keystore chose the IV at init; read it before the cipher finishes.
            byte[] iv = authorized.getIV();
            byte[] sealed = authorized.doFinal(plain);
            if (iv.length != 12 || sealed.length != 48) {
                throw new GeneralSecurityException("format");
            }
            byte[] out = new byte[60];
            System.arraycopy(iv, 0, out, 0, 12);
            System.arraycopy(sealed, 0, out, 12, 48);
            Files.write(wrapped.toPath(), out, StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE);
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /** Unwraps the media key with an authorized cipher into {@code into} (direct, 32 bytes). */
    void unwrap(Cipher authorized, ByteBuffer into) throws GeneralSecurityException, IOException {
        byte[] stored = Files.readAllBytes(wrapped.toPath());
        byte[] plain = authorized.doFinal(stored, 12, 48);
        try {
            if (plain.length != 32 || into.capacity() != 32) {
                throw new GeneralSecurityException("format");
            }
            into.clear();
            into.put(plain).flip();
        } finally {
            Arrays.fill(plain, (byte) 0);
        }
    }

    /** Zeroes the plain key held in {@code key}. */
    static void wipe(ByteBuffer key) {
        key.clear();
        while (key.hasRemaining()) {
            key.put((byte) 0);
        }
        key.clear();
    }

    /** Forgets the media key for good: the Keystore key and the wrapped copy. */
    void destroy() throws GeneralSecurityException, IOException {
        KeyStore store = KeyStore.getInstance(STORE);
        store.load(null);
        store.deleteEntry(ALIAS);
        Files.deleteIfExists(wrapped.toPath());
    }
}
