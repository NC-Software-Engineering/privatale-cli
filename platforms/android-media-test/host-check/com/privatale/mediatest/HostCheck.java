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

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.HexFormat;
import java.util.List;

/**
 * Desktop JVM check of the JNI binding with synthetic data: the same native
 * library and Java class the Android host uses, through real JNI calls.
 * Prints one JSON line per check (no keys, bodies or paths) and exits 1 on
 * any failure.
 */
public final class HostCheck {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final byte[] MARKER = "SYNTHETIC-PLAINTEXT-MARKER".getBytes(StandardCharsets.US_ASCII);
    private static final int CHUNK = 65536;
    private static int failed;

    private HostCheck() {}

    interface Check {
        void run() throws Exception;
    }

    private static void check(String name, Check body) {
        String status;
        try {
            body.run();
            status = "PASS";
        } catch (Throwable t) {
            status = "FAIL";
            failed++;
        }
        System.out.println("{\"check\":\"" + name + "\",\"status\":\"" + status + "\"}");
    }

    private static void require(boolean condition) {
        if (!condition) {
            throw new AssertionError();
        }
    }

    /** Runs {@code body}, which must throw IllegalStateException(code). */
    private static void fails(String code, Check body) throws Exception {
        try {
            body.run();
        } catch (IllegalStateException e) {
            require(code.equals(e.getMessage()));
            return;
        }
        throw new AssertionError();
    }

    private static ByteBuffer direct(byte[] bytes) {
        ByteBuffer b = ByteBuffer.allocateDirect(bytes.length);
        b.put(bytes).flip();
        return b;
    }

    private static ByteBuffer randomDirect(int n) {
        byte[] bytes = new byte[n];
        RANDOM.nextBytes(bytes);
        return direct(bytes);
    }

    private static String name(ByteBuffer ids) {
        byte[] blob = new byte[16];
        ids.duplicate().position(32).get(blob);
        return HexFormat.of().formatHex(blob);
    }

    /** Synthetic body: random bytes with a marker every 4 KiB. */
    private static byte[] body(int n) {
        byte[] b = new byte[n];
        RANDOM.nextBytes(b);
        for (int at = 0; at + MARKER.length <= n; at += 4096) {
            System.arraycopy(MARKER, 0, b, at, MARKER.length);
        }
        return b;
    }

    private static boolean contains(byte[] haystack, byte[] needle) {
        outer:
        for (int i = 0; i + needle.length <= haystack.length; i++) {
            for (int j = 0; j < needle.length; j++) {
                if (haystack[i + j] != needle[j]) {
                    continue outer;
                }
            }
            return true;
        }
        return false;
    }

    /** Seals {@code plain} in writes of random sizes. */
    private static void seal(ByteBuffer key, ByteBuffer ids, String dir, byte[] plain) {
        ByteBuffer data = direct(plain);
        long s = MediaVault.begin(key, ids, plain.length, dir);
        int at = 0;
        while (at < plain.length) {
            int n = Math.min(plain.length - at, 1 + RANDOM.nextInt(3 * CHUNK));
            MediaVault.write(s, data, at, n);
            at += n;
        }
        MediaVault.finish(s);
    }

    private static long expectedLength(long body) {
        long p = Math.max(256, body + 12);
        int exponent = 63 - Long.numberOfLeadingZeros(p);
        int bits = 32 - Integer.numberOfLeadingZeros(exponent);
        long mask = (1L << (exponent - bits)) - 1;
        p = (p + mask) & ~mask;
        long records = (p + CHUNK - 1) / CHUNK;
        return 45 + p + 40 * records;
    }

    public static void main(String[] args) throws Exception {
        Path root = Files.createTempDirectory("media-host-check");
        String dir = root.toString();
        ByteBuffer key = randomDirect(32);
        try {
            int[] sizes = {0, 1, CHUNK - 13, CHUNK - 12, CHUNK - 11, CHUNK, 200_000, 3 * CHUNK + 7, 1_048_579};
            check("roundtrip-every-size", () -> {
                for (int size : sizes) {
                    ByteBuffer ids = randomDirect(48);
                    byte[] plain = body(size);
                    seal(key, ids, dir, plain);
                    Path file = root.resolve(name(ids));
                    require(Files.size(file) == expectedLength(size));
                    require(!Files.exists(root.resolve(name(ids) + ".part")));
                    require(Files.getPosixFilePermissions(file)
                            .equals(EnumSet.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE)));
                    require(size < MARKER.length || !contains(Files.readAllBytes(file), MARKER));
                    ByteBuffer sha = ByteBuffer.allocateDirect(32);
                    require(MediaVault.verify(key, ids, dir, sha) == size);
                    byte[] got = new byte[32];
                    sha.get(got);
                    require(Arrays.equals(got, MessageDigest.getInstance("SHA-256").digest(plain)));
                }
            });
            check("existing-file-is-never-replaced", () -> {
                ByteBuffer ids = randomDirect(48);
                seal(key, ids, dir, body(100));
                fails("E_EXISTS", () -> MediaVault.begin(key, ids, 100, dir));
            });
            check("too-many-bytes-drop-the-stream", () -> {
                ByteBuffer ids = randomDirect(48);
                long s = MediaVault.begin(key, ids, 10, dir);
                fails("E_LENGTH", () -> MediaVault.write(s, direct(body(11)), 0, 11));
                require(!Files.exists(root.resolve(name(ids) + ".part")));
                fails("E_STATE", () -> MediaVault.finish(s));
                require(!Files.exists(root.resolve(name(ids))));
            });
            check("short-stream-is-not-published", () -> {
                ByteBuffer ids = randomDirect(48);
                long s = MediaVault.begin(key, ids, CHUNK * 2, dir);
                MediaVault.write(s, direct(body(CHUNK)), 0, CHUNK);
                fails("E_LENGTH", () -> MediaVault.finish(s));
                require(!Files.exists(root.resolve(name(ids) + ".part")));
                require(!Files.exists(root.resolve(name(ids))));
            });
            check("abort-removes-the-part", () -> {
                ByteBuffer ids = randomDirect(48);
                long s = MediaVault.begin(key, ids, 1000, dir);
                MediaVault.write(s, direct(body(500)), 0, 500);
                require(Files.exists(root.resolve(name(ids) + ".part")));
                MediaVault.abort(s);
                require(!Files.exists(root.resolve(name(ids) + ".part")));
                fails("E_STATE", () -> MediaVault.abort(s));
            });
            check("wrong-key-context-or-bytes-are-refused", () -> {
                ByteBuffer ids = randomDirect(48);
                byte[] plain = body(3 * CHUNK);
                seal(key, ids, dir, plain);
                ByteBuffer sha = ByteBuffer.allocateDirect(32);
                fails("E_CRYPTO", () -> MediaVault.verify(randomDirect(32), ids, dir, sha));
                byte[] other = new byte[48];
                ids.duplicate().get(other);
                other[20] ^= 1; // another document, same blob name
                fails("E_CRYPTO", () -> MediaVault.verify(key, direct(other), dir, sha));
                Path file = root.resolve(name(ids));
                byte[] cipher = Files.readAllBytes(file);
                byte[] flipped = cipher.clone();
                flipped[cipher.length / 2] ^= 1;
                Files.write(file, flipped);
                fails("E_CRYPTO", () -> MediaVault.verify(key, ids, dir, sha));
                Files.write(file, Arrays.copyOf(cipher, cipher.length - 1));
                fails("E_FORMAT", () -> MediaVault.verify(key, ids, dir, sha));
                Files.write(file, Arrays.copyOf(cipher, cipher.length + 1));
                fails("E_FORMAT", () -> MediaVault.verify(key, ids, dir, sha));
                Files.write(file, cipher);
                require(MediaVault.verify(key, ids, dir, sha) == plain.length);
            });
            check("bad-arguments-are-refused", () -> {
                ByteBuffer ids = randomDirect(48);
                fails("E_ARG", () -> MediaVault.begin(randomDirect(31), ids, 1, dir));
                fails("E_ARG", () -> MediaVault.begin(ByteBuffer.allocate(32), ids, 1, dir));
                fails("E_ARG", () -> MediaVault.begin(key, randomDirect(47), 1, dir));
                fails("E_ARG", () -> MediaVault.begin(key, ids, 1, "relative"));
                fails("E_ARG", () -> MediaVault.begin(key, ids, 1, dir + "/../" + root.getFileName()));
                fails("E_ARG", () -> MediaVault.begin(key, ids, 1, null));
                fails("E_LENGTH", () -> MediaVault.begin(key, ids, -1, dir));
                fails("E_LENGTH", () -> MediaVault.begin(key, ids, 5_000_000_001L, dir));
                long s = MediaVault.begin(key, ids, 10, dir);
                fails("E_ARG", () -> MediaVault.write(s, direct(body(4)), 2, 3));
                fails("E_ARG", () -> MediaVault.write(s, direct(body(4)), -1, 1));
                fails("E_STATE", () -> MediaVault.write(s + 1000, direct(body(4)), 0, 4));
                MediaVault.abort(s);
                require(!Files.exists(root.resolve(name(ids) + ".part")));
            });
            check("sessions-are-bounded", () -> {
                List<Long> open = new ArrayList<>();
                List<ByteBuffer> ids = new ArrayList<>();
                for (int i = 0; i < 8; i++) {
                    ids.add(randomDirect(48));
                    open.add(MediaVault.begin(key, ids.get(i), 1, dir));
                }
                fails("E_STATE", () -> MediaVault.begin(key, randomDirect(48), 1, dir));
                // A sweep while streams are open keeps their parts.
                require(MediaVault.sweep(dir) == 0);
                for (ByteBuffer i : ids) {
                    require(Files.exists(root.resolve(name(i) + ".part")));
                }
                for (long s : open) {
                    MediaVault.abort(s);
                }
            });
            check("sweep-removes-only-interrupted-parts", () -> {
                String stray = HexFormat.of().formatHex(new byte[16]) + ".part";
                Files.write(root.resolve(stray), new byte[] {1, 2, 3});
                Files.write(root.resolve("notes.part"), new byte[] {1});
                require(MediaVault.sweep(dir) == 1);
                require(!Files.exists(root.resolve(stray)));
                require(Files.exists(root.resolve("notes.part")));
                Files.delete(root.resolve("notes.part"));
            });
        } finally {
            try (var files = Files.list(root)) {
                for (Path p : files.toList()) {
                    Files.delete(p);
                }
            } catch (IOException e) {
                failed++;
            }
            Files.delete(root);
        }
        System.out.println("{\"failed\":" + failed + "}");
        System.exit(failed == 0 ? 0 : 1);
    }
}
