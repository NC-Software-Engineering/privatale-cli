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

import java.nio.ByteBuffer;

/**
 * The Rust core's sealed media files (crate example {@code android-media}).
 *
 * <p>Plain Java, so the same class runs on Android and in a desktop JVM.
 * Every buffer is a direct {@link ByteBuffer}: the key holds exactly 32
 * bytes, {@code ids} exactly 48 (owner | doc | blob, 16 bytes each), the
 * SHA-256 output exactly 32. Failures throw {@link IllegalStateException}
 * with a fixed code ({@code E_ARG}, {@code E_EXISTS}, {@code E_LENGTH},
 * {@code E_CRYPTO}, {@code E_FORMAT}, {@code E_IO}, {@code E_STATE},
 * {@code E_PANIC}); a stream that failed is gone, with its part file.
 */
public final class MediaVault {
    static {
        System.loadLibrary("android_media");
    }

    private MediaVault() {}

    /** Starts sealing {@code body} bytes into {@code dir/<blob hex>}; returns a session id. */
    public static native long begin(ByteBuffer key, ByteBuffer ids, long body, String dir);

    /** Seals the next {@code length} body bytes of {@code data}, starting at {@code offset}. */
    public static native void write(long session, ByteBuffer data, int offset, int length);

    /** Completes the stream (exactly {@code body} bytes written) and publishes the file. */
    public static native void finish(long session);

    /** Drops an unfinished stream and its part file. */
    public static native void abort(long session);

    /**
     * Authenticates {@code dir/<blob hex>} completely; writes the body's
     * SHA-256 to {@code sha} and returns the body length.
     */
    public static native long verify(ByteBuffer key, ByteBuffer ids, String dir, ByteBuffer sha);

    /** Removes unfinished part files of an interrupted run; returns how many. */
    public static native int sweep(String dir);
}
