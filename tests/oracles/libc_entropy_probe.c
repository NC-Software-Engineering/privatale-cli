/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (C) 2026 NC Software Engineering
 *
 * This file is part of privatale-cli.
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU Affero General Public License as published
 * by the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
 * GNU Affero General Public License for more details.
 *
 * You should have received a copy of the GNU Affero General Public License
 * along with this program. If not, see <https://www.gnu.org/licenses/>.
 */

#include <stdio.h>
#include <string.h>
#include <sys/random.h>

int main(int argc, char **argv) {
    if (argc != 2)
        return 2;
    if (strcmp(argv[1], "libc") == 0) {
        unsigned char entropy[32];
        if (getrandom(entropy, sizeof entropy, 0) != sizeof entropy)
            return 3;
    } else if (strcmp(argv[1], "baseline") != 0) {
        return 2;
    }

    /* Report VMA flags only, not addresses, paths, or random output. */
    FILE *smaps = fopen("/proc/self/smaps", "r");
    if (!smaps)
        return 4;
    char line[4096];
    int saw_flags = 0;
    while (fgets(line, sizeof line, smaps)) {
        if (strncmp(line, "VmFlags:", 8) == 0) {
            saw_flags = 1;
            if (fputs(line, stdout) == EOF)
                return 5;
        }
    }
    int ok = saw_flags && !ferror(smaps) && fflush(stdout) == 0;
    fclose(smaps);
    return ok ? 0 : 5;
}
