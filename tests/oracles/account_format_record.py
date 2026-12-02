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

"""Synthetic account-format record, generated independently for native and WASM."""
import sys
from p1_oracle import hkdf, u32, xseal

if __name__ == "__main__":
    context = b"privatale/account-format/v1\0" + bytes([1]) * 16 + u32(2)
    key = hkdf(bytes([3]) * 32, context)
    nonce = bytes([5]) * 24
    sys.stdout.buffer.write(nonce + xseal(key, nonce, context, u32(513)))
