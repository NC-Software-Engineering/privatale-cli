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
"""Independent PTB1 transport known-answer computation for synthetic input."""
import hashlib
import struct
import sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from p1_oracle import expand, extract, hkdf, public, u32, u64, xseal

KEM = b'KEM' + bytes.fromhex('0020')
SUITE = b'HPKE' + bytes.fromhex('002000010003')
DOMAIN = b'privatale/backup/v1/'

def labeled_extract(suite, salt, label, value):
    return extract(salt, b'HPKE-v1' + suite + label + value)

def labeled_expand(suite, key, label, info):
    return expand(key, struct.pack('>H', 32) + b'HPKE-v1' + suite + label + info)

def frame(payload):
    code, code_id, coins = bytes([1]) * 32, bytes([2]) * 16, bytes([42]) * 32
    recipient = public(hkdf(code, DOMAIN + b'recipient', code_id))
    psk = hkdf(code, DOMAIN + b'psk', code_id)
    ephemeral = labeled_expand(KEM, labeled_extract(KEM, b'', b'dkp_prk', coins), b'sk', b'')
    enc = public(ephemeral)
    dh = X25519PrivateKey.from_private_bytes(ephemeral).exchange(X25519PublicKey.from_public_bytes(recipient))
    shared = labeled_expand(KEM, labeled_extract(KEM, b'', b'eae_prk', dh), b'shared_secret', enc + recipient)
    ctx = (b'\x01' + labeled_extract(SUITE, b'', b'psk_id_hash', code_id)
           + labeled_extract(SUITE, b'', b'info_hash', DOMAIN + b'hpke'))
    secret = labeled_extract(SUITE, shared, b'secret', psk)
    exporter = labeled_expand(SUITE, secret, b'exp', ctx)
    key = labeled_expand(SUITE, exporter, b'sec', DOMAIN + b'content')
    nonce = hkdf(key, DOMAIN + b'nonce-prefix')[:16] + u64(0)
    header = b'PTB1\x01' + code_id + enc
    plain = u32(len(payload)) + payload + bytes(65507 - len(payload)) + u64(1)
    wire = header + b'\x01' + xseal(key, nonce, header + u64(0) + b'\x01', plain)
    return wire

if __name__ == '__main__':
    expected = Path(__file__).resolve().parents[2] / 'test-vectors' / 'backup-frame-v1.sha256'
    if expected.read_text().strip() != hashlib.sha256(frame(b'\x01')).hexdigest():
        raise SystemExit('PTB1 transport fixture mismatch')
    if sys.argv[1:] == ['--empty-archive']:
        # Owner, timestamp, and zero module/document/blob counts.
        sys.stdout.buffer.write(frame(bytes([73]) * 16 + struct.pack('<qHII', 123, 0, 0, 0)))
    else:
        print('PASS: PTB1 PSK transport fixture')
