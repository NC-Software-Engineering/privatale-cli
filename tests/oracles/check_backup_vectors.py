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
"""Read the frozen, synthetic PTB1 logical archive using only Python and libsodium."""
import csv
import ctypes
import ctypes.util
from io import BytesIO
from pathlib import Path
import struct

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey

from check_backup_frames import DOMAIN, KEM, SUITE, frame, labeled_expand, labeled_extract
from p1_oracle import hkdf, padded, public, u64

ROOT = Path(__file__).resolve().parents[2]
HEADER = 53
RECORD = 65536
SLOT = 65507


def recipient_key(code, header):
    """Decapsulate with the recovery code and the transmitted public ephemeral key."""
    code_id = header[5:21]
    enc = header[21:]
    sk = hkdf(code, DOMAIN + b'recipient', code_id)
    psk = hkdf(code, DOMAIN + b'psk', code_id)
    dh = X25519PrivateKey.from_private_bytes(sk).exchange(X25519PublicKey.from_public_bytes(enc))
    shared = labeled_expand(KEM, labeled_extract(KEM, b'', b'eae_prk', dh),
                            b'shared_secret', enc + public(sk))
    context = (b'\x01' + labeled_extract(SUITE, b'', b'psk_id_hash', code_id)
               + labeled_extract(SUITE, b'', b'info_hash', DOMAIN + b'hpke'))
    secret = labeled_extract(SUITE, shared, b'secret', psk)
    exporter = labeled_expand(SUITE, secret, b'exp', context)
    return labeled_expand(SUITE, exporter, b'sec', DOMAIN + b'content')


def xopen(key, nonce, aad, ciphertext):
    lib = ctypes.CDLL(ctypes.util.find_library('sodium'))
    decrypt = lib.crypto_aead_xchacha20poly1305_ietf_decrypt
    length = ctypes.c_ulonglong()
    binary = ctypes.c_char_p
    decrypt.argtypes = [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulonglong), ctypes.c_void_p,
                        binary, ctypes.c_ulonglong, binary, ctypes.c_ulonglong, binary, binary]
    decrypt.restype = ctypes.c_int
    plain = ctypes.create_string_buffer(len(ciphertext) - 16)
    if decrypt(plain, ctypes.byref(length), None, ciphertext, len(ciphertext), aad, len(aad),
               nonce, key) != 0:
        raise InvalidTag('PTB1 record authentication failed')
    if length.value != len(plain):
        raise ValueError('wrong plaintext length')
    return plain.raw


def decrypt_archive(code, wire):
    header = wire[:HEADER]
    count, extra = divmod(len(wire) - HEADER, RECORD)
    if len(code) != 32 or header[:5] != b'PTB1\x01' or count < 1 or extra:
        raise ValueError('invalid PTB1 header or length')
    key = recipient_key(code, header)
    prefix = hkdf(key, DOMAIN + b'nonce-prefix')[:16]
    payload = bytearray()
    ended = False
    for index in range(count):
        start = HEADER + index * RECORD
        flag = wire[start:start + 1]
        final = index + 1 == count
        if flag != bytes([final]):
            raise ValueError('misplaced final flag')
        seq = u64(index)
        plain = xopen(key, prefix + seq, header + seq + flag, wire[start + 1:start + RECORD])
        used, = struct.unpack_from('<I', plain)
        declared_count, = struct.unpack_from('<Q', plain, 4 + SLOT)
        if (used > SLOT or (ended and used) or (final and used == SLOT)
                or declared_count != (count if final else 0) or any(plain[4 + used:4 + SLOT])):
            raise ValueError('invalid record padding or count')
        payload.extend(plain[4:4 + used])
        ended |= used < SLOT
    padded_size = padded((len(payload) // SLOT + 1) * RECORD)
    if count != (padded_size + RECORD - 1) // RECORD:
        raise ValueError('noncanonical record count')
    return payload


def decrypt_cli_archive(code, path):
    """Open a synthetic archive with the code printed by the CLI."""
    secret = bytes.fromhex(code.decode('ascii').replace('-', ''))
    return decrypt_archive(secret, path.read_bytes())


def decode_fixture(payload):
    """Parse every field of the two-module, one-document, one-blob fixture."""
    stream = BytesIO(payload)

    def take(size):
        value = stream.read(size)
        if len(value) != size:
            raise ValueError('short logical archive')
        return value

    def integer(fmt):
        return struct.unpack(fmt, take(struct.calcsize(fmt)))[0]

    owner = take(16)
    timestamp = integer('<q')
    counts = struct.unpack('<HII', take(10))
    if counts != (2, 1, 1):
        raise ValueError('wrong fixture inventory')
    modules = [take(integer('<B')).decode('ascii') for _ in range(counts[0])]
    module, doc_id = integer('<H'), take(16)
    epoch, snapshot_size = integer('<Q'), integer('<Q')
    document, blob_id, blob_size = integer('<I'), take(16), integer('<Q')
    if (module >= len(modules) or document != 0 or modules[0] == modules[1]
            or not snapshot_size or not blob_size):
        raise ValueError('invalid fixture inventory')
    snapshot = take(snapshot_size)
    blob = take(blob_size)
    if stream.read(1):
        raise ValueError('unexpected logical trailer')
    return (owner, timestamp, modules, module, doc_id, epoch, snapshot, document, blob_id, blob)


def reproduce_fixture(expected):
    owner, timestamp, modules, module, doc_id, epoch, snapshot, document, blob_id, blob = expected
    inventory = bytearray(owner + struct.pack('<qHII', timestamp, len(modules), 1, 1))
    for module_label in modules:
        label = module_label.encode('ascii')
        inventory.extend(struct.pack('<B', len(label)) + label)
    inventory.extend(struct.pack('<H16sQQ', module, doc_id, epoch, len(snapshot)))
    inventory.extend(struct.pack('<I16sQ', document, blob_id, len(blob)))
    return frame(bytes(inventory) + snapshot + blob)


def main():
    # One whole record hex-encoded already exceeds the csv module's default field limit.
    csv.field_size_limit(4 * 1024 * 1024)
    with (ROOT / 'test-vectors/backup-v1.csv').open(encoding='ascii', newline='') as vector:
        row, = csv.DictReader(vector)
    code = bytes.fromhex(row['code_hex'])
    wire = bytes.fromhex(row['archive_hex'])
    expected = (bytes.fromhex(row['owner_hex']), int(row['created_at']), row['modules'].split('|'),
                int(row['document_module']), bytes.fromhex(row['document_id_hex']), int(row['epoch']),
                bytes.fromhex(row['snapshot_hex']), int(row['blob_document']),
                bytes.fromhex(row['blob_id_hex']), bytes.fromhex(row['blob_hex']))
    if decode_fixture(decrypt_archive(code, wire)) != expected:
        raise ValueError('decrypted manifest or payload differs from the known answer')

    if reproduce_fixture(expected) != wire:
        raise ValueError('independent sender did not reproduce the frozen ciphertext')

    modified = bytearray(wire)
    modified[HEADER + 1] ^= 1
    try:
        decrypt_archive(code, bytes(modified))
    except InvalidTag:
        pass
    else:
        raise ValueError('changed ciphertext authenticated')
    print('PASS: PTB1 contents and reproduced ciphertext match the vector; changed ciphertext rejected')


if __name__ == '__main__':
    main()
