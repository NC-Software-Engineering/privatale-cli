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
use hpke::{
    Deserializable, Kem, OpModeR, aead::ChaCha20Poly1305, kdf::HkdfSha256,
    kem::X25519HkdfSha256 as X,
};
fn hex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}
#[test]
fn p16_interop_vector() {
    let fields: Vec<_> = include_str!("../../../test-vectors/p16-v1.csv")
        .lines()
        .nth(1)
        .unwrap()
        .split(',')
        .map(hex)
        .collect();
    let sk = <X as Kem>::PrivateKey::from_bytes(&fields[0]).unwrap();
    let frame = &fields[4];
    assert_eq!(&frame[..4], b"PTP1");
    assert_eq!(frame.len(), 84);
    let enc = <X as Kem>::EncappedKey::from_bytes(&frame[4..36]).unwrap();
    let info = [b"privatale/p16/proof/v1\0".as_slice(), &fields[2]].concat();
    let private: &[u8; 32] = fields[0].as_slice().try_into().unwrap();
    assert_eq!(
        &*privatale_core::amk_v1::p16_open(private, &fields[2], frame).unwrap(),
        &fields[3]
    );
    assert!(privatale_core::amk_v1::p16_open(&[9; 32], &fields[2], frame).is_err());
    let open = |info: &[u8], aad: &[u8]| {
        hpke::setup_receiver::<ChaCha20Poly1305, HkdfSha256, X>(&OpModeR::Base, &sk, &enc, info)
            .unwrap()
            .open(&frame[36..], aad)
    };
    assert_eq!(open(&info, &frame[..36]).unwrap(), fields[3]);
    for i in [0, 16, 32, 48, 64, 80, 88, 122] {
        let mut changed = info.clone();
        changed[b"privatale/p16/proof/v1\0".len() + i] ^= 1;
        assert!(open(&changed, &frame[..36]).is_err());
    }
    let mut wrong = frame[..36].to_vec();
    wrong[..4].copy_from_slice(b"PTK1");
    assert!(open(&info, &wrong).is_err());
}
