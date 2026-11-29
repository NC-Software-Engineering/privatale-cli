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
//! Operations on the stored Loro bytes that decode no record: the
//! recovery base of a document and the check for a shallow history.
use super::*;

pub(super) fn set_base(db: &Connection, p: &Packet) -> Result<(), Error> {
    let old: Option<(Vec<u8>, Vec<u8>)> = db
        .query_row(
            "SELECT epoch,snapshot FROM sync_bases WHERE doc=?1",
            [p.doc_id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| Error::Database)?;
    let bytes = if let Some((epoch, bytes)) = old {
        if number(epoch)? != p.epoch {
            return Err(Error::WrongEpoch);
        }
        let doc = loro::LoroDoc::new();
        doc.import(&bytes).map_err(|_| Error::InvalidDocument)?;
        doc.import(&p.bytes).map_err(|_| Error::InvalidDocument)?;
        if doc
            .export_pending_updates()
            .map_err(|_| Error::InvalidDocument)?
            .is_some()
        {
            return Err(Error::InvalidDocument);
        }
        doc.export(loro::ExportMode::Snapshot)
            .map_err(|_| Error::InvalidDocument)?
    } else {
        p.bytes.clone()
    };
    db.execute("INSERT INTO sync_bases VALUES(?1,?2,?3) ON CONFLICT(doc) DO UPDATE SET epoch=excluded.epoch,snapshot=excluded.snapshot",params![p.doc_id.as_slice(),p.epoch.to_be_bytes().as_slice(),bytes]).map_err(|_|Error::Database)?;
    Ok(())
}
pub(super) fn is_shallow(bytes: &[u8]) -> bool {
    let shallow = loro::LoroDoc::new();
    shallow.import(bytes).is_ok() && shallow.is_shallow()
}
/// Merge one pulled item into the document's recovery base. A base that lacks
/// the item's dependencies (it lagged behind earlier local work) stays as it
/// is: recovery then treats a little more as local, never less.
pub(super) fn advance_base(tx: &Connection, packet: &Packet) -> Result<(), Error> {
    let old: Option<(Vec<u8>, Vec<u8>)> = tx
        .query_row(
            "SELECT epoch,snapshot FROM sync_bases WHERE doc=?1",
            [packet.doc_id.as_slice()],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )
        .optional()
        .map_err(|_| Error::Database)?;
    let Some((epoch, bytes)) = old else {
        return Ok(());
    };
    if number(epoch)? != packet.epoch {
        return Ok(());
    }
    let doc = loro::LoroDoc::new();
    doc.import(&bytes).map_err(|_| Error::InvalidDocument)?;
    if doc.import(&packet.bytes).is_err()
        || doc
            .export_pending_updates()
            .map_err(|_| Error::InvalidDocument)?
            .is_some()
    {
        return Ok(());
    }
    let merged = doc
        .export(loro::ExportMode::Snapshot)
        .map_err(|_| Error::InvalidDocument)?;
    tx.execute(
        "UPDATE sync_bases SET snapshot=?2 WHERE doc=?1",
        params![packet.doc_id.as_slice(), merged],
    )
    .map_err(|_| Error::Database)?;
    Ok(())
}
