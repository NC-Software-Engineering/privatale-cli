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
//! Single-file v1 export with metadata only for attachments.
use super::{
    backup::visit,
    store::{ModuleStore, Store},
    tags,
};
use crate::{
    export_json::{
        Error,
        modules::{LABELS, ModuleRecord},
        writer::{Filters, JournalWriter, Output},
    },
    references::TargetState,
    stream_v1::{MODULE_FIELDS, TAGS},
};
use std::io::{self, Write};
pub fn single<S: ModuleStore + Store>(
    out: &mut impl Write,
    journal: &S,
    modules: &[(&str, &S)],
    filters: &Filters,
    sensitive: bool,
) -> io::Result<()> {
    let invalid = || io::Error::other("export");
    let find = |label: &str| modules.iter().find(|(l, _)| *l == label).map(|p| p.1);
    let catalog = find(TAGS)
        .map(|s| tags::catalog(s, false))
        .transpose()
        .map_err(|_| invalid())?;
    let catalog = catalog.as_ref();
    let mut writer = JournalWriter::new(Output::Single(out), false, filters, catalog)?;
    visit(journal, invalid, |_, row| {
        writer.entry(&row.entry, row.revision, |doc| {
            let s = if doc.module() == crate::stream_v1::JOURNAL {
                journal
            } else if let Some(s) = find(doc.module()) {
                s
            } else {
                return Ok(TargetState::Unknown);
            };
            s.reference_state(doc.id()).map_err(|_| Error::Value)
        })
    })?;
    writer.finish_with_modules(
        |_, _| Err(invalid()),
        |writer| {
            for label in LABELS {
                let Some(s) = find(label) else { continue };
                writer.group(label, |emit| {
                    visit(s, invalid, |_, row| {
                        let e = &row.entry;
                        if !filters
                            .matches_module(label, e, catalog)
                            .map_err(|_| invalid())?
                        {
                            return Ok(());
                        }
                        if e.privacy().map_err(|_| invalid())?.encrypted_only {
                            return emit(None);
                        }
                        emit(Some(
                            ModuleRecord::from_entry_with_fields(
                                label,
                                e,
                                row.revision,
                                catalog,
                                &MODULE_FIELDS,
                                sensitive,
                                |id| s.reference_state(id).map_err(|_| Error::Value),
                            )
                            .map_err(|_| invalid())?,
                        ))
                    })
                })?
            }
            Ok(())
        },
    )
}
