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
//! Read-only text projection for local search and restricted readers.
use super::{Entry, Error, contacts, finance, hex};
use crate::stream_v1::{CONTACTS, FINANCE, JOURNAL, ModuleFields};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum TextAudience {
    LocalSearch,
    Ai,
}

impl Entry {
    pub fn projected_text(
        &self,
        module: &str,
        rules: &ModuleFields,
        audience: TextAudience,
    ) -> Result<Option<String>, Error> {
        if self.kind()? != "entry" || self.is_deleted()? {
            return Ok(None);
        }
        let privacy = self.privacy()?;
        if privacy.encrypted_only || (privacy.hidden_from_ai && audience == TextAudience::Ai) {
            return Ok(None);
        }
        let text = match module {
            JOURNAL => self.markdown(),
            CONTACTS => contacts::fields(self)
                .map_err(|_| Error::InvalidSchema)?
                .into_iter()
                .filter(|(field, _)| field.visible(rules, false))
                .flat_map(|(_, choices)| choices.into_values())
                .collect::<Vec<_>>()
                .join("\n"),
            FINANCE => {
                let record = finance::Record::read(&hex(&self.id()), self.module_values()?)
                    .map_err(|_| Error::InvalidSchema)?;
                if !record.header.value_visible(rules, false) {
                    return Ok(None);
                }
                record.value().to_owned()
            }
            _ => return Ok(None),
        };
        Ok(Some(text))
    }
}
