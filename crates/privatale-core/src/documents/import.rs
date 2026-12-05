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
//! Stable source identity supplied by importers.
use super::*;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ImportOrigin {
    pub imported_from: String,
    pub source_instance: String,
    pub source_id: String,
}

pub struct ImportMetadata {
    pub created_at: u64,
    pub origin: ImportOrigin,
}

impl ImportOrigin {
    fn fields(&self) -> [(&'static str, &str); 3] {
        [
            ("importedFrom", &self.imported_from),
            ("sourceInstance", &self.source_instance),
            ("sourceId", &self.source_id),
        ]
    }

    fn validate(&self) -> Result<(), Error> {
        if self
            .fields()
            .iter()
            .any(|(_, s)| s.is_empty() || s.chars().any(char::is_control))
        {
            return Err(Error::InvalidIdentity);
        }
        Ok(())
    }
}

impl Entry {
    pub fn create_imported(
        id: DocumentId,
        epoch: u64,
        replica: Replica,
        budget: Budget,
        metadata: &ImportMetadata,
        date: &str,
        markdown: &str,
    ) -> Result<Self, Error> {
        metadata.origin.validate()?;
        let entry = Self::create(
            id,
            epoch,
            replica,
            budget,
            metadata.created_at,
            date,
            markdown,
        )?;
        let header = entry.doc.get_map("identity");
        for (key, value) in metadata.origin.fields() {
            header.insert(key, value).map_err(|_| Error::Crdt)?;
        }
        entry.doc.commit();
        entry.validate()?;
        entry.snapshot()?;
        Ok(entry)
    }

    pub fn import_origin(&self) -> Result<Option<ImportOrigin>, Error> {
        let header = self.doc.get_map("identity");
        if ["importedFrom", "sourceInstance", "sourceId"]
            .iter()
            .all(|key| header.get(key).is_none())
        {
            return Ok(None);
        }
        let origin = ImportOrigin {
            imported_from: scalar(&header, "importedFrom")?,
            source_instance: scalar(&header, "sourceInstance")?,
            source_id: scalar(&header, "sourceId")?,
        };
        origin.validate()?;
        Ok(Some(origin))
    }
}
