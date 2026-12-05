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
//! Module projections used by both export forms and the public decoder.
use super::{Error, address, full, header, id};
use crate::documents::{contacts, finance, tags};
use crate::stream_v1::MODULE_FIELDS;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    rename_all = "lowercase",
    rename_all_fields = "camelCase",
    deny_unknown_fields
)]
pub enum ModuleRecord {
    Tags {
        schema_version: u32,
        id: String,
        revision: u64,
        deleted: bool,
        name: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        parent: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        alias_of: Option<String>,
    },
    Contacts {
        schema_version: u32,
        id: String,
        revision: u64,
        deleted: bool,
        needs_review: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        entry_date: Option<String>,
        fields: contacts::Fields<Option<String>>,
        links: BTreeMap<String, String>,
    },
    Finance {
        schema_version: u32,
        id: String,
        revision: u64,
        deleted: bool,
        #[serde(skip_serializing_if = "Option::is_none")]
        entry_date: Option<String>,
        tags: Vec<super::Tag>,
        attachments: Vec<super::Attachment>,
        header: finance::Header,
        versions: BTreeMap<String, finance::Version<Option<String>>>,
        heads: Vec<String>,
        agreed_version: String,
        #[serde(deserialize_with = "Deserialize::deserialize")]
        value: Option<String>,
        needs_review: bool,
    },
}

pub const LABELS: [&str; 3] = ["contacts", "finance", "tags"];

impl ModuleRecord {
    pub fn from_entry(
        label: &str,
        entry: &crate::documents::Entry,
        revision: u64,
        catalog: Option<&tags::Catalog>,
        state: impl FnMut(crate::documents::DocumentId) -> Result<crate::references::TargetState, Error>,
    ) -> Result<Self, Error> {
        Self::from_entry_with_fields(
            label,
            entry,
            revision,
            catalog,
            &MODULE_FIELDS,
            false,
            state,
        )
    }

    pub fn from_entry_with_fields(
        label: &str,
        entry: &crate::documents::Entry,
        revision: u64,
        catalog: Option<&tags::Catalog>,
        rules: &crate::stream_v1::ModuleFields,
        include_sensitive: bool,
        mut state: impl FnMut(
            crate::documents::DocumentId,
        ) -> Result<crate::references::TargetState, Error>,
    ) -> Result<Self, Error> {
        super::val(entry.plaintext_export())?;
        let key = entry.id();
        let id = full(key);
        let deleted = super::val(entry.is_deleted())?;
        match label {
            "tags" => {
                let tag = super::val(tags::Tag::read(entry))?;
                let reference = |id| super::addr("tags", id);
                Ok(Self::Tags {
                    schema_version: 1,
                    id,
                    revision,
                    deleted,
                    name: tag.name,
                    parent: tag.parent.map(reference).transpose()?,
                    alias_of: catalog
                        .and_then(|cat| cat.alias_of(key))
                        .or(tag.alias_of)
                        .map(reference)
                        .transpose()?,
                })
            }
            "contacts" => {
                let fields = contacts::fields(entry).map_err(|_| Error::Value)?;
                let mut links = BTreeMap::new();
                for target in super::val(entry.contact_links())? {
                    links.insert(
                        super::addr("contacts", target)?,
                        state(target)?.as_str().to_owned(),
                    );
                }
                let date = super::val(entry.entry_date())?;
                Ok(Self::Contacts {
                    entry_date: (!date.is_empty()).then_some(date),
                    schema_version: 1,
                    id,
                    revision,
                    deleted,
                    links,
                    needs_review: fields.values().any(|v| v.len() > 1),
                    fields: fields
                        .into_iter()
                        .map(|(field, choices)| {
                            let visible = field.visible(rules, include_sensitive);
                            (
                                field,
                                choices
                                    .into_iter()
                                    .map(|(id, v)| (id, visible.then_some(v)))
                                    .collect(),
                            )
                        })
                        .collect(),
                })
            }
            "finance" => {
                let record = finance::Record::read(&id, super::val(entry.module_values())?)
                    .map_err(|_| Error::Value)?;
                let visible = record.header.value_visible(rules, include_sensitive);
                let value = visible.then(|| record.value().to_owned());
                let mut header = record.header;
                if let finance::Header::Posting { debit, credit, .. } = &mut header {
                    for account in debit.iter_mut().chain(credit) {
                        *account = format!("finance/{account}");
                    }
                }
                let date = super::val(entry.entry_date())?;
                Ok(Self::Finance {
                    tags: super::entry_tags(entry, catalog)?,
                    attachments: super::entry_attachments(entry)?,
                    schema_version: 1,
                    id,
                    revision,
                    deleted,
                    entry_date: (!date.is_empty()).then_some(date),
                    header,
                    versions: record
                        .versions
                        .into_iter()
                        .map(|(id, v)| {
                            (
                                id,
                                finance::Version {
                                    parents: v.parents,
                                    value: visible.then_some(v.value),
                                },
                            )
                        })
                        .collect(),
                    needs_review: record.heads.len() > 1,
                    heads: record.heads.into_iter().collect(),
                    agreed_version: record.agreed,
                    value,
                })
            }
            _ => Err(Error::Value),
        }
    }

    pub fn omitted_sensitive(&self) -> u64 {
        match self {
            Self::Contacts { fields, .. } => fields
                .values()
                .flat_map(|choices| choices.values())
                .filter(|v| v.is_none())
                .count() as u64,
            Self::Finance { versions, .. } => {
                versions.values().filter(|v| v.value.is_none()).count() as u64
            }
            Self::Tags { .. } => 0,
        }
    }

    pub fn attachments(&self) -> &[super::Attachment] {
        match self {
            Self::Finance { attachments, .. } => attachments,
            _ => &[],
        }
    }

    pub fn label(&self) -> &'static str {
        match self {
            Self::Tags { .. } => "tags",
            Self::Contacts { .. } => "contacts",
            Self::Finance { .. } => "finance",
        }
    }

    pub fn id(&self) -> &str {
        match self {
            Self::Tags { id, .. } | Self::Contacts { id, .. } | Self::Finance { id, .. } => id,
        }
    }

    pub fn validate(&self) -> Result<(), Error> {
        let (version, revision) = match self {
            Self::Tags {
                schema_version,
                revision,
                ..
            }
            | Self::Contacts {
                schema_version,
                revision,
                ..
            }
            | Self::Finance {
                schema_version,
                revision,
                ..
            } => (*schema_version, *revision),
        };
        header(version, self.label(), self.label())?;
        let document = id(self.id())?;
        if let Self::Finance {
            tags, attachments, ..
        } = self
        {
            super::validate_tags(tags)?;
            super::validate_attachments(attachments)?;
        }
        if let Self::Contacts {
            entry_date: Some(date),
            ..
        } = self
            && super::val(crate::documents::dates::interval(date))?.is_none()
        {
            return Err(Error::Value);
        }
        if revision == 0 {
            return Err(Error::Value);
        }
        match self {
            Self::Tags {
                name,
                alias_of,
                parent,
                ..
            } => {
                super::val(tags::name_key(name))?;
                for target in parent.iter().chain(alias_of) {
                    address(target, Some("tags"))?;
                }
                if let Some(alias) = alias_of
                    && alias >= &super::addr("tags", document)?
                {
                    return Err(Error::Value);
                }
            }
            Self::Contacts {
                fields,
                links,
                needs_review,
                ..
            } => {
                if !fields.contains_key(&contacts::Field::Name)
                    || *needs_review != fields.values().any(|choices| choices.len() > 1)
                {
                    return Err(Error::Value);
                }
                let mut versions = std::collections::BTreeSet::new();
                for choices in fields.values() {
                    if choices.is_empty()
                        || (choices.values().any(Option::is_none)
                            && choices.values().any(Option::is_some))
                    {
                        return Err(Error::Value);
                    }
                    for (key, value) in choices {
                        id(key)?;
                        if !versions.insert(key)
                            || value
                                .as_ref()
                                .is_some_and(|v| contacts::validate(v).is_err())
                        {
                            return Err(Error::Value);
                        }
                    }
                }
                for (target, state) in links {
                    address(target, Some("contacts"))?;
                    if !matches!(state.as_str(), "active" | "trashed" | "purged" | "unknown") {
                        return Err(Error::Value);
                    }
                }
            }
            Self::Finance {
                header,
                versions,
                heads,
                agreed_version,
                value,
                needs_review,
                entry_date,
                ..
            } => {
                if let Some(date) = entry_date
                    && super::val(crate::documents::dates::interval(date))?.is_none()
                {
                    return Err(Error::Value);
                }
                let mut local_header = header.clone();
                if let finance::Header::Posting { debit, credit, .. } = &mut local_header {
                    for account in debit.iter_mut().chain(credit) {
                        address(account, Some("finance"))?;
                        *account = account.split_once('/').ok_or(Error::Id)?.1.to_owned();
                    }
                }
                local_header.validate().map_err(|_| Error::Value)?;
                for (key, version) in versions {
                    if version.value.is_some() != value.is_some() {
                        return Err(Error::Value);
                    }
                    if let Some(v) = &version.value
                        && local_header.normalized(v).as_ref() != Ok(v)
                    {
                        return Err(Error::Value);
                    }
                    id(key)?;
                    for parent in &version.parents {
                        id(parent)?;
                    }
                }
                id(agreed_version)?;
                for head in heads {
                    id(head)?;
                }
                let (expected_heads, expected_agreed) =
                    finance::history(self.id(), versions).map_err(|_| Error::Value)?;
                if *agreed_version != expected_agreed
                    || *value != versions[&expected_agreed].value
                    || !heads.iter().eq(&expected_heads)
                    || *needs_review != (heads.len() > 1)
                {
                    return Err(Error::Value);
                }
            }
        }
        Ok(())
    }
}
