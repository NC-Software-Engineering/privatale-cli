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
//! Streaming output for a single unlocked journal view. The host owns file creation and media access.
use super::{Manifest, Record, canonical};
use crate::{
    documents::{
        Entry, dates,
        tags::{Catalog, Filter},
    },
    stream_v1::JOURNAL,
};
use std::io::{self, Write};

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Filters {
    pub since: Option<String>,
    pub until: Option<String>,
    pub tag: Option<String>,
    pub module: Option<String>,
}
impl Filters {
    pub fn validate(&self) -> Result<(), super::Error> {
        if self
            .since
            .iter()
            .chain(&self.until)
            .any(|s| !dates::valid_date(s))
            || self
                .since
                .as_ref()
                .zip(self.until.as_ref())
                .is_some_and(|(s, u)| s > u)
            || self
                .module
                .as_ref()
                .is_some_and(|m| m != JOURNAL && !super::modules::LABELS.contains(&m.as_str()))
            || self
                .tag
                .as_ref()
                .is_some_and(|s| crate::documents::tags::name_key(s).is_err())
        {
            return Err(super::Error::Value);
        }
        Ok(())
    }
    pub fn matches(&self, e: &Entry, catalog: Option<&Catalog>) -> Result<bool, super::Error> {
        self.matches_module(JOURNAL, e, catalog)
    }
    pub fn matches_module(
        &self,
        label: &str,
        e: &Entry,
        catalog: Option<&Catalog>,
    ) -> Result<bool, super::Error> {
        if self.module.as_deref().is_some_and(|s| s != label) {
            return Ok(false);
        }
        if self.since.is_some() || self.until.is_some() {
            let date = super::val(e.entry_date())?;
            if !super::val(dates::interval(&date))?
                .is_some_and(|d| d.overlaps(self.since.as_deref(), self.until.as_deref()))
            {
                return Ok(false);
            }
        }
        match &self.tag {
            Some(tag) => super::val(Filter::new(tag, catalog).matches(e)),
            None => Ok(true),
        }
    }
}

/// Directory implementations create private, exclusive files and finish each callback before returning.
pub trait Directory {
    fn module_directory(&mut self, _label: &str) -> io::Result<()> {
        Err(io::Error::from(io::ErrorKind::Unsupported))
    }
    fn file(
        &mut self,
        name: &str,
        write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()>;
}
pub enum Output<'a> {
    Directory(&'a mut dyn Directory),
    Single(&'a mut dyn Write),
}
pub struct JournalWriter<'a> {
    output: Output<'a>,
    manifest: Manifest,
    attachments: bool,
    filters: &'a Filters,
    catalog: Option<&'a Catalog>,
}
fn invalid() -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, "invalid journal export")
}
impl<'a> JournalWriter<'a> {
    pub fn new(
        mut output: Output<'a>,
        attachments: bool,
        filters: &'a Filters,
        catalog: Option<&'a Catalog>,
    ) -> io::Result<Self> {
        filters.validate().map_err(|_| invalid())?;
        if let Output::Single(out) = &mut output {
            out.write_all(b"{\"entries\":[")?;
        }
        Ok(Self {
            output,
            manifest: Manifest::default(),
            attachments,
            filters,
            catalog,
        })
    }
    pub fn disable_journal(&mut self) -> io::Result<()> {
        if !self.manifest.records.is_empty() || self.manifest.omitted_encrypted_only != 0 {
            return Err(invalid());
        }
        if self.manifest.disabled_modules.is_empty() {
            self.manifest.disabled_modules.push(JOURNAL.into());
        }
        Ok(())
    }
    pub fn entry(
        &mut self,
        e: &Entry,
        revision: u64,
        state: impl FnMut(
            crate::references::Document,
        ) -> Result<crate::references::TargetState, super::Error>,
    ) -> io::Result<()> {
        if !self.manifest.disabled_modules.is_empty()
            || e.kind().map_err(|_| invalid())? != "entry"
            || !self
                .filters
                .matches(e, self.catalog)
                .map_err(|_| invalid())?
        {
            return Ok(());
        }
        if e.privacy().map_err(|_| invalid())?.encrypted_only {
            self.manifest.omitted_encrypted_only += 1;
            return Ok(());
        }
        let record = Record::from_entry(e, revision, self.catalog, state)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.record(&record)
    }
    fn record(&mut self, r: &Record) -> io::Result<()> {
        r.validate().map_err(|_| invalid())?;
        if self.manifest.records.last().is_some_and(|id| id >= &r.id) {
            return Err(invalid());
        }
        let bytes = canonical(r).map_err(|_| invalid())?;
        match &mut self.output {
            Output::Directory(dir) => {
                dir.file(&format!("{}.json", r.id), &mut |w| w.write_all(&bytes))?
            }
            Output::Single(w) => {
                if !self.manifest.records.is_empty() {
                    w.write_all(b",")?;
                }
                w.write_all(&bytes[..bytes.len() - 1])?;
            }
        }
        if self.attachments {
            self.manifest.files.extend(
                r.attachments
                    .iter()
                    .map(|a| format!("{}-{}.bin", r.id, a.id)),
            );
        }
        self.manifest.records.push(r.id.clone());
        Ok(())
    }
    pub fn finish(
        self,
        attachment: impl FnMut(&str, &mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        self.finish_with_modules(attachment, |_| Ok(()))
    }

    pub fn finish_with_modules(
        mut self,
        mut attachment: impl FnMut(&str, &mut dyn Write) -> io::Result<()>,
        modules: impl FnOnce(&mut ModuleWriter<'_, '_>) -> io::Result<()>,
    ) -> io::Result<()> {
        if let Output::Single(out) = &mut self.output {
            out.write_all(b"]")?;
        }
        modules(&mut ModuleWriter {
            selected: self.filters.module.as_deref(),
            attachments: self.attachments,
            output: &mut self.output,
            manifest: &mut self.manifest,
        })?;
        if let Output::Single(out) = &mut self.output
            && !self.manifest.modules.is_empty()
        {
            out.write_all(b"}")?;
        }
        self.manifest.disabled_modules.sort();
        self.manifest.files.sort();
        if let Output::Single(out) = &mut self.output {
            out.write_all(b",\"files\":{")?;
        }
        for (i, name) in self.manifest.files.iter().enumerate() {
            match &mut self.output {
                Output::Directory(dir) => dir.file(name, &mut |w| attachment(name, w))?,
                Output::Single(out) => {
                    if i > 0 {
                        out.write_all(b",")?;
                    }
                    write!(out, "\"{name}\":\"")?;
                    attachment(name, &mut Hex(*out))?;
                    out.write_all(b"\"")?;
                }
            }
        }
        if let Output::Single(out) = &mut self.output {
            out.write_all(b"}")?;
        }
        let bytes = canonical(&self.manifest).map_err(|_| invalid())?;
        match &mut self.output {
            Output::Directory(dir) => dir.file("manifest.json", &mut |w| w.write_all(&bytes)),
            Output::Single(out) => {
                out.write_all(b",\"kind\":\"bundle\",\"manifest\":")?;
                out.write_all(&bytes[..bytes.len() - 1])?;
                out.write_all(b",\"schemaVersion\":1}\n")
            }
        }
    }
}

pub struct ModuleWriter<'a, 'b> {
    selected: Option<&'a str>,
    attachments: bool,
    output: &'a mut Output<'b>,
    manifest: &'a mut Manifest,
}

impl ModuleWriter<'_, '_> {
    pub fn disabled(&mut self, label: &str) -> io::Result<()> {
        if self.selected.is_some_and(|module| module != label) {
            return Ok(());
        }
        if !super::modules::LABELS.contains(&label)
            || self.manifest.modules.contains_key(label)
            || self.manifest.disabled_modules.iter().any(|m| m == label)
        {
            return Err(invalid());
        }
        self.manifest.disabled_modules.push(label.into());
        Ok(())
    }

    pub fn group(
        &mut self,
        label: &str,
        write_records: impl FnOnce(
            &mut dyn FnMut(Option<super::modules::ModuleRecord>) -> io::Result<()>,
        ) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.selected.is_some_and(|module| module != label) {
            return Ok(());
        }
        if !super::modules::LABELS.contains(&label)
            || self.manifest.disabled_modules.iter().any(|s| s == label)
            || self
                .manifest
                .modules
                .keys()
                .last()
                .is_some_and(|last| last.as_str() >= label)
        {
            return Err(invalid());
        }
        match self.output {
            Output::Single(w) => {
                if self.manifest.modules.is_empty() {
                    w.write_all(b",\"entriesByModule\":{")?;
                } else {
                    w.write_all(b",")?;
                }
                write!(w, "\"{label}\":[")?;
            }
            Output::Directory(dir) => dir.module_directory(label)?,
        }
        let ids = self.manifest.modules.entry(label.to_owned()).or_default();
        write_records(&mut |record| {
            let Some(record) = record else {
                self.manifest.omitted_encrypted_only += 1;
                return Ok(());
            };
            record.validate().map_err(|_| invalid())?;
            self.manifest.omitted_sensitive += record.omitted_sensitive();
            if record.label() != label || ids.last().is_some_and(|id| id.as_str() >= record.id()) {
                return Err(invalid());
            }
            let bytes = canonical(&record).map_err(|_| invalid())?;
            match self.output {
                Output::Single(w) => {
                    if !ids.is_empty() {
                        w.write_all(b",")?;
                    }
                    w.write_all(&bytes[..bytes.len() - 1])?;
                }
                Output::Directory(dir) => {
                    dir.file(&format!("{label}/{}.json", record.id()), &mut |w| {
                        w.write_all(&bytes)
                    })?;
                }
            }
            if self.attachments {
                self.manifest.files.extend(
                    record
                        .attachments()
                        .iter()
                        .map(|a| format!("{label}/{}-{}.bin", record.id(), a.id)),
                );
            }
            ids.push(record.id().to_owned());
            Ok(())
        })?;
        if let Output::Single(w) = self.output {
            w.write_all(b"]")?;
        }
        Ok(())
    }
}
struct Hex<'a>(&'a mut dyn Write);
impl Write for Hex<'_> {
    fn write(&mut self, input: &[u8]) -> io::Result<usize> {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut buf = [0; 8192];
        for chunk in input.chunks(buf.len() / 2) {
            for (dst, b) in buf.as_chunks_mut::<2>().0.iter_mut().zip(chunk) {
                dst[0] = DIGITS[(b >> 4) as usize];
                dst[1] = DIGITS[(b & 15) as usize];
            }
            self.0.write_all(&buf[..chunk.len() * 2])?;
        }
        Ok(input.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        self.0.flush()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    #[test]
    fn selected_module_skips_other_groups_before_the_callback() {
        let filters = Filters {
            module: Some("contacts".to_owned()),
            ..Default::default()
        };
        let mut single = Vec::new();
        JournalWriter::new(Output::Single(&mut single), false, &filters, None)
            .unwrap()
            .finish_with_modules(
                |_, _| panic!(),
                |writer| {
                    writer.disabled("tags")?;
                    writer.group("finance", |_| panic!("off-scope records were requested"))?;
                    writer.group("contacts", |_| Ok(()))
                },
            )
            .unwrap();
        let super::super::Export::Bundle(bundle) = super::super::Export::decode(&single).unwrap()
        else {
            panic!()
        };
        assert!(bundle.manifest.disabled_modules.is_empty());
        assert_eq!(bundle.groups.keys().collect::<Vec<_>>(), ["contacts"]);
    }

    #[test]
    fn streams_conflicting_module_vectors_and_financial_receipts() {
        let bytes =
            include_bytes!("../../../../test-vectors/export-json-v1/valid-module-bundle.json");
        let super::super::Export::Bundle(bundle) = super::super::Export::decode(bytes).unwrap()
        else {
            panic!()
        };
        let mut single = Vec::new();
        let filters = Filters::default();
        JournalWriter::new(Output::Single(&mut single), true, &filters, None)
            .unwrap()
            .finish_with_modules(
                |name, out| {
                    assert_eq!(bundle.files[name], "abcd");
                    out.write_all(&[0xab, 0xcd])
                },
                |writer| {
                    for (module, rows) in bundle.groups {
                        writer.group(&module, |emit| {
                            for row in rows {
                                emit(Some(row))?;
                            }
                            Ok(())
                        })?;
                    }
                    Ok(())
                },
            )
            .unwrap();
        assert_eq!(single, bytes);
    }

    #[test]
    fn both_streams_reproduce_the_independent_attachment_vector() {
        let bytes = include_bytes!("../../../../test-vectors/export-json-v1/valid-bundle.json");
        let super::super::Export::Bundle(bundle) = super::super::Export::decode(bytes).unwrap()
        else {
            panic!()
        };
        #[derive(Default)]
        struct Dir(BTreeMap<String, Vec<u8>>);
        impl Directory for Dir {
            fn module_directory(&mut self, _: &str) -> io::Result<()> {
                Ok(())
            }
            fn file(
                &mut self,
                name: &str,
                write: &mut dyn FnMut(&mut dyn Write) -> io::Result<()>,
            ) -> io::Result<()> {
                write(self.0.entry(name.to_owned()).or_default())
            }
        }
        let mut dir = Dir::default();
        let mut single = Vec::new();
        let filters = Filters::default();
        for output in [Output::Directory(&mut dir), Output::Single(&mut single)] {
            let mut writer = JournalWriter::new(output, true, &filters, None).unwrap();
            writer.manifest.omitted_encrypted_only = 1;
            for r in &bundle.entries {
                writer.record(r).unwrap();
            }
            writer
                .finish(|name, out| {
                    assert_eq!(name, bundle.manifest.files[0]);
                    out.write_all(&[0, 1])?;
                    out.write_all(&[127, 255])
                })
                .unwrap();
        }
        assert_eq!(single, bytes);
        assert_eq!(dir.0[&bundle.manifest.files[0]], [0, 1, 127, 255]);
        assert_eq!(dir.0["manifest.json"], canonical(&bundle.manifest).unwrap());
    }
}
