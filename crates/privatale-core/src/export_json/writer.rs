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
            || self.module.as_ref().is_some_and(|m| {
                m != JOURNAL && !crate::stream_v1::modules().any(|label| label == m)
            })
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
        if self.module.as_deref().is_some_and(|s| s != JOURNAL) {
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
    pub fn entry(
        &mut self,
        e: &Entry,
        revision: u64,
        state: impl FnMut(
            crate::references::Document,
        ) -> Result<crate::references::TargetState, super::Error>,
    ) -> io::Result<()> {
        if e.kind().map_err(|_| invalid())? != "entry"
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
        mut self,
        mut attachment: impl FnMut(&str, &mut dyn Write) -> io::Result<()>,
    ) -> io::Result<()> {
        self.manifest.files.sort();
        let bytes = canonical(&self.manifest).map_err(|_| invalid())?;
        match &mut self.output {
            Output::Directory(dir) => {
                for name in &self.manifest.files {
                    dir.file(name, &mut |w| attachment(name, w))?;
                }
                dir.file("manifest.json", &mut |w| w.write_all(&bytes))
            }
            Output::Single(w) => {
                w.write_all(b"],\"files\":{")?;
                for (i, name) in self.manifest.files.iter().enumerate() {
                    if i > 0 {
                        w.write_all(b",")?;
                    }
                    write!(w, "\"{name}\":\"")?;
                    attachment(name, &mut Hex(*w))?;
                    w.write_all(b"\"")?;
                }
                w.write_all(b"},\"kind\":\"bundle\",\"manifest\":")?;
                w.write_all(&bytes[..bytes.len() - 1])?;
                w.write_all(b",\"schemaVersion\":1}\n")
            }
        }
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
    fn both_streams_reproduce_the_independent_attachment_vector() {
        let bytes = include_bytes!("../../../../test-vectors/export-json-v1/valid-bundle.json");
        let super::super::Export::Bundle(bundle) = super::super::Export::decode(bytes).unwrap()
        else {
            panic!()
        };
        #[derive(Default)]
        struct Dir(BTreeMap<String, Vec<u8>>);
        impl Directory for Dir {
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
