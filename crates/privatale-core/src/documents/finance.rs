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
//! Projection of a single atomic posting and its immutable corrections.
type Result<T> = std::result::Result<T, &'static str>;
use crate::stream_v1::MODULE_FIELDS;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Unit {
    pub currency: String,
    pub scale: u8,
}

impl Unit {
    pub fn validate(&self) -> Result<()> {
        if self.scale > 18
            || self.currency.len() != 3
            || !self.currency.bytes().all(|b| b.is_ascii_uppercase())
        {
            return Err("E_MONEY");
        }
        Ok(())
    }

    pub fn minor(&self, amount: &str) -> Result<i128> {
        self.validate()?;
        let (whole, fraction) = match amount.split_once('.') {
            Some((_, "")) => return Err("E_MONEY"),
            Some(parts) => parts,
            None => (amount, ""),
        };
        if whole.is_empty()
            || fraction.len() > usize::from(self.scale)
            || !whole
                .bytes()
                .chain(fraction.bytes())
                .all(|c| c.is_ascii_digit())
        {
            return Err("E_MONEY");
        }
        let mut value = 0i128;
        for digit in whole
            .bytes()
            .chain(fraction.bytes())
            .chain(std::iter::repeat_n(
                b'0',
                usize::from(self.scale) - fraction.len(),
            ))
        {
            value = value
                .checked_mul(10)
                .and_then(|v| v.checked_add(i128::from(digit - b'0')))
                .ok_or("E_MONEY")?;
        }
        if value == 0 {
            return Err("E_MONEY");
        }
        Ok(value)
    }

    pub fn display(&self, value: i128) -> String {
        let n = value.unsigned_abs();
        let sign = if value < 0 { "-" } else { "" };
        if self.scale == 0 {
            return format!("{sign}{n}");
        }
        let divisor = 10u128.pow(u32::from(self.scale));
        format!(
            "{sign}{}.{:0width$}",
            n / divisor,
            n % divisor,
            width = usize::from(self.scale)
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum Header {
    Account {
        unit: Unit,
    },
    Posting {
        unit: Unit,
        debit: Option<String>,
        credit: Option<String>,
    },
}

impl Header {
    pub fn value_visible(
        &self,
        rules: &crate::stream_v1::ModuleFields,
        include_sensitive: bool,
    ) -> bool {
        match self {
            Self::Account { .. } => rules.account_name,
            Self::Posting { .. } => rules.amount,
        }
        .visible(include_sensitive)
    }

    pub fn unit(&self) -> &Unit {
        match self {
            Self::Account { unit } | Self::Posting { unit, .. } => unit,
        }
    }
    pub(crate) fn validate(&self) -> Result<()> {
        self.unit().validate()?;
        if let Self::Posting { debit, credit, .. } = self {
            if debit == credit {
                return Err("E_FINANCE");
            }
            for id in debit.iter().chain(credit) {
                crate::references::parse_id(id).map_err(|_| "E_ID")?;
            }
        }
        Ok(())
    }
    pub fn normalized(&self, value: &str) -> Result<String> {
        match self {
            Self::Account { .. }
                if !value.trim().is_empty()
                    && value.len() <= 256
                    && !value.chars().any(char::is_control) =>
            {
                Ok(value.into())
            }
            Self::Account { .. } => Err("E_FINANCE"),
            Self::Posting { unit, .. } => Ok(unit.display(unit.minor(value)?)),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Version<T = String> {
    pub parents: BTreeSet<String>,
    pub value: T,
}

pub struct Record {
    pub header: Header,
    pub versions: BTreeMap<String, Version>,
    pub heads: BTreeSet<String>,
    pub agreed: String,
}

// The common prefix of decision histories ends at the last uncontested value.
// Merging two independently made resolutions can itself require another choice.
fn meet<'a>(
    mut a: &'a str,
    mut b: &'a str,
    tree: &BTreeMap<&'a str, (usize, Option<&'a str>)>,
) -> Result<&'a str> {
    while a != b {
        let (da, pa) = tree.get(a).ok_or("E_FINANCE")?;
        let (db, pb) = tree.get(b).ok_or("E_FINANCE")?;
        if da >= db {
            a = pa.ok_or("E_FINANCE")?;
        }
        if db >= da {
            b = pb.ok_or("E_FINANCE")?;
        }
    }
    Ok(a)
}

pub(crate) fn history<T: PartialEq>(
    id: &str,
    versions: &BTreeMap<String, Version<T>>,
) -> Result<(BTreeSet<String>, String)> {
    if !versions.contains_key(id)
        || versions
            .iter()
            .any(|(key, v)| (key == id) != v.parents.is_empty())
    {
        return Err("E_FINANCE");
    }
    let mut pending = BTreeMap::new();
    let mut children: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (key, v) in versions {
        pending.insert(key.as_str(), v.parents.len());
        for parent in &v.parents {
            if !versions.contains_key(parent) {
                return Err("E_FINANCE");
            }
            children.entry(parent).or_default().push(key);
        }
        if v.parents.len() > 1 && !v.parents.iter().any(|p| versions[p].value == v.value) {
            return Err("E_FINANCE");
        }
    }
    let mut tree = BTreeMap::new();
    let mut ready = vec![id];
    let mut heads = BTreeSet::new();
    while let Some(key) = ready.pop() {
        let mut parents = versions[key].parents.iter().map(String::as_str);
        let common = parents
            .next()
            .map(|first| parents.try_fold(first, |a, b| meet(a, b, &tree)))
            .transpose()?;
        let depth = common.map_or(0, |p| tree[p].0 + 1);
        tree.insert(key, (depth, common));
        if let Some(next) = children.get(key) {
            for child in next {
                let left = pending.get_mut(child).ok_or("E_FINANCE")?;
                *left -= 1;
                if *left == 0 {
                    ready.push(child);
                }
            }
        } else {
            heads.insert(key.to_owned());
        }
    }
    if tree.len() != versions.len() {
        return Err("E_FINANCE");
    }
    let mut tips = heads.iter().map(String::as_str);
    let first = tips.next().ok_or("E_FINANCE")?;
    let agreed = tips.try_fold(first, |a, b| meet(a, b, &tree))?.to_owned();
    Ok((heads, agreed))
}

impl Record {
    pub fn read(id: &str, mut fields: BTreeMap<String, String>) -> Result<Self> {
        let header: Header = serde_json::from_str(&fields.remove("header").ok_or("E_FINANCE")?)
            .map_err(|_| "E_FINANCE")?;
        let versions = fields
            .into_iter()
            .map(|(key, data)| {
                let version = serde_json::from_str(&data).map_err(|_| "E_FINANCE")?;
                Ok((key, version))
            })
            .collect::<Result<_>>()?;
        Self::from_versions(id, header, versions)
    }

    pub(crate) fn from_versions(
        id: &str,
        header: Header,
        versions: BTreeMap<String, Version>,
    ) -> Result<Self> {
        header.validate()?;
        for (key, version) in &versions {
            crate::references::parse_id(key).map_err(|_| "E_ID")?;
            if header.normalized(&version.value)? != version.value {
                return Err("E_FINANCE");
            }
        }
        let (heads, agreed) = history(id, &versions)?;
        Ok(Self {
            header,
            versions,
            heads,
            agreed,
        })
    }

    pub fn view(&self, id: &str, date: &str, revision: u64) -> serde_json::Value {
        self.view_with_fields(id, date, revision, &MODULE_FIELDS, false)
    }

    pub fn view_with_fields(
        &self,
        id: &str,
        date: &str,
        revision: u64,
        rules: &crate::stream_v1::ModuleFields,
        show_sensitive: bool,
    ) -> serde_json::Value {
        use serde_json::json;
        let visible = self.header.value_visible(rules, show_sensitive);
        let mut view = self.project_values(visible);
        view["id"] = json!(id);
        view["date"] = json!(date);
        view["revision"] = json!(revision);
        view["header"] = json!(self.header);
        view["needsReview"] = json!(self.heads.len() > 1);
        view["agreedVersion"] = json!(self.agreed);
        view
    }

    pub fn list_summary(
        &self,
        rules: &crate::stream_v1::ModuleFields,
        show_sensitive: bool,
    ) -> serde_json::Value {
        use serde_json::json;
        let mut summary = if self.header.value_visible(rules, false) {
            json!({})
        } else {
            self.project_values(show_sensitive)
        };
        if !show_sensitive {
            summary.as_object_mut().expect("object").remove("heads");
        }
        summary["needsReview"] = json!(self.heads.len() > 1);
        summary
    }

    fn project_values(&self, visible: bool) -> serde_json::Value {
        use serde_json::json;
        let heads: Vec<_> = self
            .heads
            .iter()
            .map(|h| {
                if visible {
                    json!({"id":h,"value":self.versions[h].value})
                } else {
                    json!({"id":h})
                }
            })
            .collect();
        let mut view = json!({"heads":heads});
        if visible {
            view["value"] = json!(self.value());
        } else {
            view["hiddenSensitive"] =
                json!(heads.len() + usize::from(!self.heads.contains(&self.agreed)));
        }
        view
    }

    pub fn value(&self) -> &str {
        &self.versions[&self.agreed].value
    }

    pub fn correction(&self, base: &str, value: &str) -> Result<Version> {
        if self.heads.len() != 1 || !self.heads.contains(base) {
            return Err("E_CONFLICT");
        }
        Ok(Version {
            parents: self.heads.clone(),
            value: self.header.normalized(value)?,
        })
    }
    pub fn resolution(&self, reviewed: &BTreeSet<String>, choice: &str) -> Result<Version> {
        if self.heads.len() < 2 || &self.heads != reviewed || !reviewed.contains(choice) {
            return Err("E_CONFLICT");
        }
        Ok(Version {
            parents: reviewed.clone(),
            value: self.versions[choice].value.clone(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn unit() -> Unit {
        Unit {
            currency: "EUR".into(),
            scale: 2,
        }
    }
    #[test]
    fn decimal_amounts_have_no_rounding_or_binary_float_conversion() {
        let u = unit();
        assert_eq!(u.minor("9007199254740993.01"), Ok(900719925474099301));
        assert_eq!(u.display(-3), "-0.03");
        for invalid in [
            "0",
            "-1",
            "NaN",
            "1e2",
            "1.234",
            "1.",
            ".01",
            "1,10",
            "340282366920938463463374607431768211456",
        ] {
            assert!(u.minor(invalid).is_err());
        }
    }

    #[test]
    fn conflicting_corrections_and_resolutions_retain_last_agreed_value() {
        let id = |n| format!("{n:032x}");
        let root = id(1);
        let mut fields = BTreeMap::from([(
            "header".into(),
            serde_json::to_string(&Header::Posting {
                unit: unit(),
                debit: Some(id(91)),
                credit: Some(id(92)),
            })
            .unwrap(),
        )]);
        let save = |f: &mut BTreeMap<String, String>, key: String, v: Version| {
            f.insert(key, serde_json::to_string(&v).unwrap());
        };
        save(
            &mut fields,
            root.clone(),
            Version {
                parents: BTreeSet::new(),
                value: "10.00".into(),
            },
        );
        let initial = Record::read(&root, fields.clone()).unwrap();
        for (n, value) in [(3, "15"), (2, "12")] {
            save(
                &mut fields,
                id(n),
                initial.correction(&root, value).unwrap(),
            );
        }
        let fork = Record::read(&root, fields.clone()).unwrap();
        assert_eq!(fork.value(), "10.00");
        let view = fork.view(&root, "2026-12-02", 3);
        assert_eq!(view["needsReview"], true);
        assert_eq!(view["agreedVersion"], root);
        assert_eq!(view["value"], "10.00");
        assert_eq!(
            view["heads"],
            serde_json::json!([
                {"id": id(2), "value": "12.00"}, {"id": id(3), "value": "15.00"}
            ])
        );
        assert!(fork.resolution(&BTreeSet::from([id(2)]), &id(2)).is_err());
        for (n, choice) in [(4, 2), (5, 3)] {
            save(
                &mut fields,
                id(n),
                fork.resolution(&fork.heads, &id(choice)).unwrap(),
            );
        }
        let concurrent = Record::read(&root, fields.clone()).unwrap();
        assert_eq!(concurrent.value(), "10.00");
        save(
            &mut fields,
            id(6),
            concurrent.resolution(&concurrent.heads, &id(5)).unwrap(),
        );
        assert_eq!(Record::read(&root, fields).unwrap().value(), "15.00");
    }
}

#[cfg(test)]
mod sensitive_tests {
    use super::*;
    use crate::stream_v1::{FieldDescriptor, ModuleFields};

    #[test]
    fn sensitive_amount_hides_the_agreed_and_competing_values() {
        let rules = ModuleFields {
            amount: FieldDescriptor { sensitive: true },
            ..Default::default()
        };
        let id = format!("{:032x}", 1);
        let header = Header::Posting {
            unit: Unit {
                currency: "EUR".into(),
                scale: 2,
            },
            debit: None,
            credit: Some(format!("{:032x}", 99)),
        };
        let versions = [
            ("12.34", BTreeSet::new()),
            ("23.45", BTreeSet::from([id.clone()])),
            ("34.56", BTreeSet::from([id.clone()])),
        ]
        .into_iter()
        .enumerate()
        .map(|(i, (value, parents))| {
            (
                format!("{:032x}", i + 1),
                Version {
                    parents,
                    value: value.into(),
                },
            )
        })
        .collect();
        let record = Record::from_versions(&id, header, versions).unwrap();
        let hidden = record.view_with_fields(&id, "", 1, &rules, false);
        assert_eq!(hidden["hiddenSensitive"], 3);
        assert!(hidden.get("value").is_none());
        for head in hidden["heads"].as_array().unwrap() {
            assert!(head.get("value").is_none());
        }
        assert_eq!(
            record.view_with_fields(&id, "", 1, &rules, true),
            record.view(&id, "", 1)
        );
    }
}
