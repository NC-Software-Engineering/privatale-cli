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
//! Secret Service only: explicitly encrypted D-Bus, no file/portal/plain fallback.
use crate::{Result, Safe};
use std::collections::HashMap;
fn attributes(id: &[u8; 16]) -> HashMap<String, String> {
    HashMap::from([
        ("service".into(), "org.privatale.linux.prototype.v1".into()),
        ("username".into(), crate::hex(id)),
    ])
}
pub fn readiness() -> &'static str {
    let result = futures_lite::future::block_on(async {
        oo7::dbus::Service::encrypted()
            .await?
            .default_collection()
            .await?
            .is_locked()
            .await
    });
    match result {
        Ok(false) => "ok",
        Ok(true) => "locked",
        Err(_) => "E_SECRET_SERVICE",
    }
}
pub fn set(id: &[u8; 16], bytes: &[u8]) -> Result<()> {
    futures_lite::future::block_on(async {
        let service = oo7::dbus::Service::encrypted()
            .await
            .safe("E_SECRET_SERVICE")?;
        let collection = service
            .default_collection()
            .await
            .safe("E_SECRET_SERVICE")?;
        collection.unlock(None).await.safe("E_SECRET_SERVICE")?;
        collection
            .create_item(
                "Privatale local device",
                &attributes(id),
                oo7::Secret::blob(bytes),
                true,
                None,
            )
            .await
            .safe("E_SECRET_SERVICE")?;
        Ok(())
    })
}
pub fn get(id: &[u8; 16]) -> Result<oo7::Secret> {
    futures_lite::future::block_on(async {
        let service = oo7::dbus::Service::encrypted()
            .await
            .safe("E_SECRET_SERVICE")?;
        let collection = service
            .default_collection()
            .await
            .safe("E_SECRET_SERVICE")?;
        collection.unlock(None).await.safe("E_SECRET_SERVICE")?;
        let items = collection
            .search_items(&attributes(id))
            .await
            .safe("E_SECRET_SERVICE")?;
        if items.len() != 1 {
            return Err("E_SECRET_SERVICE");
        }
        items[0].unlock(None).await.safe("E_SECRET_SERVICE")?;
        items[0].secret().await.safe("E_SECRET_SERVICE")
    })
}

/// Remove a newly allocated credential whose staged profile never published.
pub(crate) fn remove(id: &[u8; 16]) -> Result<()> {
    futures_lite::future::block_on(async {
        let service = oo7::dbus::Service::encrypted()
            .await
            .safe("E_SECRET_SERVICE")?;
        let collection = service
            .default_collection()
            .await
            .safe("E_SECRET_SERVICE")?;
        let items = collection
            .search_items(&attributes(id))
            .await
            .safe("E_SECRET_SERVICE")?;
        match items.as_slice() {
            [] => Ok(()),
            [item] => {
                item.unlock(None).await.safe("E_SECRET_SERVICE")?;
                item.delete(None).await.safe("E_SECRET_SERVICE")
            }
            _ => Err("E_SECRET_SERVICE"),
        }
    })
}
