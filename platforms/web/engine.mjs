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
import {openStore} from './storage.mjs';
import {connect} from './core.mjs';
import {blockingPort} from './bridge.mjs';

const core=await connect(await openStore(),blockingPort(message=>postMessage(message)));
self.onmessage=async({data})=>postMessage({response:await core.request(data)});
postMessage({version:core.coreApiVersion});
