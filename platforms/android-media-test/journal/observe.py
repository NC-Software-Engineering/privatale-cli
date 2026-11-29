# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 NC Software Engineering
#
# This file is part of privatale-cli.
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, version 3.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program. If not, see <https://www.gnu.org/licenses/>.
"""Print each request to a loopback-only Android journal acceptance endpoint."""
import argparse
from http.server import BaseHTTPRequestHandler, HTTPServer

CONTROLS = {f"/control/{phase}/{edge}" for phase in ("create", "reopen") for edge in ("before", "after")}


class Handler(BaseHTTPRequestHandler):
    def parse_request(self):
        parsed = super().parse_request()
        label = self.path if parsed and self.command == "GET" and self.path in CONTROLS else "unexpected"
        print(label, flush=True)
        return parsed

    def do_GET(self):
        self.send_response(204)
        self.end_headers()

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, default=0)
    with HTTPServer(("127.0.0.1", parser.parse_args().port), Handler) as server:
        print(server.server_port, flush=True)
        server.serve_forever()
