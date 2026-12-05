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
"""Linux process descriptors for Python builds with or without pidfd bindings."""
import os

try:
    from os import pidfd_open
    from signal import pidfd_send_signal
except ImportError:
    import ctypes

    # Some standalone Python builds omit these wrappers even on recent Linux.
    libc = ctypes.CDLL(None, use_errno=True)
    libc.pidfd_open.argtypes = (ctypes.c_int, ctypes.c_uint)
    libc.pidfd_send_signal.argtypes = (ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_uint)

    def checked_result(result, function, arguments):
        if result == -1:
            error = ctypes.get_errno()
            raise OSError(error, os.strerror(error))
        return result

    libc.pidfd_open.errcheck = checked_result
    libc.pidfd_send_signal.errcheck = checked_result

    def pidfd_open(pid):
        return libc.pidfd_open(pid, 0)

    def pidfd_send_signal(fd, sig):
        libc.pidfd_send_signal(fd, sig, None, 0)
