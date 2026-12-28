# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
#
# This program is free software: you can redistribute it and/or modify
# it under the terms of the GNU Affero General Public License as published
# by the Free Software Foundation, either version 3 of the License, or
# (at your option) any later version.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU Affero General Public License for more details.
#
# You should have received a copy of the GNU Affero General Public License
# along with this program.  If not, see <https://www.gnu.org/licenses/>.
"""Synthetic FMV for the TAK Simulator (ops #2463).

A simulated drone's video: real public-domain imagery and elevation (USGS NAIP + 3DEP) rendered
from the drone's pose, with MISB ST 0601 KLV position data in the same MPEG-TS file. Every frame
carries a burned-in SIMULATED mark and every KLV packet says SIMULATED (tag 10) and SIM- (tag 3).
Standard library only; nothing here imports app.py.
"""
