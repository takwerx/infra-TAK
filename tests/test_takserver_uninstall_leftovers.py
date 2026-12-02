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
"""TAK Server uninstall leaves nothing of the tak user running, and can drop an external DB.

Two leftovers, both measured on Ubuntu 24.04 / systemd 255 with TAK 5.8-RELEASE105:

  * TAK's init script starts its JVMs via `su tak`, so each lives in a login-session scope
    that logind marks `abandoned` once su returns. `loginctl terminate-user` skips those,
    and `systemctl stop takserver` never stops takserver-retention.sh, so retention JVMs
    survived the uninstall, `userdel tak` in the package's postrm refused, and the purge
    failed. Stopping the user's slice stops every scope in it.
  * Provision created the database as the admin, so the app user - the only credential
    Uninstall has - got "must be owner of database" and the database stayed behind. TAK's
    own takserver-setup-db.sh creates it `--owner=martiuser`.
"""

import pathlib
import re

REPO = pathlib.Path(__file__).resolve().parent.parent
APP = (REPO / 'app.py').read_text(encoding='utf-8')
BROKER_DIR = REPO / 'broker'


def _fn(name):
    m = re.search(r'^def %s\(.*?(?=^\S)' % re.escape(name), APP, re.S | re.M)
    assert m, f'{name} not found'
    return m.group(0)


UNINSTALL = _fn('takserver_uninstall')
PROVISION = _fn('takserver_external_db_provision')


def test_uninstall_stops_the_tak_users_slice():
    chain = UNINSTALL[UNINSTALL.index('_tak_slice_chain = '):UNINSTALL.index("_run_priv_chain(_tak_slice_chain")]
    assert "['loginctl', 'terminate-user', 'tak']" in chain
    kill = chain.index("['systemctl', 'kill', '--signal=SIGKILL', _tak_slice]")
    stop = chain.index("['systemctl', 'stop', _tak_slice]")
    assert kill < stop, 'SIGKILL first, so the stop does not wait out a JVM\'s 90 s timeout'
    assert "f'user-{_pwd_u.getpwnam(\"tak\").pw_uid}.slice'" in chain


def test_uninstall_slice_chain_ignores_the_kill_exit_code_and_survives_a_timeout():
    # The kill exits 1 on recent systemd even when every process is gone, so the chain
    # must run every step ('seq'), and a slow stop must not 500 the whole uninstall.
    call = re.search(r"_run_priv_chain\(_tak_slice_chain, '(\w+)', timeout=(\d+)\)", UNINSTALL)
    assert call and call.group(1) == 'seq'
    assert int(call.group(2)) > 90, 'longer than systemd\'s default 90 s stop timeout'
    after = UNINSTALL[call.end():call.end() + 200]
    assert 'except subprocess.TimeoutExpired' in after


def test_uninstall_slice_commands_pass_the_broker():
    import importlib.util
    spec = importlib.util.spec_from_file_location('broker_under_test', BROKER_DIR / 'takwerx_broker.py')
    broker = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(broker)
    for argv in (['loginctl', 'terminate-user', 'tak'],
                 ['loginctl', 'disable-linger', 'tak'],
                 ['systemctl', 'kill', '--signal=SIGKILL', 'user-999.slice'],
                 ['systemctl', 'stop', 'user-999.slice']):
        broker.check_exec(argv)


def test_provision_makes_the_app_user_the_database_owner():
    alter = PROVISION.index("ALTER DATABASE {db_name} OWNER TO {app_user};")
    assert PROVISION.index('# Step 2: Create app user') < alter < PROVISION.index('# Step 3: Grant database privileges'), \
        'after the app user exists, for new and existing databases alike'
    # Non-fatal: TAK runs either way, so a refusal must not abort provisioning.
    block = PROVISION[alter:PROVISION.index('# Step 3: Grant database privileges')]
    assert 'return jsonify' not in block
