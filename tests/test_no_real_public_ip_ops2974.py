"""This repository is public, so no file may hold the address of a real host (ops #2974).

In tests, comments and placeholders use a documentation address (192.0.2.x, 198.51.100.x,
203.0.113.x). Those do not count as public in Python's ipaddress module. When the code under test
needs a public address, use a public resolver such as 9.9.9.9.

A failure names the file and line only: CI logs are public.
"""
import ipaddress
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

IPV4 = re.compile(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?!\w|\.\d)')
DASHED_HOST = re.compile(r'(?<![\d-])(?:\d{1,3}-){3}\d{1,3}(?=\.(?:sslip|nip)\.io)')

# Four-part version numbers: TAK Server, ATAK and kernel (5.7.0.14), Java (17.0.21.1).
VERSION = re.compile(r'[1-7]\.\d{1,2}\.0\.\d{1,3}|(?:11|17|21|25)\.0\.\d{1,2}\.\d{1,2}')

# Add a value here only when it is not a host of ours, of a customer or of a reporter.
PUBLIC_SERVICES = {
    '1.1.1.1', '8.8.8.8', '8.8.4.4',    # public DNS resolvers
    '93.184.216.34', '93.184.216.35',   # example.com
    '1.179.118.1',                      # smtp-relay.brevo.com
    '142.250.1.109',                    # smtp.gmail.com
    '104.21.40.220', '172.67.157.37',   # cti.wazuh.com (Cloudflare)
    '168.63.129.16',                    # Azure WireServer
}
TEST_STAND_INS = ipaddress.ip_network('9.9.9.0/24')    # Quad9 resolver range
NOT_ADDRESSES = {
    '1.2.3.4', '5.6.7.8', '3.1.2.3', '20.1.2.3',    # made-up examples
    '98.97.3.9', '98.97.4.1', '98.97.42.7',         # made-up hosts in Starlink's published range
    '4.1.18.22', '151.0.0.0',                       # version numbers
}


def _is_network_notation(address, rest):
    """True for a range such as 8.8.8.0/24. A single host (/32) or a host with a prefix is not."""
    prefix = re.match(r'/(\d{1,2})(?!\d)', rest)
    if not prefix or int(prefix.group(1)) > 24:
        return False
    try:
        ipaddress.ip_network(f'{address}/{prefix.group(1)}')
    except ValueError:
        return False
    return True


def _real_public_addresses(line):
    line = DASHED_HOST.sub(lambda name: name.group().replace('-', '.'), line)
    for match in IPV4.finditer(line):
        value = match.group()
        try:
            address = ipaddress.ip_address(value)
        except ValueError:
            continue
        if not address.is_global or address.is_multicast or address in TEST_STAND_INS:
            continue
        if value in PUBLIC_SERVICES or value in NOT_ADDRESSES or VERSION.fullmatch(value):
            continue
        if _is_network_notation(value, line[match.end():]):
            continue
        yield value


def test_no_tracked_file_holds_a_real_public_address():
    tracked = subprocess.run(['git', '-C', str(ROOT), 'ls-files', '-z'],
                             capture_output=True, check=True).stdout.decode().split('\0')
    places = []
    for name in filter(None, tracked):
        try:
            text = (ROOT / name).read_text(encoding='utf-8')
        except (UnicodeDecodeError, OSError):
            continue
        places += [f'{name}:{number}' for number, line in enumerate(text.split('\n'), 1)
                   if any(_real_public_addresses(line))]
    assert not places, ('A real public address is in this public repository. Replace it with a documentation '
                        'address (203.0.113.x). Places: ' + ', '.join(places))


def test_the_check_finds_a_public_address_and_passes_the_others():
    # Built from numbers, so that this file holds no address the check would flag.
    host = '.'.join(map(str, (45, 80, 120, 7)))
    for line in (f"'server_ip': '{host}'", f'https://{host}:5001', f'ALLOW {host}.', f'{host}/32', f'{host}/24',
                 f"https://{host.replace('.', '-')}.sslip.io"):
        assert list(_real_public_addresses(line)) == [host], line.replace(host, '<host>')
    for line in ('203.0.113.9', '10.0.0.5', '172.31.99.4', '100.64.0.7', '9.9.9.77', '8.8.8.0/24',
                 'ATAK 5.6.0.23', 'openjdk 17.0.21.1', '256.1.1.1', 'v1.2.3.4'):
        assert list(_real_public_addresses(line)) == [], line
