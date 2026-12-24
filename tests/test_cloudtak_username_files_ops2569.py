# SPDX-License-Identifier: AGPL-3.0-or-later
# infra-TAK — TAK Infrastructure Platform
# Copyright (C) 2026 Andreas Johansson (TAKWERX)
"""CloudTAK 14.16+ and the uploads of users with capital letters in their name (ops #2569).

The script itself runs against a real S3 API when CLOUDTAK_SRC (a CloudTAK checkout with `npm ci` done in api/), Node
and moto[server] are there; it is skipped without them."""
import importlib.util
import json
import os
import pathlib
import shutil
import subprocess
import sys

import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from modules import cloudtak_username_files as uf  # noqa: E402

APP = (pathlib.Path(__file__).resolve().parent.parent / 'app.py').read_text(encoding='utf-8')
API = pathlib.Path(os.environ.get('CLOUDTAK_SRC', '/nonexistent'), 'api')


@pytest.mark.parametrize('text,done,has', [
    ('{"skip":"version"}', True, None), ('{"users":0,"moved":0,"kept":0,"failed":0}', True, None),
    ('{"users":1,"moved":3,"kept":0,"failed":0}', True, 'moved 3'), ('{"users":1,"moved":3,"kept":1,"failed":0}', True, '1 stay'),
    ('{"users":1,"moved":3,"kept":0,"failed":2}', False, '2 failed'), ('{"error":"X"}', False, None), ('', False, None),
    ('Error: no such container', False, None), ('[1]', False, None)])
def test_result(text, done, has):
    got, line = uf.read_result(text)
    assert got is done and (has in line if has else line == '')


def test_both_watches_ask_until_it_is_done():
    assert APP.count('_files_done = _cloudtak_username_files_heal(') == 2 and APP.count('if not _files_done:') == 2


@pytest.fixture
def s3():
    if not (shutil.which('node') and (API / 'node_modules/@aws-sdk/client-s3').is_dir() and importlib.util.find_spec('moto')):
        pytest.skip('needs CLOUDTAK_SRC, Node and moto[server]')
    import boto3
    from moto.server import ThreadedMotoServer
    srv = ThreadedMotoServer(ip_address='127.0.0.1', port=0)
    srv.start()
    url = 'http://127.0.0.1:%d' % srv.get_host_and_port()[1]
    c = boto3.client('s3', endpoint_url=url, region_name='us-east-1', aws_access_key_id='a', aws_secret_access_key='b')
    import urllib.request
    urllib.request.urlopen(urllib.request.Request(url + '/moto-api/reset', method='POST')).read()      # the store is shared by the whole process
    c.create_bucket(Bucket='cloudtak')
    c.url = url
    yield c
    srv.stop()


def run(c, version='14.20.0', tmp=None):
    base = tmp / version
    if not base.is_dir():
        base.mkdir()
        (base / 'package.json').write_text(json.dumps({'version': version}))
        (base / 'node_modules').symlink_to(API / 'node_modules')
    env = {k: v for k, v in os.environ.items() if 'proxy' not in k.lower()}
    env.update(INFRATAK_CT_API=str(base), ASSET_BUCKET='cloudtak', AWS_S3_Endpoint=c.url, AWS_S3_AccessKeyId='a', AWS_S3_SecretAccessKey='b')
    r = subprocess.run(['node', '-e', uf.SCRIPT], capture_output=True, text=True, env=env, timeout=120)
    return json.loads(r.stdout)


def keys(c):
    return {o['Key']: c.get_object(Bucket='cloudtak', Key=o['Key'])['Body'].read() for p in c.get_paginator('list_objects_v2').paginate(Bucket='cloudtak') for o in p.get('Contents', [])}


def test_files_move_and_nothing_is_lost(s3, tmp_path):
    put = lambda k, b: s3.put_object(Bucket='cloudtak', Key=k, Body=b)
    put('profile/AJ.Johansson/a file+1 #é.zip', b'one')
    put('profile/AJ.Johansson/deep/two.kml', b'two')
    put('profile/Bob/same.txt', b'old')            # a different file with this name is already at the new place
    put('profile/bob/same.txt', b'newer')
    put('profile/Bob/copied.txt', b'x')            # a run that stopped between the copy and the delete
    put('profile/bob/copied.txt', b'x')
    put('profile/amy/z', b'z')
    put('import/AJ/keep', b'k')
    assert run(s3, tmp=tmp_path) == {'users': 2, 'moved': 3, 'kept': 1, 'failed': 0}
    want = {'profile/aj.johansson/a file+1 #é.zip': b'one', 'profile/aj.johansson/deep/two.kml': b'two', 'profile/Bob/same.txt': b'old',
            'profile/bob/same.txt': b'newer', 'profile/bob/copied.txt': b'x', 'profile/amy/z': b'z', 'import/AJ/keep': b'k'}
    assert keys(s3) == want
    assert run(s3, tmp=tmp_path) == {'users': 1, 'moved': 0, 'kept': 1, 'failed': 0} and keys(s3) == want


def test_more_files_than_one_list_answer(s3, tmp_path):
    for i in range(1100):
        s3.put_object(Bucket='cloudtak', Key=f'profile/Big/{i}', Body=b'%d' % i)
    assert run(s3, tmp=tmp_path)['moved'] == 1100
    assert keys(s3) == {f'profile/big/{i}': b'%d' % i for i in range(1100)}


def test_an_older_cloudtak_is_not_touched(s3, tmp_path):
    s3.put_object(Bucket='cloudtak', Key='profile/AJ/x', Body=b'1')
    assert run(s3, '14.10.0', tmp_path) == {'skip': 'version'} and list(keys(s3)) == ['profile/AJ/x']


def test_a_store_that_does_not_answer_is_tried_again(s3, tmp_path):
    s3.url = 'http://127.0.0.1:9'
    assert uf.read_result(json.dumps(run(s3, tmp=tmp_path))) == (False, '')
