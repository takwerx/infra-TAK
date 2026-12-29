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
"""Uploaded files of CloudTAK users with capital letters in their name (ops #2569).

CloudTAK v14.16.0 stores every username in lowercase and merges profiles that differ only in capitals. Its database
migration does that by itself. The files a user uploaded are in the object store under `profile/<username>/`, and
the migration does not move them: such a user sees no files after the update. CloudTAK ships a script for it
(migrations/v14.16.0) that an operator must run by hand. infra-TAK does it.

SCRIPT runs inside CloudTAK's own api container, with its own S3 library and login. Differences from CloudTAK's script:
a file that already exists at the new place is never overwritten, and the old one is deleted only after the new one
is there with the same size. It is safe to run at any time and any number of times; a box with no such user gets one
list request.
"""
import json

SCRIPT = r'''
const base = process.env.INFRATAK_CT_API || '/home/etl/api';
const v = String(require(base + '/package.json').version).split('.').map(Number);
const say = (o) => process.stdout.write(JSON.stringify(o));
(async () => {
  if (!(v[0] > 14 || (v[0] === 14 && v[1] >= 16))) return say({ skip: 'version' });
  const S3 = require(base + '/node_modules/@aws-sdk/client-s3');
  const e = process.env, Bucket = e.ASSET_BUCKET;
  if (!Bucket || !e.AWS_S3_Endpoint || !e.AWS_S3_AccessKeyId || !e.AWS_S3_SecretAccessKey) return say({ skip: 'no store' });
  const s3 = new S3.S3Client({ endpoint: e.AWS_S3_Endpoint, region: e.AWS_REGION || 'us-east-1', forcePathStyle: true,
    requestChecksumCalculation: 'WHEN_REQUIRED', responseChecksumValidation: 'WHEN_REQUIRED',
    credentials: { accessKeyId: e.AWS_S3_AccessKeyId, secretAccessKey: e.AWS_S3_SecretAccessKey } });
  const list = async (Prefix, Delimiter) => {
    const out = [];
    let ContinuationToken;
    do {
      const r = await s3.send(new S3.ListObjectsV2Command({ Bucket, Prefix, Delimiter, ContinuationToken }));
      for (const x of (Delimiter ? r.CommonPrefixes : r.Contents) || []) out.push(Delimiter ? x.Prefix : x);
      ContinuationToken = r.IsTruncated ? r.NextContinuationToken : undefined;
    } while (ContinuationToken);
    return out;
  };
  const size = async (Key) => {
    try { return (await s3.send(new S3.HeadObjectCommand({ Bucket, Key }))).ContentLength; }
    catch (err) { if (err.name === 'NotFound' || (err.$metadata || {}).httpStatusCode === 404) return null; throw err; }
  };
  const res = { users: 0, moved: 0, kept: 0, failed: 0 };
  for (const prefix of await list('profile/', '/')) {
    const user = prefix.slice(8, -1), lower = user.trim().toLowerCase();
    if (!lower || user === lower) continue;
    res.users++;
    for (const o of await list(prefix)) {
      const to = 'profile/' + lower + '/' + o.Key.slice(prefix.length);
      try {
        if (o.Size > 5 * 1024 ** 3) { res.kept++; continue; }           // one copy request takes 5 GB at most
        const there = await size(to);
        if (there !== null && there !== o.Size) { res.kept++; continue; }
        if (there === null) {
          await s3.send(new S3.CopyObjectCommand({ Bucket, Key: to, CopySource: Bucket + '/' + o.Key.split('/').map(encodeURIComponent).join('/') }));
          if (await size(to) !== o.Size) { res.failed++; continue; }
        }
        await s3.send(new S3.DeleteObjectCommand({ Bucket, Key: o.Key }));
        res.moved++;
      } catch (err) { res.failed++; }
    }
  }
  say(res);
})().catch((err) => { say({ error: String(err && err.name || 'error').slice(0, 80) }); process.exitCode = 1; });
'''


def read_result(text):
    """The script's answer: (done, line for the log or ''). done = no need to ask again now.

    Only numbers and an error name reach the log: no usernames and no file names."""
    try:
        r = json.loads((text or '').strip())
        if not isinstance(r, dict):
            raise ValueError
    except ValueError:
        return False, ''
    if r.get('skip'):
        return True, ''
    if 'moved' not in r:
        return False, ''
    n = {k: int(r.get(k) or 0) for k in ('users', 'moved', 'kept', 'failed')}
    if not n['users']:
        return True, ''
    line = f"moved {n['moved']} uploaded file(s) of {n['users']} CloudTAK user(s) with capital letters in the name to the new place"
    if n['kept']:
        line += f"; {n['kept']} stay at the old place (a different file has the same name, or it is over 5 GB)"
    if n['failed']:
        line += f"; {n['failed']} failed, tried again later"
    return not n['failed'], line
