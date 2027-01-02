#!/usr/bin/env python3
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
"""infra-TAK — Help "Ask" box library and matcher (v10.6.0, S1 + S3 + S4, ops #2557).

No-hallucination contract: every word an answer shows comes from a reviewed article file in
help/articles/ or from a check result. Nothing here writes text. "No match" is a normal answer.

* load_articles(): reads help/articles/*.md once. A malformed file is skipped and reported,
  never fatal.
* match(): pure-Python BM25 over title, phrasings and keywords, plus a small synonym table.
  Below min_score the answer is "no match".
* render_markdown(): escapes EVERYTHING first, then adds a few tags. Article text never reaches
  the page as raw HTML.
* log_event(): question HASH, matched id, score, helped yes/no. No question text, no user name.

Imports nothing from app.py.
"""

import hashlib
import html
import json
import math
import os
import re
import time

ARTICLE_ID_RE = re.compile(r'^[a-z0-9-]{1,64}$')
QUESTION_MAX = 500
AUDIENCES = ('admin', 'user', 'both')
REQUIRED_SECTIONS = ('What you see', 'Why', 'Fix', 'Still broken?')

# Fleet constants (never a per-box setting). The score is BM25 over a handful of short
# fields, so it is small; the number was set from the starter questions in
# tests/test_help_ask_ops2557.py. S6's eval set (60+ questions) replaces it before un-hide.
HELP_MATCH_MIN_SCORE = 3.0
HELP_MATCH_TOP_N = 3
# An article needs at least this many different words from the question, not one strong word
# alone. One shared word (update, cloudtak, fail2ban) matched 15 of 33 questions that have no
# article; with 2 it is 9 (ops #2557, eval set of 65 questions).
HELP_MATCH_MIN_WORDS = 2
# Product words that nearly every question holds. They can add to the score but never count
# as one of the shared words above.
_GENERIC = frozenset(('tak', 'infra', 'server'))

_STOP = frozenset('a an the i my me we our is are was were am be do does did how what why when where can cant '
                  'cannot could to of in on at for it its this that and or but with from get got not no '
                  'please help use using have has had will would should there they them you your'.split())

# Words people use for the same thing. Left side is rewritten to the right side at match time.
SYNONYMS = {
    'panel': 'section', 'menu': 'section', 'tab': 'section', 'page': 'section',
    'settings': 'section', 'missing': 'cant', 'gone': 'cant', 'hidden': 'cant',
    'login': 'signin', 'log': 'signin', 'logon': 'signin', 'authenticate': 'signin',
    'password': 'password', 'passwd': 'password', 'pw': 'password', 'passphrase': 'password',
    'locked': 'banned', 'blocked': 'banned', 'block': 'banned', 'ban': 'banned', 'fail2ban': 'banned',
    'certificate': 'cert', 'certs': 'cert', 'certificates': 'cert', 'expired': 'expire', 'expiry': 'expire',
    'expires': 'expire', 'expiring': 'expire', 'ssl': 'cert', 'tls': 'cert',
    'disk': 'disk', 'storage': 'disk', 'space': 'disk', 'full': 'disk',
    'down': 'down', 'stopped': 'down', 'crashed': 'down', 'offline': 'down', 'dead': 'down',
    'update': 'update', 'upgrade': 'update', 'outdated': 'update', 'old': 'update',
}


def _stem(w):
    for suf in ('ing', 'ed', 'es', 's'):
        if len(w) > len(suf) + 3 and w.endswith(suf):
            return w[:-len(suf)]
    return w


def tokens(text):
    out = []
    for w in re.findall(r"[a-z0-9]+", (text or '').lower()):
        if w in _STOP or len(w) < 2:
            continue
        w = SYNONYMS.get(w, w)
        out.append(_stem(w))
    return out


# ── S1: the library ───────────────────────────────────────────────────────────

def _parse_front_matter(text):
    """({key: str | [str]}, body). Small subset: `key: value`, `key: [a, b]`, `key:` + `- item` lines."""
    if not text.startswith('---\n'):
        raise ValueError('no front matter')
    end = text.find('\n---\n', 4)
    if end < 0:
        raise ValueError('front matter is not closed')
    meta, key = {}, None
    for ln in text[4:end].splitlines():
        if not ln.strip() or ln.lstrip().startswith('#'):
            continue
        if ln.startswith(('  - ', '- ')) and key is not None:
            if not isinstance(meta.get(key), list):
                meta[key] = []
            meta[key].append(ln.split('- ', 1)[1].strip().strip('"\''))
            continue
        k, sep, v = ln.partition(':')
        if not sep or not re.match(r'^[a-z_]+$', k.strip()):
            raise ValueError('bad front matter line')
        key, v = k.strip(), v.strip()
        if v.startswith('[') and v.endswith(']'):
            meta[key] = [x.strip().strip('"\'') for x in v[1:-1].split(',') if x.strip()]
        elif v == '':
            meta[key] = []
        else:
            meta[key] = v.strip('"\'')
    return meta, text[end + 5:]


def _sections(body):
    """{heading: text} for `## heading` blocks."""
    out, cur = {}, None
    for ln in body.splitlines():
        m = re.match(r'^##\s+(.+?)\s*$', ln)
        if m:
            cur = m.group(1)
            out[cur] = []
        elif cur is not None:
            out[cur].append(ln)
    return {k: '\n'.join(v).strip() for k, v in out.items()}


def parse_article(text, filename=''):
    """One article dict, or raises ValueError saying why the file is rejected."""
    meta, body = _parse_front_matter(text)
    aid = meta.get('id', '')
    if not isinstance(aid, str) or not ARTICLE_ID_RE.match(aid):
        raise ValueError('bad id')
    if filename and os.path.splitext(os.path.basename(filename))[0] != aid:
        raise ValueError('file name must match id')
    title = meta.get('title')
    if not isinstance(title, str) or not title.strip():
        raise ValueError('no title')
    if meta.get('audience') not in AUDIENCES:
        raise ValueError('bad audience')
    for k in ('modules', 'keywords', 'phrasings', 'checks'):
        if not isinstance(meta.get(k, []), list):
            raise ValueError(f'{k} must be a list')
    phr = meta.get('phrasings', [])
    if not 5 <= len(phr) <= 10:
        raise ValueError('phrasings must be 5 to 10')
    if not meta.get('source'):
        raise ValueError('no source')
    sec = _sections(body)
    missing = [h for h in REQUIRED_SECTIONS if not sec.get(h)]
    if missing:
        raise ValueError('missing section: ' + ', '.join(missing))
    return {'id': aid, 'title': title.strip(), 'audience': meta['audience'],
            'reviewed': str(meta.get('reviewed', 'false')).lower() == 'true',
            'modules': meta.get('modules', []), 'keywords': meta.get('keywords', []),
            'phrasings': phr, 'checks': meta.get('checks', []), 'source': meta['source'],
            'body': body.strip()}


def load_articles(directory, log=None):
    """(articles by id, [(file, why skipped)]). Never raises."""
    arts, skipped = {}, []
    try:
        names = sorted(n for n in os.listdir(directory) if n.endswith('.md'))
    except OSError:
        return arts, [(directory, 'folder not readable')]
    for n in names:
        try:
            with open(os.path.join(directory, n), encoding='utf-8') as f:
                a = parse_article(f.read(), n)
            if a['id'] in arts:
                raise ValueError('duplicate id')
            arts[a['id']] = a
        except Exception as e:
            skipped.append((n, str(e)))
            if log:
                log(f'help article skipped: {n}: {e}')
    return arts, skipped


# ── S3: the matcher ───────────────────────────────────────────────────────────

class Index:
    def __init__(self, articles):
        self.articles = articles
        self.docs = {}
        for aid, a in articles.items():
            toks = tokens(a['title']) * 2
            for p in a['phrasings']:
                toks += tokens(p)
            for k in a['keywords']:
                toks += tokens(k)
            self.docs[aid] = toks
        n = max(len(self.docs), 1)
        self.avg = (sum(len(d) for d in self.docs.values()) / n) or 1.0
        df = {}
        for d in self.docs.values():
            for t in set(d):
                df[t] = df.get(t, 0) + 1
        self.idf = {t: math.log(1 + (n - c + 0.5) / (c + 0.5)) for t, c in df.items()}

    def score(self, q_tokens, aid, k1=1.5, b=0.75):
        d = self.docs[aid]
        if not d:
            return 0.0
        tf = {}
        for t in d:
            tf[t] = tf.get(t, 0) + 1
        s = 0.0
        for t in set(q_tokens):
            f = tf.get(t)
            if f:
                s += self.idf.get(t, 0.0) * f * (k1 + 1) / (f + k1 * (1 - b + b * len(d) / self.avg))
        return s

    def shared_words(self, text, aid):
        """How many different words the person typed that the article also holds. "disk" and
        "full" are two words even though both fold to one token. Product words do not count."""
        d = set(self.docs[aid])
        seen = set()
        for w in re.findall(r"[a-z0-9]+", (text or '').lower()):
            if w in _STOP or len(w) < 2 or w in _GENERIC:
                continue
            if _stem(SYNONYMS.get(w, w)) in d:
                seen.add(w)
        return len(seen)


def match(index, question, installed_modules, min_score=HELP_MATCH_MIN_SCORE, top_n=HELP_MATCH_TOP_N,
          min_words=HELP_MATCH_MIN_WORDS):
    """{'none': bool, 'matches': [{'id','title','score'}]}. Articles for a module that is not
    installed on this box, and articles for a non-admin audience, never appear."""
    question = (question or '')[:QUESTION_MAX]
    q = tokens(question)
    scored = []
    for aid, a in index.articles.items():
        if a['audience'] == 'user':
            continue
        if any(m not in installed_modules for m in a['modules']):
            continue
        s = index.score(q, aid) if q else 0.0
        if s >= min_score and index.shared_words(question, aid) >= min_words:
            scored.append((s, aid))
    scored.sort(key=lambda x: (-x[0], x[1]))
    top = [{'id': aid, 'title': index.articles[aid]['title'], 'score': round(s, 2)}
           for s, aid in scored[:top_n]]
    return {'none': not top, 'matches': top}


# ── S4: rendering ─────────────────────────────────────────────────────────────

def _inline(escaped):
    escaped = re.sub(r'`([^`]+)`', r'<code>\1</code>', escaped)
    return re.sub(r'\*\*([^*]+)\*\*', r'<strong>\1</strong>', escaped)


def render_markdown(md):
    """Article body to HTML. Escape first, then add only: h3, p, ul, ol, strong, code.
    There is no link, image or raw-HTML syntax, so article text cannot inject markup."""
    out, buf, kind = [], [], None

    def flush():
        nonlocal buf, kind
        if buf and kind in ('ul', 'ol'):
            out.append(f'<{kind}>' + ''.join(f'<li>{_inline(x)}</li>' for x in buf) + f'</{kind}>')
        elif buf:
            out.append('<p>' + _inline(' '.join(buf)) + '</p>')
        buf, kind = [], None

    for raw in (md or '').splitlines():
        ln = html.escape(raw.rstrip(), quote=True)
        m_h = re.match(r'^##\s+(.+)$', ln)
        m_ul = re.match(r'^\s*[-*]\s+(.+)$', ln)
        m_ol = re.match(r'^\s*\d+[.)]\s+(.+)$', ln)
        if not ln.strip():
            flush()
        elif m_h:
            flush()
            out.append('<h3>' + _inline(m_h.group(1)) + '</h3>')
        elif m_ul or m_ol:
            want = 'ul' if m_ul else 'ol'
            if kind != want:
                flush()
                kind = want
            buf.append((m_ul or m_ol).group(1))
        else:
            if kind in ('ul', 'ol'):
                flush()
            kind = kind or 'p'
            buf.append(ln.strip())
    flush()
    return '\n'.join(out)


# ── the local log ─────────────────────────────────────────────────────────────

_LOG_MAX_BYTES = 256 * 1024


def question_hash(question):
    return hashlib.sha256((question or '').strip().lower().encode('utf-8', 'replace')).hexdigest()[:16]


def log_event(path, question, matched_id, score, helped=None):
    """One JSON line: when, question hash, matched id, score, helped. NO question text,
    NO user name. Best effort: a failure to log never fails a request."""
    try:
        try:
            if os.path.getsize(path) > _LOG_MAX_BYTES:
                os.replace(path, path + '.1')
        except OSError:
            pass
        rec = {'t': int(time.time()), 'q': question_hash(question), 'id': matched_id or None,
               'score': round(float(score or 0), 2), 'helped': helped}
        with open(path, 'a', encoding='utf-8') as f:
            f.write(json.dumps(rec, separators=(',', ':')) + '\n')
    except Exception:
        pass


def ticket_what(base_what, question, article_ids):
    """The `what=` text for the existing Report-an-issue link: the box-independent skeleton,
    the question and article ids. Never diagnostics, hostnames or addresses."""
    q = re.sub(r'\s+', ' ', (question or '')).strip()[:QUESTION_MAX]
    ids = ', '.join(i for i in (article_ids or []) if ARTICLE_ID_RE.match(i or ''))
    return (f"{base_what.rstrip()}\n\nI asked Help: {q}\nArticles shown: {ids or 'none (no match)'}\n")
