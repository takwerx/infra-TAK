/* log-tools.js — shared toolbar for all log viewers (deploy + container)
 *
 * Usage: include this script before the module script, then call
 *   initLogToolbar('my-log-element-id')
 * for each log element on the page.
 *
 * Features added automatically (zero changes to existing poll functions):
 *   1. "Errors only" checkbox — filters log to show only error/warning lines
 *   2. "Auto-scroll" checkbox — toggles auto-scroll (default: on)
 *   3. "Copy" button — copies visible log text to clipboard
 */
(function () {
  'use strict';

  var _tcDesc = Object.getOwnPropertyDescriptor(Node.prototype, 'textContent');
  var _stDesc = Object.getOwnPropertyDescriptor(Element.prototype, 'scrollTop');
  var _registry = {};

  /* ── Error detection ─────────────────────────────────────────────── */
  var _errRe = /[\u2717\u2718\u00d7]|FATAL|ERROR|[Ee]rror[:\s]|[Ff]ail(?:ed|ure)?[:\s.\b]|\u26a0|WARN|panic|refused|timed?\s*out|denied|reject|Traceback|Exception/;
  function _isErr(t) { return t ? _errRe.test(t) : false; }

  /* ── Main API ────────────────────────────────────────────────────── */
  window.initLogToolbar = function (id) {
    var el = document.getElementById(id);
    if (!el || _registry[id]) return _registry[id] || null;

    var handle = {
      _as: true,   // auto-scroll
      _eo: false,  // errors-only
      _ft: (_tcDesc ? _tcDesc.get.call(el) : el.textContent) || ''
    };
    _registry[id] = handle;

    var cs = window.getComputedStyle(el);
    var r = parseInt(cs.borderTopLeftRadius) || 8;

    /* ── Build toolbar ─────────────────────────────────────────────── */
    var tb = document.createElement('div');
    tb.className = 'log-toolbar';
    tb.style.cssText =
      'display:flex;align-items:center;gap:12px;padding:5px 12px;' +
      'font-size:12px;color:var(--text-dim,#64748b);flex-wrap:wrap;' +
      'border:1px solid var(--border,#1e293b);' +
      'border-bottom:1px solid rgba(255,255,255,0.06);' +
      'border-radius:' + r + 'px ' + r + 'px 0 0;' +
      'background:' + (cs.backgroundColor || '#0c0f1a');

    function _mkLabel(text, checked) {
      var lbl = document.createElement('label');
      lbl.style.cssText =
        'display:flex;align-items:center;gap:4px;cursor:pointer;' +
        'user-select:none;font-family:DM Sans,sans-serif;font-size:12px';
      var cb = document.createElement('input');
      cb.type = 'checkbox';
      cb.checked = !!checked;
      cb.style.cssText = 'accent-color:var(--cyan,#06b6d4);margin:0';
      lbl.appendChild(cb);
      lbl.appendChild(document.createTextNode(' ' + text));
      return { lbl: lbl, cb: cb };
    }

    var errCtl = _mkLabel('Errors only', false);
    tb.appendChild(errCtl.lbl);

    var scrCtl = _mkLabel('Auto-scroll', true);
    tb.appendChild(scrCtl.lbl);

    var sp = document.createElement('div');
    sp.style.flex = '1';
    tb.appendChild(sp);

    var cpBtn = document.createElement('button');
    cpBtn.style.cssText =
      'background:none;border:1px solid var(--border,#1e293b);' +
      'color:var(--text-dim,#64748b);padding:2px 10px;border-radius:4px;' +
      'cursor:pointer;font-size:11px;font-family:DM Sans,sans-serif;transition:all .15s';
    cpBtn.textContent = '\u2398 Copy';
    cpBtn.onmouseenter = function () {
      cpBtn.style.color = 'var(--text-secondary,#94a3b8)';
      cpBtn.style.borderColor = 'var(--text-dim,#64748b)';
    };
    cpBtn.onmouseleave = function () {
      if (!cpBtn._ok) {
        cpBtn.style.color = 'var(--text-dim,#64748b)';
        cpBtn.style.borderColor = 'var(--border,#1e293b)';
      }
    };
    tb.appendChild(cpBtn);

    /* insert toolbar before the log element */
    el.parentNode.insertBefore(tb, el);
    el.style.borderTopLeftRadius = '0';
    el.style.borderTopRightRadius = '0';
    el.style.borderTop = 'none';

    /* sync visibility when log element starts hidden */
    if (cs.display === 'none') {
      tb.style.display = 'none';
      var _vo = new MutationObserver(function () {
        tb.style.display =
          window.getComputedStyle(el).display === 'none' ? 'none' : 'flex';
      });
      _vo.observe(el, { attributes: true, attributeFilter: ['style', 'class'] });
    }

    /* ── scrollTop override ────────────────────────────────────────── */
    if (_stDesc && _stDesc.set && _stDesc.get) {
      Object.defineProperty(el, 'scrollTop', {
        set: function (v) { if (handle._as) _stDesc.set.call(this, v); },
        get: function () { return _stDesc.get.call(this); },
        configurable: true
      });
    }

    scrCtl.cb.onchange = function () {
      handle._as = scrCtl.cb.checked;
      if (handle._as && _stDesc) _stDesc.set.call(el, el.scrollHeight);
    };

    /* ── textContent override (for textContent-based logs) ─────────── */
    if (_tcDesc && _tcDesc.set && _tcDesc.get) {
      Object.defineProperty(el, 'textContent', {
        set: function (v) {
          handle._ft = v;
          if (handle._eo) {
            var f = v.split('\n').filter(_isErr);
            _tcDesc.set.call(this, f.length ? f.join('\n') : '');
          } else {
            _tcDesc.set.call(this, v);
          }
        },
        get: function () {
          return handle._eo ? (handle._ft || '') : _tcDesc.get.call(this);
        },
        configurable: true
      });
    }

    /* ── MutationObserver (for div-based logs) ─────────────────────── */
    var _mo = new MutationObserver(function (muts) {
      for (var i = 0; i < muts.length; i++) {
        var added = muts[i].addedNodes;
        for (var j = 0; j < added.length; j++) {
          var n = added[j];
          if (n.nodeType !== 1 || n.hasAttribute('data-log-line')) continue;
          var tag = n.tagName;
          if (tag === 'BUTTON' || tag === 'A' || tag === 'INPUT' ||
              tag === 'SELECT' || tag === 'FORM') continue;
          if (n.children.length > 0) continue;
          if (!n.textContent || !n.textContent.trim()) continue;
          n.setAttribute('data-log-line', '1');
          if (_isErr(n.textContent)) n.setAttribute('data-log-error', '1');
          if (handle._eo && !n.hasAttribute('data-log-error')) {
            n.style.display = 'none';
          }
        }
      }
    });
    _mo.observe(el, { childList: true });

    /* tag existing child elements */
    for (var i = 0; i < el.children.length; i++) {
      var ch = el.children[i];
      if (ch.children.length === 0 && ch.textContent && ch.textContent.trim() &&
          !ch.hasAttribute('data-log-line')) {
        var ctag = ch.tagName;
        if (ctag === 'BUTTON' || ctag === 'A' || ctag === 'INPUT') continue;
        ch.setAttribute('data-log-line', '1');
        if (_isErr(ch.textContent)) ch.setAttribute('data-log-error', '1');
      }
    }

    /* ── Errors-only toggle ────────────────────────────────────────── */
    errCtl.cb.onchange = function () {
      handle._eo = errCtl.cb.checked;

      var taggedLines = el.querySelectorAll('[data-log-line]');

      if (taggedLines.length > 0) {
        /* div-based log: toggle visibility on tagged divs */
        for (var m = 0; m < taggedLines.length; m++) {
          taggedLines[m].style.display =
            (handle._eo && !taggedLines[m].hasAttribute('data-log-error')) ? 'none' : '';
        }
      } else if (_tcDesc) {
        /* textContent-based log: rewrite from stored full text */
        if (handle._eo) {
          var f = (handle._ft || '').split('\n').filter(_isErr);
          _tcDesc.set.call(el, f.length ? f.join('\n') : '');
        } else {
          _tcDesc.set.call(el, handle._ft || '');
        }
      }
    };

    /* ── Copy button ───────────────────────────────────────────────── */
    function _cpDone() {
      cpBtn.textContent = '\u2713 Copied';
      cpBtn.style.color = 'var(--green,#10b981)';
      cpBtn.style.borderColor = 'var(--green,#10b981)';
      cpBtn._ok = true;
      setTimeout(function () {
        cpBtn.textContent = '\u2398 Copy';
        cpBtn.style.color = 'var(--text-dim,#64748b)';
        cpBtn.style.borderColor = 'var(--border,#1e293b)';
        cpBtn._ok = false;
      }, 2000);
    }

    cpBtn.onclick = function () {
      var text;
      var tagged = el.querySelectorAll('[data-log-line]');
      if (tagged.length > 0) {
        var parts = [];
        for (var p = 0; p < tagged.length; p++) {
          if (tagged[p].style.display !== 'none') parts.push(tagged[p].textContent);
        }
        text = parts.join('\n');
      } else {
        text = (_tcDesc ? _tcDesc.get.call(el) : el.textContent) || '';
      }

      if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(text).then(_cpDone).catch(function () {
          _cpFallback(text);
        });
      } else {
        _cpFallback(text);
      }
    };

    function _cpFallback(t) {
      var ta = document.createElement('textarea');
      ta.value = t;
      ta.style.cssText = 'position:fixed;left:-9999px';
      document.body.appendChild(ta);
      ta.select();
      try { document.execCommand('copy'); _cpDone(); } catch (e) { /* silent */ }
      document.body.removeChild(ta);
    }

    return handle;
  };
})();

/* ops #1679 — "Last log line: <your time> (13 h ago)" over a container log pane.
 * A quiet, healthy container leaves its last errors at the bottom of the pane for ever;
 * this line says how old the newest line is, so an old error does not read as a live one.
 *   showLastLogLine('container-log-meta', d.last_line_at)   // d from /api/*logs
 * `iso` is the UTC time the server found in the newest log line (2026-12-02T02:34:50Z). */
(function () {
  'use strict';
  function _ago(ms) {
    var s = Math.max(0, Math.round(ms / 1000));
    if (s < 90) return s + ' s ago';
    var m = Math.round(s / 60);
    if (m < 90) return m + ' min ago';
    var h = Math.round(m / 60);
    if (h < 48) return h + ' h ago';
    return Math.round(h / 24) + ' days ago';
  }
  window.showLastLogLine = function (metaId, iso) {
    var el = document.getElementById(metaId);
    if (!el) return;
    var t = iso ? Date.parse(iso) : NaN;
    if (isNaN(t)) { el.textContent = ''; return; }
    el.textContent = 'Last log line: ' + new Date(t).toLocaleString() + ' (' + _ago(Date.now() - t) +
      '). Line times are UTC.';
  };
})();

/* ops #1679 part 2 — a status row above a log pane: what is true NOW.
 *   watchStatusRow('portal-status-row', '/api/takportal/reach')
 * The server answers {state: ok|fail|unknown|none, text}. Green = works, red = the check ran and
 * failed just now, gray = the check could not run, none = no row. The row asks on open, every
 * 30 s while the tab is in front, and when "Check now" is pressed. A slow or failed answer only
 * changes this row: the log pane is loaded by its own code. Server text goes in as text, never
 * as HTML.
 *   addLogTag(parentEl, text)   // a gray note line under the log line just added ("Expected") */
(function () {
  'use strict';
  var COLORS = { ok: 'var(--green,#10b981)', fail: 'var(--red,#ef4444)', unknown: 'var(--text-dim,#64748b)' };
  function _since(ms) {
    var s = Math.max(0, Math.round(ms / 1000));
    if (s < 10) return 'checked just now';
    if (s < 90) return 'checked ' + s + ' s ago';
    return 'checked ' + Math.round(s / 60) + ' min ago';
  }
  window.addLogTag = function (parent, text) {
    if (!parent || !text) return;
    var t = document.createElement('div');
    t.textContent = '↳ ' + text;
    t.style.color = 'var(--text-dim,#64748b)';
    t.style.fontStyle = 'italic';
    parent.appendChild(t);
  };
  window.watchStatusRow = function (rowId, url) {
    var el = document.getElementById(rowId);
    if (!el || el._watching) return;
    el._watching = true;
    var label = document.createElement('span');
    var when = document.createElement('span');
    var btn = document.createElement('a');
    btn.textContent = 'Check now';
    btn.href = '#';
    btn.style.cssText = 'margin-left:10px;color:var(--cyan,#06b6d4);text-decoration:none;font-size:11px';
    when.style.cssText = 'margin-left:8px;color:var(--text-dim,#64748b);font-size:11px';
    el.style.cssText = 'display:none;font-size:12px;padding:6px 10px;margin:0 0 6px 0;border-left:3px solid var(--text-dim,#64748b);' +
      'background:rgba(255,255,255,0.03);border-radius:4px';
    el.appendChild(label); el.appendChild(when); el.appendChild(btn);
    var at = 0, busy = false;
    function tick() { if (at) when.textContent = '(' + _since(Date.now() - at) + ')'; }
    function paint(d) {
      var st = d && d.state;
      if (st === 'none' || !st) { el.style.display = 'none'; return; }
      var c = COLORS[st] || COLORS.unknown;
      el.style.display = 'block';
      el.style.borderLeftColor = c;
      label.style.color = c;
      label.textContent = (st === 'ok' ? '● ' : st === 'fail' ? '● ' : '○ ') + (d.text || '');
      at = Date.now();
      tick();
    }
    function check() {
      if (busy) return;
      busy = true;
      fetch(url, { credentials: 'same-origin' }).then(function (r) { return r.json(); })
        .then(paint)
        .catch(function () { paint({ state: 'unknown', text: 'Could not check.' }); })
        .then(function () { busy = false; });
    }
    btn.onclick = function (ev) { ev.preventDefault(); check(); };
    check();
    setInterval(function () { if (!document.hidden) check(); }, 30000);
    setInterval(tick, 5000);
  };
})();
