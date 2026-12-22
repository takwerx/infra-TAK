/* ops #2556: user portal page. The server decides what each person may see; this file only
   draws it. Titles are set as text. The announcement text arrives as HTML the server built
   from a small safe subset (portal_users.render_body), and an image only as a data: URL. */
(function () {
  'use strict';
  var main = document.getElementById('portal-main');
  if (!main) return;
  var canManage = main.getAttribute('data-can-manage') === 'yes';
  var role = main.getAttribute('data-role') || '';
  var agencies = (main.getAttribute('data-agencies') || '').split(',').filter(Boolean);
  var editing = null;   // {id, scope} while the form edits one announcement
  var imgB64 = '';

  function el(tag, cls, text) {
    var e = document.createElement(tag);
    if (cls) e.className = cls;
    if (text !== undefined) e.textContent = text;
    return e;
  }
  function when(ts) {
    return ts ? new Date(ts * 1000).toLocaleString() : '';
  }
  function api(method, url, body) {
    var opt = { method: method, credentials: 'same-origin', headers: {} };
    if (body !== undefined) { opt.headers['Content-Type'] = 'application/json'; opt.body = JSON.stringify(body); }
    return fetch(url, opt).then(function (r) {
      return r.json().catch(function () { return {}; }).then(function (j) {
        if (!r.ok) { var e = new Error(j.error || ('HTTP ' + r.status)); e.status = r.status; throw e; }
        return j;
      });
    });
  }

  function drawAnn(a, withTools) {
    var box = el('div', 'ann ' + (a.style === 'warn' || a.style === 'urgent' ? a.style : 'info'));
    if (a.banner_src && a.banner_src.indexOf('data:image/') === 0) {
      var im = el('img', 'banner'); im.alt = ''; im.src = a.banner_src; box.appendChild(im);
    }
    box.appendChild(el('h3', '', (a.pinned ? '📌 ' : '') + a.title));
    var meta = a.scope === 'global' ? 'Everyone' : ('Agency ' + a.scope);
    if (a.created_at) meta += ' · ' + when(a.created_at);
    box.appendChild(el('div', 'meta', meta));
    var body = el('div', 'abody');
    body.innerHTML = a.body_html || '';   // server-built, escaped subset
    box.appendChild(body);
    if (withTools) {
      var row = el('div', 'prow');
      var ed = el('button', 'pbtn', 'Edit'); ed.type = 'button';
      ed.addEventListener('click', function () { startEdit(a); });
      var del = el('button', 'pbtn danger', 'Delete'); del.type = 'button';
      del.addEventListener('click', function () {
        if (!confirm('Delete this announcement?')) return;
        api('DELETE', '/api/announcements/' + encodeURIComponent(a.id) + '?scope=' + encodeURIComponent(a.scope))
          .then(loadAll).catch(function (e) { msg(e.message, true); });
      });
      row.appendChild(ed); row.appendChild(del); box.appendChild(row);
    }
    return box;
  }

  function loadLinks() {
    return api('GET', '/api/portal/links').then(function (j) {
      var wrap = document.getElementById('portal-links');
      wrap.textContent = '';
      var links = j.links || [];
      document.getElementById('portal-links-empty').style.display = links.length ? 'none' : 'block';
      links.forEach(function (l) {
        if (typeof l.url !== 'string' || l.url.indexOf('https://') !== 0) return;
        var a = el('a', 'portal-link');
        a.href = l.url; a.target = '_blank'; a.rel = 'noopener noreferrer';
        a.appendChild(el('span', 'material-symbols-outlined', l.icon));
        a.appendChild(el('span', '', l.label));
        wrap.appendChild(a);
      });
    });
  }
  function loadAnns() {
    return api('GET', '/api/portal/announcements').then(function (j) {
      var wrap = document.getElementById('portal-anns');
      wrap.textContent = '';
      var list = j.announcements || [];
      if (!list.length) wrap.appendChild(el('div', 'portal-empty', 'No announcements.'));
      list.forEach(function (a) { wrap.appendChild(drawAnn(a, false)); });
    });
  }
  function loadManage() {
    if (!canManage) return Promise.resolve();
    return api('GET', '/api/announcements').then(function (j) {
      var wrap = document.getElementById('portal-manage');
      wrap.textContent = '';
      var list = j.announcements || [];
      if (!list.length) wrap.appendChild(el('div', 'portal-empty', 'Nothing yet.'));
      list.forEach(function (a) { wrap.appendChild(drawAnn(a, true)); });
    });
  }
  function loadAll() {
    return Promise.all([loadLinks(), loadAnns(), loadManage()]).catch(function (e) {
      if (e && e.status === 401) { location.href = '/login'; return; }
      var w = document.getElementById('portal-anns');
      w.textContent = '';
      w.appendChild(el('div', 'portal-empty', 'Could not load. Try again in a moment.'));
    });
  }

  /* ---- authoring (administrators and agency administrators only) ---- */
  function msg(t, err) {
    var m = document.getElementById('pf-msg');
    if (!m) return;
    m.textContent = t || '';
    m.className = 'pmsg' + (err ? ' err' : '');
  }
  function toLocalInput(ts) {
    if (!ts) return '';
    var d = new Date(ts * 1000), p = function (n) { return (n < 10 ? '0' : '') + n; };
    return d.getFullYear() + '-' + p(d.getMonth() + 1) + '-' + p(d.getDate()) + 'T' + p(d.getHours()) + ':' + p(d.getMinutes());
  }
  function fromLocalInput(v) {
    if (!v) return null;
    var t = new Date(v).getTime();
    return isNaN(t) ? null : Math.floor(t / 1000);
  }
  function scopeValue() {
    var s = document.getElementById('pf-scope').value;
    return s === '__agency__' ? document.getElementById('pf-agency').value.trim() : s;
  }
  function resetForm() {
    editing = null; imgB64 = '';
    ['pf-title', 'pf-body', 'pf-pub', 'pf-exp', 'pf-agency'].forEach(function (id) { document.getElementById(id).value = ''; });
    document.getElementById('pf-style').value = 'info';
    document.getElementById('pf-pinned').checked = false;
    document.getElementById('pf-img').value = '';
    document.getElementById('pf-save').textContent = 'Publish';
    document.getElementById('pf-cancel').style.display = 'none';
    document.getElementById('pf-scope').disabled = false;
    document.getElementById('pf-agency').disabled = false;
  }
  function startEdit(a) {
    editing = { id: a.id, scope: a.scope };
    var sc = document.getElementById('pf-scope');
    var opts = Array.prototype.map.call(sc.options, function (o) { return o.value; });
    if (opts.indexOf(a.scope) >= 0) sc.value = a.scope;
    else { sc.value = '__agency__'; document.getElementById('pf-agency').value = a.scope; }
    sc.disabled = true; document.getElementById('pf-agency').disabled = true;
    syncScope();
    document.getElementById('pf-title').value = a.title;
    document.getElementById('pf-body').value = a.raw_body || '';
    document.getElementById('pf-style').value = a.style;
    document.getElementById('pf-pinned').checked = !!a.pinned;
    document.getElementById('pf-pub').value = toLocalInput(a.publish_at);
    document.getElementById('pf-exp').value = toLocalInput(a.expire_at);
    imgB64 = (a.banner_src || '').indexOf('base64,') > 0 ? a.banner_src.split('base64,')[1] : '';
    document.getElementById('pf-save').textContent = 'Save changes';
    document.getElementById('pf-cancel').style.display = 'inline-block';
    document.getElementById('pform').scrollIntoView({ behavior: 'smooth' });
  }
  function syncScope() {
    var s = document.getElementById('pf-scope').value;
    document.getElementById('pf-agency-wrap').style.display = s === '__agency__' ? 'grid' : 'none';
  }
  function initForm() {
    var sc = document.getElementById('pf-scope');
    if (role === 'admin') {
      sc.appendChild(new Option('Everyone', 'global'));
      sc.appendChild(new Option('One agency…', '__agency__'));
    } else {
      agencies.forEach(function (a) { sc.appendChild(new Option('Agency ' + a, a)); });
    }
    sc.addEventListener('change', syncScope); syncScope();
    document.getElementById('pf-img').addEventListener('change', function (ev) {
      var f = ev.target.files && ev.target.files[0];
      imgB64 = '';
      if (!f) return;
      if (f.size > 512 * 1024) { msg('The image is over 512 KB.', true); ev.target.value = ''; return; }
      var r = new FileReader();
      r.onload = function () { imgB64 = String(r.result).split(',')[1] || ''; };
      r.readAsDataURL(f);
    });
    document.getElementById('pf-cancel').addEventListener('click', function () { resetForm(); msg(''); });
    document.getElementById('pform').addEventListener('submit', function (ev) {
      ev.preventDefault();
      var body = {
        scope: editing ? editing.scope : scopeValue(),
        title: document.getElementById('pf-title').value,
        body: document.getElementById('pf-body').value,
        style: document.getElementById('pf-style').value,
        pinned: document.getElementById('pf-pinned').checked,
        publish_at: fromLocalInput(document.getElementById('pf-pub').value),
        expire_at: fromLocalInput(document.getElementById('pf-exp').value),
        banner_image_b64: imgB64
      };
      var p = editing ? api('PUT', '/api/announcements/' + encodeURIComponent(editing.id), body)
                      : api('POST', '/api/announcements', body);
      p.then(function () { resetForm(); msg('Saved.'); return loadAll(); })
       .catch(function (e) { msg(e.message, true); });
    });
  }

  if (canManage) initForm();
  loadAll();
})();
