if(typeof initLogToolbar==='function'){initLogToolbar('deploy-log');initLogToolbar('upgrade-log');initLogToolbar('db-migrate-log');initLogToolbar('server-log');}
async function resyncLdap(){
    if(!confirm("Resync will restart the Authentik worker and re-apply the LDAP blueprint. The TAK Portal user list may take a short moment to repopulate.\\n\\nContinue?")){return;}
    var btn=document.getElementById('resync-ldap-btn');
    var msg=document.getElementById('resync-ldap-msg');
    if(btn){btn.disabled=true;btn.style.opacity='0.7';btn.textContent='Resyncing...';}
    if(msg){msg.textContent='';msg.style.color='var(--text-dim)';}
    try{
        var r=await fetch('/api/takserver/connect-ldap',{method:'POST',headers:{'Content-Type':'application/json'}});
        var d=await r.json();
        if(d.success){
            if(msg){msg.textContent=d.message||'Done.';msg.style.color='var(--green)';}
            var notice=document.getElementById('resync-notice');
            if(notice){notice.style.display='block';window.setTimeout(function(){notice.style.display='none';},10000);}
            if(btn){btn.disabled=false;btn.style.opacity='1';btn.textContent='Resync LDAP to TAK Server';}
        }
        else{if(msg){msg.textContent=d.message||'Failed';msg.style.color='var(--red)';} if(btn){btn.disabled=false;btn.style.opacity='1';btn.textContent='Resync LDAP to TAK Server';}}
    }
    catch(e){if(msg){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';} if(btn){btn.disabled=false;btn.style.opacity='1';btn.textContent='Resync LDAP to TAK Server';}}
}
async function showWebadminPassword(){
    var btn=document.getElementById('webadmin-pw-btn');
    var display=document.getElementById('webadmin-pw-display');
    if(!btn||!display)return;
    if(display.style.display==='inline'){display.style.display='none';display.textContent='';btn.textContent='🔑 Show Password';return;}
    try{
        var r=await fetch('/api/takserver/webadmin-password');
        var d=await r.json();
        if(d.password){display.textContent=d.password;display.style.display='inline';btn.textContent='🔑 Hide';}
        else{display.textContent='Not set (set at deploy or sync webadmin)';display.style.display='inline';}
    }catch(e){display.textContent='Error';display.style.display='inline';}
}
async function syncWebadmin(){
    var btn=document.getElementById('sync-webadmin-btn');
    var msg=document.getElementById('sync-webadmin-msg');
    if(btn){btn.disabled=true;btn.style.opacity='0.7';}
    if(msg){msg.textContent='Syncing...';msg.style.color='var(--text-dim)';}
    try{
        var r=await fetch('/api/takserver/sync-webadmin',{method:'POST',headers:{'Content-Type':'application/json'}});
        var d=await r.json();
        if(d.success){if(msg){msg.textContent=d.message||'Synced.';msg.style.color='var(--green)';} if(btn){btn.disabled=false;btn.style.opacity='1';} loadWebadminSuperuserStatus();}
        else{if(msg){msg.textContent=d.error||d.message||'Failed';msg.style.color='var(--red)';} if(btn){btn.disabled=false;btn.style.opacity='1';}}
    }
    catch(e){if(msg){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';} if(btn){btn.disabled=false;btn.style.opacity='1';}}
}
async function fixWebadminAdmin(){
    var btn=document.getElementById('fix-webadmin-admin-btn');
    var out=document.getElementById('fix-webadmin-admin-log');
    if(!confirm('Check webadmin and restart TAK Server if it does not treat webadmin as admin?\n\nA restart takes about 2 minutes; connected clients reconnect on their own.'))return;
    if(btn){btn.disabled=true;btn.style.opacity='0.7';}
    if(out){out.style.display='block';out.style.color='var(--text-secondary)';out.textContent='Starting...';}
    var done=function(){if(btn){btn.disabled=false;btn.style.opacity='1';}};
    try{
        var r=await fetch('/api/takserver/webadmin-fix-admin',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
        var d=await r.json();
        if(!r.ok||!d.started){if(out){out.textContent=d.error||'Failed to start';out.style.color='var(--red)';}done();return;}
    }catch(e){if(out){out.textContent='Error: '+e.message;out.style.color='var(--red)';}done();return;}
    var poll=async function(){
        try{
            var r=await fetch('/api/takserver/webadmin-fix-admin/status');
            var d=await r.json();
            if(out){out.textContent=(d.log||[]).join('\n')||'Working...';out.scrollTop=out.scrollHeight;}
            if(d.complete&&!d.running){if(out)out.style.color=d.error?'var(--red)':'var(--green)';done();return;}
        }catch(e){}
        setTimeout(poll,3000);
    };
    setTimeout(poll,1500);
}
async function setWebadminPassword(){
    var pwEl=document.getElementById('set-webadmin-pw');
    var confirmEl=document.getElementById('set-webadmin-pw-confirm');
    var msgEl=document.getElementById('set-webadmin-pw-msg');
    var btn=document.getElementById('set-webadmin-pw-btn');
    if(!pwEl||!confirmEl||!msgEl)return;
    var pw=(pwEl.value||'').trim();
    var confirmVal=(confirmEl.value||'').trim();
    if(!pw){msgEl.textContent='Enter a password';msgEl.style.color='var(--red)';return;}
    if(pw!==confirmVal){msgEl.textContent='Passwords do not match';msgEl.style.color='var(--red)';return;}
    if(pw.length<15){msgEl.textContent='Use at least 15 characters (upper, lower, number, special)';msgEl.style.color='var(--red)';return;}
    if(btn)btn.disabled=true;
    msgEl.textContent='Saving...';msgEl.style.color='var(--text-dim)';
    try{
        var r=await fetch('/api/takserver/webadmin-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})});
        var d=await r.json();
        if(d.success){msgEl.textContent=d.message||'Saved.';msgEl.style.color='var(--green)';pwEl.value='';confirmEl.value='';}
        else{msgEl.textContent=d.error||d.message||'Save failed';msgEl.style.color='var(--red)';}
    }catch(e){msgEl.textContent='Error: '+e.message;msgEl.style.color='var(--red)';}
    if(btn)btn.disabled=false;
}

async function saveTakCertPassword(){
    var input=document.getElementById('tak-cert-password-input');
    var msg=document.getElementById('tak-cert-password-msg');
    if(!input||!msg)return;
    var pw=(input.value||'').trim();
    if(!pw){msg.textContent='Enter a password';msg.style.color='var(--red)';return;}
    msg.textContent='Saving...';msg.style.color='var(--text-dim)';
    try{
        var r=await fetch('/api/takserver/cert-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})});
        var d=await r.json();
        if(d.success){msg.textContent='Saved';msg.style.color='var(--green)';loadTakCertPassword();}
        else{msg.textContent=d.error||'Save failed';msg.style.color='var(--red)';}
    }catch(e){
        msg.textContent='Error: '+e.message;msg.style.color='var(--red)';
    }
}

async function loadTakCertPassword(){
    try{
        var r=await fetch('/api/takserver/cert-password');
        var d=await r.json();
        var pw=(d&&d.password)||'atakatak';
        var inline=document.getElementById('tak-cert-password-inline');
        if(inline)inline.textContent=pw;
        var deployInline=document.getElementById('deploy-cert-password-inline');
        if(deployInline)deployInline.textContent=pw;
    }catch(e){}
}

async function loadWebadminSuperuserStatus(){
    var el=document.getElementById('webadmin-superuser-status');
    if(!el)return;
    try{
        var r=await fetch('/api/takserver/webadmin-authentik-status');
        var d=await r.json();
        if(!d.available){
            el.textContent='Unavailable';
            el.style.color='var(--text-dim)';
            return;
        }
        if(!d.exists){
            el.textContent='No';
            el.style.color='var(--red)';
            return;
        }
        el.textContent=d.is_superuser?'Yes':'No';
        el.style.color=d.is_superuser?'var(--green)':'var(--yellow)';
    }catch(e){
        el.textContent='Error';
        el.style.color='var(--red)';
    }
}
async function checkLdapDrift(){
    var banner=document.getElementById('ldap-drift-banner');
    var msg=document.getElementById('ldap-drift-msg');
    if(!banner||!msg)return;
    try{
        var r=await fetch('/api/takserver/ldap-drift-check');
        var d=await r.json();
        if(d.match===false){
            msg.textContent=d.detail||'LDAP credential mismatch — click Resync LDAP to fix.';
            banner.style.display='block';
        }else{banner.style.display='none';}
    }catch(e){banner.style.display='none';}
}
function _sleep(ms){ return new Promise(function(resolve){ setTimeout(resolve, ms); }); }

async function loadServices(){
    var el=document.getElementById('services-list');
    if(!el)return;
    try{
        var r=await fetch('/api/takserver/services');
        var d=await r.json();
        if(!d.services||d.services.length===0){el.textContent='No services detected';return}
        var h='<div style="display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:12px">';
        d.services.forEach(function(s){
            var color=s.status==='running'?'var(--green)':'var(--red)';
            var dot=s.status==='running'?'●':'○';
            h+='<div style="background:var(--bg-surface);border:1px solid var(--border);border-radius:8px;padding:14px;display:flex;align-items:center;gap:12px">';
            h+='<span style="font-size:20px">'+s.icon+'</span>';
            h+='<div style="flex:1"><div style="display:flex;justify-content:space-between;align-items:center"><span style="color:var(--text-secondary);font-weight:600">'+s.name+'</span>';
            h+='<span style="color:'+color+';font-size:11px">'+dot+' '+s.status+'</span></div>';
            if(s.mem_mb||s.cpu){h+='<div style="color:var(--text-dim);font-size:11px;margin-top:4px">';
            if(s.mem_mb)h+=s.mem_mb;
            if(s.mem_mb&&s.cpu)h+=' · ';
            if(s.cpu)h+='CPU '+s.cpu;
            if(s.pid)h+=' · PID '+s.pid;
            h+='</div>'}
            h+='</div></div>';
        });
        h+='</div>';
        el.innerHTML=h;
    }catch(e){el.textContent='Failed to load services'}
}
async function loadTakRemoteMetrics(){
    var bar=document.getElementById('tak-remote-metrics-bar');
    if(!bar)return;
    try{
        var r=await fetch('/api/takserver/remote-metrics');
        if(!r.ok){
            var cpu=document.getElementById('tak-remote-cpu-value');if(cpu)cpu.textContent='—';
            var ram=document.getElementById('tak-remote-ram-value');if(ram)ram.textContent='—';
            var ramD=document.getElementById('tak-remote-ram-detail');if(ramD)ramD.textContent='';
            var disk=document.getElementById('tak-remote-disk-value');if(disk)disk.textContent='—';
            var diskD=document.getElementById('tak-remote-disk-detail');if(diskD)diskD.textContent='';
            var uptime=document.getElementById('tak-remote-uptime-value');if(uptime)uptime.textContent='—';
            return;
        }
        var d=await r.json();
        var cpu=document.getElementById('tak-remote-cpu-value');if(cpu)cpu.textContent=(d.cpu_percent!=null?d.cpu_percent:'—')+'%';
        var ram=document.getElementById('tak-remote-ram-value');if(ram)ram.textContent=(d.ram_percent!=null?d.ram_percent:'—')+'%';
        var ramD=document.getElementById('tak-remote-ram-detail');if(ramD)ramD.textContent=(d.ram_used_gb!=null&&d.ram_total_gb!=null)?(d.ram_used_gb+'GB / '+d.ram_total_gb+'GB'):'';
        var disk=document.getElementById('tak-remote-disk-value');if(disk)disk.textContent=(d.disk_percent!=null?d.disk_percent:'—')+'%';
        var diskD=document.getElementById('tak-remote-disk-detail');if(diskD)diskD.textContent=(d.disk_used_gb!=null&&d.disk_total_gb!=null)?(d.disk_used_gb+'GB / '+d.disk_total_gb+'GB'):'';
        var uptime=document.getElementById('tak-remote-uptime-value');if(uptime)uptime.textContent=d.uptime||'—';
    }catch(e){}
}
if(document.getElementById('services-list')){loadServices();setInterval(loadServices,10000)}
if(document.getElementById('tak-remote-metrics-bar')){loadTakRemoteMetrics();setInterval(loadTakRemoteMetrics,5000);}
if(document.getElementById('webadmin-superuser-status')){loadWebadminSuperuserStatus();}
if(document.getElementById('tak-cert-password-inline')||document.getElementById('deploy-cert-password-inline')){loadTakCertPassword();}
if(document.getElementById('ldap-drift-banner')){checkLdapDrift();}
if(document.getElementById('cot-db-size')){refreshCotSize();fetch('/api/takserver/vacuum/status').then(function(r){return r.json();}).then(function(d){if(d.running){_vacuumSetUI(true,d.full,d.elapsed_secs||0);_pollVacuumStatus();}}).catch(function(){});}
if(document.getElementById('cert-expiry-info')){loadCertExpiry();}
if(document.getElementById('tak-cert-row')){loadTakCertRow();}
if(document.getElementById('tak-signer-row')){loadTakSignerRow();}
if(document.getElementById('rotate-ca-info')){loadCAInfo();}
// GH #128 checklist on the rotate dialogs too: same rule as deploy, same rule the server enforces.
var _TAK_ROTATE_CA_NAME_IDS=['rotate-ca-name','rotate-root-name','rotate-root-int-name'];
_TAK_ROTATE_CA_NAME_IDS.forEach(function(id){var ci=document.getElementById(id);if(ci)ci.addEventListener('input',function(){validateCaName(id)});});
function refreshTakServerCAState(){
  if(document.getElementById('cert-expiry-info'))loadCertExpiry();
  if(document.getElementById('rotate-ca-info'))loadCAInfo();
}
document.addEventListener('visibilitychange',function(){
  if(document.visibilityState==='visible')refreshTakServerCAState();
});
window.addEventListener('pageshow',function(ev){
  if(ev.persisted)refreshTakServerCAState();
});
async function loadGroups(){
  var el=document.getElementById('cc-groups-list');if(!el)return;
  el.innerHTML='<span style="color:var(--text-dim)">Loading groups...</span>';
  try{
    var r=await fetch('/api/takserver/groups');var d=await r.json();
    if(d.error&&(!d.groups||!d.groups.length)){el.innerHTML='<span style="color:var(--red)">'+escapeHtml(d.error)+'</span> <button type="button" onclick="loadGroups()" style="margin-left:8px;padding:4px 12px;background:rgba(59,130,246,0.1);color:var(--accent);border:1px solid var(--border);border-radius:6px;font-size:11px;cursor:pointer">Retry</button>';return;}
    if(!d.groups||d.groups.length===0){el.innerHTML='<span style="color:var(--text-dim)">No groups found. Groups are created in the TAK Server WebGUI or via LDAP.</span>';return;}
    var h='<div style="display:grid;grid-template-columns:auto auto auto 1fr;gap:4px 16px;align-items:center">';
    h+='<div style="color:var(--text-dim);font-size:11px;font-weight:600;text-align:center;padding-bottom:4px">READ</div>';
    h+='<div style="color:var(--text-dim);font-size:11px;font-weight:600;text-align:center;padding-bottom:4px">WRITE</div>';
    h+='<div style="color:var(--text-dim);font-size:11px;font-weight:600;text-align:center;padding-bottom:4px">BOTH</div>';
    h+='<div style="color:var(--text-dim);font-size:11px;font-weight:600;padding-bottom:4px">GROUP</div>';
    for(var i=0;i<d.groups.length;i++){
      // ops #827: a group name comes from Authentik or TAK Server, so somebody else can choose it.
      // It goes into the page as text only: escaped for the attribute and for the label.
      var g=d.groups[i],n=String(g.name==null?'':g.name),safe=escapeHtml(n);
      h+='<div style="text-align:center"><input type="checkbox" class="cc-grp-read" data-group="'+safe+'" style="width:16px;height:16px;accent-color:var(--cyan)" onchange="ccGroupChanged(this,\'read\')"></div>';
      h+='<div style="text-align:center"><input type="checkbox" class="cc-grp-write" data-group="'+safe+'" style="width:16px;height:16px;accent-color:var(--cyan)" onchange="ccGroupChanged(this,\'write\')"></div>';
      h+='<div style="text-align:center"><input type="checkbox" class="cc-grp-both" data-group="'+safe+'" style="width:16px;height:16px;accent-color:var(--accent)" onchange="ccGroupChanged(this,\'both\')"></div>';
      h+='<div style="color:var(--text-secondary);padding:4px 0">'+safe+'</div>';
    }
    h+='</div>';
    el.innerHTML=h;
  }catch(e){el.textContent='Failed to load groups';}
}
function ccGroupChanged(cb,type){
  var grp=cb.getAttribute('data-group');
  // ops #827: find the row's three boxes by comparing the attribute, not by building a selector
  // from the name (a name with a quote or a backslash made the selector throw).
  function pick(cls){
    var all=document.querySelectorAll('.'+cls);
    for(var i=0;i<all.length;i++){if(all[i].getAttribute('data-group')===grp)return all[i];}
    return null;
  }
  var r=pick('cc-grp-read'),w=pick('cc-grp-write'),b=pick('cc-grp-both');
  if(!r||!w||!b)return;
  if(type==='both'){
    if(cb.checked){r.checked=true;w.checked=true;}else{r.checked=false;w.checked=false;}
  }else{
    b.checked=(r.checked&&w.checked);
  }
}
// v10.2.26 W5 — integration package for an existing client cert. The list is loaded the first
// time the picker is opened (the server checks each cert with openssl), not on every page load.
var _pkgCertsLoaded=false;
async function loadPackageCerts(){
  if(_pkgCertsLoaded)return;_pkgCertsLoaded=true;
  var sel=document.getElementById('cc-pkg-select'),msg=document.getElementById('cc-pkg-msg');if(!sel)return;
  try{
    var r=await fetch('/api/takserver/client-certs');var d=await r.json();var certs=d.certs||[];
    var cur=sel.value;
    sel.innerHTML='<option value="">'+(certs.length?'Choose a client certificate…':'No client certificates found')+'</option>'
      +certs.map(function(n){return '<option value="'+escapeHtml(n)+'">'+escapeHtml(n)+'</option>';}).join('');
    if(cur)sel.value=cur;
  }catch(e){_pkgCertsLoaded=false;if(msg){msg.textContent='Could not load certificates';msg.style.color='var(--red)';}}
}
function downloadIntegrationPackage(){
  var sel=document.getElementById('cc-pkg-select'),msg=document.getElementById('cc-pkg-msg');
  var n=sel?sel.value:'';
  if(!n){if(msg){msg.textContent='Choose a certificate first.';msg.style.color='var(--red)';}return;}
  if(msg)msg.textContent='';
  window.location.href='/api/takserver/client-cert/'+encodeURIComponent(n)+'/package';
}
async function createClientCert(){
  var nameEl=document.getElementById('cc-name');
  var btn=document.getElementById('cc-create-btn');
  var msg=document.getElementById('cc-msg');
  var result=document.getElementById('cc-result');
  var name=(nameEl?nameEl.value:'').trim();
  if(!name){if(msg){msg.textContent='Enter a client name.';msg.style.color='var(--red)';}return;}
  var groupsIn=[],groupsOut=[],groupsBoth=[];
  document.querySelectorAll('.cc-grp-both:checked').forEach(function(c){
    var g=c.getAttribute('data-group');
    if(groupsBoth.indexOf(g)<0)groupsBoth.push(g);
  });
  document.querySelectorAll('.cc-grp-read:checked').forEach(function(c){
    var g=c.getAttribute('data-group');
    if(groupsBoth.indexOf(g)<0&&groupsOut.indexOf(g)<0)groupsOut.push(g);
  });
  document.querySelectorAll('.cc-grp-write:checked').forEach(function(c){
    var g=c.getAttribute('data-group');
    if(groupsBoth.indexOf(g)<0&&groupsIn.indexOf(g)<0)groupsIn.push(g);
  });
  if(groupsIn.length===0&&groupsOut.length===0&&groupsBoth.length===0){if(msg){msg.textContent='Select at least one group with read, write, or both permission.';msg.style.color='var(--red)';}return;}
  if(btn)btn.disabled=true;
  if(msg){msg.textContent='Creating certificate...';msg.style.color='var(--text-dim)';}
  if(result)result.style.display='none';
  try{
    var r=await fetch('/api/takserver/create-client-cert',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({name:name,groups_in:groupsIn,groups_out:groupsOut,groups_both:groupsBoth})});
    var d=await r.json();
    if(d.error){if(msg){msg.textContent=d.error;msg.style.color='var(--red)';}if(btn)btn.disabled=false;return;}
    if(msg){msg.textContent=d.group_warning||'';msg.style.color=d.group_warning?'var(--yellow)':'var(--text-dim)';}
    if(result){
      result.style.display='block';
      document.getElementById('cc-result-name').textContent=d.name+'.p12';
      document.getElementById('cc-download-link').href=d.download_url;
      var pk=document.getElementById('cc-package-link');if(pk&&d.package_url)pk.href=d.package_url;
    }
    _pkgCertsLoaded=false;
    if(btn)btn.disabled=false;
    if(nameEl)nameEl.value='';
  }catch(e){if(msg){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';}if(btn)btn.disabled=false;}
}
async function loadCertExpiry(){
  var el=document.getElementById('cert-expiry-info');if(!el)return;
  try{
    var r=await fetch('/api/takserver/cert-expiry');var d=await r.json();
    var h='';
    var certs=[['root_ca','Root CA'],['intermediate_ca','Intermediate CA']];
    for(var i=0;i<certs.length;i++){
      var key=certs[i][0],label=certs[i][1],c=d[key];
      if(!c)continue;
      if(c.error){h+='<div style="margin-bottom:6px"><span style="color:var(--text-secondary)">'+label+'</span> <span style="color:var(--text-dim)">'+c.error+'</span></div>';continue;}
      var days=c.days_left,color='var(--green)';
      if(days<=90)color='var(--red)';else if(days<=365)color='var(--yellow)';
      var yrs=Math.floor(days/365),rem=days%365,mo=Math.floor(rem/30),dd=rem%30;
      var parts=[];if(yrs>0)parts.push(yrs+'y');if(mo>0)parts.push(mo+'mo');if(dd>0||parts.length===0)parts.push(dd+'d');
      h+='<div style="display:flex;align-items:center;gap:12px;margin-bottom:6px">';
      h+='<span style="color:var(--text-secondary);min-width:130px">'+label+'</span>';
      h+='<span style="color:'+color+';font-weight:600">'+parts.join(' ')+'</span>';
      h+='<span style="color:var(--text-dim)">'+c.expires+'</span>';
      h+='</div>';
    }
    el.innerHTML=h||'No certificates found.';
    var banner=document.getElementById('cert-expiry-banner');
    if(banner){
      var bh='';
      for(var j=0;j<certs.length;j++){
        var bk=certs[j][0],bl=certs[j][1],bc=d[bk];
        if(!bc||bc.error)continue;
        var bd=bc.days_left,bcolor='var(--green)';
        if(bd<=90)bcolor='var(--red)';else if(bd<=365)bcolor='var(--yellow)';
        var byrs=Math.floor(bd/365),brem=bd%365,bmo=Math.floor(brem/30),bdd=brem%30;
        var bp=[];if(byrs>0)bp.push(byrs+'y');if(bmo>0)bp.push(bmo+'mo');if(bdd>0||bp.length===0)bp.push(bdd+'d');
        if(bh)bh+='<br>';
        bh+=bl+' <span style="color:'+bcolor+';font-weight:600">'+bp.join(' ')+'</span>';
      }
      banner.innerHTML=bh;
    }
  }catch(e){el.textContent='Failed to load certificate info';}
}

// v10.2.26 — TAK Server certificate names row. Always shown once TAK answers: yellow with
// [Fix it] when the live cert is missing one of this box's names, a live log while fixing,
// green once TAK is PRESENTING every name (the server re-reads the live cert), red on failure.
function _takCertStyle(el,tone){
  var t={warn:['rgba(234,179,8,0.08)','rgba(234,179,8,0.35)'],ok:['rgba(34,197,94,0.07)','rgba(34,197,94,0.3)'],
         bad:['rgba(239,68,68,0.08)','rgba(239,68,68,0.35)'],busy:['rgba(59,130,246,0.08)','rgba(59,130,246,0.3)']}[tone];
  el.style.background=t[0];el.style.border='1px solid '+t[1];el.style.display='block';
}
var _takCertSawRun=false,_takCertTries=0;
// The console-wide "certificate doesn't include …" bar is drawn at page load; once the row
// confirms the live cert is fixed, take it down here instead of waiting for a reload, and
// re-stack whatever notice bars are left (same layout the bars' own dismiss uses).
function _takCertDropBar(){
  var b=document.querySelector('.takcert-banner');if(!b||!b.parentNode)return;
  b.parentNode.removeChild(b);
  var bars=[].slice.call(document.querySelectorAll('.itk-notice'));
  var base=parseInt(b.getAttribute('data-base'),10)||0,h=parseInt(b.getAttribute('data-h'),10)||34;
  bars.forEach(function(x,i){x.style.top=(base+i*h)+'px';});
  document.body.style.setProperty('padding-top',(base+bars.length*h)+'px','important');
}
function _takCertLog(job){
  return '<div style="margin-top:12px;background:#0c0f1a;border:1px solid var(--border);border-radius:8px;padding:12px;font-size:11px;color:var(--text-dim);max-height:260px;overflow-y:auto;white-space:pre-wrap">'+escapeHtml((job.log||[]).join('\n'))+'</div>';
}
var _takCertFixBtn='<button type="button" id="tak-cert-fix-btn" onclick="fixTakCert()" style="margin-top:12px;padding:8px 18px;background:linear-gradient(135deg,#b45309,#92400e);color:#fff;border:none;border-radius:8px;font-family:\'JetBrains Mono\',monospace;font-size:13px;font-weight:600;cursor:pointer">Fix it</button>';
async function loadTakCertRow(){
  var el=document.getElementById('tak-cert-row');if(!el)return;
  var d;
  try{var r=await fetch('/api/takserver/server-cert');d=await r.json();}catch(e){d={job:{},status:null};}
  var job=d.job||{},st=d.status;
  if(job.running){
    _takCertSawRun=true;
    _takCertStyle(el,'busy');
    var steps=(job.log||[]).filter(function(l){return /^Step \d\/4/.test(l);});
    var step=steps.length?steps[steps.length-1]:'Starting…';
    var secs=job.elapsed||0,el_t=(secs>=60?Math.floor(secs/60)+'m ':'')+(secs%60)+'s';
    var restarting=/^Step 4\/4/.test(step);
    el.innerHTML='<div style="display:flex;align-items:center;gap:12px">'
      +'<span style="width:18px;height:18px;flex:none;border:2px solid rgba(59,130,246,0.25);border-top-color:var(--accent);border-radius:50%;animation:spin 0.8s linear infinite"></span>'
      +'<div><div style="font-weight:600;color:var(--accent)">'+(job.kind==='signer'?'Switching who signs TAK Server\'s certificate…':'Fixing TAK Server\'s certificate…')+' <span style="color:var(--text-dim);font-weight:400">'+el_t+'</span></div>'
      +'<div style="font-size:12px;color:var(--text-secondary);margin-top:2px">'+escapeHtml(step)
      +(restarting?' TAK Server usually takes 1–3 minutes to come back; devices reconnect on their own.':'')+'</div></div></div>'
      +_takCertLog(job);
    var lg=el.lastChild;if(lg)lg.scrollTop=lg.scrollHeight;
    var sr=document.getElementById('tak-signer-row');if(sr)sr.style.display='none';
    setTimeout(loadTakCertRow,2000);return;
  }
  if(_takCertSawRun)loadTakSignerRow();
  // Never vanish: a busy box can miss one read (test12 under load, 2026-10-22). Say we're
  // checking, retry a few times, then say plainly that it couldn't be read, with a retry.
  if(!st||st.state==='unknown'){
    _takCertStyle(el,'busy');el.style.padding='8px 16px';
    if(_takCertTries<3){
      _takCertTries++;
      el.innerHTML='<div style="font-size:12px;color:var(--text-secondary)">Checking TAK Server\'s certificate…</div>';
      setTimeout(loadTakCertRow,5000);
    }else{
      el.innerHTML='<div style="font-size:12px;color:var(--text-secondary)">Couldn\'t read TAK Server\'s certificate right now (TAK Server isn\'t answering on 8443). '
        +'<a href="#" onclick="_takCertTries=0;loadTakCertRow();return false;" style="color:var(--cyan)">Check again</a></div>';
    }
    return;
  }
  _takCertTries=0;
  var dom=st.domain||'',names=(st.live||[]).map(escapeHtml).join(', ');
  if(st.state==='ok'){
    _takCertDropBar();
    // Steady state is one quiet line; the names are in the tooltip. The "Fixed" sentence only
    // shows on the page that watched the fix run — not on every reload after it.
    var justFixed=_takCertSawRun&&job.complete&&!job.error;
    _takCertStyle(el,'ok');
    el.style.padding=justFixed?'14px 20px':'8px 16px';
    el.innerHTML='<div title="Names on the certificate: '+escapeHtml((st.live||[]).join(', '))+'" style="font-weight:600;color:var(--green);font-size:12px">✓ TAK Server certificate covers '+escapeHtml(dom||st.expected[0]||'this server')+'</div>'
      +(justFixed?'<div style="font-size:12px;color:var(--text-secondary);margin-top:6px">'+(job.kind==='signer'?'Switched.':'Fixed.')+' TAK Server is presenting the new certificate and devices kept their enrollment.</div>':'');
    return;
  }
  var miss=st.missing||[],head=(dom&&miss.indexOf(dom)>=0)?dom:miss[0];
  var failed=job.complete&&job.error;
  _takCertStyle(el,failed?'bad':'warn');
  el.innerHTML=(failed?'<div style="font-weight:600;color:var(--red)">✗ The last fix did not complete. The previous certificate was put back; details below.</div>':'')
    +'<div style="font-weight:600;color:var(--yellow);'+(failed?'margin-top:8px':'')+'">⚠ Your TAK Server certificate doesn\'t include '+escapeHtml(head)+'</div>'
    +'<div style="font-size:12px;color:var(--text-secondary);margin-top:6px">ATAK, iTAK, WinTAK and CloudTAK don\'t check this, but integrations that verify the hostname (cUAS feeds, TAK Portal with the system CA, any standard TLS client) will reject the server. '
    +'Fixing keeps your CA, so enrolled devices don\'t re-enroll. TAK Server restarts and devices reconnect in about 1–2 minutes.</div>'
    +'<div style="font-size:11px;color:var(--text-dim);margin-top:6px">Missing: '+miss.map(escapeHtml).join(', ')+(names?' · on the certificate now: '+names:'')+'</div>'
    +_takCertFixBtn+(failed?_takCertLog(job):'');
}
// v10.3.5 W3: who signs TAK Server's own certificate. ATAK trusts the root it enrolled with and
// ignores the chain the server sends, so the signer decides whether rotating the intermediate
// later drops every device (intermediate-signed) or not (root-signed).
var _takSignerInfo=null;
function _takSignerBtn(to,label){
  return '<button type="button" class="tak-signer-btn" data-signer="'+to+'" onclick="switchTakSigner(this.dataset.signer)" style="padding:6px 14px;background:var(--bg-input,#0a0e1a);color:var(--text-primary);border:1px solid var(--border);border-radius:8px;font-family:\'JetBrains Mono\',monospace;font-size:12px;font-weight:600;cursor:pointer">'+label+'</button>';
}
async function loadTakSignerRow(){
  var el=document.getElementById('tak-signer-row');if(!el)return;
  var d;
  try{var r=await fetch('/api/takserver/server-cert/signer');d=await r.json();}catch(e){return;}
  if(!d||!d.success){el.style.display='none';return;}
  _takSignerInfo=d;
  var root=escapeHtml(d.root_cn||'root CA'),inter=escapeHtml(d.intermediate_cn||'intermediate CA');
  var who,sub,btns='';
  if(d.mode==='root'){
    who='<span style="color:var(--green)">Root CA</span> <span style="color:var(--text-dim)">('+root+')</span>';
    sub='Rotating the intermediate CA won\'t disconnect devices: they keep connecting while users move to the new CA.';
    btns=_takSignerBtn('intermediate','Switch to intermediate-signed');
  }else if(d.mode==='intermediate'){
    who='<span style="color:var(--yellow)">Intermediate CA</span> <span style="color:var(--text-dim)">('+inter+')</span>';
    sub='Rotating the intermediate CA will disconnect every device until it scans a new QR code. Signing with the root CA avoids that.';
    btns=_takSignerBtn('root','Switch to root-signed');
  }else{
    who='<span style="color:var(--yellow)">'+escapeHtml(d.issuer_cn||'unknown')+'</span> <span style="color:var(--text-dim)">(not this server\'s current CA)</span>';
    sub='Reissue it with one of this server\'s CAs.';
    btns=_takSignerBtn('root','Sign with the root CA')+' '+_takSignerBtn('intermediate','Sign with the intermediate CA');
  }
  var blocked=(d.blockers||[]);
  el.innerHTML='<div style="display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap">'
    +'<div><div style="font-weight:600;color:var(--text-secondary)">Server certificate signed by: '+who+'</div>'
    +'<div style="font-size:12px;color:var(--text-dim);margin-top:4px">'+sub+'</div>'
    +(blocked.length?'<div style="font-size:12px;color:var(--yellow);margin-top:4px">'+blocked.map(escapeHtml).join(' ')+'</div>':'')
    +'</div>'+(blocked.length?'':'<div style="display:flex;gap:8px;flex-wrap:wrap">'+btns+'</div>')+'</div>';
  el.style.display='block';
  _takRotateCardText();
}
// v10.3.5 W4: what Rotate does to devices depends on who signs the server cert. Rotate keeps
// the mode, and anything not root-signed is reissued with the new intermediate.
function _takRotateCardText(){
  var el=document.getElementById('rotate-ca-desc'),d=_takSignerInfo;if(!el||!d)return;
  var base='Create a new Intermediate CA signed by your Root CA. New client certs are signed by the new CA; the old CA stays trusted until you use Revoke Old CA. ';
  el.innerHTML=d.mode==='root'
    ?base+'<strong style="color:var(--green)">Devices keep connecting. Users have 30 days to move.</strong>'
    :base+'<strong style="color:var(--red)">Every device disconnects</strong> until it scans a new QR code. <a href="#tak-signer-row" style="color:var(--cyan)">Switch to root-signed</a> first to avoid this.';
}
function _takRotateConfirmText(newName){
  var head='This will create a new Intermediate CA "'+newName+'", regenerate server/admin/user certificates, and restart TAK Server.\n\n';
  if(_takSignerInfo&&_takSignerInfo.mode==='root')
    return head+'The server certificate stays signed by the root CA, so devices keep connecting. Users then have 30 days to scan a new QR code (mobile); CloudTAK users have nothing to do.\n\nContinue?';
  return head+'⚠ EVERY DEVICE WILL DISCONNECT until it scans a new QR code: the server certificate is signed by the intermediate CA, and no device trusts the new one yet.\n\nTo avoid this, cancel and use "Switch to root-signed" at the top of this page first.\n\nRotate anyway?';
}
async function switchTakSigner(to){
  var d=_takSignerInfo||{},root=d.root_cn||'the root CA',inter=d.intermediate_cn||'the intermediate CA';
  var msg=to==='root'
    ?'Sign TAK Server\'s certificate with the root CA ('+root+')?\n\n• Enrolled devices keep working; TAK Server restarts and they reconnect in about 1–2 minutes\n• Afterwards, rotating the intermediate CA no longer disconnects every device\n• If this server federates, peers must trust this server\'s root CA, not only its intermediate\n• The current certificate is backed up first and restored if anything fails'
    :'Sign TAK Server\'s certificate with the intermediate CA ('+inter+')?\n\n• Devices enrolled on '+inter+' keep working; TAK Server restarts and they reconnect in about 1–2 minutes\n• Devices still enrolled on an older intermediate CA will be disconnected\n• Afterwards, rotating the intermediate CA disconnects every device until it scans a new QR code\n• The current certificate is backed up first and restored if anything fails';
  if(!confirm(msg))return;
  var pw=prompt('Enter the infra-TAK admin password to continue:');if(!pw)return;
  document.querySelectorAll('.tak-signer-btn').forEach(function(b){b.disabled=true;});
  try{
    var r=await fetch('/api/takserver/server-cert/signer',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({signer:to,password:pw})});
    var j=await r.json();
    if(!j.success){alert(j.error||'Could not start the switch');loadTakSignerRow();return;}
  }catch(e){alert('Error: '+e.message);loadTakSignerRow();return;}
  _takCertSawRun=true;loadTakCertRow();
}
async function fixTakCert(){
  if(!confirm('Reissue TAK Server\'s certificate with this server\'s names?\n\n• Your CA stays the same, so enrolled devices keep working\n• TAK Server restarts; devices reconnect in about 1–2 minutes\n• The current certificate is backed up first and restored if anything fails'))return;
  var pw=prompt('Enter the infra-TAK admin password to continue:');if(!pw)return;
  var btn=document.getElementById('tak-cert-fix-btn');if(btn){btn.disabled=true;btn.textContent='Starting…';}
  try{
    var r=await fetch('/api/takserver/server-cert/fix',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})});
    var d=await r.json();
    if(!d.success){alert(d.error||'Could not start the fix');if(btn){btn.disabled=false;btn.textContent='Fix it';}return;}
  }catch(e){alert('Error: '+e.message);if(btn){btn.disabled=false;btn.textContent='Fix it';}return;}
  loadTakCertRow();
}

async function loadCAInfo(){
  var infoEl=document.getElementById('rotate-ca-info');
  var ctrlEl=document.getElementById('rotate-ca-controls');
  var revokeEl=document.getElementById('revoke-ca-section');
  if(!infoEl)return;
  try{
    var r=await fetch('/api/takserver/ca-info');
    var d=await r.json();
    var h='';
    function fmtDays(days){
      var yrs=Math.floor(days/365),rem=days%365,mo=Math.floor(rem/30),dd=rem%30;
      var parts=[];if(yrs>0)parts.push(yrs+'y');if(mo>0)parts.push(mo+'mo');if(dd>0||parts.length===0)parts.push(dd+'d');
      return parts.join(' ');
    }
    if(d.root_ca){
      var rd=d.root_ca.days_left,rc='var(--green)';
      if(rd!==null){if(rd<=90)rc='var(--red)';else if(rd<=365)rc='var(--yellow)';}
      h+='<div style="display:flex;align-items:center;gap:12px;margin-bottom:6px">';
      h+='<span style="color:var(--text-secondary);min-width:140px">Root CA</span>';
      h+='<span style="color:var(--cyan);font-weight:600">'+d.root_ca.name+'</span>';
      if(d.root_ca.expires&&rd!==null)h+='<span style="color:'+rc+';font-weight:600">'+fmtDays(rd)+'</span> <span style="color:var(--text-dim)">'+d.root_ca.expires+'</span>';
      h+='</div>';
    }
    if(d.intermediate_ca){
      var days=d.intermediate_ca.days_left,color='var(--green)';
      if(days!==null){if(days<=90)color='var(--red)';else if(days<=365)color='var(--yellow)';}
      h+='<div style="display:flex;align-items:center;gap:12px;margin-bottom:6px">';
      h+='<span style="color:var(--text-secondary);min-width:140px">Intermediate CA</span>';
      h+='<span style="color:var(--cyan);font-weight:600">'+d.intermediate_ca.name+'</span>';
      if(d.intermediate_ca.expires&&days!==null)h+='<span style="color:'+color+';font-weight:600">'+fmtDays(days)+'</span> <span style="color:var(--text-dim)">'+d.intermediate_ca.expires+'</span>';
      h+='</div>';
    }
    if(d.truststore_file){
      h+='<div style="display:flex;align-items:center;gap:12px;margin-bottom:6px">';
      h+='<span style="color:var(--text-secondary);min-width:140px">Truststore</span>';
      h+='<span style="color:var(--text-dim)">'+d.truststore_file+'</span>';
      if(d.truststore_aliases&&d.truststore_aliases.length){
        h+=' <span style="color:var(--text-dim)">('+d.truststore_aliases.join(', ')+')</span>';
      }
      h+='</div>';
    }
    // v10.3.5 W6: a root in TAK Server's own trust list accepts any intermediate the root signed.
    if(d.trust_list_roots){
      h+='<div style="display:flex;align-items:center;gap:12px;margin-bottom:6px">';
      h+='<span style="color:var(--text-secondary);min-width:140px">Server trust list</span>';
      var tlr=d.trust_list_roots.map(escapeHtml).join(', ');
      h+=!d.trust_list_roots.length
        ?'<span style="color:var(--green)">intermediate CAs only ✓</span>'
        :(d.old_cas_in_truststore&&d.old_cas_in_truststore.length)
          ?'<span style="color:var(--yellow)">includes root CA ('+tlr+'). Revoke Old CA removes it along with the old CA.</span>'
          :'<span style="color:var(--text-dim)">includes root CA ('+tlr+'). Taken out the first time you revoke an old CA.</span>';
      h+='</div>';
    }
    infoEl.innerHTML=h||'No CA information available.';
    if(ctrlEl)ctrlEl.style.display='block';
    var nameInput=document.getElementById('rotate-ca-name');
    if(nameInput&&d.suggested_new_name&&!nameInput.value)nameInput.value=d.suggested_new_name;
    // Populate Root CA rotation card info (root CA only)
    var rootInfoEl=document.getElementById('rotate-root-info');
    if(rootInfoEl&&d.root_ca){
      var rh='<div style="display:flex;align-items:center;gap:12px;margin-bottom:6px">';
      rh+='<span style="color:var(--text-secondary);min-width:140px">Root CA</span>';
      rh+='<span style="color:var(--cyan);font-weight:600">'+d.root_ca.name+'</span>';
      var rd2=d.root_ca.days_left,rc2='var(--green)';
      if(rd2!==null){if(rd2<=90)rc2='var(--red)';else if(rd2<=365)rc2='var(--yellow)';}
      if(d.root_ca.expires&&rd2!==null)rh+='<span style="color:'+rc2+';font-weight:600">'+fmtDays(rd2)+'</span> <span style="color:var(--text-dim)">'+d.root_ca.expires+'</span>';
      rh+='</div>';
      rootInfoEl.innerHTML=rh;
    }
    var rootNameInput=document.getElementById('rotate-root-name');
    if(rootNameInput&&d.suggested_new_root_name&&!rootNameInput.value)rootNameInput.value=d.suggested_new_root_name;
    var rootIntInput=document.getElementById('rotate-root-int-name');
    if(rootIntInput&&d.suggested_new_root_int_name&&!rootIntInput.value)rootIntInput.value=d.suggested_new_root_int_name;
    if(rootNameInput&&rootNameInput.value)validateCaName('rotate-root-name');
    if(rootIntInput&&rootIntInput.value)validateCaName('rotate-root-int-name');
    var rotValInput=document.getElementById('rotate-ca-validity-days');
    var rotValHint=document.getElementById('rotate-ca-validity-hint');
    if(rotValInput&&d.root_ca&&d.root_ca.days_left!=null){
      var cap=Math.max(1,Math.min(730,d.root_ca.days_left));
      if(!rotValInput.value)rotValInput.value=cap;
      rotValInput.placeholder=cap;
      if(rotValHint)rotValHint.textContent='Root has '+d.root_ca.days_left+' days left; validity capped to that.';
    }
    if(revokeEl){
      if(d.old_cas_in_truststore&&d.old_cas_in_truststore.length>0){
        revokeEl.style.display='block';
        var listEl=document.getElementById('revoke-ca-list');
        if(listEl){
          var rh='';
          for(var i=0;i<d.old_cas_in_truststore.length;i++){
            var alias=d.old_cas_in_truststore[i];
            var caCn=(d.old_ca_names||{})[alias]||'';
            var caLabel=(caCn&&caCn.toLowerCase()!==alias.toLowerCase())?alias+' ('+caCn+')':alias;
            rh+='<div style="display:flex;align-items:center;gap:12px;margin-bottom:8px">';
            rh+='<span style="color:var(--yellow)">'+escapeHtml(caLabel)+'</span>';
            rh+='<button type="button" onclick="revokeOldCA('+jsArg(alias)+')" style="padding:6px 14px;background:rgba(239,68,68,0.15);color:var(--red);border:1px solid rgba(239,68,68,0.3);border-radius:6px;font-family:\'JetBrains Mono\',monospace;font-size:11px;cursor:pointer">Revoke</button>';
            rh+='</div>';
          }
          listEl.innerHTML=rh;
        }
      }else{
        revokeEl.style.display='none';
      }
    }
    // W11: during a rotation window the list loads by itself; otherwise it's one click.
    _takOldCaNames=d.old_ca_names||{};
    loadCaRotation();
    if((d.old_cas_in_truststore||[]).length||_caMig)loadCaMigration();
    // Current cert password (masked) for rotate cards
    try{
      var pwR=await fetch('/api/takserver/cert-password');
      var pwD=await pwR.json();
      var disp=pwD.password_display||'****';
      var caCur=document.getElementById('rotate-ca-current-password');
      var rootCur=document.getElementById('rotate-root-current-password');
      if(caCur)caCur.textContent=disp;
      if(rootCur)rootCur.textContent=disp;
    }catch(e){}
  }catch(e){infoEl.textContent='Failed to load CA info';}
  loadSecurityConfig();
}

async function loadSecurityConfig(){
  var input=document.getElementById('security-config-validity-days');
  var msg=document.getElementById('security-config-msg');
  if(!input)return;
  try{
    var r=await fetch('/api/takserver/security-config');
    var d=await r.json();
    if(d.validity_days!=null){input.value=d.validity_days;}
    // v10.3.5 W9: an enrolled cert can't outlive the intermediate that signs it.
    if(d.cap_days!=null){input.max=d.cap_days;}
    if(msg){
      msg.style.color=(d.cap_days!=null&&d.validity_days>d.cap_days)?'var(--yellow)':'var(--text-dim)';
      msg.textContent=d.cap_days==null?'':(d.validity_days>d.cap_days
        ?'Max '+d.cap_days+' (what the intermediate CA has left). New certs still get '+d.validity_days+' until you Save.'
        :'Max '+d.cap_days+' (what the intermediate CA has left).');
    }
  }catch(e){if(msg)msg.textContent='Could not load';}
}

// ops #2561: a refused or failed start leaves nothing running, so the log box must not say "Starting...".
function _takHideStartLog(logEl){if(logEl){logEl.textContent='';logEl.style.display='none';}}

async function saveSecurityConfig(){
  var input=document.getElementById('security-config-validity-days');
  var btn=document.getElementById('security-config-save-btn');
  var msg=document.getElementById('security-config-msg');
  if(!input||!msg)return;
  var v=parseInt(input.value,10);
  if(isNaN(v)||v<1||v>3652){msg.textContent='Enter 1–3652';msg.style.color='var(--red)';return;}
  if(btn)btn.disabled=true;
  msg.textContent='Saving...';msg.style.color='var(--text-dim)';
  try{
    var r=await fetch('/api/takserver/security-config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({validity_days:v})});
    var d=await r.json();
    if(d.success){msg.textContent=d.message||'Saved. TAK Server restarted.';msg.style.color=d.unchanged?'var(--text-dim)':'var(--green)';if(d.validity_days!=null)input.value=d.validity_days;}
    else{msg.textContent=d.error||'Failed';msg.style.color='var(--red)';}
  }catch(e){msg.textContent=e.message||'Request failed';msg.style.color='var(--red)';}
  if(btn)btn.disabled=false;
}

async function rotateIntCA(){
  var nameInput=document.getElementById('rotate-ca-name');
  var newName=(nameInput?nameInput.value:'').trim();
  if(!newName){alert('Enter a name for the new Intermediate CA');return;}
  if(!validateCaName('rotate-ca-name')){alert('Fix the CA name first (see the checklist under it).\n\nNo underscores or spaces: an underscore makes TAK Server reject every enrolled device.');return;}
  if(!confirm(_takRotateConfirmText(newName)))return;
  var adminPw=prompt('Enter the infra-TAK admin password to continue:');if(!adminPw)return;
  var validityEl=document.getElementById('rotate-ca-validity-days');
  var validityDays=validityEl&&validityEl.value.trim()!==''?parseInt(validityEl.value,10):730;
  if(isNaN(validityDays)||validityDays<1)validityDays=730;
  var noticeEl=document.getElementById('rotate-ca-notice'),emailEl=document.getElementById('rotate-ca-email-users');
  var payload={new_ca_name:newName,intermediate_validity_days:validityDays,password:adminPw,
    notice:noticeEl?noticeEl.value.trim():'',email_users:!!(emailEl&&emailEl.checked&&!emailEl.disabled)};
  var btn=document.getElementById('rotate-ca-btn');
  var msg=document.getElementById('rotate-ca-msg');
  var logEl=document.getElementById('rotate-ca-log');
  if(btn)btn.disabled=true;
  if(msg){msg.textContent='Starting rotation...';msg.style.color='var(--text-dim)';}
  if(logEl){logEl.style.display='block';logEl.textContent='Starting...\n';}
  try{
    var r=await fetch('/api/takserver/rotate-intca',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
    var d=await r.json();
    if(d.error){
      _takHideStartLog(logEl);
      if(msg){msg.textContent=d.error;msg.style.color='var(--red)';}
      if(btn)btn.disabled=false;
      return;
    }
    if(msg){msg.textContent='Rotation in progress...';}
    pollRotateLog();
  }catch(e){
    _takHideStartLog(logEl);
    if(msg){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';}
    if(btn)btn.disabled=false;
  }
}

function pollRotateLog(){
  var logEl=document.getElementById('rotate-ca-log');
  var msg=document.getElementById('rotate-ca-msg');
  var btn=document.getElementById('rotate-ca-btn');
  fetch('/api/takserver/rotate-intca/status').then(function(r){return r.json();}).then(function(d){
    if(logEl&&d.log){logEl.textContent=d.log.join('\n');logEl.scrollTop=logEl.scrollHeight;}
    if(!d.running&&d.complete){
      if(d.error){
        if(msg){msg.textContent='Rotation failed';msg.style.color='var(--red)';}
      }else{
        if(msg){msg.textContent='Rotation complete!';msg.style.color='var(--green)';}
        _caRotShowNotice(d.notice);
      }
      if(btn)btn.disabled=false;
      loadCAInfo();
      loadCertExpiry();
      loadTakSignerRow();
    }else{
      setTimeout(pollRotateLog,1500);
    }
  }).catch(function(){setTimeout(pollRotateLog,2000);});
}

// v10.3.5 W10: the rotation window (30 days, fleet constant) and the Day-0 notice.
var _caRotNoticeEdited=false;
async function loadCaRotation(){
  var d;
  try{d=await (await fetch('/api/takserver/ca-rotation')).json();}catch(e){return;}
  var esc=escapeHtml;
  var ta=document.getElementById('rotate-ca-notice');
  if(ta){
    if(!_caRotNoticeEdited)ta.value=d.day0_text||'';
    ta.oninput=function(){_caRotNoticeEdited=true;};
  }
  var cnt=document.getElementById('rotate-ca-email-count'),cb=document.getElementById('rotate-ca-email-users');
  if(cnt)cnt.textContent=d.users_with_email==null?'no Authentik, so no user addresses':d.users_with_email+' with an email on file';
  if(cb)cb.disabled=!d.users_with_email;
  var note=document.getElementById('rotate-ca-notice-note');
  if(note){
    var n=[];
    if(!d.relay_ready)n.push('Email Relay isn\'t set up, so nothing will be emailed: the notice is shown here to copy.');
    else if(!d.admin_email_set)n.push('No Guard Dog alert email is set, so there is no admin copy.');
    n.push('The admin gets every account still to move, now and on day 23 and 29 of the '+d.window_days+'-day window.');
    note.textContent=n.join(' ');
  }
  // W12: with no Email Relay nobody gets reminded, so the page says it instead.
  var bn=document.getElementById('ca-rotation-banner');
  if(bn){
    if(d.active&&!d.relay_ready&&d.todo_count){
      bn.style.display='block';
      bn.innerHTML='<strong style="color:var(--yellow)">Certificate rotation: '+d.days_left+' day'+(d.days_left===1?'':'s')+' left</strong> (until '+esc(d.cutoff_date)+'). '
        +d.todo_count+' of '+d.accounts+' accounts are still on '+esc(d.old_ca_cn)+'. Email Relay isn\'t set up, so nobody is being reminded. '
        +'<a href="#" id="ca-rotation-banner-show" style="color:var(--cyan)">Show the list</a>';
      document.getElementById('ca-rotation-banner-show').onclick=function(e){
        e.preventDefault();
        var body=document.getElementById('rotate-ca-body');
        if(body&&body.style.display==='none')takToggleSection('rotate-ca');
        loadCaMigration();
        document.getElementById('ca-mig-section').scrollIntoView({behavior:'smooth'});
      };
    }else bn.style.display='none';
  }
  var w=document.getElementById('ca-rotation-window');
  if(!w)return;
  if(!d.active){w.style.display='none';return;}
  w.style.display='block';
  w.innerHTML='<div><strong style="color:var(--yellow)">Rotation window: '+esc(d.old_ca_cn)+' → '+esc(d.new_ca_cn)+'</strong></div>'
    +'<div>'+d.days_left+' day'+(d.days_left===1?'':'s')+' left (until '+esc(d.cutoff_date)+'). Notices sent: '+esc((d.notices_sent||[]).join(', ')||'none')
    +(d.relay_ready?'':' · Email Relay isn\'t set up, so reminders are not emailed')+'</div>'
    +'<label style="display:flex;align-items:center;gap:8px;margin-top:6px;cursor:pointer"><input type="checkbox" id="ca-rotation-opt-in"'+(d.user_email_opt_in?' checked':'')+'> Also email each affected user their own reminder</label>';
  document.getElementById('ca-rotation-opt-in').onchange=async function(){
    var on=this.checked;
    try{
      var r=await fetch('/api/takserver/ca-rotation',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user_email_opt_in:on})});
      if(!r.ok)throw new Error((await r.json()).error||('HTTP '+r.status));
    }catch(e){alert('Could not change it: '+e.message);this.checked=!on;}
  };
}
function _caRotShowNotice(n){
  var el=document.getElementById('rotate-ca-notice-result');if(!el||!n)return;
  el.style.display='block';
  var h='<div style="color:'+(n.sent?'var(--green)':'var(--yellow)')+';margin-bottom:6px">'+escapeHtml(n.message||'')+'</div>';
  if(!n.sent){
    h+='<pre id="rotate-ca-notice-text" style="white-space:pre-wrap;margin:0 0 8px 0;font-family:\'JetBrains Mono\',monospace;color:var(--text-primary)">'+escapeHtml(n.text||'')+'</pre>';
    h+='<button type="button" id="rotate-ca-notice-copy" style="padding:6px 14px;background:rgba(6,182,212,0.12);color:var(--cyan);border:1px solid rgba(6,182,212,0.3);border-radius:6px;font-family:\'JetBrains Mono\',monospace;font-size:11px;cursor:pointer">Copy</button>';
  }
  el.innerHTML=h;
  var b=document.getElementById('rotate-ca-notice-copy');
  if(b)b.onclick=function(){navigator.clipboard.writeText(n.text||'').then(function(){b.textContent='Copied';},function(){b.textContent='Select the text and copy it';});};
}

// v10.3.5 W11: who is still on the old CA — per account, devices and CloudTAK login.
var _caMig=null,_caMigFilter='todo',_takOldCaNames={};
async function loadCaMigration(){
  var btn=document.getElementById('ca-mig-load-btn');
  if(btn){btn.disabled=true;btn.textContent='Loading...';}
  try{
    var r=await fetch('/api/takserver/ca-migration');
    var d=await r.json();
    if(!d.ok){
      document.getElementById('ca-mig-summary').innerHTML='<span style="color:var(--red)">'+escapeHtml(d.error||'Could not read the certificate table')+'</span>';
    }else{
      _caMig=d;
      if(_caMigFilter!=='todo'&&_caMigFilter!==''&&!d.cas.some(function(c){return c.cn===_caMigFilter;}))_caMigFilter='todo';
      document.getElementById('ca-mig-controls').style.display='block';
      document.getElementById('ca-mig-csv-btn').style.display='inline-block';
      renderCaMigration();
    }
  }catch(e){document.getElementById('ca-mig-summary').textContent='Could not load: '+e.message;}
  if(btn){btn.disabled=false;btn.textContent='Refresh';}
}
function _caMigMatches(row,q){
  if(_caMigFilter==='todo'&&row.status!=='needs_move')return false;
  if(_caMigFilter&&_caMigFilter!=='todo'&&row.cas.indexOf(_caMigFilter)<0)return false;
  if(!q)return true;
  if(row.user.toLowerCase().indexOf(q)>=0)return true;
  return row.devices.some(function(dv){return (dv.callsign||'').toLowerCase().indexOf(q)>=0||dv.uid.toLowerCase().indexOf(q)>=0;});
}
function renderCaMigration(){
  var d=_caMig;if(!d)return;
  var esc=escapeHtml;
  var total=d.rows.length,todo=d.rows.filter(function(r){return r.status==='needs_move';}).length;
  var gone=d.rows.filter(function(r){return r.status==='untrusted';}).length;
  var old=d.cas.filter(function(c){return !c.current;});
  var s='';
  if(!total)s='No live client certificates in TAK Server\'s certificate table.';
  else if(!todo)s='<span style="color:var(--green)">Nothing left to move: every account still in use is on '+esc(d.current_ca)+' ✓</span>';
  else{
    var on=old.map(function(c){return esc(c.cn);}).join(', ')||'an old CA';
    s='<span style="color:var(--yellow);font-weight:600">'+todo+' of '+total+' accounts still on '+on+'</span>';
  }
  if(gone)s+='<div style="color:var(--text-dim)">'+gone+' account'+(gone===1?'':'s')+' only hold certs an earlier Revoke already cut off (retired devices, old feeds): not counted.</div>';
  if(d.cloudtak&&d.cloudtak.note)s+='<div style="color:var(--text-dim)">'+esc(d.cloudtak.note)+'</div>';
  if(d.error)s+='<div style="color:var(--yellow)">'+esc(d.error)+' — "trusted" is not shown.</div>';
  document.getElementById('ca-mig-summary').innerHTML=s;
  var chips=[['todo','Still to move ('+todo+')'],['','All ('+total+')']].concat(d.cas.map(function(c){return [c.cn,c.cn+(c.current?' (current)':'')+' · '+c.accounts];}));
  var ch='';
  chips.forEach(function(c,i){
    var on=_caMigFilter===c[0];
    ch+='<button type="button" data-i="'+i+'" style="padding:4px 10px;border-radius:999px;font-family:\'JetBrains Mono\',monospace;font-size:11px;cursor:pointer;border:1px solid '+(on?'var(--cyan)':'var(--border)')+';background:'+(on?'rgba(6,182,212,0.15)':'transparent')+';color:'+(on?'var(--cyan)':'var(--text-secondary)')+'">'+esc(c[1])+'</button>';
  });
  var chipsEl=document.getElementById('ca-mig-chips');
  chipsEl.innerHTML=ch;
  Array.prototype.forEach.call(chipsEl.querySelectorAll('button'),function(b){b.onclick=function(){_caMigFilter=chips[+b.getAttribute('data-i')][0];renderCaMigration();};});
  var q=(document.getElementById('ca-mig-search').value||'').trim().toLowerCase();
  var rows=d.rows.filter(function(r){return _caMigMatches(r,q);});
  var colors={moved:'var(--green)',needs_move:'var(--yellow)',untrusted:'var(--red)'};
  var labels={moved:'moved',needs_move:'needs to move',untrusted:'no longer trusted'};
  var h='';
  rows.slice(0,500).forEach(function(r){
    h+='<div style="padding:8px 0;border-top:1px solid var(--border)">';
    h+='<div><span style="color:var(--text-primary);font-weight:600">'+esc(r.user)+'</span> <span style="color:'+colors[r.status]+'">'+labels[r.status]+'</span></div>';
    r.devices.forEach(function(dv){
      h+='<div style="color:var(--text-dim);padding-left:12px">'+esc(dv.callsign||'(no callsign seen)')+' <span style="opacity:.7">'+esc(dv.uid)+'</span> · '+esc(dv.issuer||'?')
        +(dv.kind==='integration'?' · <span style="color:var(--cyan)">server/integration</span>':(dv.kind==='cloudtak'?' · <span style="color:var(--cyan)">CloudTAK login</span>':''))
        +(dv.current?' <span style="color:var(--green)">✓</span>':(dv.trusted===false?' <span style="color:var(--red)">not trusted</span>':''))+'</div>';
    });
    if(r.cloudtak)h+='<div style="color:var(--text-dim);padding-left:12px">CloudTAK login · '+esc(r.cloudtak.issuer||'?')+(r.cloudtak.current?' <span style="color:var(--green)">✓</span>':'')+'</div>';
    r.todo.forEach(function(t){h+='<div style="color:var(--yellow);padding-left:12px">→ '+esc(t)+'</div>';});
    (r.auto||[]).forEach(function(t){h+='<div style="color:var(--text-dim);padding-left:12px">· '+esc(t)+'</div>';});
    h+='</div>';
  });
  if(rows.length>500)h+='<div style="color:var(--text-dim);padding-top:8px">Showing 500 of '+rows.length+'. Search or use CSV for the rest.</div>';
  if(!rows.length&&total)h='<div style="color:var(--text-dim)">Nothing matches.</div>';
  document.getElementById('ca-mig-list').innerHTML=h;
}
function caMigCsv(){
  var d=_caMig;if(!d)return;
  // A leading = + - @ makes a spreadsheet run the cell as a formula; callsigns are set by devices.
  var cell=function(v){v=v==null?'':String(v);if(/^[=+\-@\t\r]/.test(v))v="'"+v;return '"'+v.replace(/"/g,'""')+'"';};
  var out=[['user','status','what','uid','callsign','issuer','on_current_ca','trusted','todo'].join(',')];
  d.rows.forEach(function(r){
    var todo=r.todo.join('; ');
    r.devices.forEach(function(dv){out.push([r.user,r.status,dv.kind,dv.uid,dv.callsign,dv.issuer,dv.current,dv.trusted,todo].map(cell).join(','));});
    if(r.cloudtak)out.push([r.user,r.status,'cloudtak','','',r.cloudtak.issuer,r.cloudtak.current,r.cloudtak.trusted,todo].map(cell).join(','));
  });
  var a=document.createElement('a');
  a.href=URL.createObjectURL(new Blob([out.join('\r\n')+'\r\n'],{type:'text/csv'}));
  a.download='accounts-by-ca-'+new Date().toISOString().slice(0,10)+'.csv';
  document.body.appendChild(a);a.click();a.remove();
}
// What Revoke cuts off, by name: server/integration clients can't scan a QR, so they're listed.
async function _caMigRevokeWarning(alias){
  var cn=(_takOldCaNames[alias]||alias).toLowerCase();
  try{
    var d=await (await fetch('/api/takserver/ca-migration')).json();
    if(!d.ok)return '';
    var accts=0,integ=[];
    d.rows.forEach(function(r){
      var hit=false;
      r.devices.forEach(function(dv){
        if(dv.current||(dv.issuer||'').toLowerCase()!==cn)return;
        hit=true;
        if(dv.kind==='integration')integ.push(dv.callsign||dv.uid);
      });
      if(r.cloudtak&&!r.cloudtak.current&&(r.cloudtak.issuer||'').toLowerCase()===cn)hit=true;
      if(hit)accts++;
    });
    var w='';
    if(accts)w+='\n\n'+accts+' account'+(accts===1?' is':'s are')+' still on '+(_takOldCaNames[alias]||alias)+' (see Accounts by CA).';
    if(integ.length)w+='\n\n'+integ.length+' server/integration client'+(integ.length===1?' is':'s are')+' still on '+(_takOldCaNames[alias]||alias)+' and will be cut off: '+integ.slice(0,10).join(', ')+(integ.length>10?' …':'');
    return w;
  }catch(e){return '';}
}

async function revokeOldCA(alias){
  var mig=await _caMigRevokeWarning(alias);
  if(!confirm('REVOKE "'+alias+'" from the truststore?\n\nAll clients with certificates signed by this CA will be DISCONNECTED and must re-enroll.\n\nThe root CA also leaves TAK Server\'s trust list, so nothing can get back in through '+alias+'.'+mig+'\n\nThis cannot be undone.'))return;
  var pw=prompt('Enter the infra-TAK admin password to continue:');if(!pw)return;
  var msgEl=document.getElementById('revoke-ca-msg');
  if(msgEl){msgEl.textContent='Revoking '+alias+'...';msgEl.style.color='var(--text-dim)';}
  try{
    var r=await fetch('/api/takserver/revoke-old-ca',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({old_ca_alias:alias,password:pw})});
    var d=await r.json();
    if(d.success){
      pollRevokeLog._refreshed=false;
      pollRevokeLog();
    }else{
      if(msgEl){msgEl.innerHTML='<span style="color:var(--red)">'+escapeHtml(d.error||'Failed')+'</span>';}
    }
  }catch(e){
    if(msgEl){msgEl.innerHTML='<span style="color:var(--red)">Error: '+escapeHtml(e.message)+'</span>';}
  }
}
// v10.3.5 W7: Revoke is a job; its log shares the Rotate log box.
function pollRevokeLog(){
  var logEl=document.getElementById('rotate-ca-log');
  var msgEl=document.getElementById('revoke-ca-msg');
  fetch('/api/takserver/revoke-old-ca/status').then(function(r){return r.json();}).then(function(d){
    if(logEl&&d.log&&d.log.length){logEl.style.display='block';logEl.textContent=d.log.join('\n');logEl.scrollTop=logEl.scrollHeight;}
    if(!d.running&&d.complete){
      if(msgEl){msgEl.innerHTML='<span style="color:'+(d.error?'var(--yellow)':'var(--green)')+'">'+escapeHtml(d.message||'')+'</span>'
        +(d.ct_running?' <span style="color:var(--text-dim)">(CloudTAK step still running…)</span>':'');}
      // W13: CloudTAK's reconnect + sign-out finishes after the job; keep its lines coming.
      if(!pollRevokeLog._refreshed){pollRevokeLog._refreshed=true;loadCAInfo();loadCertExpiry();loadTakSignerRow();}
      if(d.ct_running){setTimeout(pollRevokeLog,3000);return;}
      pollRevokeLog._refreshed=false;
    }else{
      setTimeout(pollRevokeLog,1500);
    }
  }).catch(function(){setTimeout(pollRevokeLog,2000);});
}

// ops #2561: a page reload in the middle of Revoke used to lose the log. The job runs on the server, so on
// load ask for its status and, if it is still running (or CloudTAK's sign-out step is), pick the polling up again.
function resumeRevokeLog(){
  return fetch('/api/takserver/revoke-old-ca/status').then(function(r){return r.json();}).then(function(d){
    if(d&&(d.running||d.ct_running)){
      var msgEl=document.getElementById('revoke-ca-msg');
      if(msgEl&&d.running){msgEl.textContent='Revoke in progress...';msgEl.style.color='var(--text-dim)';}
      pollRevokeLog._refreshed=false;
      pollRevokeLog();
    }
  }).catch(function(){});
}
if(document.getElementById('revoke-ca-msg')){resumeRevokeLog();}

async function rotateRootCA(){
  var rootInput=document.getElementById('rotate-root-name');
  var intInput=document.getElementById('rotate-root-int-name');
  var newRoot=(rootInput?rootInput.value:'').trim();
  var newInt=(intInput?intInput.value:'').trim();
  if(!newRoot||!newInt){alert('Enter names for both the new Root CA and new Intermediate CA');return;}
  var rootOk=validateCaName('rotate-root-name'),intOk=validateCaName('rotate-root-int-name');
  if(!rootOk||!intOk){alert('Fix the CA names first (see the checklist under each).\n\nNo underscores or spaces: an underscore makes TAK Server reject every enrolled device.');return;}
  if(!confirm('⚠ FULL ROOT CA ROTATION ⚠\n\nThis will:\n• Create new Root CA: '+newRoot+'\n• Create new Intermediate CA: '+newInt+'\n• Regenerate ALL certificates\n• Restart TAK Server\n• Update TAK Portal\n\nALL existing client connections will be DISCONNECTED.\nUsers must re-enroll via TAK Portal QR code.\n\nAre you sure?'))return;
  if(!confirm('FINAL CONFIRMATION\n\nThis is a destructive operation. The old PKI will be removed.\n\nType your maintenance window: 0900 it goes dark, 0915 scan new QR.\n\nProceed?'))return;
  var adminPw=prompt('Enter the infra-TAK admin password to continue:');if(!adminPw)return;
  var btn=document.getElementById('rotate-root-btn');
  var msg=document.getElementById('rotate-root-msg');
  var logEl=document.getElementById('rotate-root-log');
  var payload={new_root_name:newRoot,new_int_name:newInt,password:adminPw};
  if(btn)btn.disabled=true;
  if(msg){msg.textContent='Starting Root CA rotation...';msg.style.color='var(--text-dim)';}
  if(logEl){logEl.style.display='block';logEl.textContent='Starting...\n';}
  try{
    var r=await fetch('/api/takserver/rotate-rootca',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload)});
    var d=await r.json();
    if(d.error){
      _takHideStartLog(logEl);
      if(msg){msg.textContent=d.error;msg.style.color='var(--red)';}
      if(btn)btn.disabled=false;
      return;
    }
    if(msg){msg.textContent='Root CA rotation in progress...';}
    pollRootRotateLog();
  }catch(e){
    _takHideStartLog(logEl);
    if(msg){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';}
    if(btn)btn.disabled=false;
  }
}

function pollRootRotateLog(){
  var logEl=document.getElementById('rotate-root-log');
  var msg=document.getElementById('rotate-root-msg');
  var btn=document.getElementById('rotate-root-btn');
  fetch('/api/takserver/rotate-rootca/status').then(function(r){return r.json();}).then(function(d){
    if(logEl&&d.log){logEl.textContent=d.log.join('\n');logEl.scrollTop=logEl.scrollHeight;}
    if(!d.running&&d.complete){
      if(d.error){
        if(msg){msg.textContent='Root CA rotation failed';msg.style.color='var(--red)';}
      }else{
        if(msg){msg.textContent='Root CA rotation complete!';msg.style.color='var(--green)';}
      }
      if(btn)btn.disabled=false;
      loadCAInfo();
      loadCertExpiry();
      loadTakSignerRow();
    }else{
      setTimeout(pollRootRotateLog,1500);
    }
  }).catch(function(){setTimeout(pollRootRotateLog,2000);});
}

async function refreshCotSize(){var el=document.getElementById('cot-db-size');if(!el)return;el.textContent='...';el.style.color='';var mc=document.getElementById('cot-msg-count');var dt=document.getElementById('cot-dead-tuples');try{var r=await fetch('/api/takserver/cot-db-size');var d=await r.json();if(d.error){el.textContent=d.error;}else{el.textContent=d.size_human||'-';var b=d.size_bytes;if(typeof b==='number'){var gb25=25*1024*1024*1024;var gb40=40*1024*1024*1024;if(b<gb25)el.style.color='var(--green)';else if(b<gb40)el.style.color='var(--yellow)';else el.style.color='var(--red)';}}if(mc){mc.textContent=typeof d.message_count==='number'?d.message_count.toLocaleString():'-';}if(dt){var dtv=d.dead_tuples;dt.textContent=typeof dtv==='number'?dtv.toLocaleString():'-';if(typeof dtv==='number'){dt.style.color=dtv>1000000?'var(--red)':dtv>100000?'var(--yellow)':'var(--green)';}}}catch(e){el.textContent='Error';}}
function _vacuumSetUI(running,full,secs){var msg=document.getElementById('vacuum-msg');var btnA=document.getElementById('vacuum-analyze-btn');var btnF=document.getElementById('vacuum-full-btn');var btnR=document.getElementById('reindex-btn');[btnA,btnF,btnR].forEach(function(b){if(b){b.disabled=running;b.style.opacity=running?'0.4':'1';b.style.pointerEvents=running?'none':'auto';}});if(running&&msg){var elapsed='';if(secs>0){var m=Math.floor(secs/60);elapsed=m>0?' ('+m+'m '+secs%60+'s)':' ('+secs+'s)';}msg.textContent=(full?'Running VACUUM FULL':'Running VACUUM ANALYZE')+'...'+elapsed;msg.style.color='var(--text-dim)';}}
async function _pollVacuumStatus(){var msg=document.getElementById('vacuum-msg');var out=document.getElementById('vacuum-output');try{var r=await fetch('/api/takserver/vacuum/status');var d=await r.json();if(d.running){_vacuumSetUI(true,d.full,d.elapsed_secs||0);setTimeout(_pollVacuumStatus,5000);}else{if(d.error){if(msg){msg.textContent=d.error;msg.style.color='var(--red)';}if(out){out.textContent=d.error;out.style.display='block';}}else if(d.result!==null){if(msg){msg.textContent='Done.';msg.style.color='var(--green)';}if(out&&d.result){out.textContent=d.result;out.style.display='block';}refreshCotSize();}_vacuumSetUI(false,false,0);}}catch(e){setTimeout(_pollVacuumStatus,10000);}}
// v10.1.29: /api/takserver/vacuum now preflights VACUUM FULL (400 when there is
// not enough free disk to rewrite the largest table, 409 warn_no_bloat when there
// is nothing to reclaim). The 409 is advisory, so keep an explicit override here —
// otherwise the gate would make Compact Database unreachable from this page.
async function runVacuum(full,force){var msg=document.getElementById('vacuum-msg');var out=document.getElementById('vacuum-output');if(full&&!force&&!confirm("VACUUM FULL locks the CoT tables. Run when TAK Server is not running. Continue?"))return;if(out){out.style.display='none';out.textContent='';}_vacuumSetUI(true,full,0);try{var r=await fetch('/api/takserver/vacuum',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({full:full,force:force===true})});var d=await r.json();if(d.success||d.status==='running'){_pollVacuumStatus();}else{_vacuumSetUI(false,false,0);if(out){out.style.display='block';out.textContent=d.error||'Failed';}if(msg){msg.style.color=d.warn_no_bloat?'var(--yellow)':'var(--red)';msg.textContent=d.warn_no_bloat?'Compacting will not help here. ':(d.error||'Failed');if(d.warn_no_bloat){var b=document.createElement('button');b.className='btn btn-ghost';b.style.cssText='padding:2px 10px;font-size:11px;margin-left:6px';b.textContent='Run anyway';b.onclick=function(){runVacuum(true,true);};msg.appendChild(b);}}}}catch(e){if(msg){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';}_vacuumSetUI(false,false,0);}}
async function runReindex(){var msg=document.getElementById('vacuum-msg');var out=document.getElementById('vacuum-output');var btn=document.getElementById('reindex-btn');if(!confirm('Rebuild all indexes on the CoT database? This is safe while running but may take a while on large databases.'))return;if(msg){msg.textContent='Running REINDEX (may take a while)...';msg.style.color='var(--text-dim)';}if(out){out.style.display='none';out.textContent='';}if(btn){btn.disabled=true;}try{var r=await fetch('/api/takserver/reindex',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({})});var d=await r.json();if(d.success){if(msg){msg.textContent='Done.';msg.style.color='var(--green)';}if(out&&d.output){out.textContent=d.output;out.style.display='block';}}else{if(msg){msg.textContent=d.error||'Failed';msg.style.color='var(--red)';}if(out&&d.error){out.textContent=d.error;out.style.display='block';}}}catch(e){if(msg){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';}}if(btn){btn.disabled=false;}}

var serverLogOffset=0;
async function pollServerLog(){
    var el=document.getElementById('server-log');
    if(!el)return;
    try{
        var r=await fetch('/api/takserver/log?offset='+serverLogOffset+'&lines=80');
        var d=await r.json();
        if(d.entries&&d.entries.length>0){
            if(serverLogOffset===0)el.textContent='';
            d.entries.forEach(function(e){
                var l=document.createElement('div');
                if(e.indexOf('ERROR')>=0||e.indexOf('SEVERE')>=0)l.style.color='var(--red)';
                else if(e.indexOf('WARN')>=0)l.style.color='var(--yellow)';
                else if(e.indexOf('INFO')>=0)l.style.color='var(--text-secondary)';
                l.textContent=e;
                el.appendChild(l);
            });
            el.scrollTop=el.scrollHeight;
        }else if(serverLogOffset===0){
            el.textContent='No log entries yet. TAK Server may still be starting...';
        }
        serverLogOffset=d.offset||serverLogOffset;
    }catch(e){}
}
if(document.getElementById('server-log')){pollServerLog();setInterval(pollServerLog,5000)}

async function takControl(action, target){
    target = target || 'core';
    const btns=document.querySelectorAll('.control-btn');
    btns.forEach(b=>{b.disabled=true;b.style.opacity='0.5'});
    try{
        var r = await fetch('/api/takserver/control',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:action,target:target})});
        var d = await r.json();
        if(d.results && d.results.database && !d.results.database.success){
            alert('Database restart failed on ' + (d.results.database.host || 'Server One'));
        }
        if(action==='start'||action==='restart'){
            sessionStorage.setItem('tak_just_started','1');
        }
        window.location.reload();
    }
    catch(e){alert('Failed: '+e.message);btns.forEach(b=>{b.disabled=false;b.style.opacity='1'})}
}

async function syncTakDbPassword(){
    var btns=document.querySelectorAll('.control-btn');
    btns.forEach(b=>{b.disabled=true;b.style.opacity='0.5'});
    try{
        var pwEl=document.getElementById('sync-db-password-input');
        var pw=(pwEl&&pwEl.value)?pwEl.value.trim():'';
        var r=await fetch('/api/takserver/two-server/sync-db-password',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(pw?{password:pw}:{})});
        var d=await r.json();
        if(d.success){alert(d.message||'DB password synced. TAK Server restarting — try 8443/8446 in a minute.');window.location.reload();}
        else{alert(d.error||'Sync failed');btns.forEach(b=>{b.disabled=false;b.style.opacity='1'});}
    }catch(e){alert('Failed: '+e.message);btns.forEach(b=>{b.disabled=false;b.style.opacity='1'});}
}

function _setHeapBtnsDisabled(disabled){
    var b1=document.getElementById('set-heap-btn'),b2=document.getElementById('set-heap-apply-btn');
    if(b1)b1.disabled=disabled;
    if(b2)b2.disabled=disabled;
}
async function setTakHeap(){
    var msgEl=document.getElementById('set-heap-msg');
    _setHeapBtnsDisabled(true);
    if(msgEl)msgEl.textContent='Setting…';
    try{
        var r=await fetch('/api/takserver/set-heap',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({})});
        var d=await r.json();
        if(d.success){
            if(msgEl){msgEl.style.color='var(--green)';msgEl.textContent=d.message||'Heap set; TAK Server restarting.';}
            setTimeout(function(){window.location.reload();},3000);
        }else{
            if(msgEl){msgEl.style.color='var(--red)';msgEl.textContent=d.error||'Failed';}
            _setHeapBtnsDisabled(false);
        }
    }catch(e){
        if(msgEl){msgEl.style.color='var(--red)';msgEl.textContent='Error: '+e.message;}
        _setHeapBtnsDisabled(false);
    }
}
async function setTakHeapCustom(){
    var input=document.getElementById('heap-custom-gb');
    var msgEl=document.getElementById('set-heap-msg');
    if(!input){return;}
    var gb=parseInt(input.value,10);
    if(isNaN(gb)||gb<2||gb>64){if(msgEl){msgEl.style.color='var(--red)';msgEl.textContent='Enter a value between 2 and 64 GB';}return;}
    _setHeapBtnsDisabled(true);
    if(msgEl)msgEl.textContent='Setting '+gb+' GB…';
    try{
        var r=await fetch('/api/takserver/set-heap',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({heap_gb:gb})});
        var d=await r.json();
        if(d.success){
            if(msgEl){msgEl.style.color='var(--green)';msgEl.textContent=d.message||'Heap set; TAK Server restarting.';}
            setTimeout(function(){window.location.reload();},3000);
        }else{
            if(msgEl){msgEl.style.color='var(--red)';msgEl.textContent=d.error||'Failed';}
            _setHeapBtnsDisabled(false);
        }
    }catch(e){
        if(msgEl){msgEl.style.color='var(--red)';msgEl.textContent='Error: '+e.message;}
        _setHeapBtnsDisabled(false);
    }
}

var _pkgLocked=null;
async function togglePkgLock(){
    var btn=document.getElementById('pkg-lock-btn');
    var label=document.getElementById('pkg-lock-status-label');
    if(!btn||btn.disabled)return;
    var isUnlock=_pkgLocked;
    btn.disabled=true;
    btn.style.opacity='0.7';
    btn.textContent=isUnlock?'Unlocking...':'Locking...';
    if(label)label.innerHTML='<span style="color:var(--text-dim)">…</span>';
    var d;
    try{
        var endpoint=isUnlock?'/api/takserver/unpin-packages':'/api/takserver/pin-packages';
        var r=await fetch(endpoint,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({})});
        var text=await r.text();
        try{d=JSON.parse(text);}catch(_){ d={success:false,message:r.ok?'Invalid response':('HTTP '+r.status)}; }
        if(!r.ok&&d.message===undefined){ d.message='HTTP '+r.status; }
        if(d.success){ await checkPkgLockStatus(); }
        else{
            var msg=(d.message||(d.results&&JSON.stringify(d.results))||'Unlock failed');
            if(label)label.innerHTML='<span style="color:var(--red);font-size:11px">'+escapeHtml(String(msg))+'</span>';
            alert('Failed: '+msg);
            btn.innerHTML='<span class="material-symbols-outlined" style="font-size:18px;vertical-align:middle">lock</span> Unlock';
        }
    }catch(e){
        d=null;
        if(label)label.innerHTML='<span style="color:var(--red);font-size:11px">Error: '+escapeHtml(e.message)+'</span>';
        alert('Error: '+e.message);
        btn.innerHTML='<span class="material-symbols-outlined" style="font-size:18px;vertical-align:middle">lock</span> Unlock';
    }
    btn.disabled=false;
    btn.style.opacity='1';
    if(d&&d.success) renderPkgLock();
}
/* ops #827: escapes & < > " ' so the result is safe in text and in a quoted attribute */
function escapeHtml(s){return String(s==null?'':s).replace(/[&<>"']/g,function(c){return {'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
// ops #897: a value as an argument of an inline handler (onclick="f(...)"). JSON makes the
// JavaScript string, escapeHtml makes it safe in the attribute. Never build the quotes by hand.
function jsArg(v){return escapeHtml(JSON.stringify(v==null?'':String(v)));}
function renderPkgLock(){
    var btn=document.getElementById('pkg-lock-btn');
    var label=document.getElementById('pkg-lock-status-label');
    if(!btn)return;
    if(_pkgLocked){
        btn.innerHTML='<span class="material-symbols-outlined" style="font-size:18px;vertical-align:middle">lock</span> Unlock';
        if(label)label.innerHTML='<span style="color:var(--success)">Locked — auto-updates blocked</span>'+( _pkgLockBreakdown ? '<span style="display:block;font-size:10px;color:var(--text-dim);margin-top:2px">'+escapeHtml(_pkgLockBreakdown)+'</span>' : '');
    }else{
        btn.innerHTML='<span class="material-symbols-outlined" style="font-size:18px;vertical-align:middle">lock_open_right</span> Lock';
        if(label)label.innerHTML='<span style="color:var(--text-dim)">Unlocked — auto-updates active</span>'+( _pkgLockBreakdown ? '<span style="display:block;font-size:10px;color:var(--text-dim);margin-top:2px">'+escapeHtml(_pkgLockBreakdown)+'</span>' : '');
    }
}
var _pkgLockBreakdown=null;
async function checkPkgLockStatus(){
    var btn=document.getElementById('pkg-lock-btn');
    if(!btn)return;
    try{
        var r=await fetch('/api/takserver/pin-packages/status');
        var d=await r.json();
        _pkgLocked=d.pinned;
        _pkgLockBreakdown=d.breakdown||null;
        renderPkgLock();
    }catch(e){_pkgLocked=false;_pkgLockBreakdown=null;renderPkgLock();}
}
if(document.getElementById('pkg-lock-btn')){checkPkgLockStatus();}

async function takUpdateConfig(){
    var btn=document.getElementById('tak-update-config-btn');
    if(!btn)return;
    if(btn.disabled)return;
    btn.disabled=true;
    btn.style.opacity='0.6';
    var origText=btn.textContent;
    btn.textContent='Updating...';
    try{
        var r=await fetch('/api/takserver/update-config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({})});
        var d=await r.json();
        if(d.error){
            alert(d.error);
            btn.disabled=false;
            btn.style.opacity='1';
            btn.textContent=origText;
            return;
        }
        btn.textContent='Update started...';
        function poll(){
            fetch('/api/takserver/update-config/status').then(function(res){return res.json();}).then(function(st){
                if(!st.running){
                    if(st.error){
                        alert('Update config failed: '+(st.message||'Unknown error'));
                    }else{
                        btn.textContent='Done — reloading';
                        setTimeout(function(){window.location.reload();},1500);
                        return;
                    }
                    btn.disabled=false;
                    btn.style.opacity='1';
                    btn.textContent=origText;
                }else{
                    setTimeout(poll,1500);
                }
            }).catch(function(){
                btn.disabled=false;
                btn.style.opacity='1';
                btn.textContent=origText;
            });
        }
        setTimeout(poll,2000);
    }catch(e){
        alert('Failed: '+e.message);
        btn.disabled=false;
        btn.style.opacity='1';
        btn.textContent=origText;
    }
}

async function connectLdap(){
    var btn=document.getElementById('connect-ldap-btn');
    var msg=document.getElementById('connect-ldap-msg');
    if(btn){btn.disabled=true;btn.textContent='Connecting...';btn.style.opacity='0.7';}
    if(msg){msg.textContent='';msg.style.color='var(--text-secondary)';}
    try{
        var r=await fetch('/api/takserver/connect-ldap',{method:'POST',headers:{'Content-Type':'application/json'}});
        var d=await r.json();
        if(d.success){if(msg){msg.textContent=d.message||'Done.';msg.style.color='var(--green)';} alert(d.message||'LDAP connected. TAK Server restarted.');setTimeout(function(){window.location.reload();},500);}
        else{if(msg){msg.textContent=d.message||'Failed';msg.style.color='var(--red)';} if(btn){btn.disabled=false;btn.textContent='Connect TAK Server to LDAP';btn.style.opacity='1';}}
    }
    catch(e){if(msg){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';} if(btn){btn.disabled=false;btn.textContent='Connect TAK Server to LDAP';btn.style.opacity='1';}}
}

(function(){
    if(sessionStorage.getItem('tak_just_started')==='1'){
        sessionStorage.removeItem('tak_just_started');
        var notice=document.createElement('div');
        notice.style.cssText='background:rgba(59,130,246,0.1);border:1px solid var(--border);border-radius:10px;padding:16px;margin-bottom:20px;text-align:center;font-family:JetBrains Mono,monospace;font-size:13px;color:#06b6d4;transition:opacity 1s';
        notice.textContent='\u23f3 TAK Server needs ~5 minutes to fully initialize before WebGUI login will work.';
        var main=document.querySelector('main');
        var banner=document.getElementById('status-banner');
        if(banner&&banner.nextSibling)main.insertBefore(notice,banner.nextSibling);
        else if(main)main.appendChild(notice);
        setTimeout(function(){notice.style.opacity='0';setTimeout(function(){notice.remove()},1000)},30000);
    }
})();

(function(){
    if(document.getElementById('upload-area')){
        updateUploadHint();
        updateDeployModeFirstHint();
        var single=document.getElementById('dep_mode_single');
        var split=document.getElementById('dep_mode_split');
        if(single)single.addEventListener('change',function(){toggleTwoServerPanel();updateUploadHint();updateDeployModeFirstHint();});
        if(split)split.addEventListener('change',function(){toggleTwoServerPanel();updateUploadHint();updateDeployModeFirstHint();});
        var extdb=document.getElementById('dep_mode_external_db');
        if(extdb)extdb.addEventListener('change',function(){toggleTwoServerPanel();updateUploadHint();updateDeployModeFirstHint();});
        loadTakDeploymentConfig();
        fetch('/api/upload/takserver/existing').then(r=>r.json()).then(d=>{
            var hasAny=(d.packages&&d.packages.length)||d.gpg_key||d.policy;
            if(hasAny){
                if(d.packages)uploadedFiles.packages=d.packages.slice();
                if(d.gpg_key)uploadedFiles.gpg_key=d.gpg_key;
                if(d.policy)uploadedFiles.policy=d.policy;
                var pa=document.getElementById('progress-area');
                var mode=getTakDeploymentMode();
                (d.packages||[]).forEach(function(p){var eid='existing-'+p.filename.replace(/[^a-zA-Z0-9]/g,'_');var nl=p.filename.toLowerCase();var isSplit=nl.indexOf('-database')!==-1||nl.indexOf('-core')!==-1;var wrong=mode!=='two_server'&&isSplit;var statusColor=wrong?'var(--yellow)':'var(--green)';var statusText=wrong?'\u26a0 wrong package for one-server':'\u2713';pa.insertAdjacentHTML('beforeend','<div class="progress-item" id="'+eid+'"><div style="display:flex;justify-content:space-between;align-items:center"><span style="font-family:JetBrains Mono,monospace;font-size:13px;color:var(--text-secondary)">'+p.filename+' ('+p.size_mb+' MB)</span><span style="font-family:JetBrains Mono,monospace;font-size:12px;color:'+statusColor+'">'+statusText+' <span class="remove-upload-btn" data-fn="'+p.filename+'" data-elid="'+eid+'" style="color:var(--red);cursor:pointer;margin-left:4px" title="Remove">\u2717</span></span></div><div class="progress-bar-outer"><div class="progress-bar-inner" style="width:100%;background:'+statusColor+'"></div></div></div>')});
                if(d.gpg_key){pa.insertAdjacentHTML('beforeend','<div class="progress-item"><div style="display:flex;justify-content:space-between;align-items:center"><span style="font-family:JetBrains Mono,monospace;font-size:13px;color:var(--text-secondary)">'+d.gpg_key.filename+'</span><span style="font-family:JetBrains Mono,monospace;font-size:12px;color:var(--green)">\u2713 uploaded</span></div><div class="progress-bar-outer"><div class="progress-bar-inner" style="width:100%;background:var(--green)"></div></div></div>')}
                if(d.policy){pa.insertAdjacentHTML('beforeend','<div class="progress-item"><div style="display:flex;justify-content:space-between;align-items:center"><span style="font-family:JetBrains Mono,monospace;font-size:13px;color:var(--text-secondary)">'+d.policy.filename+'</span><span style="font-family:JetBrains Mono,monospace;font-size:12px;color:var(--green)">\u2713 uploaded</span></div><div class="progress-bar-outer"><div class="progress-bar-inner" style="width:100%;background:var(--green)"></div></div></div>')}
                pa.querySelectorAll('.remove-upload-btn').forEach(function(btn){btn.onclick=function(ev){ev.stopPropagation();removeFile(btn.getAttribute('data-fn'),btn.getAttribute('data-elid'))}});
                var a=document.getElementById('upload-area');if(a){a.style.maxHeight='120px';a.style.padding='20px';var ic=a.querySelector('.upload-icon');if(ic)ic.style.display='none'}
                updateUploadSummary();
                applyUploadsModeDetection();
            }
        }).catch(function(){});
    }
})();

async function takUninstall(){
    document.getElementById('tak-uninstall-modal').classList.add('open');
}
async function doUninstallTak(){
    var pw=document.getElementById('tak-uninstall-password').value;
    if(!pw){document.getElementById('tak-uninstall-msg').textContent='Please enter your password';return;}
    var msgEl=document.getElementById('tak-uninstall-msg');
    var progressEl=document.getElementById('tak-uninstall-progress');
    var cancelBtn=document.getElementById('tak-uninstall-cancel');
    var confirmBtn=document.getElementById('tak-uninstall-confirm');
    msgEl.textContent='';
    progressEl.style.display='flex';
    progressEl.innerHTML='<span class="uninstall-spinner"></span><span>Uninstalling...</span>';
    confirmBtn.disabled=true;
    cancelBtn.disabled=true;
    try{
        var r=await fetch('/api/takserver/uninstall',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw})});
        var d=await r.json();
        if(d.success){
            progressEl.innerHTML='<span class="uninstall-spinner"></span><span>Done. Reloading...</span>';
            setTimeout(function(){window.location.href='/takserver';},800);
        }else{
            msgEl.textContent=d.error||'Uninstall failed';
            progressEl.style.display='none';
            progressEl.innerHTML='';
            confirmBtn.disabled=false;
            cancelBtn.disabled=false;
        }
    }catch(e){
        msgEl.textContent='Request failed: '+e.message;
        progressEl.style.display='none';
        progressEl.innerHTML='';
        confirmBtn.disabled=false;
        cancelBtn.disabled=false;
    }
}

async function cancelDeploy(){
    if(!confirm('Cancel the deployment? You can redeploy after.'))return;
    try{const r=await fetch('/api/deploy/cancel',{method:'POST',headers:{'Content-Type':'application/json'}});const d=await r.json();if(d.success){window.location.href='/takserver'}else{alert('Error: '+(d.error||'Unknown'))}}
    catch(e){alert('Failed: '+e.message)}
}

let uploadedFiles={packages:[],gpg_key:null,policy:null};
let uploadsInProgress=0;
let takDeploymentConfigCache=null;

function handleDragOver(e){e.preventDefault();document.getElementById('upload-area').classList.add('dragover')}
function handleDragLeave(e){document.getElementById('upload-area').classList.remove('dragover')}
function handleDrop(e){e.preventDefault();document.getElementById('upload-area').classList.remove('dragover');queueFiles(e.dataTransfer.files)}
function handleFileSelect(e){queueFiles(e.target.files);e.target.value=''}
function handleAddMore(e){queueFiles(e.target.files);e.target.value=''}

function formatSize(b){if(b<1024)return b+' B';if(b<1024*1024)return(b/1024).toFixed(1)+' KB';if(b<1024*1024*1024)return(b/(1024*1024)).toFixed(1)+' MB';return(b/(1024*1024*1024)).toFixed(2)+' GB'}

async function removeFile(fn,elId){
    try{await fetch('/api/upload/takserver/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({filename:fn})})}catch(e){}
    var el=document.getElementById(elId);if(el)el.remove();
    if(uploadedFiles.packages)uploadedFiles.packages=uploadedFiles.packages.filter(function(p){return p.filename!==fn});
    if(uploadedFiles.gpg_key&&uploadedFiles.gpg_key.filename===fn)uploadedFiles.gpg_key=null;
    if(uploadedFiles.policy&&uploadedFiles.policy.filename===fn)uploadedFiles.policy=null;
    updateUploadSummary();
}

function queueFiles(fl){
    const a=document.getElementById('upload-area');if(a){a.style.maxHeight='120px';a.style.padding='20px';const ic=a.querySelector('.upload-icon');if(ic)ic.style.display='none'}
    for(const f of fl){
        var isDupe=false;
        if(uploadedFiles.packages&&uploadedFiles.packages.some(function(p){return p.filename===f.name}))isDupe=true;
        if(uploadedFiles.gpg_key&&uploadedFiles.gpg_key.filename===f.name)isDupe=true;
        if(uploadedFiles.policy&&uploadedFiles.policy.filename===f.name)isDupe=true;
        if(isDupe){var pa=document.getElementById('progress-area');pa.insertAdjacentHTML('beforeend','<div class="progress-item" style="opacity:0.6"><span style="font-family:JetBrains Mono,monospace;font-size:13px;color:var(--yellow)">\u26a0 '+f.name+' already uploaded - skipped</span></div>');continue}
        uploadFile(f);
    }
}

function uploadFile(file){
    uploadsInProgress++;
    const pa=document.getElementById('progress-area');
    const id='u-'+Date.now()+'-'+Math.random().toString(36).substr(2,5);
    var row=document.createElement('div');row.className='progress-item';row.id=id;
    var top=document.createElement('div');top.style.cssText='display:flex;justify-content:space-between;align-items:center';
    var lbl=document.createElement('span');lbl.style.cssText='font-family:JetBrains Mono,monospace;font-size:13px;color:var(--text-secondary)';lbl.textContent=file.name+' ('+formatSize(file.size)+')';
    var right=document.createElement('span');right.style.cssText='display:flex;align-items:center;gap:8px';
    var pct=document.createElement('span');pct.id=id+'-pct';pct.style.cssText='font-family:JetBrains Mono,monospace;font-size:12px;color:var(--cyan)';pct.textContent='0%';
    var cancelBtn=document.createElement('span');cancelBtn.id=id+'-cancel';cancelBtn.textContent='\u2717';cancelBtn.style.cssText='color:var(--red);cursor:pointer;font-size:14px';cancelBtn.title='Cancel upload';
    right.appendChild(pct);right.appendChild(cancelBtn);top.appendChild(lbl);top.appendChild(right);
    var barOuter=document.createElement('div');barOuter.className='progress-bar-outer';
    var barInner=document.createElement('div');barInner.className='progress-bar-inner';barInner.id=id+'-bar';barInner.style.width='0%';
    barOuter.appendChild(barInner);row.appendChild(top);row.appendChild(barOuter);pa.appendChild(row);
    const fd=new FormData();fd.append('files',file);
    const xhr=new XMLHttpRequest();
    window['xhr_'+id]=xhr;
    cancelBtn.onclick=function(){cancelUpload(id)};
    xhr.upload.onprogress=(e)=>{if(e.lengthComputable){const p=Math.round((e.loaded/e.total)*100);document.getElementById(id+'-bar').style.width=p+'%';document.getElementById(id+'-pct').textContent=p+'%'}};
    xhr.onload=()=>{
        delete window['xhr_'+id];
        const bar=document.getElementById(id+'-bar');const pc=document.getElementById(id+'-pct');bar.style.width='100%';
        var cb=document.getElementById(id+'-cancel');if(cb)cb.remove();
        if(xhr.status===200){
            const d=JSON.parse(xhr.responseText);
            if(d.gpg_key)uploadedFiles.gpg_key=d.gpg_key;if(d.policy)uploadedFiles.policy=d.policy;
            var mode=getTakDeploymentMode();
            function allowed(p){var n=(p.filename||'').toLowerCase();var hasCore=n.indexOf('core')!==-1;var hasDb=n.indexOf('database')!==-1;if(mode==='two_server')return hasCore||hasDb;return !hasCore&&!hasDb;}
            // v10.0.1: immediate platform/arch validation — wrong package type for
            // this box is rejected inline at upload time (same UX as the core/db
            // split check), and the bad file is deleted from the upload store.
            var _ua=document.getElementById('upload-area')||{};
            var _arch=(_ua.getAttribute&&_ua.getAttribute('data-arch'))||'';
            var _os=(_ua.getAttribute&&_ua.getAttribute('data-os-type'))||'';
            function platformPkgError(p){
                var n=(p.filename||'').toLowerCase();
                var t=(p.pkg_type||'').toLowerCase();
                if(!t){t=n.indexOf('.zip')!==-1?'docker':n.indexOf('.rpm')!==-1?'rpm':n.indexOf('.deb')!==-1?'deb':'';}
                if(_arch==='arm64'){if(t!=='docker')return 'arm64 runs TAK in a container — upload the takserver-docker-X.X.zip from tak.gov (.deb/.rpm are amd64-only).';return null;}
                if(_os.indexOf('rocky')!==-1||_os.indexOf('rhel')!==-1){if(t!=='rpm')return 'Rocky/RHEL needs the native takserver .rpm'+(t==='docker'?' — the docker .zip is the arm64 path':'')+'. Download takserver-X.X.noarch.rpm from tak.gov.';return null;}
                if(_os.indexOf('ubuntu')!==-1){if(t!=='deb')return 'Ubuntu needs the native takserver .deb'+(t==='docker'?' — the docker .zip is the arm64 path':'')+'. Download takserver_X.X_all.deb from tak.gov.';return null;}
                return null;
            }
            function reject(msg,fn){bar.style.background='var(--red)';pc.style.color='var(--red)';pc.textContent=msg;var xBtn=document.createElement('span');xBtn.textContent=' \u2717';xBtn.style.cssText='color:var(--red);cursor:pointer;margin-left:8px;opacity:0.7';xBtn.title='Dismiss';xBtn.onclick=function(ev){ev.stopPropagation();var row=document.getElementById(id);if(row)row.remove()};pc.appendChild(xBtn);if(fn){fetch('/api/upload/takserver/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({filename:fn})}).catch(function(){})}}
            var added=0;
            if(d.packages&&d.packages.length){d.packages.forEach(function(p){var pErr=platformPkgError(p);if(pErr){reject(pErr,p.filename);return;}if(!allowed(p)){reject(mode==='two_server'?'Split deploy: only core and database .deb accepted.':'Wrong package — this is a split package (database/core only). Upload the single takserver .deb instead.',p.filename);return;}if(!uploadedFiles.packages.some(function(x){return x.filename===p.filename})){uploadedFiles.packages.push(p);added++;}});}
            else if(d.package){var p=d.package;var pErr=platformPkgError(p);if(pErr){reject(pErr,p.filename);}else if(!allowed(p)){reject(mode==='two_server'?'Split deploy: only core and database .deb accepted.':'Wrong package — this is a split package (database/core only). Upload the single takserver .deb instead.',p.filename);}else if(!uploadedFiles.packages.some(function(x){return x.filename===p.filename})){uploadedFiles.packages.push({filename:p.filename,filepath:p.filepath,size_mb:p.size_mb});added++;}}
            if(added>0||(d.gpg_key||d.policy)){bar.style.background='var(--green)';pc.style.color='var(--green)';var rBtn=document.createElement('span');rBtn.textContent=' \u2717';rBtn.style.cssText='color:var(--red);cursor:pointer;margin-left:8px';rBtn.title='Remove';rBtn.onclick=function(ev){ev.stopPropagation();removeFile(file.name,id)};pc.textContent='\u2713 ';pc.appendChild(rBtn);updateUploadSummary();applyUploadsModeDetection();}
        }
        else{
            // Non-200 (e.g. backend platform gate rejected the package). Surface the
            // server's error message + a dismiss \u2717 instead of a bare red line.
            var _emsg='Upload rejected';
            try{var _ed=JSON.parse(xhr.responseText);if(_ed&&_ed.error)_emsg=_ed.error;}catch(_e){}
            bar.style.background='var(--red)';pc.style.color='var(--red)';
            lbl.innerHTML=file.name+' \u2014 <span style="color:var(--red)">'+_emsg+'</span>';
            pc.textContent='\u2717';
            var _xb=document.createElement('span');_xb.textContent=' \u2717';_xb.style.cssText='color:var(--red);cursor:pointer;margin-left:8px;opacity:0.8';_xb.title='Dismiss';_xb.onclick=function(ev){ev.stopPropagation();var _rr=document.getElementById(id);if(_rr)_rr.remove()};pc.appendChild(_xb);
        }
        uploadsInProgress--;if(uploadsInProgress===0)updateUploadSummary()
    };
    xhr.onerror=()=>{delete window['xhr_'+id];document.getElementById(id+'-bar').style.background='var(--red)';document.getElementById(id+'-pct').textContent='\u2717';uploadsInProgress--;if(uploadsInProgress===0)updateUploadSummary()};
    xhr.onabort=()=>{delete window['xhr_'+id];uploadsInProgress--};
    xhr.ontimeout=()=>{delete window['xhr_'+id];document.getElementById(id+'-bar').style.background='var(--red)';document.getElementById(id+'-pct').textContent='Timeout';uploadsInProgress--;if(uploadsInProgress===0)updateUploadSummary()};
    xhr.timeout=1800000;
    xhr.open('POST','/api/upload/takserver');xhr.send(fd);
}

function cancelUpload(id){
    var xhr=window['xhr_'+id];
    if(xhr){xhr.abort();delete window['xhr_'+id]}
    var el=document.getElementById(id);if(el)el.remove();
}

function updateUploadSummary(){
    const r=document.getElementById('upload-results');const fl=document.getElementById('upload-files-list');r.style.display='block';
    let h='';
    (uploadedFiles.packages||[]).forEach(function(p){var sid='sum-'+p.filename.replace(/[^a-zA-Z0-9]/g,'_');h+='<div id="'+sid+'" style="margin-bottom:8px;display:flex;align-items:center;gap:8px">✓ <span style="color:var(--green)">'+p.filename+'</span> <span style="color:var(--text-dim)">('+p.size_mb+' MB)</span><span class="sum-remove-btn" data-fn="'+p.filename+'" data-sid="'+sid+'" style="color:var(--red);cursor:pointer;font-size:14px" title="Remove file">\u2717</span></div>'});
    if(uploadedFiles.gpg_key){var gid='sum-gpg';h+='<div id="'+gid+'" style="margin-bottom:8px;display:flex;align-items:center;gap:8px">✓ <span style="color:var(--green)">'+uploadedFiles.gpg_key.filename+'</span> <span style="color:var(--text-dim)">(GPG key)</span><span class="sum-remove-btn" data-fn="'+uploadedFiles.gpg_key.filename+'" data-sid="'+gid+'" style="color:var(--red);cursor:pointer;font-size:14px" title="Remove file">\u2717</span></div>'}
    if(uploadedFiles.policy){var pid='sum-pol';h+='<div id="'+pid+'" style="margin-bottom:8px;display:flex;align-items:center;gap:8px">✓ <span style="color:var(--green)">'+uploadedFiles.policy.filename+'</span> <span style="color:var(--text-dim)">(policy)</span><span class="sum-remove-btn" data-fn="'+uploadedFiles.policy.filename+'" data-sid="'+pid+'" style="color:var(--red);cursor:pointer;font-size:14px" title="Remove file">\u2717</span></div>'}
    if(uploadedFiles.gpg_key&&uploadedFiles.policy)h+='<div style="margin-top:12px;color:var(--green)">🔐 GPG verification enabled</div>';
    else if(!uploadedFiles.gpg_key&&!uploadedFiles.policy)h+='<div style="margin-top:12px;color:var(--text-dim)">\u2139 No GPG key/policy - verification will be skipped</div>';
    else h+='<div style="margin-top:12px;color:var(--yellow)">\u26a0 Need both GPG key + policy for verification</div>';
    fl.innerHTML=h;
    fl.querySelectorAll('.sum-remove-btn').forEach(function(btn){btn.onclick=function(ev){ev.stopPropagation();removeFile(btn.getAttribute('data-fn'),btn.getAttribute('data-sid'))}});
    if(uploadedFiles.packages&&uploadedFiles.packages.length)document.getElementById('deploy-btn-area').style.display='block';
}

function showDeployConfig(){
    var validation=validateUploadsForMode();
    if(!validation.ok){alert(validation.message);return;}
    const ua=document.getElementById('upload-area');const pa=document.getElementById('progress-area');const ur=document.getElementById('upload-results');
    if(ua)ua.style.display='none';if(pa)pa.style.display='none';if(ur)ur.style.display='none';
    const main=document.querySelector('.main');
    main.querySelectorAll('.section-title').forEach(t=>{if(t.textContent.includes('Deploy'))t.remove()});
    const cd=document.createElement('div');
    cd.innerHTML=[
      '<div class="section-title">Configure Deployment</div>',
      '<div style="background:var(--bg-card);border:1px solid var(--border);border-radius:12px;padding:28px;margin-bottom:20px">',
      '<div style="font-family:\'JetBrains Mono\',monospace;font-size:13px;color:var(--text-dim);margin-bottom:20px;text-transform:uppercase;letter-spacing:1px;font-weight:600">Certificate Information <span style="color:var(--red);font-size:10px;margin-left:8px">ALL FIELDS REQUIRED</span></div>',
      '<div class="grid-2">',
      '<div class="form-field"><label>Country (2 letters)</label><input type="text" id="cert_country" placeholder="US" maxlength="2" style="text-transform:uppercase" pattern="[A-Za-z0-9 \'()+,\\-./:=?]*" title="No underscores, @, #, ! — only letters, numbers, spaces, and basic punctuation"></div>',
      '<div class="form-field"><label>State/Province</label><input type="text" id="cert_state" placeholder="CA" style="text-transform:uppercase" pattern="[A-Za-z0-9 \'()+,\\-./:=?]*" title="No underscores, @, #, ! — only letters, numbers, spaces, and basic punctuation"></div>',
      '<div class="form-field"><label>City</label><input type="text" id="cert_city" placeholder="SACRAMENTO" style="text-transform:uppercase" pattern="[A-Za-z0-9 \'()+,\\-./:=?]*" title="No underscores, @, #, ! — only letters, numbers, spaces, and basic punctuation"></div>',
      '<div class="form-field"><label>Organization</label><input type="text" id="cert_org" placeholder="MYAGENCY" style="text-transform:uppercase" pattern="[A-Za-z0-9 \'()+,\\-./:=?]*" title="No underscores, @, #, ! — only letters, numbers, spaces, and basic punctuation"></div>',
      '<div class="form-field"><label>Organizational Unit</label><input type="text" id="cert_ou" placeholder="IT" style="text-transform:uppercase" pattern="[A-Za-z0-9 \'()+,\\-./:=?]*" title="No underscores, @, #, ! — only letters, numbers, spaces, and basic punctuation"></div>',
      '</div>',
      '<div style="font-family:\'JetBrains Mono\',monospace;font-size:13px;color:var(--text-dim);margin:24px 0 20px;text-transform:uppercase;letter-spacing:1px;font-weight:600">Certificate Authority Names</div>',
      '<div class="grid-2">',
      '<div class="form-field"><label>Root CA Name</label><input type="text" id="root_ca_name" placeholder="ROOT-CA-01" style="text-transform:uppercase"><div id="root_ca_name-check" style="font-family:\'JetBrains Mono\',monospace;font-size:12px;margin-top:8px"></div></div>',
      '<div class="form-field"><label>Intermediate CA Name</label><input type="text" id="intermediate_ca_name" placeholder="INTERMEDIATE-CA-01" style="text-transform:uppercase"><div id="intermediate_ca_name-check" style="font-family:\'JetBrains Mono\',monospace;font-size:12px;margin-top:8px"></div></div>',
      '</div>',
      '<div id="server-cert-signer-box" style="margin-top:20px;padding:16px 18px;border:2px solid var(--cyan);border-radius:10px;background:rgba(34,211,238,0.06)">',
      '<div style="font-family:\'JetBrains Mono\',monospace;font-size:13px;color:var(--cyan);text-transform:uppercase;letter-spacing:1px;font-weight:600;margin-bottom:6px">Sign the TAK Server certificate with — choose one</div>',
      '<div style="font-size:12px;color:var(--text-dim);margin-bottom:12px">This decides what happens to devices when you rotate the intermediate CA later. You can switch either way afterwards on the TAK Server page.</div>',
      '<div style="display:flex;flex-direction:column;gap:8px">',
      '<label style="display:flex;align-items:flex-start;gap:10px;padding:10px 12px;border:1px solid var(--border);border-radius:8px;cursor:pointer;color:var(--text-secondary);font-size:14px"><input type="radio" name="server_cert_signer" value="root" style="width:18px;height:18px;margin-top:1px;accent-color:var(--cyan)"><span><span style="color:var(--text-primary);font-weight:600">Root CA (recommended)</span><br><span style="color:var(--text-dim);font-size:12px">Rotating the intermediate CA later does not disconnect devices: they keep connecting while users move to the new CA over 30 days.</span></span></label>',
      '<label style="display:flex;align-items:flex-start;gap:10px;padding:10px 12px;border:1px solid var(--border);border-radius:8px;cursor:pointer;color:var(--text-secondary);font-size:14px"><input type="radio" name="server_cert_signer" value="intermediate" style="width:18px;height:18px;margin-top:1px;accent-color:var(--cyan)"><span><span style="color:var(--text-primary);font-weight:600">Intermediate CA (TAK Server default)</span><br><span style="color:var(--text-dim);font-size:12px">Rotating the intermediate CA later disconnects every device until it scans a new QR code.</span></span></label>',
      '</div></div>',
      '<div style="font-family:\'JetBrains Mono\',monospace;font-size:13px;color:var(--text-dim);margin:24px 0 20px;text-transform:uppercase;letter-spacing:1px;font-weight:600">Certificate validity (days)</div>',
      '<div class="grid-2" style="margin-bottom:8px">',
      '<div class="form-field"><label>Intermediate CA validity (days)</label><input type="number" id="intermediate_ca_validity_days" placeholder="730" min="1" max="3652" value="730" style="width:120px"> <span style="font-size:11px;color:var(--text-dim)">Default 730 (2 years)</span></div>',
      '<div class="form-field"><label>Issued cert validity (days)</label><input type="number" id="issued_cert_validity_days" placeholder="Same as intermediate" min="1" max="3652" style="width:120px"> <span style="font-size:11px;color:var(--text-dim)">Blank = same. Shorten anytime in Certificate signing.</span></div>',
      '</div>',
      '<div style="font-family:\'JetBrains Mono\',monospace;font-size:13px;color:var(--text-dim);margin:24px 0 20px;text-transform:uppercase;letter-spacing:1px;font-weight:600">Certificate password</div>',
      '<div class="form-field" style="margin-bottom:8px"><label>Keystore / truststore password</label><div style="position:relative;display:inline-block"><input type="password" id="cert_password" placeholder="atakatak (default)" autocomplete="new-password" style="width:240px;padding:8px 56px 8px 12px;background:#0a0e1a;border:1px solid var(--border);border-radius:8px;color:var(--text-primary);font-family:\'JetBrains Mono\',monospace;font-size:12px"><button type="button" id="cert-password-toggle" onclick="toggleSinglePassword(\'cert_password\',\'cert-password-toggle\')" style="position:absolute;right:10px;top:50%;transform:translateY(-50%);background:none;border:none;color:var(--text-dim);cursor:pointer;font-size:12px;font-family:JetBrains Mono,monospace">show</button></div> <span style="font-size:11px;color:var(--text-dim)">Leave blank to use default atakatak. Used for CA keystores and CoreConfig. Allowed: letters, digits and ! @ # % ^ + = _ . , : -.</span></div>',
      '<div style="font-family:\'JetBrains Mono\',monospace;font-size:13px;color:var(--text-dim);margin:24px 0 20px;text-transform:uppercase;letter-spacing:1px;font-weight:600">WebTAK Options (Port 8446)</div>',
      '<div style="display:flex;flex-direction:column;gap:14px">',
      '<label style="display:flex;align-items:center;gap:10px;color:var(--text-secondary);cursor:pointer;font-size:14px"><input type="checkbox" id="enable_admin_ui" onchange="toggleWebadminPassword()" style="width:18px;height:18px;accent-color:var(--accent)"> Enable Admin UI <span style="color:var(--text-dim);font-size:12px">- Browser admin (no cert needed)</span></label>',
      '<label style="display:flex;align-items:center;gap:10px;color:var(--text-secondary);cursor:pointer;font-size:14px"><input type="checkbox" id="enable_webtak" style="width:18px;height:18px;accent-color:var(--accent)"> Enable WebTAK <span style="color:var(--text-dim);font-size:12px">- Browser-based TAK client</span></label>',
      '</div>',
      '<div id="webadmin-password-area" style="display:none;margin-top:20px;background:rgba(59,130,246,0.05);border:1px solid var(--border);border-radius:10px;padding:18px">',
      '<div style="font-family:\'JetBrains Mono\',monospace;font-size:12px;color:var(--text-dim);margin-bottom:12px">Set a password for <span style="color:var(--cyan)">webadmin</span> user on port 8446</div>',
      '<div class="form-field" style="margin-bottom:12px"><label>WebAdmin Password</label><div style="position:relative"><input type="password" id="webadmin_password" placeholder="Min 15 chars: upper, lower, number, special"><button type="button" onclick="toggleShowPassword()" id="pw-toggle" style="position:absolute;right:10px;top:50%;transform:translateY(-50%);background:none;border:none;color:var(--text-dim);cursor:pointer;font-size:13px;font-family:JetBrains Mono,monospace">show</button></div></div>',
      '<div class="form-field" style="margin-bottom:12px"><label>Confirm Password</label><input type="password" id="webadmin_password_confirm" placeholder="Re-enter password"></div>',
      '<div id="password-match" style="font-family:\'JetBrains Mono\',monospace;font-size:12px;margin-bottom:8px"></div>',
      '<div style="font-family:\'JetBrains Mono\',monospace;font-size:11px;color:var(--text-dim)">15+ characters, 1 uppercase, 1 lowercase, 1 number, 1 special character</div>',
      '<div id="password-validation" style="font-family:\'JetBrains Mono\',monospace;font-size:12px;margin-top:8px"></div>',
      '</div>',
      '<div style="margin-top:28px;text-align:center"><button onclick="startDeploy()" id="deploy-btn" style="padding:14px 48px;background:linear-gradient(135deg,#1e40af,#0e7490);color:#fff;border:none;border-radius:10px;font-family:\'DM Sans\',sans-serif;font-size:16px;font-weight:600;cursor:pointer">\uD83D\uDE80 Deploy TAK Server</button></div>',
      '</div>',
      '<div id="deploy-log-area" style="display:none"><div class="section-title">Deployment Log</div><div id="deploy-log" style="background:#0c0f1a;border:1px solid var(--border);border-radius:12px;padding:20px;font-family:\'JetBrains Mono\',monospace;font-size:12px;color:var(--text-secondary);max-height:500px;overflow-y:auto;line-height:1.7;white-space:pre-wrap"></div></div>',
      '<div id="cert-download-area" style="display:none;margin-top:20px"><div class="section-title">Download Certificates</div><div style="background:var(--bg-card);border:1px solid var(--border);border-radius:12px;padding:24px"><div class="cert-downloads"><a href="/api/download/admin-cert" class="cert-btn cert-btn-secondary">\u2B07 admin.p12</a><a href="/api/download/user-cert" class="cert-btn cert-btn-secondary">\u2B07 user.p12</a><a href="/api/download/truststore" class="cert-btn cert-btn-secondary">\u2B07 truststore.p12</a></div><div style="font-family:\'JetBrains Mono\',monospace;font-size:12px;color:var(--text-dim);margin-top:12px">Certificate password: <span id="deploy-cert-password-inline" style="color:var(--cyan)">loading...</span></div></div></div>'
    ].join('');
    main.appendChild(cd);
    loadTakCertPassword();
    initTakDeployModeUI(cd);
    var modeChosenOnPage=getTakDeploymentMode();
    loadTakDeploymentConfig().then(function(){
      // If the user explicitly chose a non-default mode before clicking Configure,
      // keep that selection even if the saved config says something different
      // (e.g. external_db chosen but not yet saved → saved config still says single_server).
      var restoredMode=getTakDeploymentMode();
      if(modeChosenOnPage!=='single_server'&&restoredMode!==modeChosenOnPage){
        var single=document.getElementById('dep_mode_single');
        var split=document.getElementById('dep_mode_split');
        var extdb=document.getElementById('dep_mode_external_db');
        if(modeChosenOnPage==='two_server'){
          if(split){split.checked=true;if(single)single.checked=false;}
        }else if(modeChosenOnPage==='external_db'){
          if(extdb){extdb.checked=true;if(single)single.checked=false;}
        }
      }
      toggleTwoServerPanel();
      updateUploadHint();
      updateDeployModeFirstHint();
    });
    ['root_ca_name','intermediate_ca_name'].forEach(function(id){const ci=document.getElementById(id);if(ci)ci.addEventListener('input',function(){validateCaName(id)})});const pi=document.getElementById('webadmin_password');if(pi){pi.addEventListener('input',validatePassword);pi.addEventListener('input',checkPasswordMatch)}const pc=document.getElementById('webadmin_password_confirm');if(pc)pc.addEventListener('input',checkPasswordMatch);
}

function toggleWebadminPassword(){const a=document.getElementById('webadmin-password-area');if(a)a.style.display=document.getElementById('enable_admin_ui').checked?'block':'none'}

function toggleSinglePassword(inputId,toggleId){
    var i=document.getElementById(inputId);var b=document.getElementById(toggleId);if(!i||!b)return;
    if(i.type==='password'){i.type='text';b.textContent='hide';}
    else{i.type='password';b.textContent='show';}
}

function toggleShowPassword(){const p=document.getElementById('webadmin_password');const c=document.getElementById('webadmin_password_confirm');const b=document.getElementById('pw-toggle');if(p.type==='password'){p.type='text';c.type='text';b.textContent='hide'}else{p.type='password';c.type='password';b.textContent='show'}}

function checkPasswordMatch(){const p=document.getElementById('webadmin_password').value;const c=document.getElementById('webadmin_password_confirm').value;const el=document.getElementById('password-match');if(!c){el.innerHTML='';return}if(p===c)el.innerHTML='<span style="color:var(--green)">\u2713 Passwords match</span>';else el.innerHTML='<span style="color:var(--red)">\u2717 Passwords do not match</span>'}

// GH #128: same rule as _CA_NAME_RE in app.py — an underscore makes TAK reject every enrolled device.
function validateCaName(id){
    const v=document.getElementById(id).value.trim();const el=document.getElementById(id+'-check');
    if(!v){el.innerHTML='';return false}
    const c=[{t:!/_/.test(v),l:'no underscores'},{t:!/\s/.test(v),l:'no spaces'},{t:/^[A-Za-z0-9.\-\s_]*$/.test(v),l:'letters, numbers, - and . only'},{t:/^[A-Za-z0-9]/.test(v),l:'starts with letter/number'},{t:v.length<=64,l:'64 chars max'}];
    var h='';c.forEach(function(x){h+='<span style="color:'+(x.t?'var(--green)':'var(--red)')+';">'+(x.t?'\u2713':'\u2717')+' '+x.l+'</span> &nbsp; '});
    el.innerHTML=h;
    return c.every(function(x){return x.t});
}
function validatePassword(){
    const p=document.getElementById('webadmin_password').value;const el=document.getElementById('password-validation');
    if(!p){el.innerHTML='';return false}
    const c=[{t:p.length>=15,l:'15+ chars'},{t:/[A-Z]/.test(p),l:'1 upper'},{t:/[a-z]/.test(p),l:'1 lower'},{t:/[0-9]/.test(p),l:'1 number'},{t:/[-_!@#$%^&*(){}+=~|:;<>,./\\?]/.test(p),l:'1 special'}];
    var h='';c.forEach(function(x){h+='<span style="color:'+(x.t?'var(--green)':'var(--red)')+';">'+(x.t?'\u2713':'\u2717')+' '+x.l+'</span> &nbsp; '});
    el.innerHTML=h;
    return c.every(function(x){return x.t});
}

function initTakDeployModeUI(rootEl){
    var card=rootEl&&rootEl.querySelector('div[style*="background:var(--bg-card)"]');
    if(!card)return;
    var html=[
      '<div id="two-server-config-panel" style="display:none;margin-bottom:20px;padding:16px;background:rgba(59,130,246,0.06);border:1px solid var(--border);border-radius:10px">',
      '<div style="font-family:\'JetBrains Mono\',monospace;font-size:13px;color:var(--text-dim);margin-bottom:12px;text-transform:uppercase;letter-spacing:1px;font-weight:600">Split Server Wizard (Manual Naming)</div>',
      '<div style="font-size:12px;color:var(--text-dim);margin-bottom:10px">Server One = Database Server. Server Two = Core Server.</div>',
      '<div style="font-size:11px;color:var(--text-secondary);background:rgba(99,102,241,0.06);border:1px solid rgba(99,102,241,0.2);border-radius:8px;padding:10px 12px;margin-bottom:12px;line-height:1.65">',
      '<div style="font-weight:600;color:var(--accent);margin-bottom:5px;text-transform:uppercase;letter-spacing:0.5px;font-size:10px">How this works — run the steps in order</div>',
      '<div style="margin-bottom:3px"><b>Cloud box (AWS / Azure, <code>.pem</code> key):</b> Upload cloud key (.pem) &rarr; <b>1</b> Save Config &rarr; <b>4</b> Deploy Server One &rarr; <b>5</b> Pre-stage Server Two &nbsp;<span style="color:var(--text-dim)">(skip 2 &amp; 3)</span></div>',
      '<div><b>Password box (VPS / SSD&nbsp;Nodes):</b> <b>1</b> Save Config &rarr; <b>2</b> Setup SSH key &rarr; <b>3</b> Copy key to Server One &rarr; <b>4</b> Deploy Server One &rarr; <b>5</b> Pre-stage Server Two</div>',
      '<div style="margin-top:6px;padding-top:6px;border-top:1px solid rgba(99,102,241,0.18);color:var(--text-dim)">Step 5 only <i>pre-stages</i> the core (installs it + points it at the DB). To <b>finish</b>: scroll down, fill <b>Certificate Information</b>, and click <b>Deploy TAK Server</b> &mdash; that generates certs and wires up auth / LDAP.</div>',
      '</div>',
      '<label style="display:flex;align-items:center;gap:8px;color:var(--text-secondary);cursor:pointer;font-size:12px;margin-bottom:12px"><input type="checkbox" id="ts_server_two_local" checked onchange="toggleServerTwoLocal()" style="accent-color:var(--accent)"> Use this infra-TAK host as Server Two (Core Server)</label>',
      '<div class="grid-2">',
      '<div style="background:var(--bg-surface);border:1px solid var(--border);border-radius:8px;padding:12px">',
      '<div style="font-size:12px;color:var(--cyan);font-weight:600;margin-bottom:8px">Server One: Database Server</div>',
      '<div class="form-field"><label>Host / IP</label><input type="text" id="ts_server_one_host" placeholder="10.0.0.21"></div>',
      '<div class="form-field"><label>SSH User</label><input type="text" id="ts_server_one_user" placeholder="root"><div style="font-size:10px;color:var(--text-dim);margin-top:3px">Cloud boxes use the AMI/admin user (AWS: <code>rocky</code>/<code>ubuntu</code>/<code>ec2-user</code>; Azure: your VM admin), <b>not</b> <code>root</code>. VPS / SSD&nbsp;Nodes use <code>root</code>.</div></div>',
      '<div class="form-field"><label>SSH Port</label><input type="number" id="ts_server_one_port" value="22"></div>',
      '<div class="form-field"><label>Auth Method</label><select id="ts_server_one_auth" onchange="toggleTwoServerAuthInputs(\'one\')" style="width:100%;padding:10px 14px;background:#0a0e1a;border:1px solid var(--border);border-radius:8px;color:var(--text-primary);font-family:\'JetBrains Mono\',monospace;font-size:13px"><option value="ssh_key">SSH key</option><option value="password">User/password</option></select></div>',
      '<div class="form-field" id="ts_server_one_key_wrap"><label>SSH Key Path</label><input type="text" id="ts_server_one_key" placeholder="~/.ssh/id_rsa"></div>',
      '<div class="form-field" id="ts_server_one_pw_wrap" style="display:none"><label>SSH Password</label><input type="password" id="ts_server_one_pw" placeholder="Password"></div>',
      '</div>',
      '<div style="background:var(--bg-surface);border:1px solid var(--border);border-radius:8px;padding:12px">',
      '<div style="font-size:12px;color:var(--cyan);font-weight:600;margin-bottom:8px">Server Two: Core Server</div>',
      '<div class="form-field"><label>Host / IP</label><input type="text" id="ts_server_two_host" placeholder="10.0.0.22"></div>',
      '<div class="form-field"><label>SSH User</label><input type="text" id="ts_server_two_user" placeholder="root"><div style="font-size:10px;color:var(--text-dim);margin-top:3px">Cloud boxes use the AMI/admin user (AWS: <code>rocky</code>/<code>ubuntu</code>/<code>ec2-user</code>; Azure: your VM admin), <b>not</b> <code>root</code>. VPS / SSD&nbsp;Nodes use <code>root</code>.</div></div>',
      '<div class="form-field"><label>SSH Port</label><input type="number" id="ts_server_two_port" value="22"></div>',
      '<div class="form-field"><label>Auth Method</label><select id="ts_server_two_auth" onchange="toggleTwoServerAuthInputs(\'two\')" style="width:100%;padding:10px 14px;background:#0a0e1a;border:1px solid var(--border);border-radius:8px;color:var(--text-primary);font-family:\'JetBrains Mono\',monospace;font-size:13px"><option value="ssh_key">SSH key</option><option value="password">User/password</option></select></div>',
      '<div class="form-field" id="ts_server_two_key_wrap"><label>SSH Key Path</label><input type="text" id="ts_server_two_key" placeholder="~/.ssh/id_rsa"></div>',
      '<div class="form-field" id="ts_server_two_pw_wrap" style="display:none"><label>SSH Password</label><input type="password" id="ts_server_two_pw" placeholder="Password"></div>',
      '</div>',
      '</div>',
      '<div class="grid-3" style="margin-top:12px">',
      '<div class="form-field"><label>DB Port</label><input type="number" id="ts_db_port" value="5432"></div>',
      '<div class="form-field"><label>DB Name</label><input type="text" id="ts_db_name" value="cot"></div>',
      '<div class="form-field"><label>DB User</label><input type="text" id="ts_db_user" value="martiuser"></div>',
      '</div>',
      '<div id="ts_db_password_row" style="margin-top:10px"><div class="form-field"><label>DB password (from Server One)</label><input type="password" id="ts_db_password" placeholder="Filled automatically when you run step 4" autocomplete="off" style="width:100%;padding:8px 12px;background:#0a0e1a;border:1px solid var(--border);border-radius:6px;color:var(--text-primary);font-family:\'JetBrains Mono\',monospace;font-size:12px"></div>',
      '<div id="ts_db_password_hint" style="font-size:11px;color:var(--text-dim);margin-top:4px">Step 4 reads this from Server One over SSH when it deploys (same connection that installs the DB). You only need to paste here if step 4 failed to read it.</div></div>',
      '<div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:10px">',
      '<button type="button" onclick="saveTakDeploymentConfig()" style="padding:8px 14px;background:rgba(59,130,246,0.15);color:var(--accent);border:1px solid var(--border);border-radius:8px;font-size:12px;cursor:pointer">1. Save Config</button>',
      '<button type="button" onclick="ensureTakSshKey()" style="padding:8px 14px;background:rgba(139,92,246,0.15);color:var(--purple, #a78bfa);border:1px solid var(--border);border-radius:8px;font-size:12px;cursor:pointer">2. Setup SSH key</button>',
      '<button type="button" onclick="installTakSshKey()" style="padding:8px 14px;background:rgba(245,158,11,0.15);color:var(--amber, #f59e0b);border:1px solid var(--border);border-radius:8px;font-size:12px;cursor:pointer">3. Copy key to Server One</button>',
      '<button type="button" onclick="deployTakServerOne()" style="padding:8px 14px;background:rgba(99,102,241,0.2);color:var(--indigo,#6366f1);border:1px solid var(--border);border-radius:8px;font-size:12px;cursor:pointer">4. Deploy Server One (DB)</button>',
      '<button type="button" onclick="deployTakServerTwo()" title="Pre-stages the Core box: installs takserver-core and points it at Server One\'s DB. The final deploy is the Deploy TAK Server button below." style="padding:8px 14px;background:rgba(34,197,94,0.2);color:var(--green);border:1px solid var(--border);border-radius:8px;font-size:12px;cursor:pointer">5. Pre-stage Server Two (Core)</button>',
      '</div>',
      '<div style="display:flex;gap:8px;align-items:center;flex-wrap:wrap;margin-top:8px">',
      '<span style="font-size:11px;color:var(--text-dim)">Cloud key-only box (AWS EC2 / Azure)? Upload the key it was launched with (your <code>.pem</code>) — replaces steps 2 &amp; 3:</span>',
      '<button type="button" onclick="uploadTakSshKeyPick()" style="padding:6px 12px;background:rgba(139,92,246,0.15);color:var(--purple,#a78bfa);border:1px solid var(--border);border-radius:8px;font-size:12px;cursor:pointer">&#8593; Upload cloud key (.pem)</button>',
      '<input type="file" id="ts_keyfile" accept=".pem,.key,.txt,.cer,.ppk" style="display:none" onchange="uploadTakSshKeyFile(this)">',
      '</div>',
      '<div id="two-server-msg" style="margin-top:10px;font-size:12px;color:var(--text-dim)"></div>',
      '<div id="two-server-preflight" style="display:none;margin-top:10px;background:#0c0f1a;border:1px solid var(--border);border-radius:8px;padding:12px;font-family:\'JetBrains Mono\',monospace;font-size:11px;white-space:pre-wrap"></div>',
      '<div id="two-server-runbook" style="display:none;margin-top:10px;background:#0c0f1a;border:1px solid var(--border);border-radius:8px;padding:12px;font-family:\'JetBrains Mono\',monospace;font-size:11px;white-space:pre-wrap"></div>',
      '</div>'
    ].join('');
    // External / managed database panel
    var extHtml=[
      '<div id="external-db-config-panel" style="display:none;margin-bottom:20px;padding:16px;background:rgba(20,184,166,0.06);border:1px solid var(--border);border-radius:10px">',
      '<div style="font-family:\'JetBrains Mono\',monospace;font-size:13px;color:var(--text-dim);margin-bottom:12px;text-transform:uppercase;letter-spacing:1px;font-weight:600">External / Managed Database</div>',
      '<div style="font-size:12px;color:var(--text-dim);margin-bottom:10px">TAK Server runs on this VM. PostgreSQL is hosted externally (AWS RDS, Azure Database, etc.). infra-TAK skips all Server One steps and points CoreConfig.xml at your endpoint.</div>',
      '<div class="grid-2" style="margin-bottom:12px">',
      '<div class="form-field"><label>DB Endpoint (host / FQDN)</label><input type="text" id="edb_host" placeholder="mydb.xxx.rds.amazonaws.com"></div>',
      '<div class="form-field"><label>Port</label><input type="number" id="edb_port" value="5432"></div>',
      '<div class="form-field"><label>Database Name</label><input type="text" id="edb_name" value="cot"></div>',
      '<div class="form-field"><label>Username</label><input type="text" id="edb_user" value="martiuser"></div>',
      '</div>',
      '<div style="margin-bottom:14px;padding:12px 14px;background:rgba(234,179,8,0.08);border:1px solid rgba(234,179,8,0.3);border-left:3px solid var(--yellow);border-radius:8px">',
      '<div style="font-size:12px;font-weight:600;color:var(--yellow);margin-bottom:6px">Create the instance on PostgreSQL 18 &mdash; not the default</div>',
      '<div style="font-size:12px;color:var(--text-secondary);line-height:1.7">TAK Server 5.8 requires <strong>PostgreSQL 18</strong>. Both AWS RDS and Azure offer older majors first, and Azure&rsquo;s new-server form defaults to one, so it is easy to create a 15 or 16 instance without noticing.',
      '<div style="margin-top:6px">If you create it on an older major, this deploy fails when it builds TAK&rsquo;s schema. Fixing it afterwards means a <strong>major-version upgrade in your cloud console</strong> &mdash; a separate, scheduled outage &mdash; so it is far cheaper to pick 18 now.</div>',
      '<div style="margin-top:6px;color:var(--text-dim);font-size:11px">AWS: RDS &rarr; Create database &rarr; PostgreSQL &rarr; <strong>Engine version 18.x</strong>. &nbsp;Azure: search <strong>Azure Database for PostgreSQL flexible servers</strong> (not Azure SQL &mdash; that is Microsoft SQL Server) &rarr; Create &rarr; <strong>PostgreSQL version 18</strong>.</div>',
      '</div>',
      '</div>',
      '<details style="margin-bottom:14px;border:1px solid rgba(59,130,246,0.25);border-radius:8px;overflow:hidden">',
      '<summary style="padding:10px 14px;background:rgba(59,130,246,0.08);cursor:pointer;font-size:12px;color:var(--accent);font-family:\'JetBrains Mono\',monospace;font-weight:600;list-style:none;display:flex;align-items:center;gap:8px">',
      '<span style="font-size:14px">☁</span> Using Azure Database for PostgreSQL? — Required pre-flight steps',
      '</summary>',
      '<div style="padding:14px;font-size:12px;color:var(--text-secondary);line-height:1.7">',
      '<p style="margin:0 0 10px;color:var(--text-primary);font-weight:600">Before clicking Provision Database or Deploy, complete these steps in the Azure Portal:</p>',
      '<ol style="margin:0 0 12px;padding-left:18px">',
      '<li style="margin-bottom:6px">Go to your PostgreSQL server → <strong>Settings → Server parameters</strong></li>',
      '<li style="margin-bottom:6px">Search for <code style="background:#0a0e1a;padding:1px 5px;border-radius:3px;color:var(--cyan)">azure.extensions</code></li>',
      '<li style="margin-bottom:6px">Add the following value (copy exactly):</li>',
      '</ol>',
      '<div style="background:#0a0e1a;border:1px solid var(--border);border-radius:6px;padding:10px 12px;font-family:\'JetBrains Mono\',monospace;font-size:11px;color:var(--green);margin-bottom:10px;word-break:break-all">FUZZYSTRMATCH,POSTGIS,POSTGIS_TOPOLOGY,ADDRESS_STANDARDIZER,PGCRYPTO</div>',
      '<ol start="4" style="margin:0 0 10px;padding-left:18px">',
      '<li>Click <strong>Save</strong> in the Azure Portal, then come back here and click <strong>2. Provision Database</strong>.</li>',
      '</ol>',
      '<p style="margin:0;font-size:11px;color:var(--text-dim)">Provision Database will automatically handle the remaining Azure-specific grants. Test Connection (step 3) will verify extensions are live before deploy.</p>',
      '</div>',
      '</details>',
      '<div class="form-field" style="margin-bottom:12px"><label>App User Password</label><div style="position:relative"><input type="password" id="edb_password" placeholder="DB user password (leave blank to auto-generate)" autocomplete="off" style="width:100%;padding:8px 48px 8px 12px;background:#0a0e1a;border:1px solid var(--border);border-radius:6px;color:var(--text-primary);font-family:\'JetBrains Mono\',monospace;font-size:12px"><button type="button" id="edb-password-toggle" onclick="toggleSinglePassword(\'edb_password\',\'edb-password-toggle\')" style="position:absolute;right:10px;top:50%;transform:translateY(-50%);background:none;border:none;color:var(--text-dim);cursor:pointer;font-size:12px;font-family:JetBrains Mono,monospace">show</button></div></div>',
      '<div class="form-field" style="margin-bottom:12px"><label>Database TLS</label><select id="edb_sslmode" onchange="var b=document.getElementById(\'edb_ca_box\');if(b)b.style.display=this.value===\'verify-full\'?\'block\':\'none\'" style="width:100%;padding:8px 12px;background:#0a0e1a;border:1px solid var(--border);border-radius:6px;color:var(--text-primary);font-size:12px"><option value="">Provider default (encrypted if the server offers it)</option><option value="verify-full">Check certificate and name (verify-full)</option></select></div>',
      '<div id="edb_ca_box" style="display:none;margin-bottom:12px"><div class="form-field"><label>Provider CA certificate (PEM)</label><textarea id="edb_ssl_root_cert_pem" rows="5" placeholder="-----BEGIN CERTIFICATE-----" spellcheck="false" autocomplete="off" style="width:100%;padding:8px 12px;background:#0a0e1a;border:1px solid var(--border);border-radius:6px;color:var(--text-primary);font-family:\'JetBrains Mono\',monospace;font-size:11px"></textarea></div>',
      '<p style="margin:4px 0 0;font-size:11px;color:var(--text-dim)">Paste the CA bundle of your provider. AWS RDS: the global bundle (truststore.pki.rds.amazonaws.com/global/global-bundle.pem). Azure: the DigiCert and Microsoft root CAs listed in the Azure Database TLS guide. Certificates only, never a private key. The endpoint must be the name on the server certificate: an IP address works only if the certificate has that IP. Test Connection checks this before Deploy. The setting applies at the next Deploy or TAK Server update.</p></div>',
      '<div style="margin:14px 0 10px;padding:12px;background:rgba(99,102,241,0.06);border:1px solid rgba(99,102,241,0.2);border-radius:8px">',
      '<div style="font-size:11px;color:var(--text-dim);margin-bottom:8px;text-transform:uppercase;letter-spacing:0.5px;font-weight:600">Provision Database — Admin Credentials</div>',
      '<div style="font-size:11px;color:var(--text-dim);margin-bottom:10px">Used once to create the app user and grant permissions. Not stored.</div>',
      '<div class="grid-2" style="gap:12px;margin-bottom:10px">',
      '<div class="form-field"><label>Admin Username</label><input type="text" id="edb_admin_user" placeholder="e.g. postgres or pgadmin" autocomplete="off" style="width:100%;padding:8px 12px;background:#0a0e1a;border:1px solid var(--border);border-radius:6px;color:var(--text-primary);font-family:\'JetBrains Mono\',monospace;font-size:12px"></div>',
      '<div class="form-field"><label>Admin Password</label><div style="position:relative"><input type="password" id="edb_admin_pass" placeholder="RDS master password" autocomplete="off" style="width:100%;padding:8px 48px 8px 12px;background:#0a0e1a;border:1px solid var(--border);border-radius:6px;color:var(--text-primary);font-family:\'JetBrains Mono\',monospace;font-size:12px"><button type="button" id="edb-admin-pass-toggle" onclick="toggleSinglePassword(\'edb_admin_pass\',\'edb-admin-pass-toggle\')" style="position:absolute;right:10px;top:50%;transform:translateY(-50%);background:none;border:none;color:var(--text-dim);cursor:pointer;font-size:12px;font-family:JetBrains Mono,monospace">show</button></div></div>',
      '</div>',
      '<button type="button" onclick="provisionExternalDb()" id="edb_provision_btn" style="padding:8px 14px;background:rgba(99,102,241,0.2);color:#a5b4fc;border:1px solid rgba(99,102,241,0.3);border-radius:8px;font-size:12px;cursor:pointer">2. Provision Database (create user &amp; grants)</button>',
      '<div id="external-db-provision-log" style="display:none;margin-top:10px;background:#0c0f1a;border:1px solid var(--border);border-radius:8px;padding:12px;font-family:\'JetBrains Mono\',monospace;font-size:11px;white-space:pre-wrap;color:var(--text-secondary)"></div>',
      '</div>',
      '<div style="display:flex;gap:10px;flex-wrap:wrap;margin-top:10px">',
      '<button type="button" onclick="saveExternalDbConfig()" style="padding:8px 14px;background:rgba(20,184,166,0.15);color:var(--teal,#14b8a6);border:1px solid var(--border);border-radius:8px;font-size:12px;cursor:pointer">1. Save Config</button>',
      '<button type="button" onclick="testExternalDbConnection()" style="padding:8px 14px;background:rgba(59,130,246,0.15);color:var(--accent);border:1px solid var(--border);border-radius:8px;font-size:12px;cursor:pointer">3. Test Connection</button>',
      '<div style="font-size:11px;color:var(--text-dim);align-self:center">Then fill Certificate Information below and click Deploy TAK Server.</div>',
      '</div>',
      '<div id="external-db-msg" style="margin-top:10px;font-size:12px;color:var(--text-dim)"></div>',
      '<div id="external-db-checks" style="display:none;margin-top:10px;background:#0c0f1a;border:1px solid var(--border);border-radius:8px;padding:12px;font-family:\'JetBrains Mono\',monospace;font-size:11px;white-space:pre-wrap"></div>',
      '</div>'
    ].join('');
    card.insertAdjacentHTML('afterbegin',html+extHtml);
    var single=document.getElementById('dep_mode_single');
    var split=document.getElementById('dep_mode_split');
    var extdb=document.getElementById('dep_mode_external_db');
    if(single)single.addEventListener('change',toggleTwoServerPanel);
    if(split)split.addEventListener('change',toggleTwoServerPanel);
    if(extdb)extdb.addEventListener('change',toggleTwoServerPanel);
    toggleTwoServerPanel();
    toggleServerTwoLocal();
}

function getTakDeploymentMode(){
    var checked=document.querySelector('input[name="deployment_mode"]:checked');
    return checked?checked.value:'single_server';
}

function updateDeployModeFirstHint(){
    var el=document.getElementById('deploy-mode-first-hint');
    if(!el)return;
    var mode=getTakDeploymentMode();
    if(mode==='two_server')el.textContent='Split mode: upload both takserver-database and takserver-core packages (optional: .pol + .key).';
    else if(mode==='external_db')el.textContent='External DB mode: upload the single takserver .deb — PostgreSQL is your managed cloud endpoint.';
    else el.textContent='One server: upload the single takserver package (optional: .pol + .key).';
}

function packageHasDatabase(fn){return fn&&String(fn).toLowerCase().indexOf('database')!==-1;}
function packageHasCore(fn){return fn&&String(fn).toLowerCase().indexOf('core')!==-1;}
function hasBothSplitPackages(){
  var pkg=uploadedFiles.packages||[];
  return pkg.some(function(p){return packageHasDatabase(p.filename);})&&pkg.some(function(p){return packageHasCore(p.filename);});
}
function hasOnlySplitPackages(){
  var pkg=uploadedFiles.packages||[];
  if(pkg.length===0)return false;
  return pkg.every(function(p){return packageHasDatabase(p.filename)||packageHasCore(p.filename);});
}
function applyUploadsModeDetection(){
  if(!hasBothSplitPackages())return;
  var split=document.getElementById('dep_mode_split');
  if(split&&!split.checked){split.checked=true;document.getElementById('dep_mode_single').checked=false;toggleTwoServerPanel();updateUploadHint();updateDeployModeFirstHint();}
}
function validateUploadsForMode(){
  var mode=getTakDeploymentMode();
  var pkg=uploadedFiles.packages||[];
  if(pkg.length===0)return{ok:true};
  if(mode==='two_server'){
    if(!hasBothSplitPackages())return{ok:false,message:'Split server requires both takserver-database and takserver-core packages. Upload both, or switch to One Server and upload the single takserver package.'};
    return{ok:true};
  }
  // single_server and external_db both require the full combined package
  if(hasOnlySplitPackages()||pkg.some(function(p){return packageHasCore(p.filename)||packageHasDatabase(p.filename);})){
    var modeLabel=(mode==='external_db')?'External DB':'One Server',archEl=document.getElementById('upload-area');
    if(archEl&&archEl.getAttribute('data-arch')==='arm64')return{ok:false,message:'Upload the takserver-docker .zip from tak.gov. Core and database packages do not work on ARM64.'};
    return{ok:false,message:'You chose '+modeLabel+' but uploaded split packages (core and/or database). Upload the single combined takserver .deb/.rpm instead. Or switch to Split Server.'};
  }
  return{ok:true};
}

function updateUploadHint(){
    var el=document.getElementById('upload-requirements-hint');
    if(!el)return;
    var mode=getTakDeploymentMode();
    var ua=document.getElementById('upload-area')||{};
    var osType=(ua.getAttribute&&ua.getAttribute('data-os-type'))||'';
    var arch=(ua.getAttribute&&ua.getAttribute('data-arch'))||'';
    var isArm=arch==='arm64';
    var ubuntu=osType.indexOf('ubuntu')!==-1;
    var rocky=osType.indexOf('rocky')!==-1||osType.indexOf('rhel')!==-1;
    var line2='<br><span style="color:var(--text-dim);font-size:11px">Select all at once or add files one at a time</span>';
    var html;
    if(isArm){
      // arm64 has no native TAK package — always the official Docker bundle.
      html='<strong style="color:var(--text-secondary)">Single server. Upload the takserver-docker .zip from tak.gov.</strong><br>Required: <span style="color:var(--cyan)">takserver-docker-X.X-RELEASE-XX.zip</span><br><span style="color:var(--text-dim);font-size:11px">Optional: .key</span>'+line2;
    }else if(mode==='two_server'){
      if(ubuntu)html='<strong style="color:var(--text-secondary)">Split server (Ubuntu) — from tak.gov:</strong><br>Required: <span style="color:var(--cyan)">takserver-database_X.X_all.deb</span> and <span style="color:var(--cyan)">takserver-core_X.X_all.deb</span><br>Optional: <span style="color:var(--text-secondary)">deb_policy.pol</span> + <span style="color:var(--text-secondary)">takserver-public-gpg.key</span>'+line2;
      else if(rocky)html='<strong style="color:var(--text-secondary)">Split server (Rocky/RHEL) — from tak.gov:</strong><br>Required: <span style="color:var(--cyan)">takserver-database</span> and <span style="color:var(--cyan)">takserver-core</span> .rpm<br>Optional: <span style="color:var(--text-secondary)">takserver-public-gpg.key</span>'+line2;
      else html='<strong style="color:var(--text-secondary)">Split server:</strong><br>Required: <span style="color:var(--cyan)">takserver-database</span> and <span style="color:var(--cyan)">takserver-core</span> .deb or .rpm<br>Optional: .pol + .key'+line2;
    }else if(mode==='external_db'){
      if(ubuntu)html='<strong style="color:var(--text-secondary)">External DB (Ubuntu) — from tak.gov:</strong><br>Required: <span style="color:var(--cyan)">takserver_X.X_all.deb</span> (full package, not core/database split)<br>Optional: <span style="color:var(--text-secondary)">deb_policy.pol</span> + <span style="color:var(--text-secondary)">takserver-public-gpg.key</span>'+line2;
      else if(rocky)html='<strong style="color:var(--text-secondary)">External DB (Rocky/RHEL) — from tak.gov:</strong><br>Required: <span style="color:var(--cyan)">takserver-X.X.noarch.rpm</span> (full package)<br>Optional: <span style="color:var(--text-secondary)">takserver-public-gpg.key</span>'+line2;
      else html='<strong style="color:var(--text-secondary)">External DB:</strong><br>Required: full <span style="color:var(--cyan)">takserver</span> .deb or .rpm (not the split core/database packages)<br>Optional: .pol + .key'+line2;
    }else{
      if(ubuntu)html='<strong style="color:var(--text-secondary)">One server (Ubuntu) — from tak.gov:</strong><br>Required: <span style="color:var(--cyan)">takserver_X.X_all.deb</span><br>Optional: <span style="color:var(--text-secondary)">deb_policy.pol</span> + <span style="color:var(--text-secondary)">takserver-public-gpg.key</span>'+line2;
      else if(rocky)html='<strong style="color:var(--text-secondary)">One server (Rocky/RHEL) — from tak.gov:</strong><br>Required: <span style="color:var(--cyan)">takserver-X.X.noarch.rpm</span><br>Optional: <span style="color:var(--text-secondary)">takserver-public-gpg.key</span>'+line2;
      else html='<strong style="color:var(--text-secondary)">One server:</strong><br>Required: <span style="color:var(--cyan)">.deb</span> or <span style="color:var(--cyan)">.rpm</span> package<br>Optional: .pol + .key'+line2;
    }
    el.innerHTML=html;
}

function toggleTwoServerPanel(){
    var mode=getTakDeploymentMode();
    var splitPanel=document.getElementById('two-server-config-panel');
    var extPanel=document.getElementById('external-db-config-panel');
    var hint=document.getElementById('dep_mode_hint');
    if(splitPanel)splitPanel.style.display=(mode==='two_server'?'block':'none');
    if(extPanel)extPanel.style.display=(mode==='external_db'?'block':'none');
    if(hint){
      if(mode==='two_server')hint.textContent='Split mode selected. Save config, run preflight, then apply Server One and Server Two steps in order.';
      else if(mode==='external_db')hint.textContent='External DB mode selected. Configure your managed database endpoint, test the connection, then deploy TAK Server.';
      else hint.textContent='One server selected. This path is recommended up to ~500 concurrent users.';
    }
    updateUploadHint();
}

function toggleServerTwoLocal(){
    var useLocal=!!(document.getElementById('ts_server_two_local')||{}).checked;
    var ids=['ts_server_two_host','ts_server_two_user','ts_server_two_port','ts_server_two_auth','ts_server_two_key','ts_server_two_pw'];
    ids.forEach(function(id){
      var el=document.getElementById(id);
      if(el)el.disabled=useLocal;
    });
    if(useLocal){
      var host=document.getElementById('ts_server_two_host');if(host)host.value='127.0.0.1';
      var user=document.getElementById('ts_server_two_user');if(user)user.value='root';
      var port=document.getElementById('ts_server_two_port');if(port)port.value='22';
      var auth=document.getElementById('ts_server_two_auth');if(auth)auth.value='ssh_key';
      var key=document.getElementById('ts_server_two_key');if(key)key.value='';
      var pw=document.getElementById('ts_server_two_pw');if(pw)pw.value='';
    }
    toggleTwoServerAuthInputs('two');
}

function toggleTwoServerAuthInputs(which){
    var auth=document.getElementById('ts_server_'+which+'_auth');
    var keyWrap=document.getElementById('ts_server_'+which+'_key_wrap');
    var pwWrap=document.getElementById('ts_server_'+which+'_pw_wrap');
    var usePw=auth&&auth.value==='password';
    if(keyWrap)keyWrap.style.display=usePw?'none':'block';
    if(pwWrap)pwWrap.style.display=usePw?'block':'none';
}

function collectTakDeploymentConfigFromForm(){
    return {
      mode:getTakDeploymentMode(),
      server_one:{
        host:(document.getElementById('ts_server_one_host')||{}).value||'',
        ssh_user:(document.getElementById('ts_server_one_user')||{}).value||'root',
        ssh_port:parseInt((document.getElementById('ts_server_one_port')||{}).value||'22',10),
        auth_method:(document.getElementById('ts_server_one_auth')||{}).value||'ssh_key',
        ssh_key_path:(document.getElementById('ts_server_one_key')||{}).value||'',
        ssh_password:(document.getElementById('ts_server_one_pw')||{}).value||''
      },
      server_two:{
        host:(document.getElementById('ts_server_two_host')||{}).value||'',
        ssh_user:(document.getElementById('ts_server_two_user')||{}).value||'root',
        ssh_port:parseInt((document.getElementById('ts_server_two_port')||{}).value||'22',10),
        use_localhost:!!(document.getElementById('ts_server_two_local')||{}).checked,
        auth_method:(document.getElementById('ts_server_two_auth')||{}).value||'ssh_key',
        ssh_key_path:(document.getElementById('ts_server_two_key')||{}).value||'',
        ssh_password:(document.getElementById('ts_server_two_pw')||{}).value||''
      },
      database:{
        port:parseInt((document.getElementById('ts_db_port')||{}).value||'5432',10),
        name:(document.getElementById('ts_db_name')||{}).value||'cot',
        user:(document.getElementById('ts_db_user')||{}).value||'martiuser',
        password:(document.getElementById('ts_db_password')||{}).value||''
      },
      external_db:{
        host:(document.getElementById('edb_host')||{}).value||'',
        port:parseInt((document.getElementById('edb_port')||{}).value||'5432',10),
        name:(document.getElementById('edb_name')||{}).value||'cot',
        user:(document.getElementById('edb_user')||{}).value||'martiuser',
        password:(document.getElementById('edb_password')||{}).value||'',
        sslmode:(document.getElementById('edb_sslmode')||{}).value||'',
        ssl_root_cert_pem:(document.getElementById('edb_ssl_root_cert_pem')||{}).value||''
      }
    };
}

function populateTakDeploymentConfigForm(cfg){
    if(!cfg)return;
    takDeploymentConfigCache=cfg;
    if(cfg.mode==='two_server'){
      var split=document.getElementById('dep_mode_split');if(split)split.checked=true;
    }else if(cfg.mode==='external_db'){
      var extdb=document.getElementById('dep_mode_external_db');if(extdb)extdb.checked=true;
    }else{
      var single=document.getElementById('dep_mode_single');if(single)single.checked=true;
    }
    toggleTwoServerPanel();
    function set(id,val){var el=document.getElementById(id);if(el&&typeof val!=='undefined'&&val!==null)el.value=String(val);}
    set('ts_server_one_host',cfg.server_one&&cfg.server_one.host);
    set('ts_server_one_user',cfg.server_one&&cfg.server_one.ssh_user);
    set('ts_server_one_port',cfg.server_one&&cfg.server_one.ssh_port);
    set('ts_server_one_auth',cfg.server_one&&cfg.server_one.auth_method);
    set('ts_server_one_key',cfg.server_one&&cfg.server_one.ssh_key_path);
    set('ts_server_one_pw',cfg.server_one&&cfg.server_one.ssh_password);
    set('ts_server_two_host',cfg.server_two&&cfg.server_two.host);
    set('ts_server_two_user',cfg.server_two&&cfg.server_two.ssh_user);
    set('ts_server_two_port',cfg.server_two&&cfg.server_two.ssh_port);
    var s2Local=document.getElementById('ts_server_two_local');
    if(s2Local)s2Local.checked=!!(cfg.server_two&&cfg.server_two.use_localhost);
    set('ts_server_two_auth',cfg.server_two&&cfg.server_two.auth_method);
    set('ts_server_two_key',cfg.server_two&&cfg.server_two.ssh_key_path);
    set('ts_server_two_pw',cfg.server_two&&cfg.server_two.ssh_password);
    set('ts_db_port',cfg.database&&cfg.database.port);
    set('ts_db_name',cfg.database&&cfg.database.name);
    set('ts_db_user',cfg.database&&cfg.database.user);
    set('ts_db_password',cfg.database&&cfg.database.password);
    var pwHint=document.getElementById('ts_db_password_hint');
    if(pwHint){pwHint.textContent=(cfg.database&&cfg.database.password)?'✓ DB password saved (from step 4). Step 5 and Deploy TAK Server will use it.':'Step 4 reads this from Server One over SSH when it deploys. Paste here only if step 4 could not read it.';}
    // External DB fields
    var edb=cfg.external_db||{};
    set('edb_host',edb.host);
    set('edb_port',edb.port||5432);
    set('edb_name',edb.name||'cot');
    set('edb_user',edb.user||'martiuser');
    set('edb_password',edb.password);
    set('edb_sslmode',edb.sslmode||'');
    set('edb_ssl_root_cert_pem',edb.ssl_root_cert_pem||'');
    var caBox=document.getElementById('edb_ca_box');
    if(caBox){caBox.style.display=(edb.sslmode==='verify-full')?'block':'none';}
    toggleTwoServerAuthInputs('one');
    toggleTwoServerAuthInputs('two');
    toggleServerTwoLocal();
    updateUploadHint();
    updateDeployModeFirstHint();
}

async function loadTakDeploymentConfig(){
    try{
      var r=await fetch('/api/takserver/deployment-config');
      var d=await r.json();
      if(d&&d.config)populateTakDeploymentConfigForm(d.config);
    }catch(e){}
}

async function saveTakDeploymentConfig(silent){
    var mode=getTakDeploymentMode();
    var msg=document.getElementById(mode==='external_db'?'external-db-msg':'two-server-msg');
    try{
      var cfg=collectTakDeploymentConfigFromForm();
      var r=await fetch('/api/takserver/deployment-config',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({config:cfg})});
      var d=await r.json();
      if(!d.success)throw new Error(d.error||'Save failed');
      takDeploymentConfigCache=d.config;
      if(msg&&!silent){msg.textContent='✓ Config saved';msg.style.color='var(--green)';}
      return d.config;
    }catch(e){
      if(msg&&!silent){msg.textContent='✗ '+e.message;msg.style.color='var(--red)';}
      throw e;
    }
}

async function saveExternalDbConfig(silent){
    return saveTakDeploymentConfig(silent);
}

window._edbTestAllOk=false;
async function testExternalDbConnection(){
    window._edbTestAllOk=false;
    var msg=document.getElementById('external-db-msg');
    var out=document.getElementById('external-db-checks');
    if(msg){msg.textContent='Testing connection…';msg.style.color='var(--cyan)';}
    try{
      var cfg=await saveExternalDbConfig(true);
      if(out){out.style.display='block';out.textContent='Connecting…';}
      var r=await fetch('/api/takserver/external-db/test-connection',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({config:cfg})});
      var d=await r.json();
      var lines=['External DB Connection Test ─ '+d.host+':'+d.port];
      (d.checks||[]).forEach(function(c){
        var icon=c.ok===null?'[SKIP] ':(c.ok?'[OK]   ':'[FAIL] ');
        lines.push(icon+c.name+(c.detail?' — '+c.detail:''));
      });
      if(out)out.textContent=lines.join('\n');
      var allChecksOk=d.success&&(d.checks||[]).every(function(c){return c.ok===true||c.ok===null;});
      window._edbTestAllOk=allChecksOk;
      if(msg){msg.textContent=allChecksOk?'✓ Connection OK — ready to Deploy TAK Server':(d.success?'⚠ Connection check failed — review results above':'⚠ Connection check failed — review results above');msg.style.color=allChecksOk?'var(--green)':'var(--yellow)';}
    }catch(e){
      window._edbTestAllOk=false;
      if(msg){msg.textContent='✗ '+e.message;msg.style.color='var(--red)';}
      if(out){out.style.display='block';out.textContent=e.message;}
    }
}

async function provisionExternalDb(){
    var msg=document.getElementById('external-db-msg');
    var logEl=document.getElementById('external-db-provision-log');
    var btn=document.getElementById('edb_provision_btn');
    var adminUser=(document.getElementById('edb_admin_user')||{}).value||'';
    var adminPass=(document.getElementById('edb_admin_pass')||{}).value||'';
    if(!adminPass){if(msg){msg.textContent='✗ Admin password is required to provision';msg.style.color='var(--red)';}return;}
    if(btn)btn.disabled=true;
    if(msg){msg.textContent='Provisioning database user…';msg.style.color='var(--cyan)';}
    if(logEl){logEl.style.display='block';logEl.textContent='Starting…';}
    try{
      var cfg=await saveExternalDbConfig(true);
      var edb=(cfg&&cfg.external_db)||{};
      var body={
        db_host:edb.host||'',db_port:edb.port||5432,db_name:edb.name||'cot',
        app_user:edb.user||'martiuser',app_pass:edb.password||'',
        admin_user:adminUser,admin_pass:adminPass,config:cfg
      };
      var r=await fetch('/api/takserver/external-db/provision',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
      var d=await r.json();
      if(logEl)logEl.textContent=(d.log||[]).join('\n');
      if(d.success){
        if(msg){msg.textContent='✓ Database provisioned — ready to Test Connection and Deploy';msg.style.color='var(--green)';}
        // If server generated a password, fill it into the password field
        if(d.generated_pass&&d.app_pass){
          var pwEl=document.getElementById('edb_password');
          if(pwEl)pwEl.value=d.app_pass;
          if(logEl)logEl.textContent+=(logEl.textContent?'\n':'')+'\n  ↳ Auto-generated password filled into App User Password field — click Save Config.';
          await saveExternalDbConfig(true);
        }
      }else{
        if(msg){msg.textContent='✗ '+(d.error||'Provision failed');msg.style.color='var(--red)';}
      }
    }catch(e){
      if(msg){msg.textContent='✗ '+e.message;msg.style.color='var(--red)';}
      if(logEl){logEl.style.display='block';logEl.textContent=e.message;}
    }finally{
      if(btn)btn.disabled=false;
    }
}

async function openTakDbFirewall(){
    var msg=document.getElementById('two-server-msg');
    if(msg){msg.textContent='Preparing Server One (installing DB if needed, configuring PG + firewall…)';msg.style.color='var(--cyan)';}
    try{
      var cfg=collectTakDeploymentConfigFromForm();
      var r=await fetch('/api/takserver/two-server/open-db-firewall',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({config:cfg})});
      var d=await r.json();
      if(window.linksReload)window.linksReload();
      if(!d.success)throw new Error(d.error||'Failed');
      if(msg){msg.textContent='✓ '+(d.message||'Server One ready');msg.style.color='var(--green)';}
      return d;
    }catch(e){
      if(msg){msg.textContent='✗ '+e.message;msg.style.color='var(--red)';}
      throw e;
    }
}

async function runTakTwoServerPreflight(silent){
    var msg=document.getElementById('two-server-msg');
    var out=document.getElementById('two-server-preflight');
    try{
      var cfg=await saveTakDeploymentConfig(true);
      if(out){out.style.display='block';out.textContent='Running preflight...';}
      var r=await fetch('/api/takserver/two-server/preflight',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({config:cfg})});
      var d=await r.json();
      var lines=['Two-Server Preflight'];
      (d.checks||[]).forEach(function(c){lines.push((c.ok?'[OK] ':'[FAIL] ')+c.name+(c.details?(' - '+c.details):''));});
      if(out)out.textContent=lines.join('\n');
      if(msg&&!silent){msg.textContent=d.success?'✓ Preflight passed':'⚠ Preflight has failures';msg.style.color=d.success?'var(--green)':'var(--yellow)';}
      return d;
    }catch(e){
      if(out){out.style.display='block';out.textContent='Preflight error: '+e.message;}
      if(msg&&!silent){msg.textContent='✗ '+e.message;msg.style.color='var(--red)';}
      return {success:false,error:e.message};
    }
}

async function ensureTakSshKey(){
    var msg=document.getElementById('two-server-msg');
    try{
      var cfg=collectTakDeploymentConfigFromForm();
      var r=await fetch('/api/takserver/two-server/ensure-ssh-key',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({config:cfg})});
      var d=await r.json();
      if(!d.success)throw new Error(d.error||'Setup failed');
      if(msg){msg.textContent='✓ '+(d.message||'Key ready')+(d.fingerprint?' — '+d.fingerprint:'');msg.style.color='var(--green)';}
      return d;
    }catch(e){
      if(msg){msg.textContent='✗ '+e.message;msg.style.color='var(--red)';}
      throw e;
    }
}

async function installTakSshKey(){
    var msg=document.getElementById('two-server-msg');
    var password=prompt('Server One SSH password (one-time; not stored):');
    if(password==null)return;
    if(!password.trim()){if(msg){msg.textContent='No password entered.';msg.style.color='var(--yellow)';}return;}
    try{
      var cfg=collectTakDeploymentConfigFromForm();
      var r=await fetch('/api/takserver/two-server/install-ssh-key',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({config:cfg,password:password})});
      var d=await r.json();
      if(!d.success)throw new Error(d.error||'Install failed');
      if(msg){msg.textContent='✓ '+(d.message||'Key installed on Server One');msg.style.color='var(--green)';}
      return d;
    }catch(e){
      if(msg){msg.textContent='✗ '+e.message;msg.style.color='var(--red)';}
      throw e;
    }
}

function uploadTakSshKeyPick(){
    var el=document.getElementById('ts_keyfile');
    if(el){el.value='';el.click();}
}

async function uploadTakSshKeyFile(input){
    var msg=document.getElementById('two-server-msg');
    var f=(input&&input.files&&input.files[0])||null;
    if(!f)return;
    if(f.size>32768){if(msg){msg.textContent='✗ That file is too large to be an SSH key — pick your .pem private key.';msg.style.color='var(--red)';}return;}
    if(msg){msg.textContent='Uploading key…';msg.style.color='var(--cyan)';}
    try{
      var text=await f.text();
      var cfg=collectTakDeploymentConfigFromForm();
      var r=await fetch('/api/takserver/two-server/upload-ssh-key',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({config:cfg,private_key:text}),credentials:'same-origin'});
      var d=await r.json();
      if(!d.success)throw new Error(d.error||'Upload failed');
      if(msg){msg.textContent='✓ '+(d.message||'Key uploaded')+(d.fingerprint?'  ('+d.fingerprint+')':'');msg.style.color='var(--green)';}
      try{loadTakDeploymentConfig();}catch(e){}
    }catch(e){
      if(msg){msg.textContent='✗ '+e.message;msg.style.color='var(--red)';}
    }
}

async function deployTakServerOne(){
    var msg=document.getElementById('two-server-msg');
    if(msg){msg.textContent='Deploying to Server One (copying package, installing… may take a few minutes)';msg.style.color='var(--cyan)';}
    try{
      var cfg=collectTakDeploymentConfigFromForm();
      var r=await fetch('/api/takserver/two-server/deploy-server-one',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({config:cfg})});
      var d=await r.json();
      if(window.linksReload)window.linksReload();
      if(!d.success)throw new Error(d.error||'Deploy failed');
      if(d.db_password_captured){
        if(msg){msg.textContent='✓ Server One ready. DB password captured automatically. Move to step 5 (Deploy Server Two).';msg.style.color='var(--green)';}
        loadTakDeploymentConfig();
      }else{
        if(msg){msg.textContent='✓ Server One ready. DB password was not captured — step 5 needs it. Paste the password from Server One in the field above and Save Config, then move to step 5.';msg.style.color='var(--yellow)';}
      }
      return d;
    }catch(e){
      if(msg){msg.textContent='✗ '+e.message;msg.style.color='var(--red)';}
      console.error('deployTakServerOne error:', e);
    }
}

async function deployTakServerTwo(){
    var msg=document.getElementById('two-server-msg');
    if(msg){msg.textContent='Deploying to Server Two (this host)…';msg.style.color='var(--cyan)';}
    try{
      var cfg=collectTakDeploymentConfigFromForm();
      var r=await fetch('/api/takserver/two-server/deploy-server-two',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({config:cfg})});
      var d=await r.json();
      if(!d.success)throw new Error(d.error||'Deploy failed');
      if(msg){msg.textContent='✓ '+(d.message||'Server Two deploy complete');msg.style.color='var(--green)';}
      loadTakDeploymentConfig();
      return d;
    }catch(e){
      if(msg){msg.textContent='✗ '+e.message;msg.style.color='var(--red)';}
      console.error('deployTakServerTwo error:', e);
    }
}

async function loadTakTwoServerRunbook(){
    var msg=document.getElementById('two-server-msg');
    var out=document.getElementById('two-server-runbook');
    try{
      await saveTakDeploymentConfig(true);
      var r=await fetch('/api/takserver/two-server/runbook');
      var d=await r.json();
      if(!d.success)throw new Error(d.error||'Runbook failed');
      var lines=['Two-Server Runbook (Manual Naming)','','Server One: Database Server'];
      (d.server_one_steps||[]).forEach(function(s){lines.push(s);});
      lines.push('','Server Two: Core Server');
      (d.server_two_steps||[]).forEach(function(s){lines.push(s);});
      if(d.notes&&d.notes.length){lines.push('','Notes:');d.notes.forEach(function(n){lines.push('- '+n);});}
      if(out){out.style.display='block';out.textContent=lines.join('\n');}
      if(msg){msg.textContent='✓ Runbook generated';msg.style.color='var(--green)';}
      return d;
    }catch(e){
      if(out){out.style.display='block';out.textContent='Runbook error: '+e.message;}
      if(msg){msg.textContent='✗ '+e.message;msg.style.color='var(--red)';}
      return {success:false,error:e.message};
    }
}

async function startDeploy(){
    var deploymentMode=getTakDeploymentMode();
    if(deploymentMode==='two_server'){
      if(!confirm('Two-server mode: This will generate certificates, configure auth, and finish the TAK Server setup on this host (Server Two). Make sure steps 1-6 are complete. Continue?'))return;
    }
    if(deploymentMode==='external_db'){
      if(!window._edbTestAllOk){alert('External DB: complete steps 2 and 3 first.\n\n1. Save Config\n2. Provision Database (all 5 Azure extensions must succeed)\n3. Test Connection (all checks must show [OK])\n\nThen click Deploy TAK Server.');return;}
    }
    const rf=[{id:'cert_country',l:'Country'},{id:'cert_state',l:'State'},{id:'cert_city',l:'City'},{id:'cert_org',l:'Organization'},{id:'cert_ou',l:'Org Unit'},{id:'root_ca_name',l:'Root CA'},{id:'intermediate_ca_name',l:'Intermediate CA'}];
    const empty=rf.filter(f=>!document.getElementById(f.id).value.trim());
    if(empty.length>0){alert('Please fill in: '+empty.map(f=>f.l).join(', '));empty.forEach(f=>{const el=document.getElementById(f.id);el.style.borderColor='var(--red)';el.addEventListener('input',()=>el.style.borderColor='',{once:true})});return}
    const asn1ok=/^[A-Za-z0-9 '()+,\-./:=?]*$/;const certFields=[{id:'cert_country',l:'Country'},{id:'cert_state',l:'State'},{id:'cert_city',l:'City'},{id:'cert_org',l:'Organization'},{id:'cert_ou',l:'Org Unit'}];
    const badFields=certFields.filter(f=>{const v=document.getElementById(f.id).value.trim();return v&&!asn1ok.test(v)});
    if(badFields.length>0){alert('Invalid characters in: '+badFields.map(f=>f.l).join(', ')+'\n\nCertificate fields only allow: A-Z, 0-9, spaces, and \' ( ) + , - . / : = ?\n\nNo underscores, @, #, ! or special characters.');badFields.forEach(f=>{const el=document.getElementById(f.id);el.style.borderColor='var(--red)';el.addEventListener('input',()=>el.style.borderColor='',{once:true})});return}
    const caNameOk=/^[A-Za-z0-9][A-Za-z0-9.-]{0,63}$/;const badCa=[{id:'root_ca_name',l:'Root CA Name'},{id:'intermediate_ca_name',l:'Intermediate CA Name'}].filter(f=>!caNameOk.test(document.getElementById(f.id).value.trim()));
    if(badCa.length>0){alert('Invalid '+badCa.map(f=>f.l).join(', ')+'\n\nCA names only allow letters, numbers, hyphens and dots (e.g. INTERMEDIATE-CA-01).\n\nNo underscores or spaces: an underscore makes TAK Server reject every enrolled device.');badCa.forEach(f=>{const el=document.getElementById(f.id);el.style.borderColor='var(--red)';el.addEventListener('input',()=>el.style.borderColor='',{once:true})});return}
    const aui=document.getElementById('enable_admin_ui').checked;
    if(aui){const p=document.getElementById('webadmin_password').value;const pc=document.getElementById('webadmin_password_confirm').value;if(!p){alert('Please set a webadmin password.');return}if(p!==pc){alert('Passwords do not match.');return}if(!validatePassword()){alert('Password does not meet requirements.');return}}
    const btn=document.getElementById('deploy-btn');btn.disabled=true;btn.textContent='Deploying...';btn.style.opacity='0.6';btn.style.cursor='not-allowed';
    document.querySelectorAll('.form-field input,input[type="checkbox"]').forEach(el=>el.disabled=true);
    var intValEl=document.getElementById('intermediate_ca_validity_days');
    var issValEl=document.getElementById('issued_cert_validity_days');
    var intVal=intValEl?parseInt(intValEl.value,10):730;
    if(isNaN(intVal)||intVal<1)intVal=730;
    var issVal=issValEl&&issValEl.value.trim()!==''?parseInt(issValEl.value,10):null;
    if(issVal!=null&&(isNaN(issVal)||issVal<1))issVal=null;
    var certPwEl=document.getElementById('cert_password');
    var certPw=certPwEl?(certPwEl.value||'').trim():'';
    // v10.3.5 W2: no default — the operator has to pick who signs the server certificate.
    const signerPick=document.querySelector('input[name="server_cert_signer"]:checked');
    if(!signerPick){var sb=document.getElementById('server-cert-signer-box');if(sb)sb.scrollIntoView({behavior:'smooth',block:'center'});alert('Choose who signs the TAK Server certificate: Root CA or Intermediate CA.');return;}
    const cfg={cert_country:document.getElementById('cert_country').value.toUpperCase(),cert_state:document.getElementById('cert_state').value.toUpperCase(),cert_city:document.getElementById('cert_city').value.toUpperCase(),cert_org:document.getElementById('cert_org').value.toUpperCase(),cert_ou:document.getElementById('cert_ou').value.toUpperCase(),root_ca_name:document.getElementById('root_ca_name').value.toUpperCase(),intermediate_ca_name:document.getElementById('intermediate_ca_name').value.toUpperCase(),intermediate_ca_validity_days:intVal,issued_cert_validity_days:issVal!=null?issVal:'',cert_password:certPw||undefined,enable_admin_ui:document.getElementById('enable_admin_ui').checked,enable_webtak:document.getElementById('enable_webtak').checked,webadmin_password:aui?document.getElementById('webadmin_password').value:'',deployment_mode:deploymentMode,server_cert_signer:signerPick.value};
    document.getElementById('deploy-log-area').style.display='block';
    if(typeof initLogToolbar==='function')initLogToolbar('deploy-log');
    try{const r=await fetch('/api/deploy/takserver',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(cfg)});const d=await r.json();if(d.success)pollDeployLog();else{document.getElementById('deploy-log').textContent='✗ '+d.error;btn.disabled=false;btn.textContent='🚀 Deploy TAK Server';btn.style.opacity='1';btn.style.cursor='pointer'}}
    catch(e){document.getElementById('deploy-log').textContent='✗ '+e.message}
}

let logIndex=0,pollFails=0,logCleared=false;
function pollDeployLog(){
    const el=document.getElementById('deploy-log');
    const poll=async()=>{
        try{const r=await fetch('/api/deploy/log?after='+logIndex);const d=await r.json();pollFails=0;
            if(!logCleared&&d.entries.length>0){el.textContent='';logCleared=true}
            if(d.entries.length>0){d.entries.forEach(e=>{var isTimer=e.trim().charAt(0)=='\u23f3'&&e.indexOf(':')>0;if(isTimer){var prev=el.querySelector('[data-timer]');if(prev){prev.textContent=e;logIndex=d.total;return}};if(!isTimer){var old=el.querySelector('[data-timer]');if(old)old.removeAttribute('data-timer')};var l=document.createElement('div');if(isTimer)l.setAttribute('data-timer','1');if(e.indexOf('\u2713')>=0)l.style.color='var(--green)';else if(e.indexOf('\u2717')>=0||e.indexOf('FATAL')>=0)l.style.color='var(--red)';else if(e.indexOf('\u2501\u2501\u2501')>=0)l.style.color='var(--cyan)';else if(e.indexOf('\u26a0')>=0)l.style.color='var(--yellow)';else if(e.indexOf('===')>=0||e.indexOf('WebGUI')>=0||e.indexOf('Username')>=0)l.style.color='var(--green)';l.textContent=e;el.appendChild(l)});logIndex=d.total;el.scrollTop=el.scrollHeight}
            if(d.running)setTimeout(poll,1000);
            else if(d.complete){const b=document.getElementById('deploy-btn');if(b){b.textContent='\u2713 Deployment Complete';b.style.background='var(--green)';b.style.opacity='1'};const dl=document.getElementById('cert-download-area');if(dl)dl.style.display='block';loadTakCertPassword();var wa=document.createElement('div');wa.style.cssText='background:rgba(59,130,246,0.1);border:1px solid var(--border);border-radius:10px;padding:20px;margin-top:20px;text-align:center';var wt=document.createElement('div');wt.style.cssText='font-family:JetBrains Mono,monospace;font-size:14px;color:#06b6d4;margin-bottom:12px';wt.textContent='\u23f3 TAK Server needs ~5 minutes to fully initialize before login will work.';var wb=document.createElement('button');wb.textContent='Refresh Page';wb.style.cssText='padding:10px 24px;background:linear-gradient(135deg,#1e40af,#0e7490);color:#fff;border:none;border-radius:8px;font-size:14px;font-weight:600;cursor:pointer';wb.onclick=function(){window.location.href='/takserver'};wa.appendChild(wt);wa.appendChild(wb);document.getElementById('deploy-log-area').after(wa)}
            else if(d.error){const b=document.getElementById('deploy-btn');if(b){b.textContent='\u2717 Deployment Failed';b.style.background='var(--red)';b.style.opacity='1'}}
        }catch(e){pollFails++;if(pollFails<30)setTimeout(poll,2000)}
    };poll();
}
var upgradeLogIndex=0;
var upgradeXhr=null,upgradeFileReady=false;
var upgradeUploadedPackages=[];

function isUpgradeTwoServerMode(){
  var input=document.getElementById('upgrade-file-input');
  return input&&input.hasAttribute('multiple');
}
// Split pair: the database package follows the OS of Server One, which can differ from this server.
function isUpgradeFileTypeOk(name,ext){
  var n=(name||'').toLowerCase();
  if(n.endsWith(ext))return true;
  return ext!=='.zip'&&isUpgradeTwoServerMode()&&n.indexOf('database')!==-1&&(n.endsWith('.deb')||n.endsWith('.rpm'));
}
function updateUpgradeFileReady(){
  var twoServer=isUpgradeTwoServerMode();
  if(twoServer){
    var hasCore=upgradeUploadedPackages.some(function(p){return /core/.test(p.filename);});
    var hasDb=upgradeUploadedPackages.some(function(p){return /database/.test(p.filename);});
    upgradeFileReady=hasCore&&hasDb;
  }else{
    upgradeFileReady=upgradeUploadedPackages.length>=1;
  }
  var msg=document.getElementById('tak-update-msg');
  if(msg){
    if(upgradeFileReady)msg.textContent='';
    else if(twoServer&&upgradeUploadedPackages.length>0)msg.textContent='Upload both core and database packages.';
  }
}

function cancelUpgradeUpload(rowToRemove){
  if(upgradeXhr){upgradeXhr.abort();upgradeXhr=null;}
  if(rowToRemove&&rowToRemove.parentNode){rowToRemove.parentNode.removeChild(rowToRemove);}
  var pa=document.getElementById('upgrade-progress-area');
  if(pa&&pa.children.length===0){var ua=document.getElementById('upgrade-upload-area');if(ua){ua.style.maxHeight='';ua.style.padding='';}}
}

async function removeUpgradeFile(filename){
  try{
    var r=await fetch('/api/upload/takserver/delete',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({filename:filename}),credentials:'same-origin'});
    var d=await r.json();
    if(!d.success){var m=document.getElementById('tak-update-msg');if(m){m.textContent=d.error||'Remove failed';m.style.color='var(--red)';}return;}
  }catch(e){var m=document.getElementById('tak-update-msg');if(m){m.textContent='Error: '+e.message;m.style.color='var(--red)';}return;}
  upgradeUploadedPackages=upgradeUploadedPackages.filter(function(p){return p.filename!==filename;});
  var pa=document.getElementById('upgrade-progress-area');
  if(pa){var rows=pa.querySelectorAll('.progress-item[data-filename]');for(var i=0;i<rows.length;i++){if(rows[i].getAttribute('data-filename')===filename){rows[i].remove();break;}}}
  if(pa&&pa.children.length===0){var ua=document.getElementById('upgrade-upload-area');if(ua){ua.style.maxHeight='';ua.style.padding='';}}
  updateUpgradeFileReady();
}

function uploadUpgradeDeb(file){
  var _isCtr=document.body&&document.body.getAttribute('data-tak-container')==='true';
  var _nativeExt=(document.body&&document.body.getAttribute('data-tak-native-ext'))||'.deb';
  var _ext=_isCtr?'.zip':_nativeExt;
  if(!file||!isUpgradeFileTypeOk(file.name,_ext)){var m=document.getElementById('tak-update-msg');if(m){m.textContent=_isCtr?'Select the takserver-docker-*.zip bundle.':('Select a '+_ext+' file.');m.style.color='var(--red)';}return;}
  var n=file.name.toLowerCase();
  if(_isCtr){
    if(n.indexOf('docker')===-1){var m=document.getElementById('tak-update-msg');if(m){m.textContent='Upload the official takserver-docker-*.zip bundle (container upgrade).';m.style.color='var(--red)';}return;}
  }else if(isUpgradeTwoServerMode()){
    if(n.indexOf('core')===-1&&n.indexOf('database')===-1){var m=document.getElementById('tak-update-msg');if(m){m.textContent='Split mode: only takserver-core and takserver-database packages are allowed.';m.style.color='var(--red)';}return;}
  }else{
    if(n.indexOf('core')!==-1||n.indexOf('database')!==-1){var m=document.getElementById('tak-update-msg');if(m){m.textContent='One-server upgrade: use the single takserver .deb, not core or database packages.';m.style.color='var(--red)';}return;}
  }
  var pa=document.getElementById('upgrade-progress-area');
  var fnEl=document.getElementById('upgrade-filename');if(fnEl){fnEl.style.display='none';}
  var ua=document.getElementById('upgrade-upload-area');if(ua){ua.style.maxHeight='80px';ua.style.padding='16px';}
  var row=document.createElement('div');row.className='progress-item';
  var top=document.createElement('div');top.style.cssText='display:flex;justify-content:space-between;align-items:center';
  var lbl=document.createElement('span');lbl.style.cssText='font-family:JetBrains Mono,monospace;font-size:13px;color:var(--text-secondary)';lbl.textContent=file.name+' ('+formatSize(file.size)+')';
  var right=document.createElement('span');right.style.cssText='display:flex;align-items:center;gap:8px';
  var pct=document.createElement('span');pct.style.cssText='font-family:JetBrains Mono,monospace;font-size:12px;color:var(--cyan)';pct.textContent='0%';
  var cancelBtn=document.createElement('span');cancelBtn.textContent='\u2717';cancelBtn.style.cssText='color:var(--red);cursor:pointer;font-size:14px';cancelBtn.title='Cancel upload';
  cancelBtn.onclick=function(){if(row._xhr){row._xhr.abort();row._xhr=null;}cancelUpgradeUpload(row);};
  right.appendChild(pct);right.appendChild(cancelBtn);top.appendChild(lbl);top.appendChild(right);
  var barOuter=document.createElement('div');barOuter.className='progress-bar-outer';
  var barInner=document.createElement('div');barInner.className='progress-bar-inner';barInner.style.width='0%';
  barOuter.appendChild(barInner);row.appendChild(top);row.appendChild(barOuter);pa.appendChild(row);
  var fd=new FormData();fd.append('files',file);
  var xhr=new XMLHttpRequest();
  row._xhr=xhr;upgradeXhr=xhr;
  xhr.upload.onprogress=function(e){if(e.lengthComputable){var p=Math.round((e.loaded/e.total)*100);barInner.style.width=p+'%';pct.textContent=p+'%';}};
  xhr.onload=function(){
    row._xhr=null;upgradeXhr=null;barInner.style.width='100%';cancelBtn.remove();
    if(xhr.status===200){var d=JSON.parse(xhr.responseText);if(d.error){barInner.style.background='var(--red)';pct.textContent=d.error;pct.style.color='var(--red)';return;}
      var pkg=(d.packages&&d.packages.length)?d.packages[0]:d.package;
      var filename=pkg?pkg.filename:file.name;
      var sizeMb=pkg&&pkg.size_mb!=null?pkg.size_mb:(file.size/(1024*1024)).toFixed(1);
      var pa=document.getElementById('upgrade-progress-area');
      if(pa){var rows=pa.querySelectorAll('.progress-item[data-filename]');for(var i=0;i<rows.length;i++){if(rows[i]!==row&&rows[i].getAttribute('data-filename')===filename){rows[i].remove();break;}}}
      if(!upgradeUploadedPackages.some(function(p){return p.filename===filename;}))upgradeUploadedPackages.push({filename:filename,size_mb:sizeMb});
      row.setAttribute('data-filename',filename);
      barInner.style.background='var(--green)';pct.style.color='var(--green)';pct.textContent='\u2713 ';
      var rBtn=document.createElement('span');rBtn.textContent='\u2717';rBtn.style.cssText='color:var(--red);cursor:pointer;margin-left:8px;font-size:14px';rBtn.title='Remove';rBtn.onclick=function(){removeUpgradeFile(filename);};
      pct.appendChild(rBtn);
      updateUpgradeFileReady();
      var m=document.getElementById('tak-update-msg');if(m)m.textContent='';
    }
    else{
      // Non-200 (e.g. wrong package family for this OS). Surface the server's
      // message \u2014 a bare red \u2717 left operators guessing why the upload failed.
      var _emsg='Upload rejected';
      try{var _ed=JSON.parse(xhr.responseText);if(_ed&&_ed.error)_emsg=_ed.error;}catch(_e){}
      barInner.style.background='var(--red)';pct.style.color='var(--red)';
      lbl.innerHTML=file.name+' \u2014 <span style="color:var(--red)">'+_emsg+'</span>';
      pct.textContent='\u2717';
      var _xb=document.createElement('span');_xb.textContent=' \u2717';_xb.style.cssText='color:var(--red);cursor:pointer;margin-left:8px;opacity:0.8';_xb.title='Dismiss';_xb.onclick=function(ev){ev.stopPropagation();row.remove();};pct.appendChild(_xb);
    }
  };
  xhr.onerror=function(){row._xhr=null;upgradeXhr=null;barInner.style.background='var(--red)';pct.textContent='\u2717 Failed';pct.style.color='var(--red)';};
  xhr.onabort=function(){row._xhr=null;upgradeXhr=null;};
  xhr.timeout=1800000;
  xhr.ontimeout=function(){row._xhr=null;upgradeXhr=null;barInner.style.background='var(--red)';pct.textContent='Timeout';pct.style.color='var(--red)';};
  xhr.open('POST','/api/upload/takserver');xhr.send(fd);
}
function handleUpgradeFile(ev){
  var files=ev.target.files;
  for(var i=0;i<files.length;i++){uploadUpgradeDeb(files[i]);}
}
function handleUpgradeDrop(ev){
  ev.preventDefault();ev.stopPropagation();
  document.getElementById('upgrade-upload-area').classList.remove('dragover');
  var files=ev.dataTransfer.files;
  for(var i=0;i<files.length;i++){uploadUpgradeDeb(files[i]);}
}

function loadExistingUpgradeFiles(){
  var pa=document.getElementById('upgrade-progress-area');
  if(!pa)return;
  fetch('/api/upload/takserver/existing',{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
    var twoServer=isUpgradeTwoServerMode();
    var _rIsCtr=document.body&&document.body.getAttribute('data-tak-container')==='true';
    var _rExt=_rIsCtr?'.zip':((document.body&&document.body.getAttribute('data-tak-native-ext'))||'.deb');
    var pkgs=(d.packages||[]).filter(function(p){var n=(p.filename||'').toLowerCase();if(!isUpgradeFileTypeOk(n,_rExt))return false;if(twoServer)return n.indexOf('core')!==-1||n.indexOf('database')!==-1;return n.indexOf('core')===-1&&n.indexOf('database')===-1;});
    if(pkgs.length===0)return;
    upgradeUploadedPackages=pkgs.slice();
    var ua=document.getElementById('upgrade-upload-area');if(ua){ua.style.maxHeight='80px';ua.style.padding='16px';}
    pkgs.forEach(function(p){
      var row=document.createElement('div');row.className='progress-item';row.setAttribute('data-filename',p.filename);
      var top=document.createElement('div');top.style.cssText='display:flex;justify-content:space-between;align-items:center';
      var lbl=document.createElement('span');lbl.style.cssText='font-family:JetBrains Mono,monospace;font-size:13px;color:var(--text-secondary)';lbl.textContent=p.filename+' ('+p.size_mb+' MB)';
      var right=document.createElement('span');right.style.cssText='display:flex;align-items:center;gap:8px';
      var pct=document.createElement('span');pct.style.cssText='font-family:JetBrains Mono,monospace;font-size:12px;color:var(--green)';pct.textContent='\u2713 ';
      var rBtn=document.createElement('span');rBtn.textContent='\u2717';rBtn.style.cssText='color:var(--red);cursor:pointer;margin-left:8px;font-size:14px';rBtn.title='Remove';rBtn.onclick=function(){removeUpgradeFile(p.filename);};
      pct.appendChild(rBtn);top.appendChild(lbl);top.appendChild(right);right.appendChild(pct);
      var barOuter=document.createElement('div');barOuter.className='progress-bar-outer';
      var barInner=document.createElement('div');barInner.className='progress-bar-inner';barInner.style.width='100%';barInner.style.background='var(--green)';
      barOuter.appendChild(barInner);row.appendChild(top);row.appendChild(barOuter);pa.appendChild(row);
    });
    updateUpgradeFileReady();
  }).catch(function(){});
}
if(document.getElementById('upgrade-progress-area')){loadExistingUpgradeFiles();}

function takToggleUpdate(){takToggleSection('tak-update');}
function takToggleSection(id){var body=document.getElementById(id+'-body');var icon=document.getElementById(id+'-toggle-icon');if(!body)return;var show=body.style.display==='none';body.style.display=show?'block':'none';if(icon)icon.style.transform=show?'rotate(180deg)':'';}
async function startTakUpdate(){
  var btn=document.getElementById('tak-update-btn');var msg=document.getElementById('tak-update-msg');
  if(!upgradeFileReady){if(msg){var _uext=(document.body&&document.body.getAttribute('data-tak-container')==='true')?'.zip':((document.body&&document.body.getAttribute('data-tak-native-ext'))||'.deb');msg.textContent=isUpgradeTwoServerMode()?'Upload both core and database packages first.':('Upload a '+_uext+' package first.');msg.style.color='var(--red)';}return;}
  if(btn)btn.disabled=true;if(msg){msg.textContent='Starting update...';msg.style.color='var(--text-dim)';}
  try{
    var r=await fetch('/api/takserver/update',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({}),credentials:'same-origin'});
    var d=await r.json();
    if(d.error){if(msg){msg.textContent=d.error;msg.style.color='var(--red)';msg.style.whiteSpace='normal';msg.style.lineHeight='1.5';msg.style.display='block';msg.style.marginTop='8px';}if(btn)btn.disabled=false;return;}
    // The red "Last update failed" card is from the previous update. The server now records
    // this update as running, and a reload does not show the card. Remove it here also.
    document.querySelectorAll('.module-last-result[data-module="takserver"]').forEach(function(c){c.remove();});
    var wrap=document.getElementById('upgrade-log-wrap');if(wrap)wrap.style.display='block';
    var el=document.getElementById('upgrade-log');if(el)el.textContent='Connecting...';
    upgradeLogIndex=0;pollUpgradeLog();
  }catch(e){if(msg){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';}if(btn)btn.disabled=false;}
}
function pollUpgradeLog(){
  var el=document.getElementById('upgrade-log');
  if(!el)return;
  var retriesLeft=5;
  function poll(){
    fetch('/api/takserver/update/log?index='+upgradeLogIndex,{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
      if(d.entries&&d.entries.length){if(upgradeLogIndex===0)el.textContent='';el.textContent+=d.entries.join(String.fromCharCode(10))+String.fromCharCode(10);el.scrollTop=el.scrollHeight;upgradeLogIndex=d.total;}
      if(!d.running){var btn=document.getElementById('tak-update-btn');if(btn)btn.disabled=false;if(d.error){var m=document.getElementById('tak-update-msg');if(m){m.textContent='Update failed - read the log above';m.style.color='var(--red)';}}else if(d.complete){if(btn)btn.textContent='Update complete';var m=document.getElementById('tak-update-msg');if(m)m.textContent='Done. Refreshing...';setTimeout(function(){window.location.reload();},1200);}else if(d.error){var m=document.getElementById('tak-update-msg');if(m){m.textContent='Update failed';m.style.color='var(--red)';}}else if(retriesLeft>0){retriesLeft--;setTimeout(poll,400);}}
      else{setTimeout(poll,800);}
    });
  }
  poll();
}
if(document.body.getAttribute('data-tak-deploying')==='true' && document.getElementById('deploy-log')){ pollDeployLog(); }
if(document.body.getAttribute('data-tak-upgrading')==='true' && document.getElementById('upgrade-log')){ upgradeLogIndex=0; pollUpgradeLog(); }

function refreshDbMigrateDebStatus(){
  var statusEl=document.getElementById('db-migrate-deb-status');
  var panel=document.getElementById('db-migrate-deb-panel');
  if(!statusEl)return;
  fetch('/api/takserver/two-server/migration-database-deb-status',{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
    if(d.file_missing){
      statusEl.innerHTML='<span style="color:var(--red)">Uploads list \u201c'+d.filename+'\u201d but the file is missing \u2014 upload the .deb again below.</span>';
      if(panel)panel.style.borderColor='rgba(239,68,68,0.45)';
      return;
    }
    if(d.has_database_deb){
      var v=d.deb_version?' (Version '+d.deb_version+')':'';
      statusEl.innerHTML='\u2713 Ready: <span style="color:var(--green)">'+d.filename+'</span>'+v+' \u2014 must match current Server One at step 4 / Start migration.';
      if(panel)panel.style.borderColor='rgba(34,197,94,0.35)';
    }else{
      statusEl.innerHTML='<span style="color:var(--yellow)">No takserver-database .deb in uploads yet.</span> Drop it below or use the main Deploy/Upgrade upload area at the top of this page.';
      if(panel)panel.style.borderColor='rgba(234,179,8,0.55)';
    }
  }).catch(function(){statusEl.textContent='Could not load upload status.';});
}
function dbMigrateUploadDrop(e){
  e.preventDefault();
  var a=document.getElementById('db-migrate-upload-area');
  if(a)a.classList.remove('dragover');
  if(e.dataTransfer&&e.dataTransfer.files&&e.dataTransfer.files.length){dbMigrateQueueDbDebUpload(e.dataTransfer.files[0]);}
}
function dbMigrateFileInputChange(e){
  var f=e.target&&e.target.files&&e.target.files[0];
  if(f)dbMigrateQueueDbDebUpload(f);
  if(e.target)e.target.value='';
}
function dbMigrateQueueDbDebUpload(file){
  var msg=document.getElementById('db-migrate-msg');
  var n=(file.name||'').toLowerCase();
  if(!n.endsWith('.deb')){
    if(msg){msg.textContent='Use a .deb file (takserver-database).';msg.style.color='var(--red)';}
    return;
  }
  if(n.indexOf('database')===-1){
    if(msg){msg.textContent='Upload takserver-database (filename should contain \u201cdatabase\u201d).';msg.style.color='var(--red)';}
    return;
  }
  var prog=document.getElementById('db-migrate-upload-progress');
  if(!prog)return;
  prog.innerHTML='';
  var id='dm-'+Date.now();
  var row=document.createElement('div');row.id=id;row.style.cssText='font-size:12px;font-family:JetBrains Mono,monospace;margin-top:6px;color:var(--text-secondary)';
  row.textContent=file.name+' \u2014 uploading\u2026';
  prog.appendChild(row);
  var fd=new FormData();fd.append('files',file);
  var xhr=new XMLHttpRequest();
  xhr.onload=function(){
    if(xhr.status===200){
      try{
        var d=JSON.parse(xhr.responseText);
        if(d.success){row.textContent=file.name+' \u2713 uploaded';row.style.color='var(--green)';refreshDbMigrateDebStatus();}
        else{row.textContent=d.error||'Upload failed';row.style.color='var(--red)';}
      }catch(ex){row.textContent='Bad response';row.style.color='var(--red)';}
    }else{row.textContent='Upload failed ('+xhr.status+')';row.style.color='var(--red)';}
  };
  xhr.onerror=function(){row.textContent='Network error';row.style.color='var(--red)';};
  xhr.open('POST','/api/upload/takserver');
  xhr.send(fd);
}
function takToggleDbMigrate(){
  var body=document.getElementById('tak-db-migrate-body');var icon=document.getElementById('tak-db-migrate-toggle-icon');if(!body)return;var show=body.style.display==='none';body.style.display=show?'block':'none';if(icon)icon.style.transform=show?'rotate(180deg)':'';
  if(show)refreshDbMigrateDebStatus();
}
async function dbMigrateEnsureSshKey(){
  var msg=document.getElementById('db-migrate-msg');
  try{
    var r=await fetch('/api/takserver/two-server/ensure-ssh-key',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({}),credentials:'same-origin'});
    var d=await r.json();
    if(!d.success)throw new Error(d.error||'Setup failed');
    if(msg){msg.textContent='\u2713 '+(d.message||'Key ready')+(d.fingerprint?' \u2014 '+d.fingerprint:'');msg.style.color='var(--green)';}
    return d;
  }catch(e){
    if(msg){msg.textContent='\u2717 '+e.message;msg.style.color='var(--red)';}
    throw e;
  }
}
async function dbMigrateInstallSshKey(){
  var msg=document.getElementById('db-migrate-msg');
  var hostEl=document.getElementById('db-migrate-new-host');
  var userEl=document.getElementById('db-migrate-ssh-user');
  var portEl=document.getElementById('db-migrate-ssh-port');
  var host=hostEl&&hostEl.value?hostEl.value.trim():'';
  if(!host){if(msg){msg.textContent='Enter the new Server One host first.';msg.style.color='var(--red)';}return;}
  var password=prompt('New host SSH password (one-time; not stored) — same as wizard step 3:');
  if(password==null)return;
  if(!password.trim()){if(msg){msg.textContent='No password entered.';msg.style.color='var(--yellow)';}return;}
  try{
    var body={password:password,install_host:host};
    if(userEl&&userEl.value.trim())body.install_user=userEl.value.trim();
    if(portEl&&String(portEl.value).trim()!=='')body.install_port=parseInt(portEl.value,10);
    var r=await fetch('/api/takserver/two-server/install-ssh-key',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),credentials:'same-origin'});
    var d=await r.json();
    if(!d.success)throw new Error(d.error||'Install failed');
    if(msg){msg.textContent='\u2713 '+(d.message||'Key installed on new host');msg.style.color='var(--green)';}
    return d;
  }catch(e){
    if(msg){msg.textContent='\u2717 '+e.message;msg.style.color='var(--red)';}
    throw e;
  }
}
async function dbMigrateDeployServerOne(){
  var msg=document.getElementById('db-migrate-msg');
  var hostEl=document.getElementById('db-migrate-new-host');
  var userEl=document.getElementById('db-migrate-ssh-user');
  var portEl=document.getElementById('db-migrate-ssh-port');
  var host=hostEl&&hostEl.value?hostEl.value.trim():'';
  if(!host){if(msg){msg.textContent='Enter the new Server One host first.';msg.style.color='var(--red)';}return;}
  try{
    var st=await fetch('/api/takserver/two-server/migration-database-deb-status',{credentials:'same-origin'}).then(function(r){return r.json();});
    if(!st.has_database_deb||st.file_missing){
      if(msg){msg.textContent=st.file_missing?'Database .deb missing on disk \u2014 upload again in the panel above.':'Upload takserver-database .deb in the panel above first.';msg.style.color='var(--red)';}
      refreshDbMigrateDebStatus();
      return;
    }
  }catch(e){}
  if(!confirm('Install takserver-database on '+host+'? The uploaded database .deb must match the version on your current Server One (enforced). Saved current Server One is not switched until after migration.'))return;
  if(msg){msg.textContent='Deploying database package to new host\u2026';msg.style.color='var(--cyan)';}
  try{
    var body={deploy_target_host:host};
    if(userEl&&userEl.value.trim())body.deploy_target_user=userEl.value.trim();
    if(portEl&&String(portEl.value).trim()!==''){var pp=parseInt(portEl.value,10);if(!isNaN(pp))body.deploy_target_port=pp;}
    var r=await fetch('/api/takserver/two-server/deploy-server-one',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),credentials:'same-origin'});
    var d=await r.json();
    if(!d.success)throw new Error(d.error||'Deploy failed');
    if(msg){msg.textContent='\u2713 '+(d.message||'Deploy complete')+(d.log&&d.log.length?'\n'+d.log.slice(-5).join('\n'):'');msg.style.color='var(--green)';}
    refreshDbMigrateDebStatus();
    return d;
  }catch(e){
    if(msg){msg.textContent='\u2717 '+e.message;msg.style.color='var(--red)';}
    throw e;
  }
}
var migrateLogIndex=0;
async function startDbMigrate(){
  var hostEl=document.getElementById('db-migrate-new-host');
  var userEl=document.getElementById('db-migrate-ssh-user');
  var portEl=document.getElementById('db-migrate-ssh-port');
  var msg=document.getElementById('db-migrate-msg');
  var btn=document.getElementById('db-migrate-start-btn');
  var host=hostEl&&hostEl.value?hostEl.value.trim():'';
  if(!host){if(msg){msg.textContent='Enter the new Server One host.';msg.style.color='var(--red)';}return;}
  try{
    var st=await fetch('/api/takserver/two-server/migration-database-deb-status',{credentials:'same-origin'}).then(function(r){return r.json();});
    if(!st.has_database_deb||st.file_missing){
      if(msg){msg.textContent=st.file_missing?'Database .deb missing \u2014 upload again in the panel above.':'Upload takserver-database .deb in the panel above before starting migration.';msg.style.color='var(--red)';}
      refreshDbMigrateDebStatus();
      return;
    }
  }catch(e){}
  if(!confirm('This will STOP TAK Server, copy the cot database to the new host, replace cot on the new host, and point TAK at the new database. Continue?'))return;
  if(btn)btn.disabled=true;
  if(msg){msg.textContent='Starting...';msg.style.color='var(--text-dim)';}
  try{
    var payload={new_host:host};
    if(userEl&&userEl.value.trim())payload.new_ssh_user=userEl.value.trim();
    if(portEl&&String(portEl.value).trim()!==''){var pp2=parseInt(portEl.value,10);if(!isNaN(pp2))payload.new_ssh_port=pp2;}
    var r;
    try{
      r=await fetch('/api/takserver/two-server/migrate-database/start',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(payload),credentials:'same-origin'});
    }catch(net){
      if(msg){msg.textContent='Cannot reach this site (network or proxy timeout). If you use Caddy/nginx, allow long requests or pull latest infra-TAK — migration work now starts in the background immediately.';msg.style.color='var(--red)';}
      if(btn)btn.disabled=false;
      return;
    }
    var raw=await r.text();
    var d={};
    try{d=raw?JSON.parse(raw):{};}catch(pe){
      if(msg){msg.textContent='HTTP '+r.status+': '+(raw?raw.slice(0,200):'empty response');msg.style.color='var(--red)';}
      if(btn)btn.disabled=false;
      return;
    }
    if(d.error){if(msg){msg.textContent=d.error;msg.style.color='var(--red)';}if(btn)btn.disabled=false;return;}
    if(!r.ok){if(msg){msg.textContent=(d.error||d.message||'HTTP '+r.status);msg.style.color='var(--red)';}if(btn)btn.disabled=false;return;}
    var wrap=document.getElementById('db-migrate-log-wrap');if(wrap)wrap.style.display='block';
    var el=document.getElementById('db-migrate-log');if(el)el.textContent='Connecting...';
    migrateLogIndex=0;pollMigrateLog();
  }catch(e){if(msg){msg.textContent='Error: '+(e.message||String(e));msg.style.color='var(--red)';}if(btn)btn.disabled=false;}
}
function pollMigrateLog(){
  var el=document.getElementById('db-migrate-log');
  if(!el)return;
  var retriesLeft=5;
  function poll(){
    fetch('/api/takserver/two-server/migrate-database/log?index='+migrateLogIndex,{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
      if(d.entries&&d.entries.length){if(migrateLogIndex===0)el.textContent='';el.textContent+=d.entries.join(String.fromCharCode(10))+String.fromCharCode(10);el.scrollTop=el.scrollHeight;migrateLogIndex=d.total;}
      if(!d.running){var btn=document.getElementById('db-migrate-start-btn');if(btn)btn.disabled=false;if(d.complete){var m=document.getElementById('db-migrate-msg');if(m){m.textContent='Done. Refreshing...';m.style.color='var(--green)';}setTimeout(function(){window.location.reload();},1800);}else if(d.error){var m2=document.getElementById('db-migrate-msg');if(m2){m2.textContent='Migration failed — see log';m2.style.color='var(--red)';}}else if(retriesLeft>0){retriesLeft--;setTimeout(poll,400);}}
      else{setTimeout(poll,800);}
    });
  }
  poll();
}
if(document.body.getAttribute('data-tak-migrating')==='true' && document.getElementById('db-migrate-log')){migrateLogIndex=0;pollMigrateLog();}
if(document.getElementById('db-migrate-deb-panel')){refreshDbMigrateDebStatus();}

/* ── Federation section ─────────────────────────────────────────────── */
var _fedInfo=null;
function loadFederationInfo(){
  fetch('/api/takserver/federation-info',{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
    _fedInfo=d;
    var dot=document.getElementById('fed-v2-status');
    var lbl=document.getElementById('fed-v2-label');
    var portLbl=document.getElementById('fed-v2-port-label');
    if(d.v2_enabled){
      if(dot)dot.style.background='var(--green)';
      if(lbl)lbl.textContent='Enabled';
      if(portLbl)portLbl.textContent='Port '+d.v2_port;
    }else{
      if(dot)dot.style.background='var(--red)';
      if(lbl)lbl.textContent='Not enabled';
      if(portLbl)portLbl.textContent=d.v2_port?'Port '+d.v2_port+' (disabled)':'Enable V2 in Web Admin → Federation';
    }
    var fwDot=document.getElementById('fed-fw-status');
    var fwLbl=document.getElementById('fed-fw-label');
    var fwBtn=document.getElementById('fed-fw-btn');
    if(!d.v2_port){
      if(fwDot)fwDot.style.background='var(--text-dim)';
      if(fwLbl)fwLbl.textContent='No federation port detected';
      if(fwBtn){fwBtn.disabled=true;fwBtn.textContent='N/A';}
    }else if(d.firewall_open){
      if(fwDot)fwDot.style.background='var(--green)';
      if(fwLbl)fwLbl.textContent='Port '+d.v2_port+' open (accepting inbound)';
      if(fwBtn){fwBtn.disabled=false;fwBtn.textContent='Close port '+d.v2_port;fwBtn.setAttribute('data-action','close');}
    }else{
      if(fwDot)fwDot.style.background='var(--yellow, #eab308)';
      if(fwLbl)fwLbl.textContent='Port '+d.v2_port+' closed (no inbound)';
      if(fwBtn){fwBtn.disabled=false;fwBtn.textContent='Open port '+d.v2_port;fwBtn.setAttribute('data-action','open');}
    }
    var caBtn=document.getElementById('fed-ca-download');
    var caMsg=document.getElementById('fed-ca-msg');
    if(!d.ca_exists){
      if(caBtn)caBtn.style.opacity='0.4';
      if(caMsg)caMsg.textContent='ca.pem not found — deploy TAK Server first';
    }
  }).catch(function(){});
}
function toggleFedFirewall(){
  if(!_fedInfo||!_fedInfo.v2_port)return;
  var btn=document.getElementById('fed-fw-btn');
  var msg=document.getElementById('fed-fw-msg');
  var action=btn?btn.getAttribute('data-action')||'open':'open';
  if(btn)btn.disabled=true;
  if(msg){msg.textContent=action==='open'?'Opening...':'Closing...';msg.style.color='var(--text-dim)';}
  fetch('/api/takserver/federation-firewall',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({port:_fedInfo.v2_port,action:action})}).then(function(r){return r.json();}).then(function(d){
    if(!d.success){if(msg){msg.textContent=d.error||'Failed';msg.style.color='var(--red)';}if(btn)btn.disabled=false;return;}
    if(msg){msg.textContent=action==='open'?'Port opened':'Port closed';msg.style.color='var(--green)';}
    loadFederationInfo();
  }).catch(function(e){if(msg){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';}if(btn)btn.disabled=false;});
}
/* gh #755: federate groups saved as cn=tak_<channel> match no user, so data flows one way. */
function fedGroupsView(fixed){
  var box=document.getElementById('fed-groups-box');
  var t=document.getElementById('fed-groups-title');
  var why=document.getElementById('fed-groups-why');
  var list=document.getElementById('fed-groups-list');
  var btn=document.getElementById('fed-groups-btn');
  var msg=document.getElementById('fed-groups-msg');
  if(box){box.style.borderColor=fixed?'var(--green)':'var(--yellow, #eab308)';box.style.background=fixed?'rgba(34,197,94,0.08)':'rgba(234,179,8,0.08)';}
  if(t){t.textContent=fixed?'Federation group names fixed':'Federation group names need fixing';t.style.color=fixed?'var(--green)':'var(--yellow, #eab308)';}
  if(why)why.style.display=fixed?'none':'';
  if(list)list.style.display=fixed?'none':'';
  if(btn){btn.style.display=fixed?'none':'';btn.disabled=false;}
  if(msg){msg.textContent=fixed?'Done. The federate groups now use the plain channel names. TAK Server did not restart.':'';msg.style.color=fixed?'var(--green)':'var(--text-dim)';}
}
function loadFedGroupsCheck(afterFix){
  var box=document.getElementById('fed-groups-box');
  if(!box)return;
  fetch('/api/takserver/federation-groups-check',{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
    var list=document.getElementById('fed-groups-list');
    if(!d||!d.supported||!d.count||!d.federates||!d.federates.length){
      if(afterFix===true){fedGroupsView(true);box.style.display='block';}else{box.style.display='none';}
      return;
    }
    fedGroupsView(false);
    if(list){
      list.textContent='';
      d.federates.forEach(function(f){
        (f.groups||[]).forEach(function(g){
          var li=document.createElement('li');
          li.textContent=f.name+': '+g.group+' \u2192 '+g.plain+' ('+g.directions.join(', ').toLowerCase()+')';
          list.appendChild(li);
        });
        (f.maps||[]).forEach(function(m){
          var li=document.createElement('li');
          li.textContent=f.name+': mapping '+m.remote+' \u2192 '+m.local+' becomes '+m.plain;
          list.appendChild(li);
        });
      });
    }
    box.style.display='block';
  }).catch(function(){});
}
function fixFedGroups(){
  var btn=document.getElementById('fed-groups-btn');
  var msg=document.getElementById('fed-groups-msg');
  if(btn)btn.disabled=true;
  if(msg){msg.textContent='Fixing...';msg.style.color='var(--text-dim)';}
  fetch('/api/takserver/federation-groups-fix',{method:'POST',credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
    if(d&&d.success){
      if(msg){msg.textContent='Fixed. Checking again...';msg.style.color='var(--green)';}
      setTimeout(function(){loadFedGroupsCheck(true);},1500);
    }else{
      if(msg){msg.textContent=(d&&(d.error||(d.errors&&d.errors[0])))||'Failed';msg.style.color='var(--red)';}
      if(btn)btn.disabled=false;
    }
  }).catch(function(e){if(msg){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';}if(btn)btn.disabled=false;});
}
if(document.getElementById('federation-body')){loadFederationInfo();loadFedGroupsCheck();}

/* ── TAK Server Plugins ─────────────────────────────────────────────── */
var _takPluginPendingFiles=[],_takPluginLogIdx=0,_takPluginLogInterval=null;

function takTogglePlugins(){
  var body=document.getElementById('tak-plugins-body');
  var icon=document.getElementById('tak-plugins-toggle-icon');
  if(!body)return;
  var show=body.style.display==='none';
  body.style.display=show?'block':'none';
  if(icon)icon.style.transform=show?'rotate(180deg)':'';
  if(show)loadPlugins();
}

function loadPlugins(){
  var el=document.getElementById('tak-plugins-list');
  if(!el)return;
  el.textContent='Loading...';
  fetch('/api/takserver/plugins/list',{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
    if(!d.plugins||!d.plugins.length){
      el.innerHTML='<span style="color:var(--text-dim)">No plugins installed. Upload a .jar to get started.</span>';
      return;
    }
    var rows=d.plugins.map(function(p){
      var name=p.jar||p.classname||'Unknown';
      var configLabel=p.has_config
        ?'<span style="color:var(--green);font-size:11px">&#10003; config</span>'
        :'<span style="color:var(--text-dim);font-size:11px">no config yet</span>';
      var classKey=p.classname||'';
      var jarKey=p.jar||'';
      var configBtn=classKey
        ?'<button type="button" onclick="takPluginToggleConfig('+jsArg(classKey)+')" style="padding:4px 10px;background:transparent;color:var(--cyan);border:1px solid var(--border);border-radius:6px;font-size:11px;cursor:pointer;font-family:\'JetBrains Mono\',monospace">Edit config</button>'
        :'';
      var removeBtn=jarKey
        ?'<button type="button" onclick="takPluginRemove('+jsArg(jarKey)+')" style="padding:4px 10px;background:transparent;color:var(--red);border:1px solid rgba(239,68,68,0.3);border-radius:6px;font-size:11px;cursor:pointer;font-family:\'JetBrains Mono\',monospace">Remove</button>'
        :'';
      var configSection=classKey
        ?'<div id="tak-plugin-cfg-'+escapeHtml(classKey)+'" style="display:none;margin-top:10px;padding:12px;background:rgba(6,182,212,0.04);border:1px solid var(--border);border-radius:8px">'
          +'<div style="font-size:11px;color:var(--text-dim);margin-bottom:6px;font-family:\'JetBrains Mono\',monospace">'+escapeHtml(classKey)+'.yaml</div>'
          +'<textarea id="tak-plugin-cfg-txt-'+escapeHtml(classKey)+'" style="width:100%;min-height:140px;background:#0a0e1a;border:1px solid var(--border);border-radius:6px;color:var(--text-primary);font-family:\'JetBrains Mono\',monospace;font-size:11px;padding:10px;box-sizing:border-box;resize:vertical" spellcheck="false"></textarea>'
          +'<div style="display:flex;align-items:center;gap:10px;margin-top:8px">'
          +'<button type="button" onclick="takPluginSaveConfig('+jsArg(classKey)+')" style="padding:6px 14px;background:linear-gradient(135deg,#1e40af,#0e7490);color:#fff;border:none;border-radius:6px;font-size:12px;font-weight:600;cursor:pointer">Save</button>'
          +'<span id="tak-plugin-cfg-msg-'+escapeHtml(classKey)+'" style="font-size:11px;color:var(--text-dim)"></span>'
          +'</div>'
          +'</div>'
        :'';
      return '<div style="padding:10px 14px;background:rgba(6,182,212,0.03);border:1px solid var(--border);border-radius:8px;margin-bottom:8px">'
        +'<div style="display:flex;align-items:center;justify-content:space-between;flex-wrap:wrap;gap:8px">'
        +'<div><span style="font-family:\'JetBrains Mono\',monospace;font-size:13px;color:var(--text-primary)">'+escapeHtml(name)+'</span> '+configLabel+'</div>'
        +'<div style="display:flex;gap:6px">'+configBtn+' '+removeBtn+'</div>'
        +'</div>'
        +configSection
        +'</div>';
    });
    el.innerHTML=rows.join('');
  }).catch(function(){el.textContent='Could not load plugin list.';});
}

function takPluginToggleConfig(classname){
  var panel=document.getElementById('tak-plugin-cfg-'+classname);
  if(!panel)return;
  var showing=panel.style.display==='block';
  panel.style.display=showing?'none':'block';
  if(!showing){
    var txt=document.getElementById('tak-plugin-cfg-txt-'+classname);
    var msg=document.getElementById('tak-plugin-cfg-msg-'+classname);
    if(txt)txt.value='Loading...';
    fetch('/api/takserver/plugins/config/'+encodeURIComponent(classname),{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
      if(!txt)return;
      if(d.exists){txt.value=d.content;}
      else{txt.value='';if(msg){msg.textContent='Config will be generated on first run after restart';msg.style.color='var(--text-dim)';}}
    }).catch(function(){if(txt)txt.value='';});
  }
}

async function takPluginSaveConfig(classname){
  var txt=document.getElementById('tak-plugin-cfg-txt-'+classname);
  var msg=document.getElementById('tak-plugin-cfg-msg-'+classname);
  if(!txt||!msg)return;
  msg.textContent='Saving...';msg.style.color='var(--text-dim)';
  try{
    var r=await fetch('/api/takserver/plugins/config/'+encodeURIComponent(classname),{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({content:txt.value})});
    var d=await r.json();
    if(d.success){msg.textContent='\u2713 Saved — restart TAK Server to apply';msg.style.color='var(--green)';}
    else{msg.textContent=d.error||'Save failed';msg.style.color='var(--red)';}
  }catch(e){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';}
}

function takPluginDrop(e){
  e.preventDefault();
  var area=document.getElementById('tak-plugin-upload-area');
  if(area)area.classList.remove('dragover');
  var files=e.dataTransfer&&e.dataTransfer.files;
  if(files&&files.length)_takPluginSetFiles(Array.from(files));
}

function takPluginFileChange(e){
  var files=e.target&&e.target.files;
  if(files&&files.length)_takPluginSetFiles(Array.from(files));
  if(e.target)e.target.value='';
}

function _takPluginSetFiles(incoming){
  var msg=document.getElementById('tak-plugin-install-msg');
  var btn=document.getElementById('tak-plugin-install-btn');
  var listEl=document.getElementById('tak-plugin-upload-filelist');
  var txtEl=document.getElementById('tak-plugin-upload-text');
  var bad=incoming.filter(function(f){var n=(f.name||'').toLowerCase();return !n.endsWith('.jar')&&!n.endsWith('.yaml');});
  if(bad.length){if(msg){msg.textContent='Only .jar and .yaml files are accepted';msg.style.color='var(--red)';}return;}
  // Merge with existing queue (replace same-type duplicate)
  incoming.forEach(function(f){
    var t=(f.name||'').toLowerCase().endsWith('.jar')?'jar':'yaml';
    _takPluginPendingFiles=_takPluginPendingFiles.filter(function(p){return p.type!==t;});
    _takPluginPendingFiles.push({file:f,type:t});
  });
  // Render file list
  if(listEl){
    listEl.style.display='flex';
    listEl.innerHTML=_takPluginPendingFiles.map(function(p){
      return '<div style="display:flex;align-items:center;gap:8px">'
        +'<span style="font-family:\'JetBrains Mono\',monospace;font-size:12px;color:var(--cyan)">'+p.file.name+'</span>'
        +'<span style="font-size:10px;color:var(--text-dim);background:rgba(6,182,212,0.08);border:1px solid var(--border);border-radius:4px;padding:1px 6px">'+p.type+'</span>'
        +'</div>';
    }).join('');
  }
  if(txtEl)txtEl.style.display=_takPluginPendingFiles.length?'none':'block';
  if(btn)btn.disabled=_takPluginPendingFiles.length===0;
  if(msg){msg.textContent='';msg.style.color='';}
}

async function takPluginInstall(){
  var btn=document.getElementById('tak-plugin-install-btn');
  var msg=document.getElementById('tak-plugin-install-msg');
  var logWrap=document.getElementById('tak-plugin-log-wrap');
  var logEl=document.getElementById('tak-plugin-log');
  if(!_takPluginPendingFiles.length){if(msg){msg.textContent='Select a file first';msg.style.color='var(--red)';}return;}
  if(btn)btn.disabled=true;
  // Sort: install YAML after JAR so config is present when JAR runs
  var queue=_takPluginPendingFiles.slice().sort(function(a,b){return a.type==='jar'?-1:1;});
  var jarDone=false;
  for(var i=0;i<queue.length;i++){
    var item=queue[i];
    if(msg){msg.textContent='Uploading '+item.file.name+'…';msg.style.color='var(--text-dim)';}
    try{
      var fd=new FormData();
      fd.append('file',item.file);
      var r=await fetch('/api/upload/takserver-plugin',{method:'POST',credentials:'same-origin',body:fd});
      var d=await r.json();
      if(!d.success){if(msg){msg.textContent=d.error||'Upload failed';msg.style.color='var(--red)';}if(btn)btn.disabled=false;return;}
      if(msg){msg.textContent='Installing '+item.file.name+'…';msg.style.color='var(--text-dim)';}
      var installUrl=item.type==='jar'?'/api/takserver/plugins/install-jar':'/api/takserver/plugins/install-yaml';
      var r2=await fetch(installUrl,{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({filename:d.filename})});
      var d2=await r2.json();
      if(!d2.success){if(msg){msg.textContent=d2.error||'Install failed';msg.style.color='var(--red)';}if(btn)btn.disabled=false;return;}
      if(item.type==='yaml'){
        // YAML installs instantly — no log needed
        if(i===queue.length-1&&!jarDone){
          if(msg){msg.textContent='\u2713 Config file installed';msg.style.color='var(--green)';}
          _takPluginShowRestartBanner();
          if(btn)btn.disabled=false;
          loadPlugins();
        }
      } else {
        // JAR — poll log; after log completes, loop continues to install YAML if present
        jarDone=true;
        if(logWrap)logWrap.style.display='block';
        if(logEl)logEl.textContent='Connecting...';
        _takPluginLogIdx=0;
        if(msg){msg.textContent='';msg.style.color='';}
        await new Promise(function(resolve){
          _takPluginPollLogOnce(resolve);
        });
      }
    }catch(e){if(msg){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';}if(btn)btn.disabled=false;return;}
  }
  // All done
  _takPluginPendingFiles=[];
  var listEl=document.getElementById('tak-plugin-upload-filelist');
  var txtEl=document.getElementById('tak-plugin-upload-text');
  if(listEl){listEl.style.display='none';listEl.innerHTML='';}
  if(txtEl)txtEl.style.display='block';
  var allYaml=queue.every(function(p){return p.type==='yaml';});
  if(allYaml){if(msg){msg.textContent='\u2713 Config file installed';msg.style.color='var(--green)';}}
  else{if(msg){msg.textContent='\u2713 Plugin installed';msg.style.color='var(--green)';}}
  _takPluginShowRestartBanner();
  if(btn)btn.disabled=false;
  loadPlugins();
}

function _takPluginPollLog(){
  _takPluginPollLogOnce(null);
}

function _takPluginPollLogOnce(onDone){
  var logEl=document.getElementById('tak-plugin-log');
  var msg=document.getElementById('tak-plugin-install-msg');
  var btn=document.getElementById('tak-plugin-install-btn');
  function poll(){
    fetch('/api/takserver/plugins/install/log?index='+_takPluginLogIdx,{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
      if(d.entries&&d.entries.length){if(_takPluginLogIdx===0&&logEl)logEl.textContent='';if(logEl){logEl.textContent+=d.entries.join('\n')+'\n';logEl.scrollTop=logEl.scrollHeight;}_takPluginLogIdx=d.total;}
      if(!d.running){
        if(d.complete){
          if(!onDone&&msg){msg.textContent='\u2713 Installed';msg.style.color='var(--green)';}
          if(!onDone){_takPluginShowRestartBanner();loadPlugins();if(btn)btn.disabled=false;}
        }else if(d.error){
          if(msg){msg.textContent='Install failed';msg.style.color='var(--red)';}
          if(!onDone&&btn)btn.disabled=false;
        }
        if(onDone)onDone();
      }else{setTimeout(poll,800);}
    }).catch(function(){setTimeout(poll,1500);});
  }
  poll();
}

function _takPluginShowRestartBanner(){
  var banner=document.getElementById('tak-plugins-restart-banner');
  if(banner)banner.style.display='flex';
}

async function takPluginRestartNow(btn){
  if(!confirm('Restart TAK Server now to apply plugin changes?'))return;
  if(btn){btn.disabled=true;btn.textContent='Restarting\u2026';}
  try{
    await fetch('/api/takserver/control',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({action:'restart',target:'core'})});
    sessionStorage.setItem('tak_just_started','1');
    window.location.reload();
  }catch(e){
    if(btn){btn.disabled=false;btn.textContent='\u21BB Restart Now';}
    alert('Restart failed: '+e.message);
  }
}

async function takPluginRemove(jarname){
  if(!confirm('Remove '+jarname+' and its config file?\n\nTAK Server will need a restart.')){return;}
  var msg=document.getElementById('tak-plugin-install-msg');
  if(msg){msg.textContent='Removing...';msg.style.color='var(--text-dim)';}
  try{
    var r=await fetch('/api/takserver/plugins/remove/'+encodeURIComponent(jarname),{method:'POST',credentials:'same-origin'});
    var d=await r.json();
    if(d.success){
      if(msg){msg.textContent='\u2713 Removed';msg.style.color='var(--green)';}
      _takPluginShowRestartBanner();
      loadPlugins();
    }else{if(msg){msg.textContent=d.error||'Remove failed';msg.style.color='var(--red)';}}
  }catch(e){if(msg){msg.textContent='Error: '+e.message;msg.style.color='var(--red)';}}
}
