if(typeof initLogToolbar==='function'){initLogToolbar('gd-deploy-log');initLogToolbar('gd-activity-log');}
var gdLogIndex=0,gdLogInterval=null;
function startGuarddogDeploy(){var btn=document.getElementById('gd-deploy-btn');var emailEl=document.getElementById('gd-notify-email');var errEl=document.getElementById('gd-deploy-email-err');var email=(emailEl&&emailEl.value)?emailEl.value.trim():'';if(errEl)errEl.style.display='none';if(btn)btn.disabled=true;document.getElementById('gd-log-card').style.display='block';document.getElementById('gd-deploy-log').textContent='Starting...';gdLogIndex=0;
var nickEl=document.getElementById('gd-server-nickname');var nick=(nickEl&&nickEl.value)?nickEl.value.trim():'';fetch('/api/guarddog/deploy',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({alert_email:email,server_nickname:nick}),credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
if(d.error){var lg=document.getElementById('gd-log-card');var dyn=document.getElementById('gd-deploy-log');if(dyn)dyn.textContent='Error: '+d.error;if(lg&&!document.getElementById('deploy-fail-banner')){var b=document.createElement('div');b.id='deploy-fail-banner';b.style.cssText='background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.3);border-radius:8px;padding:12px 16px;margin-bottom:12px;font-size:13px;color:var(--red)';b.innerHTML='<strong>\u2717 Deployment failed.</strong> Uninstall (if partial) and retry, or click Retry below.';lg.insertBefore(b,lg.querySelector('.log-box')||lg.firstChild);}if(btn){btn.disabled=false;btn.textContent='\u2717 Deployment failed \u2014 Retry';btn.style.background='var(--red)';btn.style.opacity='1';btn.onclick=function(){btn.textContent='\ud83d\udc15 Deploy Guard Dog';btn.style.background='';startGuarddogDeploy();};}return;}gdPollLog();});}
function gdSectionToggle(header){var body=header.nextElementSibling;var icon=header.querySelector('.gd-collapse-toggle');if(!body)return;if(body.style.display==='block'){body.style.display='none';if(icon)icon.style.transform='rotate(0deg)';}else{body.style.display='block';if(icon)icon.style.transform='rotate(180deg)';}}
function gdSetEnabled(enable,btnEl){var path=enable?'/api/guarddog/enable':'/api/guarddog/disable';var origHtml='';if(btnEl){btnEl.disabled=true;origHtml=btnEl.innerHTML;btnEl.innerHTML='<span class="gd-toggle-spinner"></span> '+(enable?'Enabling…':'Disabling…');}fetch(path,{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({}),credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){if(d.error){if(btnEl){btnEl.disabled=false;btnEl.innerHTML=origHtml;}alert(d.error);return;}location.reload();}).catch(function(e){if(btnEl){btnEl.disabled=false;btnEl.innerHTML=origHtml;}alert(e.message||'Request failed');});}
function gdApplyDockerLogLimits(){var btn=document.getElementById('gd-docker-limits-btn');var msg=document.getElementById('gd-docker-limits-msg');if(msg){msg.textContent='Applying...';msg.style.color='var(--text-dim)';}if(btn)btn.disabled=true;fetch('/api/guarddog/apply-docker-log-limits',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({}),credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){if(btn)btn.disabled=false;if(msg){msg.textContent=d.success?(d.message||'Done.'):(d.error||'Failed');msg.style.color=d.success?'var(--green)':'var(--red)';}}).catch(function(e){if(btn)btn.disabled=false;if(msg){msg.textContent=e.message||'Request failed';msg.style.color='var(--red)';}});}
function gdPollLog(){var logEl=document.getElementById('gd-deploy-log');function poll(){fetch('/api/guarddog/deploy/log?index='+gdLogIndex,{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
if(d.entries&&d.entries.length){if(gdLogIndex===0&&logEl)logEl.textContent='';if(logEl){logEl.textContent+=d.entries.join(String.fromCharCode(10))+String.fromCharCode(10);logEl.scrollTop=logEl.scrollHeight;}gdLogIndex+=d.entries.length;}
if(!d.running){clearInterval(gdLogInterval);var btn=document.getElementById('gd-deploy-btn');if(btn)btn.disabled=false;if(d.complete){if(logEl)logEl.textContent+=String.fromCharCode(10,10)+'Deploy complete. Refreshing...';setTimeout(function(){location.reload();},2000);}else if(d.error){var lc=document.getElementById('gd-log-card');if(logEl)logEl.textContent+=String.fromCharCode(10,10)+'\u2717 Deployment failed (see log above).';if(lc&&!document.getElementById('deploy-fail-banner')){var b=document.createElement('div');b.id='deploy-fail-banner';b.style.cssText='background:rgba(239,68,68,0.1);border:1px solid rgba(239,68,68,0.3);border-radius:8px;padding:12px 16px;margin-bottom:12px;font-size:13px;color:var(--red)';b.innerHTML='<strong>\u2717 Deployment failed.</strong> Uninstall (if partial) and retry, or click Retry below.';lc.insertBefore(b,lc.querySelector('.log-box')||lc.firstChild);}if(btn){btn.textContent='\u2717 Deployment failed \u2014 Retry';btn.style.background='var(--red)';btn.style.opacity='1';btn.onclick=function(){btn.textContent='\ud83d\udc15 Deploy Guard Dog';btn.style.background='';startGuarddogDeploy();};}}}});}poll();gdLogInterval=setInterval(poll,800);}
/* v10.1.57 W5: say WHY the box last went down. helpnow was power-cycled ten times by its
   host while the console showed nothing, and the operator blamed a cert he had changed.
   The whole value here is that the customer's OWN console names the cause. */
var GD_RESTART_LABEL={HYPERVISOR_POWEROFF:'Powered off by the hosting provider',EXTERNAL:'Shut down from outside the OS',UNCLEAN:'Stopped without shutting down',PANIC:'Kernel panic',OOM:'Out of memory',OPERATOR:'Planned reboot'};
function gdFmtDown(s){if(s===null||s===undefined)return'unknown';if(s<120)return s+'s';if(s<7200)return Math.round(s/60)+' min';return Math.floor(s/3600)+'h '+Math.round((s%3600)/60)+'m';}
function gdLoadRestarts(){var card=document.getElementById('gd-restarts-card');var list=document.getElementById('gd-restarts-list');var sum=document.getElementById('gd-restarts-summary');var ban=document.getElementById('gd-restarts-banner');if(!card||!list)return;
fetch('/api/guarddog/restarts',{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
if(!d.success){card.style.display='none';return;}
card.style.display='block';
var n=d.unexpected_7d||0;var up=gdFmtDown(d.uptime_seconds);
if(ban)ban.className='status-banner '+(n>0?'stopped':'running');
if(sum)sum.textContent=(n>0?(n+' unexpected restart'+(n===1?'':'s')+' in the last '+d.window_days+' days'):'No unexpected restarts in the last '+d.window_days+' days')+' — up '+up;
var e=d.entries||[];
if(e.length===0){list.innerHTML='<span style="color:var(--text-dim)">No restarts recorded yet. This fills in the next time the server reboots.</span>';return;}
list.innerHTML=e.slice(0,10).map(function(x){
var lab=GD_RESTART_LABEL[x.verdict]||x.verdict||'Unknown';
var planned=(x.verdict==='OPERATOR');
var col=planned?'var(--text-dim)':'var(--red)';
return '<div style="padding:6px 0;border-bottom:1px solid var(--border)">'
+'<div style="display:flex;justify-content:space-between;gap:10px;flex-wrap:wrap">'
+'<span style="color:'+col+'">'+lab+'</span>'
+'<span style="color:var(--text-dim)">down '+gdFmtDown(x.down_seconds)+'</span></div>'
+'<div style="color:var(--text-dim);font-size:11px">came back '+(x.booted_at||'unknown')+'</div></div>';}).join('');
}).catch(function(){card.style.display='none';});}

(function(){var gdDeploying=document.body.getAttribute('data-gd-deploying')==='true';if(gdDeploying){var c=document.getElementById('gd-log-card');if(c)c.style.display='block';gdPollLog();}})();
var gdUpdateMsgTimer=null;
function gdUpdate(){var btn=document.getElementById('gd-update-btn');var msg=document.getElementById('gd-update-msg');if(!btn)return;btn.disabled=true;clearTimeout(gdUpdateMsgTimer);if(msg){msg.textContent='Updating...';msg.style.color='var(--text-dim)';}fetch('/api/guarddog/update',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({}),credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){btn.disabled=false;if(!msg)return;if(d.success){msg.textContent='✓ '+(d.message||'Updated — refreshing…');msg.style.color='var(--green)';gdRefreshHealth();gdRefreshMonitorHealth();setTimeout(function(){location.reload();},1500);}else{msg.textContent=d.error||'Update failed';msg.style.color='var(--red)';}}).catch(function(e){btn.disabled=false;if(msg){msg.textContent=e.message||'Request failed';msg.style.color='var(--red)';}});}
function gdUninstall(){var pw=document.getElementById('gd-uninstall-password');var msg=document.getElementById('gd-uninstall-msg');if(!pw||!msg)return;msg.textContent='';fetch('/api/guarddog/uninstall',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw.value}),credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){if(d.error){msg.textContent=d.error;return;}msg.textContent='Done. Reloading...';document.getElementById('gd-uninstall-modal').classList.remove('open');setTimeout(function(){location.reload();},800);}).catch(function(e){msg.textContent=e.message||'Request failed';});}
function gdToggleNotifications(){var body=document.getElementById('gd-notify-body');var btn=document.getElementById('gd-notify-toggle-btn');var label=document.getElementById('gd-notify-toggle-label');if(!body)return;var show=body.style.display==='none';body.style.display=show?'block':'none';if(btn){var icon=btn.querySelector('.material-symbols-outlined');if(icon)icon.textContent=show?'expand_less':'expand_more';}if(label)label.textContent=show?'Collapse':'Expand to edit';}
function gdSaveNotifications(){var el=document.getElementById('gd-save-notify-msg');var btn=document.getElementById('gd-save-notify-btn');var emailEl=document.getElementById('gd-notify-email');var nickEl=document.getElementById('gd-server-nickname');var email=(emailEl&&emailEl.value)?emailEl.value.trim():'';var nick=(nickEl&&nickEl.value)?nickEl.value.trim():'';if(el){el.textContent='Saving...';el.style.color='var(--text-dim)';}if(btn)btn.disabled=true;fetch('/api/guarddog/notifications/save',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({alert_email:email,server_nickname:nick}),credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){if(btn)btn.disabled=false;if(el){el.textContent=d.success?(d.message||'Saved.'):(d.error||'Failed');el.style.color=d.success?'var(--green)':'var(--red)';}if(d.success&&typeof gdLoadPauseState==='function')gdLoadPauseState();}).catch(function(e){if(btn)btn.disabled=false;if(el){el.textContent=e.message||'Request failed';el.style.color='var(--red)';}});}
function gdTestEmail(){var el=document.getElementById('gd-test-email-msg');var btn=document.getElementById('gd-test-email-btn');var email=document.getElementById('gd-notify-email');var to=(email&&email.value)?email.value.trim():'';if(!to){el.textContent='Enter an email address.';el.style.color='var(--red)';return;}el.textContent='Sending...';el.style.color='var(--text-dim)';if(btn)btn.disabled=true;fetch('/api/guarddog/test-email',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({to:to,save:true}),credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){if(btn)btn.disabled=false;if(d.success){el.textContent=d.message||'Sent.';el.style.color='var(--green)';if(typeof gdLoadPauseState==='function')gdLoadPauseState();if(document.getElementById('gd-delivery-card')||document.querySelector('.itk-notice[data-key^="gddeliv:"]')){setTimeout(function(){location.reload();},1500);}}else{el.textContent=d.error||'Failed';el.style.color='var(--red)';}}).catch(function(e){if(btn)btn.disabled=false;el.textContent=e.message||'Request failed';el.style.color='var(--red)';});}
function gdSmsProviderChange(){var p=document.getElementById('gd-sms-provider');var v=p?p.value:'';document.getElementById('gd-sms-twilio').style.display=(v==='twilio')?'block':'none';document.getElementById('gd-sms-brevo').style.display=(v==='brevo')?'block':'none';var eb=document.getElementById('gd-brevo-events-btn');if(eb)eb.style.display=(v==='brevo')?'inline-block':'none';if(v==='brevo')gdSenderCheck();}
function gdSenderCheck(){var inp=document.getElementById('gd-sms-br-sender');var ok=document.getElementById('gd-sms-sender-check');var warn=document.getElementById('gd-sms-sender-warn');if(!inp||!ok||!warn)return;var n=(inp.value||'').trim().length;if(n===0){ok.style.display='none';warn.style.display='none';return;}if(n<=11){ok.style.display='inline';warn.style.display='none';}else{warn.style.display='inline';warn.textContent=n+' chars (max 11)';ok.style.display='none';}}
function gdSmsSave(){var el=document.getElementById('gd-sms-msg');var p=document.getElementById('gd-sms-provider');var provider=(p&&p.value)?p.value.trim():'';var body={provider:provider};if(provider==='twilio'){body.account_sid=document.getElementById('gd-sms-tw-account').value.trim();body.auth_token=document.getElementById('gd-sms-tw-auth').value;body.from_number=document.getElementById('gd-sms-tw-from').value.trim();body.to_numbers=document.getElementById('gd-sms-tw-to').value.trim();}else if(provider==='brevo'){body.api_key=document.getElementById('gd-sms-br-api').value;body.sender=document.getElementById('gd-sms-br-sender').value.trim();body.to_numbers=document.getElementById('gd-sms-br-to').value.trim();}el.textContent='Saving...';el.style.color='var(--text-dim)';fetch('/api/guarddog/sms/save',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){if(d.success){el.textContent=d.message||'Saved.';el.style.color='var(--green)';}else{el.textContent=d.error||'Failed';el.style.color='var(--red)';}}).catch(function(e){el.textContent=e.message||'Request failed';el.style.color='var(--red)';});}
function gdTestSms(){var el=document.getElementById('gd-sms-msg');var btn=document.getElementById('gd-test-sms-btn');if(!el)return;el.textContent='Sending test SMS...';el.style.color='var(--text-dim)';if(btn)btn.disabled=true;fetch('/api/guarddog/test-sms',{method:'POST',headers:{'Content-Type':'application/json'},credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){if(btn)btn.disabled=false;if(d.success){el.textContent=d.message||'Test SMS sent.';el.style.color='var(--green)';}else{el.textContent=d.error||'Failed';el.style.color='var(--red)';}}).catch(function(e){if(btn)btn.disabled=false;el.textContent=e.message||'Request failed';el.style.color='var(--red)';});}
function gdBrevoSmsEvents(){var box=document.getElementById('gd-sms-events');var btn=document.getElementById('gd-brevo-events-btn');if(!box)return;box.style.display='block';box.textContent='Loading...';if(btn)btn.disabled=true;fetch('/api/guarddog/brevo-sms-events?days=1',{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){if(btn)btn.disabled=false;if(d.error){box.innerHTML='<span style="color:var(--red)">'+d.error+'</span>';return;}var ev=d.events||[];if(ev.length===0){box.textContent='No SMS events in the last 24h (tag: GuardDog). Send a test SMS and try again.';return;}var lines=ev.map(function(e){var d=e.date?new Date(e.date):null;var t=d?d.toLocaleString():e.date||'-';var evt=e.event||'-';var ph=e.phoneNumber||'';var r=e.reason?(' - '+e.reason):'';return t+' | '+evt+(ph?' | '+ph:'')+r;});box.textContent=lines.join('\n');}).catch(function(e){if(btn)btn.disabled=false;box.innerHTML='<span style="color:var(--red)">Request failed</span>';});}
function gdLoadActivityLog(){var el=document.getElementById('gd-activity-log');if(!el)return;el.textContent='Loading...';var fromVal=document.getElementById('gd-log-from')?document.getElementById('gd-log-from').value:'';var toVal=document.getElementById('gd-log-to')?document.getElementById('gd-log-to').value:'';var q='';if(fromVal)q+='from='+encodeURIComponent(fromVal)+'&';if(toVal)q+='to='+encodeURIComponent(toVal)+'&';fetch('/api/guarddog/activity-log?'+q,{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){if(d.error){el.textContent='Error: '+d.error;return;}if(!d.entries||d.entries.length===0){el.textContent='No entries'+(fromVal||toVal?' for this date range':'')+'.';return;}el.textContent=d.entries.map(function(e){return e.raw;}).join(String.fromCharCode(10));}).catch(function(e){el.textContent='Request failed: '+(e.message||'Unknown error');});}
// v10.1.29 W2 — the Guard Dog card is driven by /api/guarddog/cotdb/diagnose so
// one fetch fills every tile and can never disagree with the verdict or the
// preflight gates. /api/takserver/cot-db-size is deliberately left untouched:
// the TAK Server page (the primary surface) still owns it.
async function gdRefreshCotSize(){var el=document.getElementById('gd-cot-db-size');if(!el)return;el.textContent='...';el.style.color='';
try{var r=await fetch('/api/guarddog/cotdb/diagnose',{credentials:'same-origin'});var d=await r.json();
if(!d.success){el.textContent=d.error||'Error';el.style.color='var(--red)';return;}
gdCotApplyFacts(d.facts||{});}catch(e){el.textContent='Error';}}
// v10.1.29 W1 — CoT database diagnosis. One read-only fetch decides which of the
// four failure modes the box is in and highlights the button that actually helps.
var GD_COT_BTNS={purge:'gd-cot-purge-btn',retention_run:'gd-cot-retention-btn',repack:'gd-cot-repack-btn',vacuum_full:'gd-vacuum-full-btn',vacuum_analyze:'gd-vacuum-analyze-btn'};
var GD_COT_COLORS={no_disk:'var(--red)',retention_stalled:'var(--red)',no_bloat:'var(--yellow)',bloat:'var(--cyan)',stats_stale:'var(--yellow)',no_retention:'var(--red)',healthy:'var(--green)'};
function gdCotHighlight(rec){for(var k in GD_COT_BTNS){var b=document.getElementById(GD_COT_BTNS[k]);if(b)b.style.boxShadow='';}
(rec||[]).forEach(function(k,i){var id=GD_COT_BTNS[k];if(!id)return;var b=document.getElementById(id);if(b)b.style.boxShadow=i===0?'0 0 0 2px var(--cyan)':'0 0 0 1px var(--cyan)';});}
async function gdCotDiagnose(){var out=document.getElementById('gd-vacuum-output');var msg=document.getElementById('gd-vacuum-msg');var btn=document.getElementById('gd-cot-diagnose-btn');
if(btn)btn.disabled=true;if(msg){msg.textContent='';}
if(out){out.style.display='block';out.style.color='var(--text-dim)';out.textContent='Diagnosing… (reading database size, free disk, oldest CoT row, retention state)';}
try{var r=await fetch('/api/guarddog/cotdb/diagnose',{credentials:'same-origin'});var d=await r.json();
if(btn)btn.disabled=false;
if(!d.success){if(out){out.style.color='var(--red)';out.textContent=d.error||'Diagnose failed';}return;}
gdCotApplyFacts(d.facts||{});gdCotHighlight(d.recommend);
var lines=[d.headline,'',d.detail];
var f=d.facts||{};
lines.push('');
if(f.managed_db){lines.push('Database '+(f.db_human||'-')+' · storage: '+(f.fs_free_human||'provider-managed')+' (managed database)');
lines.push('Largest table '+(f.largest_table||'-')+' '+(f.largest_table_human||'-'));}
else{lines.push('Database '+(f.db_human||'-')+' · free disk '+(f.fs_free_human||'-')+(f.fs_pct!==null&&f.fs_pct!==undefined?' ('+f.fs_pct+'%)':'')+' on '+(f.data_directory||'the data directory'));
lines.push('Largest table '+(f.largest_table||'-')+' '+(f.largest_table_human||'-')+' · compacting needs about '+(f.compact_needed_human||'-')+' free');}
// Name the file we ACTUALLY read (retention-policy.yml). Saying CoreConfig.xml
// here sends the next person debugging to the wrong file — the exact wrong turn
// that cost a session on 2026-08-10. And don't quote a dead-tuple count the tile
// beside it is reporting as unknown.
lines.push('Oldest CoT row '+(f.oldest_age_human||'-')+' · retention '+(f.retention_hours?f.retention_hours+' h':'no CoT policy set (retention-policy.yml)')+' · dead tuples '+(f.stats_stale?'unknown (never analyzed)':(typeof f.dead_tuples==='number'?f.dead_tuples.toLocaleString():'-')));
// GH #273: data_feed_cot is sized from the catalog — its tuple stats can read 0.
if(typeof f.feed_cot_bytes==='number')lines.push('data_feed_cot '+(f.feed_cot_human||'-')+(f.feed_cot_orphans?' · has orphaned rows (links to deleted CoT) — the retention guard removes them':' · no orphaned rows'));
if(f.dup_packages&&f.dup_packages.length){lines.push('');lines.push('Duplicate data packages (same file uploaded more than once). Nothing is deleted automatically; remove extra copies from the TAK Server Web Admin (:8443) if they are not needed:');
f.dup_packages.forEach(function(p){lines.push('  '+p.name+' · '+p.copies+' copies · '+p.human+' total ('+p.extra_human+' in extra copies)');});}
if(f.errors&&f.errors.length)lines.push('Could not read: '+f.errors.join(' | '));
if(out){out.style.color=GD_COT_COLORS[d.verdict]||'var(--text-dim)';out.textContent=lines.join(String.fromCharCode(10));}
}catch(e){if(btn)btn.disabled=false;if(out){out.style.color='var(--red)';out.textContent='Request failed';}}}
function gdCotApplyFacts(f){if(!f)return;var n=function(v){return typeof v==='number'?v.toLocaleString():'—';};
var el=document.getElementById('gd-cot-db-size');
if(el){el.textContent=f.db_human||'—';var b=f.db_bytes;if(typeof b==='number'){var gb25=25*1024*1024*1024,gb40=40*1024*1024*1024;el.style.color=b<gb25?'var(--green)':b<gb40?'var(--yellow)':'var(--red)';}else{el.style.color='';}}
// Stale planner stats are not measurements — say so rather than render a
// confident number. nuc reported 821 live / 0 dead for a table holding 80,236.
var stale=!!f.stats_stale;
var mc=document.getElementById('gd-cot-msg-count');if(mc){mc.textContent=n(f.live_rows)+(stale?' (est)':'');mc.style.color=stale?'var(--yellow)':'';}
var dt=document.getElementById('gd-cot-dead-tuples');if(dt){dt.textContent=stale?'unknown':n(f.dead_tuples);dt.title=stale?'ANALYZE has never run on this database, so the dead-tuple count is not trustworthy. Press Optimize Tables, then Diagnose again.':'';if(stale){dt.style.color='var(--yellow)';}else if(typeof f.dead_tuples==='number'){dt.style.color=f.dead_tuples>1000000?'var(--red)':f.dead_tuples>100000?'var(--yellow)':'var(--green)';}}
var fd=document.getElementById('gd-cot-free-disk');if(fd){var p=f.fs_pct;fd.textContent=(f.fs_free_human||'—')+(typeof p==='number'?' ('+p+'%)':'');fd.style.color=typeof p!=='number'?'':p<10?'var(--red)':p<20?'var(--yellow)':'var(--green)';}
var od=document.getElementById('gd-cot-oldest');if(od){od.textContent=f.oldest_age_human||'—';od.style.color=f.retention_stalled?'var(--red)':(f.oldest_age_secs?'var(--green)':'');}
var lt=document.getElementById('gd-cot-largest');if(lt)lt.textContent=(f.largest_table?f.largest_table+' · ':'')+(f.largest_table_human||'—');
var rt=document.getElementById('gd-cot-retention');if(rt){var txt,col;
if(!f.guard_timer_ok&&!f.managed_db){txt='timer '+(f.guard_timer_enabled||'unknown');col='var(--red)';}
else if(f.retention_stalled){txt='STALLED';col='var(--red)';}
else{txt=(f.retention_hours?f.retention_hours+' h':'TTL not set')+(f.managed_db?' · TAK Server retention (managed database)':(f.guard_timer_last_human?' · guard '+f.guard_timer_last_human:''));col=f.retention_hours?'var(--green)':'var(--red)';}
rt.textContent=txt;rt.style.color=col;}}
// v10.1.29 W6 — run Guard Dog's retention guard on demand. The unit is oneshot
// and started --no-block, so progress comes from polling its unit state plus the
// RETENTION-GUARD: lines the script already writes.
var gdCotJobTimer=null;
function gdCotPollJob(job,label,onDone){var out=document.getElementById('gd-vacuum-output');var msg=document.getElementById('gd-vacuum-msg');
clearTimeout(gdCotJobTimer);
fetch('/api/guarddog/cotdb/job-status?job='+encodeURIComponent(job),{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
if(!d.success){if(msg){msg.textContent=d.error||'Status unavailable';msg.style.color='var(--red)';}return;}
if(out){out.style.display='block';out.style.color='var(--text-dim)';out.textContent=(d.lines&&d.lines.length)?d.lines.join(String.fromCharCode(10)):(label+' running… no log lines yet.');out.scrollTop=out.scrollHeight;}
if(d.active){if(msg){msg.textContent=label+' running…';msg.style.color='var(--text-dim)';}gdCotJobTimer=setTimeout(function(){gdCotPollJob(job,label,onDone);},4000);return;}
if(msg){msg.textContent=d.failed?(label+' failed — see the log above.'):(label+' finished.');msg.style.color=d.failed?'var(--red)':'var(--green)';}
if(out&&d.failed)out.style.color='var(--red)';
if(typeof onDone==='function')onDone(d);
gdRefreshCotSize();
}).catch(function(){gdCotJobTimer=setTimeout(function(){gdCotPollJob(job,label,onDone);},8000);});}
async function gdCotRetentionRun(){var msg=document.getElementById('gd-vacuum-msg');var out=document.getElementById('gd-vacuum-output');var btn=document.getElementById('gd-cot-retention-btn');
if(btn)btn.disabled=true;if(msg){msg.textContent='Starting retention guard…';msg.style.color='var(--text-dim)';}
if(out){out.style.display='block';out.style.color='var(--text-dim)';out.textContent='';}
try{var r=await fetch('/api/guarddog/cotdb/retention-run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({}),credentials:'same-origin'});var d=await r.json();
if(btn)btn.disabled=false;
if(!d.success){if(msg){msg.textContent=d.error||'Failed';msg.style.color='var(--red)';}if(out)out.style.display='none';return;}
if(d.healed_timers&&d.healed_timers.length&&out){out.textContent=d.message+String.fromCharCode(10,10);}
gdCotPollJob('retention','Retention guard');
}catch(e){if(btn)btn.disabled=false;if(msg){msg.textContent='Request failed';msg.style.color='var(--red)';}}}
// v10.1.29 W4 — Online Compact (pg_repack) via the audited takdbrepack.service.
async function gdCotRepack(){var msg=document.getElementById('gd-vacuum-msg');var out=document.getElementById('gd-vacuum-output');var btn=document.getElementById('gd-cot-repack-btn');
if(!confirm('Online Compact (pg_repack) rewrites each table without an exclusive lock. TAK Server can stay up, but it needs free disk roughly equal to the largest table and can take a while. Continue?'))return;
if(btn)btn.disabled=true;if(msg){msg.textContent='Starting online compact…';msg.style.color='var(--text-dim)';}
if(out){out.style.display='block';out.style.color='var(--text-dim)';out.textContent='';}
try{var r=await fetch('/api/guarddog/cotdb/repack',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({}),credentials:'same-origin'});var d=await r.json();
if(btn)btn.disabled=false;
if(!d.success){gdCotHighlight(d.recommend);if(msg){msg.textContent=d.error||'Failed';msg.style.color='var(--red)';}if(out){out.style.display='block';out.style.color='var(--red)';out.textContent=d.error||'Failed';}return;}
if(msg){msg.textContent=d.message||'Online compact started.';msg.style.color='var(--text-dim)';}
gdCotPollJob('repack','Online compact');
}catch(e){if(btn)btn.disabled=false;if(msg){msg.textContent='Request failed';msg.style.color='var(--red)';}}}
// v10.1.29 W5 — Purge Old CoT (DESTRUCTIVE). Password + literal confirmation, and
// on a FK-dependent refusal the operator has to echo the exact CASCADE set.
var gdCotPurgeTimer=null,gdCotPurgeCascade=null;
function gdCotPurgeMode(){var el=document.querySelector('input[name="gd-cot-purge-mode"]:checked');return el?el.value:'age';}
function gdCotPurgeModeChange(){var mode=gdCotPurgeMode();var box=document.getElementById('gd-cot-purge-age-box');var exp=document.getElementById('gd-cot-purge-expect');var h=document.getElementById('gd-cot-purge-hours');
if(box)box.style.display=(mode==='age')?'block':'none';
if(exp)exp.textContent=(mode==='age')?((h&&h.value)?String(parseInt(h.value,10)||''):''):'cot_router';
gdCotPurgeCascade=null;}
function gdCotPurgeOpen(){var m=document.getElementById('gd-cot-purge-modal');if(!m)return;
document.getElementById('gd-cot-purge-confirm').value='';document.getElementById('gd-cot-purge-password').value='';
var msg=document.getElementById('gd-cot-purge-msg');if(msg){msg.textContent='';msg.style.color='';}
gdCotPurgeCascade=null;gdCotPurgeResetButtons();gdCotPurgeModeChange();m.classList.add('open');}
// Closing the dialog must NOT stop the progress poll — the message tells the
// operator progress continues on the card, and clearing the shared timer here
// made that a lie for any purge long enough to still be running.
function gdCotPurgeClose(){var m=document.getElementById('gd-cot-purge-modal');if(m)m.classList.remove('open');}
// Once a destructive run has STARTED there must be an obvious way out, and
// "Cancel" is the wrong word for it — it reads as "abort the delete" when it
// only dismisses the dialog. Relabel, and retire the Purge button.
function gdCotPurgeStarted(){var c=document.getElementById('gd-cot-purge-cancel');var go=document.getElementById('gd-cot-purge-go');
if(c){c.textContent='Close';c.className='btn';c.style.cssText='background:var(--cyan);color:#0a0e1a';}
if(go)go.style.display='none';}
function gdCotPurgeResetButtons(){var c=document.getElementById('gd-cot-purge-cancel');var go=document.getElementById('gd-cot-purge-go');
if(c){c.textContent='Cancel';c.className='btn btn-ghost';c.style.cssText='';}
if(go){go.style.display='';go.disabled=false;}}
async function gdCotPurgeSubmit(){var msg=document.getElementById('gd-cot-purge-msg');var go=document.getElementById('gd-cot-purge-go');var mode=gdCotPurgeMode();
var body={mode:mode,confirm:document.getElementById('gd-cot-purge-confirm').value.trim(),password:document.getElementById('gd-cot-purge-password').value};
if(mode==='age')body.hours=document.getElementById('gd-cot-purge-hours').value;
if(mode==='all'&&gdCotPurgeCascade)body.cascade_tables=gdCotPurgeCascade;
if(msg){msg.textContent='Working…';msg.style.color='var(--text-dim)';}if(go)go.disabled=true;
try{var r=await fetch('/api/guarddog/cotdb/purge',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),credentials:'same-origin'});var d=await r.json();
if(go)go.disabled=false;
if(!d.success){if(msg){msg.textContent=d.error||'Failed';msg.style.color='var(--red)';}
// FK dependents present: remember the exact set so a second press is an explicit,
// informed opt-in to the named cascade rather than a silent CASCADE.
if(d.cascade_tables&&d.cascade_tables.length){gdCotPurgeCascade=d.cascade_tables;if(msg)msg.textContent+=String.fromCharCode(10,10)+'Press Purge again to proceed and empty those tables too.';}
return;}
if(mode==='all'){if(msg){msg.textContent=d.message||'Done.';msg.style.color='var(--green)';}gdCotPurgeStarted();gdRefreshCotSize();return;}
if(msg){msg.textContent='Batched delete started. Press Close — progress continues on the card.';msg.style.color='var(--text-dim)';}
gdCotPurgeStarted();gdCotPurgePoll();
}catch(e){if(go)go.disabled=false;if(msg){msg.textContent='Request failed';msg.style.color='var(--red)';}}}
function gdCotPurgePoll(){var out=document.getElementById('gd-vacuum-output');var msg=document.getElementById('gd-vacuum-msg');clearTimeout(gdCotPurgeTimer);
fetch('/api/guarddog/cotdb/purge/status',{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
if(out){out.style.display='block';out.style.color=d.error?'var(--red)':'var(--text-dim)';
out.textContent='Purge: '+(d.deleted||0).toLocaleString()+' rows deleted in '+(d.batches||0)+' batches'+(d.running?'…':'')+(d.result?String.fromCharCode(10,10)+d.result:'')+(d.error?String.fromCharCode(10,10)+d.error:'');}
if(d.running){if(msg){msg.textContent='Purging…';msg.style.color='var(--text-dim)';}gdCotPurgeTimer=setTimeout(gdCotPurgePoll,3000);return;}
if(msg){msg.textContent=d.error?'Purge failed.':'Purge finished.';msg.style.color=d.error?'var(--red)':'var(--green)';}
gdRefreshCotSize();}).catch(function(){gdCotPurgeTimer=setTimeout(gdCotPurgePoll,8000);});}
// GH #273 — the PostgreSQL 15 cluster the 5.8 upgrade leaves behind. The row only
// appears when one is on disk; Remove only when PostgreSQL 18 is the live database.
function gdPgOldLoad(){var row=document.getElementById('gd-pgold-row');if(!row)return;
fetch('/api/guarddog/pg-old-cluster',{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
if(!d.found){row.style.display='none';return;}
row.style.display='flex';
document.getElementById('gd-pgold-info').textContent=(d.bytes_human||'-')+' at '+(d.path||'-')+' on '+(d.where||'this server')+(d.running?' (running)':' (stopped)');
document.getElementById('gd-pgold-path').textContent=d.path||'the PostgreSQL 15 data directory';
document.getElementById('gd-pgold-size').textContent=d.bytes_human||'-';
var btn=document.getElementById('gd-pgold-btn');if(btn)btn.disabled=!d.removable;
document.getElementById('gd-pgold-why').textContent=d.removable?'':(d.not_removable_reason||'');
}).catch(function(){row.style.display='none';});}
function gdPgOldOpen(){var m=document.getElementById('gd-pgold-modal');if(!m)return;
document.getElementById('gd-pgold-confirm').value='';document.getElementById('gd-pgold-password').value='';
var msg=document.getElementById('gd-pgold-msg');if(msg){msg.textContent='';msg.style.color='';}
var go=document.getElementById('gd-pgold-go');if(go){go.style.display='';go.disabled=false;}
m.classList.add('open');}
function gdPgOldClose(){var m=document.getElementById('gd-pgold-modal');if(m)m.classList.remove('open');}
async function gdPgOldSubmit(){var msg=document.getElementById('gd-pgold-msg');var go=document.getElementById('gd-pgold-go');
var body={confirm:document.getElementById('gd-pgold-confirm').value.trim(),password:document.getElementById('gd-pgold-password').value};
if(msg){msg.textContent='Removing… (this can take a minute on a large cluster)';msg.style.color='var(--text-dim)';}if(go)go.disabled=true;
try{var r=await fetch('/api/guarddog/pg-old-cluster/remove',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),credentials:'same-origin'});var d=await r.json();
if(!d.success){if(go)go.disabled=false;if(msg){msg.textContent=d.error||'Failed';msg.style.color='var(--red)';}return;}
if(msg){msg.textContent=d.message||'Removed.';msg.style.color='var(--green)';}if(go)go.style.display='none';
gdPgOldLoad();gdRefreshCotSize();
}catch(e){if(go)go.disabled=false;if(msg){msg.textContent='Request failed';msg.style.color='var(--red)';}}}
function _gdVacuumSetUI(running,full,secs){var msg=document.getElementById('gd-vacuum-msg');var btnA=document.getElementById('gd-vacuum-analyze-btn');var btnF=document.getElementById('gd-vacuum-full-btn');var btnR=document.getElementById('gd-reindex-btn');[btnA,btnF,btnR].forEach(function(b){if(b){b.disabled=running;b.style.opacity=running?'0.4':'1';b.style.pointerEvents=running?'none':'auto';}});if(running&&msg){var elapsed='';if(secs>0){var m=Math.floor(secs/60);elapsed=m>0?' ('+m+'m '+secs%60+'s)':' ('+secs+'s)';}msg.textContent=(full?'Running VACUUM FULL':'Running VACUUM ANALYZE')+'...'+elapsed;msg.style.color='var(--text-dim)';}}
async function _gdPollVacuumStatus(){var msg=document.getElementById('gd-vacuum-msg');var out=document.getElementById('gd-vacuum-output');try{var r=await fetch('/api/takserver/vacuum/status');var d=await r.json();if(d.running){_gdVacuumSetUI(true,d.full,d.elapsed_secs||0);setTimeout(_gdPollVacuumStatus,5000);}else{if(d.error){if(msg){msg.textContent=d.error;msg.style.color='var(--red)';}}else if(d.result!==null){if(msg){msg.textContent='Done.';msg.style.color='var(--green)';}if(out&&d.result){out.textContent=d.result;out.style.display='block';}gdRefreshCotSize();}_gdVacuumSetUI(false,false,0);}}catch(e){setTimeout(_gdPollVacuumStatus,10000);}}
// v10.1.29 W3 — the preflight refusals (400 no_disk / 409 warn_no_bloat) carry the
// guidance that makes the box understandable, so render them in full instead of
// collapsing everything to a bare "Failed".
async function gdRunVacuum(full,force){var msg=document.getElementById('gd-vacuum-msg');var out=document.getElementById('gd-vacuum-output');if(full&&!force&&!confirm('VACUUM FULL locks the CoT tables. Run when TAK Server is not running. Continue?'))return;if(out){out.style.display='none';out.textContent='';out.style.color='';}if(msg){msg.textContent='';msg.style.color='';}_gdVacuumSetUI(true,full,0);
try{var r=await fetch('/api/takserver/vacuum',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({full:full,force:force===true}),credentials:'same-origin'});var d=await r.json();
if(d.success||d.status==='running'){_gdPollVacuumStatus();return;}
_gdVacuumSetUI(false,false,0);gdCotHighlight(d.recommend);
if(out){out.style.display='block';out.style.color=d.warn_no_bloat?'var(--yellow)':'var(--red)';out.textContent=d.error||'Failed';}
// The full reason already renders in the output pane above; repeating it verbatim
// here printed the same paragraph twice on a refusal (seen on nuc 2026-08-10).
if(msg){if(d.warn_no_bloat){msg.style.color='var(--yellow)';msg.textContent='Compacting will not help here. ';var b=document.createElement('button');b.className='btn btn-ghost';b.style.cssText='padding:2px 10px;font-size:11px;margin-left:6px';b.textContent='Run anyway';b.onclick=function(){gdRunVacuum(true,true);};msg.appendChild(b);}else{msg.style.color='var(--red)';msg.textContent=d.verdict==='no_disk'?'Refused — not enough free disk (details above).':(d.error||'Failed');}}
}catch(e){if(msg){msg.textContent='Request failed';msg.style.color='var(--red)';}_gdVacuumSetUI(false,false,0);}}
async function gdRunReindex(){var msg=document.getElementById('gd-vacuum-msg');var out=document.getElementById('gd-vacuum-output');var btn=document.getElementById('gd-reindex-btn');if(!confirm('Rebuild all indexes on the CoT database? Safe while running but may take a while.'))return;if(msg){msg.textContent='Running REINDEX...';msg.style.color='var(--text-dim)';}if(out){out.style.display='none';out.textContent='';}if(btn){btn.disabled=true;}try{var r=await fetch('/api/takserver/reindex',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({})});var d=await r.json();if(d.success){if(msg){msg.textContent='Done.';msg.style.color='var(--green)';}if(out&&d.output){out.textContent=d.output;out.style.display='block';}}else{if(msg){msg.textContent=d.error||'Failed';msg.style.color='var(--red)';}}if(btn){btn.disabled=false;}}catch(e){if(msg){msg.textContent='Request failed';msg.style.color='var(--red)';}if(btn){btn.disabled=false;}}}
function gdToggleService(id){var row=document.getElementById('gd-svc-'+id);if(row)row.classList.toggle('open');}
function gdDeployHealthAgent(){var btns=document.querySelectorAll('#gd-deploy-agent-btn, .gd-deploy-agent-btn');var msgEls=document.querySelectorAll('#gd-deploy-agent-msg, .gd-deploy-agent-msg-inline');btns.forEach(function(b){b.disabled=true;});msgEls.forEach(function(m){m.textContent=' Deploying...';m.style.color='var(--text-dim)';});fetch('/api/guarddog/deploy-health-agent',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({}),credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){btns.forEach(function(b){b.disabled=false;});msgEls.forEach(function(m){m.textContent=d.success?(d.message||' Done. Refreshing...'):(' '+d.error);m.style.color=d.success?'var(--green)':'var(--red)';});if(d.success)setTimeout(function(){location.reload();},1500);}).catch(function(e){btns.forEach(function(b){b.disabled=false;});msgEls.forEach(function(m){m.textContent=' Request failed';m.style.color='var(--red)';});});}
function gdFirewallRefresh(){var box=document.getElementById('gd-fw-rules');var msg=document.getElementById('gd-fw-msg');if(box)box.textContent='Loading firewall status...';fetch('/api/firewall/status',{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){if(!box)return;if(!d.supported){box.textContent=d.error||'Firewall status unavailable';if(msg){msg.textContent=d.error||'Unavailable';msg.style.color='var(--yellow)';}return;}var lines=[];lines.push('Status: '+(d.enabled?'active':'inactive'));if(d.rules&&d.rules.length){lines.push('');lines.push(d.rules.join(String.fromCharCode(10)));}else{lines.push('');lines.push('No explicit allow rules found.');}box.textContent=lines.join(String.fromCharCode(10));if(msg){msg.textContent='';}}).catch(function(e){if(box)box.textContent='Failed to load firewall status';if(msg){msg.textContent=e.message||'Request failed';msg.style.color='var(--red)';}});}
function gdFirewallOpenPort(){var p=document.getElementById('gd-fw-port');var proto=document.getElementById('gd-fw-proto');var btn=document.getElementById('gd-fw-open-btn');var msg=document.getElementById('gd-fw-msg');var port=parseInt((p&&p.value)||'',10);var protocol=(proto&&proto.value)||'tcp';if(!port||port<1||port>65535){if(msg){msg.textContent='Enter a valid port (1-65535).';msg.style.color='var(--red)';}return;}if(btn)btn.disabled=true;if(msg){msg.textContent='Opening '+port+'/'+protocol+'...';msg.style.color='var(--text-dim)';}fetch('/api/firewall/open-port',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({port:port,protocol:protocol}),credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){if(btn)btn.disabled=false;if(!d.success){if(msg){msg.textContent=d.error||'Failed';msg.style.color='var(--red)';}return;}if(msg){msg.textContent=d.message||'Opened';msg.style.color='var(--green)';}gdFirewallRefresh();}).catch(function(e){if(btn)btn.disabled=false;if(msg){msg.textContent=e.message||'Request failed';msg.style.color='var(--red)';}});}
function gdFirewallClosePort(){var p=document.getElementById('gd-fw-port');var proto=document.getElementById('gd-fw-proto');var btn=document.getElementById('gd-fw-close-btn');var msg=document.getElementById('gd-fw-msg');var port=parseInt((p&&p.value)||'',10);var protocol=(proto&&proto.value)||'tcp';if(!port||port<1||port>65535){if(msg){msg.textContent='Enter a valid port (1-65535).';msg.style.color='var(--red)';}return;}if(!confirm('Close '+port+'/'+protocol+' inbound rule?'))return;if(btn)btn.disabled=true;if(msg){msg.textContent='Closing '+port+'/'+protocol+'...';msg.style.color='var(--text-dim)';}fetch('/api/firewall/close-port',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({port:port,protocol:protocol}),credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){if(btn)btn.disabled=false;if(!d.success){if(msg){msg.textContent=d.error||'Failed';msg.style.color='var(--red)';}return;}if(msg){msg.textContent=d.message||'Closed';msg.style.color='var(--green)';}gdFirewallRefresh();}).catch(function(e){if(btn)btn.disabled=false;if(msg){msg.textContent=e.message||'Request failed';msg.style.color='var(--red)';}});}
function gdRefreshHealth(){fetch('/api/guarddog/health?_='+Date.now(),{credentials:'same-origin',cache:'no-store'}).then(function(r){return r.json();}).then(function(h){for(var id in h){var el=document.getElementById('gd-health-'+id);if(!el)continue;var s=h[id];el.className='guard-service-health '+(s||'fail');el.title=s==='ok'?'Healthy':s==='caution'?'Some checks failing': 'Unhealthy';}}).catch(function(){});}
function gdRefreshMonitorHealth(){var items=document.querySelectorAll('[data-monitor-id]');if(!items.length)return;var ids=[];items.forEach(function(el){var mid=el.getAttribute('data-monitor-id');if(mid)ids.push(mid);});if(!ids.length)return;fetch('/api/guarddog/monitor-health?ids='+ids.join(','),{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(h){for(var mid in h){var el=document.getElementById('gd-mh-'+mid);if(!el)continue;var v=h[mid];var unk=(v===null||v===undefined);var note=h[mid+'__note']||'';var warn=note&&v!==false;el.className='guard-monitor-health '+(warn?'caution':(unk?'pending':(v?'ok':'fail')));el.title=warn?'The agent needs an update':(unk?'Unknown \u2014 the check did not complete (box may be under load)':(v?'Healthy':'Unhealthy'));if(mid==='remotedb_agent'){var hint=document.getElementById('gd-agent-hint');if(hint){hint.textContent=gdAgentNoteText(note);hint.style.display=note?'':'none';}}}}).catch(function(){});}
/* Health Agent dot is yellow: the database answers, but the agent on the database server needs an update.
   'refused' comes with a red dot: the console cannot ask the agent at all. */
function gdAgentNoteText(note){
if(note==='refused')return 'The health agent on the remote database server did not accept the sign-in of this console, and the console could not check it over SSH. Click "Deploy health agent" to install the sign-in.';
if(note==='old')return 'The health agent on the remote database server is from an older version and has no sign-in. Click "Deploy health agent" to update it.';
if(note==='token')return 'The health agent on the remote database server does not have the sign-in token of this console. Click "Deploy health agent" to install it.';
return '';}
if (document.getElementById('gd-activity-log')) gdLoadActivityLog();
if (document.getElementById('gd-cot-db-size')){gdRefreshCotSize();fetch('/api/takserver/vacuum/status').then(function(r){return r.json();}).then(function(d){if(d.running){_gdVacuumSetUI(true,d.full,d.elapsed_secs||0);_gdPollVacuumStatus();}}).catch(function(){});
fetch('/api/guarddog/cotdb/purge/status',{credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){if(d.running)gdCotPurgePoll();}).catch(function(){});
gdPgOldLoad();}
if (document.getElementById('gd-fw-rules')) gdFirewallRefresh();
if (document.querySelector('.guard-service-row')){gdRefreshHealth();gdRefreshMonitorHealth();setInterval(gdRefreshHealth,30000);setInterval(gdRefreshMonitorHealth,30000);}
if (document.getElementById('gd-sms-provider')) gdSmsProviderChange();
if (document.getElementById('gd-sms-br-sender')) gdSenderCheck();

function gdRefreshDiskIO(){
  var card=document.getElementById('gd-diskio-card');if(!card)return;
  var sel=document.getElementById('gd-dio-range-sel');
  var hours=sel?sel.value:'72';
  var empty=document.getElementById('gd-dio-empty');
  var rbtn=document.getElementById('gd-dio-refresh-btn');
  if(rbtn){rbtn.textContent='Refreshing…';rbtn.disabled=true;}
  fetch('/api/guarddog/diskio-history?hours='+hours,{credentials:'same-origin'}).then(function(r){
    if(!r.ok){return r.json().then(function(err){var msg=err.error||('HTTP '+r.status);if(empty){empty.style.display='flex';empty.textContent=msg;}console.error('diskio API',msg,err.traceback||'');return Promise.reject(msg);}).catch(function(){if(empty){empty.style.display='flex';empty.textContent='API error ('+r.status+')';}return Promise.reject('status '+r.status);});}
    var ct=r.headers.get('content-type')||'';
    if(ct.indexOf('json')<0){if(empty)empty.textContent='Auth redirect — reload page';return Promise.reject('not json');}
    return r.json();
  }).then(function(d){
    if(!d)return;
    var cur=document.getElementById('gd-dio-current');
    var h1=document.getElementById('gd-dio-1h');
    var h24=document.getElementById('gd-dio-24h');
    var rng=document.getElementById('gd-dio-range');
    if(!d.entries||d.entries.length===0){if(empty){empty.style.display='flex';empty.textContent='No data yet — first sample in ~15 min after Guard Dog deploy';}return;}
    if(empty)empty.style.display='none';
    var last=d.entries[d.entries.length-1].v;
    if(cur){cur.textContent=last+' MB/s';cur.style.color=last<50?'var(--red)':last<100?'var(--yellow)':'var(--green)';}
    if(h1){h1.textContent=d.avg_1h!==null?d.avg_1h+' MB/s':'—';if(d.avg_1h!==null)h1.style.color=d.avg_1h<50?'var(--red)':d.avg_1h<100?'var(--yellow)':'var(--green)';}
    if(h24){h24.textContent=d.avg_24h!==null?d.avg_24h+' MB/s':'—';if(d.avg_24h!==null)h24.style.color=d.avg_24h<50?'var(--red)':d.avg_24h<100?'var(--yellow)':'var(--green)';}
    if(rng)rng.textContent=(d.min!==null?d.min:'—')+' / '+(d.max!==null?d.max:'—')+' MB/s';
    gdDrawDiskIOChart(d.entries);
    if(rbtn){rbtn.textContent='Updated';rbtn.style.color='var(--green)';setTimeout(function(){rbtn.textContent='Refresh';rbtn.style.color='';rbtn.disabled=false;},1200);}
  }).catch(function(e){console.error('diskio fetch error',e);if(rbtn){rbtn.textContent='Refresh';rbtn.disabled=false;}});
}
function gdDrawDiskIOChart(entries){
  var canvas=document.getElementById('gd-dio-chart');if(!canvas||!canvas.getContext)return;
  var ctx=canvas.getContext('2d');
  var dpr=window.devicePixelRatio||1;
  canvas.width=canvas.offsetWidth*dpr;canvas.height=canvas.offsetHeight*dpr;
  ctx.scale(dpr,dpr);
  var w=canvas.offsetWidth,h=canvas.offsetHeight;
  ctx.clearRect(0,0,w,h);
  if(entries.length<2)return;
  var vals=entries.map(function(e){return e.v;});
  var maxV=Math.max.apply(null,vals);var minV=Math.min.apply(null,vals);
  var range=maxV-minV||1;
  var pad={t:8,b:18,l:4,r:4};
  var cw=w-pad.l-pad.r,ch=h-pad.t-pad.b;
  // Warning threshold line at 50 MB/s
  if(maxV>50){
    var yWarn=pad.t+ch-(50-minV)/range*ch;
    ctx.strokeStyle='rgba(239,68,68,0.3)';ctx.lineWidth=1;ctx.setLineDash([4,4]);
    ctx.beginPath();ctx.moveTo(pad.l,yWarn);ctx.lineTo(w-pad.r,yWarn);ctx.stroke();
    ctx.setLineDash([]);
    ctx.fillStyle='rgba(239,68,68,0.5)';ctx.font='9px JetBrains Mono,monospace';
    ctx.fillText('50 MB/s',pad.l+2,yWarn-3);
  }
  // Gradient fill
  var grad=ctx.createLinearGradient(0,pad.t,0,h-pad.b);
  grad.addColorStop(0,'rgba(6,182,212,0.25)');grad.addColorStop(1,'rgba(6,182,212,0.02)');
  ctx.beginPath();
  for(var i=0;i<vals.length;i++){
    var x=pad.l+(i/(vals.length-1))*cw;
    var y=pad.t+ch-(vals[i]-minV)/range*ch;
    if(i===0)ctx.moveTo(x,y);else ctx.lineTo(x,y);
  }
  ctx.lineTo(pad.l+cw,h-pad.b);ctx.lineTo(pad.l,h-pad.b);ctx.closePath();
  ctx.fillStyle=grad;ctx.fill();
  // Line
  ctx.beginPath();
  for(var i=0;i<vals.length;i++){
    var x=pad.l+(i/(vals.length-1))*cw;
    var y=pad.t+ch-(vals[i]-minV)/range*ch;
    if(i===0)ctx.moveTo(x,y);else ctx.lineTo(x,y);
  }
  ctx.strokeStyle='#06b6d4';ctx.lineWidth=1.5;ctx.stroke();
  // Dots for low values
  for(var i=0;i<vals.length;i++){
    if(vals[i]<50){
      var x=pad.l+(i/(vals.length-1))*cw;
      var y=pad.t+ch-(vals[i]-minV)/range*ch;
      ctx.beginPath();ctx.arc(x,y,3,0,Math.PI*2);ctx.fillStyle='var(--red)';ctx.fill();
    }
  }
  // Time labels
  ctx.fillStyle='rgba(148,163,184,0.6)';ctx.font='9px JetBrains Mono,monospace';
  if(entries.length>0){
    var fd=new Date(entries[0].t);var ld=new Date(entries[entries.length-1].t);
    var fmt=function(dt){var h=dt.getHours(),m=dt.getMinutes();return (h<10?'0':'')+h+':'+(m<10?'0':'')+m;};
    var fmtDate=function(dt){return (dt.getMonth()+1)+'/'+dt.getDate()+' '+fmt(dt);};
    var spanH=(ld-fd)/3600000;
    var first=spanH>24?fmtDate(fd):fmt(fd);
    var last=spanH>24?fmtDate(ld):fmt(ld);
    ctx.textAlign='left';ctx.fillText(first,pad.l,h-3);
    ctx.textAlign='right';ctx.fillText(last,w-pad.r,h-3);
  }
}
function gdDownloadDiskIOReport(){
  var msg=document.getElementById('gd-dio-dl-msg');
  if(msg){msg.textContent='Generating...';msg.style.color='var(--text-dim)';}
  var sel=document.getElementById('gd-dio-range-sel');
  var hours=sel?sel.value:'72';
  window.location.href='/api/guarddog/diskio-report?hours='+hours;
  setTimeout(function(){if(msg)msg.textContent='';},3000);
}
function gdDiskioUiRefresh(){
  var mon=document.getElementById('gd-dio-enabled');
  var em=document.getElementById('gd-dio-email');
  if(em&&mon){em.disabled=!mon.checked;}
}
function gdSaveDiskioSettings(){
  var mon=document.getElementById('gd-dio-enabled');
  var em=document.getElementById('gd-dio-email');
  var msg=document.getElementById('gd-dio-enabled-msg');
  var prevMon=mon?mon.checked:false;
  var prevEm=em?em.checked:false;
  if(mon)mon.disabled=true;
  if(em)em.disabled=true;
  if(msg){msg.textContent='Saving...';msg.style.color='var(--text-dim)';}
  var body={enabled:!!(mon&&mon.checked),email_enabled:!!(em&&em.checked)};
  fetch('/api/guarddog/diskio-monitor',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body),credentials:'same-origin'}).then(function(r){return r.json();}).then(function(d){
    if(mon)mon.disabled=false;
    if(em){em.disabled=!mon.checked;}
    if(!d.success){
      if(mon)mon.checked=prevMon;
      if(em)em.checked=prevEm;
      gdDiskioUiRefresh();
      if(msg){msg.textContent=d.error||'Failed';msg.style.color='var(--red)';}
      return;
    }
    gdDiskioUiRefresh();
    if(msg){msg.textContent='Saved.';msg.style.color='var(--green)';setTimeout(function(){if(msg)msg.textContent='';},4500);}
  }).catch(function(e){
    if(mon){mon.disabled=false;mon.checked=prevMon;}
    if(em){em.checked=prevEm;}
    gdDiskioUiRefresh();
    if(msg){msg.textContent=e.message||'Request failed';msg.style.color='var(--red)';}
  });
}
if(document.getElementById('gd-diskio-card')){gdDiskioUiRefresh();gdRefreshDiskIO();setInterval(gdRefreshDiskIO,300000);}

// ── Network & Fanout (v0.9.47): live :8089 send-queue, host throughput, clients, heap ──
function gdFmtBytes(n){if(n==null)return '—';n=+n;if(n<1024)return n.toFixed(0)+' B';if(n<1048576)return (n/1024).toFixed(1)+' KB';if(n<1073741824)return (n/1048576).toFixed(2)+' MB';return (n/1073741824).toFixed(2)+' GB';}
function gdHexA(hex,a){var n=parseInt(hex.slice(1),16);return 'rgba('+((n>>16)&255)+','+((n>>8)&255)+','+(n&255)+','+a+')';}
function gdNetGet(series,hours){return fetch('/api/guarddog/net-metrics?series='+series+'&hours='+hours,{credentials:'same-origin'}).then(function(r){return r.ok?r.json():null;}).catch(function(){return null;});}
function gdLastV(d){return d&&d.entries&&d.entries.length?d.entries[d.entries.length-1].v:null;}
function gdDrawSeriesChart(canvasId,seriesList,opts){
  opts=opts||{};
  var canvas=document.getElementById(canvasId);if(!canvas||!canvas.getContext)return;
  var ctx=canvas.getContext('2d');var dpr=window.devicePixelRatio||1;
  canvas.width=canvas.offsetWidth*dpr;canvas.height=canvas.offsetHeight*dpr;ctx.scale(dpr,dpr);
  var w=canvas.offsetWidth,h=canvas.offsetHeight;ctx.clearRect(0,0,w,h);
  var all=[];seriesList.forEach(function(s){(s.entries||[]).forEach(function(e){all.push(e.v);});});
  if(all.length<2)return;
  var maxV=Math.max.apply(null,all),minV=Math.min.apply(null,all);
  if(opts.zeroBase!==false)minV=Math.min(minV,0);
  var range=(maxV-minV)||1;
  var pad={t:8,b:16,l:4,r:4},cw=w-pad.l-pad.r,ch=h-pad.t-pad.b;
  function xy(entries,i){var n=entries.length;return [pad.l+(n<2?0:(i/(n-1))*cw),pad.t+ch-(entries[i].v-minV)/range*ch];}
  seriesList.forEach(function(s){
    var entries=s.entries||[];if(entries.length<2)return;var i,p;
    if(s.fill){
      var grad=ctx.createLinearGradient(0,pad.t,0,h-pad.b);
      grad.addColorStop(0,gdHexA(s.color,0.25));grad.addColorStop(1,gdHexA(s.color,0.02));
      ctx.beginPath();for(i=0;i<entries.length;i++){p=xy(entries,i);if(i===0)ctx.moveTo(p[0],p[1]);else ctx.lineTo(p[0],p[1]);}
      var lp=xy(entries,entries.length-1);ctx.lineTo(lp[0],h-pad.b);ctx.lineTo(pad.l,h-pad.b);ctx.closePath();ctx.fillStyle=grad;ctx.fill();
    }
    ctx.beginPath();for(i=0;i<entries.length;i++){p=xy(entries,i);if(i===0)ctx.moveTo(p[0],p[1]);else ctx.lineTo(p[0],p[1]);}
    ctx.strokeStyle=s.color;ctx.lineWidth=1.5;if(s.dash)ctx.setLineDash([4,3]);ctx.stroke();ctx.setLineDash([]);
  });
  var fmt=opts.fmt||function(v){return v;};
  ctx.fillStyle='rgba(148,163,184,0.7)';ctx.font='9px JetBrains Mono,monospace';ctx.textAlign='left';
  ctx.fillText(String(fmt(maxV)),pad.l+2,pad.t+8);
  var base=null;seriesList.forEach(function(s){if(!base&&s.entries&&s.entries.length)base=s.entries;});
  if(base){
    var fmtT=function(dt){var hh=dt.getHours(),mm=dt.getMinutes();return (hh<10?'0':'')+hh+':'+(mm<10?'0':'')+mm;};
    ctx.fillStyle='rgba(148,163,184,0.6)';ctx.textAlign='left';ctx.fillText(fmtT(new Date(base[0].t)),pad.l,h-3);
    ctx.textAlign='right';ctx.fillText(fmtT(new Date(base[base.length-1].t)),w-pad.r,h-3);
  }
}
function gdRefreshNetMetrics(){
  var card=document.getElementById('gd-netfanout-card');if(!card)return;
  var sel=document.getElementById('gd-net-range-sel');var hours=sel?sel.value:'1';
  var rbtn=document.getElementById('gd-net-refresh-btn');if(rbtn){rbtn.disabled=true;rbtn.textContent='Refreshing…';}
  Promise.all([gdNetGet('tcp_tx_queue_active',hours),gdNetGet('tcp_tx_queue_active_max',hours),gdNetGet('host_tx',hours),gdNetGet('host_rx',hours),gdNetGet('clients',hours),gdNetGet('heap',hours),gdNetGet('tcp_stalled_conns',hours)]).then(function(res){
    var txq=res[0],txqmax=res[1],htx=res[2],hrx=res[3],cli=res[4],heap=res[5],stall=res[6];
    var empty=document.getElementById('gd-net-empty');
    var has=txq&&txq.entries&&txq.entries.length;
    if(empty){empty.style.display=has?'none':'flex';if(txq&&txq.deployed===false)empty.textContent='Metrics collector not deployed yet — redeploy Guard Dog (or restart the console).';}
    var elC=document.getElementById('gd-net-clients');if(elC){var c=gdLastV(cli);elC.textContent=c!=null?Math.round(c):'—';}
    var elQ=document.getElementById('gd-net-txq');if(elQ){var q=gdLastV(txq);elQ.textContent=gdFmtBytes(q);if(q!=null)elQ.style.color=q>1048576?'var(--red)':q>262144?'var(--yellow)':'var(--green)';}
    var elS=document.getElementById('gd-net-stalled');if(elS){var sc=gdLastV(stall);elS.textContent=(sc!=null&&sc>0)?('('+Math.round(sc)+' stalled excl.)'):'';}
    var elT=document.getElementById('gd-net-tx');if(elT){var t=gdLastV(htx);elT.textContent=t!=null?gdFmtBytes(t)+'/s':'—';}
    var elH=document.getElementById('gd-net-heap');if(elH){var hp=gdLastV(heap);elH.textContent=hp!=null?Math.round(hp)+' MB':'—';}
    gdDrawSeriesChart('gd-net-chart-txq',[{entries:(txq&&txq.entries)||[],color:'#06b6d4',fill:true},{entries:(txqmax&&txqmax.entries)||[],color:'#ef4444',dash:true}],{fmt:gdFmtBytes});
    gdDrawSeriesChart('gd-net-chart-thru',[{entries:(htx&&htx.entries)||[],color:'#06b6d4',fill:true},{entries:(hrx&&hrx.entries)||[],color:'#f59e0b'}],{fmt:function(v){return gdFmtBytes(v)+'/s';}});
    gdDrawSeriesChart('gd-net-chart-clients',[{entries:(cli&&cli.entries)||[],color:'#a78bfa',fill:true}],{fmt:function(v){return Math.round(v);}});
    gdDrawSeriesChart('gd-net-chart-heap',[{entries:(heap&&heap.entries)||[],color:'#22c55e',fill:true}],{fmt:function(v){return Math.round(v)+' MB';}});
    if(rbtn){rbtn.disabled=false;rbtn.textContent='Refresh';}
  }).catch(function(){if(rbtn){rbtn.disabled=false;rbtn.textContent='Refresh';}});
}
if(document.getElementById('gd-netfanout-card')){gdRefreshNetMetrics();setInterval(gdRefreshNetMetrics,60000);}

function doConsoleRollback(){
  var modal=document.getElementById('gd-rollback-modal');
  var pw=document.getElementById('gd-rollback-password');
  var msg=document.getElementById('gd-rollback-msg');
  var warn=document.getElementById('gd-rollback-warn');
  if(!modal)return;
  if(pw)pw.value='';
  if(msg)msg.textContent='';
  if(warn){warn.textContent='';warn.style.display='none';}
  modal.classList.add('open');
  setTimeout(function(){if(pw)pw.focus();},100);
  /* ops #1564: say first what the older release would break (same preview as the Console page).
     Text only: the answer is server text and never goes in as HTML. */
  fetch('/api/console/rollback/preview',{credentials:'same-origin',cache:'no-store'})
    .then(function(r){return r.json();})
    .then(function(d){if(warn&&d&&d.message){warn.textContent=d.message;warn.style.display='block';}})
    .catch(function(){});
}
function doConsoleRollbackSubmit(){
  var pw=document.getElementById('gd-rollback-password');
  var msg=document.getElementById('gd-rollback-msg');
  var btn=document.querySelector('#gd-rollback-modal .btn:not(.btn-ghost)');
  if(!pw||!msg)return;
  var password=pw.value;
  if(!password){msg.textContent='Password required.';msg.style.color='var(--red)';return;}
  msg.textContent='Rolling back…';msg.style.color='var(--text-dim)';
  if(btn){btn.disabled=true;btn.textContent='Rolling back…';}
  fetch('/api/console/rollback',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:password}),credentials:'same-origin'})
    .then(function(r){return r.json();})
    .then(function(d){
      if(d.ok){
        msg.style.color='var(--green)';msg.textContent='✓ '+d.message;
        setTimeout(function(){window.location.reload();},10000);
      }else{
        if(btn){btn.disabled=false;btn.textContent='↩ Roll Back';}
        msg.style.color='var(--red)';msg.textContent=d.error||'Rollback failed';
      }
    })
    .catch(function(e){
      if(btn){btn.disabled=false;btn.textContent='↩ Roll Back';}
      msg.style.color='var(--red)';msg.textContent=e.message||'Network error';
    });
}

/* v10.1.30 — notification pause + multi-recipient email.
   Pause suppresses DELIVERY only; monitoring and on-page alerts are unaffected. */
function gdFmtRemaining(untilIso){
  if(!untilIso)return '';
  var ms=new Date(untilIso).getTime()-Date.now();
  if(isNaN(ms)||ms<=0)return '';
  var m=Math.round(ms/60000),h=Math.floor(m/60);
  return h>0?(h+'h '+(m%60)+'m'):(m+'m');
}
function gdRenderEmailChips(){
  var el=document.getElementById('gd-notify-email');
  var box=document.getElementById('gd-notify-email-chips');
  if(!el||!box)return;
  var re=/^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$/;
  var toks=(el.value||'').split(/[,;\s]+/).filter(function(t){return t;});
  if(toks.length<2&&!toks.some(function(t){return !re.test(t);})){box.innerHTML='';return;}
  box.innerHTML=toks.map(function(t){
    var ok=re.test(t);
    return '<span style="font-family:monospace;font-size:11px;padding:2px 8px;border-radius:10px;'+
      'background:var(--bg-deep);border:1px solid '+(ok?'var(--border)':'var(--red)')+';'+
      'color:'+(ok?'var(--text-dim)':'var(--red)')+'">'+
      t.replace(/[<>&"]/g,function(c){return {'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;'}[c];})+
      (ok?'':' ✗')+'</span>';
  }).join('');
}
/* Server truth for the Notifications card: what is SAVED and would actually get an
   alert right now, plus whether the boxes on screen differ from it. The card used to
   render the field once at page load and then go quiet, so a typed value and a saved
   value looked identical — which is what made the baked-address bug invisible. */
var gdSavedNotify={email:null,nickname:null};
function gdEsc(t){return String(t).replace(/[<>&"']/g,function(c){
  return {'<':'&lt;','>':'&gt;','&':'&amp;','"':'&quot;',"'":'&#39;'}[c];});}
function gdNormEmails(v){
  return (v||'').split(/[,;\s]+/).filter(function(t){return t;}).join(',');
}
function gdMarkNotifyDirty(){
  var box=document.getElementById('gd-saved-state');
  if(!box||gdSavedNotify.email===null)return;
  var e=document.getElementById('gd-notify-email'),n=document.getElementById('gd-server-nickname');
  var dirty=(gdNormEmails(e?e.value:'')!==gdSavedNotify.email)||
            (((n&&n.value)||'').trim()!==gdSavedNotify.nickname);
  if(dirty){
    box.innerHTML='<span style="color:var(--yellow)">Unsaved changes.</span> '+
      'Click <strong>Save email &amp; nickname</strong> to apply \u2014 until then, alerts still go to '+
      (gdSavedNotify.email?('<code>'+gdEsc(gdSavedNotify.email.split(',').join(', '))+'</code>')
                          :'nobody')+'.';
  }else{
    gdRenderSavedState();
  }
}
function gdRenderSavedState(){
  var box=document.getElementById('gd-saved-state');
  if(!box||gdSavedNotify.email===null)return;
  if(!gdSavedNotify.email){
    box.innerHTML='<span style="color:var(--yellow)">No alert email saved</span> \u2014 '+
      'Guard Dog is monitoring but has nowhere to send alerts.';
    return;
  }
  var list=gdSavedNotify.email.split(',');
  box.innerHTML='<span style="color:var(--green)">Saving alerts to'+
    (list.length>1?(' '+list.length+' addresses'):'')+':</span> '+
    list.map(function(a){return '<code>'+gdEsc(a)+'</code>';}).join(' ')+
    (gdSavedNotify.nickname?(' \u00b7 shown as <code>'+gdEsc(gdSavedNotify.nickname)+'</code>'):'');
}
function gdLoadPauseState(){
  var st=document.getElementById('gd-pause-state');
  var pb=document.getElementById('gd-pause-btn');
  var rb=document.getElementById('gd-resume-btn');
  var dur=document.getElementById('gd-pause-duration');
  if(!st)return;
  fetch('/api/guarddog/notifications/status',{credentials:'same-origin'})
    .then(function(r){return r.json();}).then(function(d){
      gdSavedNotify.email=d.email_saved||'';
      gdSavedNotify.nickname=d.nickname||'';
      gdMarkNotifyDirty();
      if(!d.has_email&&!d.has_sms){
        st.textContent='No email or SMS configured — there is nothing to pause yet.';
        st.style.color='var(--text-dim)';
        if(pb)pb.style.display='none';if(rb)rb.style.display='none';if(dur)dur.style.display='none';
        return;
      }
      if(pb)pb.style.display=d.paused?'none':'';
      if(dur)dur.style.display=d.paused?'none':'';
      if(rb)rb.style.display=d.paused?'':'none';
      if(d.paused){
        var left=gdFmtRemaining(d.until);
        st.innerHTML='<strong style="color:var(--yellow)">Alerts are PAUSED.</strong> '+
          (d.indefinite?'They stay paused until you resume them.'
                       :('Resuming automatically in '+(left||'under a minute')+'.'));
        st.style.color='var(--text-dim)';
      }else if(d.quiet){
        /* ops #228: planned work (T&E, a drill, Update Now) holds delivery; it ends by itself. */
        var qleft=gdFmtRemaining(d.quiet_until);
        st.innerHTML='<strong style="color:var(--yellow)">Alerts are HELD for planned work</strong> ('+
          gdEsc(d.quiet_reason||'quiet window')+'), ending in '+(qleft||'under a minute')+
          '. Anything still failing after that is emailed.';
        st.style.color='var(--text-dim)';
      }else{
        st.textContent='Alerts are being delivered normally.';
        st.style.color='var(--green)';
      }
    }).catch(function(){st.textContent='Could not read pause state.';st.style.color='var(--red)';});
}
function gdSetPause(paused,duration){
  var msg=document.getElementById('gd-pause-msg');
  var pb=document.getElementById('gd-pause-btn'),rb=document.getElementById('gd-resume-btn');
  if(msg){msg.textContent='Saving...';msg.style.color='var(--text-dim)';}
  if(pb)pb.disabled=true;if(rb)rb.disabled=true;
  fetch('/api/guarddog/notifications/pause',{method:'POST',headers:{'Content-Type':'application/json'},
    body:JSON.stringify({paused:paused,duration:duration||''}),credentials:'same-origin'})
    .then(function(r){return r.json();}).then(function(d){
      if(pb)pb.disabled=false;if(rb)rb.disabled=false;
      if(msg){msg.textContent=d.success?(d.message||'Saved.'):(d.error||'Failed');
              msg.style.color=d.success?'var(--green)':'var(--red)';}
      gdLoadPauseState();
    }).catch(function(e){
      if(pb)pb.disabled=false;if(rb)rb.disabled=false;
      if(msg){msg.textContent=e.message||'Request failed';msg.style.color='var(--red)';}
    });
}
function gdPauseAlerts(){
  var dur=document.getElementById('gd-pause-duration');
  gdSetPause(true,dur?dur.value:'');
}
function gdResumeAlerts(){gdSetPause(false,'');}
(function(){
  if(document.getElementById('gd-pause-section')){
    gdLoadPauseState();
    /* Keeps the "resuming in Xh Ym" countdown honest without a reload, and picks up
       an auto-resume that happened while the page sat open. */
    setInterval(gdLoadPauseState,60000);
  }
  gdRenderEmailChips();
  gdLoadRestarts();
})();

/* ops #2276 (public #1108): Guard Dog maintenance mode. One switch with an END TIME. The console
   writes the end time to /var/lib/takguard/maintenance; every acting watcher stands down until
   then. gdMaintView(st) is pure (state in, text and flags out) so a test can run it in node. */
function gdMaintView(st){
  st=st||{};
  var out={active:!!st.active,warn:'',line:'',hoursButtons:[]};
  var choices=(st.choices_hours&&st.choices_hours.length)?st.choices_hours:[1,4,8,24,72];
  out.hoursButtons=choices.map(function(h){return {hours:h,label:h+(h===1?' hour':' hours')};});
  if(st.active){
    var s=+st.seconds_left||0,m=Math.max(Math.round(s/60),1),h=Math.floor(m/60);
    var left=h>0?(h+'h '+(m%60)+'m'):(m+'m');
    var endTxt=st.until?new Date(st.until*1000).toLocaleString():'';
    out.line='Maintenance mode is ON. Guard Dog changes nothing and sends no repair alerts until '+endTxt+' ('+left+' left).';
  }else{
    out.line='Maintenance mode is off. Guard Dog is watching and repairing as normal.';
  }
  if(st.scripts_ready===false){
    out.warn='The Guard Dog scripts on this server are older than this page. They do not know about maintenance mode yet, so this switch will not stop them. Update Guard Dog first.';
  }
  return out;
}
function gdMaintRender(st){
  var box=document.getElementById('gd-maint-state');
  if(!box)return;
  var v=gdMaintView(st);
  var banner=document.getElementById('gd-maint-banner');
  box.innerHTML=(v.active?'<strong style="color:var(--yellow)">':'<span style="color:var(--green)">')+gdEsc(v.line)+(v.active?'</strong>':'</span>');
  var w=document.getElementById('gd-maint-warn');
  if(w){w.textContent=v.warn;w.style.display=v.warn?'block':'none';}
  var endBtn=document.getElementById('gd-maint-end-btn');
  if(endBtn)endBtn.style.display=v.active?'':'none';
  var startRow=document.getElementById('gd-maint-start-row');
  if(startRow)startRow.style.display=v.active?'none':'flex';
  if(banner)banner.style.display=v.active?'block':'none';
}
function gdMaintLoad(){
  var box=document.getElementById('gd-maint-state');
  if(!box)return;
  fetch('/api/guarddog/maintenance',{credentials:'same-origin'})
    .then(function(r){return r.json();}).then(function(d){
      if(d.error){box.textContent=d.error;return;}
      gdMaintRender(d);
    }).catch(function(){box.textContent='Could not read maintenance mode.';});
}
function gdMaintCall(method,body){
  var msg=document.getElementById('gd-maint-msg');
  if(msg){msg.textContent='Saving...';msg.style.color='var(--text-dim)';}
  var opt={method:method,credentials:'same-origin'};
  if(body){opt.headers={'Content-Type':'application/json'};opt.body=JSON.stringify(body);}
  fetch('/api/guarddog/maintenance',opt)
    .then(function(r){return r.json();}).then(function(d){
      if(msg){msg.textContent=d.success?(method==='DELETE'?'Maintenance mode ended. Guard Dog works as normal.':'Maintenance mode is ON.'):(d.error||'Failed');
              msg.style.color=d.success?'var(--green)':'var(--red)';}
      if(!d.error)gdMaintRender(d);
    }).catch(function(e){if(msg){msg.textContent=e.message||'Request failed';msg.style.color='var(--red)';}});
}
function gdMaintStart(hours){gdMaintCall('POST',{hours:+hours});}
function gdMaintEnd(){gdMaintCall('DELETE',null);}
(function(){
  if(document.getElementById('gd-maint-section')){
    gdMaintLoad();
    setInterval(gdMaintLoad,60000);   /* picks up an end time that passed while the page sat open */
  }
})();
