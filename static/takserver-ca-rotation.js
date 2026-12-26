/* takserver-ca-rotation.js: the TAK Server page's CA rotation window (v10.3.5 W10), Finish
 * rotation (v10.5.2 W3/W4) and the root key off the box (v10.5.2 W5), ops #2460.
 * Loaded before takserver.js; it uses that file's helpers (escapeHtml, loadTakSignerRow,
 * pollRevokeLog) only when a function here runs, never at load. */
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
    +'<label style="display:flex;align-items:center;gap:8px;margin-top:6px;cursor:pointer"><input type="checkbox" id="ca-rotation-opt-in"'+(d.user_email_opt_in?' checked':'')+'> Also email each affected user their own reminder</label>'
    // v10.5.2 W3: during the bridge 8089 still shows OLD, so nobody drops until Finish.
    +(d.phase==='bridge'
      ?'<div style="margin-top:6px;color:var(--text-secondary)">Port 8089 still uses the certificate from '+esc(d.old_ca_cn)+', so every device keeps connecting. New enrollments get '+esc(d.new_ca_cn)+'. When the devices you need have moved, press Finish rotation.</div>'
      :'<div style="margin-top:6px;color:var(--text-secondary)">When the devices you need have moved, press Finish rotation. It removes '+esc(d.old_ca_cn)+' from the trust list.</div>')
    +(d.todo_count?'<div style="margin-top:4px;color:var(--yellow)">'+d.todo_count+' of '+d.accounts+' accounts still have to move. They lose their connection at Finish.</div>'
      :(d.migration_ok?'<div style="margin-top:4px;color:var(--green)">No account is left on '+esc(d.old_ca_cn)+'.</div>':''))
    +'<div style="margin-top:8px"><button type="button" id="ca-rotation-finish-btn" style="padding:6px 14px;background:rgba(6,182,212,0.12);color:var(--cyan);border:1px solid rgba(6,182,212,0.3);border-radius:6px;font-family:\'JetBrains Mono\',monospace;font-size:11px;cursor:pointer">Finish rotation</button>'
    +' <span id="ca-rotation-finish-msg" style="font-size:11px"></span></div>';
  document.getElementById('ca-rotation-finish-btn').onclick=function(){finishCaRotation(d);};
  document.getElementById('ca-rotation-opt-in').onchange=async function(){
    var on=this.checked;
    try{
      var r=await fetch('/api/takserver/ca-rotation',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({user_email_opt_in:on})});
      if(!r.ok)throw new Error((await r.json()).error||('HTTP '+r.status));
    }catch(e){alert('Could not change it: '+e.message);this.checked=!on;}
  };
}
// v10.5.2 W4: the accounts that drop at Finish (or Revoke), as plain text for a confirm box.
function _caRotTodoText(d){
  var t=d.todo||[];
  if(!t.length)return '';
  var s='\n\nThese accounts still have to move and lose their connection:\n';
  t.slice(0,15).forEach(function(r){s+='  '+r.user+': '+(r.moving||[]).join('; ')+'\n';});
  if(d.todo_count>15)s+='  … and '+(d.todo_count-15)+' more (see Accounts by CA).\n';
  return s;
}
async function finishCaRotation(d){
  var msgEl=document.getElementById('ca-rotation-finish-msg');
  try{d=await (await fetch('/api/takserver/ca-rotation')).json();}catch(e){}
  if(!d||!d.active){alert('No rotation is open.');loadCaRotation();return;}
  if(!d.migration_ok){alert('TAK Server\'s certificate table could not be read, so the accounts that still have to move cannot be counted. Try again in a minute.');return;}
  var what=d.phase==='bridge'
    ?'Port 8089 moves to a certificate from '+d.new_ca_cn+'. TAK Server restarts.\n\n'+d.old_ca_cn+' and the root CA then leave TAK Server\'s trust list.'
    :d.old_ca_cn+' and the root CA leave TAK Server\'s trust list.';
  if(!confirm('FINISH ROTATION: '+d.old_ca_cn+' → '+d.new_ca_cn+'\n\n'+what+_caRotTodoText(d)+'\n\nThis cannot be undone.'))return;
  var count='';
  if(d.todo_count){
    count=prompt(d.todo_count+' account'+(d.todo_count===1?'':'s')+' still have to move. Type '+d.todo_count+' to confirm:');
    if(count===null)return;
    if(String(count).trim()!==String(d.todo_count)){alert('The number does not match. Nothing was changed.');return;}
  }
  var pw=prompt('Enter the infra-TAK admin password to continue:');if(!pw)return;
  if(msgEl){msgEl.textContent='Finishing the rotation...';msgEl.style.color='var(--text-dim)';}
  try{
    var r=await fetch('/api/takserver/ca-rotation/finish',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:pw,confirm_count:count})});
    var res=await r.json();
    if(res.success){
      pollRevokeLog._refreshed=false;
      pollRevokeLog();
    }else{
      if(res.need_count)loadCaRotation();
      if(msgEl){msgEl.innerHTML='<span style="color:var(--red)">'+escapeHtml(res.error||'Failed')+'</span>';}
    }
  }catch(e){
    if(msgEl){msgEl.innerHTML='<span style="color:var(--red)">Error: '+escapeHtml(e.message)+'</span>';}
  }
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

// v10.5.2 (ops #2460) W5: a small dialog with password and file fields (prompt() shows what is
// typed, and a file picker needs a click of its own). Resolves to {id: value or File} or null.
function _takAsk(title,why,fields,okLabel){
  return new Promise(function(resolve){
    var old=document.getElementById('tak-ask');if(old)old.remove();
    var box=document.createElement('div');box.id='tak-ask';
    box.style.cssText='position:fixed;inset:0;background:rgba(0,0,0,.6);display:flex;align-items:center;justify-content:center;z-index:9999';
    var inp='width:100%;box-sizing:border-box;margin-top:4px;padding:6px 8px;background:var(--bg-input,#0a0e1a);color:var(--text-primary);border:1px solid var(--border);border-radius:6px';
    var html='<div style="background:var(--bg-card,#111827);border:1px solid var(--border);border-radius:12px;padding:20px;max-width:460px;width:92%;font-size:13px;color:var(--text-secondary)">'
      +'<div style="font-weight:600;margin-bottom:8px" class="tak-ask-title"></div><div class="tak-ask-why" style="color:var(--text-dim);margin-bottom:12px;white-space:pre-wrap"></div>';
    fields.forEach(function(f,i){
      html+='<label style="display:block;margin-bottom:10px"><span class="tak-ask-l'+i+'"></span>'
        +(f.type==='file'?'<input type="file" data-i="'+i+'" accept=".pem,.key,text/plain" style="'+inp+'">'
                         :'<input type="password" data-i="'+i+'" autocomplete="off" style="'+inp+'">')+'</label>';
    });
    html+='<div style="display:flex;gap:8px;justify-content:flex-end;margin-top:14px"><button type="button" class="tak-ask-no" style="padding:6px 14px;background:transparent;color:var(--text-dim);border:1px solid var(--border);border-radius:8px;cursor:pointer">Cancel</button>'
      +'<button type="button" class="tak-ask-ok" style="padding:6px 14px;background:var(--cyan,#06b6d4);color:#000;border:none;border-radius:8px;font-weight:600;cursor:pointer"></button></div></div>';
    box.innerHTML=html;
    box.querySelector('.tak-ask-title').textContent=title;
    box.querySelector('.tak-ask-why').textContent=why||'';
    box.querySelector('.tak-ask-ok').textContent=okLabel||'OK';
    fields.forEach(function(f,i){box.querySelector('.tak-ask-l'+i).textContent=f.label;});
    document.body.appendChild(box);
    var first=box.querySelector('input');if(first&&first.type!=='file')first.focus();
    box.querySelector('.tak-ask-no').onclick=function(){box.remove();resolve(null);};
    box.querySelector('.tak-ask-ok').onclick=function(){
      var out={};
      fields.forEach(function(f,i){var e=box.querySelector('input[data-i="'+i+'"]');out[f.id]=f.type==='file'?(e.files&&e.files[0]):e.value;});
      box.remove();resolve(out);
    };
  });
}
async function _rootKeyAsk(why){
  var v=await _takAsk('Root key needed',why,[{id:'file',type:'file',label:'Root key file'},{id:'pp',type:'password',label:'Passphrase of the key file'}],'Use this key');
  if(!v)return null;
  if(!v.file){alert('Choose the root key file.');return null;}
  if(v.file.size>20000){alert('This file is too large to be a root key file.');return null;}
  return {root_key:await v.file.text(),root_key_passphrase:v.pp||''};
}
async function takeRootKeyOffline(){
  var why='The root CA key signs only a new intermediate CA (Rotate) and a root-signed server certificate. '
    +'You save it encrypted with a passphrase you choose, then give the file back. The box deletes the key only after the file opens and matches.\n\n'
    +'Keep the file and the passphrase safe and apart. Without them you cannot rotate the intermediate CA: you must make a new root CA and every device scans a new QR code.';
  var v=await _takAsk('Take the root key off this box',why,[{id:'pw',type:'password',label:'infra-TAK admin password'},{id:'p1',type:'password',label:'New passphrase for the key file (12 characters or more)'},{id:'p2',type:'password',label:'Type the passphrase again'}],'Download the key');
  if(!v)return;
  if(!v.pw){alert('Type the admin password.');return;}
  if((v.p1||'').length<12){alert('Use a passphrase of 12 characters or more.');return;}
  if(v.p1!==v.p2){alert('The two passphrases are not the same.');return;}
  var j;
  try{
    var r=await fetch('/api/takserver/root-key/export',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:v.pw,passphrase:v.p1})});
    j=await r.json();
  }catch(e){alert('Error: '+e.message);return;}
  if(!j.success){alert(j.error||'The key could not be exported.');return;}
  var a=document.createElement('a');a.href=URL.createObjectURL(new Blob([j.key],{type:'application/x-pem-file'}));
  a.download=j.filename||'root-key.pem';document.body.appendChild(a);a.click();
  setTimeout(function(){URL.revokeObjectURL(a.href);a.remove();},1000);
  for(;;){
    var k=await _rootKeyAsk('Your browser saved '+(j.filename||'the key file')+'. Move it to a safe place, then give it back here with its passphrase. The box deletes the key when the file opens and matches. Cancel keeps the key on this box.');
    if(!k){loadTakSignerRow();return;}
    var o;
    try{
      var r2=await fetch('/api/takserver/root-key/offline',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({password:v.pw,root_key:k.root_key,root_key_passphrase:k.root_key_passphrase})});
      o=await r2.json();
    }catch(e){alert('Error: '+e.message);loadTakSignerRow();return;}
    if(o.need_root_key){alert(o.error);continue;}
    alert((o.success?o.message:(o.error||'The key could not be deleted.'))+(o.warning?'\n\n'+o.warning:''));
    loadTakSignerRow();return;
  }
}
