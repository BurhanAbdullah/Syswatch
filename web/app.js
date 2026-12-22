/* SYSWATCH dashboard. Loaded as an external script so the CSP can forbid inline script. */
var IPRE=/\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
function $(id){return document.getElementById(id)}
function escapeText(v){return String(v??'').replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;').replaceAll("'",'&#39;')}
function status(label,value,kind){return `<div class="statusrow"><span>${escapeText(label)}</span><span class="${escapeText(kind||'muted')}">${escapeText(value)}</span></div>`}
function pct(v){v=Number(v);return Number.isFinite(v)?Math.max(0,Math.min(100,v)):0}
function privIP(x){return /^(10\.|127\.|192\.168\.|0\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.)/.test(x)}
function fmtTime(ts){return ts?new Date(ts*1000).toLocaleString():'—'}
function dash(v){return v==null||v===''?'—':String(v)}

// ---- API with a single shared token prompt ----
var tokenAsk=null;
function askToken(){if(!tokenAsk){tokenAsk=Promise.resolve().then(function(){var n=window.prompt('SYSWATCH API token');if(n){n=n.trim();try{sessionStorage.setItem('syswatch_token',n)}catch(e){}}tokenAsk=null;return n||''})}return tokenAsk}
async function api(u,o){o=o||{};var h=Object.assign({},o.headers||{});var t=null;try{t=sessionStorage.getItem('syswatch_token')}catch(e){}
  if(t)h.Authorization='Bearer '+t;
  var r=await fetch(u,Object.assign({cache:'no-store'},o,{headers:h}));
  if(r.status===401){var n=await askToken();if(n){h.Authorization='Bearer '+n;r=await fetch(u,Object.assign({cache:'no-store'},o,{headers:h}))}}
  return r}
function j(u){return api(u).then(function(r){return r.json()}).catch(function(){return null})}

// ---- state ----
var GEO={},STORE={alerts:[],procs:[],conns:[],chains:[],fb:null,integ:null,lic:null,crypto:null,pred:null,pe:null,base:null,anom:null,metrics:null,agent:null,net:null};
var LAST=null,paused=false,interval=5000,timer=null,timelineMin=30,seenChains={};

// ---- helpers ----
function gradeFrom(threat){var p=100-pct(threat);return{grade:p>=90?'A':p>=78?'B':p>=62?'C':p>=45?'D':'F',posture:Math.round(p)}}
function ipsFrom(t){var m=String(t||'').match(IPRE);return m?m.filter(function(x){return !privIP(x)}):[]}
var TACTICS=['Reconnaissance','Resource Development','Initial Access','Execution','Persistence','Privilege Escalation','Defense Evasion','Credential Access','Discovery','Lateral Movement','Collection','Command and Control','Exfiltration','Impact'];
var TACT={'Command & Control':'Command and Control','Persistence':'Persistence','Privilege Escalation':'Privilege Escalation','Credential Access':'Credential Access','Impact':'Impact','Execution':'Execution','Initial Access':'Initial Access'};
var PAL=['var(--accent)','var(--cy)','var(--warn)','var(--dang)','var(--ok)','var(--accent2)'];
function alertKey(e){return [e.ts,e.type,String(e.detail||'').slice(0,120)].join('|')}
function triageMap(){try{return JSON.parse(localStorage.getItem('syswatch_triage')||'{}')}catch(e){return {}}}
function triageOf(e){return triageMap()[alertKey(e)]||'new'}
function toast(msg){var t=$('toast');t.textContent=msg;t.classList.add('on');clearTimeout(t._h);t._h=setTimeout(function(){t.classList.remove('on')},2600)}
function csv(rows,cols){return [cols.join(',')].concat(rows.map(function(r){return cols.map(function(c){return '"'+String(r[c]==null?'':r[c]).replace(/"/g,'""')+'"'}).join(',')})).join('\n')}
function download(name,text,type){var b=new Blob([text],{type:type||'text/plain'});var a=document.createElement('a');a.href=URL.createObjectURL(b);a.download=name;document.body.appendChild(a);a.click();setTimeout(function(){URL.revokeObjectURL(a.href);a.remove()},500)}
function stamp(){return new Date().toISOString().replace(/[:.]/g,'-')}

// ---- renderers ----
function renderAgent(a){
  STORE.agent=a;
  var threat=(a&&typeof a.score==='number')?a.score:0;var gp=gradeFrom(threat);
  $('grade').textContent=gp.grade;
  $('ring-fg').setAttribute('stroke-dashoffset',(352-352*gp.posture/100).toFixed(1));
  $('score').textContent='score '+(a&&a.score!=null?a.score:'—')+' · confidence '+(a?Math.round((a.confidence||0)*100)+'%':'—');
  var lv=(a&&a.level)||'UNKNOWN';var healthy=lv==='NONE'||lv==='LOW'||lv==='UNKNOWN';
  $('verdict').textContent=healthy?'Looking healthy':(lv==='ELEVATED'||lv==='MEDIUM'?'Worth a look':'Needs attention now');
  var chains=(a&&a.chains)||[];STORE.chains=chains;$('t-threats').textContent=chains.length;
  $('n-alerts').textContent=((a&&a.events)||[]).length;
  if(!chains.length){$('chains').innerHTML='<div class="empty">No active attack chains. Monitoring.</div>'}
  else{$('chains').innerHTML=chains.map(function(c,i){
    var ips=[];(c.signals||[]).forEach(function(s){ipsFrom(s.detail).forEach(function(ip){if(ips.indexOf(ip)<0)ips.push(ip)})});
    var ipHtml=ips.length?ips.map(function(ip){var g=GEO[ip];return '<span class="ip">'+escapeText(ip)+'</span>'+(g?' <span class="loc">'+escapeText(g.country||'')+(g.city?', '+escapeText(g.city):'')+'</span>':' <span class="cap">location not resolved</span>')}).join(', '):'<span class="cap">host side signal, no external IP</span>';
    var conf=Math.round((c.confidence||0)*100);
    return '<div class="atk" data-open="chain" data-id="'+i+'"><div class="r1"><span class="nm">'+escapeText(c.name)+'</span><span class="tag">'+escapeText(c.stage||'')+'</span><span class="cap">'+conf+'% confidence</span></div><div class="bar hot" style="margin-top:9px"><i style="width:'+conf+'%"></i></div><div class="src">Source: '+ipHtml+'</div></div>'}).join('')}
  STORE.alerts=((a&&a.events)||[]).slice().reverse();
  renderAlerts();
  renderThreatTypes(a);
  renderTimeline(a);
  renderStages(chains);
  renderStream(a);
  renderMatrix();
  notifyNewChains(chains);
}
function renderAlerts(){
  var q=($('q-alerts').value||'').toLowerCase(),sev=$('sev-filter').value;
  var rows=STORE.alerts.map(function(e,i){return{e:e,i:i}}).filter(function(x){var e=x.e;
    if(sev!=='ALL'&&String(e.severity||'').toUpperCase()!==sev)return false;
    if(q&&(String(e.type||'')+' '+String(e.detail||'')).toLowerCase().indexOf(q)<0)return false;return true}).slice(0,200);
  $('events').innerHTML=rows.length?rows.map(function(x){var e=x.e;
    var cls=e.severity==='CRITICAL'||e.severity==='HIGH'?'danger':e.severity==='MEDIUM'?'warning':'ok';
    var st=triageOf(e);
    return '<div class="event" data-open="alert" data-id="'+x.i+'"><span class="eventtime">'+new Date((e.ts||0)*1000).toLocaleTimeString()+'</span><span class="'+cls+'">['+escapeText(e.severity||'')+']</span> '+escapeText(e.type)+' — '+escapeText(e.detail||'')+(e.port?' · port '+escapeText(e.port):'')+' <span class="tag" style="margin-left:6px">'+escapeText(st)+'</span></div>'}).join(''):'<div class="empty">'+(STORE.alerts.length?'No alerts match the filter.':'No security events recorded.')+'</div>';
}
function renderThreatTypes(a){
  var box=$('ttypes');var ev=(a&&a.events)||[];
  if(!ev.length){box.innerHTML='<div class="empty">No threats observed.</div>';return}
  var c={};ev.forEach(function(e){c[e.type]=(c[e.type]||0)+1});
  var rows=Object.keys(c).map(function(k){return[k,c[k]]}).sort(function(x,y){return y[1]-x[1]}).slice(0,7);
  var total=rows.reduce(function(s,r){return s+r[1]},0);
  box.innerHTML=rows.map(function(r,i){var p=Math.round(r[1]*100/total);
    return '<div style="margin:9px 0"><div class="src" style="display:flex;justify-content:space-between;margin:0 0 5px"><span>'+escapeText(r[0])+'</span><span>'+r[1]+' ('+p+'%)</span></div><div class="bar"><i style="width:'+p+'%;background:'+PAL[i%PAL.length]+'"></i></div></div>'}).join('')
}
function renderTimeline(a){
  var ev=(a&&a.events)||[];var now=Date.now()/1000;var n=timelineMin;var b=new Array(n).fill(0);
  ev.forEach(function(e){var age=Math.floor((now-(e.ts||0))/60);if(age>=0&&age<n)b[n-1-age]++});
  var max=Math.max.apply(null,[1].concat(b));var total=b.reduce(function(s,x){return s+x},0);
  if(!total){$('timeline').innerHTML='<div class="empty">No events in the last '+n+' minutes.</div>';return}
  $('timeline').innerHTML='<div class="tl">'+b.map(function(v,i){return '<i class="'+(v?'':'z')+'" title="'+(n-i)+' min ago: '+v+'" style="height:'+(v?Math.max(4,Math.round(v*110/max)):2)+'px"></i>'}).join('')+'</div><div class="cap" style="display:flex;justify-content:space-between;margin-top:6px"><span>'+n+' min ago</span><span>'+total+' events · now</span></div>';
}
function renderMatrix(){
  var counts={};STORE.chains.forEach(function(c){var t=TACT[c.stage]||'Unmapped';counts[t]=(counts[t]||0)+1});
  var un=counts.Unmapped||0;
  $('matrix').innerHTML=TACTICS.map(function(t){var n=counts[t]||0;
    return '<div class="mx'+(n?' hot':'')+'" data-open="tactic" data-id="'+escapeText(t)+'"><div class="mxn">'+escapeText(t)+'</div><div class="mxc">'+(n?n+' active chain'+(n>1?'s':''):'nothing observed')+'</div></div>'}).join('')+(un?'<div class="cap" style="grid-column:1/-1">'+un+' chain(s) map to no tactic in this table.</div>':'');
}
function renderProcs(){
  var q=($('q-procs').value||'').toLowerCase();
  var list=STORE.procs.filter(function(p){if(!q)return true;return (String(p.name||'')+' '+String(p.user||'')+' '+String(p.exe||'')+' '+String(p.pid)).toLowerCase().indexOf(q)>=0});
  $('proc-count').textContent=list.length+' of '+STORE.procs.length+' processes';
  var tb=$('procs').querySelector('tbody');
  if(!list.length){tb.innerHTML='<tr><td colspan="6" class="empty" style="border:0">'+(STORE.procs.length?'No processes match the filter.':'Process list unavailable.')+'</td></tr>';return}
  tb.innerHTML=list.slice(0,300).map(function(p){var idx=STORE.procs.indexOf(p);
    var del=String(p.exe||'').indexOf('(deleted)')>=0?' <span class="tag" style="color:var(--dang);background:rgba(255,77,125,.12)">deleted binary</span>':'';
    return '<tr class="click" data-open="proc" data-id="'+idx+'"><td>'+escapeText(p.pid)+'</td><td>'+escapeText(p.ppid)+'</td><td>'+escapeText(p.name)+del+'</td><td>'+escapeText(p.user)+'</td><td>'+escapeText(p.state)+'</td><td style="max-width:320px;overflow:hidden;text-overflow:ellipsis">'+escapeText(p.exe)+'</td></tr>'}).join('')
}
function renderConns(net){
  GEO={};var conns=(net&&net.connections)||[];STORE.conns=conns;$('t-conns').textContent=conns.length;$('n-conns').textContent=conns.length;
  conns.forEach(function(c){var p=c.peer||{};if(c.geo&&p.address)GEO[p.address]=c.geo});
  var q=($('q-conns').value||'').toLowerCase(),sc=$('scope-filter').value;
  var list=conns.filter(function(c){var p=c.peer||{};if(sc!=='ALL'&&c.peer_classification!==sc)return false;
    if(!q)return true;return (String(p.address||'')+' '+String(p.port||'')+' '+String(c.transport||'')).toLowerCase().indexOf(q)>=0});
  var tb=$('conns').querySelector('tbody');
  if(!list.length){tb.innerHTML='<tr><td colspan="5" class="empty" style="border:0">'+(conns.length?'No connections match the filter.':'No active network connections observed.')+'</td></tr>'}
  else{tb.innerHTML=list.slice(0,200).map(function(c){var p=c.peer||{};var g=c.geo;var idx=conns.indexOf(c);
    var scope=c.peer_classification||'';
    var where=g?(escapeText(g.country||'')+(g.city?', '+escapeText(g.city):'')):(scope==='PUBLIC_UNASSESSED'?'<span class="cap">public, not resolved</span>':'<span class="cap">local</span>');
    return '<tr class="click" data-open="conn" data-id="'+idx+'"><td class="ip">'+escapeText(p.address||'')+'</td><td>'+escapeText(p.port||'')+'</td><td>'+escapeText(c.transport||'')+'</td><td>'+escapeText(String(scope).replace(/_/g,' '))+'</td><td>'+where+'</td></tr>'}).join('')}
  var gs=net&&net.geo_status;
  $('geo-note').textContent=gs&&gs.available?('Local database active with '+gs.entries+' ranges. Resolved on device, no outside calls.'):'No local location database installed, so origins stay unmapped. SYSWATCH never calls an outside geo service.';
  renderCountries();drawMap();
}
function renderCountries(){var by={};Object.keys(GEO).forEach(function(ip){var c=GEO[ip].country||'Unknown';by[c]=(by[c]||0)+1});
  var rows=Object.keys(by).map(function(k){return[k,by[k]]}).sort(function(a,b){return b[1]-a[1]}).slice(0,7);
  if(!rows.length){$('countries').innerHTML='<div class="empty">No located endpoints. Add a local database to map origins.</div>';return}
  var total=rows.reduce(function(s,r){return s+r[1]},0);
  $('countries').innerHTML=rows.map(function(r,i){var p=Math.round(r[1]*100/total);
    return '<div class="act" style="align-items:center"><span class="mk" style="background:'+PAL[i%PAL.length]+';color:'+PAL[i%PAL.length]+'"></span><div style="flex:1;min-width:0"><div class="t">'+escapeText(r[0])+' <span class="cap">('+r[1]+')</span></div><div class="bar" style="margin-top:6px"><i style="width:'+p+'%;background:'+PAL[i%PAL.length]+'"></i></div></div><div style="font-weight:700;font-family:var(--mono)">'+p+'%</div></div>'}).join('')}
function drawMap(){var pts=Object.keys(GEO).map(function(k){return GEO[k]});var ov=$('map-ov'),svg=$('map');
  if(!pts.length){ov.style.display='grid';svg.innerHTML='';return}ov.style.display='none';
  svg.innerHTML=pts.map(function(g){var x=((Number(g.lon)+180)/360)*720,y=((90-Number(g.lat))/180)*260;if(!Number.isFinite(x)||!Number.isFinite(y))return '';
    return '<circle class="pt" cx="'+x.toFixed(1)+'" cy="'+y.toFixed(1)+'" r="4"><animate attributeName="r" values="4;9;4" dur="2s" repeatCount="indefinite"/></circle><text x="'+(x+8).toFixed(1)+'" y="'+(y+3).toFixed(1)+'" fill="var(--mut)" font-size="9">'+escapeText(g.country||'')+'</text>'}).join('')}
var KILL_CHAIN=['Reconnaissance','Initial access','Execution','Persistence','Privilege escalation','Defense evasion','Command and control','Exfiltration'];
function renderStages(chains){
  var box=$('stages');if(!box)return;
  if(!chains||!chains.length){box.innerHTML=KILL_CHAIN.map(function(s){return '<div class="stg"><div class="sn">'+escapeText(s)+'</div><div class="sc">0</div></div>'}).join('');return}
  box.innerHTML=KILL_CHAIN.map(function(s){
    var key=s.toLowerCase();var n=chains.filter(function(c){return String(c.stage||'').toLowerCase().indexOf(key.split(' ')[0])>=0}).length;
    return '<div class="stg'+(n?' lit':'')+'"><div class="sn">'+escapeText(s)+'</div><div class="sc">'+n+'</div></div>'}).join('');
}
function renderStream(a){
  var box=$('stream');if(!box)return;var ev=((a&&a.events)||[]).slice(-12).reverse();
  if(!ev.length){box.innerHTML='<div class="empty">No security events recorded.</div>';return}
  box.innerHTML=ev.map(function(e){
    var sev=String(e.severity||'').toUpperCase();var cls=(sev==='HIGH'||sev==='CRITICAL')?'hi':(sev==='MEDIUM'?'md':'lo');
    return '<div class="row-ev"><span class="ts">'+new Date((e.ts||0)*1000).toLocaleTimeString()+'</span><span class="sv2 '+cls+'">'+escapeText(sev||'info')+'</span><span class="msg">'+escapeText(e.type||'')+' — '+escapeText(e.detail||'')+'</span></div>'}).join('');
}
function renderMetrics(m){STORE.metrics=m;if(!m)return;
  function set(id,v,hot){var b=$(id+'-b');$(id).textContent=pct(v).toFixed(0)+'%';b.querySelector('i').style.width=pct(v)+'%';b.className='bar'+(pct(v)>=hot?' hot':'')}
  set('cpu',m.cpu,85);set('mem',m.memory,88);set('disk',m.disk,90);
  $('hostname').textContent=m.hostname||'host';$('platform').textContent=m.platform||'—';
}
var UPD={msg:'',cls:'muted',url:''};
function cmpVer(a,b){a=(a||'').split('.').map(Number);b=(b||'').split('.').map(Number);for(var i=0;i<3;i++){if((a[i]||0)>(b[i]||0))return 1;if((a[i]||0)<(b[i]||0))return -1;}return 0}
async function checkUpdates(){
  UPD={msg:'Checking GitHub…',cls:'muted',url:''};renderSys();
  try{
    var r=await fetch('https://api.github.com/repos/BurhanAbdullah/Syswatch/releases?per_page=10',{headers:{'Accept':'application/vnd.github+json'},cache:'no-store'});
    if(!r.ok)throw 0;
    var list=await r.json();var d=Array.isArray(list)?list.filter(function(x){return x&&!x.draft})[0]:null;
    if(!d)throw 0;
    var lm=(d.tag_name||'').match(/\d+\.\d+\.\d+/);var latest=lm?lm[0]:'';
    var cm=(STORE.version||'').match(/\d+\.\d+\.\d+/);var cur=cm?cm[0]:'';
    var url=(typeof d.html_url==='string'&&d.html_url.indexOf('https://github.com/BurhanAbdullah/Syswatch/')===0)?d.html_url:'https://github.com/BurhanAbdullah/Syswatch/releases';
    if(cur&&latest&&cmpVer(latest,cur)>0)UPD={msg:'Update available: v'+latest+' (you have v'+cur+')',cls:'warning',url:url};
    else if(cur&&latest)UPD={msg:'You are on the latest (v'+cur+')',cls:'ok',url:''};
    else UPD={msg:'Latest release: v'+(latest||'?'),cls:'muted',url:url};
  }catch(e){UPD={msg:'Could not reach GitHub — open the releases page to check.',cls:'warning',url:'https://github.com/BurhanAbdullah/Syswatch/releases'}}
  renderSys();
}
// ---- disk cleanup (preview -> confirm -> delete) ----
var CLEAN={state:'idle',data:null,msg:''};
function fmtBytes(n){n=Number(n)||0;var u=['B','KB','MB','GB','TB'],i=0;while(n>=1024&&i<u.length-1){n/=1024;i++}return (i?n.toFixed(1):n)+' '+u[i]}
function renderCleanup(){
  var el=$('cleanup');if(!el)return;
  if(CLEAN.state==='scanning'){el.innerHTML='<div class="muted">Scanning temp folders…</div>';return}
  if(CLEAN.state==='cleaning'){el.innerHTML='<div class="muted">Deleting confirmed files…</div>';return}
  if(CLEAN.state==='error'){el.innerHTML='<div class="warning">'+escapeText(CLEAN.msg||'Cleanup unavailable.')+'</div>';return}
  var d=CLEAN.data;if(!d){el.innerHTML='';return}
  if(CLEAN.state==='done'){
    el.innerHTML='<div class="ok">Freed '+fmtBytes(d.freed_bytes)+' — deleted '+d.deleted_files+' file(s)'+(d.empty_dirs_removed?(', '+d.empty_dirs_removed+' empty folder(s)'):'')+'.</div>'+
      (d.failed_count?('<div class="muted" style="margin-top:6px;font-size:11px">'+d.failed_count+' file(s) in use or protected were skipped.</div>'):'')+
      '<div style="margin-top:10px"><button class="btn ghost" data-act="cleanup-scan">Scan again</button></div>';
    return}
  // scanned preview
  var rows=(d.roots||[]).filter(function(r){return r.files>0}).map(function(r){
    return '<div class="statusrow"><span>'+escapeText(r.label)+'</span><span>'+r.files+' file(s) · '+fmtBytes(r.bytes)+'</span></div>'}).join('');
  if(!d.total_files){el.innerHTML='<div class="ok">Nothing to clean — no reclaimable temp files older than '+escapeText(d.min_age_hours)+'h.</div>'+
    '<div style="margin-top:10px"><button class="btn ghost" data-act="cleanup-scan">Scan again</button></div>';return}
  el.innerHTML=rows+
    '<div class="statusrow" style="border-top:1px solid var(--line);margin-top:4px;padding-top:8px"><span><b>Reclaimable</b></span><span><b>'+d.total_files+' file(s) · '+fmtBytes(d.total_bytes)+'</b></span></div>'+
    '<div class="muted" style="font-size:11px;margin-top:8px;max-width:70ch">'+escapeText(d.note)+' Only files older than '+escapeText(d.min_age_hours)+'h are included; files in use are skipped. '+(d.truncated?'(Large temp tree — partial scan.) ':'')+'</div>'+
    '<div style="margin-top:12px;display:flex;gap:8px;flex-wrap:wrap"><button class="btn" data-act="cleanup-run">Delete '+d.total_files+' file(s) ('+fmtBytes(d.total_bytes)+')</button><button class="btn ghost" data-act="cleanup-scan">Rescan</button></div>';
}
async function cleanupScan(){
  CLEAN={state:'scanning',data:null,msg:''};renderCleanup();
  try{var r=await api('/api/cleanup/scan');var d=await r.json();
    if(!d||!d.ok)throw 0;CLEAN={state:'scanned',data:d,msg:''};}
  catch(e){CLEAN={state:'error',data:null,msg:'Could not scan temp folders.'}}
  renderCleanup();
}
async function cleanupRun(){
  var d=CLEAN.data;if(!d||!d.total_files)return;
  if(!window.confirm('Delete '+d.total_files+' temporary file(s) (~'+fmtBytes(d.total_bytes)+')?\n\nThis frees disk space. Files currently in use are skipped. This cannot be undone.'))return;
  CLEAN={state:'cleaning',data:null,msg:''};renderCleanup();
  try{var r=await api('/api/cleanup/run',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({confirm:true})});
    var res=await r.json();if(!res||!res.ok)throw 0;CLEAN={state:'done',data:res,msg:''};}
  catch(e){CLEAN={state:'error',data:null,msg:'Cleanup failed or was not confirmed.'}}
  renderCleanup();
}
function renderSys(){var m=STORE.metrics||{},integ=STORE.integ||{},lic=STORE.lic||{};var fw=m.firewall||{};
  var updrow=UPD.msg?('<div class="statusrow"><span></span><span class="'+UPD.cls+'">'+escapeText(UPD.msg)+(UPD.url?(' · <a href="'+UPD.url+'" target="_blank" rel="noopener">Download</a>'):'')+'</span></div>'):'';
  $('sys').innerHTML=status('Host',dash(m.hostname))+status('Platform',dash(m.platform))+status('Kernel',dash(m.kernel))+
    status('Firewall',((fw.backend||'')+' '+(fw.status||'')).trim()||'—')+status('Open ports',dash(m.ports))+
    status('Processes',dash(m.processes))+status('Uptime seconds',dash(m.uptime_seconds))+
    status('Integrity',dash(integ.status),integ.status==='ok'?'ok':integ.status==='tampered'||integ.status==='error'?'danger':'muted')+
    status('Edition',dash(lic.edition||'free'))+status('License valid',lic.valid?'yes':'no',lic.valid?'ok':'muted')+
    status('Version',dash(STORE.version))+
    '<div class="statusrow"><span>Updates</span><span><button class="btn ghost" data-act="check-updates" style="padding:4px 11px;font-size:12px">Check for updates</button></span></div>'+updrow+
    '<div class="statusrow"><span></span><span class="muted" style="font-size:11px;max-width:60ch">Manual only — the agent never checks automatically; this asks GitHub from your browser when you click.</span></div>'}
function renderAnomaly(a){STORE.anom=a;if(!a)return;$('t-anom').textContent=a.status==='OK'?(a.level||'normal').toLowerCase():'learning'}
function renderActions(a,integ,lic,net,anom){var out=[];var chains=(a&&a.chains)||[];
  if(chains.length)out.push(['var(--dang)','Review active attacks','An attack chain is correlated on this host. Open Alerts and Network.']);
  if(integ&&(integ.status==='tampered'||integ.status==='error'))out.push(['var(--dang)','Integrity check failed','A shipped file changed. Reinstall from a verified release.']);
  var gs=net&&net.geo_status;if(!(gs&&gs.available))out.push(['var(--warn)','Enable origin mapping','Add a local GeoIP database to map where public endpoints resolve. No outside service is contacted.']);
  if(anom&&anom.status==='INSUFFICIENT_EVIDENCE')out.push(['var(--accent2)','Let the model learn','The anomaly model needs more history. Keep SYSWATCH running to build this host baseline.']);
  if(lic&&!lic.valid)out.push(['var(--accent2)','You are on the free edition','Everything here is free forever. Start a seven day trial of the paid features any time.']);
  if(!out.length)out.push(['var(--ok)','All clear','No action needed right now. SYSWATCH keeps monitoring in the background.']);
  $('actions').innerHTML=out.map(function(x){return '<div class="act"><span class="mk" style="background:'+x[0]+'"></span><div><div class="t">'+escapeText(x[1])+'</div><div class="d">'+escapeText(x[2])+'</div></div></div>'}).join('')}
function renderBadges(integ,lic){if(lic)$('edition').textContent=(lic.edition||'free').replace(/^\w/,function(c){return c.toUpperCase()})+(lic.valid?'':' edition')}
function renderFiles(){
  var fb=STORE.fb||{};var ev=fb.events||{};
  $('fb-status').innerHTML=status('Status',dash(fb.status))+status('Files observed',dash(fb.files_observed));
  var q=($('q-files').value||'').toLowerCase();var keys=Object.keys(ev);
  if(!keys.length){$('files').innerHTML='<div class="empty">No file changes observed yet. The monitor is still building its baseline.</div>';return}
  $('files').innerHTML=keys.map(function(k){var v=ev[k];var list=Array.isArray(v)?v:[];
    var shown=list.filter(function(p){return !q||String(p).toLowerCase().indexOf(q)>=0}).slice(0,150);
    var count=Array.isArray(v)?list.length:dash(v);
    return '<div style="margin-bottom:16px"><div class="t" style="font-weight:700;text-transform:capitalize">'+escapeText(k)+' <span class="cap">('+escapeText(count)+')</span></div>'+
      (shown.length?shown.map(function(p){return '<div class="event" style="cursor:default">'+escapeText(p)+'</div>'}).join(''):'<div class="cap" style="padding:6px 0">'+(list.length?'No paths match the filter.':'Counts only, no paths reported.')+'</div>')+'</div>'}).join('')
}
function renderIntel(){
  var a=STORE.anom||{},p=STORE.pred||{},b=STORE.base||{},pe=STORE.pe||{},c=STORE.crypto||{},pv=c.provider||{};
  function card(t,cap,rows){return '<div class="card"><h3>'+escapeText(t)+'</h3><p class="cap">'+escapeText(cap)+'</p>'+rows+'</div>'}
  $('intel').innerHTML=
    card('Anomaly model','Robust per-host statistics. It abstains until it has enough history.',
      status('Status',dash(a.status))+status('Level',dash(a.level))+status('Confidence',a.confidence!=null?Math.round(a.confidence*100)+'%':'—'))+
    card('Forecast','Short horizon trend from local samples.',
      status('Status',dash(p.status))+status('Samples',dash(p.samples))+status('Horizon steps',dash(p.horizon_steps)))+
    card('Behaviour baseline','Deviation from this host\'s own history.',
      status('Status',dash(b.status))+status('Ready',b.ready?'yes':'no',b.ready?'ok':'muted')+status('Samples',dash(b.samples))+status('Max deviation σ',b.max_deviation_sigma!=null?b.max_deviation_sigma:'—'))+
    card('Policy evidence','Decisions are evidence only. SYSWATCH does not act on them.',
      status('Status',dash(pe.status))+status('Evidence items',dash(pe.evidence_count))+status('Verdict',dash(pe.security_verdict))+status('Actions taken',pe.actions_taken?'yes':'none',pe.actions_taken?'warning':'ok'))+
    card('Cryptography','Local provider and key protection status.',
      status('Library',dash(pv.library))+status('Version',dash(pv.library_version))+status('Post-quantum ready',pv.post_quantum_ready?'yes':'no',pv.post_quantum_ready?'ok':'muted')+status('FIPS validated',pv.fips_validated?'yes':'no',pv.fips_validated?'ok':'muted')+status('State encryption',dash(c.state_encryption))+status('Network egress',dash(c.network_egress)))
}

// ---- drawer ----
function openDrawer(kind,id){
  LAST={kind:kind,id:id};var title='',body='';
  if(kind==='alert'){var e=STORE.alerts[id];if(!e)return;var key=alertKey(e);var st=triageOf(e);
    title='Alert · '+(e.type||'signal');
    body='<div class="kv"><div>Severity</div><div>'+escapeText(e.severity||'—')+'</div><div>Time</div><div>'+escapeText(fmtTime(e.ts))+'</div><div>Type</div><div>'+escapeText(e.type||'—')+'</div><div>Port</div><div>'+escapeText(dash(e.port))+'</div><div>Detail</div><div>'+escapeText(e.detail||'—')+'</div><div>Triage</div><div>'+escapeText(st)+'</div></div>'+
      '<div class="cap">Triage is saved in this browser only.</div><div class="actions">'+
      ['acknowledged','investigating','closed'].map(function(s){return '<button class="btn ghost" data-triage="'+s+'" data-key="'+escapeText(key)+'">Mark '+s+'</button>'}).join('')+'</div>';
  } else if(kind==='chain'){var c=STORE.chains[id];if(!c)return;
    title='Chain · '+(c.name||'');
    body='<div class="kv"><div>Stage</div><div>'+escapeText(c.stage||'—')+'</div><div>Confidence</div><div>'+Math.round((c.confidence||0)*100)+'%</div><div>Basis</div><div>'+escapeText(c.tactic||'—')+'</div></div>'+
      '<div class="cap" style="margin-bottom:8px">Contributing signals</div>'+
      ((c.signals||[]).length?(c.signals||[]).map(function(s){return '<div class="event" style="cursor:default">'+escapeText(s.type||s.name||'signal')+' — '+escapeText(s.detail||'')+'</div>'}).join(''):'<div class="cap">None listed.</div>');
  } else if(kind==='tactic'){var list=STORE.chains.filter(function(c){return TACT[c.stage]===id});
    title='Tactic · '+id;
    body=(list.length?list.map(function(c){return '<div class="event" style="cursor:default">'+escapeText(c.name)+' · '+Math.round((c.confidence||0)*100)+'% confidence</div>'}).join(''):'<div class="cap">Nothing observed for this tactic on this host. That is not a guarantee that it did not happen.</div>');
  } else if(kind==='proc'){var p=STORE.procs[id];if(!p)return;
    title='Process · '+(p.name||p.pid);
    body='<div class="kv"><div>PID</div><div>'+escapeText(p.pid)+'</div><div>Parent PID</div><div>'+escapeText(p.ppid)+'</div><div>Name</div><div>'+escapeText(p.name)+'</div><div>User</div><div>'+escapeText(p.user)+'</div><div>State</div><div>'+escapeText(p.state)+'</div><div>Started</div><div>'+escapeText(fmtTime(p.start_time))+'</div><div>Executable</div><div>'+escapeText(p.exe)+'</div></div>'+
      (String(p.exe||'').indexOf('(deleted)')>=0?'<div class="cap" style="color:var(--dang)">The executable on disk was deleted while this process runs. Review it.</div>':'');
  } else if(kind==='conn'){var c2=STORE.conns[id];if(!c2)return;var pp=c2.peer||{};
    title='Connection · '+(pp.address||'');
    body='<div class="kv"><div>Peer IP</div><div>'+escapeText(pp.address||'—')+'</div><div>Port</div><div>'+escapeText(dash(pp.port))+'</div><div>Protocol</div><div>'+escapeText(dash(c2.transport))+'</div><div>Scope</div><div>'+escapeText(String(c2.peer_classification||'').replace(/_/g,' ')||'—')+'</div><div>Location</div><div>'+escapeText(c2.geo?((c2.geo.country||'')+(c2.geo.city?', '+c2.geo.city:'')):'not resolved')+'</div></div>';
  } else return;
  $('d-title').textContent=title;$('d-body').innerHTML=body;$('drawer').classList.add('on');
}
function closeDrawer(){$('drawer').classList.remove('on');LAST=null}
function setTriage(key,state){var m=triageMap();m[key]=state;try{localStorage.setItem('syswatch_triage',JSON.stringify(m))}catch(e){}
  toast('Alert marked '+state+' (this browser only)');renderAlerts();if(LAST&&LAST.kind==='alert')openDrawer('alert',LAST.id)}

// ---- navigation ----
var VIEWS={overview:'Overview',alerts:'Alerts',attack:'ATT&CK map',processes:'Processes',network:'Network',origins:'Origins',files:'File activity',intel:'Intelligence',reports:'Reports',system:'System'};
function show(v){
  if(!VIEWS[v])return;
  document.querySelectorAll('[data-nav]').forEach(function(x){x.classList.toggle('on',x.getAttribute('data-nav')===v)});
  document.querySelectorAll('.view').forEach(function(s){s.classList.toggle('on',s.getAttribute('data-view')===v)});
  $('view-title').textContent=VIEWS[v];closeDrawer();
}
document.querySelectorAll('[data-nav]').forEach(function(n){n.addEventListener('click',function(){show(n.getAttribute('data-nav'))})});
document.addEventListener('click',function(e){if(e.target.closest('[data-act="check-updates"]'))checkUpdates()});
document.addEventListener('click',function(e){if(e.target.closest('[data-act="cleanup-scan"]'))cleanupScan();else if(e.target.closest('[data-act="cleanup-run"]'))cleanupRun()});
document.addEventListener('click',function(e){var g=e.target.closest('[data-goto]');if(g)show(g.getAttribute('data-goto'))});
document.addEventListener('keydown',function(e){if(e.key!=='Enter'&&e.key!==' ')return;var g=e.target.closest&&e.target.closest('[data-goto]');if(g){e.preventDefault();show(g.getAttribute('data-goto'))}});

// ---- command palette ----
var ACTIONS=[].concat(Object.keys(VIEWS).map(function(v){return{label:'Go to '+VIEWS[v],hint:'view',run:function(){show(v)}}}),[
  {label:'Run new scan',hint:'action',run:runScan},
  {label:'Toggle theme',hint:'action',run:toggleTheme},
  {label:'Follow Windows or macOS theme',hint:'action',run:followSystemTheme},
  {label:'Pause or resume live updates',hint:'action',run:togglePause},
  {label:'Download JSON snapshot',hint:'export',run:exportJSON}]);
var palIdx=0,palList=[];
function openPalette(){$('palette').classList.add('on');$('pal-q').value='';renderPalette();$('pal-q').focus()}
function closePalette(){$('palette').classList.remove('on')}
function renderPalette(){var q=($('pal-q').value||'').toLowerCase();
  palList=ACTIONS.filter(function(a){return !q||a.label.toLowerCase().indexOf(q)>=0});palIdx=0;
  $('pal-list').innerHTML=palList.map(function(a,i){return '<div class="palitem'+(i===0?' on':'')+'" data-pal="'+i+'"><span>'+escapeText(a.label)+'</span><span class="cap">'+escapeText(a.hint)+'</span></div>'}).join('')||'<div class="palitem">No match</div>'}
function runPal(i){var a=palList[i];if(!a)return;closePalette();a.run()}
$('pal-q').addEventListener('input',renderPalette);
$('pal-q').addEventListener('keydown',function(e){
  if(e.key==='ArrowDown'||e.key==='ArrowUp'){e.preventDefault();palIdx=(palIdx+(e.key==='ArrowDown'?1:-1)+palList.length)%Math.max(1,palList.length);
    document.querySelectorAll('.palitem').forEach(function(x,i){x.classList.toggle('on',i===palIdx)})}
  if(e.key==='Enter'){e.preventDefault();runPal(palIdx)}
});
$('pal-list').addEventListener('click',function(e){var t=e.target.closest('[data-pal]');if(t)runPal(Number(t.getAttribute('data-pal')))});
$('pal-open').addEventListener('click',openPalette);
$('palette').addEventListener('click',function(e){if(e.target.id==='palette')closePalette()});
document.addEventListener('keydown',function(e){
  if((e.ctrlKey||e.metaKey)&&(e.key==='k'||e.key==='K')){e.preventDefault();$('palette').classList.contains('on')?closePalette():openPalette()}
  if(e.key==='Escape'){closePalette();closeDrawer()}
});

// ---- global clicks (delegated, no inline handlers) ----
document.addEventListener('click',function(e){
  var tr=e.target.closest('[data-triage]');if(tr){setTriage(tr.getAttribute('data-key'),tr.getAttribute('data-triage'));return}
  var op=e.target.closest('[data-open]');if(op){openDrawer(op.getAttribute('data-open'),op.getAttribute('data-id'))}
});
$('d-close').addEventListener('click',closeDrawer);

// ---- filters ----
['q-alerts','sev-filter'].forEach(function(id){$(id).addEventListener('input',renderAlerts);$(id).addEventListener('change',renderAlerts)});
$('q-procs').addEventListener('input',renderProcs);
$('q-conns').addEventListener('input',function(){renderConns(STORE.net)});
$('scope-filter').addEventListener('change',function(){renderConns(STORE.net)});
$('q-files').addEventListener('input',renderFiles);

// ---- exports ----
function exportJSON(){download('syswatch-snapshot-'+stamp()+'.json',JSON.stringify({exported_at:new Date().toISOString(),agent:STORE.agent,network:STORE.net,metrics:STORE.metrics,anomaly:STORE.anom,integrity:STORE.integ,license:STORE.lic,processes:STORE.procs,file_activity:STORE.fb,prediction:STORE.pred,policy_evidence:STORE.pe,baseline:STORE.base,crypto:STORE.crypto},null,2),'application/json');toast('Snapshot downloaded')}
function exportAlerts(){download('syswatch-alerts-'+stamp()+'.csv',csv(STORE.alerts.map(function(e){return{time:fmtTime(e.ts),severity:e.severity,type:e.type,detail:e.detail,port:e.port,triage:triageOf(e)}}),['time','severity','type','detail','port','triage']),'text/csv');toast('Alerts CSV downloaded')}
function exportConns(){download('syswatch-connections-'+stamp()+'.csv',csv(STORE.conns.map(function(c){var p=c.peer||{};return{address:p.address,port:p.port,protocol:c.transport,scope:c.peer_classification,country:(c.geo||{}).country||''}}),['address','port','protocol','scope','country']),'text/csv');toast('Connections CSV downloaded')}
function exportProcs(){download('syswatch-processes-'+stamp()+'.csv',csv(STORE.procs,['pid','ppid','name','user','state','exe']),'text/csv');toast('Processes CSV downloaded')}
$('exp-json').addEventListener('click',exportJSON);
$('exp-alerts').addEventListener('click',exportAlerts);
$('exp-conns').addEventListener('click',exportConns);
$('exp-conns-top').addEventListener('click',exportConns);
$('exp-procs').addEventListener('click',exportProcs);

// ---- theme, pause, interval ----
function toggleTheme(){var cur=document.documentElement.getAttribute('data-theme')==='light'?'dark':'light';
  if(window.syswatchTheme)window.syswatchTheme.set(cur);}
function followSystemTheme(){if(window.syswatchTheme)window.syswatchTheme.follow();}
function syncThemeIcon(){$('theme').textContent=document.documentElement.getAttribute('data-theme')==='light'?'☀':'☾';}
document.addEventListener('syswatch-theme',syncThemeIcon);
$('theme').addEventListener('click',toggleTheme);
syncThemeIcon();
function togglePause(){paused=!paused;$('pause').textContent=paused?'▶':'❚❚';$('pause').title=paused?'Resume live updates':'Pause live updates';
  $('live').classList.toggle('off',paused);if(paused){clearTimeout(timer)}else{refreshLoop()}toast(paused?'Live updates paused':'Live updates resumed')}
$('pause').addEventListener('click',togglePause);

// ---- scan ----
async function runScan(){$('scan').textContent='Running local scan';
  try{var x=await api('/api/scan',{method:'POST'}).then(function(z){return z.json()});var msg=x.summary||(x.ok?'Scan completed.':'Scan: '+(x.error||('exit '+x.exit_code)));$('scan').textContent=msg;toast(msg)}
  catch(e){$('scan').textContent='Scan failed.';toast('Scan failed')}
  refresh()}
$('scan-btn').addEventListener('click',runScan);

// ---- install ----
var deferred=null;window.addEventListener('beforeinstallprompt',function(e){e.preventDefault();deferred=e;$('install').style.display='block'});
$('install').addEventListener('click',async function(){if(deferred){deferred.prompt();await deferred.userChoice;deferred=null;$('install').style.display='none'}});

// ---- process tree ----
var treeOn=false;
function renderTree(){
  if(!treeOn){return}
  var procs=STORE.procs.slice(0,800),byPid={},kids={},roots=[];
  procs.forEach(function(p){byPid[p.pid]=p});
  procs.forEach(function(p){var par=p.ppid;if(byPid[par]&&par!==p.pid){(kids[par]=kids[par]||[]).push(p)}else{roots.push(p)}});
  var out=[],seen={},count=0;
  function walk(p,depth){if(seen[p.pid]||count>=300)return;seen[p.pid]=1;count++;
    var idx=STORE.procs.indexOf(p);
    out.push('<div class="nd" data-open="proc" data-id="'+idx+'" style="padding-left:'+(depth*16)+'px;cursor:pointer"><b>'+escapeText(p.name||p.pid)+'</b> <span>pid '+escapeText(p.pid)+' · '+escapeText(p.user||'')+'</span></div>');
    (kids[p.pid]||[]).forEach(function(c){walk(c,depth+1)});}
  roots.forEach(function(r){walk(r,0)});
  $('proc-tree').innerHTML=out.length?out.join(''):'<div class="empty">No process tree available.</div>';
}
// ---- desktop alerts for new attack chains (opt-in, browser permission) ----
var notifyOn=false;
function notifyNewChains(chains){
  var now={};(chains||[]).forEach(function(c){var k=(c.name||'')+'|'+(c.stage||'');now[k]=1;
    if(notifyOn&&!seenChains[k]&&typeof Notification!=='undefined'&&Notification.permission==='granted'){
      try{new Notification('SYSWATCH: '+(c.name||'attack chain'),{body:(c.stage||'')+' · '+Math.round((c.confidence||0)*100)+'% confidence'})}catch(e){}}});
  seenChains=now;
}
$('notify').addEventListener('click',async function(){
  if(typeof Notification==='undefined'){toast('Desktop alerts are not supported by this browser');return}
  if(!notifyOn){var perm=Notification.permission==='granted'?'granted':await Notification.requestPermission();
    if(perm!=='granted'){toast('Permission denied. Alerts stay off.');return}
    notifyOn=true;
  } else {notifyOn=false}
  $('notify').textContent=notifyOn?'🔔':'🔕';$('notify').setAttribute('aria-pressed',String(notifyOn));
  $('notify').title=notifyOn?'Desktop alerts for new attack chains (on)':'Desktop alerts for new attack chains (off)';
  toast(notifyOn?'Desktop alerts on for new attack chains':'Desktop alerts off');
});
// ---- refresh interval, timeline window, tree toggle, help overlay ----
$('interval').addEventListener('change',function(){interval=Number(this.value)||5000;if(!paused)refreshLoop()});
document.querySelectorAll('[data-win]').forEach(function(b){b.addEventListener('click',function(){
  timelineMin=Number(b.getAttribute('data-win'));
  document.querySelectorAll('[data-win]').forEach(function(x){x.classList.toggle('on',x===b)});
  renderTimeline(STORE.agent);
})});
$('tree-toggle').addEventListener('click',function(){treeOn=!treeOn;
  $('proc-tree').hidden=!treeOn;$('proc-table-wrap').hidden=treeOn;
  this.classList.toggle('on',treeOn);this.setAttribute('aria-pressed',String(treeOn));
  if(treeOn)renderTree();
});
$('help-open').addEventListener('click',function(){$('help').classList.add('on')});
$('help').addEventListener('click',function(e){if(e.target.id==='help')$('help').classList.remove('on')});
document.addEventListener('keydown',function(e){
  var typing=/^(INPUT|TEXTAREA|SELECT)$/.test((document.activeElement||{}).tagName||'');
  if(e.key==='?'&&!typing&&!e.ctrlKey&&!e.metaKey){$('help').classList.toggle('on')}
  if(e.key==='Escape'){$('help').classList.remove('on')}
});

// ---- refresh ----
async function refresh(){
  try{
    var r=await Promise.all([j('/api/agent'),j('/api/network-intelligence'),j('/api/metrics'),j('/api/anomaly'),j('/api/integrity'),j('/api/license'),
      j('/api/processes'),j('/api/filesystem-behavior'),j('/api/prediction'),j('/api/policy-evidence'),j('/api/baseline'),j('/api/crypto'),j('/api/version')]);
    var a=r[0],net=r[1],m=r[2],anom=r[3],integ=r[4],lic=r[5];
    STORE.net=net;STORE.integ=integ;STORE.lic=lic;STORE.procs=(r[6]&&r[6].processes)||[];STORE.fb=r[7];STORE.pred=r[8];STORE.pe=r[9];STORE.base=r[10];STORE.crypto=r[11];
    if(r[12]&&r[12].version)STORE.version=r[12].version;
    $('n-procs').textContent=STORE.procs.length;
    renderConns(net);renderAgent(a);renderMetrics(m);renderAnomaly(anom);renderActions(a,integ,lic,net,anom);renderBadges(integ,lic);
    renderProcs();renderTree();renderFiles();renderIntel();renderSys();
    $('live').classList.toggle('off',paused);$('live').style.background=a?'':'var(--dang)';
    if(LAST&&LAST.kind!=='tactic')openDrawer(LAST.kind,LAST.id);
  }catch(e){$('live').style.background='var(--dang)'}
}
function refreshLoop(){clearTimeout(timer);if(paused)return;timer=setTimeout(async function(){await refresh();refreshLoop()},interval)}
refresh().then(refreshLoop);
if('serviceWorker' in navigator){window.addEventListener('load',function(){navigator.serviceWorker.register('/sw.js').catch(function(){})})}
