package main

// Embedded master console. Same monochrome visual language as the node UI.
const masterHTML = `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Chakravyuh Master</title>
<style>
:root{
  --bg:#08080a;--bg-2:#0e0e11;--bg-3:#141417;--surface:#202024;--surface-2:#28282d;
  --border:#26262b;--border-2:#333339;--fg:#e4e4e7;--fg-2:#a1a1a6;--fg-3:#6b6b70;--fg-4:#46464b;
  --accent:#fff;--accent-dim:#555;--green:#4ade80;--green-dim:rgba(74,222,128,.08);
  --red:#ef4444;--red-dim:rgba(239,68,68,.08);--blue:#60a5fa;--blue-dim:rgba(96,165,250,.08);
  --mono:'IBM Plex Mono',ui-monospace,Consolas,monospace;--sans:'IBM Plex Sans',system-ui,sans-serif;
  --display:'Syne','IBM Plex Sans',system-ui,sans-serif;--nav-h:48px;--r:3px;--t:140ms;
}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0;border-radius:var(--r)}
html{font-size:14px}
body{font-family:var(--sans);background:var(--bg);color:var(--fg);min-height:100vh}
::-webkit-scrollbar{width:5px;height:5px}::-webkit-scrollbar-thumb{background:var(--border-2)}
:focus-visible{outline:1px solid var(--accent);outline-offset:2px}
#topnav{position:fixed;top:0;left:0;right:0;z-index:100;height:var(--nav-h);background:var(--bg-2);border-bottom:1px solid var(--border);display:flex;align-items:center}
.nav-brand{display:flex;align-items:center;gap:10px;padding:0 18px;height:100%;border-right:1px solid var(--border);flex-shrink:0}
.brand-mark{width:28px;height:28px;background:var(--accent);color:var(--bg);display:flex;align-items:center;justify-content:center;font-family:var(--display);font-weight:800;font-size:15px;flex-shrink:0}
.brand-name{font-family:var(--display);font-size:.82rem;font-weight:800;letter-spacing:.09em;text-transform:uppercase;line-height:1.2}
.brand-sub{font-family:var(--mono);font-size:.56rem;letter-spacing:.16em;text-transform:uppercase;color:var(--fg-4);margin-top:2px}
.nav-tabs{display:flex;align-items:stretch;height:100%;flex:1;overflow-x:auto}
.nav-tabs::-webkit-scrollbar{display:none}
.nav-tab{display:flex;align-items:center;padding:0 16px;height:100%;font-family:var(--mono);font-size:.68rem;letter-spacing:.09em;text-transform:uppercase;color:var(--fg-3);background:transparent;border:none;border-right:1px solid var(--border);cursor:pointer;position:relative;white-space:nowrap}
.nav-tab:hover{color:var(--fg);background:var(--bg-3)}
.nav-tab.active{color:var(--accent);background:var(--bg-3)}
.nav-tab.active::after{content:'';position:absolute;left:0;right:0;bottom:0;height:2px;background:var(--accent)}
.nav-right{display:flex;align-items:center;gap:8px;padding:0 14px;height:100%;border-left:1px solid var(--border);flex-shrink:0}
.nav-right input{background:var(--bg-3);border:1px solid var(--border);color:var(--fg);padding:6px 8px;font-family:var(--mono);font-size:.68rem;width:150px}
@media (max-width:920px){
  .brand-sub{display:none}
  .nav-brand{padding:0 12px}
  .nav-tab{padding:0 11px;font-size:.62rem;letter-spacing:.05em}
  .nav-right input{width:110px}
}
@media (max-width:680px){
  .brand-name{display:none}
  .nav-tab{padding:0 9px;font-size:.58rem}
  .nav-right input{width:76px}
}
#app{padding:calc(var(--nav-h) + 22px) 20px 56px;max-width:1240px;margin:0 auto}
.panel{display:none!important}.panel.active{display:block!important}
.page-head{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;margin-bottom:18px}
.page-title{font-family:var(--display);font-size:1.45rem;font-weight:800;line-height:1}
.page-sub{font-family:var(--mono);font-size:.66rem;letter-spacing:.1em;text-transform:uppercase;color:var(--fg-4);margin-top:6px}
.stat-grid{display:grid;grid-template-columns:repeat(4,1fr);border:1px solid var(--border);background:var(--bg-2);margin-bottom:16px}
.stat{padding:16px 18px;border-right:1px solid var(--border)}.stat:last-child{border-right:none}
.stat b{display:block;font-family:var(--display);font-size:1.55rem;font-weight:800}
.stat span{display:block;font-family:var(--mono);font-size:.6rem;letter-spacing:.12em;text-transform:uppercase;color:var(--fg-4);margin-top:6px}
.card{background:var(--bg-2);border:1px solid var(--border);margin-bottom:16px}
.card-header{padding:12px 16px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;background:var(--bg-3)}
.card-title{font-family:var(--display);font-size:.9rem;font-weight:700}
.card-body{padding:16px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
@media(max-width:900px){.grid2,.stat-grid{grid-template-columns:1fr}.stat{border-right:none;border-bottom:1px solid var(--border)}}
.field{display:flex;flex-direction:column;gap:6px;margin-bottom:14px}
.field label,.input-label{font-family:var(--mono);font-size:.62rem;letter-spacing:.11em;text-transform:uppercase;color:var(--fg-3)}
.field input,.field textarea{width:100%;background:var(--bg-3);border:1px solid var(--border);color:var(--fg);padding:8px 10px;font-family:var(--mono);font-size:.8rem;outline:none}
.field input:focus,.field textarea:focus{border-color:var(--accent)}
textarea{width:100%;min-height:260px;background:var(--bg-3);color:var(--fg);border:1px solid var(--border);padding:10px 12px;font-family:var(--mono);font-size:.75rem;line-height:1.6;resize:vertical}
.check{display:inline-flex;align-items:center;gap:8px;font-family:var(--mono);font-size:.72rem;color:var(--fg-2);margin:4px 14px 12px 0}
.check input{width:14px;height:14px;accent-color:#fff}
.btn{display:inline-flex;align-items:center;gap:6px;padding:8px 16px;font-family:var(--mono);font-size:.68rem;letter-spacing:.09em;text-transform:uppercase;font-weight:600;cursor:pointer;border:1px solid transparent;transition:all var(--t);white-space:nowrap}
.btn:disabled{opacity:.32;cursor:default}
.btn-primary{background:var(--accent);color:var(--bg);border-color:var(--accent)}
.btn-secondary{background:var(--surface);color:var(--fg-2);border-color:var(--border)}
.btn-secondary:hover{border-color:var(--accent-dim);color:var(--fg)}
.btn-ghost{background:transparent;color:var(--fg-3);border-color:var(--border)}
.btn-ghost:hover{color:var(--fg);background:var(--surface)}
.btn-danger{background:transparent;color:var(--red);border-color:rgba(239,68,68,.3)}
.btn-danger:hover{background:var(--red-dim)}
.btn-sm{padding:5px 9px;font-size:.61rem}
.actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:14px}
.muted{font-family:var(--mono);font-size:.68rem;color:var(--fg-4)}
table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:.72rem}
th{text-align:left;font-size:.6rem;letter-spacing:.12em;text-transform:uppercase;color:var(--fg-4);padding:8px 10px;border-bottom:1px solid var(--border)}
td{padding:9px 10px;border-bottom:1px solid var(--border);color:var(--fg-2);vertical-align:middle}
tr:last-child td{border-bottom:none}
.badge{font-family:var(--mono);font-size:.6rem;letter-spacing:.08em;text-transform:uppercase;padding:2px 7px;border:1px solid var(--border);color:var(--fg-3);white-space:nowrap}
.badge.ok{color:var(--green);border-color:rgba(74,222,128,.3);background:var(--green-dim)}
.badge.bad{color:var(--red);border-color:rgba(239,68,68,.3);background:var(--red-dim)}
.chip{display:inline-block;font-family:var(--mono);font-size:.62rem;border:1px solid var(--border);padding:1px 7px;margin:1px 3px 1px 0;background:var(--bg-3)}
pre{background:var(--bg);color:var(--fg-2);border:1px solid var(--border);padding:12px 14px;overflow:auto;height:340px;font-family:var(--mono);font-size:.72rem;line-height:1.65;white-space:pre-wrap}
.toast{position:fixed;bottom:20px;right:20px;z-index:9990;background:var(--bg-2);color:var(--fg);padding:10px 16px;font-family:var(--mono);font-size:.7rem;border:1px solid var(--border-2);box-shadow:0 8px 24px rgba(0,0,0,.5);opacity:0;transform:translateY(8px);transition:.15s;pointer-events:none;max-width:340px}
.toast.show{opacity:1;transform:none}
.toast.success{border-left:3px solid var(--green)}.toast.error{border-left:3px solid var(--red);color:var(--red)}
code{font-family:var(--mono);font-size:.92em;color:var(--fg)}
</style></head><body>

<header id="topnav">
  <div class="nav-brand">
    <div class="brand-mark">च</div>
    <div><div class="brand-name">Chakravyuh</div><div class="brand-sub">Master Control</div></div>
  </div>
  <div class="nav-tabs">
    <button class="nav-tab active" data-panel="fleet">Fleet</button>
    <button class="nav-tab" data-panel="library">Plugin library</button>
    <button class="nav-tab" data-panel="binaries">Go binaries</button>
    <button class="nav-tab" data-panel="activity">Activity</button>
  </div>
  <div class="nav-right">
    <input id="mtoken" type="password" placeholder="master token" title="Only needed when the UI is opened from another machine">
    <span class="badge" id="connBadge">connecting</span>
  </div>
</header>

<main id="app">
  <section id="panel-fleet" class="panel active">
    <div class="page-head"><div><div class="page-title">Fleet</div><div class="page-sub" id="bindLabel">—</div></div><button class="btn btn-ghost btn-sm" id="refreshBtn">Refresh</button></div>
    <div class="stat-grid">
      <div class="stat"><b id="sumOnline">0</b><span>Nodes online</span></div>
      <div class="stat"><b id="sumNodes">0</b><span>Nodes known</span></div>
      <div class="stat"><b id="sumPlugins">0</b><span>Plugins in library</span></div>
      <div class="stat"><b id="sumUptime">0s</b><span>Master uptime</span></div>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title">Connected nodes</div><span class="muted">agents poll every 10s (default)</span></div>
      <div class="card-body">
        <table><thead><tr><th>Node</th><th>ID</th><th>Version</th><th>Address</th><th>Platform</th><th>Status</th><th>Applied</th><th>Hot binaries</th><th></th></tr></thead>
        <tbody id="nodesBody"><tr><td colspan="9" class="muted">no nodes connected yet</td></tr></tbody></table>
      </div>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title">Connect a node</div></div>
      <div class="card-body">
        <p class="muted" style="line-height:1.8">In the node's config add:</p>
        <pre style="height:auto">"master": {
  "enabled": true,
  "url": "http://THIS-MASTER:9090",
  "token": "the-same-16+-char-secret",
  "node_name": "edge-01",
  "plugin_pubkey": "PASTE-THE-SIGNING-PUBLIC-KEY-BELOW"
}</pre>
        <p class="muted" style="line-height:1.8;margin-top:10px">Use HTTPS whenever the master is not on loopback. Plugins saved here are pushed to every selected node on its next poll. Go binaries (next tab) additionally require that <code>plugin_pubkey</code> — copy it from the Go binaries tab into each agent's config. Without it, agents refuse master-supplied executables.</p>
      </div>
    </div>
  </section>

  <section id="panel-library" class="panel">
    <div class="page-head"><div><div class="page-title">Plugin library</div><div class="page-sub">add · delete · enable · target</div></div></div>
    <div class="grid2">
      <div class="card">
        <div class="card-header"><div class="card-title">Library</div><span class="muted" id="libCount">—</span></div>
        <div class="card-body">
          <table><thead><tr><th>File</th><th>State</th><th>Targets</th><th></th></tr></thead>
          <tbody id="plugBody"><tr><td colspan="4" class="muted">library is empty</td></tr></tbody></table>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><div class="card-title">Add / edit</div><span class="muted">validated server-side</span></div>
        <div class="card-body">
          <div class="field"><label>File name</label><input id="pfile" placeholder="my-rule.json"></div>
          <div class="field"><label>Target node IDs (comma separated, * = all)</label><input id="pnodes" value="*"></div>
          <label class="check"><input type="checkbox" id="penabled" checked> Enabled</label>
          <textarea id="pcontent" spellcheck="false" placeholder='{"name":"my-rule","type":"rules","rules":[{"field":"path","op":"contains","value":"/bad"}]}'></textarea>
          <div class="actions">
            <button class="btn btn-primary" id="saveP">Push plugin</button>
            <button class="btn btn-danger" id="delP">Delete</button>
            <button class="btn btn-ghost" id="clearP">Clear</button>
          </div>
        </div>
      </div>
    </div>
  </section>

  <section id="panel-binaries" class="panel">
    <div class="page-head"><div><div class="page-title">Go binaries</div><div class="page-sub">built &amp; signed here · delivered on demand</div></div><button class="btn btn-ghost btn-sm" id="refreshBin">Refresh</button></div>
    <div class="card">
      <div class="card-header"><div class="card-title">Signing key</div><span class="muted" id="binHost">—</span></div>
      <div class="card-body">
        <p class="muted" style="line-height:1.8">Every executable this master builds is signed with this key. Pin the public key (only) in each agent's <code>master.plugin_pubkey</code>. Agents verify the signature and SHA-256 before running anything — a spoofed master or a tampered download is rejected.</p>
        <div class="field" style="margin-top:10px"><label>Public key (pin on agents)</label><input id="binPubkey" readonly></div>
        <div class="field"><label>Fingerprint (SHA-256 of public key)</label><input id="binFingerprint" readonly></div>
        <p class="muted" id="binGoWarn" style="line-height:1.8"></p>
      </div>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title">Bundled plugins</div><span class="muted">builds start when an agent asks · status shows this host's platform</span></div>
      <div class="card-body">
        <table><thead><tr><th>Plugin</th><th>Version</th><th>Status</th><th>Built platforms</th><th>Targets</th><th></th></tr></thead>
        <tbody id="binBody"><tr><td colspan="6" class="muted">loading…</td></tr></tbody></table>
        <p class="muted" style="line-height:1.8;margin-top:10px">Removing a plugin deletes its built executables here and, on their next poll, the executable, descriptor and state on every agent. Disabling does the same but keeps the catalog entry so it can be re-enabled.</p>
      </div>
    </div>
  </section>

  <section id="panel-activity" class="panel">
    <div class="page-head"><div><div class="page-title">Activity</div><div class="page-sub">master events</div></div><button class="btn btn-ghost btn-sm" id="refreshLogs">Refresh</button></div>
    <div class="card"><div class="card-body"><pre id="mlogs"></pre></div></div>
  </section>
</main>
<div id="toast" class="toast"></div>

<script>
const $=id=>document.getElementById(id);
let TOKEN=localStorage.getItem("cv_master_token")||"";
$("mtoken").value=TOKEN;
$("mtoken").addEventListener("change",function(){TOKEN=$("mtoken").value.trim();localStorage.setItem("cv_master_token",TOKEN);refresh()});
function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]})}
function toast(msg,kind){const t=$("toast");t.textContent=msg;t.className="toast show "+(kind||"");setTimeout(function(){t.className="toast "+(kind||"")},2600)}
async function api(method,url,body){
  const opt={method:method,headers:{}};
  if(TOKEN)opt.headers["Authorization"]="Bearer "+TOKEN;
  if(body){opt.headers["Content-Type"]="application/json";opt.body=JSON.stringify(body)}
  const r=await fetch(url,opt);const t=await r.text();let j={};try{j=JSON.parse(t)}catch(e){j={error:t}}
  return {r:r,json:j}
}
function uptime(sec){sec=sec||0;const d=Math.floor(sec/86400),h=Math.floor(sec%86400/3600),m=Math.floor(sec%3600/60),s=Math.floor(sec%60);return (d?d+"d ":"")+(h?h+"h ":"")+(m?m+"m ":"")+s+"s"}
function showPanel(name){document.querySelectorAll(".panel").forEach(function(p){p.classList.toggle("active",p.id==="panel-"+name)});document.querySelectorAll(".nav-tab").forEach(function(b){b.classList.toggle("active",b.getAttribute("data-panel")===name)})}
document.querySelectorAll(".nav-tab").forEach(function(b){b.onclick=function(){showPanel(b.getAttribute("data-panel"));if(b.getAttribute("data-panel")==="activity")refreshLogs()}});

let library=[];
async function refresh(){
  const st=(await api("GET","/api/master/status")).json;
  if(st.error){$("connBadge").textContent="auth";$("connBadge").className="badge bad";return}
  $("connBadge").textContent="connected";$("connBadge").className="badge ok";
  $("sumOnline").textContent=st.nodes_online||0;$("sumNodes").textContent=st.nodes_total||0;
  $("sumPlugins").textContent=st.plugins||0;$("sumUptime").textContent=uptime(st.uptime_sec);
  $("bindLabel").textContent=(st.bind||"")+" · v"+(st.version||"dev");
  const n=(await api("GET","/api/master/nodes")).json;
  const nodes=n.nodes||[];
  $("nodesBody").innerHTML=nodes.length?nodes.map(function(x){
    const online=!!x.online;
    const inst=x.installed||{};const instNames=Object.keys(inst).sort();
    return "<tr><td>"+esc(x.name||x.id)+"</td><td>"+esc(x.id)+"</td><td>"+esc(x.version||"—")+"</td><td>"+esc(x.addr||"—")+"</td><td>"+esc(x.os||"—")+"/"+esc(x.arch||"—")+"</td><td><span class='badge "+(online?"ok":"bad")+"'>"+(online?"online":"offline")+"</span></td><td>"+((x.applied||[]).length?((x.applied||[]).map(function(a){return "<span class='chip'>"+esc(a)+"</span>"}).join("")):"<span class='muted'>none</span>")+"</td><td>"+(instNames.length?instNames.map(function(n){return "<span class='chip'>"+esc(n)+" "+esc(inst[n])+"</span>"}).join(""):"<span class='muted'>none</span>")+"</td><td><button class='btn btn-ghost btn-sm' data-cmd='"+esc(x.id)+"'>Reload</button></td></tr>";
  }).join(""):"<tr><td colspan='9' class='muted'>no nodes connected yet</td></tr>";
  await loadLibrary();
  await loadBinaries();
}
let binPlugins=[];
function binStatusCell(p){
  let label=p.status||"idle",cls="";
  if(label==="ready"){cls="ok"}
  else if(label==="building"){label="building"+(p.eta_sec?" (~"+p.eta_sec+"s)":"")}
  else if(label==="failed"){cls="bad";label="failed"+(p.retry_after_sec?" (retry in "+p.retry_after_sec+"s)":"")}
  else if(label==="removed"){cls="bad"}
  const err=p.error?'<div class="muted" title="'+esc(p.error)+'">'+esc(p.error)+"</div>":"";
  const size=p.size?"<div class='muted'>"+p.size+" bytes · g"+p.generation+"</div>":"";
  return "<span class='badge "+cls+"'>"+esc(label)+"</span>"+size+err;
}
async function loadBinaries(){
  const r=await api("GET","/api/master/binaries");
  const d=r.json;
  if(!d.enabled){$("binBody").innerHTML="<tr><td colspan='6' class='muted'>binary plugins unavailable</td></tr>";return}
  $("binPubkey").value=d.pubkey||"";
  $("binFingerprint").value=d.fingerprint||"";
  $("binHost").textContent="host "+(d.host_os||"")+"/"+(d.host_arch||"")+" · source "+String(d.source_hash||"").slice(0,12);
  $("binGoWarn").textContent=d.go_available?"":"No Go toolchain found on this master host — builds will fail until the go binary is installed here.";
  $("binGoWarn").style.color=d.go_available?"":"var(--red)";
  binPlugins=d.plugins||[];
  $("binBody").innerHTML=binPlugins.length?binPlugins.map(function(p){
    const where=(p.platforms||[]).map(function(x){return "<span class='chip'>"+esc(x)+"</span>"}).join("")||"<span class='muted'>not built</span>";
    const targets=((p.nodes||["*"]).map(function(n){return "<span class='chip'>"+esc(n)+"</span>"}).join(""));
    let acts="";
    if(p.status==="removed"){
      acts="<button class='btn btn-ghost btn-sm' data-bin='add' data-name='"+esc(p.name)+"'>Add back</button>";
    }else{
      acts="<button class='btn btn-ghost btn-sm' data-bin='build' data-name='"+esc(p.name)+"'>Build</button> <button class='btn btn-ghost btn-sm' data-bin='toggle' data-name='"+esc(p.name)+"'>"+(p.enabled?"Disable":"Enable")+"</button> <button class='btn btn-ghost btn-sm' data-bin='targets' data-name='"+esc(p.name)+"'>Targets</button> <button class='btn btn-danger btn-sm' data-bin='remove' data-name='"+esc(p.name)+"'>Remove</button>";
    }
    return "<tr><td><b>"+esc(p.name)+"</b><div class='muted'>"+esc(p.description||"")+"</div></td><td>"+esc(p.version||"—")+"</td><td>"+binStatusCell(p)+"</td><td>"+where+"</td><td>"+targets+"</td><td>"+acts+"</td></tr>";
  }).join(""):"<tr><td colspan='6' class='muted'>no bundled plugins</td></tr>";
}
$("binBody").addEventListener("click",async function(e){
  const b=e.target.closest("[data-bin]");if(!b)return;
  const name=b.getAttribute("data-name"),act=b.getAttribute("data-bin");
  if(act==="remove"&&!confirm("Remove "+name+"? Its built executables are deleted here and on every agent at next poll."))return;
  if(act==="build"){const r=await api("POST","/api/master/binaries/"+encodeURIComponent(name)+"/build");toast(r.r.ok?("Build "+(r.json.status||"started")):"Error: "+(r.json.error||""),r.r.ok?"success":"error");refresh();return}
  let body={};
  if(act==="targets"){
    const cur=binPlugins.find(function(x){return x.name===name});
    const ans=prompt("Target node IDs for "+name+" (* = all)",((cur&&cur.nodes)||["*"]).join(", "));
    if(ans===null)return;
    body={nodes:ans.split(",").map(function(x){return x.trim()}).filter(Boolean)};
  }
  const apiAct=act==="toggle"?((binPlugins.find(function(x){return x.name===name})||{}).enabled?"disable":"enable"):act;
  const r=await api("POST","/api/master/binaries/"+encodeURIComponent(name)+"/"+apiAct,body);
  toast(r.r.ok?"Updated":"Error: "+(r.json.error||""),r.r.ok?"success":"error");
  if(r.r.ok)refresh();
});
$("refreshBin").onclick=loadBinaries;
async function loadLibrary(){
  const r=await api("GET","/api/master/plugins");library=r.json.plugins||[];
  $("libCount").textContent=library.length+" plugins";
  $("plugBody").innerHTML=library.length?library.map(function(p){
    return "<tr><td>"+esc(p.file)+"</td><td><span class='badge "+(p.enabled?"ok":"")+"'>"+(p.enabled?"enabled":"disabled")+"</span></td><td>"+((p.nodes||["*"]).map(function(n){return "<span class='chip'>"+esc(n)+"</span>"}).join(""))+"</td><td><button class='btn btn-ghost btn-sm' data-edit='"+esc(p.file)+"'>Edit</button> <button class='btn btn-ghost btn-sm' data-toggle='"+esc(p.file)+"'>"+(p.enabled?"Disable":"Enable")+"</button> <button class='btn btn-danger btn-sm' data-del='"+esc(p.file)+"'>Delete</button></td></tr>";
  }).join(""):"<tr><td colspan='4' class='muted'>library is empty</td></tr>";
}
async function refreshLogs(){const r=await api("GET","/api/master/logs");$("mlogs").textContent=(r.json.lines||[]).join("\n")}

$("nodesBody").addEventListener("click",async function(e){
  const b=e.target.closest("[data-cmd]");if(!b)return;
  const r=await api("POST","/api/master/nodes/"+encodeURIComponent(b.getAttribute("data-cmd"))+"/command",{action:"reload"});
  toast(r.r.ok?"Reload queued":"Error: "+(r.json.error||""),r.r.ok?"success":"error");
});
$("plugBody").addEventListener("click",async function(e){
  const edit=e.target.closest("[data-edit]"),tog=e.target.closest("[data-toggle]"),del=e.target.closest("[data-del]");
  if(edit){const p=library.find(function(x){return x.file===edit.getAttribute("data-edit")});if(p){$("pfile").value=p.file;$("pcontent").value=p.content;$("pnodes").value=(p.nodes||["*"]).join(", ");$("penabled").checked=!!p.enabled;showPanel("library")}}
  if(tog){const p=library.find(function(x){return x.file===tog.getAttribute("data-toggle")});if(p){const r=await api("POST","/api/master/plugins/"+encodeURIComponent(p.file)+"/toggle",{enabled:!p.enabled});toast(r.r.ok?"Updated":"Error",r.r.ok?"success":"error");refresh()}}
  if(del){const f=del.getAttribute("data-del");if(confirm("Delete "+f+" from the library and every node?")){const r=await api("DELETE","/api/master/plugins/"+encodeURIComponent(f));toast(r.r.ok?"Deleted":"Error",r.r.ok?"success":"error");refresh()}}
});
$("saveP").onclick=async function(){
  const file=$("pfile").value.trim();
  if(!file){toast("Enter a file name","error");return}
  const nodes=$("pnodes").value.split(",").map(function(x){return x.trim()}).filter(Boolean);
  const r=await api("POST","/api/master/plugins",{file:file,content:$("pcontent").value,enabled:$("penabled").checked,nodes:nodes.length?nodes:["*"]});
  toast(r.r.ok?"Pushed to selected nodes":"Error: "+(r.json.error||""),r.r.ok?"success":"error");
  if(r.r.ok)refresh();
};
$("delP").onclick=async function(){
  const file=$("pfile").value.trim();if(!file){toast("Enter a file name","error");return}
  if(!confirm("Delete "+file+" from the library and every node?"))return;
  const r=await api("DELETE","/api/master/plugins/"+encodeURIComponent(file));
  toast(r.r.ok?"Deleted":"Error: "+(r.json.error||""),r.r.ok?"success":"error");
  if(r.r.ok){$("pcontent").value="";refresh()}
};
$("clearP").onclick=function(){$("pfile").value="";$("pcontent").value="";$("pnodes").value="*";$("penabled").checked=true};
$("refreshBtn").onclick=refresh;
$("refreshLogs").onclick=refreshLogs;
refresh();refreshLogs();setInterval(refresh,4000);setInterval(refreshLogs,6000);
</script>
</body></html>`
