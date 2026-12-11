package main

// The embedded admin UI. Styling follows the Sarvekshanam monochrome design
// system: near-black surfaces, white accent, square geometry, IBM Plex Mono
// labels and Syne display headings. No build step, no external assets beyond
// optional web fonts (with system fallbacks).
const indexHTML = `<!doctype html>
<html lang="en"><head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Chakravyuh — Security Proxy</title>
<style>
:root{
  --bg:#08080a;--bg-2:#0e0e11;--bg-3:#141417;--bg-4:#1a1a1e;
  --surface:#202024;--surface-2:#28282d;--border:#26262b;--border-2:#333339;
  --fg:#e4e4e7;--fg-2:#a1a1a6;--fg-3:#6b6b70;--fg-4:#46464b;
  --accent:#ffffff;--accent-dim:#555;--accent-glow:rgba(255,255,255,.05);
  --green:#4ade80;--green-dim:rgba(74,222,128,.08);
  --red:#ef4444;--red-dim:rgba(239,68,68,.08);
  --blue:#60a5fa;--blue-dim:rgba(96,165,250,.08);
  --warning:#d4a24a;--warning-dim:rgba(212,162,74,.08);
  --mono:'IBM Plex Mono',ui-monospace,SFMono-Regular,Consolas,monospace;
  --sans:'IBM Plex Sans',-apple-system,BlinkMacSystemFont,'Segoe UI',system-ui,sans-serif;
  --display:'Syne','IBM Plex Sans',system-ui,sans-serif;
  --nav-h:48px;--r:3px;--t:140ms;
}
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0;border-radius:var(--r)}
html{font-size:14px;scroll-behavior:smooth}
body{font-family:var(--sans);background:var(--bg);color:var(--fg);min-height:100vh;overflow-x:hidden}
::-webkit-scrollbar{width:5px;height:5px}
::-webkit-scrollbar-track{background:var(--bg-2)}
::-webkit-scrollbar-thumb{background:var(--border-2)}
::-webkit-scrollbar-thumb:hover{background:var(--accent-dim)}
:focus-visible{outline:1px solid var(--accent);outline-offset:2px}
a{color:var(--fg-2)}
.hidden{display:none!important}

/* ── Top navigation ─────────────────────────────────────────── */
#topnav{position:fixed;top:0;left:0;right:0;z-index:100;height:var(--nav-h);background:var(--bg-2);border-bottom:1px solid var(--border);display:flex;align-items:center}
.nav-brand{display:flex;align-items:center;gap:10px;padding:0 18px;height:100%;border-right:1px solid var(--border);flex-shrink:0}
.brand-mark{width:28px;height:28px;background:var(--accent);color:var(--bg);display:flex;align-items:center;justify-content:center;font-family:var(--display);font-size:15px;font-weight:800;flex-shrink:0}
.brand-name{font-family:var(--display);font-size:.82rem;font-weight:800;letter-spacing:.09em;text-transform:uppercase;line-height:1.2}
.brand-sub{font-family:var(--mono);font-size:.56rem;letter-spacing:.16em;text-transform:uppercase;color:var(--fg-4);margin-top:2px}
.nav-tabs{display:flex;align-items:stretch;height:100%;flex:1;overflow-x:auto}
.nav-tabs::-webkit-scrollbar{display:none}
.nav-tab{display:flex;align-items:center;gap:7px;padding:0 16px;height:100%;font-family:var(--mono);font-size:.68rem;font-weight:500;letter-spacing:.09em;text-transform:uppercase;color:var(--fg-3);background:transparent;border:none;border-right:1px solid var(--border);cursor:pointer;white-space:nowrap;position:relative;transition:color var(--t),background var(--t)}
.nav-tab:hover{color:var(--fg);background:var(--bg-3)}
.nav-tab.active{color:var(--accent);background:var(--bg-3)}
.nav-tab.active::after{content:'';position:absolute;left:0;right:0;bottom:0;height:2px;background:var(--accent)}
.nav-right{display:flex;align-items:center;gap:8px;padding:0 14px;height:100%;border-left:1px solid var(--border);flex-shrink:0}
.nav-right input{background:var(--bg-3);border:1px solid var(--border);color:var(--fg);padding:5px 7px;font-family:var(--mono);font-size:.64rem;width:120px;outline:none}
.nav-right input:focus{border-color:var(--accent)}
@media (max-width:920px){
  .brand-sub{display:none}
  .nav-brand{padding:0 12px}
  .nav-tab{padding:0 11px;font-size:.62rem;letter-spacing:.05em}
  .nav-right input{width:96px}
}
@media (max-width:680px){
  .brand-name{display:none}
  .nav-tab{padding:0 9px;font-size:.58rem;gap:0}
  .nav-right input{width:72px}
}

/* ── Layout ─────────────────────────────────────────────────── */
#app{padding:calc(var(--nav-h) + 22px) 20px 56px;max-width:1240px;margin:0 auto}
.panel{display:none!important}
.panel.active{display:block!important;animation:fade .18s ease}
@keyframes fade{from{opacity:0;transform:translateY(3px)}to{opacity:1;transform:none}}
.page-head{display:flex;align-items:flex-end;justify-content:space-between;gap:16px;margin-bottom:18px}
.page-title{font-family:var(--display);font-size:1.45rem;font-weight:800;letter-spacing:-.01em;line-height:1}
.page-sub{font-family:var(--mono);font-size:.66rem;letter-spacing:.1em;text-transform:uppercase;color:var(--fg-4);margin-top:6px}

/* ── Cards ──────────────────────────────────────────────────── */
.card{background:var(--bg-2);border:1px solid var(--border);margin-bottom:16px}
.card-header{padding:12px 16px;border-bottom:1px solid var(--border);display:flex;align-items:center;justify-content:space-between;gap:12px;background:var(--bg-3)}
.card-title{font-family:var(--display);font-size:.9rem;font-weight:700;letter-spacing:.02em}
.card-body{padding:16px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:16px}
.grid3{display:grid;grid-template-columns:repeat(3,1fr);gap:16px}
@media(max-width:900px){.grid2,.grid3{grid-template-columns:1fr}}

/* ── Stats ──────────────────────────────────────────────────── */
.stat-grid{display:grid;grid-template-columns:repeat(4,1fr);border:1px solid var(--border);background:var(--bg-2);margin-bottom:16px}
.stat{padding:16px 18px;border-right:1px solid var(--border)}
.stat:last-child{border-right:none}
.stat b{display:block;font-family:var(--display);font-size:1.55rem;font-weight:800;line-height:1.1;color:var(--fg)}
.stat span{display:block;font-family:var(--mono);font-size:.6rem;letter-spacing:.12em;text-transform:uppercase;color:var(--fg-4);margin-top:6px}
@media(max-width:760px){.stat-grid{grid-template-columns:1fr 1fr}.stat:nth-child(2){border-right:none}.stat:nth-child(-n+2){border-bottom:1px solid var(--border)}}

/* ── Definition rows ────────────────────────────────────────── */
.rows{display:grid;grid-template-columns:150px 1fr;row-gap:9px;font-family:var(--mono);font-size:.76rem}
.rows dt{color:var(--fg-4);text-transform:uppercase;letter-spacing:.07em;font-size:.64rem;padding-top:2px}
.rows dd{margin:0;color:var(--fg-2);overflow-wrap:anywhere}

/* ── Pills / chips / badges ─────────────────────────────────── */
.pill{display:inline-flex;align-items:center;gap:7px;font-family:var(--mono);font-size:.63rem;font-weight:600;letter-spacing:.08em;text-transform:uppercase;border:1px solid var(--border);padding:4px 9px;background:var(--bg-3);color:var(--fg-2);white-space:nowrap}
.pill .dot{width:6px;height:6px;background:var(--fg-4);border-radius:0}
.pill.on{border-color:rgba(74,222,128,.3);color:var(--green);background:var(--green-dim)}
.pill.on .dot{background:var(--green);box-shadow:0 0 6px var(--green)}
.pill.off{border-color:var(--border);color:var(--fg-4)}
.chip{display:inline-block;font-family:var(--mono);font-size:.66rem;border:1px solid var(--border);padding:2px 8px;margin:0 5px 5px 0;background:var(--bg-3);color:var(--fg-2)}
.badge{font-family:var(--mono);font-size:.6rem;letter-spacing:.08em;text-transform:uppercase;padding:2px 7px;border:1px solid var(--border);color:var(--fg-3)}
.badge.ok{color:var(--green);border-color:rgba(74,222,128,.3);background:var(--green-dim)}
.badge.bad{color:var(--red);border-color:rgba(239,68,68,.3);background:var(--red-dim)}

/* ── Forms ──────────────────────────────────────────────────── */
.field{display:flex;flex-direction:column;gap:6px;margin-bottom:14px}
.field label,.input-label{font-family:var(--mono);font-size:.62rem;letter-spacing:.11em;text-transform:uppercase;color:var(--fg-3)}
.field input,.field select,.field textarea,.input{width:100%;background:var(--bg-3);border:1px solid var(--border);color:var(--fg);padding:8px 10px;font-family:var(--mono);font-size:.8rem;outline:none;transition:border-color var(--t)}
.field input:focus,.field select:focus,.field textarea:focus,.input:focus{border-color:var(--accent)}
.field input::placeholder,.input::placeholder,textarea::placeholder{color:var(--fg-4);font-style:italic}
.field-hint{font-family:var(--mono);font-size:.62rem;color:var(--fg-4);line-height:1.5}
.form-grid{display:grid;grid-template-columns:1fr 1fr;gap:0 16px}
.form-grid .wide{grid-column:1/-1}
@media(max-width:720px){.form-grid{grid-template-columns:1fr}}
.check{display:inline-flex;align-items:center;gap:8px;font-family:var(--mono);font-size:.72rem;color:var(--fg-2);margin:4px 16px 12px 0;cursor:pointer}
.check input{width:14px;height:14px;accent-color:#fff;margin:0}
.sub{font-family:var(--mono);font-size:.62rem;font-weight:600;letter-spacing:.14em;text-transform:uppercase;color:var(--fg-3);margin:22px 0 12px;padding-bottom:8px;border-bottom:1px solid var(--border)}
textarea{width:100%;min-height:180px;background:var(--bg-3);color:var(--fg);border:1px solid var(--border);padding:10px 12px;font-family:var(--mono);font-size:.75rem;line-height:1.6;resize:vertical;outline:none}
textarea:focus{border-color:var(--accent)}
select{background:var(--bg-3);color:var(--fg-2);border:1px solid var(--border);padding:7px 10px;font-family:var(--mono);font-size:.75rem}
details{margin-top:16px}
summary{cursor:pointer;font-family:var(--mono);font-size:.66rem;letter-spacing:.1em;text-transform:uppercase;color:var(--fg-3);margin-bottom:10px}

/* ── Header rows ────────────────────────────────────────────── */
.hdr-row{display:grid;grid-template-columns:230px 1fr auto;gap:8px;margin-bottom:8px}
.hdr-row input{margin:0}
@media(max-width:640px){.hdr-row{grid-template-columns:1fr}}

/* ── Buttons ────────────────────────────────────────────────── */
.btn{display:inline-flex;align-items:center;gap:6px;padding:8px 16px;font-family:var(--mono);font-size:.68rem;letter-spacing:.09em;text-transform:uppercase;font-weight:600;cursor:pointer;border:1px solid transparent;transition:all var(--t);white-space:nowrap}
.btn:disabled{opacity:.32;cursor:default}
.btn-primary{background:var(--accent);color:var(--bg);border-color:var(--accent)}
.btn-primary:hover:not(:disabled){background:#fff;opacity:.86}
.btn-secondary{background:var(--surface);color:var(--fg-2);border-color:var(--border)}
.btn-secondary:hover:not(:disabled){border-color:var(--accent-dim);color:var(--fg)}
.btn-ghost{background:transparent;color:var(--fg-3);border-color:var(--border)}
.btn-ghost:hover:not(:disabled){color:var(--fg);border-color:var(--border-2);background:var(--surface)}
.btn-danger{background:transparent;color:var(--red);border-color:rgba(239,68,68,.3)}
.btn-danger:hover:not(:disabled){background:var(--red-dim)}
.btn-sm{padding:5px 10px;font-size:.61rem}
.actions{display:flex;align-items:center;gap:8px;flex-wrap:wrap;margin-top:14px}
.muted{font-family:var(--mono);font-size:.68rem;color:var(--fg-4)}
.err{color:var(--red)}
.ok{color:var(--green)}

/* ── Logs / code ────────────────────────────────────────────── */
pre{background:var(--bg);color:var(--fg-2);border:1px solid var(--border);padding:12px 14px;overflow:auto;height:320px;font-family:var(--mono);font-size:.72rem;line-height:1.65;white-space:pre-wrap;word-break:break-word}
pre.tall{height:520px}

/* ── Table ──────────────────────────────────────────────────── */
table{width:100%;border-collapse:collapse;font-family:var(--mono);font-size:.72rem}
th{text-align:left;font-size:.6rem;letter-spacing:.12em;text-transform:uppercase;color:var(--fg-4);font-weight:600;padding:8px 10px;border-bottom:1px solid var(--border)}
td{padding:9px 10px;border-bottom:1px solid var(--border);color:var(--fg-2);vertical-align:top}
tr:last-child td{border-bottom:none}

.toast{position:fixed;bottom:20px;right:20px;z-index:9990;background:var(--bg-2);color:var(--fg);padding:10px 16px;font-family:var(--mono);font-size:.7rem;border:1px solid var(--border-2);box-shadow:0 8px 24px rgba(0,0,0,.5);opacity:0;transform:translateY(8px);transition:opacity .15s,transform .15s;pointer-events:none;max-width:340px}
.toast.show{opacity:1;transform:none}
.toast.success{border-left:3px solid var(--green)}
.toast.error{border-left:3px solid var(--red);color:var(--red)}
</style></head><body>

<header id="topnav">
  <div class="nav-brand">
    <div class="brand-mark">च</div>
    <div><div class="brand-name">Chakravyuh</div><div class="brand-sub">Security Proxy</div></div>
  </div>
  <div class="nav-tabs">
    <button class="nav-tab active" data-panel="dash">Dashboard</button>
    <button class="nav-tab" data-panel="config">Config</button>
    <button class="nav-tab" data-panel="plugins">Plugins</button>
    <button class="nav-tab" data-panel="fleet">Fleet</button>
    <button class="nav-tab" data-panel="logs">Logs</button>
  </div>
  <div class="nav-right">
    <input id="uiToken" type="password" placeholder="ui token" title="Only needed when ui.token is set">
    <span class="pill" id="statePill"><span class="dot"></span><span id="stateText">…</span></span>
  </div>
</header>

<main id="app">

  <!-- DASHBOARD -->
  <section id="panel-dash" class="panel active">
    <div class="page-head">
      <div><div class="page-title">Dashboard</div><div class="page-sub">Live proxy status</div></div>
      <button class="btn btn-ghost btn-sm" id="refreshBtn">Refresh</button>
    </div>
    <div class="stat-grid">
      <div class="stat"><b id="sumState">—</b><span>Proxy state</span></div>
      <div class="stat"><b id="sumUptime">0s</b><span>Uptime</span></div>
      <div class="stat"><b id="sumPlugins">0</b><span>Plugins loaded</span></div>
      <div class="stat"><b id="sumMode">—</b><span>Mode</span></div>
    </div>
    <div class="grid2">
      <div class="card">
        <div class="card-header"><div class="card-title">Proxy</div><span class="badge" id="modeBadge">—</span></div>
        <div class="card-body">
          <dl class="rows">
            <dt>Mode</dt><dd id="stMode">—</dd>
            <dt>Process</dt><dd id="stPid">—</dd>
            <dt>Config</dt><dd id="stCfg">—</dd>
            <dt>Plugins</dt><dd id="stPlugins">—</dd>
            <dt>Hot dir</dt><dd id="stDir">—</dd>
            <dt id="stExitLabel" class="hidden">Last exit</dt><dd id="stExit" class="err hidden"></dd>
          </dl>
          <div class="actions">
            <button class="btn btn-primary" id="startBtn">Start proxy</button>
            <button class="btn btn-danger" id="stopBtn">Stop</button>
            <span class="muted" id="modeNote"></span>
          </div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><div class="card-title">Master link</div><span class="badge" id="masterBadge">off</span></div>
        <div class="card-body">
          <dl class="rows">
            <dt>Master</dt><dd id="dashMasterUrl">not configured</dd>
            <dt>Node ID</dt><dd id="dashNodeId">—</dd>
            <dt>Last sync</dt><dd id="dashLastSync">—</dd>
            <dt>Applied</dt><dd id="dashApplied">—</dd>
            <dt>Error</dt><dd id="dashMasterErr" class="err">—</dd>
          </dl>
          <div class="actions"><button class="btn btn-secondary" id="syncNowBtn">Sync now</button></div>
        </div>
      </div>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title">Recent log</div><span class="muted">last 200 lines</span></div>
      <div class="card-body"><pre id="dashLogs"></pre></div>
    </div>
  </section>

  <!-- CONFIG -->
  <section id="panel-config" class="panel">
    <div class="page-head">
      <div><div class="page-title">Configuration</div><div class="page-sub" id="cfgPath">—</div></div>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title">Server</div><span class="muted">applies on proxy restart</span></div>
      <div class="card-body">
        <div class="form-grid">
          <div class="field"><label>Public port</label><input id="fPublicPort" type="number" min="1" max="65535" placeholder="3000"></div>
          <div class="field"><label>Private port</label><input id="fPrivatePort" type="number" min="1" max="65535" placeholder="5000"></div>
          <div class="field"><label>Run app for me (supervisor)</label><input id="fTargetExe" list="exeList" placeholder="empty = manual (node, python, java…)">
            <datalist id="exeList"><option value="node"></option><option value="python"></option><option value="python3"></option><option value="dotnet"></option><option value="java"></option><option value="ruby"></option><option value="php"></option></datalist>
          </div>
          <div class="field"><label>App arguments (comma separated)</label><input id="fTargetArgs" placeholder="server.js"></div>
          <div class="field"><label>Certificate file</label><input id="fCert" placeholder="cert.pem"></div>
          <div class="field"><label>Private key file</label><input id="fKey" placeholder="key.pem"></div>
          <label class="check"><input type="checkbox" id="fUseHTTPS"> Use HTTPS</label>
          <div></div>
          <div class="field"><label>Max request size (bytes)</label><input id="fMaxBytes" type="number" min="0" placeholder="10485760"></div>
          <div class="field"><label>Max body scan (bytes, 0 = all)</label><input id="fMaxScan" type="number" min="0" placeholder="0"></div>
          <div class="field"><label>Backend header timeout (s)</label><input id="fBackendTimeout" type="number" min="0" placeholder="60"></div>
          <div class="field"><label>Max header bytes</label><input id="fMaxHeader" type="number" min="0" placeholder="1048576"></div>
          <div class="field"><label>Health retries (supervisor)</label><input id="fHealthRetries" type="number" min="0" placeholder="30"></div>
          <div class="field"><label>Health interval (seconds)</label><input id="fHealthInterval" type="number" min="0" placeholder="1"></div>
          <div class="field"><label>Plugins directory</label><input id="fPluginsDir" placeholder="plugins"></div>
          <div class="field"><label>UI address (bind)</label><input id="fUIBind" placeholder="127.0.0.1:7878"></div>
          <div class="field"><label>UI token (optional)</label><input id="fUIToken" placeholder="required off-loopback"></div>
          <label class="check"><input type="checkbox" id="fUIEnabled" checked> Web UI alongside proxy</label>
          <label class="check"><input type="checkbox" id="fAllowRemoteURLs"> Allow remote plugin URLs</label>
          <label class="check"><input type="checkbox" id="fAllowAnyCmd"> Allow arbitrary plugin commands</label>
          <div class="field wide"><label>Extra allowed plugin commands (comma separated)</label><input id="fAllowedCmds" placeholder="node, python3"></div>
        </div>
        <div class="sub">Central master (optional)</div>
        <div class="form-grid">
          <label class="check"><input type="checkbox" id="fMasterEnabled"> Connect to master</label>
          <div></div>
          <div class="field"><label>Master URL</label><input id="fMasterURL" placeholder="https://master.example.com:9090"></div>
          <div class="field"><label>Node ID</label><input id="fNodeID" placeholder="auto"></div>
          <div class="field"><label>Node name</label><input id="fNodeName" placeholder="auto"></div>
          <div class="field"><label>Master token</label><input id="fMasterToken" type="password" placeholder="shared secret, 16+ chars"></div>
          <div class="field"><label>Poll interval (seconds)</label><input id="fPoll" type="number" min="2" placeholder="10"></div>
        </div>

        <div class="sub">Security headers</div>
        <div id="hdrRows"></div>
        <div class="actions" style="margin-top:4px">
          <select id="hdrPreset">
            <option value="Content-Security-Policy">Content-Security-Policy</option>
            <option value="Strict-Transport-Security">Strict-Transport-Security</option>
            <option value="X-Content-Type-Options">X-Content-Type-Options</option>
            <option value="X-Frame-Options">X-Frame-Options</option>
            <option value="X-XSS-Protection">X-XSS-Protection</option>
            <option value="Referrer-Policy">Referrer-Policy</option>
            <option value="Permissions-Policy">Permissions-Policy</option>
          </select>
          <button class="btn btn-ghost btn-sm" id="addHdr" type="button">Add header</button>
        </div>

        <div class="sub">Defense plugins (built-in)</div>
        <div id="builtinPlugins" class="muted">loading…</div>

        <div id="cfgNote" class="err" style="margin-top:10px"></div>
        <div class="actions">
          <button class="btn btn-primary" id="saveCfg">Save config</button>
          <span class="muted">server settings apply on proxy (re)start; hot plugins apply live</span>
        </div>

        <details>
          <summary>Advanced — raw JSON</summary>
          <textarea id="cfg" spellcheck="false"></textarea>
          <div class="actions"><button class="btn btn-secondary" id="saveRaw">Save raw JSON</button></div>
        </details>
      </div>
    </div>
  </section>

  <!-- PLUGINS -->
  <section id="panel-plugins" class="panel">
    <div class="page-head">
      <div><div class="page-title">Hot plugins</div><div class="page-sub">drop-in JSON descriptors · applied live</div></div>
      <button class="btn btn-ghost btn-sm" id="reloadPlugins">Reload list</button>
    </div>
    <div class="grid2">
      <div class="card">
        <div class="card-header"><div class="card-title">Descriptors</div><span class="muted" id="plugDirLabel">—</span></div>
        <div class="card-body">
          <div id="plist" class="muted">no descriptors</div>
          <p class="field-hint" style="margin-top:12px">Click a descriptor to edit it. Invalid descriptors are skipped; the last good chain stays live.</p>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><div class="card-title">Editor</div><span class="muted">name.json</span></div>
        <div class="card-body">
          <div class="field"><label>File name</label><input id="pfile" placeholder="my-rule.json"></div>
          <textarea id="pcontent" spellcheck="false" placeholder='{"name":"my-rule","type":"rules","rules":[{"field":"path","op":"contains","value":"/bad"}]}'></textarea>
          <div class="actions">
            <button class="btn btn-primary" id="saveP">Save plugin</button>
            <button class="btn btn-danger" id="delP">Delete file</button>
          </div>
        </div>
      </div>
    </div>
  </section>

  <!-- FLEET -->
  <section id="panel-fleet" class="panel">
    <div class="page-head">
      <div><div class="page-title">Fleet</div><div class="page-sub">central master control</div></div>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title">Agent status</div><span class="badge" id="fleetBadge">off</span></div>
      <div class="card-body">
        <dl class="rows">
          <dt>Master URL</dt><dd id="fMasterUrl">not configured</dd>
          <dt>Node ID</dt><dd id="fNodeId">—</dd>
          <dt>Node name</dt><dd id="fNodeName">—</dd>
          <dt>Poll interval</dt><dd id="fPollVal">—</dd>
          <dt>Last sync</dt><dd id="fLastSync">—</dd>
          <dt>Applied plugins</dt><dd id="fApplied">—</dd>
          <dt>Last error</dt><dd id="fMasterErr" class="err">—</dd>
        </dl>
        <div class="actions">
          <button class="btn btn-primary" id="fleetSync">Sync now</button>
          <button class="btn btn-secondary" id="fleetConfig">Configure</button>
        </div>
        <p class="field-hint" style="margin-top:14px">Enable <code>master</code> in Config, point it at your master URL, and use the same token as the master server. The master can then add, delete, enable or disable plugins on this node. Plugin changes are written atomically and applied within a second. In management mode the link lives in the proxy process, so start the proxy to connect (sync is then shown here).</p>
      </div>
    </div>
  </section>

  <!-- LOGS -->
  <section id="panel-logs" class="panel">
    <div class="page-head">
      <div><div class="page-title">Logs</div><div class="page-sub">rolling buffer · 500 lines</div></div>
      <button class="btn btn-ghost btn-sm" id="refreshLogs">Refresh</button>
    </div>
    <div class="card"><div class="card-body"><pre id="logs" class="tall"></pre></div></div>
  </section>

</main>
<div id="toast" class="toast"></div>

<script>
const $ = id => document.getElementById(id);
const tokenInput = $("uiToken");
tokenInput.value = localStorage.getItem("cv_token") || "";
tokenInput.addEventListener("change", function(){
  localStorage.setItem("cv_token", tokenInput.value.trim());
  refresh();
});
const HDR_PRESETS = {
  "Content-Security-Policy": "default-src 'self'",
  "Strict-Transport-Security": "max-age=63072000; includeSubDomains; preload",
  "X-Content-Type-Options": "nosniff",
  "X-Frame-Options": "DENY",
  "X-XSS-Protection": "1; mode=block",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "geolocation=(), microphone=(), camera=()"
};
let parsedPlugins = [], unknownPlugins = [];

function esc(s){return String(s==null?"":s).replace(/[&<>"']/g,function(c){return {"&":"&amp;","<":"&lt;",">":"&gt;","\"":"&quot;","'":"&#39;"}[c]})}
function uptime(sec){sec=sec||0;const d=Math.floor(sec/86400),h=Math.floor(sec%86400/3600),m=Math.floor(sec%3600/60),s=Math.floor(sec%60);return (d?d+"d ":"")+(h?h+"h ":"")+(m?m+"m ":"")+s+"s"}
function toast(msg,kind){const t=$("toast");t.textContent=msg;t.className="toast show "+(kind||"");setTimeout(function(){t.className="toast "+(kind||"")},2600)}
async function j(method,url,body){
  const opt={method:method,headers:{}};
  const tok=localStorage.getItem("cv_token");
  if(tok)opt.headers["X-Chakravyuh-Token"]=tok;
  if(body){opt.headers["Content-Type"]="application/json";opt.body=JSON.stringify(body)}
  const r=await fetch(url,opt);const t=await r.text();try{return {r:r,json:JSON.parse(t)}}catch(e){return {r:r,json:{error:t}}}
}

/* ── navigation ─────────────────────────────────────────────── */
function showPanel(name){
  document.querySelectorAll(".panel").forEach(function(p){p.classList.toggle("active",p.id==="panel-"+name)});
  document.querySelectorAll(".nav-tab").forEach(function(b){b.classList.toggle("active",b.getAttribute("data-panel")===name)});
}
document.querySelectorAll(".nav-tab[data-panel]").forEach(function(b){
  b.onclick=function(){showPanel(b.getAttribute("data-panel"));if(b.getAttribute("data-panel")==="logs")refreshLogs()};
});
if(location.hash){const h=location.hash.slice(1);if($("panel-"+h))showPanel(h)}

/* ── status refresh ─────────────────────────────────────────── */
async function refresh(){
  const s=(await j("GET","/api/status")).json;
  const running=!!s.running;
  $("statePill").classList.toggle("on",running);
  $("statePill").classList.toggle("off",!running);
  $("stateText").textContent=running?"Running":"Stopped";
  $("sumState").textContent=running?"Running":"Stopped";
  $("sumState").style.color=running?"var(--green)":"var(--fg-3)";
  $("sumMode").textContent=s.mode==="attached"?"Attached":"Manage";
  $("modeBadge").textContent=s.mode==="attached"?"ATTACHED":"MANAGE";
  $("stMode").textContent=s.mode==="attached"?"attached (CLI)":"management";
  const pu=(s.proxy_uptime_sec!=null?s.proxy_uptime_sec:s.uptime_sec)||0;
  const tu=s.proxy_total_uptime_sec||pu;
  $("sumUptime").textContent=uptime(pu);
  $("stPid").textContent=s.pid?("PID "+s.pid):"—";
  $("stCfg").textContent=s.config_path||"—";
  $("stDir").textContent=s.plugins_dir||"—";
  $("plugDirLabel").textContent=s.plugins_dir||"—";
  const names=(s.plugins_builtin||[]).concat(s.plugins_hot||[]);
  $("sumPlugins").textContent=names.length;
  $("stPlugins").innerHTML=names.length?names.map(function(n){return '<span class="chip">'+esc(n)+"</span>"}).join(""):'<span class="muted">none</span>';
  const hasExit=!!s.last_exit;
  $("stExitLabel").classList.toggle("hidden",!hasExit);
  $("stExit").classList.toggle("hidden",!hasExit);
  if(hasExit)$("stExit").textContent=s.last_exit;
  $("modeNote").textContent=s.mode==="attached"?"managed from the terminal":"";
  $("startBtn").disabled=s.mode!=="manage"||running;
  $("stopBtn").disabled=s.mode!=="manage"||!running;
  $("syncNowBtn").disabled=!s.master_enabled||s.mode!=="attached";
  $("fleetSync").disabled=!s.master_enabled||s.mode!=="attached";
  const mo=!!s.master_enabled;
  $("masterBadge").textContent=mo?(s.master_last_error?"error":"linked"):"off";
  $("masterBadge").className="badge "+(mo?(s.master_last_error?"bad":"ok"):"");
  $("fleetBadge").textContent=mo?(s.master_last_error?"error":"linked"):"off";
  $("fleetBadge").className="badge "+(mo?(s.master_last_error?"bad":"ok"):"");
  $("dashMasterUrl").textContent=s.master_url||"not configured";
  $("fMasterUrl").textContent=s.master_url||"not configured";
  $("dashNodeId").textContent=s.master_node_id||"—";
  $("fNodeId").textContent=s.master_node_id||"—";
  $("fNodeName").textContent=s.master_node_name||"—";
  $("fPollVal").textContent=(s.master_poll_sec||"—")+"s";
  $("dashLastSync").textContent=s.master_last_sync||"—";
  $("fLastSync").textContent=s.master_last_sync||"—";
  const applied=s.master_applied||[];
  const appHTML=applied.length?applied.map(function(n){return '<span class="chip">'+esc(n)+"</span>"}).join(""):'<span class="muted">none</span>';
  $("dashApplied").innerHTML=appHTML;
  $("fApplied").innerHTML=appHTML;
  const err=s.master_last_error||"";
  $("dashMasterErr").textContent=err||"—";
  $("dashMasterErr").className=err?"err":"muted";
  $("fMasterErr").textContent=err||"—";
  $("fMasterErr").className=err?"err":"muted";
}

async function refreshLogs(){
  const l=(await j("GET","/api/logs?n=200")).json;
  const text=(l.lines||[]).join("\n");
  $("logs").textContent=text;
  $("dashLogs").textContent=text;
}

/* ── header rows ────────────────────────────────────────────── */
function addHeaderRow(k,v){
  const div=document.createElement("div");div.className="hdr-row";
  div.innerHTML='<input class="hk" placeholder="Header-Name" value="'+esc(k||"")+'"><input class="hv" placeholder="value" value="'+esc(v||"")+'"><button class="btn btn-ghost btn-sm" type="button">Remove</button>';
  div.querySelector("button").onclick=function(){div.remove()};
  $("hdrRows").appendChild(div);
}
$("addHdr").onclick=function(){const n=$("hdrPreset").value;addHeaderRow(n,HDR_PRESETS[n]||"")};

/* ── config form ────────────────────────────────────────────── */
function toggleCert(){const on=$("fUseHTTPS").checked;$("fCert").disabled=!on;$("fKey").disabled=!on}
$("fUseHTTPS").addEventListener("change",toggleCert);

function fillForm(cfg){
  const s=cfg.server||{},h=cfg.headers||{},ui=cfg.ui||{},m=cfg.master||{};
  $("fPublicPort").value=s.public_port||"";$("fPrivatePort").value=s.private_port||"";
  $("fTargetExe").value=s.target_executable||"";$("fTargetArgs").value=((s.target_args||[]).join(", "));
  $("fUseHTTPS").checked=!!s.use_https;$("fCert").value=s.cert_file||"";$("fKey").value=s.key_file||"";toggleCert();
  $("fMaxBytes").value=s.max_request_bytes||"";$("fMaxScan").value=s.max_scan_bytes||"";
  $("fBackendTimeout").value=s.backend_header_timeout_sec||"";$("fMaxHeader").value=s.max_header_bytes||"";
  $("fHealthRetries").value=s.health_check_retries||"";$("fHealthInterval").value=s.health_check_interval||"";
  $("fAllowRemoteURLs").checked=!!s.allow_remote_plugin_urls;
  $("fAllowAnyCmd").checked=!!s.allow_arbitrary_plugin_commands;
  $("fAllowedCmds").value=(s.allowed_plugin_commands||[]).join(", ");
  $("fPluginsDir").value=cfg.plugins_dir||"";
  $("fUIEnabled").checked=ui.enabled!==false;$("fUIBind").value=ui.bind||"";$("fUIToken").value=ui.token||"";
  $("fMasterEnabled").checked=!!m.enabled;$("fMasterURL").value=m.url||"";
  $("fMasterToken").value=m.token||"";$("fNodeID").value=m.node_id||"";$("fNodeName").value=m.node_name||"";
  $("fPoll").value=m.poll_interval_sec||"";
  $("hdrRows").innerHTML="";Object.keys(h).forEach(function(k){addHeaderRow(k,h[k])});
  parsedPlugins=Array.isArray(cfg.plugins)?cfg.plugins:[];
}

function buildConfig(){
  const pub=parseInt($("fPublicPort").value,10),priv=parseInt($("fPrivatePort").value,10);
  if(!(pub>=1&&pub<=65535&&priv>=1&&priv<=65535)){toast("Public and private ports must be 1–65535","error");return null}
  const server={public_port:pub,private_port:priv};
  const exe=$("fTargetExe").value.trim();if(exe)server.target_executable=exe;
  const args=$("fTargetArgs").value.split(",").map(function(x){return x.trim()}).filter(Boolean);if(args.length)server.target_args=args;
  if($("fUseHTTPS").checked){
    const cert=$("fCert").value.trim(),key=$("fKey").value.trim();
    if(!cert||!key){toast("HTTPS needs both certificate and key files","error");return null}
    server.use_https=true;server.cert_file=cert;server.key_file=key;
  }
  const num=function(id){const v=parseInt($(id).value,10);return isNaN(v)?null:v};
  const mb=num("fMaxBytes");if(mb!==null&&mb>0)server.max_request_bytes=mb;
  const ms=num("fMaxScan");if(ms!==null&&ms>0)server.max_scan_bytes=ms;
  const bt=num("fBackendTimeout");if(bt!==null&&bt>0)server.backend_header_timeout_sec=bt;
  const mh=num("fMaxHeader");if(mh!==null&&mh>0)server.max_header_bytes=mh;
  const hr=num("fHealthRetries");if(hr!==null&&hr>0)server.health_check_retries=hr;
  const hi=num("fHealthInterval");if(hi!==null&&hi>0)server.health_check_interval=hi;
  if($("fAllowRemoteURLs").checked)server.allow_remote_plugin_urls=true;
  if($("fAllowAnyCmd").checked)server.allow_arbitrary_plugin_commands=true;
  const cmds=$("fAllowedCmds").value.split(",").map(function(x){return x.trim()}).filter(Boolean);if(cmds.length)server.allowed_plugin_commands=cmds;
  const headers={};document.querySelectorAll(".hdr-row").forEach(function(row){
    const k=row.querySelector(".hk").value.trim();if(k)headers[k]=row.querySelector(".hv").value;
  });
  const plugins=[];
  document.querySelectorAll("#builtinPlugins input[type=checkbox]").forEach(function(cb){
    if(cb.checked)plugins.push({name:cb.value,enabled:true,config:{action:"block"}});
  });
  plugins.push.apply(plugins,unknownPlugins);
  const cfg={server:server,headers:headers,plugins:plugins};
  const pd=$("fPluginsDir").value.trim();if(pd)cfg.plugins_dir=pd;
  cfg.ui={enabled:$("fUIEnabled").checked};
  const bind=$("fUIBind").value.trim();if(bind)cfg.ui.bind=bind;
  const uitok=$("fUIToken").value.trim();if(uitok)cfg.ui.token=uitok;
  const m={enabled:$("fMasterEnabled").checked};
  const murl=$("fMasterURL").value.trim();if(murl)m.url=murl;
  const mtok=$("fMasterToken").value.trim();if(mtok)m.token=mtok;
  const nid=$("fNodeID").value.trim();if(nid)m.node_id=nid;
  const nname=$("fNodeName").value.trim();if(nname)m.node_name=nname;
  const poll=num("fPoll");if(poll)m.poll_interval_sec=poll;
  cfg.master=m;
  return cfg;
}

async function loadBuiltinPlugins(){
  const r=await j("GET","/api/plugins/builtin");const names=(r.json&&r.json.plugins)||[];
  const known={},selected={};names.forEach(function(n){known[n]=true});
  parsedPlugins.forEach(function(p){if(p&&p.name)selected[p.name]=true});
  unknownPlugins=parsedPlugins.filter(function(p){return p&&p.name&&!known[p.name]});
  $("builtinPlugins").innerHTML=names.length?names.map(function(n){
    return '<label class="check"><input type="checkbox" value="'+esc(n)+'"'+(selected[n]?" checked":"")+"> "+esc(n)+"</label>";
  }).join(""):'<span class="muted">none</span>';
}

async function loadCfg(){
  const c=(await j("GET","/api/config")).json;
  $("cfg").value=c.content||"";$("cfgPath").textContent=c.path||"";$("cfgNote").textContent="";
  try{fillForm(JSON.parse(c.content||"{}"))}
  catch(e){$("cfgNote").textContent="Saved config is not valid JSON — fix it in Advanced (raw JSON)."}
  await loadBuiltinPlugins();
}

$("saveCfg").onclick=async function(){
  const cfg=buildConfig();if(!cfg)return;
  const content=JSON.stringify(cfg,null,2);$("cfg").value=content;
  const r=await j("PUT","/api/config",{content:content});
  toast(r.r.ok?"Config saved":"Error: "+(r.json.error||"unknown"),r.r.ok?"success":"error");
};
$("saveRaw").onclick=async function(){
  const r=await j("PUT","/api/config",{content:$("cfg").value});
  if(r.r.ok){try{fillForm(JSON.parse($("cfg").value));$("cfgNote").textContent=""}catch(e){}}
  toast(r.r.ok?"Config saved":"Error: "+(r.json.error||"unknown"),r.r.ok?"success":"error");
};

/* ── hot plugins ────────────────────────────────────────────── */
async function loadPlugins(){
  const p=(await j("GET","/api/plugins")).json;const list=p.plugins||[];
  $("plist").innerHTML=list.length?list.map(function(x){
    return '<span class="chip" data-file="'+esc(x.file)+'" title="click to edit" style="cursor:pointer">'+esc(x.file)+(x.error?' <span class="err">'+esc(x.error)+"</span>":"")+"</span>";
  }).join(""):'<span class="muted">no descriptors</span>';
}
$("plist").addEventListener("click",function(e){
  const t=e.target.closest("[data-file]");
  if(t){
    const file=t.getAttribute("data-file");$("pfile").value=file;
    j("GET","/api/plugins").then(function(r){
      const list=(r.json&&r.json.plugins)||[];
      const hit=list.find(function(x){return x.file===file});
      if(hit)$("pcontent").value=hit.content;
    });
  }
});
$("saveP").onclick=async function(){
  const r=await j("POST","/api/plugins",{file:$("pfile").value.trim(),content:$("pcontent").value});
  toast(r.r.ok?"Plugin saved (live in ~1s)":"Error: "+(r.json.error||"unknown"),r.r.ok?"success":"error");
  if(r.r.ok)loadPlugins();
};
$("delP").onclick=async function(){
  const f=$("pfile").value.trim();if(!f){toast("Enter a file name first","error");return}
  const r=await fetch("/api/plugins/"+encodeURIComponent(f),{method:"DELETE",headers:{"X-Chakravyuh-Token":localStorage.getItem("cv_token")||""}});
  const data=await r.json().catch(function(){return {}});
  toast(r.ok?"Deleted":"Error: "+(data.error||"delete failed"),r.ok?"success":"error");
  if(r.ok){$("pcontent").value="";loadPlugins()}
};
$("reloadPlugins").onclick=function(){loadPlugins();refresh()};

/* ── proxy + master actions ────────────────────────────────── */
$("startBtn").onclick=async function(){
  const r=await j("POST","/api/proxy/start",{});
  toast(r.r.ok?"Proxy started":"Error: "+(r.json.error||""),r.r.ok?"success":"error");refresh();
};
$("stopBtn").onclick=async function(){
  const r=await j("POST","/api/proxy/stop",{});
  toast(r.r.ok?"Stopping proxy":"Error: "+(r.json.error||""),r.r.ok?"success":"error");refresh();
};
async function syncNow(){
  const r=await j("POST","/api/master/sync",{});
  toast(r.r.ok?"Synced with master":"Error: "+(r.json.error||""),r.r.ok?"success":"error");refresh();
}
$("syncNowBtn").onclick=syncNow;
$("fleetSync").onclick=syncNow;
$("fleetConfig").onclick=function(){showPanel("config")};
$("refreshBtn").onclick=refresh;
$("refreshLogs").onclick=refreshLogs;

/* ── boot ───────────────────────────────────────────────────── */
loadCfg();loadPlugins();refresh();refreshLogs();
setInterval(refresh,2500);
setInterval(refreshLogs,4000);
</script>
</body></html>`
