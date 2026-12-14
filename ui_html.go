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

/* ── Help (?) tooltips ─────────────────────────────────────── */
.help-btn{display:inline-flex;align-items:center;justify-content:center;width:16px;height:16px;flex-shrink:0;border-radius:50%;border:1px solid var(--border-2);color:var(--fg-3);font-family:var(--mono);font-size:.62rem;font-weight:700;line-height:1;cursor:help;position:relative;margin-left:6px;vertical-align:middle;background:transparent}
.help-btn:hover,.help-btn:focus-visible{color:var(--bg);background:var(--accent);border-color:var(--accent);outline:none}
.help-btn::after{content:attr(data-tip);position:absolute;left:-8px;bottom:calc(100% + 8px);width:252px;max-width:72vw;background:var(--bg-4);color:var(--fg);border:1px solid var(--border-2);padding:9px 11px;font-family:var(--sans);font-size:.72rem;font-weight:400;line-height:1.5;letter-spacing:0;text-transform:none;white-space:normal;text-align:left;opacity:0;transform:translateY(3px);pointer-events:none;transition:opacity var(--t),transform var(--t);z-index:9996;box-shadow:0 10px 28px rgba(0,0,0,.55)}
.help-btn:hover::after,.help-btn:focus-visible::after{opacity:1;transform:translateY(0)}
.stat span.help-btn{display:inline-flex;vertical-align:middle}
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
    <input id="uiToken" type="password" placeholder="ui token" title="Only needed when ui.token is set"><span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Admin UI password. Only needed if ui.token is set in Config (required when the UI binds beyond this machine). Stored only in this browser.">?</span>
    <span class="pill" id="statePill"><span class="dot"></span><span id="stateText">…</span></span>
  </div>
</header>

<main id="app">

  <!-- DASHBOARD -->
  <section id="panel-dash" class="panel active">
    <div class="page-head">
      <div><div class="page-title">Dashboard<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Live status of this proxy instance: whether it is running, how long it has been up, which protection plugins are loaded, and how the app process is run.">?</span></div><div class="page-sub">Live proxy status</div></div>
      <button class="btn btn-ghost btn-sm" id="refreshBtn">Refresh</button>
    </div>
    <div class="stat-grid">
      <div class="stat"><b id="sumState">—</b><span>Proxy state<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Whether the proxy process is running, stopped, or has crashed.">?</span></span></div>
      <div class="stat"><b id="sumUptime">0s</b><span>Uptime<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="How long the proxy process has been running since it last started.">?</span></span></div>
      <div class="stat"><b id="sumPlugins">0</b><span>Plugins loaded<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="How many protection plugins are active right now: built-in CVE plugins enabled in Config, plus hot descriptor plugins.">?</span></span></div>
      <div class="stat"><b id="sumMode">—</b><span>Mode<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="MANUAL: Chakravyuh only proxies to an app you run yourself. SUPERVISOR: Chakravyuh also starts your app and keeps it running.">?</span></span></div>
    </div>
    <div class="grid2">
      <div class="card">
        <div class="card-header"><div class="card-title">Proxy<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Core status: run mode, process ID, config file in use, loaded plugins, hot-plugin folder, and last crash reason if any. Start/Stop control the proxy process itself.">?</span></div><span class="badge" id="modeBadge">—</span></div>
        <div class="card-body">
          <dl class="rows">
            <dt>Mode<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="MANUAL = you run your app yourself, Chakravyuh only proxies. SUPERVISOR = Chakravyuh launches and watches your app.">?</span></dt><dd id="stMode">—</dd>
            <dt>Process<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Operating-system process ID (PID) of the proxy process.">?</span></dt><dd id="stPid">—</dd>
            <dt>Config<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Path of the config file this instance loaded at startup.">?</span></dt><dd id="stCfg">—</dd>
            <dt>Plugins<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Names of the protection plugins currently active on this instance.">?</span></dt><dd id="stPlugins">—</dd>
            <dt>Hot dir<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Folder watched for hot-plugin JSON descriptors (the Plugins tab). Empty means hot plugins are disabled.">?</span></dt><dd id="stDir">—</dd>
            <dt id="stExitLabel" class="hidden">Last exit<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Why the proxy process last exited. Shown only after an exit or crash.">?</span></dt><dd id="stExit" class="err hidden"></dd>
          </dl>
          <div class="actions">
            <button class="btn btn-primary" id="startBtn">Start proxy</button>
            <button class="btn btn-danger" id="stopBtn">Stop</button>
            <span class="muted" id="modeNote"></span>
          </div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><div class="card-title">Master link<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Connection to the optional central master server that can remotely manage plugins on this instance. Off is normal for a standalone proxy.">?</span></div><span class="badge" id="masterBadge">off</span></div>
        <div class="card-body">
          <dl class="rows">
            <dt>Master<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="URL of the central master server, or not configured for a standalone proxy.">?</span></dt><dd id="dashMasterUrl">not configured</dd>
            <dt>Node ID<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="This instance's ID at the master. Auto-generated and kept if left blank in Config.">?</span></dt><dd id="dashNodeId">—</dd>
            <dt>Last sync<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Last time this instance successfully synced configuration/plugins with the master.">?</span></dt><dd id="dashLastSync">—</dd>
            <dt>Applied<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Plugins the master has applied to this instance.">?</span></dt><dd id="dashApplied">—</dd>
            <dt>Error<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Last master-link error, if any. A dash means healthy.">?</span></dt><dd id="dashMasterErr" class="err">—</dd>
          </dl>
          <div class="actions"><button class="btn btn-secondary" id="syncNowBtn">Sync now</button></div>
        </div>
      </div>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title">Recent log<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="The last 200 log lines, including plugin block decisions like action=block with the rule that fired.">?</span></div><span class="muted">last 200 lines</span></div>
      <div class="card-body"><pre id="dashLogs"></pre></div>
    </div>
  </section>

  <!-- CONFIG -->
  <section id="panel-config" class="panel">
    <div class="page-head">
      <div><div class="page-title">Configuration<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="All settings for this proxy instance, saved in its config file. Most Server settings apply after you save and restart the proxy. Hot (descriptor) plugins on the Plugins tab apply immediately, no restart needed.">?</span></div><div class="page-sub" id="cfgPath">—</div></div>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title">Server<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Ports, app process, HTTPS, size limits, UI and security settings for this instance. Saved values apply when the proxy (re)starts.">?</span></div><span class="muted">applies on proxy restart</span></div>
      <div class="card-body">
        <div class="form-grid">
          <div class="field"><label>Public port<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="The port everything connects to - Chakravyuh listens here and inspects traffic. Example: 3000 means http://your-server:3000 goes through the proxy first, then to your app.">?</span></label><input id="fPublicPort" type="number" min="1" max="65535" placeholder="3000"></div>
          <div class="field"><label>Private port<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="The port your actual application listens on. Checked requests accepted on the public port are forwarded here. Only the proxy should talk to your app directly.">?</span></label><input id="fPrivatePort" type="number" min="1" max="65535" placeholder="5000"></div>
          <div class="field"><label>Run app for me (supervisor)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Optional: program Chakravyuh should launch and supervise, such as node, python or java. Leave empty if your app already runs separately (manual mode - you start it yourself).">?</span></label><input id="fTargetExe" list="exeList" placeholder="empty = manual (node, python, java…)">
            <datalist id="exeList"><option value="node"></option><option value="python"></option><option value="python3"></option><option value="dotnet"></option><option value="java"></option><option value="ruby"></option><option value="php"></option></datalist>
          </div>
          <div class="field"><label>App arguments (comma separated)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Command-line arguments for the app program above, comma-separated. Example: server.js. Ignored in manual mode.">?</span></label><input id="fTargetArgs" placeholder="server.js"></div>
          <div class="field"><label>Certificate file<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="HTTPS only: path to the TLS certificate file presented to clients on the public port.">?</span></label><input id="fCert" placeholder="cert.pem"></div>
          <div class="field"><label>Private key file<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="HTTPS only: path to the private key matching the certificate file.">?</span></label><input id="fKey" placeholder="key.pem"></div>
          <label class="check"><input type="checkbox" id="fUseHTTPS"> Use HTTPS<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Serve the public port over HTTPS using the certificate and key files above. The connection from proxy to your app keeps its own setting.">?</span></label>
          <div></div>
          <div class="field"><label>Max request size (bytes)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Largest request body (bytes) the proxy accepts and spools for inspection. Bigger requests are rejected with 413 instead of filling memory/disk. 10485760 = 10 MB. 0 disables the cap.">?</span></label><input id="fMaxBytes" type="number" min="0" placeholder="10485760"></div>
          <div class="field"><label>Max body scan (bytes, 0 = all)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="How many body bytes the protection plugins inspect for attacks. 0 = inspect the entire body, which is recommended. Raise a limit only for huge uploads where full scanning is too slow.">?</span></label><input id="fMaxScan" type="number" min="0" placeholder="0"></div>
          <div class="field"><label>Backend header timeout (s)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Seconds to wait for your app to start responding before giving up with an error.">?</span></label><input id="fBackendTimeout" type="number" min="0" placeholder="60"></div>
          <div class="field"><label>Max header bytes<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Largest total size of all request headers accepted. Protects against header-overflow abuse. 1048576 = 1 MB.">?</span></label><input id="fMaxHeader" type="number" min="0" placeholder="1048576"></div>
          <div class="field"><label>Health retries (supervisor)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Supervisor mode only: how many times to check your app responds after starting it, before giving up.">?</span></label><input id="fHealthRetries" type="number" min="0" placeholder="30"></div>
          <div class="field"><label>Health interval (seconds)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Supervisor mode only: seconds between app health checks after launch.">?</span></label><input id="fHealthInterval" type="number" min="0" placeholder="1"></div>
          <div class="field"><label>Plugins directory<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Folder of hot-plugin JSON descriptors (Plugins tab). Files there load and reload live as they change. Leave empty to disable hot plugins.">?</span></label><input id="fPluginsDir" placeholder="plugins"></div>
          <div class="field"><label>UI address (bind)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Address this admin UI listens on, e.g. 127.0.0.1:7878. Keep 127.0.0.1 unless you deliberately want admin access from other machines.">?</span></label><input id="fUIBind" placeholder="127.0.0.1:7878"></div>
          <div class="field"><label>UI token (optional)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Optional password for this admin UI. Required automatically if the UI binds beyond this machine. Paste the same token in the box at the top-right of this page.">?</span></label><input id="fUIToken" placeholder="required off-loopback"></div>
          <label class="check"><input type="checkbox" id="fUIEnabled" checked> Web UI alongside proxy<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Run this admin UI in the same process as the proxy (the page you are using). Turn off for a proxy-only deployment with no admin page.">?</span></label>
          <label class="check"><input type="checkbox" id="fAllowRemoteURLs"> Allow remote plugin URLs<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Security setting, off by default: allow descriptor plugins to fetch more plugin code from http/https URLs. That is remote code execution by design - leave off unless you fully control the source.">?</span></label>
          <label class="check"><input type="checkbox" id="fAllowAnyCmd"> Allow arbitrary plugin commands<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Security setting, off by default: allow external plugin programs that are not on the trusted list. Plugin programs run on this machine - only enable for programs you trust.">?</span></label>
          <div class="field wide"><label>Extra allowed plugin commands (comma separated)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Names of external plugin programs (e.g. node, python3) trusted to run as plugins, beyond the built-in safe list. Only add programs you trust - plugin programs execute on this machine.">?</span></label><input id="fAllowedCmds" placeholder="node, python3"></div>
        </div>
        <div class="sub">Central master (optional)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Settings for the optional central master connection (fleet management). Skip this whole section for a single standalone proxy.">?</span></div>
        <div class="form-grid">
          <label class="check"><input type="checkbox" id="fMasterEnabled"> Connect to master<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Enable the link to a central master server that remotely manages plugins here. Leave off for a standalone proxy.">?</span></label>
          <div></div>
          <div class="field"><label>Master URL<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Address of your central master server including port, e.g. https://master.example.com:9090.">?</span></label><input id="fMasterURL" placeholder="https://master.example.com:9090"></div>
          <div class="field"><label>Node ID<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="This instance's identity at the master. Leave empty to auto-generate one and reuse it.">?</span></label><input id="fNodeID" placeholder="auto"></div>
          <div class="field"><label>Node name<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Friendly label for this instance in the master UI. Leave empty to auto-generate.">?</span></label><input id="fNodeName" placeholder="auto"></div>
          <div class="field"><label>Master token<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Shared secret between this instance and the master (16+ characters). Must match the master's token exactly.">?</span></label><input id="fMasterToken" type="password" placeholder="shared secret, 16+ chars"></div>
          <div class="field"><label>Poll interval (seconds)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="How often, in seconds, this instance asks the master for new configuration/plugins. Lower = faster updates, more traffic.">?</span></label><input id="fPoll" type="number" min="2" placeholder="10"></div>
          <div class="field wide"><label>Plugin signing public key (<code>plugin_pubkey</code>)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Ed25519 public key of the master, shown in the master's Go binaries tab. This instance only accepts master-built plugin executables signed by this key, and only runs them if the downloaded SHA-256 matches the signed manifest. Leave empty to refuse all master binaries (descriptor plugins still work). Never paste a private key here.">?</span></label><input id="fPluginPubkey" placeholder="base64 Ed25519 public key from the master console"></div>
        </div>

        <div class="sub">Security headers<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="HTTP response headers Chakravyuh adds to every response from your app - browser protections against clickjacking, content sniffing, and similar tricks. Pick a preset, adjust its value, or Remove rows you do not want.">?</span></div>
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
          <span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Adds a new header row (name = value) using the preset chosen on the left. The header is then added to responses your app sends.">?</span><button class="btn btn-ghost btn-sm" id="addHdr" type="button">Add header</button>
        </div>

        <div class="sub">Defense plugins (built-in)<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Built-in CVE protection plugins compiled into Chakravyuh. Tick each one this instance should enforce; they inspect every request before it reaches your app. Changes apply on proxy restart. Hover a plugin name for what it blocks.">?</span></div>
        <div id="builtinPlugins" class="muted">loading…</div>

        <div id="cfgNote" class="err" style="margin-top:10px"></div>
        <div class="actions">
          <button class="btn btn-primary" id="saveCfg">Save config</button><span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Writes the form values to the config file. Server settings take effect on proxy (re)start; hot descriptor plugins apply live immediately.">?</span>
          <span class="muted">server settings apply on proxy (re)start; hot plugins apply live</span>
        </div>

        <details>
          <summary>Advanced — raw JSON<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="The full configuration as JSON, for experts. Saving here overwrites the form fields above. Prefer the form unless you need a setting it does not expose.">?</span></summary>
          <textarea id="cfg" spellcheck="false"></textarea>
          <div class="actions"><button class="btn btn-secondary" id="saveRaw">Save raw JSON</button></div>
        </details>
      </div>
    </div>
  </section>

  <!-- PLUGINS -->
  <section id="panel-plugins" class="panel">
    <div class="page-head">
      <div><div class="page-title">Hot plugins<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Extra protection rules loaded live from JSON descriptor files in the plugins directory. Edits here apply within about a second - no proxy restart. The built-in CVE plugins are managed under Config instead (Defense plugins).">?</span></div><div class="page-sub">drop-in JSON descriptors · applied live</div></div>
      <button class="btn btn-ghost btn-sm" id="reloadPlugins">Reload list</button>
    </div>
    <div class="grid2">
      <div class="card">
        <div class="card-header"><div class="card-title">Descriptors<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="JSON files in the plugins directory, one protection rule set per file. Click a file to edit it. A file with errors is skipped and the previous working rules stay live.">?</span></div><span class="muted" id="plugDirLabel">—</span></div>
        <div class="card-body">
          <div id="plist" class="muted">no descriptors</div>
          <p class="field-hint" style="margin-top:12px">Click a descriptor to edit it. Invalid descriptors are skipped; the last good chain stays live.</p>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><div class="card-title">Editor<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Create or edit a descriptor file, then Save plugin to apply it live (about a second). Delete file removes it from the plugins directory.">?</span></div><span class="muted">name.json</span></div>
        <div class="card-body">
          <div class="field"><label>File name<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Descriptor file name ending in .json, saved inside the plugins directory. Example: my-rule.json.">?</span></label><input id="pfile" placeholder="my-rule.json"></div>
          <span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Descriptor JSON: a name, a type (rules or external), and the match rules. See examples/ inside the plugins folder and the README Plugins section for the full format. Invalid JSON is refused with an error.">?</span><textarea id="pcontent" spellcheck="false" placeholder='{"name":"my-rule","type":"rules","rules":[{"field":"path","op":"contains","value":"/bad"}]}'></textarea>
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
      <div><div class="page-title">Fleet<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Optional fleet management: connect this instance (agent) to a central master server that can push plugin updates to many proxies at once. Ignore this tab for a single standalone proxy.">?</span></div><div class="page-sub">central master control</div></div>
    </div>
    <div class="card">
      <div class="card-header"><div class="card-title">Agent status<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="This instance's connection state to the central master: URL, node identity, last successful sync, plugins the master applied, and the last error if any.">?</span></div><span class="badge" id="fleetBadge">off</span></div>
      <div class="card-body">
        <dl class="rows">
          <dt>Master URL<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="URL of the central master server, or not configured.">?</span></dt><dd id="fMasterUrl">not configured</dd>
          <dt>Node ID<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="This instance's ID at the master. Auto-generated and kept if left blank in Config.">?</span></dt><dd id="fNodeId">—</dd>
          <dt>Node name<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Friendly label for this instance shown in the master UI. Auto-generated if left blank.">?</span></dt><dd id="fNodeName">—</dd>
          <dt>Poll interval<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="How often, in seconds, this instance asks the master for updates.">?</span></dt><dd id="fPollVal">—</dd>
          <dt>Last sync<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Last time this instance successfully synced configuration/plugins with the master.">?</span></dt><dd id="fLastSync">—</dd>
          <dt>Applied plugins<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Plugins the master has pushed and applied to this instance.">?</span></dt><dd id="fApplied">—</dd>
          <dt>Signing key pinned<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="master.plugin_pubkey is set: this instance verifies master-signed plugin executables against the pinned Ed25519 key before installing or running anything. Without a key it refuses all master binaries.">?</span></dt><dd id="fPubkey">—</dd>
          <dt>Hot binaries installed<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Standalone Go plugin executables the master built, this instance verified and installed under plugins_dir/bin. Removing a plugin at the master deletes its executable and descriptor here on the next poll.">?</span></dt><dd id="fInstalled">—</dd>
          <dt>Build / install states<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Latest state per master binary plugin: building (with ETA), installed, rejected (bad signature or hash), rollback-blocked, or failed to build.">?</span></dt><dd id="fBuilds">—</dd>
          <dt>Last error<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="Most recent master-link error, if any. A dash means healthy.">?</span></dt><dd id="fMasterErr" class="err">—</dd>
        </dl>
        <div class="actions">
          <button class="btn btn-primary" id="fleetSync">Sync now</button>
          <button class="btn btn-secondary" id="fleetConfig">Configure</button>
        </div>
        <p class="field-hint" style="margin-top:14px">Enable <code>master</code> in Config, point it at your master URL, and use the same token as the master server. The master can then add, delete, enable or disable plugins on this node. Plugin changes are written atomically and applied within a second. In management mode the link lives in the proxy process, so start the proxy to connect (sync is then shown here). For master-built Go binaries, also set <code>master.plugin_pubkey</code> (Config tab) to the public key shown in the master's Go binaries tab; this node reports its OS/arch, the master cross-compiles, signs and delivers the executables, and this node verifies signature and hash before running them.</p>
      </div>
    </div>
  </section>

  <!-- LOGS -->
  <section id="panel-logs" class="panel">
    <div class="page-head">
      <div><div class="page-title">Logs<span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="The proxy's own log output - starts, plugin block decisions, and errors - newest at the bottom. For a quick glance, the Dashboard has a Recent log card.">?</span></div><div class="page-sub">rolling buffer · 500 lines</div></div>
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
  $("fPubkey").textContent=s.master_plugin_key_pinned?"yes":"no — binaries refused";
  const inst=s.master_installed||{};
  const instHTML=Object.keys(inst).sort().map(function(n){return '<span class="chip">'+esc(n)+" "+esc(inst[n])+"</span>"}).join("");
  $("fInstalled").innerHTML=instHTML||'<span class="muted">none</span>';
  const builds=s.master_builds||{},berrs=s.master_build_errors||{};
  const bKeys=Object.keys(builds).sort();
  $("fBuilds").innerHTML=bKeys.length?bKeys.map(function(n){return '<span class="chip">'+esc(n)+": "+esc(builds[n])+(berrs[n]?' <span class="err">'+esc(berrs[n])+"</span>":"")+"</span>"}).join(""):'<span class="muted">none</span>';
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
  $("fPluginPubkey").value=m.plugin_pubkey||"";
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
  const pk=$("fPluginPubkey").value.trim();if(pk)m.plugin_pubkey=pk;
  cfg.master=m;
  return cfg;
}

const PLUGIN_HELP={
"cve-2026-114938":"Java4Shell: blocks the Base64 memory-corruption trigger (long run of A characters plus padding) in any header, query, path or body - including gzipped bodies - before it reaches a vulnerable Java app.",
"cve-2026-125812":"WP Rocket RCE: blocks rocket_beacon requests to admin-ajax.php carrying exploit URLs - a .php destination, a foreign-host fonts.googleapis.com trick, or a .. traversal. Legitimate Google Fonts beacons pass.",
"cve-2026-129448":"Apache Roller XML-RPC deserialization RCE: blocks ex:serializable extension payloads to /roller-services/xmlrpc, including prefix/character-reference evasions and ;jsessionid path forms.",
"cve-2026-132165":"Drupal Fail2Install: blocks unauthenticated access to the Drupal core installer in every form Apache executes it (exact path, PATH_INFO, trailing dot, path parameters).",
"cve-2026-136716":"Drupal installer follow-up CVE: same installer block as cve-2026-132165, registered under its own name.",
"cve-2026-142748":"NemesIIS (ASP.NET): blocks the runtime-compilation exploit pattern and its encodings (double-encoding, %uXXXX, fullwidth look-alikes) in the request path and query.",
"cve-2026-145705":"IIS2Bleed: blocks 8.3 short-name probes (WEB~1.CON and disguised forms) and multipart/inverted Range requests that trigger the http.sys over-read."
};
async function loadBuiltinPlugins(){
  const r=await j("GET","/api/plugins/builtin");const names=(r.json&&r.json.plugins)||[];
  const known={},selected={};names.forEach(function(n){known[n]=true});
  parsedPlugins.forEach(function(p){if(p&&p.name)selected[p.name]=true});
  unknownPlugins=parsedPlugins.filter(function(p){return p&&p.name&&!known[p.name]});
  $("builtinPlugins").innerHTML=names.length?names.map(function(n){
    return '<label class="check"><input type="checkbox" value="'+esc(n)+'"'+(selected[n]?" checked":"")+"> "+esc(n)+' <span class="help-btn" tabindex="0" role="img" aria-label="Help" data-tip="'+esc(PLUGIN_HELP[n]||"Built-in protection plugin. When enabled it inspects every request before it reaches your app and blocks known attack shapes for its CVE.")+'">?</span></label>';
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
