# Chakravyuh 🛡️

**A tiny, hardened reverse proxy that puts a security layer in front of any web app — without touching your app's code.**

Chakravyuh ("chakra-vyuh", a defensive formation) sits in front of your application, injects security headers, terminates TLS, hides your app on a private port, and blocks known attacks before they reach it. It also gives you a web dashboard and a live plugin system, so you can add protections without restarting anything.

- One static binary. No runtime, no installer, no dependencies.
- **Zero-dependency plugins**: declarative rules need nothing; external plugins are just JSON over HTTP, so Python, Node, Go, Rust, PHP or a shell script all work.
- **Central master server**: add, delete, enable, disable and push plugins to every proxy node from one place.
- **Built for availability**: short plugin timeouts, a circuit breaker, no request throttling, and no proxy-imposed cutoffs for long downloads or streaming.

---

## Contents

- [Why use it](#why-use-it)
- [Quick start](#quick-start)
- [How it works](#how-it-works)
- [Protocols & streaming](#protocols--streaming)
- [Configuration](#configuration)
- [Web UI](#web-ui)
- [Plugins](#plugins)
- [Master server](#master-server)
  - [Fleet concepts: master, agents, and how sync works](#fleet-concepts-master-agents-and-how-sync-works)
  - [Deployment setups](#deployment-setups)
- [Security model](#security-model)
- [Built-in CVE defenses](#built-in-cve-defenses)
- [Troubleshooting](#troubleshooting)
- [Support the project](#support-the-project)
- [License](#license)

---

## Why use it

Most apps need the same five things and implement them badly, late, or not at all:

1. Security headers (CSP, HSTS, frame options…)
2. TLS with modern settings
3. A private origin port that is not exposed to the internet
4. Request size limits and basic attack filtering
5. A quick way to add a virtual patch for a CVE while the real patch waits

Chakravyuh does all five in one binary you can drop next to any app.

```
Internet ──▶ Chakravyuh :443 (public, hardened) ──▶ 127.0.0.1:5000 (your app, private)
```

Your app keeps running exactly as it does today. You change one port, run Chakravyuh, and the public surface becomes smaller and stricter.

---

## Quick start

### 1. Get the binary

**Build from source** (Go 1.21+):

```bash
git clone https://github.com/A-Y-U-S-H-Y-A/chakravyuh.git
cd chakravyuh
go build -o Chakravyuh .
```

Windows adds `.exe`; prebuilt binaries are attached to releases and CI artifacts. Run the test suite with `go test ./...`.

### 2. Start the dashboard

```bash
./Chakravyuh
```

Open <http://127.0.0.1:7878>. The dashboard writes `chakravyuh.json` when you save.

### 3. Point it at your app

In the **Config** tab, set:

- **Public port**: `3000` (or `80`/`443`)
- **Private port**: the port your app already listens on, e.g. `5000`
- Leave **Run app for me** empty if the app is already running.

Save, then click **Start proxy**. Requests to `http://localhost:3000` now go through Chakravyuh to your app on port 5000.

Want it to launch the app too? Set **Run app for me** to `node`, `python`, `dotnet`, `java`, `ruby` or `php`, and add the script arguments. Chakravyuh starts the app, waits for it to answer, then proxies to it.

### CLI-only

```bash
./Chakravyuh config.json            # proxy + UI
./Chakravyuh config.json --no-ui    # proxy only
```

---

## How it works

```
                 ┌──────────────────────────────────────────────┐
Request ────────▶│  TLS / header hardening / size limit          │
                 │        │                                     │
                 │        ▼                                     │
                 │  plugin chain (hot + built-in)               │
                 │  rules → external → CVE patches              │
                 │        │ block? 403 : pass                   │
                 │        ▼                                     │
                 │  reverse proxy ──▶ 127.0.0.1:private_port     │
                 └──────────────────────────────────────────────┘
```

- **Director**: rewrites the request to the private origin and forwards `Host`/`X-Forwarded-*`.
- **Response filter**: injects your headers and removes `Server` / `X-Powered-By`.
- **Body limit**: `max_request_bytes` (default 10 MB).
- **Plugins**: inspect the request and either pass it or return `403`. Nothing is throttled; blocked requests are rejected immediately.
- **Streaming**: responses are never buffered to completion. SSE, chunked, large downloads, trailers and WebSocket upgrades pass straight through (see [Protocols & streaming](#protocols--streaming)).

---

## Protocols & streaming

Chakravyuh forwards the HTTP surface a normal web app uses. It does not buffer a response to completion and does not impose a total read or write timeout.

| Traffic | Supported | Notes |
|---|---|---|
| HTTP/1.1 request/response | ✅ | keep-alive, chunked transfer encoding, `Expect: 100-continue` |
| HTTP/2 from clients (over TLS) | ✅ | negotiated by ALPN when `use_https` is on; HTTP/1.1 to the loopback origin |
| RPC over HTTP (JSON-RPC, XML-RPC, plain POST) | ✅ | ordinary request/response |
| gRPC-Web | ✅ | it is HTTP/1.1 with framed payloads |
| Server-Sent Events (SSE) | ✅ | `text/event-stream` is flushed after every write |
| Chunked / unknown-length streaming | ✅ | flushed after every write, no write deadline |
| Large uploads and downloads | ✅ | no total read/write timeout |
| WebSocket | ✅ | HTTP/1.1 `Upgrade` is tunnelled bidirectionally |
| Generic `Upgrade:` protocols | ✅ | any `101 Switching Protocols` is tunnelled |
| Response trailers | ✅ | forwarded after a chunked body |
| Native gRPC (h2c) | ❌ | needs HTTP/2 to the loopback origin; front gRPC services with a gRPC-aware proxy |
| WebSocket over HTTP/2 (RFC 8441) | ❌ | browsers use HTTP/1.1 for WebSocket, so this is rarely needed |
| `CONNECT` tunnelling | ❌ | this is a reverse proxy, not a forward proxy |
| `103 Early Hints` | ❌ | informational responses are dropped |

Long-lived connections stay open as long as either side keeps them alive. Two settings matter:

- `backend_header_timeout_sec` only bounds the wait for the **first** response byte. Set it to `0` for endpoints that legitimately delay headers (long-poll).
- Body-inspecting plugins read the request body to scan it. If an upload must stream without being buffered, keep body rules off that endpoint or cap `max_scan_bytes`.

[`proxy_comm_test.go`](proxy_comm_test.go) exercises WebSocket upgrades (through the plugin chain), SSE, chunked streaming, trailers and HTTP/2 against real servers.

---

## Configuration

`chakravyuh.json` (see [`sample.json`](sample.json)):

```json
{
  "server": {
    "public_port": 3000,
    "private_port": 5000,
    "target_executable": "",
    "target_args": [],
    "use_https": false,
    "cert_file": "",
    "key_file": "",
    "max_request_bytes": 10485760,
    "health_check_retries": 30,
    "health_check_interval": 1,
    "backend_header_timeout_sec": 60,
    "max_header_bytes": 1048576,
    "max_scan_bytes": 0,
    "allow_remote_plugin_urls": false,
    "allow_arbitrary_plugin_commands": false,
    "allowed_plugin_commands": []
  },
  "headers": {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin"
  },
  "plugins_dir": "plugins",
  "plugins": [
    { "name": "cve-2026-142748", "enabled": true, "config": { "action": "block" } }
  ],
  "ui": { "enabled": true, "bind": "127.0.0.1:7878" },
  "master": { "enabled": false }
}
```

### `server`

| Field | Default | What it does |
|---|---|---|
| `public_port` | required | Port clients connect to. |
| `private_port` | required | Port your app listens on (localhost). |
| `target_executable` | `""` | Empty = manual mode. Otherwise Chakravyuh launches the app (allowlist: node, python, python3, dotnet, java, ruby, php). |
| `target_args` | `[]` | Arguments for the launched app. |
| `use_https` / `cert_file` / `key_file` | `false` | Serve TLS directly. TLS 1.2+ with AEAD ciphers; HTTP/2 is negotiated automatically for clients. |
| `max_request_bytes` | 10 MB | Request body cap. `0` selects the default. Plugins that read bodies never spool more than this. |
| `health_check_retries` / `health_check_interval` | 30 / 1s | Wait for a supervised app to come up. |
| `backend_header_timeout_sec` | 60 | Give up if the backend sends no **response headers** for this long. Streams that already started are never cut off. Use `0` for long-poll endpoints that delay headers. |
| `max_header_bytes` | 1 MiB | Header size cap (slowloris/oversized-header protection). |
| `max_scan_bytes` | `0` | How much of a request body plugins inspect. `0` = the whole body. Forwarding is never truncated; set a cap to avoid buffering very large uploads. |
| `allow_remote_plugin_urls` | `false` | Permit external plugins on non-loopback hosts. Off by default so a descriptor cannot exfiltrate traffic. |
| `allow_arbitrary_plugin_commands` | `false` | Permit any executable as an external plugin. Off by default; keep it off if anyone else can edit descriptors. |
| `allowed_plugin_commands` | `[]` | Extra executable names to allow for external plugins. |

### `headers`

Header name → value. Values are validated to reject CRLF injection. These overwrite whatever the backend sends.

### `ui`

| Field | Default | Notes |
|---|---|---|
| `enabled` | `true` | Set `false` for CLI-only. |
| `bind` | `127.0.0.1:7878` | Loopback by default. Binding elsewhere prints a warning. |
| `token` | `""` | When set, mutating UI requests need `Authorization: Bearer <token>` or `X-Chakravyuh-Token`. Needed for any off-loopback bind. |

### `master`

| Field | Default | Notes |
|---|---|---|
| `enabled` | `false` | Connect this proxy to a central master. |
| `url` | `""` | Master base URL. `https://` is required off-loopback. |
| `token` | `""` | Shared secret, 16+ characters. Same value as the master. |
| `node_id` | auto | Stable node identity. |
| `node_name` | auto | Friendly name in the master UI. |
| `poll_interval_sec` | `10` | How often the node fetches plugin changes (minimum 2). |
| `plugin_pubkey` | `""` | Ed25519 **public** key pinning the master that signs Go plugin binaries (base64 or hex). Shown in the master console's Go binaries tab. Without it the node refuses every master-supplied executable; descriptor plugins still work. |

---

## Web UI

The dashboard follows a monochrome, terminal-inspired design and works offline:

- **Dashboard** — state, uptime, PID, loaded plugins, last exit, master link, rolling log.
- **Config** — server, TLS, plugin hardening, headers, built-in defenses, master connection, raw JSON.
- **Plugins** — list, create, edit and delete hot plugin descriptors. Changes apply in about a second.
- **Fleet** — master connection status, last sync, applied plugins, hot-binary build/install states, manual sync.
- **Logs** — the last 500 log lines.

If you set `ui.token`, enter it in the small **ui token** box in the top bar. It is stored only in that browser's local storage.

Start/stop controls are available in management mode (the UI runs the proxy as a child process). In attached mode the proxy belongs to the terminal process, so stop it with Ctrl+C.

---

## Plugins

There are two kinds:

### 1. Built-in (compiled) plugins

Shipped with the binary and enabled in `plugins`. These remain as a standalone fallback; the recommended, managed path is the master-distributed Go binaries below, which run the same detection code:

```json
"plugins": [
  { "name": "cve-2026-142748", "enabled": true, "config": { "action": "block" } }
]
```

Unknown plugin names fail startup. A typo must never silently leave you unprotected.

### 2. Hot plugins (drop-in, no restart)

Set `"plugins_dir": "plugins"` and drop `*.json` descriptor files in it. A watcher applies changes atomically within a second. Invalid files are skipped and logged; the last good chain keeps serving.

#### Declarative `rules` — no runtime, no dependencies

```json
{
  "name": "block-installer",
  "type": "rules",
  "action": "block",
  "priority": 10,
  "rules": [
    { "field": "path", "op": "contains", "value": "/core/install.php" },
    { "field": "header:Authorization", "op": "regex", "value": "a{64,}=" },
    { "field": "body", "op": "contains", "value": "ex:serializable" }
  ]
}
```

- **Fields**: `path`, `query`, `header:<name>`, `cookie`, `body`
- **Ops**: `contains`, `equals` (not for `body`), `regex`
- Matching is case-insensitive unless `"case_sensitive": true`.
- Bodies are streamed in overlapping chunks, so a marker split across a 32 KiB boundary is still found.
- `"action": "log"` detects without blocking (useful for a trial run).
- `"fail_mode": "open"` (default) allows the request if scanning itself fails; `"closed"` blocks.

A full rules example is in [`plugins/examples/example_rules.json`](plugins/examples/example_rules.json).

#### External `external` — any language, standard library only

Chakravyuh starts your program (no shell), sends a JSON description of the request, and applies the verdict.

```json
{
  "name": "my-filter",
  "type": "external",
  "command": "python",
  "args": ["plugins/examples/python_plugin.py"],
  "port": 18099,
  "env": { "PORT": "18099" },
  "timeout_ms": 500,
  "max_concurrent": 32,
  "fail_mode": "open"
}
```

Request:

```json
{
  "method": "POST",
  "path": "/login",
  "request_uri": "/login?next=/",
  "raw_query": "next=/",
  "headers": { "User-Agent": ["..."] },
  "remote_addr": "203.0.113.9:54321",
  "body_file": "/tmp/chakravyuh-body-123",
  "body_size": 42
}
```

Response:

```json
{ "action": "allow" }
```

or

```json
{ "action": "block", "reason": "credential stuffing pattern" }
```

- `body_file` is a temporary file you can read during the call (empty when there is no body).
- `"fail_mode": "open"` (default) allows traffic when the plugin errors, times out or is saturated. `"closed"` blocks instead — choose it only for plugins central to security.
- `"max_concurrent"` caps in-flight calls. Beyond the cap the plugin's `fail_mode` decides (allowed by default); requests are never queued behind the plugin.
- A circuit breaker opens after 3 consecutive failures for 30 seconds; during that window `fail_mode` again decides.
- Commands are allowlisted by default (`node`, `python`, `python3`, `dotnet`, `java`, `ruby`, `php`, `perl`, `deno`, `bun`). Add names in `allowed_plugin_commands`, or set `allow_arbitrary_plugin_commands` only if you fully trust everyone who can edit descriptors.
- Plugin processes get a minimal environment (no inherited secrets).

Ready-to-run examples:

- [`plugins/examples/python_plugin.py`](plugins/examples/python_plugin.py) — Python 3, standard library only
- [`plugins/examples/node_plugin.js`](plugins/examples/node_plugin.js) — Node.js, built-in `http` only
- [`plugins/examples/external.json`](plugins/examples/external.json) — descriptor for either

#### Master-built Go binaries (signed hot plugins)

The six CVE defenses ship as standalone Go programs under `plugin-src/cmd/`. The master cross-compiles them on demand for each agent's `GOOS/GOARCH` (agents need **no** Go toolchain), signs the manifest, and delivers the executable over the authenticated master link. See [Go plugin binaries](#go-plugin-binaries-built-on-demand) under Master server. Agents pin the master's Ed25519 public key in `master.plugin_pubkey` and verify signature + SHA-256 before running anything.

### Writing a compiled plugin

Drop `plugin_<name>.go` in the repo root:

```go
package main

func init() { RegisterPlugin("my-plugin", newMyPlugin) }

type myPlugin struct{}

func newMyPlugin(cfg json.RawMessage) (Plugin, error) { return &myPlugin{}, nil }
func (p *myPlugin) Name() string                     { return "my-plugin" }
func (p *myPlugin) Wrap(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/blocked" {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
```

Rebuild and add it to `plugins`. Compiled plugins are trusted code.

---

## Master server

One master controls many Chakravyuh nodes.

### Fleet concepts: master, agents, and how sync works

The code and UI call the fleet members **agents** (the master console also says "nodes" — they are the same thing; you may also hear them called slaves). An agent is a completely normal Chakravyuh proxy that additionally polls a master. Nothing about the proxy itself changes: same config file, same ports, same plugin chain. The master is an optional control plane bolted on top.

```
                        ┌─────────────────────────────────────────────┐
                        │  MASTER                                     │
                        │  • descriptor library (master-plugins/)     │
   operator ──console──▶│  • Go toolchain + artifact store + signing  │
                        │    key (builds CVE binaries on demand)      │
                        └───────────────▲───────────────▲─────────────┘
                     sync (pull)        │               │  sync (pull)
                   descriptors +        │               │  descriptors +
                   signed binaries      │               │  signed binaries
                        ┌───────────────┴───┐   ┌───────┴───────────────┐
                        │  AGENT (this proxy)│   │  AGENT (this proxy) │
                        │  plugins_dir/     │   │  plugins_dir/         │
                        │   master-<x>.json │   │   master-<x>.json     │
                        │   master-hot-*.   │   │   master-hot-*.       │
                        │   bin/<plugin>/…  │   │   bin/<plugin>/…      │
                        │  + local plugins  │   │  + local plugins      │
                        └───────────────────┘   └───────────────────────┘
```

**Pull, never push-in.** The master never dials into an agent. Every `poll_interval_sec` (default 10s) each agent POSTs a heartbeat to `/api/master/sync` carrying its node id, OS/arch, applied descriptors and installed binary versions. The master replies with everything currently assigned to that node. Changes made in the console therefore land on every selected agent within one poll interval — and an agent that is offline simply catches up on its next successful poll.

**What one sync does on the agent:**

1. Store each assigned descriptor as `master-<file>.json` in `plugins_dir` (validated first, written atomically) and delete `master-*.json` files the master no longer assigns. Files you created locally are never touched.
2. For Go binaries: verify each signed manifest against the pinned `master.plugin_pubkey`, download the matching `GOOS/GOARCH` executable over the authenticated link, re-check its SHA-256, and install it under `plugins_dir/bin/<name>/<version>-g<generation>/` with a locally generated `master-hot-<name>.json` descriptor. Plugins whose build is still running keep their last-good install.
3. Reload the plugin chain (the directory watcher also picks changes up on its own within ~1s) and start/stop plugin processes to match.

**Autonomy and trust boundaries.** Agents are not dumb terminals:

- If the master is down or unreachable, the agent keeps running with exactly the configuration it already has; the Fleet tab shows the sync error. Protecting your app never depends on the master being up.
- The master **cannot** run arbitrary commands on an agent. Descriptor commands are allowlist-checked, and binary descriptors are generated on the agent from signed manifests — the master supplies no command path. The one automatic exception is executables the agent itself verified and installed under `plugins_dir/bin`.
- Whoever holds the fleet token can push blocking rules to agents, and whoever holds the signing key (`plugin-signing.key` on the master) can sign binaries agents will trust. Treat both like SSH keys: TLS (or VPN/loopback) in transit, tokens 16+ characters, master console loopback-only or behind `--master-ui-token`.
- Removing a plugin at the master removes the whole footprint on the agent at the next poll — descriptor file, executable tree, address file and state record — for binaries and descriptors alike.

| Term | Meaning |
|---|---|
| Master | Central server (`Chakravyuh master`) holding the plugin library and binary store. |
| Agent / node | A proxy pointed at a master via the `master` config block. |
| Descriptor | A `*.json` file in `plugins_dir` (`rules` or `external`). Master-pushed copies are prefixed `master-`. |
| Binary plugin | A standalone Go executable the master cross-compiled, signed and delivered; descriptor `master-hot-<name>.json`, payload under `bin/`. |
| Generation | Monotonic build counter in the signed manifest; agents refuse older generations (anti-rollback). |
| Signing key | Ed25519 keypair generated in the master dir. Private half signs; agents pin only the public half (`master.plugin_pubkey`). |

### Start the master

```bash
./Chakravyuh master \
  --master-bind=0.0.0.0:9090 \
  --master-token='a-long-random-shared-secret' \
  --master-ui-token='console-password'
```

- Plugin library: `master-plugins/` (`--master-dir` to change).
- Master console: `http://<host>:9090`.
- The token is required (16+ characters). Use HTTPS in front of the master for any non-loopback deployment.
- A non-loopback bind needs `--master-ui-token` unless you pass `--master-allow-any-bind`.
- Behind a reverse proxy, always set `--master-ui-token`: proxied requests arrive from loopback, so the console would otherwise be reachable without a password.
- Keep `--master-dir` on persistent storage and back it up. It contains the descriptor library, `binary-plugins.json` (binary library + generation counter) and — most importantly — `plugin-signing.key`. Losing the signing key means re-pinning a new public key on every agent; losing `binary-plugins.json` resets generations, which agents will (correctly) treat as rollback attempts. `build-cache/` is disposable; `artifacts/` can always be rebuilt.
- A Go toolchain on the master host (`go` on PATH, or `--master-go`) is only needed if you use Go binaries. Descriptor-only fleets run fine without it — the console warns when `go` is missing, and binary builds then report that error to agents instead of hanging.

### Connect a node

In each proxy's config:

```json
"master": {
  "enabled": true,
  "url": "https://master.example.com:9090",
  "token": "a-long-random-shared-secret",
  "node_name": "edge-mumbai-01",
  "poll_interval_sec": 10,
  "plugin_pubkey": "PASTE-FROM-THE-GO-BINARIES-TAB"
}
```

Restart the proxy once. It appears in the master console under **Fleet**.

Enrolment checklist (do these in order):

1. Start the master and open its console. In the **Go binaries** tab, copy the signing **public key** (also printed in the master startup log).
2. Put that key in each agent's `master.plugin_pubkey` **before** its first sync if you want binaries accepted from the start. Without a pin the agent still accepts descriptor plugins, but refuses every executable (Fleet shows `untrusted`).
3. Start/restart the proxy. Confirm in the master console **Fleet** tab that the node is online and shows its OS/arch; confirm on the agent's **Fleet** tab that the signing key shows as pinned.
4. Enable the plugins you want (consoles default: all six CVE binaries enabled for `*`). The first sync for a platform triggers background builds — watch them go green in **Go binaries**, then check the agent's Fleet tab lists the binaries as installed.

### Deployment setups

#### A. Single standalone proxy (no master)

One machine, no fleet. Copy `sample.json` to `chakravyuh.json`, set ports and leave `master.enabled: false`. Protect it with either or both of:

- compiled-in plugins listed in `plugins` (need a proxy restart to change), and/or
- local hot descriptors dropped into `plugins_dir` (apply within ~1s, no restart).

Choose this when there is exactly one proxy to run.

#### B. Fleet on a LAN / VPN (the normal master setup)

One always-on host runs the master; every proxy host runs an agent. The master host does **not** sit in the traffic path — agents keep proxying locally even if it dies.

1. On the master host: install Go (only needed for binaries), run `Chakravyuh master` (see above) behind TLS or on a trusted network/VPN, and keep `--master-dir` backed up.
2. On each proxy host: build/copy the binary for that OS/arch (`GOOS`/`GOARCH` cross-compiles work fine), add the `master` block shown under [Connect a node](#connect-a-node) — including `plugin_pubkey` from step 1 of the enrolment checklist — and run the proxy as a service.
3. Manage everything from the console: descriptor library for rules/external plugins, **Go binaries** tab for the bundled CVE plugins (enable/disable, per-node targets, remove), **Fleet** tab for node status and reload commands.

Targeting: both descriptors and binaries carry a node list (`*` = every agent, or explicit node IDs), so e.g. the IIS-specific plugins can go only to the Windows/IIS agents while Java4Shell goes to the Java fleet. A new agent with `*` targeting starts receiving — and building — everything on its first syncs.

#### C. Agents in containers (Docker)

Verified against Debian 12, Ubuntu 24.04, Alpine 3.20 (musl), Fedora 41 and Alpine arm64. Three constraints matter:

- **Binary arch must match the container.** Mount the `linux/amd64` (or `arm64`) build. Plugin executables arrive as static Go binaries, so they run on glibc and musl images alike with no extra packages.
- **The app must be reachable at `127.0.0.1:<private_port>` inside the agent's network namespace.** Chakravyuh always proxies to loopback, so a backend in a *separate* container on a Docker network is not reachable that way. Run the app in the same container (supervisor `target_executable`, or a background process), share the network namespace (`--network container:<app>`), or forward the app into the agent container's loopback.
- **`master.url` needs HTTPS** for any non-loopback hostname — including `host.docker.internal` and container names. Put a TLS terminator in front of the master (nginx in the test setup, on the agents' Docker network):

  ```nginx
  # nginx container, agents' network; cert SAN must match the name agents use
  server {
      listen 19090 ssl;
      ssl_certificate /certs/tls.crt;
      ssl_certificate_key /certs/tls.key;
      location / {
          proxy_pass http://host.docker.internal:19090;   # or the master host/container
          proxy_set_header Host $host;
          proxy_set_header X-Forwarded-For $remote_addr;
      }
  }
  ```

  Mount the CA cert into the agent and point Go at it with `SSL_CERT_FILE`; mount `plugins_dir` on a volume if installs should survive container recreation (otherwise the agent simply re-downloads verified copies after recreation):

  ```bash
  docker run -d --name agent --network fleet \
    -e SSL_CERT_FILE=/opt/ca.pem \
    -v ./chakravyuh-linux-amd64:/opt/chakravyuh:ro \
    -v ./agent.json:/opt/agent.json:ro \
    -v ./tls.crt:/opt/ca.pem:ro \
    -v chakravyuh-agent-plugins:/agent-plugins \
    <image> sh -c 'cp /opt/chakravyuh /tmp/chakravyuh && chmod +x /tmp/chakravyuh && exec /tmp/chakravyuh /opt/agent.json --no-ui'
  ```

  (`agent.json` is the normal proxy config with `plugins_dir: "/agent-plugins"` and `master.url: "https://<proxy-host>:19090"`.)

### Control plugins from the master

In the master console's **Plugin library**:

- **Push plugin** — validates the descriptor, stores it, and sends it to the selected nodes (`*` = all).
- **Edit** — load a descriptor back into the editor.
- **Disable / Enable** — instantly adds or removes it on the selected nodes.
- **Delete** — removes the file from the master and from every node on its next poll.
- **Reload** (Fleet row) — asks that node to reload its plugin chain immediately.

The node writes master-managed files as `master-<name>.json` in its `plugins_dir`, removing files the master no longer wants. Local descriptors are never deleted by the master.

### Go plugin binaries (built on demand)

The bundled CVE plugins (`cve-2026-114938`, `cve-2026-125812`, `cve-2026-129448`, `cve-2026-132165`/`136716`, `cve-2026-142748`, `cve-2026-145705`) are also standalone Go programs (`plugin-src/cmd/<name>`, sharing the `detect/` package with the compiled-in fallback). The master builds them itself — the master host needs a Go toolchain (`--master-go`, default `go` on PATH); agents need none:

1. Each sync, an agent reports its `GOOS/GOARCH`. If the matching artifact is not built yet, the master queues a background cross-compile (`CGO_ENABLED=0`, `GOPROXY=off`, `-trimpath`) and replies `building` with an ETA and a retry interval; the agent keeps its last-good install (or none) and asks again when due. Failed builds report the error and retry after a backoff window.
2. Finished artifacts are stored under `<master-dir>/artifacts/<name>/<version>/<os>/<arch>/` with a signed manifest (`manifest.json`): Ed25519 signature over name, version, generation, platform, SHA-256, size, entrypoint and source hash.
3. The agent verifies the signature against its pinned `master.plugin_pubkey`, downloads the executable over the token-authenticated link, re-hashes it, and installs it atomically under `plugins_dir/bin/<name>/<version>-g<generation>/`. The descriptor (`master-hot-<name>.json`) is generated locally from the verified manifest — the master never supplies a command path. Each plugin binds `127.0.0.1:0` and publishes its port via an address file, so nodes run any number of them without port collisions.
4. Tamper and rollback protection: a bad signature, a hash/size mismatch, a wrong-platform artifact, a generation lower than the installed one, or a same-generation artifact with a different hash is rejected and the previous install keeps running. An already-installed file whose bytes no longer hash to the signed digest is re-downloaded.
5. Removal is total: deleting or disabling a binary in the **Go binaries** console tab erases its artifacts on the master immediately; on the next poll the agent deletes the executable tree, descriptor and address file, and the runtime stops the process. `Remove` additionally remembers the deletion across master restarts (use **Add back** to restore).

Managing binaries: the console's **Go binaries** tab shows the signing public key + fingerprint (pin the key on every agent), per-plugin build state for the master's own platform, built platforms, and Build / Enable / Disable / Targets / Remove actions. Flags: `--master-go`, `--master-build-jobs` (parallel builds, default 1), `--master-artifacts`, `--master-build-cache`, `--master-signing-key`. The signing key is generated at `<master-dir>/plugin-signing.key` (mode `0600`) on first run and printed at startup — back it up; rotating it requires updating `plugin_pubkey` on every agent, and agents will reject new artifacts until their pin matches again.

### Master API

All agent calls use `Authorization: Bearer <token>`.

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/api/master/sync` | Agent heartbeat + fetch desired plugins/commands |
| `POST` | `/api/master/register` | Explicit registration (sync also registers) |
| `GET` | `/api/master/nodes` | Fleet state |
| `GET` | `/api/master/plugins` | Plugin library |
| `POST` | `/api/master/plugins` | Add/update a plugin |
| `DELETE` | `/api/master/plugins/{file}` | Delete a plugin |
| `POST` | `/api/master/plugins/{file}/toggle` | Enable/disable |
| `POST` | `/api/master/nodes/{id}/command` | Queue a plugin `reload` (or `sync`) |
| `GET` | `/api/master/status` | Counts, uptime, version |
| `GET` | `/api/master/logs` | Recent master activity |
| `GET` | `/api/master/artifact/{name}/{version}/{os}/{arch}` | Download a built plugin executable (agent token + node header; only plugins assigned to that node) |
| `GET` | `/api/master/binaries` | Binary library state, signing public key/fingerprint, build states |
| `POST` | `/api/master/binaries/{name}/build\|enable\|disable\|remove\|add\|targets` | Build now, enable/disable, delete artifacts, restore, or set target nodes |

---

## Security model

### Proxy

- TLS 1.2+ with AEAD cipher suites when HTTPS is enabled; HTTP/2 for clients over ALPN.
- Request size and header size caps; slow-header timeout.
- No total read/write timeout, so large uploads/downloads and streaming are not cut off. SSE and unknown-length responses are flushed after every write.
- HTTP/1.1 upgrades (WebSocket, generic `Upgrade:`) are tunnelled by hijacking the client connection; plugins pass the original `ResponseWriter` through, so hijacking and flushing keep working.
- Backend traffic always goes to loopback and ignores `HTTP(S)_PROXY` from the environment.
- `Server` and `X-Powered-By` stripped; configured headers injected.
- Header values validated against CRLF injection.
- Supervisor executable allowlist; child process gets a minimal environment.
- Backend errors return `502` instead of leaking internals; a client that disconnects is not treated as a backend failure.

### Plugins

- Descriptor file names are restricted to `[A-Za-z0-9._-]+.json`; symlinks are ignored.
- External plugin commands are allowlisted; URLs are loopback-only unless explicitly allowed. The one automatic exception is executables the agent itself installed and hash-verified under `plugins_dir/bin` (master-built Go binaries) — descriptors elsewhere still cannot name arbitrary absolute paths.
- Master-built Go binaries are Ed25519-signed manifests verified against the agent-pinned `master.plugin_pubkey`, SHA-256 re-checked after download and on every sync before an installed file is trusted, generation-checked against rollback, platform-checked, and installed atomically with a locally generated descriptor. Agents without a pinned key refuse all master binaries.
- Plugin processes receive `PATH`, locale/temp variables and their own declared `env` only.
- Panics in the plugin chain fail closed; plugin failures/timeouts fail open by default to protect availability. Tune per plugin with `fail_mode`.
- Verdict bodies are size-capped, timeouts are capped, and in-flight calls are capped. Nothing queues unboundedly.

### UI and master

- Loopback bind by default.
- Cross-origin state changes are rejected (Origin check).
- Optional bearer token (`ui.token` / `--master-ui-token`) for remote consoles.
- Security headers on every UI response (`CSP`, `X-Frame-Options: DENY`, `no-store`).
- Master agent tokens are compared in constant time.
- Master plugin descriptors are validated before being stored or applied.

**Threat model note:** the UI and master are admin surfaces. Whoever can reach them can add attack-blocking rules *and* external plugin code. Protect them like SSH: loopback or VPN, a token, TLS, and a firewall.

---

## Built-in CVE defenses

These are virtual patches. They protect you while you schedule the real vendor patch.

| Plugin | Product / CVE | What it blocks |
|---|---|---|
| `cve-2026-142748` | ASP.NET "NemesIIS", CVSS 9.8 | Encoded path shape used by the compiler-directive injection, `winsxs`+`default.aspx` hunt path, decoded control characters in paths. |
| `cve-2026-132165` | Drupal core installer RCE ("Fail2Install"), CVSS 9.8, KEV | Requests to `/core/install.php`. The follow-up `cve-2026-136716` (same installer mitigation) is registered too. Use `"action": "log"` during a legitimate install. |
| `cve-2026-145705` | IIS2Bleed (`HTTP.sys`), CVSS 7.5 | 8.3 short-name paths, multipart `Range`, inverted ranges. Single-range streaming passes. |
| `cve-2026-114938` | Java4Shell, OpenJDK Base64 | The 64+ `A` + `=` trigger in auth headers, cookies, query, path or body. |
| `cve-2026-125812` | WP Rocket RCE, CVSS 9.8 | `rocket_beacon` POSTs whose payload carries a `.php` URL. Legitimate beacons pass. |
| `cve-2026-129448` | Apache Roller XML-RPC deserialization, CVSS 9.8, KEV | Extension markers in `/roller-services/xmlrpc` bodies; optional endpoint block. |

Enable only the ones that match your stack. Each accepts `{"action": "log"}` for a detect-only rollout.

---

## Troubleshooting

**"Target service failed to start"**
Your app did not answer on the private port. Run it manually first, or increase `health_check_retries` / `health_check_interval`.

**Everything returns 403**
A plugin is blocking. Check the log line naming the plugin and rule. Switch it to `"action": "log"` to confirm.

**Everything returns 502**
The backend is down or the private port is wrong. `502` comes from Chakravyuh; `403` comes from a plugin.

**Master node stays offline**
The node cannot reach `master.url`, or the token differs. The node UI's **Fleet** tab shows the last error verbatim. Also check the HTTPS rule: a non-loopback `master.url` (including container hostnames like `host.docker.internal`) must be `https://` — see [Deployment setups](#deployment-setups).

**Binaries are `untrusted` / refused on the agent**
`master.plugin_pubkey` is empty or does not match the master's signing key, so the agent refuses master-supplied executables (descriptor plugins still work). Copy the public key from the master console's **Go binaries** tab (or the master startup log) into the agent config and restart the proxy. If you rotated the master's signing key, every agent needs the new pin before it will accept builds again.

**Binaries stuck at `building`, or builds `failed`**
The master builds in the background and reports ETA/retry windows meanwhile; check the error shown in the console's **Go binaries** tab. The usual cause is a missing Go toolchain on the master host (`go_available` in that tab / master startup log). Builds retry automatically after a backoff once the cause is fixed.

**`rollback-blocked` after restoring or resetting the master**
Agents remember the highest manifest generation they installed in `plugins_dir/.master-binaries.json`. If the master's generation counter went backwards (restored backup, lost `binary-plugins.json`), agents refuse the "older" artifacts. Restore a consistent master backup if you can; as a deliberate break-glass only, delete `.master-binaries.json` on the agent — the next sync reinstalls the current signed artifacts and starts a fresh anti-rollback floor.

**A pushed plugin isn't blocking (but shows installed)**
Check both logs. The agent log should show `hot plugins: loaded […]` including the plugin, and the plugin process `listening` line. If the process failed to start it is excluded for that reload and the log says why (usually the command allowlist for hand-written descriptors; master binaries under `plugins_dir/bin` are exempt). Note the plugin's `fail_mode`: with `closed`, a dead/saturated plugin blocks traffic rather than passing it — a sudden wall of 403s after a change usually means the plugin process died, not that it is matching.

**Removed a plugin but the agent still blocks**
Removal lands on the agent's next poll. Check the agent Fleet tab's last sync and last error; an offline agent applies removals only when it reconnects. The built artifacts are deleted on the master immediately, so the console state is the source of truth for what *will* run.

**UI works locally but not from another machine**
That is intentional. Set `ui.bind` to a reachable address, set `ui.token`, and firewall it.

**A large upload is slow**
Body-inspecting plugins stream the body to a temp file. Set `max_scan_bytes` (e.g. `1048576`) if you do not need to inspect large uploads, or remove body rules.

**WebSocket disconnects immediately / SSE doesn't stream**
Make sure the origin uses HTTP/1.1 for the upgrade (browsers do) and that `backend_header_timeout_sec` is not too small for a backend that delays headers. SSE and chunked responses are flushed after every write; a buffering layer *behind* Chakravyuh (an app server or CDN) is the usual cause.

**gRPC fails**
Native gRPC needs HTTP/2 all the way to the origin. This proxy speaks HTTP/1.1 to the loopback origin, so front gRPC with a gRPC-aware proxy. gRPC-Web over HTTP/1.1 works.

**Ports 80/443 fail on Linux**
Grant the capability instead of running as root:

```bash
sudo setcap 'cap_net_bind_service=+ep' ./Chakravyuh
```

---

## Support the project

If Chakravyuh saves you time:

- **Star the repo** — it helps other people find it.
- **Share it** with someone who runs a small web app.
- **Report bugs and ideas** at <https://github.com/A-Y-U-S-H-Y-A/chakravyuh/issues>.
- **Contribute** — plugin descriptors, CVE virtual patches, docs and translations are all welcome. Keep changes small and include a test where it makes sense.
- **Run it in front of one real service** and tell me what broke. That feedback is the most useful kind.

Found a security issue? Please open a private report through GitHub Security Advisories instead of a public issue.

---

## License

GNU General Public License v3.0. See [LICENSE](LICENSE).
