# Hot plugins

Drop `*.json` descriptor files **in this directory** (set `"plugins_dir": "plugins"` in your config). They apply within about a second — no restart of Chakravyuh or your app.

Only `*.json` files at the top level are loaded; this README and the `examples/` folder are ignored.

## Descriptor types

- `rules` — declarative matching, no runtime, zero dependencies.
- `external` — your own program in any language, speaking JSON over HTTP.
- Master-built Go binaries — the bundled CVE plugins, cross-compiled and signed by the master and installed under `bin/` by the agent (descriptors `master-hot-<name>.json` are generated locally). See "Go plugin binaries (built on demand)" in the root README.

See the **Plugins** section of the root [README](../README.md) for field reference, fail modes and the master server.

## Examples

| File | Use |
|---|---|
| `examples/example_rules.json` | Copy to `plugins/` to try declarative rules. Uses `"action": "log"`, so it observes without blocking. |
| `examples/external.json` | Descriptor for the Python or Node example below. |
| `examples/python_plugin.py` | Python 3, standard library only. |
| `examples/node_plugin.js` | Node.js, built-in modules only. |

```bash
# Two terminals:
PORT=18099 python3 plugins/examples/python_plugin.py
# or: PORT=18099 node plugins/examples/node_plugin.js

cp plugins/examples/external.json plugins/example-python.json
```

External plugins are trusted code. Command names are allowlisted by default; see `allowed_plugin_commands` in the root README.
