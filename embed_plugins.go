package main

import "embed"

// embeddedPluginFS is the source tree the master cross-compiles on demand.
// It is embedded so a master binary deployed without the repository can still
// build the bundled CVE plugins for any agent platform.
//
//go:embed detect/*.go plugin-src/sdk/*.go plugin-src/cmd/*/main.go plugin-src/plugins.json
var embeddedPluginFS embed.FS
