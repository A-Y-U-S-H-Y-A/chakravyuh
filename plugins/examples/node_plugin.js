#!/usr/bin/env node
"use strict";

/*
 * Chakravyuh external plugin example.
 * Zero dependencies: Node.js built-in "http" and "fs" only.
 *
 * Chakravyuh POSTs a JSON request description to /check and expects
 * {"action":"allow"|"block","reason":"..."}.
 *
 *   PORT=18099 node plugins/examples/node_plugin.js
 */

const http = require("http");
const fs = require("fs");

const PORT = parseInt(process.env.PORT || "18099", 10);
const BLOCKED_PATH = /(^\/admin(?:\/|$)|\/\.git\/|\/wp-config\.php$)/i;
const BLOCKED_BODY = ["ex:serializable", "jndilookup", "cmd.exe /c"];

function verdict(req) {
  const p = req.path || "";
  if (BLOCKED_PATH.test(p)) return ["block", "sensitive path"];

  const ua = ((req.headers || {})["User-Agent"] || []).join("; ").toLowerCase();
  if (ua.includes("sqlmap") || ua.includes("nikto")) {
    return ["block", "scanner user-agent"];
  }

  if (req.body_file) {
    try {
      const body = fs.readFileSync(req.body_file, { encoding: "utf8", flag: "r" }).slice(0, 2 * 1024 * 1024).toLowerCase();
      for (const marker of BLOCKED_BODY) {
        if (body.includes(marker)) return ["block", "body marker: " + marker];
      }
    } catch (_) {
      return ["allow", "body unreadable"];
    }
  }
  return ["allow", ""];
}

const server = http.createServer((req, res) => {
  if (req.method !== "POST") {
    res.writeHead(405).end();
    return;
  }
  let raw = "";
  req.on("data", (chunk) => {
    raw += chunk;
    if (raw.length > 4 * 1024 * 1024) req.destroy();
  });
  req.on("end", () => {
    let action = "allow";
    let reason = "";
    try {
      const parsed = JSON.parse(raw || "{}");
      [action, reason] = verdict(parsed);
    } catch (err) {
      reason = "error: " + err.message; // stay available
    }
    const out = JSON.stringify({ action, reason });
    res.writeHead(200, { "Content-Type": "application/json", "Content-Length": Buffer.byteLength(out) });
    res.end(out);
  });
});

server.listen(PORT, "127.0.0.1", () => {
  console.log("chakravyuh example plugin listening on 127.0.0.1:" + PORT);
});
