#!/usr/bin/env node
// metacomputer's MCP Bundle entry: server/index.cjs in the .mcpb that scripts/build-mcpb.py packs from this file (the
// bundle's words and layout are this folder's channel.py MCPB). The Claude desktop app runs it in its own Node (a
// utility process whose stdin and stdout are message streams, not file descriptors), other hosts with a Node of theirs.
// It carries no VM, settings, keys or tools of its own:
//   - metacomputer installed on this Mac ($MCOMP_HOME/bin/metacomputer, else ~/.local/bin/metacomputer, and only a
//     checkout's own command: install.sh beside its bin/, never another package's launcher): it runs that command's
//     `mcp-lazy`, the MCP server every agent gets, and relays this process's stdin and stdout to it byte for byte;
//   - nothing installed (or a ~/.local/bin/metacomputer that isn't a checkout's), in Claude's Cowork VM
//     (CLAUDE_MCP_HOSTED_IN=cowork-vm: a Linux VM of its own, which can't reach the Mac), or on another system than
//     macOS: it answers as a small MCP server of its own, whose instructions and one read-only tool, metacomputer_setup,
//     say why there are no tools and what the user does about it.
// It never downloads, installs or runs anything else, and reads no file but the command's path (and the bundle's own
// manifest, for its version). It takes no arguments: -h or --help prints its usage (exit 0), anything else is refused
// (exit 2); MCOMP_PARSE_ONLY=1 ends a run once its command line is taken (exit 99), as metacomputer's programs do.
"use strict";
const fs = require("node:fs");
const os = require("node:os");
const path = require("node:path");
const { spawn } = require("node:child_process");
const { StringDecoder } = require("node:string_decoder");

const PROG = "metacomputer's bundle entry";
const INSTALL = "curl -fsSL https://raw.githubusercontent.com/metavert-io/metacomputer/main/get.sh | bash";
const USAGE = "usage: node index.cjs   (" + PROG + ": an MCP server on stdin and stdout, run by the app that installed " +
  "the bundle; it runs the metacomputer set up on this Mac, ~/.local/bin/metacomputer mcp-lazy, or says how to set " +
  "it up. Set it up in Terminal: " + INSTALL + ")";
const MAX_LINE = 1 << 20;             // a request longer than this (1 MiB) is dropped, never kept (its own answers are tiny)

// --- its command line, by metacomputer's rules -------------------------------------------------------------------
const argv = process.argv.slice(2);
if (argv.length === 1 && (argv[0] === "-h" || argv[0] === "--help")) {
  process.stdout.write(USAGE + "\n");
  process.exit(0);
}
if (argv.length) {
  process.stderr.write(PROG + ": takes no arguments (" + JSON.stringify(argv[0]).slice(0, 80) + "); -h or --help for " +
                       "its usage\n");
  process.exit(2);
}
if (process.env.MCOMP_PARSE_ONLY === "1") {
  process.stdout.write('parse-only: ' + PROG + ': taken {"flags": [], "values": [], "words": 0, "max_words": 0}\n');
  process.stderr.write("parse only: nothing was done\n");
  process.exit(99);
}

// --- which case this is ------------------------------------------------------------------------------------------
function realpath(p) {
  try { return fs.realpathSync(p); } catch (_) { return null; }
}

// A checkout's own command, proved without running it: its realpath is CHECKOUT/bin/metacomputer, a regular executable
// file that starts with #! and carries the line that runs the MCP bridge (MARK), in a checkout that holds install.sh
// and lib/mcp_lazy.py as regular files. Anything else (another package's launcher, a program elsewhere whose
// grandparent folder happens to hold an install.sh, this file) isn't it.
const MARK = '"$LAB_ROOT/lib/mcp_lazy.py"';
const MAX_COMMAND_BYTES = 4 << 20;
function regular(p) {
  try { const st = fs.lstatSync(p); return st.isFile() ? st : null; } catch (_) { return null; }
}
function checkoutCommand(real, self) {
  if (!real || real === self || path.basename(real) !== "metacomputer" || path.basename(path.dirname(real)) !== "bin")
    return false;
  const st = regular(real), co = path.dirname(path.dirname(real));
  if (!st || (st.mode & 0o111) === 0 || st.size > MAX_COMMAND_BYTES || !regular(path.join(co, "install.sh")) ||
      !regular(path.join(co, "lib", "mcp_lazy.py")))
    return false;
  let text;
  try { text = fs.readFileSync(real, "latin1"); } catch (_) { return false; }
  return text.startsWith("#!") && text.includes(MARK);
}

// The installed metacomputer's command: [its realpath, null], or [null, why there's none] ("missing": no such file;
// "foreign": ~/.local/bin/metacomputer (or $MCOMP_HOME's) leads to something that isn't a checkout's own command).
function installed() {
  const self = realpath(__filename);
  const places = [];
  if (process.env.MCOMP_HOME) places.push(path.join(process.env.MCOMP_HOME, "bin", "metacomputer"));
  places.push(path.join(os.homedir(), ".local", "bin", "metacomputer"));
  let why = "missing";
  for (const p of places) {
    let there = false;
    try { fs.lstatSync(p); there = true; } catch (_) { /* not there */ }
    if (!there) continue;
    const real = realpath(p);
    if (checkoutCommand(real, self)) return [real, null];
    why = "foreign";
  }
  return [null, why];
}

function bundleVersion() {
  try {
    const v = JSON.parse(fs.readFileSync(path.join(__dirname, "..", "manifest.json"), "utf8")).version;
    return typeof v === "string" && /^[0-9A-Za-z.+-]{1,40}$/.test(v) ? v : "0";
  } catch (_) { return "0"; }
}

const SETUP = "To set it up, the user runs this in Terminal on the Mac (macOS on Apple silicon; it says what it will " +
  "do and asks first, then builds the VM from about 1.5 GB of downloads):\n  " + INSTALL + "\nThen they restart this " +
  "extension in the app's settings (or the app) to load metacomputer's tools. Tell the user; you can't run it from " +
  "here.";
const WORDS = {
  missing: "metacomputer isn't set up on this Mac, so its tools (a disposable desktop computer for you to use) aren't " +
    "here. " + SETUP,
  foreign: "metacomputer isn't set up on this Mac: its command there (~/.local/bin/metacomputer, or $MCOMP_HOME's) " +
    "leads to another program, not a metacomputer checkout's own command, so this extension doesn't run it and its " +
    "tools aren't here. Setting metacomputer up again puts that right. " + SETUP,
  cowork: "This session runs in Claude's Cowork VM, a Linux machine of its own, which can't reach the metacomputer " +
    "installed on the user's Mac, so its tools aren't here. Use metacomputer from a chat outside Cowork in the Claude " +
    "app on the Mac, or from a coding agent there.",
  other: "metacomputer runs on macOS (on Apple silicon) only, and this is " + os.platform() + ", so its tools aren't " +
    "here. Use it from the app on a Mac where metacomputer is set up.",
  start: "metacomputer is set up on this Mac, but its command couldn't be started (@CODE@), so its tools aren't " +
    "here. The user can check it in Terminal: ~/.local/bin/metacomputer status",
};

// --- the small server: instructions and one read-only tool, for when there's no metacomputer to run --------------
function serve(text) {
  let buf = "", dropping = false;
  const send = (o) => process.stdout.write(JSON.stringify(o) + "\n");
  const tool = {
    name: "metacomputer_setup", title: "Set up metacomputer",
    description: "Says why metacomputer's tools aren't here and what the user does about it (nothing is run).",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  };
  function answer(m) {
    if (m === null || typeof m !== "object" || Array.isArray(m) || !("id" in m) || typeof m.method !== "string") return;
    const ok = (result) => send({ jsonrpc: "2.0", id: m.id, result });
    const fail = (code, message) => send({ jsonrpc: "2.0", id: m.id, error: { code, message } });
    const p = m.params && typeof m.params === "object" ? m.params : {};
    if (m.method === "initialize") {
      const v = typeof p.protocolVersion === "string" && /^[0-9-]{10}$/.test(p.protocolVersion) ? p.protocolVersion
        : "2025-06-18";
      ok({ protocolVersion: v, capabilities: { tools: {} }, serverInfo: { name: "metacomputer", version: bundleVersion() },
           instructions: text });
    } else if (m.method === "ping") {
      ok({});
    } else if (m.method === "tools/list") {
      ok({ tools: [tool] });
    } else if (m.method === "tools/call") {
      if (p.name === tool.name) ok({ content: [{ type: "text", text }] });
      else fail(-32602, "Unknown tool: metacomputer has one here, " + tool.name);
    } else {
      fail(-32601, "Method not found");
    }
  }
  // Every line is held to MAX_LINE, however the input arrives (in pieces, or a whole message at a time): a longer one
  // is dropped, never parsed, and what's kept of a line that has no end yet never grows past MAX_LINE.
  return function feed(chunk) {
    let at = 0;
    while (at < chunk.length) {
      const i = chunk.indexOf("\n", at);
      const piece = chunk.slice(at, i < 0 ? chunk.length : i);
      at = i < 0 ? chunk.length : i + 1;
      if (!dropping) {
        if (buf.length + piece.length > MAX_LINE) { buf = ""; dropping = true; } else buf += piece;
      }
      if (i < 0) break;
      const line = buf;
      buf = "";
      if (dropping) { dropping = false; continue; }
      let m;
      try { m = JSON.parse(line); } catch (_) { continue; }
      answer(m);
    }
  };
}

// Exit with status once everything written to stdout has gone (an exit right away can cut a pipe's pending writes).
function exitAfterOutput(status) {
  process.stdout.write("", () => process.exit(status));
}

function serveOnly(text) {
  const feed = serve(text);
  process.stdin.setEncoding("utf8");
  process.stdin.on("data", feed);
  process.stdin.on("end", () => exitAfterOutput(0));
}

// --- the installed metacomputer, on this process's own stdin and stdout ------------------------------------------
// Relayed, not inherited: in the Claude desktop app's own Node, this process's stdin and stdout are message streams
// (its file descriptors aren't the host's), so the command reads and writes through pipes this process relays.
// It never outlives this process: at the end of input it gets EOF_GRACE_MS to finish, then, as on a signal to this
// process, SIGTERM and KILL_AFTER_MS more before SIGKILL; this process exits once it's gone. Ending by any other
// route (an exit the host forces), the command is killed outright.
const EOF_GRACE_MS = 10000, KILL_AFTER_MS = 2000;
function relay(cmd) {
  // The signals that end this process end the command first: the host's own handlers (the desktop app's Node exits at
  // once on SIGTERM) are replaced, so the command isn't left behind. Before it starts: one that comes while it does is
  // handled as soon as this function ends.
  for (const s of ["SIGTERM", "SIGINT", "SIGHUP"]) {
    process.removeAllListeners(s);
    process.on(s, () => stop(0));
  }
  const child = spawn(cmd, ["mcp-lazy"], { stdio: ["pipe", "pipe", "inherit"], env: process.env });
  let pending = [], ended = false, fallback = null, gone = false, status = 0, stopping = false;
  const alive = () => !gone && child.exitCode === null && child.signalCode === null;
  function finish() {
    if (alive()) return;
    exitAfterOutput(status);
  }
  function stop(code) {                       // SIGTERM, then SIGKILL after KILL_AFTER_MS; exit once it's gone
    if (stopping) return;
    stopping = true;
    status = code;
    if (!alive()) return finish();
    try { child.kill("SIGTERM"); } catch (_) { /* gone */ }
    setTimeout(() => {
      if (alive()) { try { child.kill("SIGKILL"); } catch (_) { /* gone */ } }
    }, KILL_AFTER_MS);
    setTimeout(() => process.exit(status), KILL_AFTER_MS + 3000).unref();   // never waits for ever
  }
  child.on("spawn", () => {
    for (const c of pending) child.stdin.write(c);
    if (ended) { child.stdin.end(); setTimeout(() => stop(0), EOF_GRACE_MS).unref(); }
    pending = null;
  });
  child.on("error", (e) => {                 // it couldn't be started: say so, as the small server
    if (pending === null || fallback) return;
    gone = true;
    const code = String((e && e.code) || "error").replace(/[^A-Za-z0-9_]/g, "").slice(0, 24);
    const words = serve(WORDS.start.replace("@CODE@", code));
    const dec = new StringDecoder("utf8");
    fallback = (d) => words(dec.write(d));
    for (const c of pending) fallback(c);
    pending = null;
    if (ended) exitAfterOutput(0);
  });
  child.stdin.on("error", () => { /* it went: its exit ends this process */ });
  process.stdin.on("data", (d) => {
    if (typeof d === "string") d = Buffer.from(d, "utf8");
    if (fallback) return fallback(d);
    if (pending) return void pending.push(d);
    if (!child.stdin.write(d)) {
      process.stdin.pause();
      child.stdin.once("drain", () => process.stdin.resume());
    }
  });
  process.stdin.on("end", () => {
    ended = true;
    if (fallback) return exitAfterOutput(0);
    if (pending) return;                       // (the spawn ends its input, and starts the grace)
    child.stdin.end();
    setTimeout(() => stop(0), EOF_GRACE_MS).unref();
  });
  child.stdout.on("data", (d) => {
    if (process.stdout.write(d) === false) {
      child.stdout.pause();
      process.stdout.once("drain", () => child.stdout.resume());
    }
  });
  child.on("close", (code, sig) => {
    gone = true;
    if (fallback) return;
    if (!stopping) status = code === null ? (sig ? 1 : 0) : code;
    finish();
  });
  process.on("exit", () => {
    if (alive()) { try { child.kill("SIGKILL"); } catch (_) { /* gone */ } }
  });
}

if (process.env.CLAUDE_MCP_HOSTED_IN === "cowork-vm") {
  serveOnly(WORDS.cowork);
} else if (os.platform() !== "darwin") {
  serveOnly(WORDS.other);
} else {
  const [cmd, why] = installed();
  if (cmd) relay(cmd);
  else serveOnly(WORDS[why]);
}
