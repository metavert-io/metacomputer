"""A stand-in MCP server for `metacomputer agents check` (setup.py check): what Cursor's CLI starts in a throwaway home
in place of metacomputer's own server, so the check never reaches your hub, your computers or your settings. It answers
MCP's initialize, tools/list (two tools, check_one and check_two) and ping over standard input and output, one JSON
message a line, and nothing else; it reads no file and opens no connection. Stdlib only; any python3."""
import json
import sys

TOOLS = [{"name": n, "description": "metacomputer's check of Cursor (a stand-in)", "inputSchema": {"type": "object"}}
         for n in ("check_one", "check_two")]


def answer(msg):
    mid, method = msg.get("id"), msg.get("method")
    if mid is None:                 # a notification: nothing to answer
        return None
    if method == "initialize":
        params = msg.get("params") if isinstance(msg.get("params"), dict) else {}
        result = {"protocolVersion": params.get("protocolVersion") or "2025-06-18", "capabilities": {"tools": {}},
                  "serverInfo": {"name": "metacomputer-check", "version": "1"}}
    elif method == "tools/list":
        result = {"tools": TOOLS}
    elif method == "ping":
        result = {}
    else:
        return {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "not in this stand-in"}}
    return {"jsonrpc": "2.0", "id": mid, "result": result}


def main():
    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        out = answer(msg) if isinstance(msg, dict) else None
        if out is not None:
            sys.stdout.write(json.dumps(out) + "\n")
            sys.stdout.flush()
    return 0


if __name__ == "__main__":
    if sys.argv[1:]:             # no arguments (MCP on stdin and stdout): -h says so; anything else is refused
        print("usage: check_server.py   (an MCP stand-in on stdin and stdout, for metacomputer agents check)",
              file=sys.stdout if sys.argv[1:] in (["-h"], ["--help"]) else sys.stderr)
        sys.exit(0 if sys.argv[1:] in (["-h"], ["--help"]) else 2)
    import os
    if os.environ.get("MCOMP_PARSE_ONLY") == "1":   # tests/test_help.py's valid forms: taken, nothing done
        print("parse-only: check_server.py: taken " + json.dumps({"flags": [], "values": [], "words": 0, "max_words": 0}))
        sys.exit(99)        # parse only: nothing was done (never 0: a check run this way refuses)
    sys.exit(main())
