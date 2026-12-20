"""Zero-dependency stdio MCP server exposing agent-passport checks to AI agents."""
from __future__ import annotations
import json, sys
from typing import Any
from agent_passport.policy import detect_sod_conflicts, score_blast_radius

TOOLS = [
    {
        "name": "score_agent_blast_radius",
        "description": "Compute 0-100 blast-radius score and SoD conflicts for an AI agent's requested scopes.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "scopes": {"type": "array", "items": {"type": "string"}},
                "inherits_human_creds": {"type": "boolean", "default": False},
            },
            "required": ["scopes"],
        },
    }
]


def handle_request(req: dict[str, Any]) -> dict[str, Any] | None:
    method = req.get("method")
    rid = req.get("id")
    if method == "notifications/initialized":
        return None
    if method == "initialize":
        return {"jsonrpc": "2.0", "id": rid, "result": {"protocolVersion": "2024-11-05", "capabilities": {"tools": {}}, "serverInfo": {"name": "agent-passport", "version": "1.0.0"}}}
    if method == "tools/list":
        return {"jsonrpc": "2.0", "id": rid, "result": {"tools": TOOLS}}
    if method == "tools/call":
        args = req.get("params", {}).get("arguments", {})
        scopes = list(args.get("scopes", []))
        br = score_blast_radius(scopes, inherits_human_creds=bool(args.get("inherits_human_creds", False)))
        sod = detect_sod_conflicts(scopes)
        return {"jsonrpc": "2.0", "id": rid, "result": {"content": [{"type": "text", "text": json.dumps({"blast_radius": br, "sod_conflicts": sod}, indent=2)}]}}
    return {"jsonrpc": "2.0", "id": rid, "error": {"code": -32601, "message": f"Unknown method: {method}"}}


def main() -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        resp = handle_request(json.loads(line))
        if resp is not None:
            sys.stdout.write(json.dumps(resp) + "\n")
            sys.stdout.flush()


if __name__ == "__main__":
    main()
