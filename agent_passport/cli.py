"""CLI for agent-passport v1.0.0."""
from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from agent_passport.crypto import sign_passport
from agent_passport.registry import audit_registry, cascade_revoke, export_mermaid_graph, to_markdown, to_sarif


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="agent-passport", description="Zero-trust Non-Human Identity (NHI) control plane for AI agents.")
    sub = p.add_subparsers(dest="cmd", required=True)

    a = sub.add_parser("audit", help="Audit an agent fleet registry JSON.")
    a.add_argument("registry_json")
    a.add_argument("--secret", default=None)
    a.add_argument("--format", choices=["markdown", "json", "sarif"], default="markdown")

    g = sub.add_parser("graph", help="Output Mermaid delegation graph.")
    g.add_argument("registry_json")

    c = sub.add_parser("cascade-revoke", help="Revoke an agent and all delegated children.")
    c.add_argument("registry_json")
    c.add_argument("--agent-id", required=True)
    c.add_argument("--reason", default="compromised_parent")

    s = sub.add_parser("sign-fleet", help="Sign all passports in a registry with HMAC-SHA256.")
    s.add_argument("registry_json")
    s.add_argument("--secret", required=True)

    args = p.parse_args(argv)
    reg = json.loads(Path(args.registry_json).read_text(encoding="utf-8"))

    if args.cmd == "graph":
        print(export_mermaid_graph(reg))
        return 0
    if args.cmd == "cascade-revoke":
        print(json.dumps(cascade_revoke(reg, args.agent_id, reason=args.reason), indent=2))
        return 0
    if args.cmd == "sign-fleet":
        reg["agents"] = [sign_passport(ag, args.secret) for ag in reg.get("agents", [])]
        print(json.dumps(reg, indent=2))
        return 0

    res = audit_registry(reg, hmac_secret=args.secret)
    if args.format == "sarif":
        print(to_sarif(res, artifact_uri=args.registry_json))
    elif args.format == "json":
        print(json.dumps(res, indent=2))
    else:
        print(to_markdown(res, registry=reg))
    return 0 if res["compliant"] else 1


if __name__ == "__main__":
    sys.exit(main())
