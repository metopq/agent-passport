from __future__ import annotations
import argparse, json, sys
from pathlib import Path
from agent_passport.core import audit_registry, to_markdown

def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="agent-passport", description="Audit Non-Human Identity (NHI) agent manifests.")
    sub = p.add_subparsers(dest="cmd", required=True)
    a = sub.add_parser("audit", help="Audit an agent_registry.json file.")
    a.add_argument("registry_json")
    a.add_argument("--format", choices=["json", "markdown"], default="json")
    args = p.parse_args(argv)
    reg = json.loads(Path(args.registry_json).read_text(encoding="utf-8"))
    res = audit_registry(reg)
    print(to_markdown(res) if args.format == "markdown" else json.dumps(res, indent=2))
    return 0 if res["compliant"] else 1

if __name__ == "__main__":
    sys.exit(main())
