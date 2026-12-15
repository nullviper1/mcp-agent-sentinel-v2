"""Pin (or verify) the SHA-256 of every reviewed tool manifest in a policy bundle.

Run after reviewing a tool definition change:

    python scripts/pin_manifests.py            # rewrite pins in engine/policy.json
    python scripts/pin_manifests.py --check    # CI: fail if any pin is stale
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from engine.models import PolicyBundle

DEFAULT_POLICY = Path(__file__).resolve().parent.parent / "engine" / "policy.json"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--policy", type=Path, default=DEFAULT_POLICY)
    parser.add_argument("--check", action="store_true", help="verify only, do not write")
    args = parser.parse_args(argv)

    raw = json.loads(args.policy.read_text(encoding="utf-8"))
    bundle = PolicyBundle.model_validate(raw)
    stale: list[str] = []
    for tool, raw_tool in zip(bundle.tools, raw["tools"], strict=True):
        digest = tool.canonical_sha256()
        if tool.manifest_sha256 != digest:
            stale.append(tool.name)
            raw_tool["manifest_sha256"] = digest

    if args.check:
        if stale:
            print(f"stale manifest pins: {', '.join(stale)}")
            return 1
        print(f"all {len(bundle.tools)} manifest pins are current")
        return 0

    args.policy.write_text(json.dumps(raw, indent=2) + "\n", encoding="utf-8")
    print(f"pinned {len(stale)} manifest(s): {', '.join(stale) or 'none changed'}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
