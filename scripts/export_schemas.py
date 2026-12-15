"""Export JSON Schemas for the public contracts into ``schemas/``.

python scripts/export_schemas.py           # write
python scripts/export_schemas.py --check   # CI: fail if committed schemas are stale
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from pydantic import BaseModel

from engine.models import BenchmarkDataset, Decision, PolicyBundle, RequestContext, ToolRequest

SCHEMA_DIR = Path(__file__).resolve().parent.parent / "schemas"
MODELS: dict[str, type[BaseModel]] = {
    "tool_request": ToolRequest,
    "request_context": RequestContext,
    "decision": Decision,
    "policy_bundle": PolicyBundle,
    "benchmark_dataset": BenchmarkDataset,
}


def render(model: type[BaseModel]) -> str:
    return json.dumps(model.model_json_schema(), indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args(argv)

    stale: list[str] = []
    SCHEMA_DIR.mkdir(exist_ok=True)
    for name, model in MODELS.items():
        path = SCHEMA_DIR / f"{name}.schema.json"
        expected = render(model)
        current = path.read_text(encoding="utf-8") if path.exists() else None
        if current != expected:
            stale.append(path.name)
            if not args.check:
                path.write_text(expected, encoding="utf-8", newline="\n")

    if args.check and stale:
        print(f"stale schemas: {', '.join(stale)} (run scripts/export_schemas.py)")
        return 1
    print(
        f"{len(MODELS)} schemas {'checked' if args.check else 'written'}; "
        f"{len(stale)} {'stale' if args.check else 'updated'}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
