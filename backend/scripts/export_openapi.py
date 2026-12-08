"""Export canonical OpenAPI JSON to backend/docs/openapi.json."""

from __future__ import annotations

import json
from pathlib import Path

from pi_edge_cache.api import app


def main() -> None:
    backend_dir = Path(__file__).resolve().parents[1]
    out_path = backend_dir / "docs" / "openapi.json"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    schema = app.openapi()
    serialized = json.dumps(schema, indent=2, sort_keys=True) + "\n"
    out_path.write_bytes(serialized.encode("utf-8"))
    print(f"Exported {out_path} ({len(serialized)} bytes)")


if __name__ == "__main__":
    main()
