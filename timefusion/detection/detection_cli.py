from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import List, Optional

import pandas as pd

from .detection_base import DetectionContext
from .engine import run_detection


def load_events(path: Path, fmt: str) -> pd.DataFrame:
    if fmt == "json":
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        if isinstance(data, dict):
            data = data.get("events", [])
        return pd.DataFrame(data)

    elif fmt == "csv":
        return pd.read_csv(path)

    raise ValueError(f"Unsupported input format: {fmt}")


def main(argv: Optional[List[str]] = None) -> None:
    parser = argparse.ArgumentParser(
        description="TimeFusion Conflict Detection"
    )
    parser.add_argument(
        "events_path",
        help="Path to normalized events file (JSON/CSV as produced by timefusion.cli)",
    )
    parser.add_argument(
        "--format",
        dest="fmt",
        choices=["json", "csv"],
        default="json",
        help="Input file format (default: json)",
    )
    parser.add_argument(
        "--rules",
        dest="rules",
        default=None,
        help="Comma-separated list of rule IDs to run (default: all, e.g. R0,R1)",
    )
    parser.add_argument(
        "--host",
        dest="host",
        default=None,
        help="Optional host identifier (stored on anomalies)",
    )
    parser.add_argument(
        "--out",
        dest="output",
        default=None,
        help="Output JSON file for anomalies (default: stdout)",
    )

    args = parser.parse_args(argv)

    events_path = Path(args.events_path)
    if not events_path.exists():
        parser.error(f"Events file does not exist: {events_path}")

    df = load_events(events_path, args.fmt)

    rule_ids = (
        [r.strip() for r in args.rules.split(",") if r.strip()]
        if args.rules
        else None
    )

    ctx = DetectionContext(host=args.host)
    anomalies = run_detection(df, ctx=ctx, rule_ids=rule_ids)

    out_data = [a.to_dict() for a in anomalies]

    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        with out_path.open("w", encoding="utf-8") as f:
            json.dump(out_data, f, indent=2)
    else:
        json.dump(out_data, sys.stdout, indent=2)
        print()


if __name__ == "__main__":
    main()
