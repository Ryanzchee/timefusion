from __future__ import annotations

import csv
import os
from typing import List, Optional

from ..base import ArtifactParser, register_parser
from ..schema import TimefusionEvent
from ...utils.time import from_iso, to_iso_utc


@register_parser
class USNCSVParser(ArtifactParser):
    name = "USN Journal (CSV export)"
    slug = "usn_csv"
    produces_event_type = "usn_file_change"

    def auto_detect(self, path: str) -> bool:
        return path.lower().endswith(".csv") and os.path.isfile(path)

    def parse(self, target_path: str, host: Optional[str] = None) -> List[TimefusionEvent]:
        events: List[TimefusionEvent] = []
        with open(target_path, "r", encoding="utf-8", errors="ignore", newline="") as f:
            def _clean_lines():
                first = True
                for line in f:
                    if first:
                        first = False
                        if line.startswith("\ufeff"):
                            line = line.replace("\ufeff", "", 1)
                    if "\x00" in line:
                        line = line.replace("\x00", "")
                    yield line

            reader = csv.DictReader(_clean_lines())
            for row in reader:
                raw_ts = row.get("UpdateTimestamp")
                reason = row.get("UpdateReasons")
                filename = row.get("Name")
                parent_path = row.get("ParentPath")
                usn = row.get("UpdateSequenceNumber")
                source_file = row.get("SourceFile")

                ts_norm = None
                if raw_ts:
                    try:
                        dt = from_iso(raw_ts)
                        ts_norm = to_iso_utc(dt.replace(microsecond=0))
                    except Exception:
                        try:
                            base = raw_ts.split("Z")[0].replace("T", " ")
                            base = base.split(".", 1)[0]
                            dt = from_iso(base)
                            ts_norm = to_iso_utc(dt.replace(microsecond=0))
                        except Exception:
                            ts_norm = base.replace(" ", "T") + "Z" if base else raw_ts

                events.append(
                    TimefusionEvent(
                        source="usn",
                        artifact="USN Journal",
                        host=host,
                        path=parent_path,
                        event_type=self.produces_event_type,
                        description=(f"{reason} {filename}" if reason or filename else "USN change"),
                        timestamp_start=ts_norm,
                        attributes={
                            "reason": reason,
                            "filename": filename,
                            "usn": usn,
                            "source_file": source_file,
                        },
                        raw=row,
                    )
                )

        return events
