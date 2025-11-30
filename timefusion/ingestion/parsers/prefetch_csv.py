from __future__ import annotations

import csv
import os
from typing import List, Optional

from ..base import ArtifactParser, register_parser
from ..schema import TimefusionEvent


@register_parser
class PrefetchCSVParser(ArtifactParser):
    name = "Prefetch (CSV export)"
    slug = "prefetch_csv"
    produces_event_type = "prefetch_execution"

    def auto_detect(self, path: str) -> bool:
        return path.lower().endswith(".csv") and os.path.isfile(path)

    def parse(self, target_path: str, host: Optional[str] = None) -> List[TimefusionEvent]:
        events: List[TimefusionEvent] = []
        with open(target_path, "r", encoding="utf-8", errors="ignore") as f:
            reader = csv.DictReader(f)
            for row in reader:
                exe = row.get("ExecutableName")
                last_run = row.get("LastRun")
                prev_run0 = row.get("PreviousRun0")
                prev_run1 = row.get("PreviousRun1")
                prev_run2 = row.get("PreviousRun2")
                prev_run3 = row.get("PreviousRun3")
                prev_run4 = row.get("PreviousRun4")
                prev_run5 = row.get("PreviousRun5")
                run_count = row.get("RunCount")
                path = row.get("SourceFilename")
                sourceCreated = row.get("SourceCreated")
                sourceModified = row.get("SourceModified")
                sourceAccessed = row.get("SourceAccessed")
                
                events.append(
                    TimefusionEvent(
                        source="prefetch",
                        artifact="Prefetch",
                        host=host,
                        path=target_path,
                        event_type=self.produces_event_type,
                        description=f"Executed {exe}",
                        timestamp_start=last_run,
                        attributes={
                            "exe": exe,
                            "run_count": run_count,
                            "exe_path": path,
                            "source_created": sourceCreated,
                            "source_modified": sourceModified, 
                            "source_accessed": sourceAccessed,
                            "prev_run0": prev_run0,
                            "prev_run1": prev_run1,
                            "prev_run2": prev_run2,
                            "prev_run3": prev_run3,
                            "prev_run4": prev_run4,
                            "prev_run5": prev_run5,
                        },
                        raw=row,
                    )
                )

        return events