from __future__ import annotations

import uuid
from dataclasses import dataclass, field
from datetime import datetime
from typing import Optional, Dict, Any


@dataclass
class TimefusionEvent:
    """Unified event schema for TimeFusion ingestion layer.

    - timestamp_start/timestamp_end: ISO 8601 strings in UTC (Z suffix).
    - attributes: normalized key/value pairs for quick filters.
    - raw: raw record data for transparency and audit.
    """

    id: str = field(default_factory=lambda: str(uuid.uuid4()))
    source: str = ""  # e.g., "evtx", "mft", "usn", "prefetch", "browser"
    artifact: str = ""  
    host: Optional[str] = None
    path: Optional[str] = None  # artefact file path

    event_type: str = "artifact_event"
    description: str = ""

    timestamp_start: Optional[str] = None  # ISO-8601 in UTC, e.g., "2024-01-01T00:00:00Z"
    timezone: str = "UTC"

    attributes: Dict[str, Any] = field(default_factory=dict)
    raw: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "source": self.source,
            "artifact": self.artifact,
            "host": self.host,
            "path": self.path,
            "event_type": self.event_type,
            "description": self.description,
            "timestamp_start": self.timestamp_start,
            "timezone": self.timezone,
            "attributes": self.attributes,
            "raw": self.raw,
        }