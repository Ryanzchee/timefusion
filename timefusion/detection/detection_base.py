from __future__ import annotations

from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from typing import Any, Dict, Iterable, List, Optional, Protocol

import pandas as pd
from ..utils.time import to_iso_utc


@dataclass
class DetectionContext:
    host: Optional[str] = None
    delta_mft_ms: int = 120_000
    epsilon_backstep_s: int = 5
    gap_k_median: float = 50.0
    cross_delta_s: int = 300


@dataclass
class AnomalySourceRef:
    event_id: str
    source: str
    path: Optional[str] = None


@dataclass
class Anomaly:
    anomaly_id: str
    anomaly_type: str
    severity: str
    sev_score: float
    summary: str
    host: Optional[str] = None

    sources: List[AnomalySourceRef] = field(default_factory=list)
    metrics: Dict[str, Any] = field(default_factory=dict)
    suggested_causes: List[str] = field(default_factory=list)

    created_at: datetime = field(
        default_factory=lambda: datetime.now(timezone.utc)
    )

    def to_dict(self) -> Dict[str, Any]:
        d = asdict(self)
        d["created_at"] = to_iso_utc(self.created_at.replace(microsecond=0))
        return d


class Rule(Protocol):
    id: str
    name: str
    applies_to: List[str]

    def run(self, events_df: pd.DataFrame, ctx: DetectionContext) -> Iterable[Anomaly]:
        ...

_RULES: Dict[str, Rule] = {}


def register_rule(rule_cls):
    instance = rule_cls()
    _RULES[instance.id] = instance
    return rule_cls


def get_rules(rule_ids: Optional[List[str]] = None) -> List[Rule]:
    if rule_ids is None:
        return list(_RULES.values())
    return [r for r in _RULES.values() if r.id in rule_ids]

__all__ = [
    "DetectionContext",
    "Anomaly",
    "AnomalySourceRef",
    "Rule",
    "register_rule",
    "get_rules",
]
