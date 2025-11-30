from __future__ import annotations

from typing import Iterable, List, Optional

import pandas as pd

from .detection_base import Anomaly, DetectionContext, get_rules

from . import rules as _rules 


def run_detection(
    events_df: pd.DataFrame,
    ctx: Optional[DetectionContext] = None,
    rule_ids: Optional[List[str]] = None,
) -> List[Anomaly]:
    """
    Run selected rules against the events DataFrame and return anomalies.
    """
    if ctx is None:
        ctx = DetectionContext()

    anomalies: List[Anomaly] = []

    for rule in get_rules(rule_ids):
        for anomaly in rule.run(events_df, ctx):
            anomalies.append(anomaly)

    return anomalies
