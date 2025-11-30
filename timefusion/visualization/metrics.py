# metrics module
# computes timeline integrity scores, reliability metrics, and forensic indicators
# based on fusion windows, events, and detected anomalies

from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime, timedelta
from dataclasses import dataclass
from enum import Enum
import math


# timeline integrity grade levels (A=excellent through F=critical)
class IntegrityGrade(Enum):
    EXCELLENT = ("A", "Excellent", 0.85, 1.0)
    GOOD = ("B", "Good", 0.70, 0.85)
    FAIR = ("C", "Fair", 0.50, 0.70)
    POOR = ("D", "Poor", 0.30, 0.50)
    CRITICAL = ("F", "Critical", 0.0, 0.30)
    
    def __init__(self, letter: str, label: str, min_score: float, max_score: float):
        self.letter = letter
        self.label = label
        self.min_score = min_score
        self.max_score = max_score
    
    @classmethod
    def from_score(cls, score: float) -> "IntegrityGrade":
        # returns the grade that matches the given score
        for grade in cls:
            if grade.min_score <= score < grade.max_score or (score == 1.0 and grade == cls.EXCELLENT):
                return grade
        return cls.CRITICAL


# stores result from a forensic metric calculation
@dataclass
class ForensicMetricResult:
    name: str
    value: float
    max_value: float
    normalized_score: float  # 0-1 scale
    interpretation: str
    details: Dict[str, Any]


# computes forensic reliability metrics and timeline integrity scores
# uses fusion engine output, detected anomalies, and event characteristics
class ForensicMetrics:
    
    # default weights for integrity score components
    DEFAULT_WEIGHTS = {
        "confidence": 0.35,      # fusion confidence scores
        "anomaly": 0.25,         # anomaly rate and severity
        "coverage": 0.15,        # event coverage/density
        "diversity": 0.15,       # source diversity
        "consistency": 0.10      # internal consistency
    }
    
    # source reliability priors (used if not provided in data)
    DEFAULT_SOURCE_RELIABILITY = {
        "browser": 0.75,        # external logs, harder to tamper
        "chrome": 0.75,
        "firefox": 0.75,
        "edge": 0.75,
        "evtx": 0.60,           # system logs, can be cleared
        "prefetch": 0.55,       # file system, can be manipulated
        "usn": 0.50,            # journal, can be cleared
        "mft": 0.45             # file table, timestomping possible
    }
    
    # severity weights for anomaly scoring
    SEVERITY_WEIGHTS = {
        "critical": 4.0,
        "high": 2.0,
        "medium": 1.0,
        "low": 0.5
    }
    
    def __init__(self, weights: Dict[str, float] = None):
        self.weights = weights or self.DEFAULT_WEIGHTS
    
    # computes overall timeline integrity score
    # factors in: fusion confidence, anomaly rate, event coverage, source diversity, consistency
    # returns dict with score, grade, breakdown, and recommendations
    def compute_timeline_integrity_score(
        self,
        fusion_windows: List[Dict[str, Any]],
        events: List[Dict[str, Any]],
        anomalies: List[Dict[str, Any]],
        from_ts: Optional[datetime] = None,
        to_ts: Optional[datetime] = None
    ) -> Dict[str, Any]:
        # filter data by time range if specified
        if from_ts or to_ts:
            fusion_windows = self._filter_by_time(fusion_windows, from_ts, to_ts)
            events = self._filter_events_by_time(events, from_ts, to_ts)
        
        # compute individual metrics
        confidence_metric = self._compute_confidence_metric(fusion_windows)
        anomaly_metric = self._compute_anomaly_metric(anomalies, events, fusion_windows)
        coverage_metric = self._compute_coverage_metric(events, from_ts, to_ts)
        diversity_metric = self._compute_diversity_metric(events)
        consistency_metric = self._compute_consistency_metric(fusion_windows, anomalies)
        
        # weighted combination
        integrity_score = (
            self.weights["confidence"] * confidence_metric.normalized_score +
            self.weights["anomaly"] * anomaly_metric.normalized_score +
            self.weights["coverage"] * coverage_metric.normalized_score +
            self.weights["diversity"] * diversity_metric.normalized_score +
            self.weights["consistency"] * consistency_metric.normalized_score
        )
        
        integrity_score = round(max(0.0, min(1.0, integrity_score)), 4)
        grade = IntegrityGrade.from_score(integrity_score)
        
        # generate recommendations
        recommendations = self._generate_recommendations(
            confidence_metric, anomaly_metric, coverage_metric, 
            diversity_metric, consistency_metric
        )
        
        # breakdown
        breakdown = {
            "confidence": {
                "score": confidence_metric.normalized_score,
                "weight": self.weights["confidence"],
                "interpretation": confidence_metric.interpretation,
                "details": confidence_metric.details
            },
            "anomaly": {
                "score": anomaly_metric.normalized_score,
                "weight": self.weights["anomaly"],
                "interpretation": anomaly_metric.interpretation,
                "details": anomaly_metric.details
            },
            "coverage": {
                "score": coverage_metric.normalized_score,
                "weight": self.weights["coverage"],
                "interpretation": coverage_metric.interpretation,
                "details": coverage_metric.details
            },
            "diversity": {
                "score": diversity_metric.normalized_score,
                "weight": self.weights["diversity"],
                "interpretation": diversity_metric.interpretation,
                "details": diversity_metric.details
            },
            "consistency": {
                "score": consistency_metric.normalized_score,
                "weight": self.weights["consistency"],
                "interpretation": consistency_metric.interpretation,
                "details": consistency_metric.details
            }
        }
        
        return {
            "integrity_score": integrity_score,
            "integrity_percentage": round(integrity_score * 100, 1),
            "grade": grade.letter,
            "grade_label": grade.label,
            "total_events": len(events),
            "total_windows": len(fusion_windows),
            "total_anomalies": len(anomalies),
            "breakdown": breakdown,
            "recommendations": recommendations,
            "computed_at": datetime.utcnow().isoformat() + "Z"
        }
    
    # computes metric based on fusion window confidence scores
    def _compute_confidence_metric(self, fusion_windows: List[Dict[str, Any]]) -> ForensicMetricResult:
        if not fusion_windows:
            return ForensicMetricResult(
                name="confidence",
                value=0.0,
                max_value=1.0,
                normalized_score=0.5,  # neutral if no data
                interpretation="No fusion data available",
                details={"window_count": 0}
            )
        
        # extract confidence scores
        scores = []
        for w in fusion_windows:
            conf = w.get("confidence")
            if conf is not None:
                scores.append(float(conf))
        
        if not scores:
            return ForensicMetricResult(
                name="confidence",
                value=0.0,
                max_value=1.0,
                normalized_score=0.5,
                interpretation="No confidence scores in fusion windows",
                details={"window_count": len(fusion_windows)}
            )
        
        avg_score = sum(scores) / len(scores)
        min_score = min(scores)
        max_score = max(scores)
        
        # count by confidence level
        high_count = sum(1 for s in scores if s >= 0.7)
        medium_count = sum(1 for s in scores if 0.4 <= s < 0.7)
        low_count = sum(1 for s in scores if s < 0.4)
        
        # interpretation
        if avg_score >= 0.7:
            interpretation = "High confidence across fusion windows - timeline is well-corroborated"
        elif avg_score >= 0.4:
            interpretation = "Moderate confidence - some uncertainty in timeline reconstruction"
        else:
            interpretation = "Low confidence - significant uncertainty or conflicts in timeline"
        
        return ForensicMetricResult(
            name="confidence",
            value=avg_score,
            max_value=1.0,
            normalized_score=avg_score,
            interpretation=interpretation,
            details={
                "window_count": len(fusion_windows),
                "average": round(avg_score, 4),
                "min": round(min_score, 4),
                "max": round(max_score, 4),
                "high_confidence_count": high_count,
                "medium_confidence_count": medium_count,
                "low_confidence_count": low_count
            }
        )
    
    # computes metric based on anomaly rate and severity
    def _compute_anomaly_metric(
        self, 
        anomalies: List[Dict[str, Any]], 
        events: List[Dict[str, Any]],
        fusion_windows: List[Dict[str, Any]]
    ) -> ForensicMetricResult:
        total_items = len(events) + len(fusion_windows)
        
        if total_items == 0:
            return ForensicMetricResult(
                name="anomaly",
                value=0.0,
                max_value=1.0,
                normalized_score=1.0,  # No items = no anomalies = perfect
                interpretation="No events to analyze",
                details={"anomaly_count": 0}
            )
        
        # count by severity
        severity_counts = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for a in anomalies:
            sev = a.get("severity", "medium").lower()
            if sev in severity_counts:
                severity_counts[sev] += 1
        
        # weighted anomaly count
        weighted_count = sum(
            count * self.SEVERITY_WEIGHTS.get(sev, 1.0)
            for sev, count in severity_counts.items()
        )
        
        # anomaly rate (weighted)
        anomaly_rate = weighted_count / total_items
        
        # convert to score (fewer anomalies = higher score)
        # use exponential decay: score = e^(-rate)
        normalized_score = math.exp(-anomaly_rate)
        normalized_score = max(0.0, min(1.0, normalized_score))
        
        # interpretation
        if len(anomalies) == 0:
            interpretation = "No anomalies detected - timeline appears clean"
        elif normalized_score >= 0.8:
            interpretation = "Low anomaly rate - minor concerns only"
        elif normalized_score >= 0.5:
            interpretation = "Moderate anomalies detected - investigation warranted"
        else:
            interpretation = "High anomaly rate - potential tampering or significant issues"
        
        return ForensicMetricResult(
            name="anomaly",
            value=len(anomalies),
            max_value=total_items,
            normalized_score=round(normalized_score, 4),
            interpretation=interpretation,
            details={
                "total_anomalies": len(anomalies),
                "total_items": total_items,
                "anomaly_rate": round(len(anomalies) / total_items, 4) if total_items > 0 else 0,
                "weighted_rate": round(anomaly_rate, 4),
                "by_severity": severity_counts
            }
        )
    
    # computes metric based on event coverage/density
    def _compute_coverage_metric(
        self, 
        events: List[Dict[str, Any]],
        from_ts: Optional[datetime],
        to_ts: Optional[datetime]
    ) -> ForensicMetricResult:
        if not events:
            return ForensicMetricResult(
                name="coverage",
                value=0.0,
                max_value=1.0,
                normalized_score=0.0,
                interpretation="No events in timeline",
                details={"event_count": 0}
            )
        
        # extract timestamps
        timestamps = []
        for e in events:
            ts = e.get("ts_start") or e.get("timestamp_start")
            if ts:
                if isinstance(ts, str):
                    try:
                        ts = datetime.fromisoformat(ts.replace("Z", "+00:00")).replace(tzinfo=None)
                    except:
                        continue
                timestamps.append(ts)
        
        if len(timestamps) < 2:
            return ForensicMetricResult(
                name="coverage",
                value=len(events),
                max_value=100,
                normalized_score=0.5,
                interpretation="Insufficient timestamps for coverage analysis",
                details={"event_count": len(events)}
            )
        
        # calculate time span
        time_start = from_ts or min(timestamps)
        time_end = to_ts or max(timestamps)
        time_span_hours = (time_end - time_start).total_seconds() / 3600
        
        if time_span_hours <= 0:
            time_span_hours = 1
        
        # events per hour
        events_per_hour = len(events) / time_span_hours
        
        # normalize: 1-50 events/hr is considered good coverage
        # <1 is sparse, >50 might indicate burst/log flooding
        if events_per_hour < 1:
            normalized_score = events_per_hour  # 0-1 for sparse
        elif events_per_hour <= 50:
            normalized_score = 1.0  # Optimal range
        else:
            # Penalize excessive density slightly (might indicate issues)
            normalized_score = max(0.7, 1.0 - (events_per_hour - 50) / 500)
        
        # interpretation
        if normalized_score >= 0.8:
            interpretation = "Good event coverage across timeline"
        elif normalized_score >= 0.5:
            interpretation = "Moderate coverage - some time periods may have sparse data"
        else:
            interpretation = "Sparse event coverage - significant gaps in timeline"
        
        return ForensicMetricResult(
            name="coverage",
            value=events_per_hour,
            max_value=50.0,
            normalized_score=round(normalized_score, 4),
            interpretation=interpretation,
            details={
                "event_count": len(events),
                "time_span_hours": round(time_span_hours, 2),
                "events_per_hour": round(events_per_hour, 4),
                "time_start": time_start.isoformat() if time_start else None,
                "time_end": time_end.isoformat() if time_end else None
            }
        )
    
    def _compute_diversity_metric(self, events: List[Dict[str, Any]]) -> ForensicMetricResult:
        if not events:
            return ForensicMetricResult(
                name="diversity",
                value=0,
                max_value=6,
                normalized_score=0.0,
                interpretation="No events to analyze",
                details={"source_count": 0}
            )
        
        # count unique sources
        sources = {}
        for e in events:
            src = e.get("source", "unknown")
            sources[src] = sources.get(src, 0) + 1
        
        num_sources = len(sources)
        
        # expected sources: mft, evtx, usn, prefetch, browser (5-6 types)
        expected_sources = 5
        normalized_score = min(num_sources / expected_sources, 1.0)
        
        # calculate source balance (entropy-like measure)
        total = sum(sources.values())
        if total > 0 and num_sources > 1:
            proportions = [c / total for c in sources.values()]
            entropy = -sum(p * math.log(p) for p in proportions if p > 0)
            max_entropy = math.log(num_sources)
            balance = entropy / max_entropy if max_entropy > 0 else 0
        else:
            balance = 0.0
        
        # adjust score by balance (diverse sources should be balanced)
        normalized_score = normalized_score * (0.5 + 0.5 * balance)
        
        # interpretation
        if num_sources >= 4:
            interpretation = f"Good source diversity ({num_sources} types) - well-corroborated timeline"
        elif num_sources >= 2:
            interpretation = f"Moderate diversity ({num_sources} types) - consider additional artefacts"
        else:
            interpretation = f"Limited diversity ({num_sources} type) - timeline relies on single source"
        
        return ForensicMetricResult(
            name="diversity",
            value=num_sources,
            max_value=expected_sources,
            normalized_score=round(normalized_score, 4),
            interpretation=interpretation,
            details={
                "source_count": num_sources,
                "sources": sources,
                "balance_score": round(balance, 4)
            }
        )
    
    def _compute_consistency_metric(
        self, 
        fusion_windows: List[Dict[str, Any]],
        anomalies: List[Dict[str, Any]]
    ) -> ForensicMetricResult:
        if not fusion_windows:
            return ForensicMetricResult(
                name="consistency",
                value=0.0,
                max_value=1.0,
                normalized_score=0.5,
                interpretation="No fusion data for consistency analysis",
                details={}
            )
        
        # count windows with outliers/conflicts
        windows_with_outliers = 0
        total_outliers = 0
        
        for w in fusion_windows:
            outliers = w.get("outliers", [])
            if outliers:
                windows_with_outliers += 1
                total_outliers += len(outliers)
        
        # count specific anomaly types that indicate inconsistency
        inconsistency_types = ["timestamp_sanity", "non_monotonic", "si_fn_mismatch", "gaps"]
        inconsistency_anomalies = sum(
            1 for a in anomalies 
            if a.get("kind", "").lower() in inconsistency_types
        )
        
        # calculate consistency score
        if len(fusion_windows) > 0:
            outlier_rate = windows_with_outliers / len(fusion_windows)
            normalized_score = 1.0 - outlier_rate
        else:
            normalized_score = 0.5
        
        # penalize for inconsistency anomalies
        if len(fusion_windows) > 0:
            inconsistency_rate = inconsistency_anomalies / len(fusion_windows)
            normalized_score = normalized_score * (1.0 - min(inconsistency_rate, 0.5))
        
        normalized_score = max(0.0, min(1.0, normalized_score))
        
        # interpretation
        if normalized_score >= 0.8:
            interpretation = "High internal consistency across artefacts"
        elif normalized_score >= 0.5:
            interpretation = "Moderate consistency - some conflicting timestamps"
        else:
            interpretation = "Low consistency - significant timestamp conflicts detected"
        
        return ForensicMetricResult(
            name="consistency",
            value=normalized_score,
            max_value=1.0,
            normalized_score=round(normalized_score, 4),
            interpretation=interpretation,
            details={
                "windows_with_outliers": windows_with_outliers,
                "total_outliers": total_outliers,
                "inconsistency_anomalies": inconsistency_anomalies,
                "outlier_rate": round(windows_with_outliers / len(fusion_windows), 4) if fusion_windows else 0
            }
        )
    
    # generates forensic recommendations based on metric scores
    def _generate_recommendations(
        self,
        confidence: ForensicMetricResult,
        anomaly: ForensicMetricResult,
        coverage: ForensicMetricResult,
        diversity: ForensicMetricResult,
        consistency: ForensicMetricResult
    ) -> List[str]:
        recommendations = []
        
        if confidence.normalized_score < 0.6:
            recommendations.append(
                "Low confidence in fused timestamps - consider collecting additional "
                "corroborating artefacts from external sources (network logs, cloud services)"
            )
        
        if anomaly.normalized_score < 0.6:
            recommendations.append(
                "High anomaly rate detected - investigate potential timeline manipulation "
                "or system clock issues before relying on timestamp evidence"
            )
        
        if coverage.normalized_score < 0.5:
            recommendations.append(
                "Sparse event coverage - timeline may have significant gaps; "
                "collect additional artefacts to fill missing time periods"
            )
        
        if diversity.normalized_score < 0.5:
            recommendations.append(
                "Limited source diversity - collect more artefact types (Event Logs, "
                "Browser History, Prefetch) to improve timeline reliability"
            )
        
        if consistency.normalized_score < 0.6:
            recommendations.append(
                "Timestamp inconsistencies detected between artefacts - "
                "carefully document conflicts for forensic report"
            )
        
        if not recommendations:
            recommendations.append(
                "Timeline integrity is within acceptable parameters for forensic analysis"
            )
        
        return recommendations
    
    def _filter_by_time(
        self, 
        windows: List[Dict[str, Any]], 
        from_ts: Optional[datetime],
        to_ts: Optional[datetime]
    ) -> List[Dict[str, Any]]:
        if not from_ts and not to_ts:
            return windows
        
        filtered = []
        for w in windows:
            t_start = self._parse_timestamp(w.get("t_start"))
            t_end = self._parse_timestamp(w.get("t_end"))
            
            if from_ts and t_end and t_end < from_ts:
                continue
            if to_ts and t_start and t_start > to_ts:
                continue
            
            filtered.append(w)
        
        return filtered

    def _filter_events_by_time(
        self,
        events: List[Dict[str, Any]],
        from_ts: Optional[datetime],
        to_ts: Optional[datetime]
    ) -> List[Dict[str, Any]]:
        if not from_ts and not to_ts:
            return events
        
        filtered = []
        for e in events:
            ts = self._parse_timestamp(e.get("ts_start") or e.get("timestamp_start"))
            
            if ts:
                if from_ts and ts < from_ts:
                    continue
                if to_ts and ts > to_ts:
                    continue
            
            filtered.append(e)
        
        return filtered
    
    def _parse_timestamp(self, value) -> Optional[datetime]:
        if value is None:
            return None
        if isinstance(value, datetime):
            return value
        if isinstance(value, str):
            try:
                return datetime.fromisoformat(value.replace("Z", "+00:00")).replace(tzinfo=None)
            except:
                return None
        return None
    
    # generates a reliability report per source type
    # shows which sources are contributing most reliably to the timeline
    def compute_source_reliability_report(
        self,
        events: List[Dict[str, Any]],
        fusion_windows: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        sources = {}
        
        # collect events by source
        for e in events:
            src = e.get("source", "unknown")
            if src not in sources:
                sources[src] = {
                    "event_count": 0,
                    "in_windows": 0,
                    "as_outlier": 0,
                    "reliability_prior": self.DEFAULT_SOURCE_RELIABILITY.get(src, 0.5)
                }
            sources[src]["event_count"] += 1
        
        # check fusion windows for source participation
        for w in fusion_windows:
            members = w.get("members", [])
            outliers = set(w.get("outliers", []))
            
            member_sources = set()
            for m in members:
                src = m.get("source", "unknown")
                member_sources.add(src)
                if src in sources:
                    sources[src]["in_windows"] += 1
                    if src in outliers:
                        sources[src]["as_outlier"] += 1
        
        # calculate reliability scores
        for src, data in sources.items():
            if data["in_windows"] > 0:
                outlier_rate = data["as_outlier"] / data["in_windows"]
                # Adjust reliability based on observed outlier rate
                observed_reliability = 1.0 - outlier_rate
                # Combine prior and observed
                data["observed_reliability"] = round(observed_reliability, 4)
                data["combined_reliability"] = round(
                    0.3 * data["reliability_prior"] + 0.7 * observed_reliability, 4
                )
            else:
                data["observed_reliability"] = None
                data["combined_reliability"] = data["reliability_prior"]
        
        # rank sources by combined reliability
        ranked = sorted(
            sources.items(),
            key=lambda x: x[1].get("combined_reliability", 0),
            reverse=True
        )
        
        return {
            "sources": dict(ranked),
            "most_reliable": ranked[0][0] if ranked else None,
            "least_reliable": ranked[-1][0] if ranked else None,
            "source_count": len(sources)
        }
