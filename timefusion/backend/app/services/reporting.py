from typing import Optional, List, Dict, Any
from pathlib import Path
from datetime import datetime
from sqlalchemy.orm import Session
from ..models import Event, Anomaly, FusionWindow
from timefusion.visualization.report_generator import ForensicReportGenerator

class ReportGenerator:
    def __init__(self, db: Session):
        self.db = db
        self.reporter = ForensicReportGenerator()

    def _events(self, host_id: str, from_dt: Optional[datetime], to_dt: Optional[datetime]) -> List[Dict[str, Any]]:
        q = self.db.query(Event).filter(Event.host_id == host_id)
        if from_dt:
            q = q.filter(Event.ts_start >= from_dt)
        if to_dt:
            q = q.filter(Event.ts_start <= to_dt)
        items = q.order_by(Event.ts_start.asc()).all()
        out = []
        for e in items:
            out.append({
                "event_id": e.event_id,
                "id": e.tf_id,
                "source": e.source,
                "artifact": e.artifact,
                "host": e.host_id,
                "user": e.user,
                "path": e.path,
                "event_type": e.event_type,
                "description": e.description,
                "timestamp_start": e.ts_start.isoformat() if e.ts_start else None,
                "timestamp_end": e.ts_end.isoformat() if e.ts_end else None,
                "tz": e.tz,
                "attributes": e.event_attributes or {},
            })
        return out

    def _windows(self, host_id: str, from_dt: Optional[datetime], to_dt: Optional[datetime]) -> List[Dict[str, Any]]:
        q = self.db.query(FusionWindow).filter(FusionWindow.host_id == host_id)
        items = q.order_by(FusionWindow.fused_ts_utc.asc()).all()
        out = []
        for w in items:
            out.append({
                "window_id": w.window_id,
                "host_id": w.host_id,
                "fused_ts_utc": w.fused_ts_utc,
                "ci_low_ms": w.ci_low_ms,
                "ci_high_ms": w.ci_high_ms,
                "confidence": w.confidence,
                "confidence_label": w.confidence_label,
                "per_source_weights": w.per_source_weights or {},
                "outliers": w.outliers or [],
                "members": w.members or [],
                "representative_event_id": w.representative_event_id,
                "representative_event_name": w.representative_event_name,
                "anomalies_detected": w.anomalies_detected or [],
            })
        return out

    def _anomalies(self, host_id: str, from_dt: Optional[datetime], to_dt: Optional[datetime]) -> List[Dict[str, Any]]:
        q = self.db.query(Anomaly).filter(Anomaly.host_id == host_id)
        items = q.order_by(Anomaly.detected_at.asc()).all()
        out = []
        for a in items:
            out.append({
                "anomaly_id": a.anomaly_id,
                "event_id": a.event_id,
                "kind": a.kind,
                "severity": a.severity,
                "details": a.details or {},
                "detected_at": a.detected_at.isoformat() if a.detected_at else None,
            })
        return out

    def generate_json_report(self, host_id: str, case_name: str, case_id: Optional[str] = None,
                             examiner: Optional[str] = None,
                             from_ts: Optional[datetime] = None, to_ts: Optional[datetime] = None,
                             include_raw_events: bool = False, include_raw_anomalies: bool = True,
                             include_raw_windows: bool = True) -> Dict[str, Any]:
        events = self._events(host_id, from_ts, to_ts)
        windows = self._windows(host_id, from_ts, to_ts)
        anomalies = self._anomalies(host_id, from_ts, to_ts)
        include_raw = bool(include_raw_events or include_raw_anomalies or include_raw_windows)
        return self.reporter.generate_json_report(
            fusion_windows=windows,
            events=events,
            anomalies=anomalies,
            case_name=case_name,
            case_id=case_id,
            host_id=host_id,
            examiner=examiner,
            include_raw_data=include_raw,
        )

    def generate_pdf_report(self, host_id: str, case_name: str, case_id: Optional[str] = None,
                            examiner: Optional[str] = None,
                            from_ts: Optional[datetime] = None, to_ts: Optional[datetime] = None) -> bytes:
        events = self._events(host_id, from_ts, to_ts)
        windows = self._windows(host_id, from_ts, to_ts)
        anomalies = self._anomalies(host_id, from_ts, to_ts)
        return self.reporter.generate_pdf_report(
            fusion_windows=windows,
            events=events,
            anomalies=anomalies,
            case_name=case_name,
            case_id=case_id,
            host_id=host_id,
            examiner=examiner,
        )

    def generate_csv_report(self, host_id: str, case_name: str, case_id: Optional[str] = None,
                            examiner: Optional[str] = None,
                            from_ts: Optional[datetime] = None, to_ts: Optional[datetime] = None,
                            include_events: bool = True, include_windows: bool = True,
                            include_anomalies: bool = True) -> str:
        events = self._events(host_id, from_ts, to_ts)
        windows = self._windows(host_id, from_ts, to_ts)
        anomalies = self._anomalies(host_id, from_ts, to_ts)
        return self.reporter.generate_csv_report(
            fusion_windows=windows,
            events=events,
            anomalies=anomalies,
            case_name=case_name,
            case_id=case_id,
            examiner=examiner,
            include_events=include_events,
            include_windows=include_windows,
            include_anomalies=include_anomalies,
        )

    def generate_html_report(self, host_id: str, case_name: str, case_id: Optional[str] = None,
                             examiner: Optional[str] = None,
                             from_ts: Optional[datetime] = None, to_ts: Optional[datetime] = None) -> str:
        events = self._events(host_id, from_ts, to_ts)
        windows = self._windows(host_id, from_ts, to_ts)
        anomalies = self._anomalies(host_id, from_ts, to_ts)
        return self.reporter.generate_html_report(
            fusion_windows=windows,
            events=events,
            anomalies=anomalies,
            case_name=case_name,
            case_id=case_id,
            examiner=examiner,
        )

    def save_json_report(self, report: Dict[str, Any], filename: str, include_timestamp: bool = True) -> str:
        base = Path(__file__).resolve().parent.parent / "reports"
        base.mkdir(parents=True, exist_ok=True)
        name = Path(filename).stem
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S") if include_timestamp else ""
        out = base / (f"{name}_{ts}.json" if ts else f"{name}.json")
        out.write_text(__import__("json").dumps(report, indent=2))
        return str(out)

    def save_pdf_report(self, pdf_bytes: bytes, filename: str, include_timestamp: bool = True) -> str:
        base = Path(__file__).resolve().parent.parent / "reports"
        base.mkdir(parents=True, exist_ok=True)
        name = Path(filename).stem
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S") if include_timestamp else ""
        out = base / (f"{name}_{ts}.pdf" if ts else f"{name}.pdf")
        out.write_bytes(pdf_bytes)
        return str(out)

    def save_csv_report(self, csv_content: str, filename: str, include_timestamp: bool = True) -> str:
        base = Path(__file__).resolve().parent.parent / "reports"
        base.mkdir(parents=True, exist_ok=True)
        name = Path(filename).stem
        ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S") if include_timestamp else ""
        out = base / (f"{name}_{ts}.csv" if ts else f"{name}.csv")
        out.write_text(csv_content)
        return str(out)