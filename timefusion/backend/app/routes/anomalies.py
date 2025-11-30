from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List, Dict, Any, Optional
from datetime import datetime, timezone
from ..database import SessionLocal
from ..models import Anomaly, Event
import pandas as pd
from timefusion.detection.detection_base import DetectionContext
from timefusion.detection.engine import run_detection
from timefusion.utils.time import to_iso_utc

router = APIRouter()

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()

@router.post("/anomalies")
def post_anomalies(host_id: str, items: List[Dict[str, Any]], db: Session = Depends(get_db)):
    if not items:
        raise HTTPException(status_code=400, detail="Empty batch")
    for it in items:
        db.add(Anomaly(
            event_id=it.get("event_id"),
            host_id=host_id,
            kind=it.get("kind"),
            severity=it.get("severity"),
            details=it.get("details", {}),
            detected_at=datetime.now(timezone.utc).replace(microsecond=0)
        ))
    db.commit()
    return {"accepted": len(items)}

@router.get("/anomalies")
def get_anomalies(host_id: str, kind: Optional[str] = None, severity: Optional[str] = None, db: Session = Depends(get_db)):
    q = db.query(Anomaly).filter(Anomaly.host_id == host_id)
    if kind: q = q.filter(Anomaly.kind == kind)
    if severity: q = q.filter(Anomaly.severity == severity)
    rows = q.all()
    return {"total": len(rows), "items": [
        {"anomaly_id": a.anomaly_id, "event_id": a.event_id, "kind": a.kind, "severity": a.severity, "details": a.details}
        for a in rows
    ]}


def detect_anomalies_for_host(db: Session, host_id: str, rules: Optional[str] = None) -> Dict[str, Any]:
    rows = (
        db.query(Event)
        .filter(Event.host_id == host_id)
        .order_by(Event.ts_start.asc())
        .all()
    )
    if not rows:
        return {"generated": 0, "inserted": 0}

    records = []
    id_map: Dict[str, int] = {}
    for e in rows:
        rec = {
            "id": e.tf_id,
            "event_id": e.event_id,
            "source": e.source,
            "artifact": e.artifact,
            "host": e.host_id,
            "user": e.user,
            "path": e.path,
            "event_type": e.event_type,
            "description": e.description,
            "timestamp_start": to_iso_utc(e.ts_start) if e.ts_start else None,
            "timestamp_end": to_iso_utc(e.ts_end) if e.ts_end else None,
            "timezone": e.tz,
            "attributes": e.event_attributes or {},
            "raw": e.raw or {},
        }
        records.append(rec)
        if e.tf_id:
            id_map[str(e.tf_id)] = e.event_id
        if e.event_id is not None:
            id_map[str(e.event_id)] = e.event_id

    df = pd.DataFrame.from_records(records)
    ctx = DetectionContext(host=host_id)
    rule_ids = (
        [r.strip() for r in rules.split(",") if r.strip()] if rules else None
    )

    anomalies = run_detection(df, ctx=ctx, rule_ids=rule_ids)
    if not anomalies:
        return {"generated": 0, "inserted": 0}

    # Deduplicate by (kind, summary, first source ref) per host
    existing_rows = db.query(Anomaly).filter(Anomaly.host_id == host_id).all()
    existing_keys = set()
    for a in existing_rows:
        det = a.details or {}
        summ = det.get("summary")
        src0 = None
        try:
            srcs = det.get("sources") or []
            if srcs:
                v = srcs[0].get("event_id")
                src0 = str(v) if v is not None else None
        except Exception:
            src0 = None
        existing_keys.add((a.kind, summ, src0))

    inserted = 0
    for a in anomalies:
        details = a.to_dict()
        src0 = None
        srcs = details.get("sources") or []
        if srcs:
            v = srcs[0].get("event_id")
            src0 = str(v) if v is not None else None
        key = (a.anomaly_type, details.get("summary"), src0)
        if key in existing_keys:
            continue
        db_event_id = None
        if src0 is not None and src0 in id_map:
            db_event_id = id_map.get(src0)
        db.add(Anomaly(
            event_id=db_event_id,
            host_id=host_id,
            kind=a.anomaly_type,
            severity=a.severity,
            details=details,
            detected_at=datetime.now(timezone.utc).replace(microsecond=0),
        ))
        existing_keys.add(key)
        inserted += 1

    db.commit()
    return {"generated": len(anomalies), "inserted": inserted}


@router.post("/anomalies/detect")
def detect_route(host_id: str, rules: Optional[str] = None, db: Session = Depends(get_db)):
    return detect_anomalies_for_host(db, host_id, rules)
