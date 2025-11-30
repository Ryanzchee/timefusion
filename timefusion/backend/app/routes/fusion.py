from fastapi import APIRouter, Depends, HTTPException
from sqlalchemy.orm import Session
from typing import List, Dict, Any
from ..database import SessionLocal
from ..models import FusionWindow
from timefusion.fusion.fusion import run_fusion_from_records

router = APIRouter()

def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.post("/fuse/timefusion")
def fuse_timefusion(
    artefacts: List[Dict[str, Any]],
    anomalies: List[Dict[str, Any]] = [],
    db: Session = Depends(get_db),
):
    
    if not artefacts:
        raise HTTPException(status_code=400, detail="No artefacts provided")

    try:
        fused_events = run_fusion_from_records(artefacts, anomalies)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Fusion error: {str(e)}")

    saved = 0
    for f in fused_events:
        host = None
        if f.get("members") and isinstance(f["members"], list):
            host = f["members"][0].get("host", "HOST_UNKNOWN")

        db_row = FusionWindow(
            window_id=f.get("window_id"),
            host_id=host,
            fused_ts_utc=f.get("fused_ts_utc"),
            ci_low_ms=f.get("ci_low_ms"),
            ci_high_ms=f.get("ci_high_ms"),
            confidence=f.get("confidence"),
            confidence_label=f.get("confidence_label"),
            per_source_weights=f.get("per_source_weights"),
            outliers=f.get("outliers"),
            members=f.get("members"),
            representative_event_id=f.get("representative_event_id"),
            representative_event_name=f.get("representative_event_name"),
            anomalies_detected=f.get("anomalies_detected"),
        )
        db.add(db_row)
        saved += 1

    db.commit()
    return {"fused": saved, "windows": fused_events}
