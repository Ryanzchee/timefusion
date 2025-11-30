from fastapi import APIRouter, Depends, HTTPException, UploadFile, File, Form
from fastapi.responses import RedirectResponse
from sqlalchemy.orm import Session
from typing import List, Dict, Any
from datetime import datetime, timezone
from ..database import SessionLocal
from ..models import Event
import os
import tempfile

from timefusion.ingestion.parsers.evtx import EvtxParser
from timefusion.ingestion.parsers.mft_csv import MFTCSVParser
from timefusion.ingestion.parsers.usn_csv import USNCSVParser
from timefusion.ingestion.parsers.prefetch_csv import PrefetchCSVParser
from timefusion.ingestion.parsers.browser_history import (
    ChromeHistoryParser,
    EdgeHistoryParser,
    FirefoxHistoryParser,
)

router = APIRouter()

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()

from timefusion.utils.time import from_iso as _tf_from_iso
from .anomalies import detect_anomalies_for_host

def parse_iso(s: str):
    if not s:
        return None
    try:
        return _tf_from_iso(s)
    except Exception:
        try:
            dt = datetime.fromisoformat(s.replace("Z", ""))
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except Exception:
            for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M"):
                try:
                    dt = datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
                    return dt
                except Exception:
                    continue
            return None

@router.post("/ingest/timefusion")
def ingest_timefusion(items: List[Dict[str, Any]], db: Session = Depends(get_db)):
    if not items:
        raise HTTPException(status_code=400, detail="Empty batch")
    accepted = 0
    for e in items:
        def _has_volume_text(v: Any) -> bool:
            if isinstance(v, str):
                return "volume{" in v.lower()
            return False
        if _has_volume_text(e.get("path")) or _has_volume_text(e.get("description")):
            attrs = e.get("attributes") or {}
            if isinstance(attrs, dict) and any(_has_volume_text(attrs.get(k)) for k in ("exe_path", "path", "exe")):
                continue
            if _has_volume_text(e.get("path")) or _has_volume_text(e.get("description")):
                continue
        tf_id = e.get("id")
        if tf_id:
            exists = db.query(Event).filter(Event.tf_id == tf_id).first()
            if exists: continue
        row = Event(
            tf_id=tf_id,
            source=e.get("source"),
            artifact=e.get("artifact"),
            host_id=e.get("host"),
            user=e.get("user"),
            path=e.get("path"),
            event_type=e.get("event_type"),
            description=e.get("description"),
            ts_start=parse_iso(e.get("timestamp_start")),
            ts_end=parse_iso(e.get("timestamp_end")),
            tz=e.get("timezone"),
            event_attributes=e.get("attributes", {}),
            raw=e.get("raw", {}),
        )
        db.add(row); accepted += 1
    db.commit()
    # Run detection for provided host(s) via anomalies API logic
    host_ids = {e.get("host") for e in items if e.get("host")}
    total_inserted = 0
    for hid in host_ids:
        try:
            res = detect_anomalies_for_host(db, hid)
            total_inserted += int(res.get("inserted", 0))
        except Exception:
            continue

def _get_parser(artifact_type: str):
    mapping = {
        "evtx": EvtxParser,
        "mft_csv": MFTCSVParser,
        "usn_csv": USNCSVParser,
        "prefetch_csv": PrefetchCSVParser,
        "browser_chrome": ChromeHistoryParser,
        "browser_edge": EdgeHistoryParser,
        "browser_firefox": FirefoxHistoryParser,
    }
    return mapping.get(artifact_type)


@router.post("/ingest/upload")
async def ingest_upload(
    artifact_type: str = Form(...),
    host_id: str = Form(...),
    file: UploadFile = File(...),
    db: Session = Depends(get_db),
):
    parser_cls = _get_parser(artifact_type)
    if not parser_cls:
        raise HTTPException(status_code=400, detail="Unsupported artifact_type")
    
    # Check allowed extensions
    allowed_exts = {
        "evtx": [".evtx"],
        "prefetch_csv": [".csv"],
        "mft_csv": [".csv"],
        "usn_csv": [".csv"],
        "browser_chrome": [],
        "browser_edge": [],
        "browser_firefox": [".sqlite"],
    }

    suffix = os.path.splitext(file.filename or "")[1] or ""
    if artifact_type in allowed_exts and allowed_exts[artifact_type]:
        if suffix not in allowed_exts[artifact_type]:
            raise HTTPException(
                status_code=415,
                detail=f"Parser '{artifact_type}' only accepts files with extensions: {allowed_exts[artifact_type]}"
            )

    tmp = tempfile.NamedTemporaryFile(delete=False, suffix=suffix)
    try:
        while True:
            chunk = await file.read(1024 * 1024)
            if not chunk:
                break
            tmp.write(chunk)
        tmp.close()

        browser_parsers = ["browser_chrome", "browser_edge", "browser_firefox"]
        parser = parser_cls()
        # Auto-detect before parsing
        if artifact_type not in browser_parsers:
            if not parser.auto_detect(tmp.name):
                raise HTTPException(
                    status_code=415,
                    detail=f"Uploaded file does not match parser type '{artifact_type}'"
                )
        events = parser.parse(tmp.name, host=host_id)

        accepted = 0
        for evt in events:
            try:
                d = evt.to_dict()
            except Exception:
                d = evt
            def _has_volume_text(v: Any) -> bool:
                if isinstance(v, str):
                    return "volume{" in v.lower()
                return False
            if _has_volume_text(d.get("path")) or _has_volume_text(d.get("description")):
                attrs = d.get("attributes") or {}
                if isinstance(attrs, dict) and any(_has_volume_text(attrs.get(k)) for k in ("exe_path", "path", "exe")):
                    continue
                if _has_volume_text(d.get("path")) or _has_volume_text(d.get("description")):
                    continue

            tf_id = d.get("id")
            if tf_id:
                exists = db.query(Event).filter(Event.tf_id == tf_id).first()
                if exists:
                    continue

            row = Event(
                tf_id=tf_id,
                source=d.get("source"),
                artifact=d.get("artifact"),
                host_id=d.get("host"),
                user=d.get("user"),
                path=d.get("path"),
                event_type=d.get("event_type"),
                description=d.get("description"),
                ts_start=parse_iso(d.get("timestamp_start")),
                ts_end=parse_iso(d.get("timestamp_end")),
                tz=d.get("timezone"),
                event_attributes=d.get("attributes", {}),
                raw=d.get("raw", {}),
            )
            db.add(row)
            accepted += 1

        db.commit()
        # Trigger detection for this host via anomalies API logic
        try:
            detect_anomalies_for_host(db, host_id)
        except Exception:
            pass

     # === Run fusion engine ===
        try:
            from timefusion.fusion.fusion import run_fusion_from_records
            from ..models import FusionWindow, Anomaly

            # Collect all artefacts for this host from DB
            artefacts = []
            for e in db.query(Event).filter(Event.host_id == host_id).all():
                # Use raw if it exists, otherwise reconstruct minimal artefact
                raw = e.raw if isinstance(e.raw, dict) else {}
                artefacts.append({
                    "event_id": e.tf_id or raw.get("id"),
                    "event_name": e.event_type or raw.get("event_name") or "event",
                    "source": e.source,
                    "artifact": e.artifact,
                    "host": e.host_id,
                    "path": e.path,
                    "timestamp_start": e.ts_start.isoformat() if e.ts_start else None,
                    "timestamp_end": e.ts_end.isoformat() if e.ts_end else None,
                    "raw": raw,
                })

            # Collect all anomalies for this host
            anomalies = [
                a.as_dict() if hasattr(a, "as_dict") else a.__dict__
                for a in db.query(Anomaly).filter(Anomaly.host_id == host_id).all()
            ]

            # Run fusion with anomalies context
            fused_windows = run_fusion_from_records(artefacts, anomalies)

            # Store fusion results in the DB
            from ..models import FusionWindow
            for fw in fused_windows:
                db.add(
                    FusionWindow(
                        window_id=fw.get("window_id"),
                        host_id=host_id,
                        fused_ts_utc=fw.get("fused_ts_utc"),
                        ci_low_ms=fw.get("ci_low_ms"),
                        ci_high_ms=fw.get("ci_high_ms"),
                        confidence=fw.get("confidence"),
                        confidence_label=fw.get("confidence_label"),
                        per_source_weights=fw.get("per_source_weights"),
                        outliers=fw.get("outliers"),
                        members=fw.get("members"),
                        representative_event_id=fw.get("representative_event_id"),
                        representative_event_name=fw.get("representative_event_name"),
                        anomalies_detected=fw.get("anomalies_detected"),
                    )
                )

            db.commit()

            print(f"[+] M3 Fusion complete — {len(fused_windows)} windows stored for host {host_id}")

        except Exception as e:
            db.rollback()
            print(f"[!] Fusion failed for host {host_id}: {e}")

    except Exception as e:
        raise HTTPException(status_code=500, detail=str(e))
    finally:
        try:
            os.unlink(tmp.name)
        except Exception:
            pass  

    return RedirectResponse(url=f"/?host_id={host_id}", status_code=303)