from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session
from typing import Optional
from datetime import datetime
from ..database import SessionLocal
from ..models import Event

router = APIRouter()

def get_db():
    db = SessionLocal()
    try: yield db
    finally: db.close()

def parse_iso(s: Optional[str]):
    if not s: return None
    s = s.replace("Z","")
    try: return datetime.fromisoformat(s)
    except Exception: return None

@router.get("/events")
def list_events(host_id: str,
                event_type: Optional[str] = None,
                from_ts: Optional[str] = None,
                to_ts: Optional[str] = None,
                page: int = 1, size: int = 100,
                db: Session = Depends(get_db)):
    q = db.query(Event).filter(Event.host_id == host_id)
    if event_type:
        q = q.filter(Event.event_type == event_type)
    start = parse_iso(from_ts); end = parse_iso(to_ts)
    if start: q = q.filter(Event.ts_start >= start)
    if end:   q = q.filter(Event.ts_start <= end)
    total = q.count()
    items = q.order_by(Event.ts_start.asc()).offset((page-1)*size).limit(size).all()

    def to_dict(e: Event):
        return {
            "event_id": e.event_id, "tf_id": e.tf_id, "source": e.source, "artifact": e.artifact,
            "host_id": e.host_id, "user": e.user, "path": e.path, "event_type": e.event_type,
            "description": e.description,
            "ts_start": e.ts_start.isoformat() if e.ts_start else None,
            "ts_end": e.ts_end.isoformat() if e.ts_end else None,
            "tz": e.tz, "attributes": e.event_attributes or {},
        }
    return {"total": total, "page": page, "size": size, "items": [to_dict(e) for e in items]}
