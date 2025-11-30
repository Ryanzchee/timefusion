from pathlib import Path
from fastapi import APIRouter, Request, Depends
from fastapi.responses import HTMLResponse
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session
from ..database import SessionLocal
from ..models import Event, Anomaly, FusionWindow

BASE_DIR = Path(__file__).resolve().parent.parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

router = APIRouter()
def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


@router.get("/", response_class=HTMLResponse)
def dashboard(
    request: Request,
    host_id: str = "HOST_DEMO",
    db: Session = Depends(get_db),
):
    # Queries for the selected host
    events_q = (
        db.query(Event)
        .filter(Event.host_id == host_id)
        .order_by(Event.event_id.desc())
    )
    anomalies_q = (
        db.query(Anomaly)
        .filter(Anomaly.host_id == host_id)
        .order_by(Anomaly.anomaly_id.desc())
    )
    windows_q = (
    db.query(FusionWindow)
    .filter(FusionWindow.host_id == host_id)
    .order_by(FusionWindow.id.desc())
    )
    events_count = events_q.count()
    anomalies_count = anomalies_q.count()
    windows_count = windows_q.count()

    events = events_q.limit(50).all()
    anomalies = anomalies_q.limit(50).all()
    windows = windows_q.limit(50).all()

    return templates.TemplateResponse(
        "dashboard.html",
        {
            "request": request,
            "host_id": host_id,
            "events_count": events_count,
            "anomalies_count": anomalies_count,
            "windows_count": windows_count,
            "events": events,
            "anomalies": anomalies,
            "windows": windows,
        },
    )
