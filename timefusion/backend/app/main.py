from fastapi import FastAPI
from fastapi.templating import Jinja2Templates
from fastapi.staticfiles import StaticFiles
from pathlib import Path
from .database import init_db
from .routes.health import router as health_router
from .routes.ingest_tf import router as ingest_tf_router
from .routes.events import router as events_router
from .routes.anomalies import router as anomalies_router
from .routes.reports import router as reports_router
from .routes.fusion import router as fusion_router
from .routes.ui import router as ui_router
#from .routes.visualization import router as visualization_router

BASE_DIR = Path(__file__).resolve().parent
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))

app = FastAPI(
    title="TimeFusion",
    description="Digital Forensics Timeline Fusion and Analysis System",
    version="1.0.0",
    docs_url=None,
    redoc_url=None
)

init_db()

app.include_router(health_router, tags=["health"])
app.include_router(ingest_tf_router, tags=["ingest"])
app.include_router(events_router, tags=["events"])
app.include_router(anomalies_router, tags=["anomalies"])
app.include_router(fusion_router, tags=["fusion"])
#app.include_router(visualization_router, tags=["visualization"])
app.include_router(ui_router, tags=["ui"])
app.include_router(reports_router, tags=["reports"])