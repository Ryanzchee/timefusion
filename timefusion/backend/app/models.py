from sqlalchemy.orm import declarative_base
from sqlalchemy import Column, Integer, String, DateTime, Float, JSON, ForeignKey, Index

Base = declarative_base()

class Artefact(Base):
    __tablename__ = "artefacts"
    artefact_id = Column(Integer, primary_key=True)
    host_id = Column(String, index=True)
    source_type = Column(String)
    path = Column(String)
    content_hash = Column(String, index=True)
    parser_version = Column(String)
    parsed_at = Column(DateTime)
    provenance = Column(JSON)

class Event(Base):
    __tablename__ = "events"
    event_id = Column(Integer, primary_key=True)
    tf_id = Column(String, index=True)  
    source = Column(String)
    artifact = Column(String)
    host_id = Column(String, index=True)
    user = Column(String)
    path = Column(String)
    event_type = Column(String)
    description = Column(String)
    ts_start = Column(DateTime, index=True)
    ts_end = Column(DateTime, index=True)
    tz = Column(String)
    event_attributes = Column(JSON)
    raw = Column(JSON)

Index("ix_events_host_start", Event.host_id, Event.ts_start)

class Anomaly(Base):
    __tablename__ = "anomalies"
    anomaly_id = Column(Integer, primary_key=True)
    event_id = Column(Integer, ForeignKey("events.event_id"), nullable=True)
    host_id = Column(String, index=True)
    kind = Column(String)
    severity = Column(String)
    details = Column(JSON)
    detected_at = Column(DateTime)

class FusionWindow(Base):
    __tablename__ = "fusion_windows"

    id = Column(Integer, primary_key=True)
    window_id = Column(String, index=True)
    host_id = Column(String, index=True)

    fused_ts_utc = Column(Float)  
    ci_low_ms = Column(Float)     
    ci_high_ms = Column(Float)    

    confidence = Column(Float)
    confidence_label = Column(String)

    per_source_weights = Column(JSON)
    outliers = Column(JSON)
    members = Column(JSON)

    representative_event_id = Column(String)
    representative_event_name = Column(String)

    anomalies_detected = Column(JSON)