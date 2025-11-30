# Runs the full forensic analysis pipeline.

from typing import Optional, List
from datetime import datetime
from sqlalchemy.orm import Session
from timefusion.visualization import ForensicMetrics, ForensicReportGenerator

def run_pipeline(
    db: Session,
    host_id: str, 
    case_name: str = "Automated Analysis",
    fusion_windows: List[dict] = None,
    events: List[dict] = None,
    anomalies: List[dict] = None
) -> dict:
    """
    Execute the analysis pipeline:
      - Calculate timeline integrity metrics
      - Produce the forensic report
    """
    fusion_windows = fusion_windows or []
    events = events or []
    anomalies = anomalies or []
    
    # Initialize metrics and reporting
    metrics = ForensicMetrics()
    reporter = ForensicReportGenerator()
    
    # Compute timeline integrity score
    integrity = metrics.compute_timeline_integrity_score(fusion_windows, events, anomalies)
    
    # Generate JSON report
    report = reporter.generate_json_report(
        fusion_windows=fusion_windows,
        events=events,
        anomalies=anomalies,
        case_name=case_name
    )
    
    # Return pipeline results
    return {
        "status": "complete",
        "host_id": host_id,
        "total_events": integrity["total_events"],
        "total_windows": integrity["total_windows"],
        "total_anomalies": integrity["total_anomalies"],
        "integrity_score": integrity["integrity_score"],
        "integrity_label": integrity["grade_label"],
        "report": report
    }