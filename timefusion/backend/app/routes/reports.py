# reports api routes for timefusion
# endpoints for generating and retrieving json, pdf, and csv forensic reports

from fastapi import APIRouter, Depends, Query, HTTPException, Response
from fastapi.responses import FileResponse, JSONResponse, HTMLResponse
from sqlalchemy.orm import Session
from typing import Optional
from datetime import datetime
import os
import tempfile

from ..database import SessionLocal
from ..services.reporting import ReportGenerator

router = APIRouter()


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# parses iso timestamp string to datetime
def parse_iso(s: Optional[str]):
    if not s:
        return None
    s = s.replace("Z", "+00:00")
    try:
        return datetime.fromisoformat(s)
    except Exception:
        return None


@router.post("/reports/generate-json")
def generate_json_report(
    host_id: str,
    case_name: str,
    case_id: str,
    examiner: Optional[str] = None,
    from_ts: Optional[str] = None,
    to_ts: Optional[str] = None,
    include_raw_events: bool = Query(default=False),
    include_raw_anomalies: bool = Query(default=True),
    include_raw_windows: bool = Query(default=True),
    db: Session = Depends(get_db)
):
    # generates comprehensive json report for a forensic case
    # returns structured json with case metadata, integrity score, metrics, and optional raw data
    generator = ReportGenerator(db)
    from_dt = parse_iso(from_ts)
    to_dt = parse_iso(to_ts)
    
    try:
        report = generator.generate_json_report(
            host_id=host_id,
            case_name=case_name,
            case_id=case_id,
            examiner=examiner,
            from_ts=from_dt,
            to_ts=to_dt,
            include_raw_events=include_raw_events,
            include_raw_anomalies=include_raw_anomalies,
            include_raw_windows=include_raw_windows
        )
        return report
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate report: {str(e)}")


@router.post("/reports/generate-pdf")
def generate_pdf_report(
    host_id: str,
    case_name: str,
    case_id: str,
    examiner: Optional[str] = None,
    from_ts: Optional[str] = None,
    to_ts: Optional[str] = None,
    db: Session = Depends(get_db)
):
    # generates pdf forensic report with case metadata, integrity score, charts, and timeline
    generator = ReportGenerator(db)
    from_dt = parse_iso(from_ts)
    to_dt = parse_iso(to_ts)
    
    try:
        pdf_bytes = generator.generate_pdf_report(
            host_id=host_id,
            case_name=case_name,
            case_id=case_id,
            examiner=examiner,
            from_ts=from_dt,
            to_ts=to_dt
        )
        
        # Return PDF as response
        filename = f"{case_id or 'report'}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.pdf"
        return Response(
            content=pdf_bytes,
            media_type="application/pdf",
            headers={
                "Content-Disposition": f"attachment; filename={filename}"
            }
        )
    except ImportError as e:
        raise HTTPException(
            status_code=500,
            detail="PDF generation unavailable. Install reportlab: pip install reportlab"
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate PDF: {str(e)}")


@router.post("/reports/save-json")
def save_json_report(
    host_id: str,
    case_name: str,
    output_filename: str,
    case_id: str,
    examiner: Optional[str] = None,
    from_ts: Optional[str] = None,
    to_ts: Optional[str] = None,
    include_raw_events: bool = Query(default=False),
    include_raw_anomalies: bool = Query(default=True),
    include_raw_windows: bool = Query(default=True),
    db: Session = Depends(get_db)
):
    # saves json report to server filesystem with timestamp appended to filename
    generator = ReportGenerator(db)
    from_dt = parse_iso(from_ts)
    to_dt = parse_iso(to_ts)
    
    try:
        report = generator.generate_json_report(
            host_id=host_id,
            case_name=case_name,
            case_id=case_id,
            examiner=examiner,
            from_ts=from_dt,
            to_ts=to_dt,
            include_raw_events=include_raw_events,
            include_raw_anomalies=include_raw_anomalies,
            include_raw_windows=include_raw_windows
        )
        
        # Save with timestamp
        saved_path = generator.save_json_report(report, output_filename, include_timestamp=True)
        
        return {
            "status": "success",
            "message": "Report saved successfully",
            "file_path": saved_path,
            "filename": os.path.basename(saved_path)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to save report: {str(e)}")


@router.post("/reports/generate-csv")
def generate_csv_report(
    host_id: str,
    case_name: str,
    case_id: str,
    examiner: Optional[str] = None,
    from_ts: Optional[str] = None,
    to_ts: Optional[str] = None,
    include_events: bool = Query(default=True),
    include_windows: bool = Query(default=True),
    include_anomalies: bool = Query(default=True),
    db: Session = Depends(get_db)
):
    # generates csv forensic report with metadata, confidence distribution, and data tables
    generator = ReportGenerator(db)
    from_dt = parse_iso(from_ts)
    to_dt = parse_iso(to_ts)
    
    try:
        csv_content = generator.generate_csv_report(
            host_id=host_id,
            case_name=case_name,
            case_id=case_id,
            examiner=examiner,
            from_ts=from_dt,
            to_ts=to_dt,
            include_events=include_events,
            include_windows=include_windows,
            include_anomalies=include_anomalies
        )
        
        # Return CSV as response
        filename = f"{case_id or 'report'}_{datetime.utcnow().strftime('%Y%m%d_%H%M%S')}.csv"
        return Response(
            content=csv_content,
            media_type="text/csv",
            headers={
                "Content-Disposition": f"attachment; filename={filename}"
            }
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate CSV: {str(e)}")

# returns full html content for direct display in the browser
@router.get("/reports/generate-html", response_class=HTMLResponse)
def generate_html_report(
    host_id: str,
    case_name: str,
    case_id: str,
    examiner: Optional[str] = None,
    from_ts: Optional[str] = None,
    to_ts: Optional[str] = None,
    db: Session = Depends(get_db)
):
    """
    Generate interactive HTML timeline report (M5 visualization).
    Returns full HTML content for direct display in the browser.
    """
    generator = ReportGenerator(db)
    from_dt = parse_iso(from_ts)
    to_dt = parse_iso(to_ts)
    try:
        html = generator.generate_html_report(
            host_id=host_id,
            case_name=case_name,
            case_id=case_id,
            examiner=examiner,
            from_ts=from_dt,
            to_ts=to_dt,
        )
        return HTMLResponse(content=html)
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to generate HTML: {str(e)}")


@router.post("/reports/save-pdf")
def save_pdf_report(
    host_id: str,
    case_name: str,
    output_filename: str,
    case_id: str,
    examiner: Optional[str] = None,
    from_ts: Optional[str] = None,
    to_ts: Optional[str] = None,
    db: Session = Depends(get_db)
):
    # saves pdf report to server filesystem with timestamp appended to filename
    generator = ReportGenerator(db)
    from_dt = parse_iso(from_ts)
    to_dt = parse_iso(to_ts)
    
    try:
        # Generate PDF to bytes
        pdf_bytes = generator.generate_pdf_report(
            host_id=host_id,
            case_name=case_name,
            case_id=case_id,
            examiner=examiner,
            from_ts=from_dt,
            to_ts=to_dt
        )
        
        # Save with timestamp
        saved_path = generator.save_pdf_report(pdf_bytes, output_filename, include_timestamp=True)
        
        return {
            "status": "success",
            "message": "PDF report saved successfully",
            "file_path": saved_path,
            "filename": os.path.basename(saved_path)
        }
    except ImportError as e:
        raise HTTPException(
            status_code=500,
            detail="PDF generation unavailable. Install reportlab: pip install reportlab"
        )
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to save PDF: {str(e)}")


@router.post("/reports/save-csv")
def save_csv_report(
    host_id: str,
    case_name: str,
    output_filename: str,
    case_id: str,
    examiner: Optional[str] = None,
    from_ts: Optional[str] = None,
    to_ts: Optional[str] = None,
    include_events: bool = Query(default=True),
    include_windows: bool = Query(default=True),
    include_anomalies: bool = Query(default=True),
    db: Session = Depends(get_db)
):
    # saves csv report to server filesystem with timestamp appended to filename
    generator = ReportGenerator(db)
    from_dt = parse_iso(from_ts)
    to_dt = parse_iso(to_ts)
    
    try:
        csv_content = generator.generate_csv_report(
            host_id=host_id,
            case_name=case_name,
            case_id=case_id,
            examiner=examiner,
            from_ts=from_dt,
            to_ts=to_dt,
            include_events=include_events,
            include_windows=include_windows,
            include_anomalies=include_anomalies
        )
        
        # Save with timestamp
        saved_path = generator.save_csv_report(csv_content, output_filename, include_timestamp=True)
        
        return {
            "status": "success",
            "message": "CSV report saved successfully",
            "file_path": saved_path,
            "filename": os.path.basename(saved_path)
        }
    except Exception as e:
        raise HTTPException(status_code=500, detail=f"Failed to save CSV: {str(e)}")


@router.get("/reports/list")
def list_saved_reports():
    # lists all saved reports in the reports directory with metadata
    # use reports directory relative to this file
    output_dir = os.path.join(os.path.dirname(__file__), '..', 'reports')
    
    if not os.path.exists(output_dir):
        return {"total": 0, "reports": []}
    
    reports = []
    for filename in os.listdir(output_dir):
        filepath = os.path.join(output_dir, filename)
        if os.path.isfile(filepath):
            stat = os.stat(filepath)
            
            # Determine file type
            if filename.endswith(".json"):
                file_type = "json"
            elif filename.endswith(".pdf"):
                file_type = "pdf"
            elif filename.endswith(".csv"):
                file_type = "csv"
            else:
                file_type = "other"
            
            reports.append({
                "filename": filename,
                "size_bytes": stat.st_size,
                "modified_at": datetime.fromtimestamp(stat.st_mtime).isoformat(),
                "file_type": file_type
            })
    
    # Sort by modified time, newest first
    reports.sort(key=lambda x: x["modified_at"], reverse=True)
    
    return {"total": len(reports), "reports": reports}


@router.get("/reports/download/{filename}")
def download_report(filename: str):
    # downloads a previously saved report file (json, pdf, or csv)
    # use reports directory relative to this file
    output_dir = os.path.join(os.path.dirname(__file__), '..', 'reports')
    filepath = os.path.join(output_dir, filename)
    
    if not os.path.exists(filepath):
        raise HTTPException(status_code=404, detail="Report file not found")
    
    # Determine media type
    if filename.endswith(".json"):
        media_type = "application/json"
    elif filename.endswith(".pdf"):
        media_type = "application/pdf"
    elif filename.endswith(".csv"):
        media_type = "text/csv"
    else:
        media_type = "application/octet-stream"
    
    return FileResponse(
        path=filepath,
        media_type=media_type,
        filename=filename
    )
