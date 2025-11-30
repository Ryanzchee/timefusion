# report generator module
# generates structured forensic reports in pdf, json, and csv formats
# includes timeline bands, confidence scores, anomaly breakdowns, and case documentation

from typing import Dict, List, Any, Optional
from datetime import datetime
from io import BytesIO, StringIO
import json
import csv
import os

from .timeline import TimelineVisualizer, generate_timeline_html
from .metrics import ForensicMetrics, IntegrityGrade


# generates comprehensive forensic reports from timefusion analysis
# produces case-ready documentation suitable for legal proceedings
class ForensicReportGenerator:
    
    def __init__(self):
        self.timeline_viz = TimelineVisualizer()
        self.metrics = ForensicMetrics()
    
    # generates comprehensive json forensic report
    # returns complete json report structure with integrity score, timeline data, anomalies
    def generate_json_report(
        self,
        fusion_windows: List[Dict[str, Any]],
        events: List[Dict[str, Any]],
        anomalies: List[Dict[str, Any]],
        case_name: str,
        case_id: Optional[str] = None,
        host_id: Optional[str] = None,
        examiner: Optional[str] = None,
        notes: Optional[str] = None,
        include_raw_data: bool = False
    ) -> Dict[str, Any]:
        # compute integrity score
        integrity = self.metrics.compute_timeline_integrity_score(
            fusion_windows, events, anomalies
        )
        
        # generate timeline data
        timeline_data = self.timeline_viz.generate_timeline_data(
            fusion_windows, events, anomalies
        )
        
        # source reliability analysis
        source_reliability = self.metrics.compute_source_reliability_report(
            events, fusion_windows
        )
        
        # anomaly breakdown
        anomaly_breakdown = self._build_anomaly_breakdown(anomalies)
        
        # confidence distribution
        confidence_dist = self._build_confidence_distribution(fusion_windows)
        
        # build report
        report = {
            "report_metadata": {
                "report_type": "TimeFusion Forensic Timeline Report",
                "version": "1.0",
                "generated_at": datetime.utcnow().isoformat() + "Z",
                "generator": "TimeFusion v1.0 - M5 Analytics & Reporting"
            },
            "case_information": {
                "case_id": case_id or f"TF-{datetime.utcnow().strftime('%Y%m%d-%H%M%S')}",
                "case_name": case_name,
                "host_id": host_id,
                "examiner": examiner,
                "notes": notes,
                "analysis_period": timeline_data.get("timeline", {})
            },
            "executive_summary": {
                "integrity_score": integrity["integrity_score"],
                "integrity_percentage": integrity["integrity_percentage"],
                "grade": integrity["grade"],
                "grade_label": integrity["grade_label"],
                "total_events": integrity["total_events"],
                "total_fusion_windows": integrity["total_windows"],
                "total_anomalies": integrity["total_anomalies"],
                "key_findings": self._generate_key_findings(integrity, anomaly_breakdown),
                "recommendations": integrity["recommendations"]
            },
            "timeline_integrity": {
                "overall_score": integrity["integrity_score"],
                "component_breakdown": integrity["breakdown"],
                "interpretation": self._interpret_integrity(integrity)
            },
            "confidence_analysis": {
                "distribution": confidence_dist,
                "summary": timeline_data.get("summary", {})
            },
            "probable_timeline": {
                "bands": timeline_data.get("bands", []),
                "summary": timeline_data.get("summary", {})
            },
            "anomaly_analysis": {
                "total_anomalies": len(anomalies),
                "by_severity": anomaly_breakdown["by_severity"],
                "by_type": anomaly_breakdown["by_type"],
                "high_priority_anomalies": anomaly_breakdown["high_priority"]
            },
            "source_reliability": source_reliability,
            "timeline_bands": {
                "total_bands": len(timeline_data.get("bands", [])),
                "bands_with_conflicts": timeline_data.get("summary", {}).get("bands_with_conflicts", 0),
                "sample_bands": timeline_data.get("bands", [])[:20] if not include_raw_data else timeline_data.get("bands", [])
            }
        }
        
        # include raw data if requested
        if include_raw_data:
            report["raw_data"] = {
                "events": events,
                "fusion_windows": fusion_windows,
                "anomalies": anomalies
            }
        
        return report
    
    # generates pdf forensic report
    # returns pdf bytes or saves to file if output_path provided
    def generate_pdf_report(
        self,
        fusion_windows: List[Dict[str, Any]],
        events: List[Dict[str, Any]],
        anomalies: List[Dict[str, Any]],
        case_name: str,
        case_id: Optional[str] = None,
        host_id: Optional[str] = None,
        examiner: Optional[str] = None,
        output_path: Optional[str] = None
    ) -> bytes:
        try:
            from reportlab.lib import colors
            from reportlab.lib.pagesizes import letter, A4
            from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
            from reportlab.lib.units import inch
            from reportlab.platypus import (
                SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer,
                PageBreak, KeepTogether
            )
            from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_RIGHT
        except ImportError:
            raise ImportError(
                "PDF generation requires reportlab. Install with: pip install reportlab"
            )
        
        # Get data
        integrity = self.metrics.compute_timeline_integrity_score(
            fusion_windows, events, anomalies
        )
        timeline_data = self.timeline_viz.generate_timeline_data(
            fusion_windows, events, anomalies
        )
        anomaly_breakdown = self._build_anomaly_breakdown(anomalies)
        confidence_dist = self._build_confidence_distribution(fusion_windows)
        
        # create pdf
        buffer = BytesIO()
        doc = SimpleDocTemplate(
            buffer,
            pagesize=letter,
            rightMargin=72,
            leftMargin=72,
            topMargin=72,
            bottomMargin=72
        )
        
        elements = []
        styles = getSampleStyleSheet()
        
        # custom styles
        title_style = ParagraphStyle(
            'CustomTitle',
            parent=styles['Heading1'],
            fontSize=24,
            textColor=colors.HexColor('#1a1a2e'),
            spaceAfter=30,
            alignment=TA_CENTER
        )
        
        heading_style = ParagraphStyle(
            'CustomHeading',
            parent=styles['Heading2'],
            fontSize=14,
            textColor=colors.HexColor('#1a1a2e'),
            spaceBefore=20,
            spaceAfter=10
        )
        
        # title page
        elements.append(Spacer(1, 2*inch))
        elements.append(Paragraph("TIMEFUSION", title_style))
        elements.append(Paragraph("Forensic Timeline Analysis Report", styles['Heading2']))
        elements.append(Spacer(1, inch))
        
        # case info table
        case_data = [
            ["Case ID:", case_id or "N/A"],
            ["Case Name:", case_name],
            ["Host ID:", host_id or "N/A"],
            ["Examiner:", examiner or "N/A"],
            ["Generated:", datetime.utcnow().strftime("%Y-%m-%d %H:%M:%S UTC")]
        ]
        case_table = Table(case_data, colWidths=[2*inch, 4*inch])
        case_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
        ]))
        elements.append(case_table)
        elements.append(PageBreak())
        
        # executive summary
        elements.append(Paragraph("Executive Summary", heading_style))
        
        # integrity Score Box
        grade_color = {
            'A': colors.HexColor('#28a745'),
            'B': colors.HexColor('#5cb85c'),
            'C': colors.HexColor('#ffc107'),
            'D': colors.HexColor('#fd7e14'),
            'F': colors.HexColor('#dc3545')
        }.get(integrity['grade'], colors.gray)
        
        summary_data = [
            ["Timeline Integrity Score", f"{integrity['integrity_percentage']}%"],
            ["Grade", f"{integrity['grade']} ({integrity['grade_label']})"],
            ["Total Events Analyzed", str(integrity['total_events'])],
            ["Fusion Windows Created", str(integrity['total_windows'])],
            ["Anomalies Detected", str(integrity['total_anomalies'])]
        ]
        summary_table = Table(summary_data, colWidths=[3*inch, 2*inch])
        summary_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (0, -1), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, -1), 11),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 10),
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#f8f9fa')),
            ('TEXTCOLOR', (1, 0), (1, 0), grade_color),
            ('FONTNAME', (1, 0), (1, 1), 'Helvetica-Bold'),
            ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#dee2e6')),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
        ]))
        elements.append(summary_table)
        elements.append(Spacer(1, 20))
        
        # recommendations
        elements.append(Paragraph("Recommendations", heading_style))
        for rec in integrity['recommendations']:
            elements.append(Paragraph(f"• {rec}", styles['Normal']))
        elements.append(Spacer(1, 20))
        
        # confidence distribution
        elements.append(Paragraph("Confidence Distribution", heading_style))
        conf_data = [["Confidence Level", "Count", "Percentage"]]
        total_windows = sum(confidence_dist.values())
        for level in ["High", "Medium", "Low"]:
            count = confidence_dist.get(level, 0)
            pct = (count / total_windows * 100) if total_windows > 0 else 0
            conf_data.append([level, str(count), f"{pct:.1f}%"])
        
        conf_table = Table(conf_data, colWidths=[2*inch, 1.5*inch, 1.5*inch])
        conf_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a1a2e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
            ('BACKGROUND', (0, 1), (-1, 1), colors.HexColor('#d4edda')),
            ('BACKGROUND', (0, 2), (-1, 2), colors.HexColor('#fff3cd')),
            ('BACKGROUND', (0, 3), (-1, 3), colors.HexColor('#f8d7da')),
        ]))
        elements.append(conf_table)
        elements.append(PageBreak())

        # probable timeline bands (summary table)
        elements.append(Paragraph("Probable Timeline Bands", heading_style))
        bands = timeline_data.get("bands", [])
        band_rows = [["Band", "Start", "End", "Confidence", "Events", "Sources"]]
        def _fmt_ts(v):
            if v is None:
                return ""
            if isinstance(v, (int, float)):
                try:
                    return datetime.utcfromtimestamp(v/1000).strftime("%Y-%m-%d %H:%M:%S")
                except Exception:
                    return str(v)
            if isinstance(v, datetime):
                return v.strftime("%Y-%m-%d %H:%M:%S")
            if isinstance(v, str):
                try:
                    s = v.replace("Z", "+00:00")
                    dt = datetime.fromisoformat(s)
                    return dt.strftime("%Y-%m-%d %H:%M:%S")
                except Exception:
                    return v
            return str(v)
        for b in bands[:20]:
            start = _fmt_ts(b.get("t_start"))
            end = _fmt_ts(b.get("t_end"))
            conf = b.get('confidence', 0)
            try:
                conf_pct = f"{float(conf)*100:.1f}%"
            except Exception:
                conf_pct = str(conf)
            band_rows.append([
                b.get("band_id"),
                start,
                end,
                conf_pct,
                str(b.get("event_count", 0)),
                ", ".join(b.get("sources", []) or [])
            ])
        # git columns within available page width
        avail_w = doc.width
        band_table = Table(
            band_rows,
            colWidths=[
                0.12 * avail_w,  # band
                0.22 * avail_w,  # start
                0.22 * avail_w,  # end
                0.10 * avail_w,  # confidence
                0.08 * avail_w,  # events
                0.26 * avail_w,  # sources
            ],
        )
        band_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a1a2e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTSIZE', (0, 0), (-1, -1), 8),
            ('LEFTPADDING', (0, 0), (-1, -1), 6),
            ('RIGHTPADDING', (0, 0), (-1, -1), 6),
            ('WORDWRAP', (0, 0), (-1, -1), True),
            ('ALIGN', (1, 1), (2, -1), 'LEFT'),
            ('ALIGN', (3, 1), (4, -1), 'RIGHT'),
            ('TOPPADDING', (0, 0), (-1, -1), 4),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
            ('BOX', (0, 0), (-1, -1), 1, colors.HexColor('#343a40')),
            ('LINEBEFORE', (0, 0), (0, -1), 1, colors.HexColor('#343a40')),
            ('LINEAFTER', (-1, 0), (-1, -1), 1, colors.HexColor('#343a40')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ]))
        elements.append(band_table)
        elements.append(PageBreak())

        # anomaly analysis
        elements.append(Paragraph("Anomaly Analysis", heading_style))
        
        severity_data = [["Severity", "Count"]]
        for sev in ["critical", "high", "medium", "low"]:
            severity_data.append([sev.capitalize(), str(anomaly_breakdown["by_severity"].get(sev, 0))])
        
        severity_table = Table(severity_data, colWidths=[2*inch, 1.5*inch])
        severity_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a1a2e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTSIZE', (0, 0), (-1, -1), 10),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
        ]))
        elements.append(severity_table)
        elements.append(Spacer(1, 20))
        
        # high priority anomalies
        if anomaly_breakdown["high_priority"]:
            elements.append(Paragraph("High Priority Anomalies", heading_style))
            for anom in anomaly_breakdown["high_priority"][:10]:
                elements.append(Paragraph(
                    f"• [{anom.get('severity', 'N/A').upper()}] {anom.get('kind', 'Unknown')}: "
                    f"{anom.get('description', 'No description')}",
                    styles['Normal']
                ))
        elements.append(PageBreak())
        
        # integrity breakdown
        elements.append(Paragraph("Timeline Integrity Breakdown", heading_style))
        breakdown = integrity["breakdown"]
        breakdown_data = [["Component", "Score", "Weight", "Interpretation"]]
        for comp_name, comp_data in breakdown.items():
            breakdown_data.append([
                comp_name.capitalize(),
                f"{comp_data['score']:.2%}",
                f"{comp_data['weight']:.0%}",
                comp_data['interpretation'][:50] + "..." if len(comp_data['interpretation']) > 50 else comp_data['interpretation']
            ])
        
        breakdown_table = Table(breakdown_data, colWidths=[1.2*inch, 0.8*inch, 0.8*inch, 3.2*inch])
        breakdown_table.setStyle(TableStyle([
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#1a1a2e')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.white),
            ('FONTSIZE', (0, 0), (-1, -1), 9),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 8),
            ('GRID', (0, 0), (-1, -1), 0.5, colors.HexColor('#dee2e6')),
            ('VALIGN', (0, 0), (-1, -1), 'TOP'),
        ]))
        elements.append(breakdown_table)
        
        # footer
        elements.append(Spacer(1, inch))
        elements.append(Paragraph(
            "This report was generated by TimeFusion - Digital Forensics Timeline Fusion & Analytics",
            ParagraphStyle('Footer', parent=styles['Normal'], fontSize=8, textColor=colors.gray, alignment=TA_CENTER)
        ))
        
        # build pdf
        doc.build(elements)
        
        pdf_bytes = buffer.getvalue()
        buffer.close()
        
        if output_path:
            with open(output_path, 'wb') as f:
                f.write(pdf_bytes)
        
        return pdf_bytes
    
    # generates csv forensic report
    # returns csv content as string
    def generate_csv_report(
        self,
        fusion_windows: List[Dict[str, Any]],
        events: List[Dict[str, Any]],
        anomalies: List[Dict[str, Any]],
        case_name: str,
        case_id: Optional[str] = None,
        examiner: Optional[str] = None,
        include_events: bool = True,
        include_windows: bool = True,
        include_anomalies: bool = True
    ) -> str:
        output = StringIO()
        
        # header section
        integrity = self.metrics.compute_timeline_integrity_score(
            fusion_windows, events, anomalies
        )
        
        output.write("# TIMEFUSION FORENSIC REPORT\n")
        output.write(f"# Case: {case_name}\n")
        if case_id:
            output.write(f"# Case ID: {case_id}\n")
        if examiner:
            output.write(f"# Examiner: {examiner}\n")
        output.write(f"# Generated: {datetime.utcnow().isoformat()}Z\n")
        output.write(f"# Integrity Score: {integrity['integrity_percentage']}% ({integrity['grade_label']})\n")
        output.write(f"# Total Events: {integrity['total_events']}\n")
        output.write(f"# Total Windows: {integrity['total_windows']}\n")
        output.write(f"# Total Anomalies: {integrity['total_anomalies']}\n")
        output.write("\n")
        
        # events section
        if include_events and events:
            output.write("# EVENTS\n")
            writer = csv.DictWriter(output, fieldnames=[
                "event_id", "source", "artifact", "event_type", 
                "timestamp_start", "timestamp_end", "description", "host", "path"
            ])
            writer.writeheader()
            for e in events:
                writer.writerow({
                    "event_id": e.get("event_id") or e.get("id"),
                    "source": e.get("source"),
                    "artifact": e.get("artifact"),
                    "event_type": e.get("event_type"),
                    "timestamp_start": e.get("timestamp_start") or e.get("ts_start"),
                    "timestamp_end": e.get("timestamp_end") or e.get("ts_end"),
                    "description": e.get("description"),
                    "host": e.get("host") or e.get("host_id"),
                    "path": e.get("path")
                })
            output.write("\n")
        
        # fusion windows section
        if include_windows and fusion_windows:
            output.write("# FUSION WINDOWS\n")
            writer = csv.DictWriter(output, fieldnames=[
                "window_id", "t_start", "t_end", "confidence", "confidence_label",
                "event_count", "sources", "has_outliers"
            ])
            writer.writeheader()
            for w in fusion_windows:
                members = w.get("members", [])
                sources = list(set(m.get("source", "") for m in members))
                writer.writerow({
                    "window_id": w.get("window_id"),
                    "t_start": w.get("t_start") or w.get("ci_low_ms"),
                    "t_end": w.get("t_end") or w.get("ci_high_ms"),
                    "confidence": w.get("confidence"),
                    "confidence_label": w.get("confidence_label"),
                    "event_count": len(members),
                    "sources": "|".join(sources),
                    "has_outliers": len(w.get("outliers", [])) > 0
                })
            output.write("\n")
        
        # anomalies section
        if include_anomalies and anomalies:
            output.write("# ANOMALIES\n")
            writer = csv.DictWriter(output, fieldnames=[
                "anomaly_id", "event_id", "kind", "severity", "description", "detected_at"
            ])
            writer.writeheader()
            for a in anomalies:
                writer.writerow({
                    "anomaly_id": a.get("anomaly_id"),
                    "event_id": a.get("event_id"),
                    "kind": a.get("kind"),
                    "severity": a.get("severity"),
                    "description": a.get("description") or str(a.get("details", {})),
                    "detected_at": a.get("detected_at")
                })
        
        return output.getvalue()
    
    def generate_html_report(
        self,
        fusion_windows: List[Dict[str, Any]],
        events: List[Dict[str, Any]],
        anomalies: List[Dict[str, Any]],
        case_name: str,
        case_id: Optional[str] = None,
        examiner: Optional[str] = None
    ) -> str:
        # get all metrics and data
        integrity = self.metrics.compute_timeline_integrity_score(
            fusion_windows, events, anomalies
        )
        timeline_data = self.timeline_viz.generate_timeline_data(
            fusion_windows, events, anomalies
        )
        anomaly_breakdown = self._build_anomaly_breakdown(anomalies)
        
        # generate the main timeline html
        timeline_html = generate_timeline_html(timeline_data)
        
        # enhance with case information and integrity score
        case_section = f'''
        <div class="case-info" style="background: #1a1a2e; color: white; padding: 20px; margin-bottom: 20px; border-radius: 10px;">
            <h2 style="margin: 0 0 15px 0;">Case: {case_name}</h2>
            <div style="opacity: 0.85; margin-bottom: 10px;">Case ID: {case_id or 'N/A'} • Examiner: {examiner or 'N/A'}</div>
            <div style="display: grid; grid-template-columns: repeat(3, 1fr); gap: 20px;">
                <div>
                    <div style="font-size: 2.5rem; font-weight: bold;">{integrity['integrity_percentage']}%</div>
                    <div style="opacity: 0.8;">Integrity Score</div>
                </div>
                <div>
                    <div style="font-size: 2.5rem; font-weight: bold;">{integrity['grade']}</div>
                    <div style="opacity: 0.8;">{integrity['grade_label']}</div>
                </div>
                <div>
                    <div style="font-size: 2.5rem; font-weight: bold;">{integrity['total_anomalies']}</div>
                    <div style="opacity: 0.8;">Anomalies</div>
                </div>
            </div>
        </div>
        '''
        
        # insert case section after container div
        enhanced_html = timeline_html.replace(
            '<div class="header">',
            case_section + '<div class="header">'
        )
        
        return enhanced_html

    # builds anomaly breakdown by severity and type
    def _build_anomaly_breakdown(self, anomalies: List[Dict[str, Any]]) -> Dict[str, Any]:
        by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        by_type = {}
        high_priority = []
        
        for a in anomalies:
            # count by severity
            sev = a.get("severity", "medium").lower()
            if sev in by_severity:
                by_severity[sev] += 1
            
            # count by type
            kind = a.get("kind", "unknown")
            by_type[kind] = by_type.get(kind, 0) + 1
            
            # collect high priority
            if sev in ["critical", "high"]:
                high_priority.append({
                    "anomaly_id": a.get("anomaly_id"),
                    "kind": kind,
                    "severity": sev,
                    "description": a.get("description") or str(a.get("details", {}))[:200]
                })
        
        return {
            "by_severity": by_severity,
            "by_type": by_type,
            "high_priority": high_priority
        }
    
    # counts fusion windows by confidence level (high/medium/low)
    def _build_confidence_distribution(self, fusion_windows: List[Dict[str, Any]]) -> Dict[str, int]:
        dist = {"High": 0, "Medium": 0, "Low": 0}
        
        for w in fusion_windows:
            label = w.get("confidence_label", "")
            if label in dist:
                dist[label] += 1
            else:
                # compute from score
                score = w.get("confidence", 0.5)
                if score >= 0.7:
                    dist["High"] += 1
                elif score >= 0.4:
                    dist["Medium"] += 1
                else:
                    dist["Low"] += 1
        
        return dist
    
    # generates key findings for executive summary based on integrity and anomaly data
    def _generate_key_findings(
        self, 
        integrity: Dict[str, Any],
        anomaly_breakdown: Dict[str, Any]
    ) -> List[str]:
        findings = []
        
        # integrity finding
        if integrity["integrity_score"] >= 0.7:
            findings.append(
                f"Timeline integrity is {integrity['grade_label'].lower()} "
                f"({integrity['integrity_percentage']}%) - suitable for forensic analysis"
            )
        else:
            findings.append(
                f"Timeline integrity is {integrity['grade_label'].lower()} "
                f"({integrity['integrity_percentage']}%) - caution advised in interpretation"
            )
        
        # anomaly findings
        critical = anomaly_breakdown["by_severity"].get("critical", 0)
        high = anomaly_breakdown["by_severity"].get("high", 0)
        
        if critical > 0:
            findings.append(f"{critical} critical anomalies require immediate investigation")
        if high > 0:
            findings.append(f"{high} high-severity anomalies detected in timeline")
        
        if critical == 0 and high == 0:
            if integrity["total_anomalies"] == 0:
                findings.append("No anomalies detected - timeline appears clean")
            else:
                findings.append("All detected anomalies are medium or low severity")
        
        return findings
    
    # returns text interpretation of integrity score for report narrative
    def _interpret_integrity(self, integrity: Dict[str, Any]) -> str:
        score = integrity["integrity_score"]
        
        if score >= 0.85:
            return (
                "The timeline demonstrates excellent integrity with strong corroboration "
                "across multiple artefact sources. Timestamps can be relied upon with high confidence."
            )
        elif score >= 0.70:
            return (
                "The timeline shows good integrity with adequate corroboration. "
                "Most timestamps are reliable, though some uncertainty exists in specific areas."
            )
        elif score >= 0.50:
            return (
                "The timeline has fair integrity with notable gaps or inconsistencies. "
                "Timestamps should be verified against external sources where possible."
            )
        elif score >= 0.30:
            return (
                "The timeline has poor integrity with significant anomalies or conflicts. "
                "Timestamps may have been manipulated or affected by system issues."
            )
        else:
            return (
                "The timeline has critical integrity issues. Timestamp evidence should not be "
                "relied upon without extensive verification and corroboration from external sources."
            )
