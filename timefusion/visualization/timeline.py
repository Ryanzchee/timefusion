# timeline visualization module
# generates interactive timeline data structures showing events as time bands
# with confidence scores, supporting/contradicting artefacts, and anomaly markers

from typing import Dict, List, Any, Optional, Tuple
from datetime import datetime, timedelta
from dataclasses import dataclass, asdict
from enum import Enum
import json


class ConfidenceLevel(Enum):
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    
    @classmethod
    def from_score(cls, score: float) -> "ConfidenceLevel":
        if score >= 0.7:
            return cls.HIGH
        elif score >= 0.4:
            return cls.MEDIUM
        return cls.LOW


# represents a time band on the forensic timeline
@dataclass
class TimelineBand:
    band_id: str
    t_start: datetime
    t_end: datetime
    confidence: float
    confidence_label: str
    event_count: int
    sources: List[str]
    primary_description: str
    supporting_artefacts: List[Dict[str, Any]]
    contradicting_artefacts: List[Dict[str, Any]]
    anomalies: List[Dict[str, Any]]
    metadata: Dict[str, Any]
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "band_id": self.band_id,
            "t_start": self.t_start.isoformat() + "Z" if self.t_start else None,
            "t_end": self.t_end.isoformat() + "Z" if self.t_end else None,
            "duration_seconds": (self.t_end - self.t_start).total_seconds() if self.t_start and self.t_end else 0,
            "confidence": self.confidence,
            "confidence_label": self.confidence_label,
            "event_count": self.event_count,
            "sources": self.sources,
            "primary_description": self.primary_description,
            "supporting_artefacts": self.supporting_artefacts,
            "contradicting_artefacts": self.contradicting_artefacts,
            "anomalies": self.anomalies,
            "has_conflicts": len(self.contradicting_artefacts) > 0 or len(self.anomalies) > 0,
            "metadata": self.metadata
        }


# represents a point marker on the timeline (e.g., anomaly detection point)
@dataclass 
class TimelineMarker:
    marker_id: str
    timestamp: datetime
    marker_type: str  # "anomaly", "event", "boundary"
    severity: str
    description: str
    related_band_id: Optional[str]
    metadata: Dict[str, Any]
    
    def to_dict(self) -> Dict[str, Any]:
        return {
            "marker_id": self.marker_id,
            "timestamp": self.timestamp.isoformat() + "Z" if self.timestamp else None,
            "marker_type": self.marker_type,
            "severity": self.severity,
            "description": self.description,
            "related_band_id": self.related_band_id,
            "metadata": self.metadata
        }


# generates timeline visualization data from fusion windows and events
# output is suitable for rendering with plotly, d3.js, or similar viz libraries
class TimelineVisualizer:
    
    def __init__(self):
        self.source_colors = {
            "mft": "#3498db",
            "evtx": "#e74c3c",
            "usn": "#2ecc71", 
            "prefetch": "#9b59b6",
            "browser": "#f39c12",
            "chrome": "#f39c12",
            "firefox": "#ff6b6b",
            "edge": "#00d4ff"
        }
        
        self.severity_colors = {
            "critical": "#dc3545",
            "high": "#fd7e14",
            "medium": "#ffc107",
            "low": "#28a745"
        }
    
    # generates complete timeline visualization data
    # returns dict with bands, markers, tracks, and metadata for rendering
    def generate_timeline_data(
        self,
        fusion_windows: List[Dict[str, Any]],
        events: List[Dict[str, Any]] = None,
        anomalies: List[Dict[str, Any]] = None,
        group_by_source: bool = False
    ) -> Dict[str, Any]:
        events = events or []
        anomalies = anomalies or []
        
        # build time bands from fusion windows
        bands = self._build_time_bands(fusion_windows, events, anomalies)
        
        # build markers for anomalies and key events
        markers = self._build_markers(anomalies, bands)
        
        # calculate timeline bounds
        all_times = []
        for band in bands:
            if band.t_start:
                all_times.append(band.t_start)
            if band.t_end:
                all_times.append(band.t_end)
        
        if all_times:
            timeline_start = min(all_times)
            timeline_end = max(all_times)
        else:
            timeline_start = datetime.utcnow()
            timeline_end = datetime.utcnow()
        
        # build tracks (grouped by source if requested)
        if group_by_source:
            tracks = self._build_source_tracks(bands, events)
        else:
            tracks = [{"track_id": "main", "name": "Timeline", "bands": [b.band_id for b in bands]}]
        
        # compute summary statistics
        summary = self._compute_timeline_summary(bands, markers, events, anomalies)
        
        return {
            "timeline": {
                "start": timeline_start.isoformat() + "Z",
                "end": timeline_end.isoformat() + "Z",
                "duration_hours": (timeline_end - timeline_start).total_seconds() / 3600
            },
            "bands": [b.to_dict() for b in bands],
            "markers": [m.to_dict() for m in markers],
            "tracks": tracks,
            "summary": summary,
            "visualization_config": {
                "source_colors": self.source_colors,
                "severity_colors": self.severity_colors,
                "default_zoom_hours": 24
            }
        }
    
    # converts fusion windows to timeline bands with enrichment
    def _build_time_bands(
        self,
        fusion_windows: List[Dict[str, Any]],
        events: List[Dict[str, Any]],
        anomalies: List[Dict[str, Any]]
    ) -> List[TimelineBand]:
        bands = []
        
        # create event lookup by id for quick access
        event_lookup = {}
        for e in events:
            eid = e.get("event_id") or e.get("id")
            if eid:
                event_lookup[str(eid)] = e
        
        # create anomaly lookup by event_id
        anomaly_by_event = {}
        for a in anomalies:
            eid = a.get("event_id")
            if eid:
                if eid not in anomaly_by_event:
                    anomaly_by_event[eid] = []
                anomaly_by_event[eid].append(a)
        
        for i, window in enumerate(fusion_windows):
            window_id = window.get("window_id") or f"band-{i+1:05d}"
            
            # parse timestamps
            t_start = self._parse_timestamp(window.get("t_start") or window.get("ci_low_ms"))
            t_end = self._parse_timestamp(window.get("t_end") or window.get("ci_high_ms"))
            
            # get confidence
            confidence = float(window.get("confidence", 0.5))
            confidence_label = window.get("confidence_label") or ConfidenceLevel.from_score(confidence).value
            
            # get members/events in this window
            members = window.get("members", [])
            event_count = len(members)
            
            # extract sources from members
            sources = list(set(m.get("source", "unknown") for m in members))
            
            # build supporting and contradicting artefacts lists
            supporting = []
            contradicting = []
            band_anomalies = []
            
            # check each member for anomalies and classify
            outliers = set(window.get("outliers", []))
            
            for member in members:
                member_source = member.get("source", "unknown")
                member_id = member.get("event_id") or member.get("id")
                
                artefact_info = {
                    "event_id": member_id,
                    "source": member_source,
                    "artifact": member.get("artifact", member_source),
                    "timestamp": member.get("timestamp_start"),
                    "description": (member.get("description") or ""),
                    "reliability": member.get("reliability_prior", 0.5)
                }
                
                # check if this source is an outlier
                if member_source in outliers:
                    contradicting.append(artefact_info)
                else:
                    supporting.append(artefact_info)
                
                # check for anomalies on this event
                if member_id and str(member_id) in anomaly_by_event:
                    for anom in anomaly_by_event[str(member_id)]:
                        band_anomalies.append({
                            "anomaly_id": anom.get("anomaly_id"),
                            "kind": anom.get("kind"),
                            "severity": anom.get("severity"),
                            "description": anom.get("description") or anom.get("details", {}).get("summary", "")
                        })
            
            # get primary description from first member
            primary_desc = ""
            if members:
                primary_desc = (members[0].get("description") or "")
                if len(members) > 1:
                    primary_desc += f" (+{len(members)-1} more events)"
            
            # build metadata
            metadata = {
                "rationale": window.get("rationale", {}),
                "per_source_weights": window.get("per_source_weights", {}),
                "fused_timestamp_ms": window.get("fused_ts_utc")
            }
            
            band = TimelineBand(
                band_id=window_id,
                t_start=t_start,
                t_end=t_end,
                confidence=confidence,
                confidence_label=confidence_label,
                event_count=event_count,
                sources=sources,
                primary_description=primary_desc,
                supporting_artefacts=supporting,
                contradicting_artefacts=contradicting,
                anomalies=band_anomalies,
                metadata=metadata
            )
            bands.append(band)
        
        return bands
    
    # builds timeline markers for anomalies and key points
    def _build_markers(
        self,
        anomalies: List[Dict[str, Any]],
        bands: List[TimelineBand]
    ) -> List[TimelineMarker]:
        markers = []
        
        # create band lookup for relating markers to bands
        # (requires event-to-band mapping which we need from the data)
        
        for i, anomaly in enumerate(anomalies):
            marker_id = f"marker-{i+1:05d}"
            
            # try to get timestamp from anomaly or related event
            timestamp = self._parse_timestamp(anomaly.get("detected_at"))
            if not timestamp:
                # use current time as fallback
                timestamp = datetime.utcnow()
            
            marker = TimelineMarker(
                marker_id=marker_id,
                timestamp=timestamp,
                marker_type="anomaly",
                severity=anomaly.get("severity", "medium"),
                description=anomaly.get("description") or anomaly.get("kind", "Unknown anomaly"),
                related_band_id=None,  # would need event-to-band mapping
                metadata={
                    "anomaly_id": anomaly.get("anomaly_id"),
                    "kind": anomaly.get("kind"),
                    "event_id": anomaly.get("event_id"),
                    "details": anomaly.get("details", {})
                }
            )
            markers.append(marker)
        
        return markers
    
    # builds separate tracks for each source type
    def _build_source_tracks(
        self,
        bands: List[TimelineBand],
        events: List[Dict[str, Any]]
    ) -> List[Dict[str, Any]]:
        # collect all sources
        all_sources = set()
        for band in bands:
            all_sources.update(band.sources)
        for event in events:
            all_sources.add(event.get("source", "unknown"))
        
        tracks = []
        for source in sorted(all_sources):
            # find bands that include this source
            source_bands = [b.band_id for b in bands if source in b.sources]
            
            tracks.append({
                "track_id": f"track-{source}",
                "name": source.upper(),
                "source": source,
                "color": self.source_colors.get(source, "#666666"),
                "bands": source_bands,
                "event_count": len([e for e in events if e.get("source") == source])
            })
        
        return tracks
    
    # computes summary statistics for the timeline
    def _compute_timeline_summary(
        self,
        bands: List[TimelineBand],
        markers: List[TimelineMarker],
        events: List[Dict[str, Any]],
        anomalies: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        # confidence distribution
        confidence_dist = {"High": 0, "Medium": 0, "Low": 0}
        confidence_scores = []
        
        for band in bands:
            label = band.confidence_label
            if label in confidence_dist:
                confidence_dist[label] += 1
            confidence_scores.append(band.confidence)
        
        # anomaly severity distribution
        severity_dist = {"critical": 0, "high": 0, "medium": 0, "low": 0}
        for anomaly in anomalies:
            sev = anomaly.get("severity", "medium").lower()
            if sev in severity_dist:
                severity_dist[sev] += 1
        
        # source distribution
        source_dist = {}
        for event in events:
            src = event.get("source", "unknown")
            source_dist[src] = source_dist.get(src, 0) + 1
        
        # conflict statistics
        bands_with_conflicts = sum(1 for b in bands if b.contradicting_artefacts or b.anomalies)
        
        avg_confidence = sum(confidence_scores) / len(confidence_scores) if confidence_scores else 0
        
        return {
            "total_bands": len(bands),
            "total_events": len(events),
            "total_anomalies": len(anomalies),
            "total_markers": len(markers),
            "bands_with_conflicts": bands_with_conflicts,
            "conflict_rate": bands_with_conflicts / len(bands) if bands else 0,
            "average_confidence": round(avg_confidence, 4),
            "confidence_distribution": confidence_dist,
            "severity_distribution": severity_dist,
            "source_distribution": source_dist
        }
    
    # parses various timestamp formats to datetime
    def _parse_timestamp(self, value) -> Optional[datetime]:
        if value is None:
            return None
        
        if isinstance(value, datetime):
            return value
        
        if isinstance(value, (int, float)):
            # Assume milliseconds since epoch
            try:
                return datetime.utcfromtimestamp(value / 1000)
            except (ValueError, OSError):
                return None
        
        if isinstance(value, str):
            # Try ISO format
            try:
                value = value.replace("Z", "+00:00")
                return datetime.fromisoformat(value).replace(tzinfo=None)
            except ValueError:
                pass
            
            # Try common formats
            for fmt in ["%Y-%m-%dT%H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"]:
                try:
                    return datetime.strptime(value[:len(fmt)+2], fmt)
                except ValueError:
                    continue
        
        return None
    
    # converts timeline data to plotly-compatible format for interactive viz
    # returns data structure suitable for plotly timeline/gantt charts
    def generate_plotly_data(
        self,
        timeline_data: Dict[str, Any]
    ) -> Dict[str, Any]:
        bands = timeline_data.get("bands", [])
        
        # build traces for plotly
        traces = []
        
        # group bands by confidence level for coloring
        for level, color in [("High", "#28a745"), ("Medium", "#ffc107"), ("Low", "#dc3545")]:
            level_bands = [b for b in bands if b.get("confidence_label") == level]
            
            if level_bands:
                trace = {
                    "type": "scatter",
                    "mode": "lines",
                    "name": f"{level} Confidence",
                    "x": [],
                    "y": [],
                    "text": [],
                    "hoverinfo": "text",
                    "line": {"color": color, "width": 20}
                }
                
                for i, band in enumerate(level_bands):
                    trace["x"].extend([band.get("t_start"), band.get("t_end"), None])
                    trace["y"].extend([i, i, None])
                    trace["text"].extend([
                        f"Band: {band.get('band_id')}<br>"
                        f"Confidence: {band.get('confidence', 0):.2%}<br>"
                        f"Events: {band.get('event_count', 0)}<br>"
                        f"Sources: {', '.join(band.get('sources', []))}<br>"
                        f"{band.get('primary_description', '')}"
                    ] * 3)
                
                traces.append(trace)
        
        # add anomaly markers
        markers = timeline_data.get("markers", [])
        if markers:
            anomaly_trace = {
                "type": "scatter",
                "mode": "markers",
                "name": "Anomalies",
                "x": [m.get("timestamp") for m in markers],
                "y": [0] * len(markers),  # Would need proper Y positioning
                "marker": {
                    "symbol": "x",
                    "size": 12,
                    "color": [self.severity_colors.get(m.get("severity", "medium"), "#ffc107") for m in markers]
                },
                "text": [m.get("description") for m in markers],
                "hoverinfo": "text"
            }
            traces.append(anomaly_trace)
        
        layout = {
            "title": "TimeFusion Timeline",
            "xaxis": {"title": "Time (UTC)", "type": "date"},
            "yaxis": {"title": "Events", "showticklabels": False},
            "hovermode": "closest",
            "showlegend": True
        }
        
        return {"data": traces, "layout": layout}
    
    
def generate_timeline_html(
    timeline_data: Dict[str, Any],
    include_plotly: bool = True
) -> str:
    """
    Generate standalone HTML for timeline visualization.
    
    Args:
        timeline_data: Output from TimelineVisualizer.generate_timeline_data()
        include_plotly: Whether to include Plotly.js for interactive charts
        
    Returns:
        Complete HTML string for rendering
    """
    bands_json = json.dumps(timeline_data.get("bands", []), indent=2)
    summary = timeline_data.get("summary", {})
    
    html = f'''<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>TimeFusion Timeline Visualization</title>
    <script src="https://cdn.plot.ly/plotly-2.27.0.min.js"></script>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; margin: 0; padding: 20px; background: #f5f7fb; }}
        .container {{ max-width: 1400px; margin: 0 auto; }}
        .header {{ background: linear-gradient(135deg, #1a1a2e 0%, #16213e 100%); color: white; padding: 20px; border-radius: 10px; margin-bottom: 20px; }}
        .header h1 {{ margin: 0 0 10px 0; }}
        .stats {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(150px, 1fr)); gap: 15px; margin-bottom: 20px; }}
        .stat-card {{ background: white; padding: 15px; border-radius: 8px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); text-align: center; }}
        .stat-value {{ font-size: 2rem; font-weight: bold; color: #1a1a2e; }}
        .stat-label {{ color: #666; font-size: 0.9rem; }}
        .timeline-container {{ background: white; padding: 20px; border-radius: 10px; box-shadow: 0 2px 4px rgba(0,0,0,0.1); }}
        .band-list {{ max-height: 400px; overflow-y: auto; }}
        .band-item {{ border: 1px solid #e0e0e0; border-radius: 8px; padding: 15px; margin-bottom: 10px; }}
        .band-item.high {{ border-left: 4px solid #28a745; }}
        .band-item.medium {{ border-left: 4px solid #ffc107; }}
        .band-item.low {{ border-left: 4px solid #dc3545; }}
        .band-header {{ display: flex; justify-content: space-between; align-items: center; margin-bottom: 10px; }}
        .confidence-badge {{ padding: 4px 12px; border-radius: 20px; font-size: 0.8rem; font-weight: bold; }}
        .confidence-badge.high {{ background: #d4edda; color: #155724; }}
        .confidence-badge.medium {{ background: #fff3cd; color: #856404; }}
        .confidence-badge.low {{ background: #f8d7da; color: #721c24; }}
        .sources {{ display: flex; gap: 5px; flex-wrap: wrap; margin-top: 10px; }}
        .source-tag {{ background: #e9ecef; padding: 2px 8px; border-radius: 4px; font-size: 0.75rem; }}
        .conflict-indicator {{ color: #dc3545; font-weight: bold; }}
    </style>
</head>
<body>
    <div class="container">
        <div class="header">
            <h1>🕐 TimeFusion Timeline</h1>
            <p>Forensic timeline visualization with confidence-scored time bands</p>
        </div>
        
        <div class="stats">
            <div class="stat-card">
                <div class="stat-value">{summary.get('total_bands', 0)}</div>
                <div class="stat-label">Time Bands</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{summary.get('total_events', 0)}</div>
                <div class="stat-label">Events</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{summary.get('total_anomalies', 0)}</div>
                <div class="stat-label">Anomalies</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{summary.get('average_confidence', 0):.1%}</div>
                <div class="stat-label">Avg Confidence</div>
            </div>
            <div class="stat-card">
                <div class="stat-value">{summary.get('conflict_rate', 0):.1%}</div>
                <div class="stat-label">Conflict Rate</div>
            </div>
        </div>
        
        <div class="timeline-container">
            <h2>Timeline Visualization</h2>
            <div id="plotly-chart" style="width:100%; height:400px;"></div>
        </div>
        
        <div class="timeline-container" style="margin-top: 20px;">
            <h2>Time Bands Detail</h2>
            <div class="band-list" id="band-list"></div>
        </div>
    </div>
    
    <script>
        const bandsData = {bands_json};
        const fmt = (ts) => {{
            if (!ts) return '—';
            let s = ts.replace('T', ' ').replace('Z', '');
            const dot = s.indexOf('.');
            if (dot !== -1) s = s.substring(0, dot);
            return s;
        }};
        
        // Render band list
        const bandList = document.getElementById('band-list');
        bandsData.forEach(band => {{
            const levelClass = band.confidence_label.toLowerCase();
            const hasConflicts = band.has_conflicts ? '<span class="conflict-indicator">⚠ Conflicts</span>' : '';
            
            bandList.innerHTML += `
                <div class="band-item ${{levelClass}}">
                    <div class="band-header">
                        <strong>${{band.band_id}}</strong>
                        <span class="confidence-badge ${{levelClass}}">${{(band.confidence * 100).toFixed(1)}}% ${{band.confidence_label}}</span>
                    </div>
                    <div>${{band.primary_description}} ${{hasConflicts}}</div>
                    <div><small>⏱ ${{fmt(band.t_start)}} → ${{fmt(band.t_end)}} </small></div>
                    <div class="sources">
                        ${{band.sources.map(s => `<span class="source-tag">${{s}}</span>`).join('')}}
                        <span class="source-tag">${{band.event_count}} events</span>
                    </div>
                </div>
            `;
        }});
        
        // Plotly visualization
        const plotData = [];
        const yLabels = [];
        
        bandsData.forEach((band, i) => {{
            yLabels.push(band.band_id);
            const color = band.confidence_label === 'High' ? '#28a745' : 
                          band.confidence_label === 'Medium' ? '#ffc107' : '#dc3545';
            
            plotData.push({{
                x: [band.t_start, band.t_end],
                y: [i, i],
                mode: 'lines',
                line: {{ width: 20, color: color }},
                name: band.band_id,
                hovertext: `${{band.band_id}}<br>Confidence: ${{(band.confidence*100).toFixed(1)}}%<br>Events: ${{band.event_count}}<br>${{band.primary_description}}`,
                hoverinfo: 'text',
                showlegend: false
            }});
        }});
        
        Plotly.newPlot('plotly-chart', plotData, {{
            title: 'Timeline Bands by Confidence',
            xaxis: {{ title: 'Time (UTC)', type: 'date' }},
            yaxis: {{ title: 'Bands', ticktext: yLabels, tickvals: yLabels.map((_, i) => i), autorange: 'reversed' }},
            hovermode: 'closest',
            margin: {{ l: 100, r: 50, t: 50, b: 50 }}
        }});
    </script>
</body>
</html>'''
    
    return html