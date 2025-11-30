from __future__ import annotations
import os
import csv
import json
import sqlite3
import argparse
import re
from dataclasses import dataclass, asdict
from typing import List, Dict, Any, Tuple
from datetime import datetime
from collections import defaultdict
import numpy as np

# =====================================================================
# Global Config
# =====================================================================

MAX_TS_MS = 4102444800000
DEFAULT_WINDOW_MS = 20 * 60 * 1000  # 20 mins default

RELIABILITY_PRIORS: Dict[str, float] = {
    "mft": 0.90,
    "evtx": 0.80,
    "usn": 0.70,
    "prefetch": 0.60,
    "browser": 0.55,
    "sqlite": 0.55,
    "csv": 0.50,
    "json": 0.50,
    "unknown": 0.40,
}

SEVERITY_PENALTIES: Dict[str, float] = {
    "high": 0.5,
    "medium": 0.75,
    "low": 0.9,
}

TIME_WINDOW_MS = DEFAULT_WINDOW_MS


# =====================================================================
# Data Models
# =====================================================================

@dataclass
class ArtefactRecord:
    event_id: str
    event_name: str
    source: str
    ts_utc: float
    reliability_prior: float
    raw_source_hint: str
    raw_full_record: Dict[str, Any]


@dataclass
class FusedEvent:
    window_id: str
    fused_ts_utc: float
    ci_low_ms: float
    ci_high_ms: float
    confidence: float
    confidence_label: str
    per_source_weights: Dict[str, float]
    outliers: List[str]
    members: List[Dict[str, Any]]
    representative_event_id: str
    representative_event_name: str
    anomalies_detected: List[Dict[str, Any]]


# =====================================================================
# Timestamp Helpers
# =====================================================================

def safe_ts_ms(x) -> float:
    """Clamp timestamps into a sane positive range."""
    try:
        v = float(x)
        return v if 0 < v < MAX_TS_MS else 0.0
    except Exception:
        return 0.0


def parse_iso_to_ms(s: str | None) -> float:
    """
    Parse many common ISO-like formats to epoch ms.
    Handles:
      - 2025-11-18 18:08:00
      - 2025-11-18T18:08:00
      - 18/11/2025 18:08:00
      - 18/11/2025 18:08
      - 2025-11-18
      - Standard ISO with Z / offsets
    """
    if not s:
        return 0.0

    s = s.strip()

    if s.endswith("Z"):
        s = s.replace("Z", "+00:00")

    # 1. Explicit known formats 
    for fmt in (
        "%Y-%m-%d %H:%M:%S",  # 2025-11-18 18:08:00
        "%Y-%m-%dT%H:%M:%S",  # 2025-11-18T18:08:00
        "%d/%m/%Y %H:%M:%S",  # 18/11/2025 18:08:00
        "%d/%m/%Y %H:%M",     # 18/11/2025 18:08
        "%Y-%m-%d",           # 2025-11-18
    ):
        try:
            dt = datetime.strptime(s, fmt)
            return dt.timestamp() * 1000
        except Exception:
            pass

    # 2. Try generic ISO-8601
    try:
        dt = datetime.fromisoformat(s)
        return dt.timestamp() * 1000
    except Exception:
        pass

    # 3. Fallback cleanup of weird strings
    try:
        cleaned = re.sub(r"[^0-9:\-T\s\.Z\+]", "", s)
        dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        return dt.timestamp() * 1000
    except Exception:
        return 0.0


def webkit_us_to_ms(x) -> float:
    """WebKit microseconds since 1601-01-01 → epoch ms."""
    try:
        return (int(x) / 10.0) - 11644473600000.0
    except Exception:
        return 0.0


def unix_us_to_ms(x) -> float:
    """Unix microseconds since 1970-01-01 → epoch ms."""
    try:
        return int(x) / 1000.0
    except Exception:
        return 0.0


# =====================================================================
# Source Detection + Parsing
# =====================================================================

def parse_generic_json(d: Dict[str, Any], path_hint: str) -> ArtefactRecord:
    """
    Unified JSON parser for all artefacts.
    Priority:
      1. timestamp_start (top-level)
      2. raw.timestamp_start
      3. EVTX SystemTime
      4. Browser visit_time
      5. Prefetch LastRun
      6. timestamp / timestamp_end / created_time fallback
      7. attributes.* timestamps (e.g., Prefetch, MFT)
      8. Infer source from artifact name
    """
    ts = 0.0
    src = "json"

    # -----------------------------
    # 1. UNIVERSAL FIELD (root)
    # -----------------------------
    if "timestamp_start" in d and d["timestamp_start"]:
        ts = parse_iso_to_ms(d["timestamp_start"])

    # -----------------------------
    # 2. UNIVERSAL FIELD (raw)
    # -----------------------------
    raw = d.get("raw", {})
    if ts == 0.0 and isinstance(raw, dict):
        if "timestamp_start" in raw and raw["timestamp_start"]:
            ts = parse_iso_to_ms(raw["timestamp_start"])

    # -----------------------------
    # 3. EVTX structured (SystemTime)
    # -----------------------------
    if ts == 0.0:
        try:
            ev = d.get("Event") or {}
            sys = ev.get("System") or {}
            tc = sys.get("TimeCreated") or {}
            for k in ("@SystemTime", "SystemTime"):
                if tc.get(k):
                    ts = parse_iso_to_ms(tc[k])
                    src = "evtx"
                    break
        except Exception:
            pass

    # -----------------------------
    # 4. EVTX raw XML
    # -----------------------------
    if ts == 0.0 and isinstance(raw, dict) and isinstance(raw.get("xml"), str):
        m = re.search(r'SystemTime="([^"]+)"', raw["xml"])
        if m:
            ts = parse_iso_to_ms(m.group(1))
            src = "evtx"

    # -----------------------------
    # 5. Browser: WebKit microseconds
    # -----------------------------
    if ts == 0.0 and isinstance(raw, dict) and "visit_time" in raw:
        ts = webkit_us_to_ms(raw["visit_time"])
        src = "browser"

    # -----------------------------
    # 6. Prefetch (LastRun)
    # -----------------------------
    if ts == 0.0 and isinstance(raw, dict) and raw.get("LastRun"):
        ts = parse_iso_to_ms(raw["LastRun"])
        src = "prefetch"

    # -----------------------------
    # 7. Generic timestamps (root)
    # -----------------------------
    if ts == 0.0:
        for k in ("timestamp", "timestamp_end", "created_time"):
            if k in d and d[k]:
                ts = parse_iso_to_ms(d[k])
                break

    # -----------------------------
    # 8. Attributes-based timestamps 
    # -----------------------------
    if ts == 0.0 and isinstance(d.get("attributes"), dict):
        for k in ("source_created", "source_modified", "source_accessed", "LastRun", "created", "modified"):
            val = d["attributes"].get(k)
            if val:
                ts_candidate = parse_iso_to_ms(val)
                if ts_candidate > 0:
                    ts = ts_candidate
                    break

    # -----------------------------
    # 9. Infer source from artifact text
    # -----------------------------
    artifact = str(d.get("artifact") or "").lower()
    if ts > 0:
        if "mft" in artifact:
            src = "mft"
        elif "usn" in artifact:
            src = "usn"
        elif "prefetch" in artifact:
            src = "prefetch"
        elif "edge" in artifact or "browser" in artifact:
            src = "browser"

    return ArtefactRecord(
        event_id=str(d.get("event_id") or d.get("id") or "unknown"),
        event_name=str(d.get("event_name") or d.get("title") or d.get("url") or "event"),
        source=src,
        ts_utc=safe_ts_ms(ts),
        reliability_prior=RELIABILITY_PRIORS.get(src, 0.4),
        raw_source_hint=os.path.basename(path_hint),
        raw_full_record=d,
    )

def load_json_file(path: str) -> List[ArtefactRecord]:
    out: List[ArtefactRecord] = []
    with open(path, encoding="utf-8") as f:
        text = f.read().strip()

        if not text:
            return out

        # Allow array, single object, or JSONL
        if text[0] == "[":
            data = json.loads(text)
        else:
            data = []
            try:
                data.append(json.loads(text))
            except Exception:
                for line in text.splitlines():
                    if line.strip():
                        data.append(json.loads(line))

    for d in data:
        r = parse_generic_json(d, path)
        if r.ts_utc > 0:
            out.append(r)

    return out


# =====================================================================
# SQLite Loader (Chrome/Firefox)
# =====================================================================

def load_sqlite_db(path: str) -> List[ArtefactRecord]:
    out: List[ArtefactRecord] = []
    try:
        con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
        con.row_factory = sqlite3.Row
        cur = con.cursor()
    except Exception:
        return out

    # Chrome: urls table
    try:
        cur.execute("SELECT id, url, title, last_visit_time FROM urls;")
        for row in cur.fetchall():
            ts = webkit_us_to_ms(row["last_visit_time"])
            out.append(
                ArtefactRecord(
                    event_id=f"chrome-url:{row['id']}",
                    event_name=row["title"] or row["url"] or "URL",
                    source="sqlite",
                    ts_utc=safe_ts_ms(ts),
                    reliability_prior=RELIABILITY_PRIORS["sqlite"],
                    raw_source_hint="urls",
                    raw_full_record=dict(row),
                )
            )
    except Exception:
        pass

    # Firefox: moz_places
    try:
        cur.execute("SELECT id, url, title, last_visit_date FROM moz_places;")
        for row in cur.fetchall():
            ts = unix_us_to_ms(row["last_visit_date"])
            out.append(
                ArtefactRecord(
                    event_id=f"ff-url:{row['id']}",
                    event_name=row["title"] or row["url"] or "URL",
                    source="sqlite",
                    ts_utc=safe_ts_ms(ts),
                    reliability_prior=RELIABILITY_PRIORS["sqlite"],
                    raw_source_hint="moz_places",
                    raw_full_record=dict(row),
                )
            )
    except Exception:
        pass

    con.close()
    return [r for r in out if r.ts_utc > 0]


# =====================================================================
# CSV Loader
# =====================================================================

def parse_generic_csv_row(row: Dict[str, str], path_hint: str) -> ArtefactRecord:
    ts = 0.0
    src = (row.get("source") or "csv").lower()

    evid = (
        row.get("id")
        or row.get("artifact")
        or row.get("description")
        or row.get("url")
        or "unknown"
    )
    name = (
        row.get("title")
        or row.get("event_name")
        or row.get("url")
        or row.get("description")
        or "event"
    )

    # try JSON in "raw" field if present
    raw_obj: Dict[str, Any] | None = None
    raw_field = row.get("raw")
    if raw_field:
        try:
            raw_obj = json.loads(raw_field)
        except Exception:
            try:
                raw_obj = json.loads(raw_field.replace('""', '"'))
            except Exception:
                raw_obj = None

    if raw_obj and "visit_time" in raw_obj:
        ts = webkit_us_to_ms(raw_obj["visit_time"])
        src = "browser"

    if ts == 0.0:
        for k in (
            "timestamp",
            "timestamp_start",
            "timestamp_end",
            "created_time",
            "LastRun",
            "last_run_time",
        ):
            if row.get(k):
                ts_candidate = parse_iso_to_ms(row.get(k))
                if ts_candidate:
                    ts = ts_candidate
                    if "LastRun" in k:
                        src = "prefetch"
                    break

    if ts == 0.0 and row.get("LastRunTime"):
        ts = parse_iso_to_ms(row.get("LastRunTime"))
        src = "prefetch"

    return ArtefactRecord(
        event_id=str(evid),
        event_name=str(name),
        source=src,
        ts_utc=safe_ts_ms(ts),
        reliability_prior=RELIABILITY_PRIORS.get(src, RELIABILITY_PRIORS["csv"]),
        raw_source_hint=os.path.basename(path_hint),
        raw_full_record=row,
    )


def load_csv_file(path: str) -> List[ArtefactRecord]:
    out: List[ArtefactRecord] = []
    with open(path, newline="", encoding="utf-8") as f:
        rdr = csv.DictReader(f)
        for row in rdr:
            r = parse_generic_csv_row(row, path)
            if r.ts_utc > 0:
                out.append(r)
    return out


# =====================================================================
# Loader Dispatcher
# =====================================================================

def load_many(paths: List[str]) -> List[ArtefactRecord]:
    all_rec: List[ArtefactRecord] = []
    for p in paths:
        ext = os.path.splitext(p)[1].lower()
        try:
            if ext in (".json", ".jsonl"):
                all_rec += load_json_file(p)
            elif ext == ".csv":
                all_rec += load_csv_file(p)
            elif ext == ".db":
                all_rec += load_sqlite_db(p)
            else:
                all_rec += load_json_file(p)
        except Exception as e:
            print(f"[WARN] Error loading {p}: {e}")

    return [r for r in all_rec if 0 < r.ts_utc < MAX_TS_MS]


# =====================================================================
# Clustering 
# =====================================================================

def cluster_global(records: List[ArtefactRecord]) -> List[List[ArtefactRecord]]:
    """
    Cluster records into windows using the FIXED global TIME_WINDOW_MS.
    """
    if not records:
        return []

    recs = sorted(records, key=lambda x: x.ts_utc)
    windows: List[List[ArtefactRecord]] = [[recs[0]]]

    for r in recs[1:]:
        last = windows[-1][-1]
        if abs(r.ts_utc - last.ts_utc) <= TIME_WINDOW_MS:
            windows[-1].append(r)
        else:
            windows.append([r])

    return windows


# =====================================================================
# Fusion (Huber robust estimator)
# =====================================================================

def huber_fuse(records: List[ArtefactRecord]) -> Tuple[
    float, float, float, Dict[str, float], List[str], float, str
]:
    ts = np.array([r.ts_utc for r in records])
    pri = np.array([r.reliability_prior for r in records])

    base_w = pri / np.sum(pri)

    med = np.median(ts)
    mad = np.median(np.abs(ts - med)) or 1.0
    z = np.abs(ts - med) / mad

    hub = np.where(z < 2.5, 1.0, 0.5 / (z + 1e-6))
    w = (base_w * hub) / np.sum(base_w * hub)

    fused = np.sum(ts * w)
    sigma = float(np.std(ts - fused))
    lo = fused - 1.96 * sigma
    hi = fused + 1.96 * sigma
    ci_width = hi - lo

    src_weights: Dict[str, float] = defaultdict(float)
    outliers: List[str] = []
    for idx, r in enumerate(records):
        src_weights[r.source] += float(w[idx])
        if z[idx] > 2.5:
            outliers.append(r.source)

    # Confidence
    spread_conf = 1 - min(ci_width / (600000), 1) 
    weight_conf = float(np.sum(w * pri)) * 0.9
    outlier_penalty = min(0.2 * len(outliers), 0.5)

    conf = 0.6 * spread_conf + 0.4 * weight_conf
    conf = max(0.0, min(conf - outlier_penalty, 1.0))

    label = "High" if conf >= 0.8 else "Medium" if conf >= 0.5 else "Low"

    return float(fused), float(lo), float(hi), {k: float(v) for k, v in src_weights.items()}, outliers, round(conf, 4), label


# =====================================================================
# Anomaly Loader
# =====================================================================

def load_anomalies(path: str) -> Dict[str, List[Dict[str, Any]]]:
    anomalies: Dict[str, List[Dict[str, Any]]] = {}

    if not path or not os.path.exists(path):
        return anomalies

    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)

        for a in data:
            anomaly_id = a.get("anomaly_id")
            anomaly_type = a.get("anomaly_type")
            severity = a.get("severity", "medium").lower()
            sev_score = a.get("sev_score")
            summary = a.get("summary")
            host = a.get("host")
            metrics = a.get("metrics", {})
            suggested_causes = a.get("suggested_causes", [])
            created_at = a.get("created_at")

            for src in a.get("sources", []):
                evid = src.get("event_id")
                if not evid:
                    continue

                anomalies.setdefault(evid, []).append(
                    {
                        "anomaly_id": anomaly_id,
                        "anomaly_type": anomaly_type,
                        "severity": severity,
                        "sev_score": sev_score,
                        "summary": summary,
                        "host": host,
                        "source": src.get("source"),
                        "event_id": evid,
                        "path": src.get("path"),
                        "metrics": metrics,
                        "suggested_causes": suggested_causes,
                        "created_at": created_at,
                    }
                )

    except Exception as e:
        print(f"[WARN] Failed to load anomalies from {path}: {e}")

    return anomalies


# =====================================================================
# Fusion of Windows
# =====================================================================

def fuse_windows(windows: List[List[ArtefactRecord]],
                 anomalies: Dict[str, List[Dict[str, Any]]]) -> List[FusedEvent]:
    fused: List[FusedEvent] = []

    for idx, group in enumerate(windows, 1):

        # Apply anomaly priors at record level
        for r in group:
            if r.event_id in anomalies:
                for a in anomalies[r.event_id]:
                    sev = a.get("severity", "medium").lower()
                    r.reliability_prior *= SEVERITY_PENALTIES.get(sev, 1.0)

        # Majority representative fields
        name_count: Dict[str, int] = defaultdict(int)
        id_count: Dict[str, int] = defaultdict(int)
        for r in group:
            name_count[r.event_name] += 1
            id_count[r.event_id] += 1

        rep_name = max(name_count.items(), key=lambda x: (x[1], x[0]))[0]
        rep_id = max(id_count.items(), key=lambda x: (x[1], x[0]))[0]

        # Fusion
        fused_ts, lo, hi, src_w, outl, conf, label = huber_fuse(group)

        # Collect anomalies at window level
        win_anoms: List[Dict[str, Any]] = []
        penalties: List[float] = []
        for r in group:
            matched = anomalies.get(r.event_id, [])
            win_anoms.extend(matched)
            for a in matched:
                penalties.append(SEVERITY_PENALTIES.get(a.get("severity"), 1.0))

        # Adjust confidence if many severe anomalies
        if penalties:
            conf *= float(np.mean(penalties))
            conf = round(conf, 4)
            if conf >= 0.8:
                label = "High"
            elif conf >= 0.5:
                label = "Medium"
            else:
                label = "Low"

        # Helper to safely get from raw record
        def F(m: ArtefactRecord, key: str) -> Any:
            return (m.raw_full_record or {}).get(key)

        members: List[Dict[str, Any]] = []
        for r in group:
            raw = r.raw_full_record or {}
            members.append(
                {
                    "event_id": r.event_id,
                    "source": r.source,
                    "timestamp": r.ts_utc,
                    "reliability_prior": r.reliability_prior,
                    "artifact": F(r, "artifact"),
                    "host": F(r, "host"),
                    "user": F(r, "user"),
                    "path": F(r, "path"),
                    "event_type": F(r, "event_type"),
                    "description": F(r, "description"),
                    "timestamp_start": F(r, "timestamp_start"),
                    "timestamp_end": F(r, "timestamp_end"),
                    "timezone": F(r, "timezone"),
                    "attributes": F(r, "attributes"),
                    "raw": raw,
                }
            )

        fused.append(
            FusedEvent(
                window_id=f"win-{idx:05d}",
                fused_ts_utc=float(round(fused_ts, 3)),
                ci_low_ms=float(round(lo, 3)),
                ci_high_ms=float(round(hi, 3)),
                confidence=conf,
                confidence_label=label,
                per_source_weights={k: round(v, 4) for k, v in src_w.items()},
                outliers=outl,
                members=members,
                representative_event_id=rep_id,
                representative_event_name=rep_name,
                anomalies_detected=win_anoms,
            )
        )

    return fused

# =====================================================================
# Output
# =====================================================================

def write_json(path: str, data: List[FusedEvent]) -> None:
    def convert(e: FusedEvent):
        d = asdict(e)
        
        for m in d["members"]:
            m["timestamp"] = m["timestamp"] if m.get("timestamp") else 0
        return d

    with open(path, "w", encoding="utf-8") as f:
        json.dump([convert(x) for x in data], f, indent=2)

def write_csv(path: str, data: List[FusedEvent]) -> None:
    cols = [
        "window_id", "fused_ts_utc", "ci_low_ms", "ci_high_ms",
        "confidence", "confidence_label", "members_count"
    ]
    with open(path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(cols)
        for fe in data:
            w.writerow([
                fe.window_id,
                fe.fused_ts_utc,
                fe.ci_low_ms,
                fe.ci_high_ms,
                fe.confidence,
                fe.confidence_label,
                len(fe.members)
            ])


# =====================================================================
# CLI ENTRY
# =====================================================================

def main() -> None:
    ap = argparse.ArgumentParser(description="TimeFusion Engine")
    ap.add_argument("command", choices=["fuse"])
    ap.add_argument("--in", dest="inputs", nargs="+", required=True)
    ap.add_argument("--anomalies", dest="anomalies", nargs="*", default=[])
    ap.add_argument("--out-json", dest="out_json", required=True)
    ap.add_argument("--out-csv", dest="out_csv", default="")
    ap.add_argument("--window-mins", type=float, default=20.0)

    args = ap.parse_args()

    global TIME_WINDOW_MS
    TIME_WINDOW_MS = args.window_mins * 60 * 1000

    artefacts = load_many(args.inputs)

    # merge anomalies
    merged: Dict[str, List[Dict[str, Any]]] = {}
    for p in args.anomalies:
        part = load_anomalies(p)
        for eid, items in part.items():
            merged.setdefault(eid, []).extend(items)

    if not artefacts:
        write_json(args.out_json, [])
        if args.out_csv:
            write_csv(args.out_csv, [])
        print("No artefacts — nothing fused.")
        return

    windows = cluster_global(artefacts)
    fused = fuse_windows(windows, merged)

    write_json(args.out_json, fused)
    if args.out_csv:
        write_csv(args.out_csv, fused)

    print(f"Fused {len(fused)} windows → {args.out_json}")


# =====================================================================
# Web API-Compatible Function
# =====================================================================

def run_fusion_from_records(
    artefacts: List[Dict[str, Any]],
    anomalies_data: List[Dict[str, Any]],
    window_mins: float = 20.0,
) -> List[Dict[str, Any]]:
    global TIME_WINDOW_MS
    TIME_WINDOW_MS = window_mins * 60 * 1000

    recs: List[ArtefactRecord] = []
    for a in artefacts:
        r = parse_generic_json(a, "web")
        if r.ts_utc > 0:
            recs.append(r)

    anomaly_map: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for anom in anomalies_data:
        for src in anom.get("sources", []):
            eid = src.get("event_id")
            if eid:
                anomaly_map[eid].append(
                    {
                        "anomaly_id": anom.get("anomaly_id"),
                        "anomaly_type": anom.get("anomaly_type"),
                        "severity": anom.get("severity", "medium").lower(),
                        "sev_score": anom.get("sev_score"),
                        "summary": anom.get("summary"),
                        "host": anom.get("host"),
                        "source": src.get("source"),
                        "event_id": eid,
                        "path": src.get("path"),
                        "metrics": anom.get("metrics", {}),
                        "suggested_causes": anom.get("suggested_causes", []),
                        "created_at": anom.get("created_at"),
                    }
                )

    if not recs:
        return []

    windows = cluster_global(recs)
    fused = fuse_windows(windows, anomaly_map)
    return [asdict(f) for f in fused]


if __name__ == "__main__":
    main()
