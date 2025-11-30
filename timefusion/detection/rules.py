from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Iterable

import math
import pandas as pd

from .detection_base import (
    Anomaly,
    AnomalySourceRef,
    DetectionContext,
    register_rule,
)


@register_rule
class TimestampSanityRule:
    """
    R0 – Timestamp sanity check.

    Flags events whose timestamp_start is:
    - missing / unparsable
    - before 1970-01-01
    - more than +1 year into the future
    """
    id = "R0"
    name = "Timestamp sanity"
    applies_to = ["evtx", "mft", "usn", "browser_history"]

    def run(self, events_df: pd.DataFrame, ctx: DetectionContext):
        if "timestamp_start" not in events_df.columns:
            return []
        
        if "source" in events_df.columns:
            src = events_df["source"].astype(str).str.lower()
            events_df = events_df[~src.str.contains("prefetch", na=False)]
            if events_df.empty:
                return []
            

        ts_parsed = pd.to_datetime(
            events_df["timestamp_start"],
            utc=True,
            errors="coerce",
        )

        min_ts = datetime(1970, 1, 1, tzinfo=timezone.utc)
        max_ts = datetime.now(timezone.utc) + timedelta(days=365)

        bad_mask = ts_parsed.isna() | (ts_parsed < min_ts) | (ts_parsed > max_ts)
        bad_events = events_df[bad_mask].copy()
        bad_events["_ts_parsed"] = ts_parsed[bad_mask]

        anomalies: list[Anomaly] = []

        for idx, row in bad_events.iterrows():
            # Try a few common id field names
            event_id = (
                row.get("id")
                or row.get("event_id")
                or f"idx-{idx}"
            )
            source = row.get("source", "unknown")
            path = row.get("path") or (
                (row.get("attributes") or {}) if isinstance(row.get("attributes"), dict) else {}
            ).get("path")

            src_ref = AnomalySourceRef(
                event_id=str(event_id),
                source=str(source),
                path=path,
            )

            parsed_ts = row.get("_ts_parsed")
            raw_ts = row.get("timestamp_start")

            summary = "Suspicious timestamp (missing or outside realistic range)"
            metrics = {
                "timestamp_raw": raw_ts,
                "timestamp_parsed": (
                    parsed_ts.isoformat().replace("+00:00", "Z")
                    if isinstance(parsed_ts, datetime)
                    else None
                ),
            }

            anomalies.append(
                Anomaly(
                    anomaly_id=f"R0-{event_id}",
                    anomaly_type="timestamp_sanity",
                    severity="high",
                    sev_score=4.0,
                    summary=summary,
                    host=row.get("host"),
                    sources=[src_ref],
                    metrics=metrics,
                    suggested_causes=[
                        "clock misconfiguration",
                        "corrupted record",
                        "epoch conversion issue",
                    ],
                )
            )

        return anomalies

@register_rule
class MftSiFnMismatchRule:
    """
    R1 – MFT $SI vs $FN timestamp mismatch.

    For each MFT record, compare Standard Information (SI) timestamps
    against File Name (FN) timestamps. Large deltas may indicate
    renames, timestomping, or other anti-forensic activity.
    """
    id = "R1"
    name = "MFT $SI vs $FN mismatch"
    applies_to = ["mft", "mft_csv"]

    def run(self, events_df: pd.DataFrame, ctx: DetectionContext):
        # Check for source, timestamp_start, attributes
        if "source" not in events_df.columns or "attributes" not in events_df.columns:
            return []

        df = events_df[
            (events_df["source"] == "mft") | (events_df["source"] == "mft_csv")
        ].copy()
        if df.empty:
            return []

        anomalies: list[Anomaly] = []

        # Change threshold to seconds
        threshold_sec = ctx.delta_mft_ms / 1000.0

        def get_time(attrs: dict, keys: list[str]):
            if not isinstance(attrs, dict):
                return None
            for k in keys:
                if k in attrs and attrs[k]:
                    ts = pd.to_datetime(attrs[k], utc=True, errors="coerce")
                    if pd.notna(ts):
                        return ts
            return None

        for idx, row in df.iterrows():
            attrs = row.get("attributes") or {}
            if not isinstance(attrs, dict):
                continue

            # Try common key patterns
            si_create = get_time(attrs, ["si_creation", "si_create", "si_ctime", "$si_ctime"])
            si_mod    = get_time(attrs, ["si_modification", "si_mtime", "$si_mtime"])
            si_access = get_time(attrs, ["si_access", "si_atime", "$si_atime"])
            si_mft    = get_time(attrs, ["si_mft_change", "si_mft", "$si_mft"])

            fn_create = get_time(attrs, ["fn_creation", "fn_create", "fn_ctime", "$fn_ctime"])
            fn_mod    = get_time(attrs, ["fn_modification", "fn_mtime", "$fn_mtime"])
            fn_access = get_time(attrs, ["fn_access", "fn_atime", "$fn_atime"])
            fn_mft    = get_time(attrs, ["fn_mft_change", "fn_mft", "$fn_mft"])

            pairs = [
                ("creation", si_create, fn_create),
                ("modification", si_mod, fn_mod),
                ("access", si_access, fn_access),
                ("mft_change", si_mft, fn_mft),
            ]

            deltas_sec: dict[str, float] = {}
            max_delta_sec = 0.0
            num_pairs = 0

            for label, tsi, tfn in pairs:
                if tsi is None or tfn is None:
                    continue
                num_pairs += 1
                delta = abs((tsi - tfn).total_seconds())
                deltas_sec[f"delta_{label}_sec"] = float(delta)
                if delta > max_delta_sec:
                    max_delta_sec = delta

            if num_pairs == 0:
                continue

            # Tolerance
            if max_delta_sec <= threshold_sec:
                continue

            # Build anomalies
            event_id = (
                row.get("id")
                or row.get("event_id")
                or f"idx-{idx}"
            )

            source = row.get("source", "mft")
            path = row.get("path")

            src_ref = AnomalySourceRef(
                event_id=str(event_id),
                source=str(source),
                path=path,
            )

            def ts_to_iso(ts):
                if ts is None or pd.isna(ts):
                    return None
                # Time conversion
                return ts.to_pydatetime().isoformat().replace("+00:00", "Z")

            metrics = {
                "max_delta_sec": float(max_delta_sec),
                "threshold_sec": float(threshold_sec),
                "num_compared_pairs": int(num_pairs),
                "si_creation": ts_to_iso(si_create),
                "fn_creation": ts_to_iso(fn_create),
                "si_modification": ts_to_iso(si_mod),
                "fn_modification": ts_to_iso(fn_mod),
                "si_access": ts_to_iso(si_access),
                "fn_access": ts_to_iso(fn_access),
                "si_mft_change": ts_to_iso(si_mft),
                "fn_mft_change": ts_to_iso(fn_mft),
            }

            metrics.update(deltas_sec)

            # Severity
            if max_delta_sec > 3600:
                severity = "high"
                sev_score = 4.5
            else:
                severity = "medium"
                sev_score = 3.5

            summary = (
                f"MFT $SI vs $FN timestamps differ by up to {int(max_delta_sec)} seconds "
                f"(threshold {int(threshold_sec)} s). Possible rename/backdating."
            )

            anomalies.append(
                Anomaly(
                    anomaly_id=f"R1-{event_id}",
                    anomaly_type="mft_si_fn_mismatch",
                    severity=severity,
                    sev_score=sev_score,
                    summary=summary,
                    host=row.get("host"),
                    sources=[src_ref],
                    metrics=metrics,
                    suggested_causes=[
                        "legitimate rename/move",
                        "timestamp manipulation (timestomping)",
                        "incomplete MFT record updates",
                    ],
                )
            )

        return anomalies

@register_rule
class NonMonotonicSequenceRule:
    """
    R2 – Non-monotonic timestamp sequence in ordered logs (EVTX).

    For EVTX events, we:
    - derive a sequence number from attributes.record_id (or fall back to row index),
    - sort by that sequence,
    - flag any case where the timestamp goes backwards by more than epsilon seconds.
    """
    id = "R2"
    name = "Non-monotonic sequences"
    applies_to = ["evtx"]

    def run(self, events_df: pd.DataFrame, ctx: DetectionContext):
        # Check for source + timestamp_start 
        if "source" not in events_df.columns or "timestamp_start" not in events_df.columns:
            return []

        # Filter to EVTX
        df = events_df[events_df["source"] == "evtx"].copy()
        if df.empty:
            return []

        # Parse timestamps
        df["ts"] = pd.to_datetime(df["timestamp_start"], utc=True, errors="coerce")
        df = df.dropna(subset=["ts"])
        if df.empty:
            return []

        # Derive a sequence
        def get_seq(attrs):
            if isinstance(attrs, dict):
                return attrs.get("record_id") or attrs.get("record_number")
            return None

        if "attributes" in df.columns:
            df["_seq"] = df["attributes"].apply(get_seq)
        else:
            df["_seq"] = None

        # If some entries have no record_id, fall back to their row index
        if df["_seq"].isna().any():
            mask = df["_seq"].isna()
            df.loc[mask, "_seq"] = df.index[mask]

        def get_stream(attrs):
            if isinstance(attrs, dict):
                return attrs.get("channel") or attrs.get("log_name") or attrs.get("provider")
            return None

        if "attributes" in df.columns:
            df["_stream"] = df["attributes"].apply(get_stream)
        else:
            df["_stream"] = None

        df["_host"] = df["host"] if "host" in df.columns else None

        # Sort by sequence
        df_sorted = df.sort_values("_seq").reset_index(drop=True)

        anomalies: list[Anomaly] = []
        epsilon = ctx.epsilon_backstep_s 

        for i in range(len(df_sorted) - 1):
            before = df_sorted.iloc[i]
            after = df_sorted.iloc[i + 1]

            delta_sec = (after["ts"] - before["ts"]).total_seconds()
            if delta_sec >= -epsilon:
                continue

            backstep_sec = int(-delta_sec)

            event_id_before = before.get("id") or before.get("event_id") or f"idx-{i}"
            event_id_after = after.get("id") or after.get("event_id") or f"idx-{i+1}"

            src_ref_before = AnomalySourceRef(
                event_id=str(event_id_before),
                source="evtx",
                path=before.get("path"),
            )
            src_ref_after = AnomalySourceRef(
                event_id=str(event_id_after),
                source="evtx",
                path=after.get("path"),
            )

            stream = before.get("_stream")
            host = before.get("_host")

            before_seq_val = before["_seq"]
            after_seq_val = after["_seq"]

            metrics = {
                "stream": stream,
                "backstep_seconds": int(backstep_sec),
                "before_timestamp": before["timestamp_start"],
                "after_timestamp": after["timestamp_start"],
                "before_seq": int(before_seq_val) if pd.notna(before_seq_val) else None,
                "after_seq": int(after_seq_val) if pd.notna(after_seq_val) else None,
            }

            summary = (
                f"Non-monotonic EVTX sequence: time jumped backwards by "
                f"{metrics['backstep_seconds']} seconds"
                + (f" in stream '{stream}'" if stream else "")
            )

            anomalies.append(
                Anomaly(
                    anomaly_id=f"R2-{event_id_before}-{event_id_after}",
                    anomaly_type="non_monotonic_sequence",
                    severity="high" if backstep_sec > 60 else "medium",
                    sev_score=4.5 if backstep_sec > 60 else 3.5,
                    summary=summary,
                    host=host,
                    sources=[src_ref_before, src_ref_after],
                    metrics=metrics,
                    suggested_causes=[
                        "manual clock rollback",
                        "VM snapshot restore",
                        "log file corruption",
                    ],
                )
            )

        return anomalies

@register_rule
class UsnRenamePairRule:
    """
    R3 – USN rename pair mismatch (USN).

    For USN events, look for RENAME_OLD without a corresponding
    RENAME_NEW for the same file/path within a small time window.
    This can indicate missing journal entries or tampering.
    """
    id = "R3"
    name = "USN rename pair mismatch (USN)"
    applies_to = ["usn", "usn_csv"]

    def run(self, events_df: pd.DataFrame, ctx: DetectionContext):
        # Check for source, timestamp_start, attributes/path
        if "source" not in events_df.columns or "timestamp_start" not in events_df.columns:
            return []

        src_series = events_df["source"].astype(str)
        df = events_df[src_series.str.contains("usn", case=False, na=False)].copy()
        if df.empty:
            return []

        df["ts"] = pd.to_datetime(df["timestamp_start"], utc=True, errors="coerce")
        df = df.dropna(subset=["ts"])
        if df.empty:
            return []

        # Extract reason text if present
        def get_reason(attrs):
            if isinstance(attrs, dict):
                return (
                    attrs.get("reason")
                    or attrs.get("reasons")
                    or attrs.get("reason_flags")
                )
            return None

        if "attributes" in df.columns:
            df["_reason"] = df["attributes"].apply(get_reason)
        else:
            df["_reason"] = None

        def get_group_key(row):
            path = row.get("path")
            if isinstance(path, str) and path:
                return path
            attrs = row.get("attributes") or {}
            if isinstance(attrs, dict):
                return (
                    attrs.get("file_reference")
                    or attrs.get("frn")
                    or attrs.get("file_id")
                )
            return None

        df["_group"] = df.apply(get_group_key, axis=1)
        df = df.dropna(subset=["_group"])
        if df.empty:
            return []

        def has_flag(reason, sub):
            if not isinstance(reason, str):
                return False
            return sub.lower() in reason.lower()
            
        rename_window_sec = 60
        anomalies: list[Anomaly] = []

        for group_key, g in df.sort_values("ts").groupby("_group"):
            g = g.sort_values("ts").reset_index(drop=True)

            for i, row in g.iterrows():
                reason = row["_reason"]
                # Look for "rename old"
                if not (
                    has_flag(reason, "rename_old")
                    or has_flag(reason, "rename old")
                ):
                    continue

                ts_old = row["ts"]
                # Search for a "rename new" within the window
                found_new = False
                for j in range(i + 1, len(g)):
                    row2 = g.iloc[j]
                    delta = (row2["ts"] - ts_old).total_seconds()
                    if delta > rename_window_sec:
                        break
                    if has_flag(row2["_reason"], "rename_new") or has_flag(row2["_reason"], "rename new"):
                        found_new = True
                        break

                if found_new:
                    continue

                # No matching rename-new found -> anomaly
                event_id = (
                    row.get("id")
                    or row.get("event_id")
                    or f"idx-{i}"
                )
                src = row.get("source", "usn")
                path = row.get("path")

                src_ref = AnomalySourceRef(
                    event_id=str(event_id),
                    source=str(src),
                    path=path,
                )

                metrics = {
                    "group_key": str(group_key),
                    "rename_old_time": ts_old.to_pydatetime().isoformat().replace("+00:00", "Z"),
                    "window_sec": int(rename_window_sec),
                    "reason": reason,
                }

                anomalies.append(
                    Anomaly(
                        anomaly_id=f"R3-{event_id}",
                        anomaly_type="usn_rename_missing_new",
                        severity="medium",
                        sev_score=3.5,
                        summary=(
                            f"USN rename-old entry without matching rename-new "
                            f"within {rename_window_sec} seconds for {group_key!r}"
                        ),
                        host=row.get("host"),
                        sources=[src_ref],
                        metrics=metrics,
                        suggested_causes=[
                            "incomplete USN journal capture",
                            "journal truncation or rollback",
                            "partial artefact parsing",
                        ],
                    )
                )

        return anomalies

@register_rule
class UsnImpossibleSequenceRule:
    """
    R4 – USN impossible sequence (USN).

    For USN events, ensure that sequence and timestamps move forward:
    - Prefer USN number if available.
    - Otherwise, use timestamp order.
    Flag large backwards jumps as suspicious.
    """
    id = "R4"
    name = "USN impossible sequence (USN)"
    applies_to = ["usn", "usn_csv"]

    def run(self, events_df: pd.DataFrame, ctx: DetectionContext):
        if "source" not in events_df.columns or "timestamp_start" not in events_df.columns:
            return []

        src_series = events_df["source"].astype(str)
        df = events_df[src_series.str.contains("usn", case=False, na=False)].copy()
        if df.empty:
            return []

        df["ts"] = pd.to_datetime(df["timestamp_start"], utc=True, errors="coerce")
        df = df.dropna(subset=["ts"])
        if df.empty:
            return []

        # Extract USN if present
        def get_usn(attrs):
            if isinstance(attrs, dict):
                val = attrs.get("usn") or attrs.get("usn_number") or attrs.get("record_usn")
                if val is None:
                    return None
                try:
                    return int(str(val), 0)
                except Exception:
                    return None
            return None

        if "attributes" in df.columns:
            df["_usn"] = df["attributes"].apply(get_usn)
        else:
            df["_usn"] = None

        # If we have some USN values, prefer ordering by USN; else by timestamp
        if df["_usn"].notna().any():
            df_sorted = df.sort_values(["_usn", "ts"]).reset_index(drop=True)
        else:
            df_sorted = df.sort_values("ts").reset_index(drop=True)

        anomalies: list[Anomaly] = []
        epsilon = ctx.epsilon_backstep_s

        for i in range(len(df_sorted) - 1):
            cur = df_sorted.iloc[i]
            nxt = df_sorted.iloc[i + 1]

            delta_sec = (nxt["ts"] - cur["ts"]).total_seconds()
            # Backwards in time by more than epsilon
            if delta_sec >= -epsilon:
                continue

            backstep_sec = int(-delta_sec)

            event_id_cur = cur.get("id") or cur.get("event_id") or f"idx-{i}"
            event_id_nxt = nxt.get("id") or nxt.get("event_id") or f"idx-{i+1}"

            src_ref_cur = AnomalySourceRef(
                event_id=str(event_id_cur),
                source=str(cur.get("source", "usn")),
                path=cur.get("path"),
            )
            src_ref_nxt = AnomalySourceRef(
                event_id=str(event_id_nxt),
                source=str(nxt.get("source", "usn")),
                path=nxt.get("path"),
            )

            usn_cur = cur.get("_usn")
            usn_nxt = nxt.get("_usn")

            metrics = {
                "backstep_seconds": backstep_sec,
                "before_timestamp": cur["timestamp_start"],
                "after_timestamp": nxt["timestamp_start"],
                "before_usn": int(usn_cur) if pd.notna(usn_cur) else None,
                "after_usn": int(usn_nxt) if pd.notna(usn_nxt) else None,
            }

            summary = (
                f"USN impossible sequence: time jumped backwards by "
                f"{backstep_sec} seconds"
            )

            anomalies.append(
                Anomaly(
                    anomaly_id=f"R4-{event_id_cur}-{event_id_nxt}",
                    anomaly_type="usn_impossible_sequence",
                    severity="high" if backstep_sec > 60 else "medium",
                    sev_score=4.5 if backstep_sec > 60 else 3.5,
                    summary=summary,
                    host=cur.get("host"),
                    sources=[src_ref_cur, src_ref_nxt],
                    metrics=metrics,
                    suggested_causes=[
                        "manual clock rollback",
                        "volume snapshot restore",
                        "inconsistent USN export",
                    ],
                )
            )

        return anomalies

@register_rule
class UsnDestructiveBurstRule:
    """
    R5 – USN destructive burst (USN).

    Detects bursts of destructive USN actions (deletes, truncation,
    overwrite) within a short time window as a heuristic for
    ransomware / wiper-like behaviour.
    """
    id = "R5"
    name = "USN destructive burst (USN)"
    applies_to = ["usn", "usn_csv"]

    def run(self, events_df: pd.DataFrame, ctx: DetectionContext):
        if "source" not in events_df.columns or "timestamp_start" not in events_df.columns:
            return []

        src_series = events_df["source"].astype(str)
        df = events_df[src_series.str.contains("usn", case=False, na=False)].copy()
        if df.empty:
            return []

        df["ts"] = pd.to_datetime(df["timestamp_start"], utc=True, errors="coerce")
        df = df.dropna(subset=["ts"])
        if df.empty:
            return []

        # Extract reason string
        def get_reason(attrs):
            if isinstance(attrs, dict):
                return (
                    attrs.get("reason")
                    or attrs.get("reasons")
                    or attrs.get("reason_flags")
                )
            return None

        if "attributes" in df.columns:
            df["_reason"] = df["attributes"].apply(get_reason)
        else:
            df["_reason"] = None

        def is_destructive(reason: str) -> bool:
            if not isinstance(reason, str):
                return False
            r = reason.lower()
            # Common destructive flags in USN exports
            return (
                "file_delete" in r
                or "delete" in r
                or "data_truncation" in r
                or "data overwrite" in r
                or "data_overwrite" in r
            )

        df["_is_destructive"] = df["_reason"].apply(is_destructive)

        if not df["_is_destructive"].any():
            return []

        # Use a time-based window
        window = "5min"
        df = df.sort_values("ts").set_index("ts")

        counts = df["_is_destructive"].resample(window).sum()

        # Threshold of number of destructive USN records per window
        threshold = 100

        anomalies: list[Anomaly] = []

        host_series = df["host"] if "host" in df.columns else None
        host = None
        if host_series is not None and host_series.notna().any():
            host = host_series.mode().iat[0]

        for window_start, count in counts.items():
            count = int(count)
            if count < threshold:
                continue

            window_end = window_start + pd.to_timedelta(window)

            ws_py = window_start.to_pydatetime()
            we_py = window_end.to_pydatetime()

            metrics = {
                "window_start": ws_py.isoformat().replace("+00:00", "Z"),
                "window_end": we_py.isoformat().replace("+00:00", "Z"),
                "destructive_event_count": count,
                "threshold": int(threshold),
                "window": window,
            }

            summary = (
                f"High volume of destructive USN events "
                f"({count} events in {window} window)"
            )

            try:
                win_rows = df.loc[window_start:window_end]
            except Exception:
                win_rows = df
            win_rows = win_rows[win_rows["_is_destructive"] == True]
            srcs: list[AnomalySourceRef] = []
            for _idx, r in win_rows.head(3).iterrows():
                eid = r.get("id") or r.get("event_id")
                if eid is None:
                    continue
                srcs.append(
                    AnomalySourceRef(
                        event_id=str(eid),
                        source=str(r.get("source", "usn")),
                        path=r.get("path"),
                    )
                )

            anomalies.append(
                Anomaly(
                    anomaly_id=f"R5-{ws_py.isoformat()}",
                    anomaly_type="usn_destructive_burst",
                    severity="high" if count > threshold * 5 else "medium",
                    sev_score=4.5 if count > threshold * 5 else 3.5,
                    summary=summary,
                    host=host,
                    sources=srcs,
                    metrics=metrics,
                    suggested_causes=[
                        "ransomware or wiper activity",
                        "mass file deletion",
                        "bulk cleanup or log rotation tool",
                    ],
                )
            )

        return anomalies

@register_rule
class PrefetchRunTimeInconsistencyRule:
    """
    R6 – Prefetch run-time inconsistencies (PF-R1).

    For Prefetch-derived events, flag:
    - Last run time earlier than the EXE creation time
      (timestomping / anti-forensics).
    - Multiple run times that lie in the future relative to analysis time
      (possible clock rollback or time tampering).
    """
    id = "R6"
    name = "Prefetch run-time inconsistencies (PF)"
    applies_to = ["prefetch", "prefetch_csv"]
    
    # Allow up to 60s of tolerence
    future_tolerance_sec = 60
    creation_tolerance_sec = 60

    def run(self, events_df: pd.DataFrame, ctx: DetectionContext):
        if "source" not in events_df.columns or "attributes" not in events_df.columns:
            return []

        src_series = events_df["source"].astype(str)
        df = events_df[src_series.str.contains("prefetch", case=False, na=False)].copy()
        if df.empty:
            return []

        # Create ts from timestamp_start
        df["ts"] = pd.to_datetime(df["timestamp_start"], utc=True, errors="coerce")
        df = df.dropna(subset=["ts"])
        if df.empty:
            return []

        # Use dataset max timestamp as "now"
        try:
            now_utc = df["ts"].max().to_pydatetime()
        except Exception:
            now_utc = datetime.now(timezone.utc)

        future_tolerance_sec = getattr(self, "future_tolerance_sec", 60)
        creation_tolerance_sec = getattr(self, "creation_tolerance_sec", 60)

        def parse_times_list(value) -> list[datetime]:
            if value is None:
                return []
            if isinstance(value, (list, tuple)):
                values = value
            else:
                values = [value]

            out: list[datetime] = []

            def _parse_one(v) -> datetime | None:
                if isinstance(v, pd.Timestamp):
                    return v.to_pydatetime()
                if isinstance(v, datetime):
                    return v
                if not isinstance(v, str):
                    return None
                s = v.strip()
                if "T" in s or ("-" in s and ":" in s):
                    ts = pd.to_datetime(s, utc=True, errors="coerce")
                    if pd.notna(ts):
                        return ts.to_pydatetime()
                    return None
                # Explicit day/month-first variants
                for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M"):
                    try:
                        dt = datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
                        return dt
                    except Exception:
                        continue
                ts = pd.to_datetime(s, utc=True, errors="coerce")
                if pd.notna(ts):
                    return ts.to_pydatetime()
                return None

            for v in values:
                dt = _parse_one(v)
                if dt is not None:
                    out.append(dt)
            return out

        def get_last_run_times(attrs: dict, row_ts) -> list[datetime]:
            out: list[datetime] = []
            if pd.notna(row_ts):
                out.append(row_ts.to_pydatetime())
            if not isinstance(attrs, dict):
                return out
            for key in ["normalized_prev_runs", "last_run_times", "last_run_time", "run_times"]:
                if key in attrs and attrs[key]:
                    out.extend(parse_times_list(attrs[key]))
                    return out
            prevs = []
            for i in range(0, 7):
                v = attrs.get(f"prev_run{i}")
                if v:
                    prevs.append(v)
            if prevs:
                out.extend(parse_times_list(prevs))
            return out
        
        def get_pf_creation(attrs: dict):
            if not isinstance(attrs, dict):
                return None
            for key in [
                "source_created",
                "pf_creation_time",
                "prefetch_creation_time",
                "pf_ctime"
            ]:
                if key in attrs and attrs[key]:
                    dt = parse_times_list(attrs[key])[0] if not isinstance(attrs[key], (list, tuple)) else (parse_times_list(attrs[key]) or [None])[0]
                    if dt is not None:
                        return dt
            return None
        
        def get_exe_creation(attrs: dict):
            if not isinstance(attrs, dict):
                return None
            for key in [
                "exe_creation_time",
                "exe_ctime",
                "image_creation_time",
                "image_ctime",
                "file_creation_time",
            ]:
                if key in attrs and attrs[key]:
                    dt = parse_times_list(attrs[key])[0] if not isinstance(attrs[key], (list, tuple)) else (parse_times_list(attrs[key]) or [None])[0]
                    if dt is not None:
                        return dt
            return None

        df["_last_run_times"] = df.apply(
            lambda r: get_last_run_times(r["attributes"], r["ts"]),
            axis=1,
        )
        df["_pf_ctime"] = df["attributes"].apply(get_pf_creation)
        df["_exe_ctime"] = df["attributes"].apply(get_exe_creation)

        anomalies: list[Anomaly] = []

        for idx, row in df.iterrows():
            last_runs: list[datetime] = row.get("_last_run_times") or []
            pf_ctime: datetime | None = row.get("_pf_ctime")
            exe_ctime: datetime | None = row.get("_exe_ctime")

            if not last_runs and exe_ctime is None:
                continue

            suspicious = False
            reasons: list[str] = []

            # Condition 1: if Last run earlier than EXE creation time
            creation_label = None
            creation_ts = None

            if exe_ctime is not None:
                creation_label = "EXE"
                creation_ts = exe_ctime
            elif pf_ctime is not None:
                creation_label = "Prefetch"
                creation_ts = pf_ctime
            
            if last_runs and creation_ts is not None:
                earliest_run = min(last_runs)
                delta_sec = (creation_ts - earliest_run).total_seconds()
                if delta_sec > creation_tolerance_sec:
                    suspicious = True
                    delta_sec_int = int(delta_sec)
                    reasons.append(
                        f"Run time ({earliest_run.isoformat().replace('+00:00', 'Z')}) "
                        f"is earlier than {creation_label} creation time "
                        f"({creation_ts.isoformat().replace('+00:00', 'Z')}) "
                        f"by {delta_sec_int} seconds (possible timestomping/anti-forensics)."
                    )

            # Condition 2: if multiple run times in the future
            future_runs = [
                t for t in last_runs
                if (t - now_utc).total_seconds() > future_tolerance_sec
            ]
            if len(future_runs) >= 2:
                suspicious = True
                reasons.append(
                    f"{len(future_runs)} Prefetch run times are in the future "
                    f"relative to analysis time (possible clock rollback)."
                )

            if not suspicious:
                continue

            event_id = (
                row.get("id")
                or row.get("event_id")
                or f"idx-{idx}"
            )

            src_ref = AnomalySourceRef(
                event_id=str(event_id),
                source=str(row.get("source", "prefetch")),
                path=row.get("path"),
            )

            def dt_to_iso(dt_obj: datetime | None):
                if dt_obj is None:
                    return None
                return dt_obj.isoformat().replace("+00:00", "Z")

            metrics = {
                "pf_creation_time": dt_to_iso(pf_ctime),
                "exe_creation_time": dt_to_iso(exe_ctime),
                "last_run_times": [dt_to_iso(t) for t in last_runs],
                "future_run_count": int(len(future_runs)),
            }

            # Severity
            if len(future_runs) >= 2:
                severity = "high"
                sev_score = 4.5
            else:
                severity = "medium"
                sev_score = 3.5

            summary = "Prefetch run-time inconsistency: " + " ".join(reasons)

            anomalies.append(
                Anomaly(
                    anomaly_id=f"R6-{event_id}",
                    anomaly_type="prefetch_runtime_inconsistency",
                    severity=severity,
                    sev_score=sev_score,
                    summary=summary,
                    host=row.get("host"),
                    sources=[src_ref],
                    metrics=metrics,
                    suggested_causes=[
                        "clock rollback",
                        "timestamp manipulation (timestomping)",
                        "partial or corrupted Prefetch data",
                    ],
                )
            )

        return anomalies

@register_rule
class PrefetchRunCountMismatchRule:
    """
    R7 – Prefetch run count mismatch (PF-R2).

    Flags Prefetch entries where:
    - run_count > 0 but Prefetch creation time is after all recorded run times,
      which is inconsistent with normal Prefetch behaviour.
    - run_count is extremely high for a brand-new executable (e.g. > 1000
      runs within 1 day of EXE creation), suggesting manipulation or heavy
      automated use.
    """
    id = "R7"
    name = "Prefetch run count mismatch (PF)"
    applies_to = ["prefetch", "prefetch_csv"]

    def run(self, events_df: pd.DataFrame, ctx: DetectionContext):
        if "source" not in events_df.columns or "attributes" not in events_df.columns:
            return []

        src_series = events_df["source"].astype(str)
        df = events_df[src_series.str.contains("prefetch", case=False, na=False)].copy()
        if df.empty:
            return []

        # Parse timestamp column
        df["ts"] = pd.to_datetime(df["timestamp_start"], utc=True, errors="coerce")
        df = df.dropna(subset=["ts"])
        if df.empty:
            return []

        try:
            now_utc = df["ts"].max().to_pydatetime()
        except Exception:
            now_utc = datetime.now(timezone.utc)

        def parse_times_list(value) -> list[datetime]:
            if value is None:
                return []
            if isinstance(value, (list, tuple)):
                values = value
            else:
                values = [value]
            out: list[datetime] = []
            def _parse_one(v) -> datetime | None:
                if isinstance(v, pd.Timestamp):
                    return v.to_pydatetime()
                if isinstance(v, datetime):
                    return v
                if not isinstance(v, str):
                    return None
                s = v.strip()
                if "T" in s or ("-" in s and ":" in s):
                    ts = pd.to_datetime(s, utc=True, errors="coerce")
                    if pd.notna(ts):
                        return ts.to_pydatetime()
                    return None
                for fmt in ("%d/%m/%Y %H:%M:%S", "%d/%m/%Y %H:%M", "%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M"):
                    try:
                        dt = datetime.strptime(s, fmt).replace(tzinfo=timezone.utc)
                        return dt
                    except Exception:
                        continue
                ts = pd.to_datetime(s, utc=True, errors="coerce")
                if pd.notna(ts):
                    return ts.to_pydatetime()
                return None
            for v in values:
                dt = _parse_one(v)
                if dt is not None:
                    out.append(dt)
            return out

        def get_last_run_times(attrs: dict, row_ts) -> list[datetime]:
            out: list[datetime] = []

            if pd.notna(row_ts):
                out.append(row_ts.to_pydatetime())
                
            if not isinstance(attrs, dict):
                return out
            
            for key in ["last_run_times", "last_run_time", "run_times"]:
                if key in attrs and attrs[key]:
                    out.extend(parse_times_list(attrs[key]))
                    return out
                
            prevs = []
            for i in range(0,7):
                v = attrs.get(f"prev_run{i}")
                if v:
                    prevs.append(v)

            if prevs:
                out.extend(parse_times_list(prevs))
            return out
        

        def get_exe_creation(attrs: dict):
            if not isinstance(attrs, dict):
                return None
            for key in [
                "exe_creation_time",
                "exe_ctime",
                "image_creation_time",
                "image_ctime",
                "file_creation_time",
            ]:
                if key in attrs and attrs[key]:
                    dt = parse_times_list(attrs[key])[0] if not isinstance(attrs[key], (list, tuple)) else (parse_times_list(attrs[key]) or [None])[0]
                    if dt is not None:
                        return dt
            return None

        def get_pf_creation(attrs: dict):
            if not isinstance(attrs, dict):
                return None
            for key in [
                "source_created",
                "pf_creation_time",
                "prefetch_creation_time",
                "pf_ctime",
            ]:
                if key in attrs and attrs[key]:
                    dt = parse_times_list(attrs[key])[0] if not isinstance(attrs[key], (list, tuple)) else (parse_times_list(attrs[key]) or [None])[0]
                    if dt is not None:
                        return dt
            return None

        def get_run_count(attrs: dict) -> int | None:
            if not isinstance(attrs, dict):
                return None
            for key in ["run_count", "run_cnt", "execution_count"]:
                if key in attrs and attrs[key] is not None:
                    try:
                        return int(attrs[key])
                    except Exception:
                        return None
            return None

        def get_exe_name(attrs: dict) -> str | None:
            if not isinstance(attrs, dict):
                return None
            for key in ["exe_name", "image_name", "binary_name", "exe"]:
                val = attrs.get(key)
                if isinstance(val, str) and val:
                    return val.split("\\")[-1].split("/")[-1]
            return None

        df["_exe_ctime"] = df["attributes"].apply(get_exe_creation)
        df["_pf_ctime"] = df["attributes"].apply(get_pf_creation)
        df["_run_count"] = df["attributes"].apply(get_run_count)
        df["_exe_name"] = df["attributes"].apply(get_exe_name)

        # Fallback 1: if no last_run_times, use timestamp_start as single run
        df["_last_run_times"] = df.apply(
            lambda r: get_last_run_times(r["attributes"], r["ts"]),
            axis=1,
        )

        # Fallback 2: compute earliest timestamp per exe_name as inferred exe_ctime
        exe_first_seen = (
            df.dropna(subset=["_exe_name"])
              .groupby("_exe_name")["ts"]
              .min()
        )

        def infer_exe_ctime(row):
            exe_ctime = row["_exe_ctime"]
            if isinstance(exe_ctime, datetime):
                return exe_ctime
            exe_name = row["_exe_name"]
            if exe_name in exe_first_seen.index:
                return exe_first_seen.loc[exe_name].to_pydatetime()
            return None

        df["_exe_ctime_eff"] = df.apply(infer_exe_ctime, axis=1)

        # Fallback 3: if no PF creation time, use ts
        df["_pf_ctime_eff"] = df.apply(
            lambda r: r["_pf_ctime"] if isinstance(r["_pf_ctime"], datetime) else r["ts"].to_pydatetime(),
            axis=1,
        )

        anomalies: list[Anomaly] = []

        # tolerance
        future_tolerance_sec = 60
        high_run_threshold = 1000
        newfile_age_days = 1.0

        for idx, row in df.iterrows():
            last_runs: list[datetime] = row.get("_last_run_times") or []
            exe_ctime: datetime | None = row.get("_exe_ctime_eff")
            pf_ctime: datetime | None = row.get("_pf_ctime_eff")
            run_count = row.get("_run_count")

            if run_count is None:
                continue

            suspicious = False
            reasons: list[str] = []

            # run_count > 0 but Prefetch file created after all recorded runs
            if run_count > 0 and last_runs and pf_ctime is not None:
                latest_run = max(last_runs)
                if (pf_ctime - latest_run).total_seconds() > future_tolerance_sec:
                    suspicious = True
                    delta_sec = int((pf_ctime - latest_run).total_seconds())
                    reasons.append(
                        f"Prefetch creation time ({pf_ctime.isoformat().replace('+00:00', 'Z')}) "
                        f"is {delta_sec} seconds after the latest recorded run "
                        f"({latest_run.isoformat().replace('+00:00', 'Z')}) "
                        f"despite run_count={run_count}."
                    )

            if not suspicious:
                continue

            event_id = (
                row.get("id")
                or row.get("event_id")
                or f"idx-{idx}"
            )

            src_ref = AnomalySourceRef(
                event_id=str(event_id),
                source=str(row.get("source", "prefetch")),
                path=row.get("path"),
            )

            def dt_to_iso(dt_obj: datetime | None):
                if dt_obj is None:
                    return None
                return dt_obj.isoformat().replace("+00:00", "Z")

            metrics = {
                "run_count": int(run_count),
                "prefetch_creation_time": dt_to_iso(pf_ctime),
                "latest_run_time": dt_to_iso(max(last_runs) if last_runs else None),
                "exe_creation_time": dt_to_iso(exe_ctime),
                "high_run_threshold": int(high_run_threshold),
            }

            if run_count > high_run_threshold * 5:
                severity = "high"
                sev_score = 4.5
            else:
                severity = "medium"
                sev_score = 3.5

            summary = "Prefetch run count mismatch: " + " ".join(reasons)

            anomalies.append(
                Anomaly(
                    anomaly_id=f"R7-{event_id}",
                    anomaly_type="prefetch_run_count_mismatch",
                    severity=severity,
                    sev_score=sev_score,
                    summary=summary,
                    host=row.get("host"),
                    sources=[src_ref],
                    metrics=metrics,
                    suggested_causes=[
                        "manipulated Prefetch metadata",
                        "heavy automated execution (scripted)",
                        "partial Prefetch capture or export issues",
                    ],
                )
            )

        return anomalies

@register_rule
class PrefetchMissingBrowsersRule:
    """
    R8 – Prefetch missing for known browsers (PF-R3).

    If browser history clearly exists for a host (e.g. Chrome/Edge/Firefox
    history artifacts) but there are no Prefetch entries for common
    browser executables (chrome.exe, msedge.exe, firefox.exe, etc.),
    this may indicate Prefetch being disabled or tampered with.
    """
    id = "R8"
    name = "Prefetch missing for known browsers (PF)"
    applies_to = ["prefetch", "browser_history"]

    def run(self, events_df: pd.DataFrame, ctx: DetectionContext):
        if "source" not in events_df.columns:
            return []

        src_series = events_df["source"].astype(str).str.lower()

        browser_mask = (
            src_series.str.contains("history", na=False)
            | src_series.str.contains("chrome", na=False)
            | src_series.str.contains("firefox", na=False)
            | src_series.str.contains("edge", na=False)
            | src_series.str.contains("browser", na=False)
        )
        df_browser = events_df[browser_mask].copy()
        if df_browser.empty:
            return []

        # Prefetch rows
        pf_mask = src_series.str.contains("prefetch", na=False)
        df_pf = events_df[pf_mask].copy()
        if df_pf.empty:
            return []

        # Determine host per row (optional)
        df_browser["_host"] = df_browser["host"] if "host" in df_browser.columns else None
        df_pf["_host"] = df_pf["host"] if "host" in df_pf.columns else None

        known_browsers = {
            "chrome.exe",
            "msedge.exe",
            "microsoftedge.exe",
            "firefox.exe",
            "iexplore.exe",
            "opera.exe",
            "brave.exe",
            "vivaldi.exe",
            "safari.exe",
        }

        def get_exe_name(row) -> str | None:
            attrs = row.get("attributes") or {}
            path = row.get("path")

            if isinstance(attrs, dict):
                for key in ["exe_name", "image_name", "binary_name", "exe"]:
                    val = attrs.get(key)
                    if isinstance(val, str) and val:
                        return val.split("\\")[-1].split("/")[-1].lower()

            if isinstance(path, str) and path:
                return path.split("\\")[-1].split("/")[-1].lower()

            return None

        df_pf["_exe_name"] = df_pf.apply(get_exe_name, axis=1)

        anomalies: list[Anomaly] = []

        # Work per host
        hosts_browser = df_browser["_host"].fillna("unknown_host")
        hosts_pf = df_pf["_host"].fillna("unknown_host")

        for host in sorted(set(hosts_browser.unique())):
            # If Browser history empty
            host_browser = df_browser[hosts_browser == host]
            if host_browser.empty:
                continue

            host_pf = df_pf[hosts_pf == host]
            if host_pf.empty:
                # If no Prefetch for this host
                exe_names = set()
            else:
                exe_names = {
                    name for name in host_pf["_exe_name"].astype(str).str.lower()
                    if name and name != "nan"
                }

            present_browsers = exe_names.intersection(known_browsers)

            if present_browsers:
                # At least one known browser
                continue

            # If there is browser history but no Prefetch for any known browser
            sample = host_browser.iloc[0]
            event_id = (
                sample.get("id")
                or sample.get("event_id")
                or "browser-sample"
            )

            src_ref = AnomalySourceRef(
                event_id=str(event_id),
                source=str(sample.get("source", "browser_history")),
                path=sample.get("path"),
            )

            metrics = {
                "host": host if host != "unknown_host" else None,
                "known_browsers_expected": sorted(known_browsers),
                "prefetch_exe_names_observed": sorted(exe_names),
            }

            summary = (
                "Browser history artifacts present but no Prefetch entries found "
                "for common browser executables (Prefetch may be disabled or tampered)."
            )

            anomalies.append(
                Anomaly(
                    anomaly_id=f"R8-{host}",
                    anomaly_type="prefetch_missing_browsers",
                    severity="medium",
                    sev_score=3.5,
                    summary=summary,
                    host=None if host == "unknown_host" else host,
                    sources=[src_ref],
                    metrics=metrics,
                    suggested_causes=[
                        "Prefetch disabled via policy or registry",
                        "system configured for minimal artefact persistence",
                        "attacker tampered with Prefetch files",
                    ],
                )
            )

        return anomalies

@register_rule
class BrowserTimestampRegressionRule:
    """
    R9 – Browser history timestamp regression (BH-R1).

    For each URL, visit timestamps should be roughly monotonic.
    Flag if a later record's timestamp is *before* an earlier one
    by more than epsilon (ctx.epsilon_backstep_s).
    """
    id = "R9"
    name = "Browser timestamp regression (BH)"
    applies_to = ["browser_history", "chrome_history", "firefox_history", "edge_history"]

    def run(self, events_df: pd.DataFrame, ctx: DetectionContext):
        if "source" not in events_df.columns or "timestamp_start" not in events_df.columns:
            return []

        src_series = events_df["source"].astype(str)
        df = events_df[
            src_series.str.contains("history|chrome|firefox|edge|browser", case=False, na=False)
        ].copy()
        if df.empty:
            return []

        df["ts"] = pd.to_datetime(df["timestamp_start"], utc=True, errors="coerce")

        # Derive URL
        if "url" in df.columns:
            df["_url"] = df["url"]
        elif "attributes" in df.columns:
            def get_url(attrs):
                if isinstance(attrs, dict):
                    return (
                        attrs.get("url")
                        or attrs.get("location")
                        or attrs.get("page_url")
                    )
                return None
            df["_url"] = df["attributes"].apply(get_url)
        else:
            return []

        df = df.dropna(subset=["ts", "_url"])
        if df.empty:
            return []

        epsilon = getattr(ctx, "epsilon_backstep_s", 0) or 0
        anomalies: list[Anomaly] = []

        # Keep original index so we can reference original rows
        df = df.reset_index().rename(columns={"index": "_orig_idx"})

        for url, g in df.sort_values(["_url", "_orig_idx"]).groupby("_url"):
            g = g.reset_index(drop=True)
            for i in range(len(g) - 1):
                prev = g.iloc[i]
                cur = g.iloc[i + 1]

                delta_sec = (cur["ts"] - prev["ts"]).total_seconds()
                if delta_sec >= -epsilon:
                    continue

                backstep_sec = int(-delta_sec)

                # Build source refs for both records
                prev_event_id = (
                    prev.get("id")
                    or prev.get("event_id")
                    or f"idx-{prev['_orig_idx']}"
                )
                cur_event_id = (
                    cur.get("id")
                    or cur.get("event_id")
                    or f"idx-{cur['_orig_idx']}"
                )

                prev_src = AnomalySourceRef(
                    event_id=str(prev_event_id),
                    source=str(prev.get("source", "browser_history")),
                    path=prev.get("path"),
                )
                cur_src = AnomalySourceRef(
                    event_id=str(cur_event_id),
                    source=str(cur.get("source", "browser_history")),
                    path=cur.get("path"),
                )

                metrics = {
                    "url": url,
                    "backstep_seconds": backstep_sec,
                    "epsilon_seconds": int(epsilon),
                    "previous_timestamp": prev.get("timestamp_start"),
                    "current_timestamp": cur.get("timestamp_start"),
                }

                summary = (
                    f"Browser history for URL {url!r} shows timestamp regression: "
                    f"time jumped backwards by {backstep_sec} seconds."
                )

                anomalies.append(
                    Anomaly(
                        anomaly_id=f"R9-{prev_event_id}-{cur_event_id}",
                        anomaly_type="browser_timestamp_regression",
                        severity="high" if backstep_sec > 60 else "medium",
                        sev_score=4.5 if backstep_sec > 60 else 3.5,
                        summary=summary,
                        host=prev.get("host") or cur.get("host"),
                        sources=[prev_src, cur_src],
                        metrics=metrics,
                        suggested_causes=[
                            "clock rollback (manual or VM snapshot)",
                            "manipulated browser history database",
                            "incomplete or out-of-order export of history",
                        ],
                    )
                )

        return anomalies

@register_rule
class BrowserImpossiblePatternRule:
    """
    R10 – Browser impossible visit patterns (BH-R2).

    Heuristics:
    - Extremely high page-visit rate in a very short window
        (e.g. hundreds/thousands of visits per second).
    - Many redirects with very few direct 'typed'/'clicked' visits.
    """
    id = "R10"
    name = "Browser impossible visit patterns (BH)"
    applies_to = ["browser_history", "chrome_history", "firefox_history", "edge_history"]

    def run(self, events_df: pd.DataFrame, ctx: DetectionContext):
        if "source" not in events_df.columns or "timestamp_start" not in events_df.columns:
            return []

        src_series = events_df["source"].astype(str)
        df = events_df[
            src_series.str.contains("history|chrome|firefox|edge|browser", case=False, na=False)
        ].copy()
        if df.empty:
            return []

        df["ts"] = pd.to_datetime(df["timestamp_start"], utc=True, errors="coerce")

        # Derive URL
        if "url" in df.columns:
            df["_url"] = df["url"]
        elif "attributes" in df.columns:
            def get_url(attrs):
                if isinstance(attrs, dict):
                    return (
                        attrs.get("url")
                        or attrs.get("location")
                        or attrs.get("page_url")
                    )
                return None
            df["_url"] = df["attributes"].apply(get_url)
        else:
            df["_url"] = None

        df = df.dropna(subset=["ts"])
        if df.empty:
            return []

        anomalies: list[Anomaly] = []

        # High page rate
        df_rate = df.set_index("ts").sort_index()
        # Count visits per second
        per_sec = df_rate["_url"].resample("1s").count()

        # Threshold
        high_rate_threshold = 50

        host_series = df.get("host")
        host = None
        if host_series is not None and host_series.notna().any():
            host = host_series.mode().iat[0]

        for sec_start, count in per_sec.items():
            count = int(count)
            if count < high_rate_threshold:
                continue

            sec_end = sec_start + pd.to_timedelta("1s")
            window_rows = df_rate.loc[sec_start:sec_end]

            # Take first and last row in that 1s window
            if window_rows.empty:
                continue
            first_row = window_rows.iloc[0]
            last_row = window_rows.iloc[-1]

            first_event_id = (
                first_row.get("id")
                or first_row.get("event_id")
                or f"idx-{first_row.name}"
            )
            last_event_id = (
                last_row.get("id")
                or last_row.get("event_id")
                or f"idx-{last_row.name}"
            )

            first_ref = AnomalySourceRef(
                event_id=str(first_event_id),
                source=str(first_row.get("source", "browser_history")),
                path=first_row.get("path"),
            )
            last_ref = AnomalySourceRef(
                event_id=str(last_event_id),
                source=str(last_row.get("source", "browser_history")),
                path=last_row.get("path"),
            )

            ws_iso = sec_start.to_pydatetime().isoformat().replace("+00:00", "Z")
            we_iso = sec_end.to_pydatetime().isoformat().replace("+00:00", "Z")

            metrics = {
                "window_start": ws_iso,
                "window_end": we_iso,
                "visit_count": count,
                "threshold": int(high_rate_threshold),
                "window": "1s",
            }

            summary = (
                f"Browser history shows {count} page visits within a 1-second window "
                f"({ws_iso}–{we_iso}), suggesting scripted or automated activity."
            )

            anomalies.append(
                Anomaly(
                    anomaly_id=f"R10-highrate-{ws_iso}",
                    anomaly_type="browser_impossible_visit_rate",
                    severity="high",
                    sev_score=4.5,
                    summary=summary,
                    host=host,
                    sources=[first_ref, last_ref],
                    metrics=metrics,
                    suggested_causes=[
                        "automated/scripted browsing",
                        "malware performing large-scale HTTP requests",
                        "bulk history injection or corrupted export",
                    ],
                )
            )

        # (2) Redirect-heavy with almost no human navigation
        # Extract transition/visit type
        if "attributes" in df.columns:
            def get_transition(attrs):
                if isinstance(attrs, dict):
                    return (
                        attrs.get("transition")
                        or attrs.get("transition_type")
                        or attrs.get("visit_type")
                    )
                return None
            df["_transition"] = df["attributes"].apply(get_transition)
        else:
            df["_transition"] = None

        def classify_transition(val):
            if not isinstance(val, str):
                return "unknown"
            v = val.lower()
            if "typed" in v or "manual" in v:
                return "typed"
            if "link" in v or "click" in v:
                return "clicked"
            if "redirect" in v:
                return "redirect"
            return "other"

        df["_tclass"] = df["_transition"].apply(classify_transition)

        redirect_count = int((df["_tclass"] == "redirect").sum())
        human_count = int(df["_tclass"].isin(["typed", "clicked"]).sum())

        # Threshold
        redirect_threshold = 100
        ratio_threshold = 10.0

        if redirect_count >= redirect_threshold and (human_count == 0 or redirect_count >= ratio_threshold * max(human_count, 1)):
            # Use earliest row as a reference
            df_sorted = df.sort_values("ts")
            row = df_sorted.iloc[0]

            event_id = (
                row.get("id")
                or row.get("event_id")
                or f"idx-{df_sorted.index[0]}"
            )

            src_ref = AnomalySourceRef(
                event_id=str(event_id),
                source=str(row.get("source", "browser_history")),
                path=row.get("path"),
            )

            metrics = {
                "redirect_count": redirect_count,
                "human_nav_count": human_count,
                "redirect_to_human_ratio": (
                    float(redirect_count) / float(human_count or 1)
                ),
                "redirect_threshold": int(redirect_threshold),
                "ratio_threshold": float(ratio_threshold),
            }

            summary = (
                "Browser history shows many redirect-type visits with very few "
                "typed/clicked visits, suggesting injected redirects, adware, or "
                "malware-manipulated traffic."
            )

            anomalies.append(
                Anomaly(
                    anomaly_id=f"R10-redirect-imbalance-{event_id}",
                    anomaly_type="browser_redirect_heavy_pattern",
                    severity="medium" if human_count > 0 else "high",
                    sev_score=3.5 if human_count > 0 else 4.5,
                    summary=summary,
                    host=row.get("host"),
                    sources=[src_ref],
                    metrics=metrics,
                    suggested_causes=[
                        "malicious browser extension",
                        "traffic hijacking (DNS / proxy / adware)",
                        "automated redirect chain from injected content",
                    ],
                )
            )

        return anomalies

@register_rule
class BrowserDownloadNoVisitRule:
    """
    R11 – Downloads without matching visits (BH-R3).

    If a suspicious file (e.g. .exe) is downloaded but there is no
    corresponding visit to the download URL (or its base URL) in
    browser history, flag as potential selective history deletion.
    """
    id = "R11"
    name = "Browser downloads without matching visits (BH)"
    applies_to = ["browser_history", "chrome_history", "firefox_history", "edge_history"]

    def run(self, events_df: pd.DataFrame, ctx: DetectionContext):
        if "source" not in events_df.columns or "timestamp_start" not in events_df.columns:
            return []

        src_series = events_df["source"].astype(str)
        df = events_df[
            src_series.str.contains("history|chrome|firefox|edge|browser", case=False, na=False)
        ].copy()
        if df.empty:
            return []

        df["ts"] = pd.to_datetime(df["timestamp_start"], utc=True, errors="coerce")

        # Derive URL
        if "url" in df.columns:
            df["_url"] = df["url"]
        elif "attributes" in df.columns:
            def get_url(attrs):
                if isinstance(attrs, dict):
                    return (
                        attrs.get("url")
                        or attrs.get("location")
                        or attrs.get("page_url")
                    )
                return None
            df["_url"] = df["attributes"].apply(get_url)
        else:
            df["_url"] = None

        df = df.dropna(subset=["ts"])
        if df.empty:
            return []

        # Identify download-like rows
        def is_download_row(row) -> bool:
            attrs = row.get("attributes") or {}
            if isinstance(attrs, dict):
                if (
                    attrs.get("is_download") is True
                    or attrs.get("download_path")
                    or attrs.get("download_url")
                ):
                    return True

            url = row.get("_url") or row.get("url")
            if not isinstance(url, str):
                return False
            url_l = url.lower()
            # Common executable / payload extensions
            suspicious_exts = [
                ".exe", ".dll", ".msi", ".scr",
                ".bat", ".cmd", ".vbs", ".js", ".ps1",
            ]
            return any(url_l.endswith(ext) for ext in suspicious_exts)

        df = df.reset_index().rename(columns={"index": "_orig_idx"})

        df["_is_download"] = df.apply(is_download_row, axis=1)

        if not df["_is_download"].any():
            return []

        # Helper to strip query string for matching
        def strip_query(u: str | None) -> str | None:
            if not isinstance(u, str):
                return None
            return u.split("?", 1)[0]

        # Build a set of visited URLs
        non_download = df[~df["_is_download"]].copy()
        visited_urls = set(
            strip_query(u) for u in non_download["_url"].dropna()
        )

        anomalies: list[Anomaly] = []

        for _, row in df[df["_is_download"]].iterrows():
            attrs = row.get("attributes") or {}
            if not isinstance(attrs, dict):
                attrs = {}

            download_url = attrs.get("download_url") or row.get("_url") or row.get("url")
            stripped = strip_query(download_url)

            # Only care about URLs we can actually parse as string
            if not isinstance(stripped, str):
                continue

            if stripped in visited_urls:
                # If we have at least one non-download visit to this URL
                continue

            event_id = (
                row.get("id")
                or row.get("event_id")
                or f"idx-{row['_orig_idx']}"
            )

            src_ref = AnomalySourceRef(
                event_id=str(event_id),
                source=str(row.get("source", "browser_history")),
                path=row.get("path"),
            )

            metrics = {
                "download_url": download_url,
                "download_url_stripped": stripped,
                "timestamp": row.get("timestamp_start"),
                "has_matching_visit": False,
            }

            summary = (
                f"Suspicious download from {stripped!r} without any corresponding "
                "non-download visit in browser history. History may have been "
                "selectively deleted."
            )

            anomalies.append(
                Anomaly(
                    anomaly_id=f"R11-{event_id}",
                    anomaly_type="browser_download_without_visit",
                    severity="high",
                    sev_score=4.5,
                    summary=summary,
                    host=row.get("host"),
                    sources=[src_ref],
                    metrics=metrics,
                    suggested_causes=[
                        "selective deletion of browsing history entries",
                        "download performed via hidden/scripted context",
                        "incomplete or corrupted history export",
                    ],
                )
            )

        return anomalies
