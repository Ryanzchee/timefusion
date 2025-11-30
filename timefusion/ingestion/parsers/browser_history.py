from __future__ import annotations

import os
import sqlite3
from typing import List, Optional

from ..base import ArtifactParser, register_parser
from ..schema import TimefusionEvent
from ...utils.time import chrome_webkit_to_dt, firefox_microseconds_to_dt, to_iso_utc


def _safe_connect(path: str) -> sqlite3.Connection:
    return sqlite3.connect(path)


@register_parser
class ChromeHistoryParser(ArtifactParser):
    name = "Chrome History (SQLite)"
    slug = "browser_chrome"
    produces_event_type = "browser_visit"

    def auto_detect(self, path: str) -> bool:
        base = os.path.basename(path).lower()
        return base in {"history", "history.db"} and os.path.isfile(path)

    def parse(self, target_path: str, host: Optional[str] = None) -> List[TimefusionEvent]:
        events: List[TimefusionEvent] = []
        conn = _safe_connect(target_path)
        cur = conn.cursor()
        cur.execute(
            """
            SELECT v.visit_time, u.url, u.title
            FROM visits v
            JOIN urls u ON v.url = u.id
            ORDER BY v.visit_time ASC
            """
        )
        for visit_time, url, title in cur.fetchall():
            try:
                dt = chrome_webkit_to_dt(int(visit_time))
                events.append(
                    TimefusionEvent(
                        source="browser",
                        artifact="Chrome History",
                        host=host,
                        path=target_path,
                        event_type=self.produces_event_type,
                        description=f"Visited {url}",
                        timestamp_start=to_iso_utc(dt),
                        attributes={
                            "url": url,
                            "title": title,
                            "browser": "chromium",
                        },
                        raw={"visit_time": visit_time},
                    )
                )
            except Exception:
                continue
        conn.close()
        return events

@register_parser
class EdgeHistoryParser(ArtifactParser):
    name = "Edge History (SQLite)"
    slug = "browser_edge"
    produces_event_type = "browser_visit"

    def auto_detect(self, path: str) -> bool:
        base = os.path.basename(path).lower()
        return base in {"history", "history.db"} and os.path.isfile(path)

    def parse(self, target_path: str, host: Optional[str] = None) -> List[TimefusionEvent]:
        events: List[TimefusionEvent] = []
        conn = _safe_connect(target_path)
        cur = conn.cursor()
        cur.execute(
            """
            SELECT v.visit_time, u.url, u.title
            FROM visits v
            JOIN urls u ON v.url = u.id
            ORDER BY v.visit_time ASC
            """
        )
        for visit_time, url, title in cur.fetchall():
            try:
                dt = chrome_webkit_to_dt(int(visit_time))
                events.append(
                    TimefusionEvent(
                        source="browser",
                        artifact="Edge History",
                        host=host,
                        path=target_path,
                        event_type=self.produces_event_type,
                        description=f"Visited {url}",
                        timestamp_start=to_iso_utc(dt),
                        attributes={
                            "url": url,
                            "title": title,
                            "browser": "edge",
                        },
                        raw={"visit_time": visit_time},
                    )
                )
            except Exception:
                continue
        conn.close()
        return events

@register_parser
class FirefoxHistoryParser(ArtifactParser):
    name = "Firefox Places (SQLite)"
    slug = "browser_firefox"
    produces_event_type = "browser_visit"

    def auto_detect(self, path: str) -> bool:
        base = os.path.basename(path).lower()
        return base in {"places.sqlite"} and os.path.isfile(path)

    def parse(self, target_path: str, host: Optional[str] = None) -> List[TimefusionEvent]:
        events: List[TimefusionEvent] = []
        conn = _safe_connect(target_path)
        cur = conn.cursor()
        cur.execute(
            """
            SELECT hv.visit_date, p.url, p.title
            FROM moz_historyvisits hv
            JOIN moz_places p ON hv.place_id = p.id
            ORDER BY hv.visit_date ASC
            """
        )
        for visit_date, url, title in cur.fetchall():
            try:
                dt = firefox_microseconds_to_dt(int(visit_date))
                events.append(
                    TimefusionEvent(
                        source="browser",
                        artifact="Firefox Places",
                        host=host,
                        path=target_path,
                        event_type=self.produces_event_type,
                        description=f"Visited {url}",
                        timestamp_start=to_iso_utc(dt),
                        attributes={
                            "url": url,
                            "title": title,
                            "browser": "firefox",
                        },
                        raw={"visit_date": visit_date},
                    )
                )
            except Exception:
                continue
        conn.close()
        return events