from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Optional


UTC = timezone.utc


def to_iso_utc(dt: Optional[datetime]) -> Optional[str]:
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def from_iso(s: str) -> datetime:
    # Accept both Z and offset-less formats
    try:
        if s.endswith("Z"):
            return datetime.strptime(s, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
        return datetime.fromisoformat(s)
    except Exception:
        # Fallback: try common Windows EVTX format
        try:
            return datetime.strptime(s, "%Y-%m-%d %H:%M:%S").replace(tzinfo=UTC)
        except Exception:
            raise


def chrome_webkit_to_dt(value: int) -> datetime:
    """Convert Chrome/Edge WebKit timestamp to UTC datetime.

    WebKit epoch starts at 1601-01-01, value is microseconds since then.
    """
    epoch = datetime(1601, 1, 1, tzinfo=UTC)
    return epoch + timedelta(microseconds=int(value))


def firefox_microseconds_to_dt(value: int) -> datetime:
    """Convert Firefox microseconds since Unix epoch to UTC datetime."""
    epoch = datetime(1970, 1, 1, tzinfo=UTC)
    return epoch + timedelta(microseconds=int(value))