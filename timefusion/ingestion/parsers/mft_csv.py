from __future__ import annotations

import csv
import os
from typing import List, Optional

from ..base import ArtifactParser, register_parser
from ..schema import TimefusionEvent
from ...utils.time import from_iso, to_iso_utc


@register_parser
class MFTCSVParser(ArtifactParser):
    name = "NTFS $MFT (MFTECmd CSV)"
    slug = "mft_csv"
    produces_event_type = "ntfs_file_event"

    def auto_detect(self, path: str) -> bool:
        return path.lower().endswith(".csv") and os.path.isfile(path)

    def parse(self, target_path: str, host: Optional[str] = None) -> List[TimefusionEvent]:
        events: List[TimefusionEvent] = []
        with open(target_path, "r", encoding="utf-8", errors="ignore", newline="") as f:
            def _clean_lines():
                first = True
                for line in f:
                    if first:
                        first = False
                        if line.startswith("\ufeff"):
                            line = line.replace("\ufeff", "", 1)
                    if "\x00" in line:
                        line = line.replace("\x00", "")
                    yield line

            reader = csv.DictReader(_clean_lines())
            for row in reader:
                filename = (
                    row.get("FileName")
                )
                parent_path = (
                    row.get("ParentPath")
                )
                raw_si_ctime = (
                    row.get("Created0x10")
                )
                raw_fn_ctime = (
                    row.get("Created0x30")
                )
                
                raw_si_mtime = row.get("LastModified0x10")
                raw_fn_mtime = row.get("LastModified0x30")
                
                raw_si_rctime = row.get("LastRecordChange0x10")
                raw_fn_rctime = row.get("LastRecordChange0x30")
                
                raw_si_atime = row.get("LastAccess0x10")
                raw_fn_atime = row.get("LastAccess0x30")

                si_ctime = None
                if raw_si_ctime:
                    try:
                        dt = from_iso(raw_si_ctime)
                        si_ctime=to_iso_utc(dt.replace(microsecond=0))
                    except Exception:
                        try:
                            base = raw_si_ctime.split("Z")[0].replace("T"," ")
                            base = base.split(".",1)[0]
                            dt = from_iso(base)
                            si_ctime= to_iso_utc(dt.replace(microsecond=0))
                        except Exception:
                            si_ctime=base.replace(" ","T") + "Z" if base else raw_si_ctime

                fn_ctime = None
                if raw_fn_ctime:
                    try:
                        dt = from_iso(raw_fn_ctime)
                        fn_ctime=to_iso_utc(dt.replace(microsecond=0))
                    except Exception:
                        try:
                            base = raw_fn_ctime.split("Z")[0].replace("T"," ")
                            base = base.split(".",1)[0]
                            dt = from_iso(base)
                            fn_ctime= to_iso_utc(dt.replace(microsecond=0))
                        except Exception:
                            fn_ctime=base.replace(" ","T") + "Z" if base else raw_fn_ctime
                
                si_mtime = None
                if raw_si_mtime:
                    try:
                        dt = from_iso(raw_si_mtime)
                        si_mtime=to_iso_utc(dt.replace(microsecond=0))
                    except Exception:
                        try:
                            base = raw_si_mtime.split("Z")[0].replace("T"," ")
                            base = base.split(".",1)[0]
                            dt = from_iso(base)
                            si_mtime= to_iso_utc(dt.replace(microsecond=0))
                        except Exception:
                            si_mtime=base.replace(" ","T") + "Z" if base else raw_si_mtime

                fn_mtime = None
                if raw_fn_mtime:        
                    try:
                        dt = from_iso(raw_fn_mtime)
                        fn_mtime=to_iso_utc(dt.replace(microsecond=0))
                    except Exception:
                        try:
                            base = raw_fn_mtime.split("Z")[0].replace("T"," ")
                            base = base.split(".",1)[0]
                            dt = from_iso(base)
                            fn_mtime= to_iso_utc(dt.replace(microsecond=0))
                        except Exception:
                            fn_mtime=base.replace(" ","T") + "Z" if base else raw_fn_mtime

                si_rctime = None
                if raw_si_rctime:
                    try:
                        dt = from_iso(raw_si_rctime)
                        si_rctime=to_iso_utc(dt.replace(microsecond=0))
                    except Exception:
                        try:
                            base = raw_si_rctime.split("Z")[0].replace("T"," ")
                            base = base.split(".",1)[0]
                            dt = from_iso(base)
                            si_rctime= to_iso_utc(dt.replace(microsecond=0))
                        except Exception:
                            si_rctime=base.replace(" ","T") + "Z" if base else raw_si_rctime

                fn_rctime = None
                if raw_fn_rctime:           
                    try:
                        dt = from_iso(raw_fn_rctime)
                        fn_rctime=to_iso_utc(dt.replace(microsecond=0))
                    except Exception:
                        try:
                            base = raw_fn_rctime.split("Z")[0].replace("T"," ")
                            base = base.split(".",1)[0]
                            dt = from_iso(base)
                            fn_rctime= to_iso_utc(dt.replace(microsecond=0))
                        except Exception:
                            fn_rctime=base.replace(" ","T") + "Z" if base else raw_fn_rctime
                
                si_atime = None
                if raw_si_atime:
                    try:
                        dt = from_iso(raw_si_atime)
                        si_atime=to_iso_utc(dt.replace(microsecond=0))
                    except Exception:
                        try:
                            base = raw_si_atime.split("Z")[0].replace("T"," ")
                            base = base.split(".",1)[0]
                            dt = from_iso(base)
                            si_atime= to_iso_utc(dt.replace(microsecond=0))
                        except Exception:
                            si_atime=base.replace(" ","T") + "Z" if base else raw_si_atime

                fn_atime = None
                if raw_fn_atime:
                    try:
                        dt = from_iso(raw_fn_atime)
                        fn_atime=to_iso_utc(dt.replace(microsecond=0))
                    except Exception:
                        try:
                            base = raw_fn_atime.split("Z")[0].replace("T"," ")
                            base = base.split(".",1)[0]
                            dt = from_iso(base)
                            fn_atime= to_iso_utc(dt.replace(microsecond=0))
                        except Exception:
                            fn_atime=base.replace(" ","T") + "Z" if base else raw_fn_atime
                
                description = f"File {filename} in {parent_path}".strip()
                attributes = {
                    "$si_ctime": si_ctime,
                    "$fn_ctime": fn_ctime,
                    "parent_path": parent_path,
                    "filename": filename,
                    "si_mtime": si_mtime,
                    "fn_mtime": fn_mtime,
                    "si_rctime": si_rctime,
                    "fn_rctime": fn_rctime,
                    "si_atime": si_atime,
                    "fn_atime": fn_atime,
                }

                events.append(
                    TimefusionEvent(
                        source="mft",
                        artifact="NTFS $MFT",
                        host=host,
                        path=target_path,
                        event_type=self.produces_event_type,
                        description=description,
                        timestamp_start=si_ctime,
                        attributes=attributes,
                        raw=row,
                    )
                )

        return events
