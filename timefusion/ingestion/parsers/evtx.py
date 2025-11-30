from __future__ import annotations

import os
import xml.etree.ElementTree as ET
from typing import List, Optional
import logging

from ..base import ArtifactParser, register_parser
from ..schema import TimefusionEvent
from ...utils.time import to_iso_utc

@register_parser
class EvtxParser(ArtifactParser):
    name = "Windows Event Logs (.evtx)"
    slug = "evtx"
    produces_event_type = "windows_event_log"

    def auto_detect(self, path: str) -> bool:
        return path.lower().endswith(".evtx") and os.path.isfile(path)

    def parse(self, target_path: str, host: Optional[str] = None) -> List[TimefusionEvent]:
        events: List[TimefusionEvent] = []
        parsed_count = 0
        skipped_count = 0

        try:
            from Evtx.Evtx import Evtx  
        except Exception as e:
            raise RuntimeError(
                "python-evtx is required for EVTX parsing. Install with 'pip install python-evtx'."
            ) from e

        from datetime import datetime, timezone

        with Evtx(target_path) as evtx:
            for record in evtx.records():
                try:
                    xml_str = record.xml()
                    root = ET.fromstring(xml_str)

                    if root.tag.startswith("{"):
                        ns_uri = root.tag.split("}", 1)[0][1:]
                        ns = {"e": ns_uri}

                        def find_root(tag: str):
                            return root.find(f"e:{tag}", ns)

                        def find_children(parent, tag: str):
                            return parent.findall(f"e:{tag}", ns) if parent is not None else []

                        system = find_root("System")
                        event_data = find_root("EventData")
                    else:
                        ns = {}

                        def find_root(tag: str):
                            return root.find(tag)

                        def find_children(parent, tag: str):
                            return parent.findall(tag) if parent is not None else []

                        system = root.find("System")
                        event_data = root.find("EventData")

                    # System metadata
                    provider_name = None
                    event_id = None
                    time_created = None
                    record_id = None
                    channel_name = None

                    if system is not None:
                        # Provider
                        if ns:
                            provider = system.find("e:Provider", ns)
                            ev_id_el = system.find("e:EventID", ns)
                            tc_el = system.find("e:TimeCreated", ns)
                        else:
                            provider = system.find("Provider")
                            ev_id_el = system.find("EventID")
                            tc_el = system.find("TimeCreated")

                        if provider is not None:
                            provider_name = provider.attrib.get("Name")

                        if ev_id_el is not None and ev_id_el.text:
                            event_id = ev_id_el.text

                        if tc_el is not None:
                            time_created = tc_el.attrib.get("SystemTime")

                        # EventRecordID (sequence) and Channel (stream)
                        if ns:
                            rec_el = system.find("e:EventRecordID", ns)
                            ch_el = system.find("e:Channel", ns)
                        else:
                            rec_el = system.find("EventRecordID")
                            ch_el = system.find("Channel")
                        if rec_el is not None and rec_el.text:
                            try:
                                record_id = int(rec_el.text)
                            except Exception:
                                record_id = rec_el.text
                        if ch_el is not None and ch_el.text:
                            channel_name = ch_el.text

                    # EventData key/values
                    data = {}
                    if event_data is not None:
                        # Handle both namespaced and non-namespaced Data tags
                        if ns:
                            data_elems = event_data.findall("e:Data", ns)
                        else:
                            data_elems = event_data.findall("Data")

                        for d in data_elems:
                            key = d.attrib.get("Name")
                            val = d.text
                            if key:
                                data[key] = val

                    # Description synthesis
                    description = (
                        f"EventID {event_id} from {provider_name}"
                        if (event_id or provider_name)
                        else "Windows Event"
                    )

                    # Normalize time (SystemTime is already UTC)
                    iso_time = None
                    if time_created:
                        try:
                            s = time_created.rstrip("Z")

                            # Keep fractional seconds (truncate to 6 digits for microseconds)
                            if "." in s:
                                s_no_frac, frac = s.split(".", 1)
                                frac_digits = "".join(ch for ch in frac if ch.isdigit())
                                frac_digits = frac_digits[:6]  # microseconds
                                if frac_digits:
                                    s = f"{s_no_frac}.{frac_digits}"
                                else:
                                    s = s_no_frac

                            dt = datetime.fromisoformat(s)
                            # EVTX SystemTime is UTC
                            if dt.tzinfo is None:
                                dt = dt.replace(tzinfo=timezone.utc)
                            iso_time = to_iso_utc(dt)
                        except Exception:
                            # Fall back to the raw string if parsing fails
                            iso_time = time_created

                    # Build TimefusionEvent
                    evt = TimefusionEvent(
                        source="evtx",
                        artifact="Windows Event Log",
                        host=host,
                        path=target_path,
                        event_type=self.produces_event_type,
                        description=description,
                        timestamp_start=iso_time,
                        timezone="UTC",
                        attributes={
                            "event_id": event_id,
                            "provider": provider_name,
                            "record_id": record_id,
                            "channel": channel_name,
                        },
                        raw={
                            "xml": xml_str,
                            "data": data,
                        },
                    )
                    events.append(evt)
                    parsed_count += 1

                except Exception:
                    # Skip malformed records but continue
                    skipped_count += 1
                    continue

        return events
