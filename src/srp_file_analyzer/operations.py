from datetime import datetime, timezone
from collections import Counter, defaultdict
from math import floor
from typing import Iterable

from srp_file_analyzer.parser import Event
from srp_file_analyzer.log import get_logger
log = get_logger()

# * Functions 
def _ip_ties(counter: Counter[str], kind: str) -> dict:
    '''
    Function to get the max or the min of the IPs dict

    '''
    # If there is no data, then generate an empty dict
    if not counter:
        return {"count": None, "ips": []}

    # Elegimos el valor objetivo:
    # "max" -> More frequent IP
    # Other case -> least frequent IP
    if kind == "max":
        target_count = max(counter.values())
    else:
        target_count = min(counter.values())

    # In case of ties, we get the ips with the same count 
    tied_ips = []
    for ip, count in counter.items():
        if count == target_count:
            tied_ips.append(ip)

    # Sort output 
    tied_ips.sort()

    return {
        "count": int(target_count),
        "ips": tied_ips,
    }


def _day_key_from_day_bucket(day: int) -> str:
    '''
    Return the date in ISO format, to be used in statistics per day
    '''
    return datetime.fromtimestamp(day * 86400, tz=timezone.utc).date().isoformat()


# * Main function
def compute_metrics(events: Iterable[Event], selected: dict[str, bool]) -> dict:
    '''
    Get the results from the operation/s (provided by arguments) and the events
    '''
    out = {}

    ip_counters: dict[str, Counter[str]] = defaultdict(Counter)

    # Byte statistics total and per day
    total_body_bytes = 0
    total_header_bytes = 0
    day_bytes_body = defaultdict(int)
    day_bytes_headers = defaultdict(int)
    day_bytes_events = defaultdict(int)

    # EPS statistics (avg per day)
    day_events = defaultdict(int)
    day_min_sec: dict[int, int] = {}
    day_max_sec: dict[int, int] = {}

    for ev in events:
        # Count IPs 
        if selected.get("mfip") or selected.get("lfip"):
            for ip_type, ip in ev.ips.items():
                ip_counters[ip_type][ip] += 1

        # Count total Bytes (body / headers and body + headers)
        if selected.get("bytes"):
            hb = ev.header_bytes or 0
            rb = ev.response_bytes or 0
            total_header_bytes += hb
            total_body_bytes += rb

            # Bucket by day
            if ev.ts is not None:
                sec = floor(ev.ts) # it is necessary an integer to get the day
                day = sec // 86400 # seconds per day (24 * 60 * 60)
                day_bytes_headers[day] += hb
                day_bytes_body[day] += rb
                day_bytes_events[day] += 1

        # EPS per day (avg)
        if selected.get("eps") and ev.ts is not None:
            sec = floor(ev.ts) 
            day = sec // 86400
            day_events[day] += 1
            # stores the earliest second observed on that day
            day_min_sec[day] = sec if day not in day_min_sec else min(day_min_sec[day], sec)
            # stores the latest second observed
            day_max_sec[day] = sec if day not in day_max_sec else max(day_max_sec[day], sec)

    
    # Evaluates the most or less frequent ips, from the ip counters 
    if selected.get("mfip"):
        out["most_frequent_ip"] = {t: _ip_ties(c, "max") for t, c in sorted(ip_counters.items())}

    if selected.get("lfip"):
        out["least_frequent_ip"] = {t: _ip_ties(c, "min") for t, c in sorted(ip_counters.items())}

    # Get Bytes per day statistics  
    if selected.get("bytes"):
        by_day: dict[str, dict] = {}
        for day in set(day_bytes_body.keys()) | set(day_bytes_headers.keys()) | set(day_bytes_events.keys()):
            k = _day_key_from_day_bucket(day)
            headers = int(day_bytes_headers.get(day, 0))
            body = int(day_bytes_body.get(day, 0))
            by_day[k] = {
                "events": int(day_bytes_events.get(day, 0)),
                "response_bytes": body,
                "header_bytes": headers,
                "headers_plus_response_bytes": headers + body # total exchanged
            }
        
        # Fills output 
        out["bytes"] = {
            "totals": {
                "response_bytes": int(total_body_bytes),
                "header_bytes": int(total_header_bytes),
                "headers_plus_response_bytes": int(total_body_bytes + total_header_bytes),
            },
            "by_day": dict(sorted(by_day.items())),
        }

    # Get EPS per day statistics  
    if selected.get("eps"):
        if not day_events:
            out["events_per_second"] = {
                "mode": "per_day_avg",
                "days": 0,
                "avg": None,
                "min": None,
                "max": None,
                "total_events": 0,
                "by_day": {},
            }
        else:
            by_day: dict[str, dict] = {}
            day_avgs = []
            total_events = 0

            for day, num_ev in day_events.items():
                # Calculates how many seconds has that log in the day 
                # +1 in case is the first or the last event (avoid 0)
                window = (day_max_sec[day] - day_min_sec[day] + 1)
                if window <= 0:
                    continue
                avg_eps = num_ev / window
                day_avgs.append(avg_eps)
                total_events += num_ev

                k = _day_key_from_day_bucket(day)
                by_day[k] = {
                    "avg": avg_eps,
                    "window_seconds": int(window),
                    "events": int(num_ev),
                    "first_sec": int(day_min_sec[day]),
                    "last_sec": int(day_max_sec[day]),
                }

            out["events_per_second"] = {
                "mode": "per_day_avg",
                "days": len(by_day),
                "avg": (sum(day_avgs) / len(day_avgs)) if day_avgs else None,
                "min": min(day_avgs) if day_avgs else None,
                "max": max(day_avgs) if day_avgs else None,
                "total_events": int(total_events),
                "by_day": dict(sorted(by_day.items())),
            }

    return out