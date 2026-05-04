from dataclasses import dataclass
from typing import Optional

from srp_file_analyzer.stats import ParseStats
from srp_file_analyzer.log import get_logger
log = get_logger()

@dataclass(frozen=True)
class ParserConfig:
    # Based on the log configuration
    ts: int = 1
    header_bytes: int = 2
    source_ip: int = 3
    response_code: int = 4
    response_bytes: int = 5
    method: int = 6
    url: int = 7
    username: int = 8
    peer_and_dest: int = 9
    mime: int = 10

@dataclass(frozen=True)
class Event:
    # Final parsed event
    ts: Optional[float]
    header_bytes: Optional[int]
    source_ip: Optional[str]
    response_bytes: Optional[int]
    ips: dict[str, str] # Additional fields
    response_code: Optional[str] = None
    method: Optional[str] = None
    url: Optional[str] = None
    username: Optional[str] = None
    peer_and_dest: Optional[str] = None
    mime: Optional[str] = None
    


def _get(parts: list[str], field_no_1_based: int) -> Optional[str]:
    i = field_no_1_based - 1
    return parts[i] if 0 <= i < len(parts) else None

def _parse_int(s: Optional[str]) -> Optional[int]:
    '''
    Operate integer
    '''
    if s is None:
        return None
    try:
        return int(s)
    except Exception:
        return None

def _parse_float(s: Optional[str]) -> Optional[float]:
    '''
    Operate float
    '''
    if s is None:
        return None
    try:
        return float(s)
    except Exception:
        return None
    
def _is_ipv4(s: str) -> bool:
    '''
    Check if field is ipv4
    '''
    parts = s.split(".")
    if len(parts) != 4:
        return False
    for p in parts:
        if not p.isdigit():
            return False
        n = int(p)
        if n < 0 or n > 255:
            return False
    return True

def _is_null_token(s: str | None) -> bool:
    '''
    Identifies when is void or null
    '''
    if s is None:
        return True
    return s.strip().lower() in {"-", "null", "none", ""}

def _normalize_token(s: str | None) -> str | None:
    '''
    Normalize null or void values
    '''
    return None if _is_null_token(s) else s

def _extract_destination_ip(peer_and_dest: str | None) -> str | None:
    '''
    Extract destination IP 
    Formats expected: 
        DIRECT/68.142.213.132
        NONE/-
        TIMEOUT_FIRST_PARENT_MISS/proxy2.syd.connect.com.au
    '''
    peer_and_dest = _normalize_token(peer_and_dest)
    if not peer_and_dest or "/" not in peer_and_dest:
        return None
    _, token = peer_and_dest.rsplit("/", 1)
    token = _normalize_token(token)
    if not token:
        return None
    return token if _is_ipv4(token) else None

# * Main function 
def parse_line(line: str, 
               cfg: ParserConfig | None = None, 
               stats: ParseStats | None = None,
               separator: str | None = None) -> Event | None:
    '''
    Parse the event line based on a pre-configuration 
    Generate parser stats
    '''
    # Default base config
    if cfg is None:
        cfg = ParserConfig()

    # Trim log line
    # ! WARN: use only if source doesn't make use of these extra spaces.
    line = line.strip()
    if not line:
        return None

    # Split line by the defined separator
    if separator is None:
        parts = line.split()
    else:
        parts = line.split(separator)
    
    # Prepares statistics 
    if stats:
        stats.note_fields_len(len(parts))

    # Timestamp 
    ts_s = _get(parts, cfg.ts)
    ts = _parse_float(ts_s)
    if stats and ts_s is not None and ts is None:
        stats.invalid_ts += 1

    # Header bytes
    hb_s = _get(parts, cfg.header_bytes)
    header_bytes = _parse_int(hb_s)
    if stats and hb_s is not None and header_bytes is None:
        stats.invalid_header_bytes += 1

    # Response bytes 
    rb_s = _get(parts, cfg.response_bytes)
    response_bytes = _parse_int(rb_s)
    if stats and rb_s is not None and response_bytes is None:
        stats.invalid_response_bytes += 1

    # Ips 
    source_ip = _get(parts, cfg.source_ip)
    dest_ip = _extract_destination_ip(_get(parts, cfg.peer_and_dest))
    # Generate a dictionary of IP addresses to process them later
    ips: dict[str, str] = {}
    if source_ip:
        ips["source_ip"] = source_ip
    if dest_ip:
        ips["destination_ip"] = dest_ip

    ev = Event(
        ts=ts,
        header_bytes=header_bytes,
        source_ip=source_ip,
        response_code=_get(parts, cfg.response_code),
        response_bytes=response_bytes,
        method=_get(parts, cfg.method),
        url=_get(parts, cfg.url),
        username=_get(parts, cfg.username),
        peer_and_dest=_get(parts, cfg.peer_and_dest),
        mime=_get(parts, cfg.mime),
        # Additional fields
        ips=ips, # Only when source_ip and destination_ip are present
    )

    # Detects when the line is empty or does not contain the minimum values
    if ev.ts is None and ev.header_bytes is None and ev.response_bytes is None and not ev.ips:
        if stats:
            stats.lines_skipped += 1
        return None

    if stats:
        stats.events_emitted += 1
        stats.note_ts(ev.ts)

    return ev