from dataclasses import asdict, dataclass
from typing import Optional

@dataclass(frozen=True)
class CacheManifest:
    sha256: str
    source: str
    created_at_utc: str
    lines_total: int
    events_emitted: int
    lines_skipped: int
    first_ts: Optional[float]
    last_ts: Optional[float]

    def to_dict(self) -> dict:
        '''
        Converts Dataclass into a dict for the output cache
        '''
        return asdict(self)