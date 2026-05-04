from dataclasses import dataclass, field
from typing import Optional

@dataclass
class ParseStats:
    # Statistics of the file (in case they are needed)
    lines_total: int = 0
    events_emitted: int = 0
    lines_skipped: int = 0

    invalid_ts: int = 0
    invalid_header_bytes: int = 0
    invalid_response_bytes: int = 0

    field_count_histogram: dict[int, int] = field(default_factory=dict)

    first_ts: Optional[float] = None
    last_ts: Optional[float] = None

    def note_fields_len(self, n: int) -> None:
        '''
        Calculates fields per event
            {10:2, 9:1 } -> means events with 10 fields 2 and with 9 fields 1 
        '''
        self.field_count_histogram[n] = self.field_count_histogram.get(n, 0) + 1

    def note_ts(self, ts: Optional[float]) -> None:
        '''
        Gets first and last timestamp (sorted events)
        '''
        if ts is None:
            return
        if self.first_ts is None:
            self.first_ts = ts
        self.last_ts = ts