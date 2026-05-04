import json
from pathlib import Path
from typing import Iterable

from srp_file_analyzer.parser import Event
from srp_file_analyzer.log import get_logger
log = get_logger()

def write_json(output_path: str, data: dict) -> None:
    '''
    Writes the result in the provided path 
    '''
    path = Path(output_path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
    except PermissionError as e:
        log.error("Permissions error while generating the output folder")
        raise SystemExit(
            f"Error in directory permissions: {path.parent}. "
            f"Please select another output destination " + 
            "or change your folder permissions. More info: {e}"
        )
    path.write_text(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")