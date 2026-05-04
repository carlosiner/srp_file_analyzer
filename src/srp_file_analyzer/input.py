import gzip
import hashlib
import io
from pathlib import Path
from typing import Iterable
import urllib.request
import http.client

from srp_file_analyzer.log import get_logger
log = get_logger()

# * Checks 
def _is_url(path: str) -> bool:
    '''
    Checks if input is URL
    '''
    return path.startswith("http://") or path.startswith("https://")


# * Functions 
def open_url(url: str) -> io.TextIOBase:
    '''
    Tries to open the url and get an stream of data
    If it is compressed, then return the content
    '''
    request = urllib.request.Request(url, headers={"User-Agent": "python-srp-file-analyzer/1.0"})
    response: http.client.HTTPResponse = urllib.request.urlopen(request)
    raw: io.BufferedReader = response

    encoding = (response.headers.get("Content-Encoding") or "").lower()
    is_gz = encoding == "gzip" or url.lower().endswith(".gz")

    if is_gz:
        gz = gzip.GzipFile(fileobj=raw)
        return io.TextIOWrapper(gz, encoding="utf-8", errors="replace")
    return io.TextIOWrapper(raw, encoding="utf-8", errors="replace")

def open_file(file: Path) -> io.TextIOBase:
    '''
    Tries to open a file to get the stream of data 
    If it is compressed, then return the content
    '''
    if str(file).endswith(".gz"):
            return gzip.open(file, "rt", encoding="utf-8", errors="replace")
    return file.open("r", encoding="utf-8", errors="replace")


def sha256sum(file_path: Path) -> str:
    '''
    Calculate the SHA256 hash of a file for Cache definition
    '''
    h = hashlib.sha256()
    chunk_size = 1024 * 1024 
    with file_path.open("rb") as f:
        while chunk := f.read(chunk_size):
            h.update(chunk)
    return h.hexdigest()


def _iterate_directory(path_dir: Path) -> Iterable[Path]:
    '''
    Generate a iterable of file paths from a directory (recursive)
    '''
    for fp in sorted(path_dir.rglob("*")):
        if fp.is_file():
            yield fp


def input_path_normalize(input_objects: Iterable[str]) -> list[str]:
    """
    Process the input content as a list of paths: 
    - URLs are identified
    - Paths are resolved (if they exist)
    """
    inputs: list[str] = []
    for obj in input_objects:
        if (_is_url(obj)):
            inputs.append(obj)
            continue
        p = Path(obj)
        if p.is_dir():
            inputs.extend([str(fp) for fp in _iterate_directory(p)])
        else: 
            inputs.append(p)
    return inputs