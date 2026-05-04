import json
from pathlib import Path

from srp_file_analyzer.manifest import CacheManifest

# * Functions 
def json_path(cache_dir: str, sha256: str) -> Path:
    '''
    Generates the final path of the cache
    '''
    return Path(cache_dir) / f"{sha256}.json"

def manifest_path(cache_dir: str, sha256: str) -> Path:
    '''
    Generates the final path of the manifest
    '''
    return Path(cache_dir) / f"{sha256}.manifest.json"

def has_cache(cache_dir: str, sha256: str) -> bool:
    '''
    Checks if the cache already exists in the given dir
    '''
    return json_path(cache_dir, sha256).exists()


# * Main definition 
def write_cache(cache_dir: str, 
                sha256: str, 
                json_tmp_path: str, 
                manifest: CacheManifest) -> None:
    '''
    Writes the cache and manifest files in the defined path
    '''
    cdir = Path(cache_dir)
    cdir.mkdir(parents=True, exist_ok=True)

    final_json = json_path(cache_dir, sha256)
    final_manifest = manifest_path(cache_dir, sha256)

    Path(json_tmp_path).replace(final_json)
    final_manifest.write_text(json.dumps(manifest.to_dict(), 
                                         indent=2, 
                                         sort_keys=True) 
                                         + "\n", encoding="utf-8")