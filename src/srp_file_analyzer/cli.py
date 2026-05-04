import argparse
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import tempfile
from typing import Iterator, Optional

# Imports from other modules
from srp_file_analyzer.cache import write_cache, has_cache, json_path
from srp_file_analyzer.input import input_path_normalize, open_url, open_file, sha256sum
from srp_file_analyzer.manifest import CacheManifest
from srp_file_analyzer.operations import compute_metrics
from srp_file_analyzer.output import write_json
from srp_file_analyzer.parser import Event, parse_line

# Logger
from srp_file_analyzer.log import get_logger, configure_logging
log = get_logger()


def build_parser() -> argparse.ArgumentParser:
    a = argparse.ArgumentParser(prog="srp_file_analyzer", description="A tool to analyze SRP files")
    # I/O
    a.add_argument("input", nargs="+", help="Path to file/s to be analyzed")
    a.add_argument("-o", "--output", required=True, help="Path to output file (plain JSON)")

    # Options
    a.add_argument("--mfip", action="store_true", help="Most Frecuent IPs (by type)")
    a.add_argument("--lfip", action="store_true", help="Least Frecuent IPs (by type)")
    a.add_argument("--eps", action="store_true", help="Events per second (average, min, max)")
    a.add_argument("--bytes", action="store_true", help="Total bytes exchanged")

    # Cache
    a.add_argument("--use-cache", action="store_true", help="Use cache to avoid re-parsing files")
    a.add_argument("--cache-dir", default=".cache", help="Directory to store cache files (default: .cache)")

    # Log
    a.add_argument(
        "--log-level",
        default="INFO",
        choices=["DEBUG", "INFO", "WARNING", "ERROR"],
        help="Set the logging level (default: INFO)",
    )
    return a


def _ops_results_path(output: str) -> str:
    '''
    Defines another file for the output operations (format JSON)
    '''
    p = Path(output)
    return str(p.with_name(f"{p.stem}_ops_results.json"))


def _print_json_to_console(data: dict) -> None:
    '''
    Prints the results using the standard output 
    '''
    print(json.dumps(data, indent=2, sort_keys=True, ensure_ascii=False))


def _event_from_cached_obj(o: dict) -> Event:
    """
    Rebuild an event from a cached JSON line.
    """
    ips = o.get("ips") or {}
    # Backwards compatibility: if cached object has flattened IPs but no "ips" dict
    if not ips:
        src = o.get("source_ip")
        dst = o.get("destination_ip")
        if src:
            ips["source_ip"] = src
        if dst:
            ips["destination_ip"] = dst

    return Event(
        ts=o.get("ts"),
        header_bytes=o.get("header_bytes"),
        source_ip=o.get("source_ip"),
        response_bytes=o.get("response_bytes"),
        ips=ips,
        method=o.get("method"),
        url=o.get("url"),
        username=o.get("username"),
        response_code=o.get("response_code"),
        peer_and_dest=o.get("peer_and_dest"),
        mime=o.get("mime"),
    )


def _write_event_line(fp, ev: Event) -> None:
    """
    Writes one JSON line with the full event content.
    Additions: 
      - ips dict (for operations)
    """
    ips = ev.ips or {}
    obj = {
        "ts": ev.ts,
        "header_bytes": ev.header_bytes,
        "response_bytes": ev.response_bytes,
        "source_ip": ev.source_ip,
        "response_code": ev.response_code,
        "method": ev.method,
        "url": ev.url,
        "username": ev.username,
        "peer_and_dest": getattr(ev, "peer_and_dest", None),
        "mime": ev.mime,
        # Ips dict 
        "ips": ips,
    }
    fp.write(json.dumps(obj, separators=(",", ":"), ensure_ascii=False))
    fp.write("\n")


def main() -> int:
    '''
    Main method
    Read the input and delivers an output based on the defined arguments 
    '''
    # Arguments configuration 
    args = build_parser().parse_args()

    configure_logging(args.log_level)
    log.debug("~~~ DEBUG MODE - Starting ~~~")

    # Selected operations and flag to detect them
    selected = {
        "mfip": args.mfip,
        "lfip": args.lfip,
        "eps": args.eps,
        "bytes": args.bytes,
    }
    ops_mode = any(selected.values())

    # Input processing 
    input_objects = input_path_normalize(args.input)
    log.info("Input objects count: %d", len(input_objects))
    log.debug("Input objects: %s", input_objects)

    # Prepare output 
    out_path = Path(args.output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    if out_path.exists():
        log.warning("Output file %s already exists. It will be overwritten", out_path)

    def iter_events_and_write(f_out) -> Iterator[Event]:
        """
        Process the input/s and generates an Iterator of Events 
        Tries to use cache, with the exception of URLs as input 
        """
        for obj in input_objects:
            # Process URL as inputs, no caching 
            if str(obj).startswith("http://") or str(obj).startswith("https://"):
                log.info("Processing URL (no cache): %s", obj)
                with open_url(obj) as f_in:
                    for line in f_in:
                        ev = parse_line(line)
                        if ev is None:
                            continue
                        _write_event_line(f_out, ev)
                        yield ev
                continue

            # Local file
            src_path = Path(obj)
            sha = sha256sum(src_path)

            # Use cache if requested and present
            if args.use_cache and has_cache(args.cache_dir, sha):
                cache_p = json_path(args.cache_dir, sha)
                log.info("Using cached JSON for %s (sha=%s)", obj, sha)
                with cache_p.open("r", encoding="utf-8") as cached:
                    for line in cached:
                        # 1) always write events output
                        f_out.write(line)

                        # 2) yield for ops if needed
                        if ops_mode:
                            try:
                                yield _event_from_cached_obj(json.loads(line))
                            except Exception:
                                continue
                continue

            # Cache missing (or no --use-cache argument)
            log.info("Parsing source: %s (sha=%s)", obj, sha)

            # Generate a temporal file to process large files 
            tmp_fd, tmp_path = tempfile.mkstemp(prefix="srpfa_", suffix=".json")
            os.close(tmp_fd)

            # File statistics 
            lines_total = 0
            events_emitted = 0
            lines_skipped = 0
            first_ts: Optional[float] = None
            last_ts: Optional[float] = None

            # Process file lines 
            with open_file(src_path) as f_in, open(tmp_path, "w", encoding="utf-8") as f_tmp:
                for line in f_in:
                    lines_total += 1
                    ev = parse_line(line)
                    if ev is None:
                        lines_skipped += 1
                        continue

                    events_emitted += 1
                    if ev.ts is not None:
                        first_ts = ev.ts if first_ts is None else first_ts
                        last_ts = ev.ts

                    # Always write output events
                    _write_event_line(f_out, ev)
                    # Keep tmp JSON for cache creation
                    _write_event_line(f_tmp, ev)

                    yield ev

            # Generate cache if requested
            if args.use_cache:
                manifest = CacheManifest(
                    sha256=sha,
                    source=str(obj),
                    created_at_utc=datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
                    lines_total=lines_total,
                    events_emitted=events_emitted,
                    lines_skipped=lines_skipped,
                    first_ts=first_ts,
                    last_ts=last_ts,
                )
                write_cache(args.cache_dir, sha, tmp_path, manifest)
                log.info("Cache generated for %s (sha=%s)", obj, sha)
                # After processing removes temporal data
                try:
                    os.remove(tmp_path)
                except OSError:
                    log.debug("Could not remove tmp file: %s", tmp_path, exc_info=True)
            else:
                # No cache requested: cleanup tmp file
                try:
                    os.remove(tmp_path)
                except OSError:
                    log.debug("Could not remove tmp file: %s", tmp_path, exc_info=True)

    # Parse or Operations + Parse modes 
    ops_result: Optional[dict] = None
    with out_path.open("w", encoding="utf-8") as f_out:
        if ops_mode:
            log.info("Mode: parse + operations")
            ops_result = compute_metrics(iter_events_and_write(f_out), selected)
        else:
            log.info("Mode: parse only")
            for _ in iter_events_and_write(f_out):
                pass

    log.info("Events written to: %s", out_path)

    # If operations were requested: write ops results file as separate JSON
    if ops_mode and ops_result is not None:
        ops_out = _ops_results_path(args.output)
        write_json(ops_out, ops_result)
        
        log.info("Operations results written to: %s", ops_out)
        # If needed it is possible to print the operations results in the standard output 
        # _print_json_to_console(ops_result)

    log.info("~~~ FINISHED ~~~")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())