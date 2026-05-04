# SRP FILE ANALYZER 

- [SRP FILE ANALYZER](#srp-file-analyzer)
- [Objectives](#objectives)
- [Delivery](#delivery)
- [Requirements](#requirements)
  - [Arguments](#arguments)
    - [Options](#options)
- [Samples](#samples)
  - [Format](#format)
  - [Content](#content)
- [CLI](#cli)
  - [Project structure](#project-structure)
    - [How the pieces fit together](#how-the-pieces-fit-together)
    - [Expectations coverage](#expectations-coverage)
- [Usage](#usage)
  - [Venv](#venv)
  - [Tools](#tools)
  - [Run](#run)
    - [Examples](#examples)
- [Docker](#docker)
- [Assumptions](#assumptions)
  - [Format](#format-1)
  - [Input](#input)
  - [Output](#output)
  - [Operations](#operations)
    - [1. Most frequent IP](#1-most-frequent-ip)
    - [2. Least frequent IP](#2-least-frequent-ip)
    - [3. Events per second](#3-events-per-second)
    - [4. Total amount of bytes exchanged](#4-total-amount-of-bytes-exchanged)
  - [Other](#other)
- [Possible Improvements \& Updates](#possible-improvements--updates)


# Objectives

- Commandline tool 
- Arguments -> Log file: 
  - Location 
  - Operations 
- Result: operations 

# Delivery 
Please send us a link to a public repository of your choice containing your assignment project. 
If questions arise during development, please make assumptions and document it in the code 
or in the readme.

# Requirements 
- Packaged according latest PEP standards 

- Python >= 3.11

- Minimun: functioning and standalone CLI 
  - Improve if: DevSecOps best practices 

- Fault tolerance
  - Different inputs (format)
  - Different outputs (format)

- Dockerfile as entry point 
  - Include instructions 
  - How to run container/service


## Arguments 

- INPUT: Path to ONE or MORE files 
- OUTPUT: Path to a file to save in plain text JSON format

### Options 

- `--mfip` -> Most frequent IP 
- `--lfip` -> Least frequent IP 
- `--eps` -> events per second
- `--bytes` -> total amount of bytes exchanged 


# Samples 
Squid Proxy access logs

https://wiki.squid-cache.org/SquidFaq/SquidLogs#access.log_native_format_in_detail

**(!) user-definable logs (!)**

- File sample: "access.log.gz"
- Url file sample: "https://www.secrepo.com/squid/access.log.gz"


## Format 
- CSV (10 fields)
  - After the 2º field, splited by spaces

## Content 

``` bash
1157689324.156 1372 10.105.21.199 TCP_MISS/200 399 GET http://www[.]google-analytics[.]com/__utm.gif? badeyek DIRECT/66.102.9.147 image/gif
```

- Field 1: `1157689324.156` [Timestamp in seconds since the epoch]
- Field 2: `1372` [Response header size in bytes]
- Field 3: `10.105.21.199` [Client IP address]
- Field 4: `TCP_MISS/200` [HTTP response code]
- Field 5: `399` [Response size in bytes]
- Field 6: `GET` [HTTP request method]
- Field 7: `http://www.google-analytics.com/__utm.gif?` [URL]
- Field 8: `badeyek` [Username]
- Field 9: `DIRECT/66.102.9.147` [Type of access/destination IP address]
- Field 10: `image/gif` [Response type]

<br>

# CLI

## Project structure

``` bash
src/srp_file_analyzer/
├── cli.py          # Entry point. Argument parsing (argparse), orchestration of the full pipeline
├── input.py        # Input resolution: URLs, local files, directories, .gz decompression, SHA-256
├── parser.py       # Line-by-line Squid log parser: Event dataclass + ParserConfig (field mapping)
├── operations.py   # Metric computation: mfip, lfip, eps, bytes, consumes an Iterable[Event]
├── output.py       # Writes the final JSON result to disk (creates parent dirs if needed)
├── cache.py        # Cache read/write: stores parsed events as JSON keyed by SHA-256 of input file
├── manifest.py     # CacheManifest dataclass: records metadata of a cached run (sha, date, stats)
├── stats.py        # ParseStats dataclass: counters for lines parsed, skipped, invalid fields, timestamps
└── log.py          # Logging setup: returns a configured logger, level settable via --log-level
```

### How the pieces fit together

``` bash
[User CLI args]
      │
      ▼
   cli.py  ── input.py -> resolves each input (URL / file / directory) into a readable stream
      │                       decompresses .gz on the fly; computes SHA-256 for cache keying
      │
      ├── cache.py -> if --use-cache and a .json cache exists for that SHA, load events, improving analysis speed
      │                       otherwise parse and write a new cache entry
      │
      ├── parser.py ->  reads the text stream line by line and returns Event objects
      │                       ParserConfig maps field numbers to semantic names (configurable)
      │                       ParseStats tracks quality metrics (skipped lines, field histogram…)
      │
      ├──► operations.py -> receives Iterable[Event] + selected flags, returns result dict
      │                       implements: mfip / lfip (with tie handling), eps (avg/min/max per day),
      │                       bytes (header + body, total and per day)
      │
      └──► output.py -> serialises result dict to pretty-printed JSON and writes to -o path
```

### Expectations coverage

| Requirement                                     | Module(s) |
|------------------------------------------------ |---------- |
| CLI with positional input + `-o` output         | `cli.py` |
| One or more input files / URL / directory       | `input.py` |
| `.gz` decompression                             | `input.py` |
| Squid log parsing (10 fields, space-separated)  | `parser.py`, `ParserConfig` |
| `--mfip` / `--lfip` (ties included)             | `operations.py` |
| `--eps` (avg, min, max per day)                 | `operations.py` |
| `--bytes` (header + body, per day)              | `operations.py` |
| Plain text JSON output                          | `output.py` |
| Cache to avoid re-parsing (SHA-256 key)         | `cache.py`, `manifest.py`, `cli.py` |
| Fault tolerance (bad lines, encoding errors)    | `parser.py`, `input.py` |
| Configurable log level                          | `log.py`, `cli.py` |
| Docker packaging with `ENTRYPOINT`              | `Dockerfile` |


# Usage 

## Venv

``` bash
python3.11 -m venv .venv
source .venv/bin/activate
``` 
## Tools 

``` bash
python -m pip install -U pip setuptools wheel
pip install -e .
```

## Run
```bash 
srp_file_analyzer 
python -m srp_file_analyzer.cli
```

### Examples

``` bash
srp_file_analyzer ../logs/access.log.gz -o ./temporal/test.txt --mfip

srp_file_analyzer ../logs/access.log -o ./temporal/test2.txt --mfip --lfip --eps --bytes --use-cache --cache-dir ./temporal-cache

srp_file_analyzer ../logs/t2 -o ./temporal/test3.txt --use-cache

srp_file_analyzer https://www.secrepo.com/squid/access.log.gz -o ./temporal/test4.txt
```

<br>

# Docker 

Build: 

```bash 
docker build -t srp-file-analyzer:latest .

docker build -t srp_file_analyzer .
```

Run: 

``` bash 
docker run --rm \
  -v "$PWD/logs:/data/logs:ro" \
  -v "$PWD/out:/data/out" \
  srp-file-analyzer:latest \
  /data/logs --output /data/out/out.json --eps --bytes

# Using URL
docker run --rm \
  -v $(pwd)/temporal_docker:/app/temporal \
  srp_file_analyzer \
  https://www.secrepo.com/squid/access.log.gz -o ./temporal/test5.txt

# Using a local file 
docker run --rm \
  -v $(pwd)/../logs:/app/logs:ro \
  -v $(pwd)/temporal_docker:/app/temporal \
  srp_file_analyzer \
  ./logs/access.log -o ./temporal/test6.txt --mfip --lfip --eps --bytes --use-cache

```

<br>

# Assumptions 

## Format 
- In the ingestion, the event will not change the format
- Encoding UTF-8
- Parser stats 
- Easy to modify Datasource fields 
- Possibility of using another CSV separator 
- Added an eleven field with only the IPs detected for easy usage 

## Input 
- This could digest:
  - Files
  - GZ files
  - URLs
  - Directories 

## Output 
- Plain text JSON: Instead making a massive JSON object, I decided to use a event-per-line approach
- Directory can be generated 
- Returns Operations in another file as a JSON object (should be smaller than the file with events) 
- Possibility of printing the events in the Standard exit 
- Overwrite previous file 

## Operations  

### 1. Most frequent IP 
- Apparently there are 2 IPs: source (FIELD 3) and destination (FIELD 9). Calculations will be done using both
 
### 2. Least frequent IP
- Same as Most frequent 
- Also in this one is possible to find multiple values at the same (least) level. In that scenario this will generate a list with all of them

### 3. Events per second
- It will provide min, max and average, total and per day 

### 4. Total amount of bytes exchanged
- Response Header (Field 2), Response Size (Field 5) and the SUM of both 
- Per day and totals

## Other
- Cache enabled for faster analysis of the same source (sha filtered)
- Logs

<br>

# Possible Improvements & Updates
- Identify URLS in the destination part as IPs 
- Review other kind of access log format and make it more flexible if the user configured Squid Proxy logs in another way
- Review IPs reputation 
- Blacklist IPs
- Top 10 most common IPs  