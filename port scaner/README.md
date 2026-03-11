# Serious Port Scanner

Scalable port scanner with thread and async engines, IPv4/IPv6 support, TCP+UDP probing, profile-based tuning, checkpoint resume, host discovery, and automation-friendly outputs.

## Key Capabilities
- Parallel scanning via `ThreadPoolExecutor` (`--engine thread`)
- Async TCP scanning via `asyncio` (`--engine async`)
- Multi-IP aggregation: a port is considered open if any resolved IP is open
- Multi-target scans including CIDR expansion
- Target-level parallelism (`--target-workers`) + chunk processing (`--target-chunk-size`)
- Profiles: `quick`, `balanced`, `aggressive`
- Port sources: explicit list, file, and top common ports
- Load control: rate limit, retries, backoff, jitter, per-host concurrency cap
- Open-port-first report with service names and timing
- Optional banner grab and TLS handshake probe
- Host discovery pre-check with strategy: `dns-only`, `tcp`, `hybrid`
- Resume interrupted scans via checkpoint (`--checkpoint-file --resume`)
  - Checkpoint is bound to scan fingerprint (ports/protocol/engine/profile/config)
- Progress output (`--progress`)
- JSON and CSV export
- Machine-readable summary (`--summary-json`) and event logs (`--log-format json`)
- Benchmark snapshots in JSONL (`--benchmark-file`)
- Guardrail for multi-target scans: consent file required

## Project Layout
- `portscanner/scanner.py` - thread-based scanner engine
- `portscanner/async_scanner.py` - asyncio TCP engine
- `portscanner/profiles.py` - scan profiles + override merge
- `portscanner/benchmark.py` - benchmark snapshot generator
- `portscanner/checkpoint.py` - checkpoint persistence for resume
- `portscanner/discovery.py` - host discovery helpers
- `portscanner/progress.py` - progress reporter
- `portscanner/ports.py` - ports parsing/top/exclusion/file loading
- `portscanner/targets.py` - lazy host/CIDR expansion
- `portscanner/report.py` - report and CSV formatting
- `portscanner/cli.py` - CLI entry point
- `tests/` - unit and e2e tests

## Quick Start
```bash
cd "/Users/ilyavassilyev/Desktop/port scaner"
python3 -m unittest discover -s tests -v
```

## CLI Examples
Single target TCP scan:
```bash
python3 -m portscanner 8.8.8.8 53,80,443
```

Profile + override:
```bash
python3 -m portscanner 8.8.8.8 1-1024 --profile quick --workers 600
```

Top ports + exclusions:
```bash
python3 -m portscanner example.com --top-ports 100 --exclude-ports 25,110,143
```

Async engine:
```bash
python3 -m portscanner 1.1.1.1 53,80,443 --engine async
```

UDP + TCP:
```bash
python3 -m portscanner 8.8.8.8 53,443 --protocol both
```

Host discovery + strategy + progress:
```bash
python3 -m portscanner 192.168.1.0/30 22,80 \
  --discover-hosts --discover-mode strict --discover-strategy tcp \
  --progress --consent-file consent.txt
```

Resume with checkpoint:
```bash
python3 -m portscanner 192.168.1.0/30 22,80 \
  --checkpoint-file state.json --resume --consent-file consent.txt
```

Chunked target processing:
```bash
python3 -m portscanner 10.0.0.0/16 22,80 --target-chunk-size 2000 --max-targets 60000 --consent-file consent.txt
```

Benchmark snapshot:
```bash
python3 -m portscanner 8.8.8.8 53,443 --benchmark-file bench.jsonl
```

JSON/CSV/summary outputs:
```bash
python3 -m portscanner 8.8.8.8 53,443 \
  --json result.json --csv probes.csv --summary-json summary.json --log-format json
```

## Exit Codes
- `0` - Success
- `2` - Invalid CLI input/config
- `3` - Runtime/network errors occurred
- `4` - No targets left to scan (resume/discovery filtering)
- `130` - Interrupted by user (Ctrl+C)

## Packaging
Install locally with CLI entrypoint:
```bash
python3 -m pip install -e .
portscanner 8.8.8.8 53,443
```

Run via compatibility script:
```bash
python3 port_scanner.py 8.8.8.8 53,443
```

## Legal Notice
Scan only systems you own or are explicitly authorized to test.
