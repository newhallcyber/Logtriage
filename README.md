# LogTriage

A Python SOC portfolio project for analyzing authentication logs and detecting potential brute-force activity.

## Quick start

Requires Python 3.11 or newer. No external dependencies.

```sh
python logtriage.py samples/auth.jsonl
python logtriage.py samples/auth.jsonl --threshold 5 --window 300 --format csv
python -m unittest -v
```

## Detection methodology

AUTH-001 groups failed authentication events by source IP and evaluates a rolling time window. The default threshold is five failures within 300 seconds. Alerts include timestamps, affected usernames and failure counts. Severity is medium by default and high when the configured threshold is at least ten.

## Data format

Each line is a JSON object with timestamp (ISO 8601 with timezone), source_ip, username and outcome (success or failure). Sample data is synthetic and uses documentation IP addresses.

## Limitations

This is an educational prototype, not a production SIEM. It processes logs in memory, does not detect distributed password spraying, and uses a simple threshold-based severity heuristic. Alerts require analyst validation; shared IPs and legitimate retries can cause false positives. Avoid uploading real authentication logs or sensitive data.

## Status

V0.1.0 development preview. Automated tests are provided; release validation is pending.

## Roadmap

- Additional log formats and detection rules
- Improved risk scoring and incident correlation
- Threat intelligence enrichment
- Analyst dashboard
