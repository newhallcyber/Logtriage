"""LogTriage: parse JSON-lines authentication events."""
import argparse
import json
import sys
from datetime import datetime
from ipaddress import ip_address

def parse_event(line):
    event = json.loads(line)
    if not isinstance(event, dict):
        raise ValueError("Expected an event object")
    timestamp = datetime.fromisoformat(event["timestamp"])
    if timestamp.tzinfo is None:
        raise ValueError("Timestamp must include timezone")
    source = str(ip_address(event["source_ip"]))
    if event["outcome"] not in ("success", "failure"):
        raise ValueError("Invalid outcome")
    if not isinstance(event["username"], str) or not event["username"]:
        raise ValueError("Invalid username")
    return {"timestamp": timestamp.isoformat(), "source_ip": source,
            "username": event["username"], "outcome": event["outcome"]}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile")
    args = parser.parse_args()
    with open(args.logfile, encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                print(json.dumps(parse_event(line)))
            except (ValueError, KeyError, TypeError) as exc:
                print(f"Invalid event at line {number}: {exc}", file=sys.stderr)

if __name__ == "__main__":
    main()
