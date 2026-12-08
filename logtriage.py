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

def detect(events, threshold=5, window=300):
    """Return one alert per source per threshold crossing."""
    from collections import defaultdict, deque
    if threshold < 1 or window < 1:
        raise ValueError("Threshold and window must be positive")
    queues = defaultdict(deque)
    alerts = []
    for event in sorted(events, key=lambda e: datetime.fromisoformat(e["timestamp"])):
        if event["outcome"] != "failure":
            continue
        now = datetime.fromisoformat(event["timestamp"])
        q = queues[event["source_ip"]]
        while q and (now - q[0][0]).total_seconds() > window:
            q.popleft()
        q.append((now, event["username"]))
        if len(q) == threshold:
            alerts.append({"rule": "AUTH-001", "source_ip": event["source_ip"],
                           "severity": "high" if threshold >= 10 else "medium",
                           "failures": len(q), "start": q[0][0].isoformat(),
                           "end": now.isoformat(),
                           "users": sorted({user for _, user in q})})
    return alerts

def main():
    import csv
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("logfile")
    parser.add_argument("--threshold", type=int, default=5)
    parser.add_argument("--window", type=int, default=300)
    parser.add_argument("--format", choices=["json", "csv"], default="json")
    args = parser.parse_args()
    if args.threshold < 1 or args.window < 1:
        parser.error("threshold and window must be positive")
    events = []
    with open(args.logfile, encoding="utf-8") as stream:
        for number, line in enumerate(stream, 1):
            if not line.strip():
                continue
            try:
                events.append(parse_event(line))
            except (ValueError, KeyError, TypeError) as exc:
                print(f"Invalid event at line {number}: {exc}", file=sys.stderr)
    alerts = detect(events, args.threshold, args.window)
    if args.format == "json":
        print(json.dumps(alerts, indent=2))
    else:
        writer = csv.DictWriter(sys.stdout, fieldnames=["rule", "source_ip", "severity", "failures", "start", "end", "users"])
        writer.writeheader()
        for alert in alerts:
            writer.writerow({**alert, "users": json.dumps(alert["users"])})

if __name__ == "__main__":
    main()
