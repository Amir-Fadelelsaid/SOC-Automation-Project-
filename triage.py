"""Group normalized alerts for human review. No network or containment actions."""
import argparse
import ipaddress
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

PRIORITY = {"benign": "routine", "unknown": "review", "timeout": "review", "malicious": "urgent"}


def normalize(event):
    if not isinstance(event, dict):
        raise ValueError("expected a JSON object")
    out = {}
    for key in ("source", "event_id", "timestamp", "host", "rule_id", "source_ip"):
        value = event.get(key)
        if not isinstance(value, str) or not value.strip():
            raise ValueError(f"missing or invalid {key}")
        out[key] = value.strip()
    out["source_ip"] = str(ipaddress.ip_address(out["source_ip"]))
    when = datetime.fromisoformat(out["timestamp"])
    if when.tzinfo is None:
        raise ValueError("timestamp needs a UTC offset")
    out["timestamp"] = when.astimezone(timezone.utc).isoformat()
    reputation = event.get("reputation", "unknown")
    if not isinstance(reputation, str) or reputation not in PRIORITY:
        raise ValueError("invalid reputation")
    out["reputation"] = reputation
    return out


def triage(events):
    cases = {}
    for raw in events:
        event = normalize(raw)
        key = event["source"], event["event_id"]
        if key in cases:
            if cases[key]["event"] != event:
                raise ValueError("conflicting records share a source and event ID")
            cases[key]["deliveries"] += 1
            continue
        cases[key] = dict(event=event, deliveries=1, status="open",
                          priority=PRIORITY[event["reputation"]])
    return [cases[key] for key in sorted(cases)]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("path", type=Path, help="JSON object or array of alerts")
    args = parser.parse_args()
    try:
        data = json.loads(args.path.read_text(encoding="utf-8"))
        cases = triage(data if isinstance(data, list) else [data])
    except (ValueError, OSError) as error:
        print(f"Input rejected: {error}", file=sys.stderr)
        return 2
    print(json.dumps(cases, indent=2, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
