#!/usr/bin/env python3
"""
Replays a JSON-lines alert file (like xtrust_alerts_received.jsonl) to PENM's
POST /v1/ingest/alerts, to test the endpoint without the xApp.

Python 3.8+, standard library only.

  python3 replay_alerts.py                                  # sample file, original pace
  python3 replay_alerts.py --now                            # timestamps moved to the present
  python3 replay_alerts.py --speed 0 --batch 50             # as fast as possible, 50 per POST
  python3 replay_alerts.py --url http://<host>:5555/v1/ingest/alerts --file my.jsonl

--now replaces each record's timestamp with the time it is sent (in a
batch, the last record gets the send time and the others keep their spacing
before it): the
alerts then show up in the UI's default "last hour" view, and a second
replay is not dropped as duplicates.

Exit status: 0 when every request got 200, 1 otherwise.
"""
import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))


def parse_args():
    p = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    p.add_argument("--url", default="http://localhost:5555/v1/ingest/alerts",
                   help="ingest URL (default: %(default)s)")
    p.add_argument("--file", default=os.path.join(HERE, "xtrust_alerts_received.jsonl"),
                   help="JSON-lines file (default: the sample next to this script)")
    p.add_argument("--speed", type=float, default=1.0,
                   help="1 = the file's own pace, 10 = ten times faster, 0 = no waiting")
    p.add_argument("--batch", type=int, default=1,
                   help="records per POST (default 1, like the xApp)")
    p.add_argument("--jsonl", action="store_true",
                   help="send batches as JSON lines instead of a JSON array")
    p.add_argument("--now", action="store_true",
                   help="stamp each record with the time it is sent")
    p.add_argument("--token", default=os.getenv("ALERTS_TOKEN", ""),
                   help="sent as 'Authorization: Bearer <token>' (default: $ALERTS_TOKEN; "
                        "not needed while the backend's ALERTS_TOKEN is unset)")
    args = p.parse_args()
    if args.batch < 1:
        p.error("--batch must be at least 1")
    if args.speed < 0:
        p.error("--speed must not be negative")
    return args


def parse_time(text):
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def format_time(value):
    return value.astimezone(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def load(path):
    with open(path, encoding="utf-8") as f:
        records = [json.loads(line) for line in f if line.strip()]
    if not records:
        sys.exit(f"{path} holds no records")
    return records, [parse_time(r["timestamp"]).timestamp() for r in records]


def post(url, records, as_jsonl, token):
    if len(records) == 1 and not as_jsonl:
        body, ctype = json.dumps(records[0]), "application/json"
    elif as_jsonl:
        body, ctype = "\n".join(json.dumps(r) for r in records) + "\n", "application/x-ndjson"
    else:
        body, ctype = json.dumps(records), "application/json"
    headers = {"Content-Type": ctype}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = urllib.request.Request(url, data=body.encode(), headers=headers, method="POST")
    try:
        with urllib.request.urlopen(request, timeout=10) as res:
            return res.status, res.read().decode(errors="replace")
    except urllib.error.HTTPError as err:
        return err.code, err.read().decode(errors="replace")


def main():
    args = parse_args()
    records, times = load(args.file)
    print(f"Sending {len(records)} records from {args.file} to {args.url} "
          f"({args.batch} per request, speed {args.speed or 'max'})")
    failures, stored, duplicates, rejected = 0, 0, 0, 0
    start_wall, start_file = time.monotonic(), times[0]
    for i in range(0, len(records), args.batch):
        chunk = records[i:i + args.batch]
        if args.speed:
            due = start_wall + (times[i] - start_file) / args.speed
            time.sleep(max(0.0, due - time.monotonic()))
        if args.now:
            # The last record of the batch gets the send time; the others keep
            # their spacing before it, so none lies in the future.
            sent_at = datetime.now(timezone.utc).timestamp()
            last = times[i + len(chunk) - 1]
            chunk = [
                dict(r, timestamp=format_time(datetime.fromtimestamp(
                    sent_at - (last - t), timezone.utc)))
                for r, t in zip(chunk, times[i:i + len(chunk)])
            ]
        try:
            status, text = post(args.url, chunk, args.jsonl, args.token)
        except (urllib.error.URLError, OSError) as err:
            sys.exit(f"Cannot reach {args.url}: {err}")
        first = chunk[0]
        label = f"{first['timestamp']} {first['event']:<16} {first['jamming_class']:<8}"
        if status == 200:
            body = json.loads(text)
            stored += body.get("stored", 0)
            duplicates += body.get("duplicates", 0)
            rejected += len(body.get("rejected", []))
            print(f"[{i + 1:>4}] {label} -> 200 stored={body.get('stored')} "
                  f"duplicates={body.get('duplicates')}"
                  + (f" rejected={body['rejected']}" if body.get("rejected") else ""))
        else:
            failures += 1
            print(f"[{i + 1:>4}] {label} -> {status} {text.strip()}")
    print(f"Done: stored {stored}, duplicates {duplicates}, rejected {rejected}, "
          f"failed requests {failures}")
    sys.exit(1 if failures else 0)


if __name__ == "__main__":
    main()
