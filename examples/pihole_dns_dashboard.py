#!/usr/bin/env python3
"""Safe home-network DNS activity dashboard for Pi-hole logs.

This script is intended for networks and devices you own/manage (or where all
users have explicitly consented). It does **not** perform packet interception,
MITM, or traffic decryption.

Features
--------
- Tails a Pi-hole log file in real time.
- Parses DNS query lines (domain + client IP + timestamp).
- Appends parsed events to CSV.
- Serves a small live Flask dashboard with:
  - recent events
  - top domains per client

Usage
-----
1) Install dependencies:
   pip3 install flask

2) Run:
   python3 examples/pihole_dns_dashboard.py \
       --logfile /var/log/pihole/pihole.log \
       --csv dns_log.csv \
       --host 127.0.0.1 \
       --port 5000

3) Open: http://127.0.0.1:5000
"""

from __future__ import annotations

import argparse
import csv
import os
import re
import threading
import time
from collections import Counter, defaultdict, deque
from dataclasses import dataclass
from datetime import datetime
from typing import Deque, Dict

from flask import Flask, render_template_string

PATTERN = re.compile(
    r"^(?P<month>\w+)\s+(?P<day>\d+)\s+(?P<clock>\d{2}:\d{2}:\d{2}).*query\[[A-Z]+\]\s+(?P<domain>\S+)\s+from\s+(?P<client>\d+\.\d+\.\d+\.\d+)"
)

MONTHS = {
    "Jan": 1,
    "Feb": 2,
    "Mar": 3,
    "Apr": 4,
    "May": 5,
    "Jun": 6,
    "Jul": 7,
    "Aug": 8,
    "Sep": 9,
    "Oct": 10,
    "Nov": 11,
    "Dec": 12,
}


@dataclass(frozen=True)
class Event:
    timestamp: datetime
    client: str
    domain: str


class State:
    def __init__(self, recent_limit: int = 100) -> None:
        self.recent_events: Deque[Event] = deque(maxlen=recent_limit)
        self.per_client: Dict[str, Counter[str]] = defaultdict(Counter)
        self.lock = threading.Lock()

    def add(self, event: Event) -> None:
        with self.lock:
            self.recent_events.append(event)
            self.per_client[event.client][event.domain] += 1

    def snapshot(self, top_n: int = 20) -> dict:
        with self.lock:
            recent = list(self.recent_events)
            per_client = {
                client: counter.most_common(top_n)
                for client, counter in sorted(self.per_client.items())
            }
        return {"recent": recent, "per_client": per_client}


def parse_line(line: str, year: int | None = None) -> Event | None:
    match = PATTERN.search(line)
    if not match:
        return None

    month = MONTHS.get(match.group("month"))
    if month is None:
        return None

    day = int(match.group("day"))
    hour, minute, second = map(int, match.group("clock").split(":"))
    now = datetime.now()
    ts = datetime(year or now.year, month, day, hour, minute, second)

    return Event(
        timestamp=ts,
        client=match.group("client"),
        domain=match.group("domain").lower(),
    )


def tail_f(path: str):
    with open(path, "r", encoding="utf-8", errors="ignore") as log:
        log.seek(0, os.SEEK_END)
        while True:
            line = log.readline()
            if line:
                yield line
            else:
                time.sleep(0.5)


def ensure_csv(csv_path: str) -> None:
    if os.path.exists(csv_path):
        return
    with open(csv_path, "w", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(["timestamp", "client", "domain"])


def append_csv(csv_path: str, event: Event) -> None:
    with open(csv_path, "a", encoding="utf-8", newline="") as f:
        writer = csv.writer(f)
        writer.writerow(
            [event.timestamp.strftime("%Y-%m-%d %H:%M:%S"), event.client, event.domain]
        )


def monitor_loop(logfile: str, csv_path: str, state: State) -> None:
    for line in tail_f(logfile):
        event = parse_line(line)
        if event is None:
            continue
        state.add(event)
        append_csv(csv_path, event)


HTML = """
<!doctype html>
<html lang="nl">
  <head>
    <meta charset="utf-8" />
    <meta name="viewport" content="width=device-width, initial-scale=1" />
    <title>Pi-hole DNS Dashboard</title>
    <style>
      body { font-family: Arial, sans-serif; margin: 24px; color: #1f2937; }
      h1 { margin-bottom: 8px; }
      .muted { color: #6b7280; margin-bottom: 20px; }
      .panel { border: 1px solid #e5e7eb; border-radius: 10px; padding: 12px 16px; margin-bottom: 16px; }
      table { width: 100%; border-collapse: collapse; }
      th, td { border-bottom: 1px solid #f3f4f6; padding: 8px; text-align: left; }
      th { background: #f9fafb; }
      .client { margin-top: 16px; }
      .mono { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
    </style>
  </head>
  <body>
    <h1>Pi-hole DNS Dashboard</h1>
    <p class="muted">Alleen voor je eigen netwerk / expliciete toestemming.</p>

    <div class="panel">
      <h2>Laatste requests ({{ recent|length }})</h2>
      <table>
        <tr><th>Tijd</th><th>Client</th><th>Domein</th></tr>
        {% for e in recent|reverse %}
          <tr>
            <td class="mono">{{ e.timestamp.strftime('%Y-%m-%d %H:%M:%S') }}</td>
            <td class="mono">{{ e.client }}</td>
            <td>{{ e.domain }}</td>
          </tr>
        {% endfor %}
      </table>
    </div>

    <div class="panel">
      <h2>Top domeinen per client</h2>
      {% if not per_client %}
        <p class="muted">Nog geen data.</p>
      {% endif %}
      {% for client, domains in per_client.items() %}
        <div class="client">
          <h3 class="mono">{{ client }}</h3>
          <table>
            <tr><th>Domein</th><th>Aantal</th></tr>
            {% for domain, count in domains %}
              <tr><td>{{ domain }}</td><td class="mono">{{ count }}</td></tr>
            {% endfor %}
          </table>
        </div>
      {% endfor %}
    </div>

    <script>
      setTimeout(() => { window.location.reload(); }, 3000);
    </script>
  </body>
</html>
"""


def create_app(state: State) -> Flask:
    app = Flask(__name__)

    @app.route("/")
    def index():
        snapshot = state.snapshot(top_n=20)
        return render_template_string(
            HTML, recent=snapshot["recent"], per_client=snapshot["per_client"]
        )

    return app


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Pi-hole DNS CSV + live dashboard")
    parser.add_argument("--logfile", default="/var/log/pihole/pihole.log")
    parser.add_argument("--csv", default="dns_log.csv")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=5000)
    return parser.parse_args()


def main() -> None:
    args = parse_args()

    if not os.path.exists(args.logfile):
        raise SystemExit(
            f"Logbestand niet gevonden: {args.logfile}\n"
            "Gebruik --logfile met het juiste Pi-hole logpad."
        )

    ensure_csv(args.csv)
    state = State(recent_limit=100)

    worker = threading.Thread(
        target=monitor_loop, args=(args.logfile, args.csv, state), daemon=True
    )
    worker.start()

    app = create_app(state)
    app.run(host=args.host, port=args.port, debug=False)


if __name__ == "__main__":
    main()
