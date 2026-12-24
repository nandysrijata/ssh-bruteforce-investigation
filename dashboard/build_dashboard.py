#!/usr/bin/env python3
"""
build_dashboard.py: turn the log into the attack dashboard and the report chart.

    python3 dashboard/build_dashboard.py evidence/raw/SSH.log --year 2017

Writes dashboard/index.html, one self-contained file that opens in any browser
without a server or an internet connection, and reports/images/attempts_per_day.svg.
"""

import argparse
import json
import sys
from collections import Counter
from datetime import datetime, timedelta
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "analyzer"))
import ssh_investigator as tool  # noqa: E402

RETURNING = "193.201.224.232"


def group_name(link, position):
    """A short label for the source filter."""
    size = len(link["members"])
    if link["basis"].startswith("Same behaviour"):
        return "Main group (%d addresses)" % size
    if link["basis"].startswith("Runs of exactly"):
        return "Same run length (%d addresses)" % size
    if link["attempts_each"] > 5000:
        return "Repeated list (%d addresses)" % size
    if size >= 5:
        return "Device list (%d addresses)" % size
    return "Shared list %d (%d addresses)" % (position, size)


def collect(log, year):
    """Everything the page needs, with staff details already masked."""
    events, _, _ = tool.load(log, year)
    alerts = tool.detect(events)
    reviews = tool.review_logins(events)
    staff = tool.staff_addresses(reviews, alerts)
    attack = tool.without(events, staff)
    sources, names, _ = tool.investigate(attack)
    links = tool.link_sources(sources)
    owner_of = tool.load_owners(ROOT / "analyzer" / "network_owners.csv")

    start = datetime(year, events[0].time.month, events[0].time.day)
    hour = lambda moment: int((moment - start).total_seconds() // 3600)
    ips = sorted(sources, key=lambda ip: -sources[ip]["attempts"])
    users = sorted(names, key=lambda name: (-names[name]["attempts"], name))
    ip_index = {ip: i for i, ip in enumerate(ips)}
    user_index = {name: i for i, name in enumerate(users)}
    cells = Counter()
    for event in attack:
        if event.kind == "failed_password":
            cells[(hour(event.time), ip_index[event.ip], user_index[event.user])] += event.count

    pairs = [(p, n) for p, n in zip(events, events[1:]) if n.time - p.time > timedelta(hours=6)]
    main = next(link for link in links if link["basis"].startswith("Same behaviour"))
    shared = 0
    groups = []
    for link in links:
        name = group_name(link, shared + 1)
        shared += name.startswith("Shared list")
        groups.append({
            "name": name, "basis": link["basis"], "strength": link["strength"],
            "attempts": link["attempts_total"], "members": [ip_index[ip] for ip in link["members"]],
        })
    return {
        "start": start.strftime("%Y-%m-%d"),
        "sources": [[ip, (owner_of(ip) or {}).get("owner", "")] for ip in ips],
        "users": users,
        "rows": [number for key in sorted(cells) for number in (*key, cells[key])],
        "logins": [[hour(r["time"]), r["failures_24h"], int(tool.needs_confirming(r))] for r in reviews],
        "gaps": [[round((p.time - start).total_seconds() / 3600, 2), round((n.time - start).total_seconds() / 3600, 2)] for p, n in pairs],
        "main": [ip_index[ip] for ip in main["members"]],
        "groups": groups,
        "returning": ip_index[RETURNING],
        "limit": tool.BURST_FAILURES,
    }


def embed(data):
    """
    JSON that is safe inside a <script> tag. Attackers choose the usernames, so
    one could contain </script>. Escaping < > and & makes that harmless.
    """
    text = json.dumps(data, separators=(",", ":"), ensure_ascii=True)
    return text.replace("<", "\\u003c").replace(">", "\\u003e").replace("&", "\\u0026")


def report_chart(data):
    """A static picture of attempts per day for the written report."""
    days = 29
    main = set(data["main"])
    split = [[0, 0] for _ in range(days)]
    rows = data["rows"]
    for i in range(0, len(rows), 4):
        split[rows[i] // 24][0 if rows[i + 1] in main else 1] += rows[i + 3]
    left, right, top, bottom, width, height = 46, 8, 44, 30, 760, 300
    slot = (width - left - right) / days
    scale = (height - top - bottom) / 80000
    base = height - bottom
    start = datetime.strptime(data["start"], "%Y-%m-%d")
    out = [
        '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" role="img" font-family="system-ui, -apple-system, Segoe UI, sans-serif" font-size="11">' % (width, height),
        "<title>Attack attempts per day, split into the main group and all other addresses</title>",
        '<rect width="%d" height="%d" fill="#ffffff"/>' % (width, height),
        '<rect x="%d" y="8" width="10" height="10" rx="2" fill="#257de0"/><text x="%d" y="17" fill="#191919">Main group (16 addresses)</text>' % (left, left + 15),
        '<rect x="%d" y="8" width="10" height="10" rx="2" fill="#8a8a8a"/><text x="%d" y="17" fill="#191919">All other addresses</text>' % (left + 172, left + 187),
    ]
    for low, high in data["gaps"]:
        out.append('<rect x="%.1f" y="%d" width="%.1f" height="%d" fill="#f1f1f1"/>' % (left + low / 24 * slot, top, (high - low) / 24 * slot, base - top))
    middle = left + (data["gaps"][0][0] + data["gaps"][-1][1]) / 48 * slot
    for value in (20000, 40000, 60000, 80000):
        y = base - value * scale
        out.append('<line x1="%d" x2="%d" y1="%.1f" y2="%.1f" stroke="#e7e7e7"/>' % (left, width - right, y, y))
        out.append('<text x="%d" y="%.1f" text-anchor="end" fill="#666666">%dK</text>' % (left - 7, y + 4, value // 1000))
    out.append('<text x="%.1f" y="%d" text-anchor="middle" fill="#666666">No log data</text>' % (middle, top + 16))
    bar = min(18, slot - 4)
    peak = max(range(days), key=lambda d: sum(split[d]))
    for day, (group, other) in enumerate(split):
        x = left + day * slot + (slot - bar) / 2
        tall, extra = group * scale, other * scale
        if group:
            out.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="#257de0"/>' % (x, base - tall, bar, tall))
        if other:
            gap = 2 if group and extra > 3 else 0
            out.append('<rect x="%.1f" y="%.1f" width="%.1f" height="%.1f" fill="#8a8a8a"/>' % (x, base - tall - extra, bar, max(extra - gap, 0.5)))
        if day == peak:
            out.append('<text x="%.1f" y="%.1f" text-anchor="middle" fill="#191919" font-weight="600">%s</text>' % (x + bar / 2, base - tall - extra - 6, "{:,}".format(group + other)))
        if day % 4 == 0:
            label = start + timedelta(days=day)
            out.append('<text x="%.1f" y="%d" text-anchor="middle" fill="#666666">%d %s</text>' % (x + bar / 2, base + 17, label.day, label.strftime("%b")))
    out.append('<line x1="%d" x2="%d" y1="%d" y2="%d" stroke="#c2c2c2"/></svg>' % (left, width - right, base, base))
    return "\n".join(out) + "\n"


def main():
    parser = argparse.ArgumentParser(description="Build the dashboard and the report chart.")
    parser.add_argument("log", type=Path)
    parser.add_argument("--year", type=int, required=True)
    options = parser.parse_args()
    data = collect(options.log, options.year)
    page = (ROOT / "dashboard" / "template.html").read_text(encoding="utf-8")
    if page.count("{{DATA}}") != 1:
        sys.exit("dashboard/template.html must contain {{DATA}} exactly once")
    target = ROOT / "dashboard" / "index.html"
    target.write_text(page.replace("{{DATA}}", embed(data)), encoding="utf-8")
    chart = ROOT / "reports" / "images" / "attempts_per_day.svg"
    chart.parent.mkdir(parents=True, exist_ok=True)
    chart.write_text(report_chart(data), encoding="utf-8")
    print("Wrote %s (%d KB)" % (target.relative_to(ROOT), target.stat().st_size // 1024))
    print("Wrote %s" % chart.relative_to(ROOT))


if __name__ == "__main__":
    main()
