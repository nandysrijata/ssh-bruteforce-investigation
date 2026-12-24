#!/usr/bin/env python3
"""
collect_evidence.py: cut the log lines that support each finding into small files.

    python3 analyzer/collect_evidence.py evidence/raw/SSH.log --year 2017

The full log has 655,147 lines, which nobody can review by hand. Each extract
holds only the lines behind one finding, with their original line numbers, so
anyone can check the claim against the untouched log:

    sed -n '491469p' evidence/raw/SSH.log

Staff names and addresses are masked. Attack addresses are shown in full.
"""

import argparse
import hashlib
import re
import sys
import tarfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from pathlib import Path
from statistics import median

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ssh_investigator as tool  # noqa: E402

TOP = "59.63.188.30"
TWINS = ("183.62.140.253", "139.219.191.138")
RETURNING = "193.201.224.232"
STAMP = "%Y-%m-%d %H:%M:%S"


def seconds_between_connections(events, addresses):
    """The usual wait between one connection and the next, for each address."""
    seen, starts = {}, defaultdict(list)
    for event in events:
        if event.kind != "failed_password" or event.ip not in addresses:
            continue
        key = (event.ip, event.pid)
        if key not in seen or event.time - seen[key] > timedelta(minutes=10):
            starts[event.ip].append(event.time)
        seen[key] = event.time
    waits = {ip: [(b - a).total_seconds() for a, b in zip(times, times[1:]) if b - a < timedelta(minutes=2)] for ip, times in starts.items()}
    return {ip: median(values) for ip, values in waits.items() if values}


def main():
    parser = argparse.ArgumentParser(description="Write one evidence file per finding.")
    parser.add_argument("log", type=Path)
    parser.add_argument("--year", type=int, required=True)
    parser.add_argument("--out", type=Path, default=Path("evidence/extracts"))
    options = parser.parse_args()

    events, _, facts = tool.load(options.log, options.year)
    reviews = tool.review_logins(events)
    staff = tool.staff_addresses(reviews, tool.detect(events))
    sources, _, _ = tool.investigate(tool.without(events, staff))
    links = tool.link_sources(sources)
    mask = tool.Mask(reviews, staff)
    with open(options.log, encoding="utf-8", errors="backslashreplace", newline="\n") as handle:
        raw = [line.rstrip("\r\n") for line in handle]
    options.out.mkdir(parents=True, exist_ok=True)

    def quote(number):
        return "line %6d | %s" % (number, mask.text(raw[number - 1]))

    def save(name, title, shows, body):
        text = [title, "=" * len(title), "", shows, ""] + body + [""]
        (options.out / (name + ".txt")).write_text("\n".join(text), encoding="utf-8")
        print("%-34s %4d lines" % (name, len(body)))

    def connection(line):
        """All lines of the connection that contains this line."""
        pid = re.search(r"sshd\[(\d+)\]", raw[line - 1]).group(1)
        near = range(max(1, line - 60), min(len(raw), line + 60) + 1)
        return [n for n in near if "sshd[%s]" % pid in raw[n - 1]]

    start = [e.line for e in events if e.kind == "service_start"]
    save("E01_exposed_ports", "E01: The server accepted SSH on three ports",
         "The SSH service restarted once. Its start-up lines list every port it listens on: 22, 447 and 902, on all network interfaces.",
         [quote(n) for n in start])

    top = sources[TOP]
    save("E02_busiest_source", "E02: The busiest source, " + TOP,
         "%s attempts between %s and %s, all for the username root.\nBelow: its first and last connections." % (
             "{:,}".format(top["attempts"]), top["first"].strftime(STAMP), top["last"].strftime(STAMP)),
         [quote(n) for n in connection(top["first_line"])] + ["..."] + [quote(n) for n in connection(top["last_line"])])

    one = connection(top["first_line"])
    save("E03_how_attempts_are_counted", "E03: One connection, six attempts, two failed-password lines",
         "The server wrote the first failure, then summarised the other five in one line. PAM, which keeps its own record, also says 1 + 5 = 6.",
         [quote(n) for n in one if re.search(r"Failed password|authentication failure", raw[n - 1])])

    a, b = (sources[ip] for ip in TWINS)
    lines_of = {ip: [e.line for e in events if e.kind == "failed_password" and e.ip == ip for _ in range(e.count)] for ip in TWINS}
    same = sum(x == y for x, y in zip(a["order"], b["order"]))
    digest = [hashlib.sha256("\n".join(s["order"]).encode()).hexdigest() for s in (a, b)]
    save("E04_same_list_two_addresses", "E04: Two addresses, 20 days apart, used the same list",
         "Usernames that match, position by position: %s of %s." % ("{:,}".format(same), "{:,}".format(len(a["order"]))),
         ["%-17s %s attempts, %s to %s" % (ip, "{:,}".format(s["attempts"]), s["first"].strftime(STAMP), s["last"].strftime(STAMP)) for ip, s in zip(TWINS, (a, b))]
         + ["", "SHA-256 of each full username list, in order:"] + ["  %-17s %s" % pair for pair in zip(TWINS, digest)]
         + ["", "First 20 attempts side by side (raw log line in brackets):", "  #   %-28s %s" % TWINS]
         + ["  %-3d %-28s %s" % (i + 1, "%s (%d)" % (a["order"][i], lines_of[TWINS[0]][i]), "%s (%d)" % (b["order"][i], lines_of[TWINS[1]][i])) for i in range(20)])

    group = max((l for l in links if l["strength"] == "Strong"), key=lambda l: len(l["members"]))
    save("E05_same_list_eight_addresses", "E05: %d addresses used the same %d-step list" % (len(group["members"]), group["attempts_each"]),
         "Every address below tried the same usernames in the same order. The hostnames, recorded in the log at the time, belong to unrelated internet providers.",
         ["%-17s first seen %s  line %6d  %s" % (ip, sources[ip]["first"].strftime(STAMP), sources[ip]["first_line"], " ".join(sources[ip]["hostnames"]) or "(no hostname in log)") for ip in group["members"]]
         + ["", "The shared list, in order (x = number of tries in a row):"]
         + ["  " + ", ".join("%s x%d" % (name, count) for name, count in _runs(sources[group["members"][0]]["order"]))])

    visits = sources[RETURNING]["runs"]
    save("E06_returning_source", "E06: %s came back %d times" % (RETURNING, len(visits)),
         "Each visit made the same number of attempts, always for the username admin.",
         ["visit %d  %s to %s  %d attempts" % (n, s.strftime(STAMP), e.strftime("%H:%M:%S"), size) for n, (s, e, size) in enumerate(visits, 1)])

    save("E07_successful_logins", "E07: Every successful login, checked for signs of a break-in",
         "%d logins. The last column counts wrong passwords from the same address in the previous 24 hours. The highest is %d. The alarm limit is %d." % (
             len(reviews), max(r["failures_24h"] for r in reviews), tool.BURST_FAILURES),
         ["raw line  time                 account   address            wrong passwords before"]
         + ["%8d  %s  %-8s  %-17s  %d" % (r["line"], r["time"].strftime(STAMP), mask.name(r["user"]), mask.address(r["ip"]), r["failures_24h"]) for r in reviews])

    home = Counter((r["user"], ".".join(r["ip"].split(".")[:2])) for r in reviews)
    unusual = [r for r in reviews if tool.needs_confirming(r)]
    save("E08_logins_to_confirm", "E08: Two logins to confirm with the account owners",
         "Both came from a home internet provider in the United States (Comcast). The other %d logins came from networks in mainland China or\nHong Kong (registry lookup, 22 December 2026). Neither address made a single wrong guess, so neither looks like the result of this\nattack. The log cannot show whether the account owner was really travelling." % (len(reviews) - len(unusual)),
         ["%s  %s from %s, session ended %s. Logins by this account in the whole log: %d. From this network: %d." % (
             r["time"].strftime(STAMP), mask.name(r["user"]), mask.address(r["ip"]), r["ended"].strftime(STAMP) if r["ended"] else "not in log",
             sum(1 for x in reviews if x["user"] == r["user"]), home[(r["user"], ".".join(r["ip"].split(".")[:2]))]) for r in unusual]
         + [""] + [quote(r["line"]) for r in unusual])

    body = []
    for event in (e for e in events if e.kind == "tunnel_failed"):
        active = sorted({mask.name(r["user"]) for r in reviews if r["time"] <= event.time and (r["ended"] is None or r["ended"] >= event.time)})
        body += [quote(event.line), "              accounts logged in at that moment: " + (", ".join(active) or "none")]
    save("E09_way_into_internal_network", "E09: The server is used to reach internal machines",
         "People who were logged in tried to connect onwards to the SSH port of machines at 10.10.34.x, a private network. These six attempts failed,\nwhich is why they were logged. Successful ones leave no trace here.", body)

    probes = [e for e in events if e.kind == "probe"]
    strange = [e for e in probes if e.detail.startswith("not SSH")]
    save("E10_probes", "E10: Connections that never tried to log in",
         "%d connections from %d addresses only checked whether something was listening. %d of them sent something other than a normal SSH greeting, listed below." % (
             len(probes), len({e.ip for e in probes}), len(strange)),
         [quote(e.line) for e in strange])

    gaps = [(n.line - 1, n.line, n.time - p.time) for p, n in zip(events, events[1:]) if n.time - p.time > timedelta(hours=6)]
    body = []
    for before, after, length in gaps:
        body += ["No entries for %s:" % length, "  " + quote(before), "  " + quote(after), ""]
    save("E11_gaps_in_the_log", "E11: Periods the log does not cover",
         "Nothing can be concluded about these periods. The first ended with a restart of the SSH service.",
         body + ["Not gaps: single lines that the server wrote late. They look like jumps in time, but the log carries on around them."]
         + ["  " + quote(e.line) for e, n in zip(events, events[1:]) if e.line - n.line > 1000])

    crew = next(l for l in links if l["basis"].startswith("Same behaviour"))
    owner_of, everything = tool.load_owners(HERE / "network_owners.csv"), sum(s["attempts"] for s in sources.values())
    similar = sorted((ip for ip, s in sources.items() if tool.root_only_style(s) and ip not in crew["members"]), key=lambda ip: -sources[ip]["attempts"])
    waits = seconds_between_connections(events, set(crew["members"]) | set(similar))

    def describe(ip):
        owner = owner_of(ip) or {}
        return "%-16s %7s attempts  %s to %s  every %2d s  %s (record last changed %s)" % (
            ip, "{:,}".format(sources[ip]["attempts"]), sources[ip]["first"].strftime(STAMP[:-3]), sources[ip]["last"].strftime(STAMP[:-3]),
            waits[ip], owner.get("owner", "not looked up"), owner.get("last_changed", "unknown"))

    save("E13_main_source_group", "E13: %d addresses that behave the same way" % len(crew["members"]),
         "Each one only ever tried root, almost always used all six guesses until the server hung up, and left no goodbye text.\nEach one also opened a new connection every %d to %d seconds.\nTogether: %s attempts, %.1f%% of the whole attack. Owners come from registry lookups on 2026-12-22." % (
             min(waits[ip] for ip in crew["members"]), max(waits[ip] for ip in crew["members"]),
             "{:,}".format(crew["attempts_total"]), 100 * crew["attempts_total"] / everything),
         [describe(ip) for ip in crew["members"]]
         + ["", "The same style and rhythm, but too small to be counted in the group (fewer than %d full connections):" % tool.FULL_CONNECTIONS]
         + [describe(ip) for ip in similar if sources[ip]["cut_off"] >= 10]
         + ["", "The style alone is not rare. Another %d addresses showed it in passing, %d of them in a single connection." % (
             sum(sources[ip]["cut_off"] < 10 for ip in similar), sum(sources[ip]["cut_off"] == 1 for ip in similar)),
            "What sets the group apart is the scale, the shared rhythm and, for all but 58.242.83.25, the shared provider."])

    archive = options.log.parent.parent / "archive" / "SSH.tar.gz"
    if archive.exists():
        with tarfile.open(archive) as bundle:
            saved = datetime.fromtimestamp(bundle.getmember("SSH.log").mtime, timezone.utc)
        local = saved.astimezone(timezone(timedelta(hours=8)))
        save("E12_which_year", "E12: Working out the year",
             "The log never states a year. The archive remembers when the log file was last saved, and that matches the final entry if the server used UTC+8.",
             ["Log file last saved (UTC)     %s" % saved.strftime(STAMP), "Log file last saved (UTC+8)   %s" % local.strftime(STAMP),
              "Final entry in the log        %s" % facts["last"].strftime(STAMP[3:]), "Difference                    %s" % (local.replace(tzinfo=None) - facts["last"]), "", quote(len(raw))])


def _runs(names):
    out = []
    for name in names:
        if out and out[-1][0] == name:
            out[-1][1] += 1
        else:
            out.append([name, 1])
    return out


if __name__ == "__main__":
    main()
