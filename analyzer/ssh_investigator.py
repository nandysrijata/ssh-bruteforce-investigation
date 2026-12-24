#!/usr/bin/env python3
"""
ssh_investigator.py: find and explain brute force attacks in an OpenSSH log.

    python3 analyzer/ssh_investigator.py evidence/raw/SSH.log --year 2017

What it does, in order:
  1. Turns every log line into an event                       (ssh_parser.py)
  2. Replays the events through four detection rules          (detect)
  3. Builds the case file: sources, usernames, timeline       (investigate)
  4. Looks for addresses that belong together                 (link_sources)
  5. Reviews every successful login for signs of a break-in   (review_logins)
  6. Replays the log with automatic blocking switched on      (replay_blocking)
  7. Writes the results folder as CSV and JSON

It only reads the log. It never changes it and never connects to a network.
Standard library only, so there is nothing to install.
"""

import argparse
import csv
import hashlib
import ipaddress
import json
import re
import sys
from collections import Counter, defaultdict, deque
from datetime import timedelta
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from ssh_parser import parse_file  # noqa: E402

# ---------------------------------------------------------------------------
# Detection rules. Every number that decides whether an alert fires is here.
#
# Why 10 failures and not 5? One real staff member in this log typed the wrong
# password 5 times in a row before getting in. A limit of 5 would treat that
# person as an attacker. Ten leaves room for honest mistakes, and still catches
# the sources behind almost 98% of the attempts. Test T10 compares other limits.
# ---------------------------------------------------------------------------
BURST_FAILURES = 10
BURST_WINDOW = timedelta(minutes=10)
MANY_USERNAMES = 5
SLOW_FAILURES = 10
DAY = timedelta(hours=24)

# Logins to confirm with the account owner. A log does not say where an address
# is, so this comes from a registry lookup on 22 December 2026: 180 of the 182
# logins are from mainland China or Hong Kong, and these two networks are in the
# United States. For another log, look up its login addresses and change this.
NETWORKS_TO_CONFIRM = ("67.160.100.", "73.239.249.")

# An address joins the main group only after this many full connections. Hundreds
# of addresses look the same for a connection or two, which proves nothing.
FULL_CONNECTIONS = 50

RULES = {
    "R1": ("High", "Burst of failed logins", "10+ failures from one address in 10 minutes"),
    "R2": ("High", "Many usernames tried", "5+ different usernames from one address in 10 minutes"),
    "R3": ("Critical", "Break-in suspected", "Login succeeds after 10+ failures from the same address in 24 hours"),
    "R4": ("Medium", "Slow guessing", "10+ failures from one address in 24 hours, too slow for R1"),
}


class Window:
    """Failed logins from one address during the most recent stretch of time."""

    def __init__(self, length):
        self.length = length
        self.items = deque()
        self.total = 0
        self.names = Counter()

    def add(self, event):
        self.items.append(event)
        self.total += event.count
        self.names[event.user] += event.count

    def drop_old(self, now):
        while self.items and now - self.items[0].time > self.length:
            old = self.items.popleft()
            self.total -= old.count
            self.names[old.user] -= old.count
            if not self.names[old.user]:
                del self.names[old.user]


def load(path, year):
    """Read the log once. Return (events we need, count of every event kind, PAM total)."""
    wanted = {
        "failed_password", "accepted", "session_closed", "rdns", "disconnect",
        "cut_off", "probe", "tunnel_failed", "service_start",
    }
    events, kinds, pam_failures, lines = [], Counter(), 0, 0
    first = last = None
    for event in parse_file(path, year):
        lines += 1
        kinds[event.kind] += 1
        if event.kind == "pam_failure":
            pam_failures += event.count
        if event.time is not None:
            first = first or event.time
            last = event.time
        if event.kind in wanted:
            events.append(event)
    # A handful of lines are written late. Sorting by time puts them back.
    events.sort(key=lambda e: (e.time, e.line))
    facts = {"lines": lines, "pam_failures": pam_failures, "first": first, "last": last}
    return events, kinds, facts


def detect(events):
    """
    Replay events in time order and return a list of alerts.

    Each address gets one open alert per rule. New failures update the open
    alert instead of raising thousands of copies. If the address stays quiet
    for 24 hours, the alert closes, and a return visit opens a new one.
    """
    short, day = {}, {}
    open_alerts, alerts = {}, []

    def still_open(rule, ip, now):
        alert = open_alerts.get((rule, ip))
        return alert if alert and now - alert["last_seen"] <= DAY else None

    def open_alert(rule, event, window):
        severity, name, _ = RULES[rule]
        alert = {
            "id": "A-%04d" % (len(alerts) + 1),
            "severity": severity,
            "rule": rule,
            "name": name,
            "source": event.ip,
            "account": event.user if rule == "R3" else "",
            "first_failure": window.items[0].time,
            "opened": event.time,
            "last_seen": event.time,
            "failures": window.total,
            "usernames": set(window.names),
            "trigger_line": event.line,
        }
        open_alerts[(rule, event.ip)] = alert
        alerts.append(alert)

    for event in events:
        if event.kind not in ("failed_password", "accepted"):
            continue
        ip = event.ip
        recent = short.setdefault(ip, Window(BURST_WINDOW))
        today = day.setdefault(ip, Window(DAY))
        recent.drop_old(event.time)
        today.drop_old(event.time)

        if event.kind == "accepted":
            if today.total >= BURST_FAILURES and not still_open("R3", ip, event.time):
                open_alert("R3", event, today)
            continue

        recent.add(event)
        today.add(event)
        # R1 is checked first on purpose: R4 is only for sources that R1 misses.
        for rule, window in (("R1", recent), ("R2", recent), ("R4", today)):
            alert = still_open(rule, ip, event.time)
            if alert:
                alert["last_seen"] = event.time
                alert["failures"] += event.count
                alert["usernames"].add(event.user)
            elif (
                (rule == "R1" and window.total >= BURST_FAILURES)
                or (rule == "R2" and len(window.names) >= MANY_USERNAMES)
                or (rule == "R4" and window.total >= SLOW_FAILURES
                    and not still_open("R1", ip, event.time))
            ):
                open_alert(rule, event, window)
    return alerts


def investigate(events):
    """Collect the facts about each source address, each username and each hour."""
    sources, names, hours = {}, {}, {}
    pid_to_ip, hostnames, goodbyes, cut_off = {}, defaultdict(set), defaultdict(Counter), Counter()

    for event in events:
        if event.kind == "rdns":
            hostnames[event.ip].add(event.detail)
        elif event.kind == "disconnect":
            goodbyes[event.ip][event.detail or "(blank)"] += event.count
        elif event.kind == "cut_off":
            cut_off[pid_to_ip.get(event.pid)] += event.count
        if event.kind != "failed_password":
            continue

        pid_to_ip[event.pid] = event.ip
        source = sources.setdefault(event.ip, {
            "attempts": 0, "names": Counter(), "order": [], "runs": [],
            "first": event.time, "first_line": event.line,
        })
        source["attempts"] += event.count
        source["names"][event.user] += event.count
        source["order"].extend([event.user] * event.count)
        source["last"], source["last_line"] = event.time, event.line
        # A run is a stretch of activity with no pause longer than one hour.
        if source["runs"] and event.time - source["runs"][-1][1] <= timedelta(hours=1):
            source["runs"][-1][1] = event.time
            source["runs"][-1][2] += event.count
        else:
            source["runs"].append([event.time, event.time, event.count])

        name = names.setdefault(event.user, {"attempts": 0, "sources": set(), "exists": False})
        name["attempts"] += event.count
        name["sources"].add(event.ip)
        name["exists"] = name["exists"] or event.known_user

        hour = hours.setdefault(event.time.replace(minute=0, second=0), {"attempts": 0, "by": Counter()})
        hour["attempts"] += event.count
        hour["by"][event.ip] += event.count

    for ip, source in sources.items():
        source["hostnames"] = sorted(name for name in hostnames.get(ip, ()) if name != ".")
        source["goodbyes"] = goodbyes.get(ip, Counter())
        source["cut_off"] = cut_off.get(ip, 0)
    return sources, names, hours


def root_only_style(source):
    """Only tries root, uses all six guesses until the server hangs up, leaves no goodbye text."""
    return (set(source["names"]) == {"root"}
            and source["cut_off"] * 6 >= 0.9 * source["attempts"]
            and set(source["goodbyes"]) <= {"(blank)"})


def link_sources(sources):
    """
    Find addresses that are probably run by the same tool or the same people.

    Strong link: the exact same usernames in the exact same order.
    Weaker link: separate runs with exactly the same number of attempts, which
    suggests the same password list (the log never shows the passwords).
    Weaker link: the same behaviour many times over. See root_only_style.
    """
    by_order, by_size, same_style = defaultdict(list), defaultdict(set), []
    for ip, source in sources.items():
        if len(source["names"]) >= 5 and source["attempts"] >= 15:
            digest = hashlib.sha256("\n".join(source["order"]).encode()).hexdigest()
            by_order[digest].append(ip)
        for _start, _end, size in source["runs"]:
            if size >= 300:
                by_size[size].add(ip)
        if source["cut_off"] >= FULL_CONNECTIONS and root_only_style(source):
            same_style.append(ip)

    links = []
    for members in by_order.values():
        if len(members) > 1:
            one = sources[members[0]]
            links.append({
                "basis": "Same usernames in the same order", "strength": "Strong",
                "attempts_each": one["attempts"], "attempts_total": one["attempts"] * len(members),
                "usernames": len(one["names"]), "members": sorted(members, key=lambda ip: sources[ip]["first"]),
            })
    already = {frozenset(link["members"]) for link in links}
    for size, members in by_size.items():
        if len(members) > 1 and frozenset(members) not in already:
            links.append({
                "basis": "Runs of exactly the same length", "strength": "Moderate",
                "attempts_each": size, "attempts_total": size * len(members), "usernames": 1,
                "members": sorted(members, key=lambda ip: sources[ip]["first"]),
            })
    if len(same_style) > 1:
        links.append({
            "basis": "Same behaviour: only root, six guesses per connection, no goodbye text", "strength": "Moderate",
            "attempts_each": "varies", "attempts_total": sum(sources[ip]["attempts"] for ip in same_style),
            "usernames": 1, "members": sorted(same_style, key=lambda ip: -sources[ip]["attempts"]),
        })
    links.sort(key=lambda link: -link["attempts_total"])
    return links


def review_logins(events):
    """For every successful login, count what the same address got wrong beforehand."""
    day, all_before, reviews = {}, Counter(), []
    ends = defaultdict(list)
    for event in events:
        if event.kind == "session_closed":
            ends[event.pid].append(event.time)
    for event in events:
        if event.kind not in ("failed_password", "accepted"):
            continue
        window = day.setdefault(event.ip, Window(DAY))
        window.drop_old(event.time)
        if event.kind == "failed_password":
            window.add(event)
            all_before[event.ip] += event.count
            continue
        reviews.append({
            "line": event.line, "time": event.time, "user": event.user, "ip": event.ip,
            "failures_24h": window.total, "failures_before": all_before[event.ip],
            "ended": next((t for t in ends[event.pid] if t >= event.time), None),
        })
    return reviews


def needs_confirming(review):
    """True for a login from a network that is unusual for this server."""
    return review["ip"].startswith(NETWORKS_TO_CONFIRM)


def verdict(review):
    """What the review of one successful login concluded, in words."""
    if review["failures_24h"] >= BURST_FAILURES:
        return "BREAK-IN SUSPECTED"
    if needs_confirming(review):
        return "no sign of guessing, but confirm with the owner"
    return "no sign of guessing"


def staff_addresses(reviews, alerts):
    """
    Addresses that belong to staff: they logged in and never raised an alert.

    The second half matters. An address that guessed its way in also has a
    successful login, and must never be mistaken for staff.
    """
    suspicious = {alert["source"] for alert in alerts}
    return {review["ip"] for review in reviews} - suspicious


def without(events, addresses):
    """The events with some addresses left out, for example staff mistakes."""
    return [event for event in events if event.ip not in addresses]


def replay_blocking(events, staff, failures, minutes, block_hours):
    """
    Replay the log as if the server had blocked an address after `failures`
    failed logins within `minutes`, for `block_hours`.

    This is a replay, not a prediction: a blocked attacker might come back from
    another address. It answers "how much of THIS attack would have stopped?"
    """
    recent, blocked_until = {}, {}
    blocked, refused = set(), 0
    total = stopped = 0
    for event in events:
        if event.kind not in ("failed_password", "accepted"):
            continue
        failed = event.kind == "failed_password"
        attack = event.count if failed and event.ip not in staff else 0
        total += attack
        if event.time < blocked_until.get(event.ip, event.time):
            stopped += attack
            refused += 0 if failed else 1
            continue
        if failed:
            window = recent.setdefault(event.ip, Window(timedelta(minutes=minutes)))
            window.drop_old(event.time)
            window.add(event)
            if window.total >= failures:
                blocked.add(event.ip)
                blocked_until[event.ip] = event.time + timedelta(hours=block_hours)
                del recent[event.ip]
    return {
        "failures": failures, "minutes": minutes, "block_hours": block_hours,
        "stopped": stopped, "still_through": total - stopped,
        "stopped_percent": round(100 * stopped / total, 2) if total else 0.0,
        "sources_blocked": len(blocked), "staff_addresses_blocked": len(blocked & staff),
        "staff_logins_refused": refused,
    }


class Mask:
    """
    Hide real people. The public log contains real staff account names and home
    addresses. They are not needed to understand the attack, so everything this
    project publishes uses aliases such as staff-1 and drops the last part of
    their addresses. Line numbers still lead back to the original evidence.
    An intruder's address is never masked, because it is not a staff address.
    """

    def __init__(self, reviews, staff):
        self.names, self.addresses = {}, set(staff)
        for review in reviews:
            self.names.setdefault(review["user"], "staff-%d" % (len(self.names) + 1))

    def name(self, user):
        return self.names.get(user, user)

    def address(self, ip):
        return ip.rsplit(".", 1)[0] + ".x" if ip in self.addresses else ip

    def text(self, text):
        for ip in sorted(self.addresses, key=len, reverse=True):
            text = re.sub(r"(?<![\d.])" + re.escape(ip) + r"(?![\d.])", self.address(ip), text)
            # Hostnames often spell out the address, for example ip-192-0-2-7.example.net
            parts = ip.split(".")
            for spelled in ("-".join(parts), "-".join(reversed(parts)), ".".join(reversed(parts))):
                text = re.sub(r"[\w.-]*(?<!\d)" + re.escape(spelled) + r"(?!\d)[\w.-]*", "(staff hostname)", text)
        for user, alias in self.names.items():
            text = re.sub(r"(?<![\w-])" + re.escape(user) + r"(?![\w-])", alias, text)
        return text


def load_owners(path):
    """Registry lookups made on the date in the file. Smallest matching range wins."""
    owners = []
    if path.exists():
        with open(path, newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                row["low"] = int(ipaddress.ip_address(row["range_start"]))
                row["high"] = int(ipaddress.ip_address(row["range_end"]))
                owners.append(row)
    owners.sort(key=lambda row: row["high"] - row["low"])

    def find(ip):
        number = int(ipaddress.ip_address(ip))
        return next((row for row in owners if row["low"] <= number <= row["high"]), None)

    return find


def safe_cell(value):
    """
    Attackers choose the usernames, so treat them as hostile text. A cell that
    starts with = + - or @ could run as a formula in Excel. A leading quote
    makes the spreadsheet show it as plain text.
    """
    text = str(value)
    text = "".join(ch if ch.isprintable() else "\\x%02x" % ord(ch) for ch in text)
    return "'" + text if text[:1] in ("=", "+", "-", "@") else text


def write_csv(path, header, rows):
    with open(path, "w", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        writer.writerow(header)
        for row in rows:
            writer.writerow([safe_cell(cell) for cell in row])


def run(log_path, year, out, owners_path=HERE / "network_owners.csv"):
    """Do the whole investigation. Return the summary that was written to disk."""
    events, kinds, facts = load(log_path, year)
    alerts = detect(events)
    reviews = review_logins(events)
    staff = staff_addresses(reviews, alerts)
    mask = Mask(reviews, staff)
    # From here on, "the attack" means failures from everyone except staff.
    sources, names, hours = investigate(without(events, staff))
    links = link_sources(sources)
    all_failures = sum(e.count for e in events if e.kind == "failed_password")
    owner_of = load_owners(owners_path)
    total = sum(source["attempts"] for source in sources.values())
    ranked = sorted(sources.items(), key=lambda item: -item[1]["attempts"])
    rules_hit = defaultdict(set)
    for alert in alerts:
        rules_hit[alert["source"]].add(alert["rule"])

    out.mkdir(parents=True, exist_ok=True)
    stamp = "%Y-%m-%d %H:%M:%S"

    write_csv(out / "sources.csv",
        ["rank", "source", "attempts", "share_percent", "usernames", "top_username", "first_seen",
         "last_seen", "visits", "active_days", "rules_triggered", "network_owner", "country",
         "registry_record_last_changed", "hostname_in_log", "first_line", "last_line"],
        ([rank, mask.address(ip), s["attempts"], "%.2f" % (100 * s["attempts"] / total), len(s["names"]),
          mask.name(s["names"].most_common(1)[0][0]), s["first"].strftime(stamp), s["last"].strftime(stamp),
          len(s["runs"]), len({r[0].date() for r in s["runs"]} | {r[1].date() for r in s["runs"]}),
          " ".join(sorted(rules_hit.get(ip, ()))) or "none",
          (owner_of(ip) or {}).get("owner", "not looked up"), (owner_of(ip) or {}).get("country", ""),
          (owner_of(ip) or {}).get("last_changed", ""), " ".join(s["hostnames"]),
          s["first_line"], s["last_line"]]
         for rank, (ip, s) in enumerate(ranked, start=1)))

    write_csv(out / "usernames.csv", ["username", "attempts", "sources", "account_exists_on_server"],
        ([mask.name(name), n["attempts"], len(n["sources"]), "yes" if n["exists"] else "no"]
         for name, n in sorted(names.items(), key=lambda item: (-item[1]["attempts"], item[0]))))

    write_csv(out / "hourly.csv", ["hour", "attempts", "sources", "busiest_source", "busiest_source_attempts"],
        ([hour.strftime(stamp), h["attempts"], len(h["by"]), mask.address(h["by"].most_common(1)[0][0]),
          h["by"].most_common(1)[0][1]] for hour, h in sorted(hours.items())))

    write_csv(out / "alerts.csv",
        ["id", "severity", "rule", "name", "source", "first_failure", "opened", "seconds_to_detect",
         "last_seen", "failures", "usernames", "trigger_line"],
        ([a["id"], a["severity"], a["rule"], a["name"], mask.address(a["source"]), a["first_failure"].strftime(stamp),
          a["opened"].strftime(stamp), int((a["opened"] - a["first_failure"]).total_seconds()),
          a["last_seen"].strftime(stamp), a["failures"], len(a["usernames"]), a["trigger_line"]] for a in alerts))

    write_csv(out / "successful_logins.csv",
        ["raw_log_line", "time", "account", "source", "failures_24h_before", "failures_ever_before", "session_ended", "verdict"],
        ([r["line"], r["time"].strftime(stamp), mask.name(r["user"]), mask.address(r["ip"]), r["failures_24h"],
          r["failures_before"], r["ended"].strftime(stamp) if r["ended"] else "not in log",
          verdict(r)] for r in reviews))

    write_csv(out / "linked_sources.csv", ["group", "strength", "basis", "attempts_each", "attempts_total", "usernames", "addresses"],
        (["L%d" % n, l["strength"], l["basis"], l["attempts_each"], l["attempts_total"], l["usernames"], " ".join(l["members"])]
         for n, l in enumerate(links, start=1)))

    replays = [replay_blocking(events, staff, n, 10, h) for n in (3, 5, 10, 20) for h in (1, 24)]
    write_csv(out / "blocking_replay.csv", list(replays[0]), (list(r.values()) for r in replays))

    summary = {
        "log": {
            "lines": facts["lines"], "unparsed_lines": kinds["unparsed"],
            "first_event": facts["first"].strftime(stamp), "last_event": facts["last"].strftime(stamp),
            "year_is_inferred": True,
        },
        "all_failed_logins": {
            "total": all_failures, "counted_separately_by_pam": facts["pam_failures"],
            "log_lines_that_mention_them": kinds["failed_password"],
            "staff_mistakes": all_failures - total,
            "staff_addresses_with_mistakes": len({e.ip for e in events if e.kind == "failed_password"} & staff),
        },
        "attack": {
            "attempts": total, "sources": len(sources), "usernames": len(names),
            "top_source": ranked[0][0], "top_source_attempts": ranked[0][1]["attempts"],
            "top_10_share_percent": round(100 * sum(s["attempts"] for _, s in ranked[:10]) / total, 1),
            "root_attempts": names.get("root", {"attempts": 0})["attempts"],
            "attempts_on_accounts_that_do_not_exist": sum(n["attempts"] for n in names.values() if not n["exists"]),
            "probe_connections": kinds["probe"],
        },
        "logins": {
            "successful": len(reviews), "accounts": len({r["user"] for r in reviews}),
            "addresses": len({r["ip"] for r in reviews}),
            "most_failures_24h_before_a_login": max((r["failures_24h"] for r in reviews), default=0),
            "break_ins_suspected": sum(1 for a in alerts if a["rule"] == "R3"),
            "to_confirm_with_owner": sum(needs_confirming(r) for r in reviews),
        },
        "alerts": {
            "total": len(alerts), "by_rule": dict(sorted(Counter(a["rule"] for a in alerts).items())),
            "by_severity": dict(Counter(a["severity"] for a in alerts)),
        },
        "linked_groups": len(links),
    }
    with open(out / "summary.json", "w", encoding="utf-8") as handle:
        json.dump(summary, handle, indent=2)
        handle.write("\n")
    return summary


def main():
    parser = argparse.ArgumentParser(description="Investigate brute force attacks in an OpenSSH log.")
    parser.add_argument("log", type=Path, help="path to the SSH log")
    parser.add_argument("--year", type=int, required=True, help="year of the first line (SSH logs do not record it)")
    parser.add_argument("--out", type=Path, default=Path("results"), help="folder for the results (default: results)")
    options = parser.parse_args()
    summary = run(options.log, options.year, options.out)
    attack, logins = summary["attack"], summary["logins"]
    print("Lines read             : {:,}".format(summary["log"]["lines"]))
    print("Attack attempts        : {:,} from {:,} addresses".format(attack["attempts"], attack["sources"]))
    print("Busiest source         : {} with {:,} attempts".format(attack["top_source"], attack["top_source_attempts"]))
    print("Staff mistakes         : {} (not counted as attack)".format(summary["all_failed_logins"]["staff_mistakes"]))
    print("Successful logins      : {} by {} accounts".format(logins["successful"], logins["accounts"]))
    print("Break-ins suspected    : {}".format(logins["break_ins_suspected"]))
    print("Logins to confirm      : {}".format(logins["to_confirm_with_owner"]))
    print("Alerts                 : {}  {}".format(summary["alerts"]["total"], summary["alerts"]["by_rule"]))
    print("Results written to     : {}".format(options.out))


if __name__ == "__main__":
    main()
