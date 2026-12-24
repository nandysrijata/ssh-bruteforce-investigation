#!/usr/bin/env python3
"""
run_tests.py: dry tests for the detector, with a written report for each one.

    python3 tests/run_tests.py             run every test
    python3 tests/run_tests.py T03 T05     run only these

A dry test feeds log lines to the detector and checks what it says. Nothing is
attacked and no network is used: the input is always text in a file. Each test
writes its own report to reports/dry-tests/.
"""

import hashlib
import re
import sys
from collections import Counter
from datetime import date
from multiprocessing import Pool
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "analyzer"))
import ssh_investigator as tool  # noqa: E402
from ssh_parser import parse_lines  # noqa: E402

SAMPLES = ROOT / "tests" / "samples"
RAW_LOG = ROOT / "evidence" / "raw" / "SSH.log"
ARCHIVE = ROOT / "evidence" / "archive" / "SSH.tar.gz"
REPORTS = ROOT / "reports" / "dry-tests"
RAW_LOG_SHA256 = "89eee9e36c182722f9fadc6e5617a4818ffc66109e7e222b8f9e8b78fc3aa2f3"
ARCHIVE_MD5 = "a44e40b4348697dabf2bba56885e0a38"  # published by Zenodo


class Skip(Exception):
    """Raised when a test needs the full log and it has not been downloaded."""


class Case:
    """Collects the checks of one test, then writes its report."""

    def __init__(self, code, title, question):
        self.code, self.title, self.question = code, title, question
        self.input, self.sample, self.lesson = "", [], ""
        self.checks, self.alerts, self.extra = [], None, ""

    def check(self, what, expected, actual, passed=None):
        self.checks.append((what, expected, actual, expected == actual if passed is None else passed))

    @property
    def passed(self):
        return bool(self.checks) and all(check[3] for check in self.checks)

    def load(self, name, year=2017, show=6):
        path = SAMPLES / name
        lines = path.read_text(encoding="utf-8").splitlines()
        self.sample = lines[:show] + (["... %d more lines" % (len(lines) - show)] if len(lines) > show else [])
        events, kinds, facts = tool.load(path, year)
        self.alerts = tool.detect(events)
        return events, kinds, facts

    def write(self):
        good = sum(1 for check in self.checks if check[3])
        cell = lambda value: str(value).replace("|", "\\|")
        text = [
            "# %s: %s" % (self.code, self.title), "",
            "**Result: %s** (%d of %d checks passed)  " % ("PASS" if self.passed else "FAIL", good, len(self.checks)),
            "Run on %s" % date.today().isoformat(), "",
            "## The question", "", self.question, "",
            "## The input", "", self.input, "",
        ]
        if self.sample:
            text += ["```text"] + self.sample + ["```", ""]
        text += ["## What was checked", "", "| Check | Expected | Actual | Result |", "|---|---|---|---|"]
        text += ["| %s | %s | %s | %s |" % (cell(w), cell(e), cell(a), "PASS" if p else "**FAIL**") for w, e, a, p in self.checks]
        text.append("")
        if self.alerts is not None:
            text += ["## Alerts raised", ""]
            if self.alerts:
                text += ["| Severity | Rule | Source | Time to alert | Failures | Usernames |", "|---|---|---|---|---|---|"]
                text += ["| %s | %s %s | %s | %d seconds | %d | %d |" % (
                    a["severity"], a["rule"], a["name"], a["source"],
                    (a["opened"] - a["first_failure"]).total_seconds(), a["failures"], len(a["usernames"])) for a in self.alerts]
            else:
                text.append("None. The detector stayed quiet.")
            text.append("")
        if self.extra:
            text += [self.extra, ""]
        text += ["## What this tells us", "", self.lesson, ""]
        REPORTS.mkdir(parents=True, exist_ok=True)
        (REPORTS / (self.code + ".md")).write_text("\n".join(text), encoding="utf-8")


_full = {}


def full_log():
    """Read the real log once and share it between the tests that need it."""
    if not RAW_LOG.exists():
        raise Skip("needs evidence/raw/SSH.log (evidence/CHAIN_OF_CUSTODY.md links to the download)")
    if not _full:
        _full["events"], _full["kinds"], _full["facts"] = tool.load(RAW_LOG, 2017)
    return _full["events"], _full["kinds"], _full["facts"]


def rules(case):
    return " ".join(sorted({alert["rule"] for alert in case.alerts})) or "none"


def t01():
    case = Case("T01", "Normal logins stay quiet",
        "If staff simply log in and do their work, does the detector leave them alone?")
    events, _, _ = case.load("T01_normal_logins.log")
    case.input = "Six ordinary logins by three people over two days, with no wrong passwords. Handwritten, using addresses reserved for documentation."
    case.check("Successful logins read from the file", 6, sum(1 for e in events if e.kind == "accepted"))
    case.check("Alerts raised", 0, len(case.alerts))
    case.lesson = ("A detector that alerts on everything gets ignored, so staying silent on normal activity matters as much as "
                   "catching attacks. This is the baseline that the other tests are compared with.")
    return case


def t02():
    case = Case("T02", "Honest mistakes stay quiet",
        "A real person mistypes their password several times and then gets it right. Is that treated as an attack?")
    events, _, _ = case.load("T02_honest_mistakes.log", show=10)
    case.input = ("Real lines from the log: the staff member who mistyped the most. The name was changed to `staff-3` and the address was "
                  "replaced with one reserved for documentation, to protect a real person.")
    review = tool.review_logins(events)[0]
    case.check("Wrong passwords before the successful login", 5, review["failures_24h"])
    case.check("Alerts raised", 0, len(case.alerts))
    case.check("A limit of 5 would have locked this person out", True, tool.BURST_FAILURES > 5 and review["failures_24h"] >= 5)
    case.lesson = ("This is why the limit is 10 failures and not 5. The number was not guessed: it comes from the worst honest mistake in "
                   "the whole log. A limit of 5 would have treated this person as an intruder.")
    return case


def t03():
    case = Case("T03", "A burst from one address raises a High alert",
        "When one address hammers the server with passwords, how quickly does the detector notice?")
    case.load("T03_burst.log", year=2018)
    case.input = "The first five connections made by 59.63.188.30, the busiest attacker in the real log."
    first = case.alerts[0] if case.alerts else None
    case.check("Rules that fired", "R1", rules(case))
    case.check("Severity", "High", first and first["severity"])
    case.check("Source named in the alert", "59.63.188.30", first and first["source"])
    waited = int((first["opened"] - first["first_failure"]).total_seconds()) if first else None
    case.check("Alert opens within one minute", "60 seconds or less", "%s seconds" % waited, waited is not None and waited <= 60)
    case.lesson = ("The alert opens %s seconds after the first wrong password. In reality nothing stopped this address, and it kept going "
                   "for more than 50 hours and 86,294 attempts. The gap between those two numbers is the value of having a detector." % waited)
    return case


def t04():
    case = Case("T04", "Trying many usernames raises an alert",
        "Some attackers try many account names instead of many passwords for one name. Is that recognised as its own pattern?")
    case.load("T04_many_usernames.log")
    case.input = ("Every line from 158.140.138.225 in the real log. It belongs to a group of eight addresses that all tried the same "
                  "usernames in the same order.")
    names = max((len(a["usernames"]) for a in case.alerts if a["rule"] == "R2"), default=0)
    case.check("The many-usernames rule (R2) fired", True, "R2" in rules(case))
    case.check("Different usernames recorded in the alert", 18, names)
    case.check("Every alert names the right source", "158.140.138.225", " ".join(sorted({a["source"] for a in case.alerts})))
    case.lesson = ("Counting failures alone hides the difference between two kinds of attacker. The number of different usernames "
                   "separates someone hammering `root` from someone working through a list of device and service names.")
    return case


def t05():
    case = Case("T05", "A login after many failures raises a Critical alert",
        "If an attacker finally guesses right, does the detector raise its loudest alarm, and only then?")
    events, _, _ = case.load("T05_break_in.log", show=4)
    case.input = ("Handwritten, because this never happens in the real log. First, 12 wrong passwords for `deploy` followed by a successful "
                  "login. Later the same day, a different person mistypes three times and then logs in.")
    critical = [a for a in case.alerts if a["severity"] == "Critical"]
    case.check("Critical alerts raised", 1, len(critical))
    case.check("Account named in the alert", "deploy", critical and critical[0]["account"])
    case.check("Source named in the alert", "203.0.113.50", critical and critical[0]["source"])
    case.check("Alerts about the person who mistyped", 0, sum(1 for a in case.alerts if a["source"] == "198.51.100.21"))
    staff = tool.staff_addresses(tool.review_logins(events), case.alerts)
    case.check("Addresses treated as staff (the intruder must not be one)", "198.51.100.21", " ".join(sorted(staff)))
    case.lesson = ("This is the most important test in the project. The incident report says no break-in was found, and that is only "
                   "believable if the break-in alarm is known to work. Here it fires once, for the right account, and ignores the honest mistake.")
    return case


def t06():
    case = Case("T06", "Repeated lines are counted in full",
        "The server compresses repeated messages into one line. Are the hidden attempts still counted?")
    events, kinds, facts = case.load("T06_repeated_lines.log", year=2018)
    case.input = "One complete connection from the busiest attacker: six log lines, including one that says `message repeated 5 times`."
    case.check("Lines that mention a failed password", 2, kinds["failed_password"])
    case.check("Failed attempts really made", 6, sum(e.count for e in events if e.kind == "failed_password"))
    case.check("Attempts recorded separately by PAM, the login system", 6, facts["pam_failures"])
    case.lesson = ("Counting lines gives 2. The truth is 6, and PAM, a separate component that keeps its own record, agrees. Across the whole "
                   "log this trap hides 147,044 failed logins, or 43% of them.")
    return case


def t07():
    case = Case("T07", "A misleading username cannot frame another address",
        "Usernames are typed by the person connecting, so they can contain anything. Can one trick the tool into blaming the wrong address?")
    events, _, _ = case.load("T07_misleading_username.log", show=2)
    case.input = "Handwritten. Someone at 198.51.100.7 uses the username `admin from 203.0.113.9`, which makes the line appear to contain two sources."
    blamed = sorted({e.ip for e in events if e.kind == "failed_password"})
    case.check("Address blamed for the failures", "198.51.100.7", " ".join(blamed))
    case.check("Alerts against the innocent address", 0, sum(1 for a in case.alerts if a["source"] == "203.0.113.9"))
    case.check("Formula-like text is made harmless in the CSV files", "'=1+1", tool.safe_cell("=1+1"))
    case.lesson = ("Anything an outsider can type must be treated as untrusted, even inside your own logs. The parser reads the address from "
                   "the end of the line, which the server writes itself. The CSV files also neutralise text that a spreadsheet might run as a formula.")
    return case


def t08():
    case = Case("T08", "New Year does not break the timeline",
        "The log never records the year. Does the timeline survive December turning into January?")
    events, _, _ = case.load("T08_new_year.log", show=16)
    case.input = "Real lines from either side of midnight on 31 December, plus one line that the server wrote to the log a day late."
    years = {(e.time.month, e.time.year) for e in events}
    order = [e.time for e in events]
    late = [e for e in events if e.kind == "failed_password" and e.ip == "218.65.30.30"]
    case.check("December is placed in", 2017, next((y for m, y in years if m == 12), None))
    case.check("January is placed in", "2018", " ".join(sorted({str(y) for m, y in years if m == 1})))
    case.check("Events end up in time order", True, order == sorted(order))
    case.check("The late line keeps its own date", "2018-01-01", late[0].time.date().isoformat() if late else None)
    case.lesson = ("Without this, every January event would be sorted before the December ones and the attack would appear to run backwards. "
                   "The year itself comes from the archive, which records that the log was last saved on 7 January 2018.")
    return case


def t09():
    case = Case("T09", "The evidence is intact and the totals are right",
        "Is this the original evidence, and does the attack total hold up when it is counted in independent ways?")
    events, kinds, facts = full_log()
    case.input = "The complete log: 655,147 lines covering 10 December 2017 to 7 January 2018."
    digest = hashlib.sha256()
    plain = repeated = lines = logins = 0
    pattern = re.compile(rb"message repeated (\d+) times: \[ Failed password for ")
    with open(RAW_LOG, "rb") as handle:
        for line in handle:
            digest.update(line)
            lines += 1
            logins += b"Accepted password for " in line
            if b"Failed password for " in line:
                match = pattern.search(line)
                if match:
                    repeated += int(match.group(1))
                else:
                    plain += 1
    total = sum(e.count for e in events if e.kind == "failed_password")
    apart = abs(total - facts["pam_failures"])
    case.check("SHA-256 fingerprint of the log is unchanged", RAW_LOG_SHA256[:16] + "...", digest.hexdigest()[:16] + "...", digest.hexdigest() == RAW_LOG_SHA256)
    if ARCHIVE.exists():
        md5 = hashlib.md5(ARCHIVE.read_bytes()).hexdigest()
        case.check("Archive matches the checksum published by Zenodo", ARCHIVE_MD5[:16] + "...", md5[:16] + "...", md5 == ARCHIVE_MD5)
    case.check("Lines read by the parser and by a plain count", "{:,}".format(lines), "{:,}".format(facts["lines"]))
    case.check("Lines the parser could not understand", 0, kinds["unparsed"])
    case.check("Failed attempts: parser against a separate simple counter", "{:,}".format(plain + repeated), "{:,}".format(total))
    case.check("Failed attempts: SSH messages against PAM's own record", "within 0.01%", "{:,} against {:,}, {:.4f}% apart".format(
        total, facts["pam_failures"], 100 * apart / total), apart / total < 0.0001)
    reviews = tool.review_logins(events)
    case.check("Successful logins: parser against a separate simple counter", logins, len(reviews))
    case.check("Logins from an unusual country, marked to confirm with the owner", 2, sum(tool.needs_confirming(r) for r in reviews))
    case.lesson = ("Two components of the server recorded the attack separately, and they differ by only %d attempts in %s. While this project was "
                   "being built, this comparison was off by 5.8%% at first. That exposed a mistake in the parser, which was skipping PAM lines that end "
                   "in a space. An independent count is the cheapest way to find errors you do not know about." % (apart, "{:,}".format(total)))
    return case


def t10():
    case = Case("T10", "Choosing the limit: how many failures before blocking?",
        "If the server had blocked addresses automatically, how much of the attack would have stopped, and would any staff have been locked out?")
    events, _, _ = full_log()
    case.input = "The complete log, replayed four times with automatic blocking switched on at different limits. Each block lasts 24 hours. "
    case.input += "Plus a control with a made-up address: 12 quick failures, one more 23 hours later and one more 25 hours later."
    staff = tool.staff_addresses(tool.review_logins(events), tool.detect(events))
    replays = {n: tool.replay_blocking(events, staff, n, 10, 24) for n in (3, 5, 10, 20)}
    chosen = replays[10]
    case.check("Attack stopped with a limit of 10", "95% or more", "%.1f%%" % chosen["stopped_percent"], chosen["stopped_percent"] >= 95)
    case.check("Staff logins refused with a limit of 10", 0, chosen["staff_logins_refused"])
    case.check("Staff logins refused with a limit of 5", "at least 1", replays[5]["staff_logins_refused"], replays[5]["staff_logins_refused"] >= 1)
    line = "Dec %s LabSZ sshd[1]: Failed password for root from 203.0.113.9 port 1 ssh2"
    visits = ["10 08:00:%02d" % second for second in range(12)] + ["11 07:00:00", "11 09:00:00"]
    control = tool.replay_blocking(list(parse_lines([line % visit for visit in visits], 2017)), set(), 10, 10, 24)
    case.check("Control: only the 11th, the 12th and the 23-hour attempt are stopped", 3, control["stopped"])
    rows = ["| Failures allowed in 10 minutes | Attack stopped | Attempts still made | Addresses blocked | Staff logins refused |", "|---|---|---|---|---|"]
    rows += ["| %s%d | %.1f%% | %s | %d | %d |" % ("**chosen** " if n == 10 else "", n, r["stopped_percent"], "{:,}".format(r["still_through"]),
             r["sources_blocked"], r["staff_logins_refused"]) for n, r in replays.items()]
    case.extra = "## The comparison\n\n" + "\n".join(rows)
    case.lesson = ("A limit of 10 stops %.1f%% of the attack and locks out nobody. A limit of 5 stops only about one percentage point more, but refuses %d logins "
                   "by a real staff member. This is a replay of one log, not a promise: attackers who get blocked can switch to another address, so blocking "
                   "supports stronger measures such as key-only login and does not replace them." % (chosen["stopped_percent"], replays[5]["staff_logins_refused"]))
    return case


def t11():
    case = Case("T11", "The same tool is recognised behind different addresses",
        "The report says that some addresses belong together. Does the linking find real matches and reject look-alikes?")
    events, _, _ = full_log()
    sources, _, _ = tool.investigate(events)
    links = tool.link_sources(sources)
    case.input = "The complete log, plus a control: a copy of one source's username list with only two entries swapped."
    strong = [set(l["members"]) for l in links if l["strength"] == "Strong"]
    twin, other = "183.62.140.253", "139.219.191.138"
    control = dict(sources[twin])
    control["order"] = [control["order"][1], control["order"][0]] + control["order"][2:]
    pair = tool.link_sources({twin: sources[twin], other: sources[other]})
    fake = tool.link_sources({twin: sources[twin], other: dict(control, runs=[])})
    staff = {e.ip for e in events if e.kind == "accepted"}
    case.check("The two addresses with 10,852 identical guesses are linked", True, {twin, other} in strong and len(pair) == 1)
    case.check("Largest group sharing one ordered username list", "8 addresses", "%d addresses" % max(len(m) for m in strong))
    case.check("Links found when two usernames change places", 0, len(fake))
    case.check("Staff addresses pulled into any group", 0, sum(len(staff & set(l["members"])) for l in links))
    busiest = "59.63.188.30"
    group_size = lambda found: sum(len(l["members"]) for l in found if l["basis"].startswith("Same behaviour"))
    changed = dict(sources, **{busiest: dict(sources[busiest], names=sources[busiest]["names"] + Counter(admin=1))})
    case.check("Addresses in the main group, linked by behaviour", 16, group_size(links))
    case.check("The same group if the busiest address had tried `admin` once", 15, group_size(tool.link_sources(changed)))
    case.lesson = ("Two unrelated attackers will both try `root` and `admin`, so similar lists prove nothing. An identical order across thousands of guesses is "
                   "different. Swapping two entries is enough to break the match, which shows how strict it is. A match means the same list was used. "
                   "It does not prove that the same person used it, because these lists are shared online. The main group is linked by behaviour only, "
                   "which is weaker, so the incident report rates that link Moderate.")
    return case


TESTS = {"T01": t01, "T02": t02, "T03": t03, "T04": t04, "T05": t05, "T06": t06, "T07": t07, "T08": t08, "T09": t09, "T10": t10, "T11": t11}


def run_one(code):
    """Run one test, write its report, and return what the summary needs."""
    try:
        case = TESTS[code]()
    except Skip as reason:
        return {"code": code, "skipped": str(reason)}
    case.write()
    return {"code": code, "title": case.title, "passed": case.passed, "checks": case.checks}


def main():
    chosen = [code.upper() for code in sys.argv[1:]] or list(TESTS)
    unknown = [code for code in chosen if code not in TESTS]
    if unknown:
        sys.exit("Unknown test: %s. Choose from %s." % (", ".join(unknown), ", ".join(TESTS)))
    # The tests do not depend on each other, so three can run at the same time.
    with Pool(min(3, len(chosen))) as pool:
        outcomes = pool.map(run_one, chosen, chunksize=1)
    results = []
    for case in outcomes:
        if "skipped" in case:
            print("%s  SKIPPED  %s" % (case["code"], case["skipped"]))
            continue
        results.append(case)
        print("%s  %s     %s (%d checks)" % (case["code"], "PASS" if case["passed"] else "FAIL", case["title"], len(case["checks"])))
        for what, expected, actual, passed in case["checks"]:
            if not passed:
                print("       expected %r but got %r for: %s" % (expected, actual, what))
    if len(results) == len(TESTS):
        rows = ["| [%s](%s.md) | %s | %s | %d of %d |" % (c["code"], c["code"], c["title"], "PASS" if c["passed"] else "**FAIL**",
                sum(1 for k in c["checks"] if k[3]), len(c["checks"])) for c in results]
        (REPORTS / "README.md").write_text("\n".join([
            "# Dry test reports", "",
            "Each test feeds log lines to the detector and checks what it says. Nothing was attacked to produce these results.", "",
            "**%d of %d tests passed** on %s." % (sum(c["passed"] for c in results), len(results), date.today().isoformat()), "",
            "| Test | What it proves | Result | Checks passed |", "|---|---|---|---|"] + rows + ["",
            "Run them again with `python3 tests/run_tests.py`. T09, T10 and T11 need the full log, which is linked in the [chain of custody](../../evidence/CHAIN_OF_CUSTODY.md).", ""]), encoding="utf-8")
    failed = sum(not case["passed"] for case in results)
    print("\n%d passed, %d failed, %d skipped" % (len(results) - failed, failed, len(chosen) - len(results)))
    sys.exit(1 if failed else 0)


if __name__ == "__main__":
    main()
