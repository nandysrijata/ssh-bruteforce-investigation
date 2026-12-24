"""
ssh_parser.py: turn raw OpenSSH log lines into structured events.

A raw line looks like this:

    Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster from 173.234.31.186 port 38926 ssh2
    |-- when -----| |host| |--- process --| |------------------------- message ------------------------------------|

The parser reads the message, decides what KIND of event it is, and pulls out
the facts an investigator needs: which address, which username, how many times.

Three details make SSH logs easy to miscount, and all three are handled here:

1. "message repeated 5 times: [ Failed password ... ]" is ONE line that stands
   for FIVE more failures. Counting lines alone undercounts the attack.
2. The log has no year. Going from December to January must not send the
   timeline backwards.
3. The username is chosen by whoever is connecting, so it can contain spaces or
   even text that looks like an address. Patterns below are anchored to the END
   of the message, which is written by the server and can be trusted.

Standard library only. This file never writes to disk and never uses a network.
"""

import re
from collections import namedtuple
from datetime import datetime, timedelta

Event = namedtuple(
    "Event",
    "line time pid kind ip user known_user count detail",
)
# line        line number in the raw log, so every claim can be traced back
# time        datetime of the event (the year is supplied by the caller)
# pid         sshd process id, which groups lines from the same connection
# kind        what happened, for example "failed_password" or "accepted"
# ip          address of the other side, or None if the line does not say
# user        account name that was tried, or None
# known_user  False when sshd said "invalid user" (no such account), else True
# count       how many times it happened (more than 1 for "repeated" lines)
# detail      extra text, for example a hostname or a disconnect reason

MONTHS = {
    name: number
    for number, name in enumerate(
        "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split(), start=1
    )
}

PREFIX = re.compile(
    r"^([A-Z][a-z]{2})\s+(\d{1,2}) (\d\d):(\d\d):(\d\d) (\S+) sshd\[(\d+)\]: (.*)$"
)
REPEATED = re.compile(r"^message repeated (\d+) times: \[ (.*)\]$")
FAILED = re.compile(
    r"^Failed (\S+) for (invalid user )?(.*) from (\S+) port (\d+) ssh2$"
)
ACCEPTED = re.compile(r"^Accepted (\S+) for (.*) from (\S+) port (\d+) ssh2")
INVALID_USER = re.compile(r"^Invalid user (.*) from (\S+)$")
PAM_FAILURE = re.compile(
    r"^pam_unix\(sshd:auth\): authentication failure;.* rhost=(\S*)(?:\s+user=(.*?))?\s*$"
)
PAM_MORE = re.compile(
    r"^PAM (\d+) more authentication failures?;.* rhost=(\S*)(?:\s+user=(.*?))?\s*$"
)
RDNS_FAILED = re.compile(
    r"^reverse mapping checking getaddrinfo for (\S+) \[(\S+)\] failed"
)
RDNS_MISMATCH = re.compile(r"^Address (\S+) maps to (\S+), but this does not map back")
DISCONNECT = re.compile(r"^(?:error: )?Received disconnect from (\S+?): (\d+): ?(.*)$")
CLOSED = re.compile(r"^Connection closed by (\S+)")
NO_IDENT = re.compile(r"^Did not receive identification string from (\S+)")
BAD_PROTOCOL = re.compile(
    r"^Bad protocol version identification '(.*)' from (\S+) port \d+"
)
SESSION = re.compile(r"^pam_unix\(sshd:session\): session (opened|closed) for user (\S+)")
TUNNEL = re.compile(r"^error: connect_to (\S+) port (\d+): failed")
LISTENING = re.compile(r"^Server listening on (\S+) port (\d+)")
CUT_OFF = re.compile(r"^Disconnecting: Too many authentication failures for (.*?)(?: \[preauth\])?$")


# Lines that carry no new information. Recognising them by their first words is
# much faster than trying every pattern above on each of them.
ROUTINE = (
    "PAM service(sshd) ignoring max retries",
    "pam_unix(sshd:auth): check pass",
    "input_userauth_request:",
)


def _strip_preauth(text):
    return text[:-10] if text.endswith(" [preauth]") else text


def _classify(message):
    """Return (kind, ip, user, known_user, count, detail) for one message."""
    if message.startswith(ROUTINE):
        return "other", None, None, None, 1, message
    count = 1
    repeated = REPEATED.match(message) if message.startswith("message repeated") else None
    if repeated:
        count = int(repeated.group(1))
        message = repeated.group(2)

    match = FAILED.match(message) if message.startswith("Failed ") else None
    if match:
        method, invalid, user, ip, _port = match.groups()
        kind = "failed_password" if method == "password" else "failed_other"
        return kind, ip, user, invalid is None, count, method

    match = ACCEPTED.match(message)
    if match:
        method, user, ip, _port = match.groups()
        return "accepted", ip, user, True, count, method

    match = PAM_FAILURE.match(message) if message.startswith("pam_unix(sshd:auth)") else None
    if match:
        return "pam_failure", match.group(1) or None, match.group(2), None, count, None

    match = PAM_MORE.match(message) if message.startswith("PAM ") else None
    if match:
        return "pam_failure", match.group(2) or None, match.group(3), None, int(match.group(1)), None

    match = INVALID_USER.match(message)
    if match:
        return "invalid_user", match.group(2), match.group(1), False, count, None

    match = DISCONNECT.match(message)
    if match:
        return "disconnect", match.group(1), None, None, count, _strip_preauth(match.group(3)).strip()

    match = CLOSED.match(message)
    if match:
        return "closed", match.group(1), None, None, count, None

    match = RDNS_FAILED.match(message)
    if match:
        return "rdns", match.group(2), None, None, count, match.group(1)

    match = RDNS_MISMATCH.match(message)
    if match:
        return "rdns", match.group(1), None, None, count, match.group(2)

    match = CUT_OFF.match(message)
    if match:
        return "cut_off", None, match.group(1), None, count, None

    match = NO_IDENT.match(message)
    if match:
        return "probe", match.group(1), None, None, count, "connected but sent nothing"

    match = BAD_PROTOCOL.match(message)
    if match:
        return "probe", match.group(2), None, None, count, "not SSH: " + match.group(1)

    match = SESSION.match(message)
    if match:
        return "session_" + match.group(1), None, match.group(2), True, count, None

    match = TUNNEL.match(message)
    if match:
        return "tunnel_failed", None, None, None, count, match.group(1) + ":" + match.group(2)

    match = LISTENING.match(message)
    if match:
        return "service_start", None, None, None, count, match.group(1) + ":" + match.group(2)

    return "other", None, None, None, count, message


class Clock:
    """
    Rebuild full dates from log lines that have no year.

    Each date is placed in whichever year puts it closest to the previous line.
    December to January moves forward a year. Lines written a second or two out
    of order around midnight stay where they belong.
    """

    HALF_YEAR = timedelta(days=183)

    def __init__(self, start_year):
        self.year = start_year
        self.last = None

    def read(self, month, day, hour, minute, second):
        moment = datetime(self.year, month, day, hour, minute, second)
        if self.last is not None:
            if moment < self.last - self.HALF_YEAR:
                self.year += 1
                moment = moment.replace(year=self.year)
            elif moment > self.last + self.HALF_YEAR:
                # A stray December line just after New Year: do not move back
                # permanently, only for this one line.
                return moment.replace(year=self.year - 1)
        self.last = moment
        return moment


def parse_lines(lines, start_year):
    """
    Yield one Event per log line.

    Lines that are not sshd log lines come out with kind "unparsed" instead of
    being dropped silently, so the report can state exactly how many there were.
    """
    clock = Clock(start_year)
    for number, raw in enumerate(lines, start=1):
        raw = raw.rstrip("\r\n")
        match = PREFIX.match(raw)
        if not match or match.group(1) not in MONTHS:
            yield Event(number, None, None, "unparsed", None, None, None, 1, raw)
            continue
        month, day, hour, minute, second, _host, pid, message = match.groups()
        try:
            when = clock.read(
                MONTHS[month], int(day), int(hour), int(minute), int(second)
            )
        except ValueError:  # an impossible date such as Feb 31
            yield Event(number, None, None, "unparsed", None, None, None, 1, raw)
            continue
        kind, ip, user, known, count, detail = _classify(message)
        yield Event(number, when, int(pid), kind, ip, user, known, count, detail)


def parse_file(path, start_year):
    """Parse a log file. Undecodable bytes are kept visible, never fatal."""
    with open(path, "r", encoding="utf-8", errors="backslashreplace", newline="\n") as handle:
        for event in parse_lines(handle, start_year):
            yield event
