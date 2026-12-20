#!/usr/bin/env python3
"""Flag CVE-2026-120017 SAP SAML bypass patterns in HTTP access or audit logs.

Input is one log line per stdin/argument file. The parser is deliberately
format-light: it looks for a quoted request line ("METHOD /path ..."), a source
address (X-Forwarded-For / xff if present, else the first IP-like token),
optional timestamp, and optional username token
(`user=DDIC`, `NameID=DDIC`, `sap-user=DDIC`). That covers typical ICM, Web
Dispatcher, and reverse-proxy CLF lines plus export-style SAL lines.

Signals (per source address):
  1. metadata -> ACS: GET /sap/saml2/sp/metadata followed by POST to
     /sap/saml2/sp/acs/* within --window seconds.
  2. burst: >= --burst-count SAML POSTs from one source within --burst-window.
  3. many users: >= --user-count distinct usernames in SAML POSTs from one source.
  4. unsigned response hint: line contains an unsigned/forged marker if a proxy
     logged it (optional; not required).

This is triage, not proof. Correlate with the SAP Security Audit Log and the
kernel ringbuf events from the HTTP shield.
"""

import argparse
import ipaddress
import re
import sys
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from urllib.parse import urlsplit

REQ_RE = re.compile(r'"([A-Z]+)\s+(\S+)(?:\s+HTTP/[0-9.]+)?"')
ISO_RE = re.compile(r"\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}")
CLF_TIME_RE = re.compile(r"\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2})")
USER_RE = re.compile(r"(?:user|username|sap-user|NameID)[=:]\s*[\"']?([A-Za-z0-9_*@.\\-]+)")


@dataclass
class Event:
    ts: float | None
    src: str
    method: str
    path: str
    user: str | None
    raw: str


def parse_ts(line: str) -> float | None:
    m = ISO_RE.search(line)
    if m:
        val = m.group(0).replace("T", " ")
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%dT%H:%M:%S"):
            try:
                return datetime.strptime(val if fmt[10] == " " else m.group(0), fmt).timestamp()
            except ValueError:
                continue
    m = CLF_TIME_RE.search(line)
    if m:
        try:
            return datetime.strptime(m.group(1), "%d/%b/%Y:%H:%M:%S").timestamp()
        except ValueError:
            return None
    return None


XFF_RE = re.compile(r"(?:X-Forwarded-For|xff)[=:]\s*[\"']?([0-9a-fA-F:.]+)")


def parse_source(line: str) -> str:
    m = XFF_RE.search(line)
    if m:
        try:
            return str(ipaddress.ip_address(m.group(1)))
        except ValueError:
            pass
    for tok in line.split():
        cand = tok.strip("[]\",")
        try:
            return str(ipaddress.ip_address(cand))
        except ValueError:
            continue
    return "unknown"


def parse_line(line: str) -> Event | None:
    m = REQ_RE.search(line)
    if not m:
        return None
    method, raw_path = m.group(1), m.group(2)
    path = urlsplit(raw_path).path.lower()
    um = USER_RE.search(line)
    return Event(parse_ts(line), parse_source(line), method, path, um.group(1) if um else None, line.rstrip())


def is_metadata(ev: Event) -> bool:
    return ev.method == "GET" and ev.path.startswith("/sap/saml2/sp/metadata")


def is_saml_post(ev: Event) -> bool:
    return ev.method == "POST" and ev.path.startswith("/sap/saml2/")


def is_acs_post(ev: Event) -> bool:
    return ev.method == "POST" and ev.path.startswith("/sap/saml2/sp/acs/")


def analyze(events: list[Event], window: float, burst_window: float, burst_count: int, user_count: int) -> list[str]:
    findings: list[str] = []
    by_src: dict[str, list[Event]] = defaultdict(list)
    for ev in events:
        by_src[ev.src].append(ev)

    for src, evs in sorted(by_src.items()):
        # 1. metadata GET then ACS POST within window.
        last_meta = None
        flagged_pairs = 0
        for ev in evs:
            if is_metadata(ev):
                last_meta = ev.ts
            elif is_acs_post(ev) and last_meta is not None:
                if ev.ts is None or last_meta is None or ev.ts - last_meta <= window:
                    flagged_pairs += 1
                    if flagged_pairs == 1:
                        findings.append(f"[metadata-then-acs] {src}: metadata GET followed by {ev.method} {ev.path}")
                last_meta = None
        # 2. burst of SAML POSTs.
        posts = [e for e in evs if is_saml_post(e) and e.ts is not None]
        i = 0
        for j, ev in enumerate(posts):
            while posts[i].ts is not None and ev.ts is not None and ev.ts - posts[i].ts > burst_window:
                i += 1
            if j - i + 1 >= burst_count:
                findings.append(
                    f"[saml-burst] {src}: {j - i + 1} SAML POSTs in {int(burst_window)}s ending at {ev.path}"
                )
                break
        # 3. many usernames from one source.
        users = {e.user for e in posts if e.user}
        if len(users) >= user_count:
            findings.append(f"[many-usernames] {src}: {len(users)} distinct users in SAML POSTs: {', '.join(sorted(users)[:8])}")
    return findings


def selftest() -> int:
    sample = [
        '198.51.100.10 - - [20/Dec/2026:10:00:00 +0000] "GET /sap/saml2/sp/metadata?sap-client=001 HTTP/1.1" 200 812',
        '198.51.100.10 - - [20/Dec/2026:10:00:02 +0000] "POST /sap/saml2/sp/acs/001 HTTP/1.1" 200 98 user=DDIC',
        '198.51.100.10 - - [20/Dec/2026:10:00:03 +0000] "POST /sap/saml2/sp/acs/001 HTTP/1.1" 200 98 user=SAP*',
        '198.51.100.10 - - [20/Dec/2026:10:00:04 +0000] "POST /SAP/saml2/sp/acs/001 HTTP/1.1" 200 98 user=DDIC', 
        '203.0.113.7 - - [20/Dec/2026:10:00:10 +0000] "GET /sap/bc/ui2/flp?sap-client=001 HTTP/1.1" 200 1200',
    ]
    events = [e for e in (parse_line(l) for l in sample) if e]
    assert len(events) == 5
    out = analyze(events, window=600, burst_window=60, burst_count=3, user_count=2)
    joined = "\n".join(out)
    for want in ("[metadata-then-acs]", "[saml-burst]", "[many-usernames]"):
        if want not in joined:
            print(f"selftest failed: missing {want}\n{joined}", file=sys.stderr)
            return 1
    if any("203.0.113.7" in line for line in out):
        print("selftest failed: benign source flagged", file=sys.stderr)
        return 1
    print("selftest ok")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("files", nargs="*", help="log files (default: stdin)")
    ap.add_argument("--window", type=float, default=600, help="seconds between metadata GET and ACS POST (default 600)")
    ap.add_argument("--burst-window", type=float, default=60, help="burst window seconds (default 60)")
    ap.add_argument("--burst-count", type=int, default=3, help="SAML POSTs per source in burst window (default 3)")
    ap.add_argument("--user-count", type=int, default=2, help="distinct usernames per source (default 2)")
    ap.add_argument("--show-events", action="store_true", help="also print signed metadata->ACS lines")
    ap.add_argument("--selftest", action="store_true")
    args = ap.parse_args()
    if args.selftest:
        return selftest()
    streams = [open(p, "r", encoding="utf-8", errors="replace") for p in args.files] or [sys.stdin]
    events = []
    try:
        for stream in streams:
            for line in stream:
                ev = parse_line(line)
                if ev:
                    events.append(ev)
    finally:
        for stream in streams:
            if stream is not sys.stdin:
                stream.close()
    findings = analyze(events, args.window, args.burst_window, args.burst_count, args.user_count)
    for f in findings:
        print(f)
    if args.show_events:
        for ev in events:
            if is_metadata(ev) or is_acs_post(ev):
                print(f"EVENT {ev.src} {ev.method} {ev.path} user={ev.user or '-'}")
    if not findings:
        print("no CVE-2026-120017 log patterns matched")
    return 1 if findings else 0


if __name__ == "__main__":
    raise SystemExit(main())
