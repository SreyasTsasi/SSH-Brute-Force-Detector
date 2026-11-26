#!/usr/bin/env python3
"""SSH Brute-Force Detector

Reads a Linux auth log, finds IP addresses with many failed SSH logins,
and flags any IP that later logged in successfully (possible compromise).
Uses only the Python standard library.
"""
import argparse
import csv
import re
import sys
from collections import defaultdict
from datetime import datetime, timedelta

FAILED = re.compile(r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}).*Failed password for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)")
SUCCESS = re.compile(r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8}).*Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)")


def parse_time(text, year):
    return datetime.strptime(f"{year} {text}", "%Y %b %d %H:%M:%S")


def analyse(path, threshold, window_minutes, year):
    fails = defaultdict(list)      # ip -> [(time, user)]
    successes = defaultdict(list)  # ip -> [(time, user)]
    with open(path, errors="replace") as f:
        for line in f:
            m = FAILED.search(line)
            if m:
                fails[m["ip"]].append((parse_time(m["ts"], year), m["user"]))
                continue
            m = SUCCESS.search(line)
            if m:
                successes[m["ip"]].append((parse_time(m["ts"], year), m["user"]))

    window = timedelta(minutes=window_minutes)
    findings = []
    for ip, events in fails.items():
        events.sort()
        # largest number of failures inside any sliding time window
        best, start = 0, 0
        for end in range(len(events)):
            while events[end][0] - events[start][0] > window:
                start += 1
            best = max(best, end - start + 1)
        if best < threshold:
            continue
        users = sorted({u for _, u in events})
        last_fail = events[-1][0]
        later_success = [s for s in successes.get(ip, []) if s[0] >= last_fail]
        findings.append({
            "ip": ip,
            "total_failures": len(events),
            "max_in_window": best,
            "users_tried": len(users),
            "sample_users": ", ".join(users[:5]),
            "first_seen": events[0][0].isoformat(" "),
            "last_seen": last_fail.isoformat(" "),
            "success_after_failures": "YES" if later_success else "no",
            "severity": "CRITICAL" if later_success else ("HIGH" if best >= threshold * 3 else "MEDIUM"),
        })
    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2}
    findings.sort(key=lambda x: (order[x["severity"]], -x["total_failures"]))
    return findings


def main():
    p = argparse.ArgumentParser(description="Detect SSH brute-force attempts in an auth log.")
    p.add_argument("logfile", help="path to auth.log")
    p.add_argument("--threshold", type=int, default=5, help="failures inside the window to flag an IP (default 5)")
    p.add_argument("--window", type=int, default=10, help="window in minutes (default 10)")
    p.add_argument("--year", type=int, default=datetime.now().year, help="year of the log (syslog has no year)")
    p.add_argument("--csv", help="also save findings to this CSV file")
    a = p.parse_args()

    try:
        findings = analyse(a.logfile, a.threshold, a.window, a.year)
    except FileNotFoundError:
        sys.exit(f"File not found: {a.logfile}")

    if not findings:
        print("No suspicious IPs found.")
        return
    print(f"{len(findings)} suspicious IP(s) found (threshold {a.threshold} failures in {a.window} min)\n")
    print(f"{'SEVERITY':9} {'IP':16} {'FAILS':>5} {'USERS':>5}  LOGIN AFTER  FIRST SEEN -> LAST SEEN")
    for f in findings:
        print(f"{f['severity']:9} {f['ip']:16} {f['total_failures']:>5} {f['users_tried']:>5}  {f['success_after_failures']:11}  {f['first_seen']} -> {f['last_seen']}")
    print("\nRecommended actions: block the IPs, disable password login, use SSH keys, enable fail2ban.")
    if a.csv:
        with open(a.csv, "w", newline="") as fh:
            w = csv.DictWriter(fh, fieldnames=list(findings[0].keys()))
            w.writeheader()
            w.writerows(findings)
        print(f"Saved report to {a.csv}")


if __name__ == "__main__":
    main()
