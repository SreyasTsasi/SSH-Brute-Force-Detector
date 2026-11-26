# SSH Brute-Force Detector

A small Python tool that reads a Linux SSH log (`auth.log`), finds IP addresses that made many failed logins in a short time, and warns if any of them **later logged in successfully**, which can mean an account was compromised.

Built as a beginner SOC analyst project. It uses only the Python standard library, so there is nothing to install.

## What it detects
- Many failed SSH password attempts from one IP inside a time window (MITRE ATT&CK: **T1110 Brute Force**)
- Password guessing against many usernames (`root`, `admin`, `test` ...)
- A successful login from an IP right after repeated failures (marked **CRITICAL**)

## How it works
1. Reads each log line and extracts the time, username and source IP with regular expressions
2. Groups failed attempts by IP address
3. Uses a sliding time window to find the busiest burst of failures for each IP
4. Flags IPs above the threshold and checks for a later successful login
5. Sorts the results by severity and prints a report (optionally saved as CSV)

| Severity | Meaning |
|---|---|
| CRITICAL | Brute force followed by a successful login. Investigate immediately |
| HIGH | Very heavy attack (3 times the threshold or more), no login yet |
| MEDIUM | Above the threshold |

## Run it
Requires Python 3.8 or newer.

```bash
python3 detector.py samples/auth.log --year 2026
python3 detector.py samples/auth.log --year 2026 --threshold 5 --window 10 --csv report.csv
```

| Option | Default | Meaning |
|---|---|---|
| `--threshold` | 5 | Failed logins inside the window needed to flag an IP |
| `--window` | 10 | Window size in minutes |
| `--year` | current year | Syslog lines have no year, so give the log's year |
| `--csv` | none | Save findings to a CSV file |

On a real Linux server, run it on `/var/log/auth.log` (it may need `sudo` to read).

## Example output
```
2 suspicious IP(s) found (threshold 5 failures in 10 min)

SEVERITY  IP               FAILS USERS  LOGIN AFTER  FIRST SEEN -> LAST SEEN
CRITICAL  192.0.2.77           9     1  YES          2026-11-24 10:15:02 -> 2026-11-24 10:15:26
HIGH      198.51.100.23       24     8  no           2026-11-24 09:05:01 -> 2026-11-24 09:05:47
```

The sample log in `samples/` is made up and uses reserved documentation IP addresses. The user `sreyas` from `203.0.113.10` is normal activity and is not flagged.

## What I learned
- How SSH authentication events appear in Linux logs
- Detecting brute force with thresholds and time windows
- Turning raw logs into a prioritised report an analyst can act on

## Limitations
- Only reads the standard OpenSSH `auth.log` format (Debian and Ubuntu)
- Does not read compressed or rotated logs, and does not look up IP reputation
- Cannot see slow attacks spread over hours, or attacks spread across many IPs

## Ideas for next steps
- Add IP geolocation and AbuseIPDB reputation lookups
- Read `journalctl` output and RHEL `/var/log/secure`
- Send alerts by email or Telegram
- Block flagged IPs automatically with `ufw` or `fail2ban`
- Add unit tests

## Disclaimer
For defensive use on logs you are allowed to analyse.

## License
MIT
