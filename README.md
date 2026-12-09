# Security Log Analyzer

A small Python tool that reads **SSH, firewall and web server logs**, turns each line into an event object, gives it a **severity score**, and shows the most dangerous events first. Built to understand how core of SIEW systems work.

## Features

- Parses 3 log types: SSH (`auth.log`), firewall (`firewall.log`), web (`access.log`)
- Object-oriented design: one base class + one class per log type
- Counts repeated failures per source IP
- Severity scoring (0–10+) per event
- Sorts events from most to least severe
- Saves results to `file.json` and loads them back

## Project Structure

```
.
├── manager.py      # Event classes (SecurityEvent, SSHEvent, FirewallEvent, WebEvent)
├── main.py         # EventManager + entry point (rename to your file name)
├── auth.log        # SSH log input
├── firewall.log    # Firewall log input
├── access.log      # Web log input
└── file.json       # Output (generated)
```

## How It Works

1. `EventManager` opens each log file and reads it line by line.
2. Each line goes to `from_line()` of the matching class (regex + string split).
3. `failed_attempts()` / `failed_requests()` count failures per source IP.
4. `find_severity()` gives each event a score.
5. Events are sorted by score (high → low), printed, and saved as JSON.

## Supported Log Formats

**SSH**
```
Nov 26 16:10:02 auth-server sshd[1021]: Failed password for root from 1.1.1.1 port 51890 ssh2
```

**Firewall**
```
2026-11-26T14:15:01+03:00 fw-edge-01 DENY TCP 198.51.100.23:44112 -> 172.16.0.10:22 len=60
```

**Web (access log)**
```
198.51.100.9 - - [26/Nov/2026:14:20:14 +0300] "POST /login HTTP/1.1" 401 312 19ms "curl/8.5.0"
```

## Severity Rules

| Type | Rule | Score |
|------|------|-------|
| SSH | 4–6 failed attempts from one IP | 3.5 |
| SSH | 7–9 failed attempts | 7 |
| SSH | 10+ failed attempts | 10 |
| Firewall | Suspicious src port (4444, 1234, 6666) or dst port (21, 22, 23, 3389, 445) | +2.5 |
| Firewall | 2–4 / 5–9 / 10+ blocked requests (DROP/DENY) from one IP | +3.5 / +5 / +7.5 |
| Web | Suspicious user-agent (`python-requests/2.31.0`, `curl/8.5.0`) | +2.5 |
| Web | 2–4 / 5–9 / 10+ failed requests (401, 403, 405, 429) from one IP | +3.5 / +5 / +7.5 |

## Usage

1. Put `auth.log`, `firewall.log`, `access.log` in the same folder as the scripts.
2. Run the main file with `python main.py`.
3. Read the sorted output in the terminal, or open `file.json`.

Missing files are skipped with a message. Bad lines are skipped too.

## Example Output

Events are printed from **highest to lowest severity**. Each line shows time, source IP, type, details, fail count and score.

```
 - 2026-11-26T14:15:30+03:00| src_ip: 198.51.100.23 | type: firewall | src_port: 44150  | dst_ip: 172.16.0.10 | dst_port: 22   | stream: TCP | status: DENY| Fails: 5 | severity: 7.5
 - 2026-11-26T14:15:36+03:00| src_ip: 198.51.100.23 | type: firewall | src_port: 44162  | dst_ip: 172.16.0.10 | dst_port: 22   | stream: TCP | status: DENY| Fails: 6 | severity: 7.5
 - 16:27:19                 | src_ip: 1.1.1.1       | type: ssh      | user: ubuntu     | status: Failed      | fails: 7                                      | severity: 7
 - 16:30:55                 | src_ip: 1.1.1.1       | type: ssh      | user: git        | status: Failed      | fails: 8                                      | severity: 7
 - 2026-11-26T14:15:12+03:00| src_ip: 198.51.100.23 | type: firewall | src_port: 44118  | dst_ip: 172.16.0.10 | dst_port: 22   | stream: TCP | status: DENY| Fails: 2 | severity: 6.0
 - 2026-11-26T14:15:33+03:00| src_ip: 203.0.113.88  | type: firewall | src_port: 60109  | dst_ip: 172.16.0.10 | dst_port: 3389 | stream: TCP | status: DROP| Fails: 2 | severity: 6.0
 - 26/Nov/2026:14:20:30     | src_ip: 198.51.100.9  | type: web      | method: POST     | endpoint: /login    | status: 401    | User-agent: curl/8.5.0 | Fails: 2 | severity: 6.0
 - 26/Nov/2026:14:20:35     | src_ip: 198.51.100.9  | type: web      | method: POST     | endpoint: /login    | status: 401    | User-agent: curl/8.5.0 | Fails: 3 | severity: 6.0
 - 26/Nov/2026:14:20:41     | src_ip: 198.51.100.9  | type: web      | method: POST     | endpoint: /login    | status: 429    | User-agent: curl/8.5.0 | Fails: 4 | severity: 6.0
 - 16:18:12                 | src_ip: 1.1.1.1       | type: ssh      | user: root       | status: Failed      | fails: 4                                      | severity: 3.5
 - 16:10:02                 | src_ip: 1.1.1.1       | type: ssh      | user: admin      | status: Failed      | fails: 1                                      | severity: 0
 - 16:14:05                 | src_ip: 3.3.3.3       | type: ssh      | user: deploy     | status: Success     | fails: 0                                      | severity: 0
True
```

The last line (`True`) means the data saved to `file.json` and loaded back is identical.

### Reading the output

- **Firewall:** `DENY`/`DROP` counts grow per source IP. Port 22 or 3389 adds extra score.
- **SSH:** `fails` is the running count of failed logins from the same IP.
- **Web:** `curl` / `python-requests` user-agents add score, repeated 401/403/429 raise it more.

## Requirements

- Python 3.8+
- No external libraries (uses only `re` and `json`)

## Possible Improvements

- Time-window based counting (e.g. 5 failures in 1 minute)
- Command-line arguments for file paths
- CSV / HTML report export
- Unit tests for each `from_line()` parser
- Config file for severity thresholds

## Author

Kaan Aral — [GitHub](https://github.com/kaanaral)
