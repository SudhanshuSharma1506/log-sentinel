<p align="center">
  <img src="assets/banner.svg" alt="LogSentinel — Security Log Analyzer & Real-Time Threat Detector" width="100%" />
</p>

<p align="center">
  <a href="https://github.com/SudhanshuSharma1506/log-sentinel/actions/workflows/ci.yml">
    <img src="https://img.shields.io/github/actions/workflow/status/SudhanshuSharma1506/log-sentinel/ci.yml?branch=main&style=for-the-badge&color=090C1A&labelColor=FF1E56&logo=githubactions&logoColor=white" alt="CI Status" />
  </a>
  <img src="https://img.shields.io/badge/Java-25%20LTS-090C1A?style=for-the-badge&logo=openjdk&logoColor=00F0FF&labelColor=090C1A" alt="Java 25 LTS" />
  <img src="https://img.shields.io/badge/Dependencies-Zero-090C1A?style=for-the-badge&labelColor=FFBE0B&color=090C1A" alt="Zero Dependencies" />
  <img src="https://img.shields.io/badge/License-MIT-090C1A?style=for-the-badge&labelColor=00F0FF&color=090C1A" alt="MIT License" />
</p>

**LogSentinel** is a lightweight, zero-dependency security log analyzer and real-time threat detector written in pure Java 25. It parses SSH/Linux authentication logs, HTTP access logs, and structured JSON Lines (`jsonl`) security events, correlates suspicious activity across sliding time windows, and outputs actionable alerts in terminal, JSON, or CSV formats.

---

## Key Features

- **Multi-Format Log Parsing**: Auto-detects Linux `sshd`/`sudo` syslog entries, Apache/Nginx Common & Combined HTTP access logs, and JSON Lines (`.jsonl`) security streams.
- **Sliding-Window Threat Engine**: Uses thread-safe monotonic `ArrayDeque` time windows (`SlidingWindowTracker`) with alert cooldown suppression to prevent alert storms.
- **Built-in Detection Rules**:
  - `AUTH-BRUTE-FORCE` (`HIGH` / `CRITICAL`): High-velocity authentication failures from a single IP.
  - `AUTH-USERNAME-SPRAY` (`HIGH`): Password spraying / user enumeration across distinct usernames.
  - `AUTH-SUCCESS-AFTER-FAILURES` (`CRITICAL`): Compromise indicator when a login succeeds immediately after repeated failures.
  - `HTTP-INJECTION-PROBE` (`CRITICAL`): URL-decoded detection for SQL Injection, Path Traversal, and XSS payloads.
  - `HTTP-DIRECTORY-SCAN` (`MEDIUM`): 4xx bursts and sensitive path probing (`/.env`, `/wp-login.php`, `/admin/config`).
- **Real-Time File Tailing (`watch`)**: Incrementally tails live log files and automatically rewinds on log truncation/rotation.
- **CI/SIEM Ready**: Supports `--format json`, `--format csv`, `--min-severity`, and `--fail-on-alert` (exit code `2` on threat detection).

---

## Architecture

```mermaid
flowchart LR
    A["Log Sources (auth.log / access.log / events.jsonl / stdin)"] --> B["CompositeLogParser"]
    B --> C["Normalized LogEvent (record)"]
    C --> D["LogSentinelEngine"]
    D --> E["BruteForceRule"]
    D --> F["UsernameSprayRule"]
    D --> G["CompromiseAfterFailureRule"]
    D --> H["HttpInjectionRule & HttpDirectoryScanRule"]
    E & F & G & H --> I["SlidingWindowTracker (ArrayDeque + Cooldown)"]
    I --> J["ReportFormatter (Console / JSON / CSV)"]
```

---

## Detection Rules & Default Thresholds

| Rule ID | Class | Default Threshold | Severity |
| :--- | :--- | :--- | :--- |
| `AUTH-BRUTE-FORCE` | `BruteForceRule` | `5` failures / `60s` window (`60s` cooldown) | `HIGH` / `CRITICAL` |
| `AUTH-USERNAME-SPRAY` | `UsernameSprayRule` | `4` distinct accounts / `60s` window | `HIGH` |
| `AUTH-SUCCESS-AFTER-FAILURES` | `CompromiseAfterFailureRule` | `3` prior failures followed by login success | `CRITICAL` |
| `HTTP-INJECTION-PROBE` | `HttpInjectionRule` | Immediate match on SQLi / XSS / traversal payloads | `CRITICAL` |
| `HTTP-DIRECTORY-SCAN` | `HttpDirectoryScanRule` | `5` probe/4xx requests / `60s` window | `MEDIUM` |

---

## Quick Start

### Prerequisites

- **JDK 25** (or any JDK 21+ with `--release` adjusted)
- Zero external libraries or build tools required

### Build & Run Tests

**Windows (PowerShell):**
```powershell
.\scripts\build.ps1 -RunDemo
```

**Linux / macOS:**
```bash
chmod +x scripts/build.sh
./scripts/build.sh
```

### CLI Options

| Flag | Values / Default | Purpose |
| :--- | :--- | :--- |
| `--format` | `console` (default), `json`, `csv` | Report output format |
| `--out` | `<path>` | Write report to file instead of stdout |
| `--threshold` | `5` | Override failure/probe count threshold |
| `--window` | `60` (seconds) | Sliding correlation window duration |
| `--min-severity` | `low`, `medium`, `high`, `critical` | Minimum alert severity to emit |
| `--from-beginning` | `false` | Tail existing file contents on `watch` |
| `--fail-on-alert` | `false` | Exit with code `2` when alerts are raised |

### CLI Usage

```bash
# Analyze sample logs (terminal report)
java -cp out/main io.github.sudhanshu.logsentinel.Main analyze samples/auth.log samples/access.log samples/events.jsonl

# Export JSON report and fail CI pipeline if HIGH/CRITICAL threats are found
java -cp out/main io.github.sudhanshu.logsentinel.Main analyze samples/access.log \
  --format json \
  --out report.json \
  --min-severity high \
  --fail-on-alert

# Stream logs via stdin
cat samples/auth.log | java -cp out/main io.github.sudhanshu.logsentinel.Main analyze - --format csv

# Watch a live log file in real time
java -cp out/main io.github.sudhanshu.logsentinel.Main watch /var/log/auth.log --threshold 5 --window 60
```

---

## Example Output

```text
=== LogSentinel Security Analysis ===
Lines scanned : 32 (parsed: 32, skipped/unrecognized: 0)
Alerts raised : 10 [CRITICAL=3, HIGH=6, MEDIUM=1, LOW=0]

Top Offending Source IPs:
  - 198.51.100.99      (3 alerts)
  - 203.0.113.45       (2 alerts)
  - 192.0.2.77         (2 alerts)
  - 203.0.113.200      (2 alerts)
  - 203.0.113.80       (1 alert)
```

---

## Project Structure

```text
log-sentinel/
├── .github/workflows/ci.yml
├── assets/banner.svg
├── samples/
│   ├── access.log
│   ├── auth.log
│   └── events.jsonl
├── scripts/
│   ├── build.ps1
│   └── build.sh
└── src/
    ├── main/java/io/github/sudhanshu/logsentinel/
    │   ├── Main.java
    │   ├── cli/CliArgs.java
    │   ├── engine/
    │   ├── model/
    │   ├── parser/
    │   ├── report/
    │   └── watch/
    └── test/java/io/github/sudhanshu/logsentinel/
        ├── Assertions.java
        ├── EngineAndRuleTests.java
        ├── ParserTests.java
        ├── ReportAndTailerTests.java
        └── TestSuite.java
```

---

## License

MIT License — see [LICENSE](LICENSE).
