# Watchtower : Secure File Transfer Monitoring System

## Overview
Watchtower is a Python-based monitoring toolkit designed to track file system activity, detect unauthorized file movements, and verify file integrity. It provides real-time alerts, audit logs, and summary reports to strengthen defensive monitoring and data loss prevention strategies.

## Features
- File system activity monitoring (create, modify, move, delete events)
- Sensitive file and directory policy enforcement
- Integrity verification using SHA256 hashing
- Real-time alerts with severity classification
- Audit logs stored in `data/alerts.log`
- Report generation with automatic timestamped saving

## Architecture
The toolkit is modular and includes:
- **Monitor**: Captures file system events
- **Policy**: Classifies events based on sensitivity and severity
- **Integrity**: Verifies file hashes against trusted baselines
- **Alert**: Sends alerts and logs violations
- **Report**: Summarizes alerts and generates audit reports
- **Main Orchestrator**: Provides CLI entry point with modes

## Installation
1. Clone the repository:
   ```bash
   git clone https://github.com/Om-Fulsundar/watchtower
   cd watchtower
   ```
2. Install dependencies:
   ```bash
   pip install watchdog psutil
   ```

## Usage
Run Watchtower with the following options:

( Make sure you update baseline by --baseline option first, after new installation.)
```bash
python3 main.py [OPTION]
```

### Options
- `--baseline`  
  Generate `integrity.json` baseline for sensitive files defined in `data/policies.json`.

- `--report`  
  Generate a short alert report (last 24 hours) and automatically save it in `data/` with a timestamped filename.

- `--help`  
  Show usage information.

- *(no flag)*  
  Start monitoring mode. Watchtower will capture events, classify them, verify integrity, and log alerts.

## Example
Baseline sensitive files:
```bash
python3 main.py --baseline
```

Generate and save report:
```bash
python3 main.py --report
```

Start monitoring:
```bash
python3 main.py
```

## Output
- Alerts are logged in `data/alerts.log`
- Integrity baselines are stored in `data/integrity.json`
- Reports are saved in `data/report_<timestamp>.txt`

---
