import json
import os
from collections import Counter
from datetime import datetime, timedelta

class Report:
    def __init__(self, log_file="data/alerts.log"):
        self.log_file = log_file
        self.alerts = self._load_alerts()

    def _load_alerts(self):
        if not os.path.exists(self.log_file):
            return []
        with open(self.log_file, "r") as f:
            return [json.loads(line.strip()) for line in f if line.strip()]

    def generate(self, since_minutes=1440):
        cutoff = datetime.now() - timedelta(minutes=since_minutes)
        filtered = [
            a for a in self.alerts
            if datetime.strptime(a["timestamp"], "%Y-%m-%d %H:%M:%S") >= cutoff
        ]

        total = len(filtered)
        severity_count = Counter(a["severity"] for a in filtered)
        path_count = Counter(a["src_path"] for a in filtered)

        return {
            "total_alerts": total,
            "severity_breakdown": dict(severity_count),
            "top_paths": path_count.most_common(5),
            "time_window": f"Last {since_minutes} minutes"
        }

    def print_report(self, since_minutes=1440):
        report = self.generate(since_minutes)
        print(f"\n ALERT REPORT — {report['time_window']}")
        print(f"Total alerts: {report['total_alerts']}")
        print("Severity breakdown:")
        for sev, count in report["severity_breakdown"].items():
            print(f"  - {sev}: {count}")
        print("Top modified paths:")
        for path, count in report["top_paths"]:
            print(f"  - {path}: {count}")
        print("")
