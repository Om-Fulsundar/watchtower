import os
import json
import time

class Alert:
    def __init__(self, log_file="data/alerts.log", buffer_size=0):
        self.log_file = log_file
        self.buffer_size = buffer_size
        self.buffer = []

        # Ensure log directory exists
        os.makedirs(os.path.dirname(log_file), exist_ok=True)

    def send(self, alert_data):
        # Loud console alert
        print(f"[!] {alert_data['severity']} ALERT: {alert_data['reason']}")

        # Structured JSON for logs
        formatted = self._format(alert_data)

        if self.buffer_size > 0:
            self.buffer.append(formatted)
            if len(self.buffer) >= self.buffer_size:
                self._flush()
        else:
            self._write(formatted)

    def _format(self, alert):
        return json.dumps({
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "severity": alert.get("severity", "UNKNOWN"),
            "reason": alert.get("reason", ""),
            "src_path": alert["event"].get("src_path", ""),
            "event_type": alert["event"].get("event_type", ""),
            "user": alert["event"].get("user", ""),
            "process": alert["event"].get("process", "")
        })

    def _write(self, line):
        with open(self.log_file, "a") as f:
            f.write(line + "\n")

    def _flush(self):
        with open(self.log_file, "a") as f:
            for line in self.buffer:
                f.write(line + "\n")
        self.buffer.clear()
