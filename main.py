# script by Om Fulsundar (https://github.com/Om-Fulsundar)

import sys
from datetime import datetime
from src.monitor import Monitor
from src.policy import Policy
from src.alert import Alert
from src.report import Report
from src.integrity import Integrity

# Initialize modules
policy = Policy("data/policies.json")
alert = Alert(log_file="data/alerts.log", buffer_size=0)
report = Report(log_file="data/alerts.log")
integrity = Integrity(baseline_path="data/integrity.json")

def handle_event(event):
    # Skip directory-level noise
    if event.get("is_directory", False):
        return

    result = policy.check_event(event)

    if result["alert"]:
        verify = integrity.verify_file(event["src_path"])
        if verify["status"] == "tampered":
            alert.send({
                "alert": True,
                "severity": "CRITICAL",
                "reason": f"Integrity violation: {event['src_path']} tampered",
                "event": event
            })
        else:
            alert.send(result)
    else:
        print(f"Event captured: {event}")

def baseline_sensitive_files():
    for severity, paths in policy.policies.get("sensitive_paths", {}).items():
        for path in paths:
            result = integrity.baseline_file(path)
            if result["status"] == "baseline_set":
                print(f"[+] Baseline set for {path}")
            else:
                print(f"[!!] Could not baseline {path} ({result['status']})")

def save_report(summary):
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    filename = f"data/report_{ts}.txt"
    with open(filename, "w") as f:
        f.write(f" ALERT REPORT — {summary['time_window']}\n")
        f.write(f"Total alerts: {summary['total_alerts']}\n")
        f.write("Severity breakdown:\n")
        for sev, count in summary["severity_breakdown"].items():
            f.write(f"  - {sev}: {count}\n")
        f.write("Top modified paths:\n")
        for path, count in summary["top_paths"]:
            f.write(f"  - {path}: {count}\n")
    print(f"[*] Report saved to {filename}")

def show_usage():
    print("""
Watchtower Toolkit — Usage

Options:
  --baseline   Generate integrity.json baseline for sensitive files
  --report     Generate short alert report (last 24h) and save to data/
  --help       Show this usage information
  (no flag)    Start monitoring mode
""")

def main():
    if "--baseline" in sys.argv:
        print("[*] Running baseline mode...")
        baseline_sensitive_files()
        print("[*] Baseline complete. Integrity.json updated.")

    elif "--report" in sys.argv:
        print("[*] Generating alert report...")
        summary = report.generate(since_minutes=1440)
        report.print_report(since_minutes=1440)
        save_report(summary)

    elif "--help" in sys.argv or len(sys.argv) > 1:
        show_usage()

    else:
        print("[*] Starting Watchtower monitoring...")
        monitor = Monitor()
        monitor.watch(callback=handle_event)

if __name__ == "__main__":
    main()
