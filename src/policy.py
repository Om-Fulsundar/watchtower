import json
import os

class Policy:
    def __init__(self, policy_file="data/policies.json"):
        self.policies = self._load_policies(policy_file)

    def _load_policies(self, policy_file):
        if os.path.exists(policy_file):
            with open(policy_file, "r") as f:
                return json.load(f)
        else:
            raise FileNotFoundError(f"Policy file not found: {policy_file}")

    def check_event(self, event):
        path = event.get("src_path", "")
        event_type = event.get("event_type", "")

        # Iterate severity levels
        for severity, paths in self.policies.get("sensitive_paths", {}).items():
            for sensitive in paths:
                if self._match_path(path, sensitive):
                    action = self.policies["rules"].get(event_type, None)
                    if action == "alert":
                        return {
                            "alert": True,
                            "severity": severity.upper(),
                            "reason": f"{severity.upper()} path {path} {event_type}",
                            "event": event
                        }
        return {"alert": False, "event": event}

    def _match_path(self, path, pattern):
        # Simple wildcard match
        if "*" in pattern:
            base = pattern.replace("*", "")
            return path.startswith(base)
        return path == pattern
