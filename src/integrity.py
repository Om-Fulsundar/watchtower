import os
import hashlib
import json

class Integrity:
    def __init__(self, baseline_path="data/integrity.json"):
        self.baseline_path = baseline_path
        self.baseline = self._load_baseline()

    def _load_baseline(self):
        if os.path.exists(self.baseline_path):
            with open(self.baseline_path, "r") as f:
                return json.load(f)
        return {}

    def _save_baseline(self):
        os.makedirs(os.path.dirname(self.baseline_path), exist_ok=True)
        with open(self.baseline_path, "w") as f:
            json.dump(self.baseline, f, indent=2)

    def _hash_file(self, path):
        if not os.path.isfile(path):
            return None
        sha256 = hashlib.sha256()
        try:
            with open(path, "rb") as f:
                for chunk in iter(lambda: f.read(4096), b""):
                    sha256.update(chunk)
            return sha256.hexdigest()
        except Exception:
            return None

    def baseline_file(self, path):
        """Record trusted hash of a file."""
        h = self._hash_file(path)
        if h:
            self.baseline[path] = h
            self._save_baseline()
            return {"status": "baseline_set", "path": path, "hash": h}
        return {"status": "error", "path": path}

    def verify_file(self, path):
        """Check if file hash matches baseline."""
        h = self._hash_file(path)
        if not h:
            return {"status": "missing", "path": path}

        baseline_hash = self.baseline.get(path)
        if not baseline_hash:
            return {"status": "untracked", "path": path, "hash": h}

        if h == baseline_hash:
            return {"status": "ok", "path": path}
        else:
            return {
                "status": "tampered",
                "path": path,
                "expected": baseline_hash,
                "found": h
            }
