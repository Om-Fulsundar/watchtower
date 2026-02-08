import time
import os
import getpass
import psutil
from watchdog.observers import Observer
from watchdog.events import FileSystemEventHandler

class MonitorHandler(FileSystemEventHandler):
    def __init__(self, callback):
        self.callback = callback
        self.allowed_events = ["created", "deleted", "modified", "moved"]
        self.noisy_paths = [".cache", ".gvfs", ".local/share/gvfs-metadata", ".config", ".thumbnails", ".Trash"]
        self.ignored_exts = [".swp", ".lock", ".tmp", ".log"]

    def on_any_event(self, event):
        # Filter event types
        if event.event_type not in self.allowed_events:
            return

        # Filter noisy paths
        if any(noise in event.src_path for noise in self.noisy_paths):
            return

        # Filter ignored extensions
        if any(event.src_path.endswith(ext) for ext in self.ignored_exts):
            return

        event_data = {
            "timestamp": time.strftime("%Y-%m-%d %H:%M:%S"),
            "event_type": event.event_type,
            "src_path": event.src_path,
            "dst_path": getattr(event, "dest_path", None),
            "is_directory": event.is_directory,
            "user": getpass.getuser(),
            "process": self._get_process_name()
        }

        self.callback(event_data)

    def _get_process_name(self):
        try:
            proc = psutil.Process(os.getpid())
            return proc.name()
        except Exception:
            return "unknown"

class Monitor:
    def __init__(self, paths=None):
        if paths:
            self.paths = paths
        else:
            if os.name == "nt":  # Windows
                import string
                from ctypes import windll
                drives = []
                bitmask = windll.kernel32.GetLogicalDrives()
                for letter in string.ascii_uppercase:
                    if bitmask & 1:
                        drives.append(f"{letter}:/")
                    bitmask >>= 1
                self.paths = drives
            else:  # Linux/macOS
                self.paths = ["/home", "/etc", "/var/log"]

        self.observer = Observer()

    def watch(self, callback):
        for path in self.paths:
            try:
                event_handler = MonitorHandler(callback)
                self.observer.schedule(event_handler, path, recursive=True)
                print(f"[+] Monitoring: {path}")
            except Exception as e:
                print(f"[!] Skipped {path}: {e}")

        self.observer.start()
        try:
            while True:
                time.sleep(1)
        except KeyboardInterrupt:
            self.observer.stop()
        self.observer.join()
