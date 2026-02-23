import json
import os
from datetime import datetime


class WhitelistManager:

    def __init__(self, whitelist_file="whitelist.json"):
        self.whitelist_file = whitelist_file
        self.whitelist = self._load_whitelist()
        self._baseline_set = self._build_lookup_set()

    # ------------------------------
    # Load existing whitelist
    # ------------------------------
    def _load_whitelist(self):

        if not os.path.exists(self.whitelist_file):
            return {"processes": [], "created_at": None}

        try:
            with open(self.whitelist_file, "r") as f:
                data = json.load(f)

                # Ensure required structure exists
                if "processes" not in data:
                    data["processes"] = []

                if "created_at" not in data:
                    data["created_at"] = None

                return data

        except (json.JSONDecodeError, IOError):
            # If corrupted, reset safely
            return {"processes": [], "created_at": None}

    # ------------------------------
    # Save whitelist
    # ------------------------------
    def _save_whitelist(self):
        try:
            with open(self.whitelist_file, "w") as f:
                json.dump(self.whitelist, f, indent=4)
        except IOError:
            pass

    # ------------------------------
    # Build fast lookup set
    # ------------------------------
    def _build_lookup_set(self):

        baseline_set = set()

        for entry in self.whitelist.get("processes", []):
            name = entry.get("name", "").lower()
            path = entry.get("path", "").lower()

            if not name or not path:
                continue

            key = f"{name}|{path}"
            baseline_set.add(key)

        return baseline_set

    # ------------------------------
    # Baseline Creation
    # ------------------------------
    def create_baseline(self, process_list):

        baseline = []
        baseline_set = set()

        for proc in process_list:

            if not proc.exe_path:
                continue

            name = proc.name.lower()
            path = proc.exe_path.lower()

            key = f"{name}|{path}"

            if key not in baseline_set:
                baseline.append({
                    "name": name,
                    "path": path
                })
                baseline_set.add(key)

        self.whitelist["processes"] = baseline
        self.whitelist["created_at"] = datetime.utcnow().isoformat()

        self._save_whitelist()

        # Refresh in-memory lookup
        self._baseline_set = baseline_set

        print(f"[+] Baseline created with {len(baseline)} unique processes.")

    # ------------------------------
    # Unauthorized Detection
    # ------------------------------
    def check_process(self, process_obj):

        if not process_obj.exe_path:
            return False  # Ignore processes without path

        name = process_obj.name.lower()
        path = process_obj.exe_path.lower()

        key = f"{name}|{path}"

        if key in self._baseline_set:
            return False  # Authorized

        return True  # Unauthorized
