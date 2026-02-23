import json
import os

BASELINE_FILE = "process_baseline.json"


def load_baseline():
    if not os.path.exists(BASELINE_FILE):
        return set()
    with open(BASELINE_FILE, "r") as f:
        data = json.load(f)
    return set(data)


def save_baseline(process_set):
    with open(BASELINE_FILE, "w") as f:
        json.dump(list(process_set), f, indent=4)


def update_baseline(current_processes):
    baseline = load_baseline()

    if not baseline:
        # First run
        save_baseline(current_processes)
        return baseline, []

    new_processes = current_processes - baseline
    return baseline, list(new_processes)
