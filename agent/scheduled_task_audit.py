import subprocess
import csv
import io
import shlex
from dataclasses import dataclass, field
from typing import List


# ==================================
# Scheduled Task Object
# ==================================
@dataclass
class ScheduledTaskItem:
    name: str
    task_to_run: str
    run_as_user: str
    schedule_type: str
    risk_score: int = 0
    risk_flags: List[str] = field(default_factory=list)


# ==================================
# Scheduled Task Audit (Collector Only)
# ==================================
class ScheduledTaskAudit:

    def __init__(self):
        self.tasks: List[ScheduledTaskItem] = []

    # -----------------------------------
    # Enumerate Scheduled Tasks
    # -----------------------------------
    def enumerate_tasks(self) -> List[ScheduledTaskItem]:

        self.tasks = []

        try:
            result = subprocess.run(
                ["schtasks", "/query", "/fo", "CSV", "/v"],
                capture_output=True,
                text=True,
                timeout=15
            )

            csv_data = io.StringIO(result.stdout)
            reader = csv.DictReader(csv_data)

            for row in reader:

                task_name = row.get("TaskName") or row.get("Task Name") or ""
                task_action = row.get("Task To Run") or row.get("Actions") or ""
                run_as = row.get("Run As User") or ""
                schedule = row.get("Schedule Type") or ""

                task = ScheduledTaskItem(
                    name=task_name,
                    task_to_run=task_action,
                    run_as_user=run_as,
                    schedule_type=schedule
                )

                self.tasks.append(task)

        except Exception as e:
            print(f"[ScheduledTaskAudit Error] {e}")

        return self.tasks

    # -----------------------------------
    # Extract Executable Path (Utility)
    # -----------------------------------
    @staticmethod
    def extract_executable_path(command: str):
        try:
            parts = shlex.split(command, posix=False)
            if parts:
                return parts[0].strip('"')
        except Exception:
            pass
        return None
