import os
import shlex
import winreg
from dataclasses import dataclass, field
from typing import List
from agent.risk_engine import RiskEngine


# ================================
# Startup Item Object
# ================================
@dataclass
class StartupItem:
    location: str
    name: str
    path: str
    user: str
    risk_score: int = 0
    risk_flags: List[str] = field(default_factory=list)


# ================================
# Startup Audit (Collector Only)
# ================================
class StartupAudit:

    def __init__(self, risk_engine=None):
        self.startup_items: List[StartupItem] = []
        self.risk_engine = risk_engine or RiskEngine()

    # ------------------------------
    # Registry Run Keys
    # ------------------------------
    def _enumerate_registry_run(self, hive, hive_name):

        run_key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"

        try:
            with winreg.OpenKey(hive, run_key_path) as key:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(key, i)

                        item = StartupItem(
                            location=f"{hive_name}\\{run_key_path}",
                            name=name,
                            path=value,
                            user=hive_name
                        )

                        self.startup_items.append(item)
                        i += 1

                    except OSError:
                        break

        except FileNotFoundError:
            pass

    # ------------------------------
    # Startup Folder Enumeration
    # ------------------------------
    def _enumerate_startup_folder(self, folder_path, label):

        if not os.path.exists(folder_path):
            return

        for entry in os.listdir(folder_path):
            full_path = os.path.join(folder_path, entry)

            item = StartupItem(
                location=label,
                name=entry,
                path=full_path,
                user=label
            )

            self.startup_items.append(item)

    # ------------------------------
    # Extract Executable Path
    # ------------------------------
    def _extract_executable(self, command: str):
        try:
            parts = shlex.split(command, posix=False)
            if parts:
                return parts[0].strip('"')
        except Exception:
            pass
        return None

    # ------------------------------
    # Public Method
    # ------------------------------
    def enumerate_startup_items(self):

        self.startup_items = []

        self._enumerate_registry_run(winreg.HKEY_CURRENT_USER, "HKCU")
        self._enumerate_registry_run(winreg.HKEY_LOCAL_MACHINE, "HKLM")

        user_startup = os.path.expandvars(
            r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"
        )

        system_startup = r"C:\ProgramData\Microsoft\Windows\Start Menu\Programs\Startup"

        self._enumerate_startup_folder(user_startup, "User Startup Folder")
        self._enumerate_startup_folder(system_startup, "System Startup Folder")

        return self.startup_items
