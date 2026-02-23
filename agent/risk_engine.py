import os
import shlex
from agent.utils import get_digital_signature_status


class RiskEngine:

    def __init__(self, rules=None):
        self.rules = rules or {}

        self.trusted_directories = [
            d.lower() for d in self.rules.get("trusted_directories", [])
        ]

        self.mitre_map = self.rules.get("mitre_map", {})

    # ==========================================================
    # Shared Helpers
    # ==========================================================

    def _normalize(self, value):
        return (value or "").strip().lower()

    def _extract_executable(self, command):
        try:
            parts = shlex.split(command, posix=False)
            if parts:
                return parts[0].strip('"')
        except Exception:
            pass
        return ""

    def _is_trusted_path(self, exe_path):
        exe_path = self._normalize(exe_path)
        return any(exe_path.startswith(t) for t in self.trusted_directories)

    def _add_mitre(self, mitre_set, technique_key):
        if technique_key in self.mitre_map:
            mitre_set.add(
                f"{technique_key} - {self.mitre_map[technique_key]}"
            )

    def _apply_signature_logic(self, exe_path, score, flags):

        if not exe_path or not os.path.exists(exe_path):
            return score

        signature_status = get_digital_signature_status(exe_path)

        if isinstance(signature_status, int):
            signature_status = {
                0: "Unsigned",
                1: "Microsoft Signed",
                2: "Signed"
            }.get(signature_status, "Unknown")

        if signature_status == "Unsigned":
            score += self.rules.get("unsigned_score", 3)
            flags.append("Unsigned executable")

        elif signature_status == "Microsoft Signed":
            if self._is_trusted_path(exe_path):
                score -= self.rules.get("microsoft_trusted_score_reduce", 2)
                flags.append("Microsoft trusted signature (risk reduced)")

        elif signature_status == "Signed":
            score -= self.rules.get("signed_score_reduce", 1)
            flags.append("Valid digital signature (risk reduced)")

        return score

    # ==========================================================
    # Process Analysis
    # ==========================================================

    def analyze(self, process_obj, parent_process=None, baseline=None):

        score = 0
        flags = []
        mitre_tags = set()

        name = self._normalize(process_obj.name)
        exe_path = self._normalize(process_obj.exe_path)
        cmdline = self._normalize(getattr(process_obj, "command_line", ""))

        suspicious_names = set(self.rules.get("suspicious_process_names", []))
        scripting_engines = set(self.rules.get("scripting_engines", []))
        office_processes = set(self.rules.get("office_processes", []))
        browser_processes = set(self.rules.get("browser_processes", []))
        suspicious_dirs = self.rules.get("suspicious_directories", [])
        blacklist = set(self.rules.get("blacklist_processes", []))

        if baseline:
            baseline_normalized = {self._normalize(x) for x in baseline}
            if name not in baseline_normalized and exe_path not in baseline_normalized:
                if not self._is_trusted_path(exe_path):
                    score += self.rules.get("baseline_score", 2)
                    flags.append("Unauthorized process (not in baseline)")
                    self._add_mitre(mitre_tags, "T1204")

        if name in suspicious_names:
            score += self.rules.get("suspicious_name_score", 3)
            flags.append("Suspicious process name")
            self._add_mitre(mitre_tags, "T1036")

        if name in blacklist:
            score += self.rules.get("blacklist_score", 6)
            flags.append("Process in blacklist")
            self._add_mitre(mitre_tags, "T1105")

        for directory in suspicious_dirs:
            if directory.lower() in exe_path:
                score += self.rules.get("suspicious_dir_score", 3)
                flags.append("Executed from high-risk directory")
                self._add_mitre(mitre_tags, "T1059")
                break

        if parent_process and parent_process.name:
            parent_name = self._normalize(parent_process.name)

            if parent_name in office_processes and name in scripting_engines:
                score += self.rules.get("office_scripting_score", 5)
                flags.append("Office spawned scripting engine")
                self._add_mitre(mitre_tags, "T1059")

            elif parent_name in browser_processes and name in scripting_engines:
                score += self.rules.get("browser_scripting_score", 4)
                flags.append("Browser spawned scripting engine")
                self._add_mitre(mitre_tags, "T1059")

        if name == "powershell.exe":
            for flag in self.rules.get("powershell_flags", []):
                if flag.lower() in cmdline:
                    score += self.rules.get("powershell_flag_score", 4)
                    flags.append(f"Suspicious PowerShell flag: {flag}")
                    self._add_mitre(mitre_tags, "T1059")

        score = self._apply_signature_logic(exe_path, score, flags)
        score = max(score, 0)

        if score >= self.rules.get("high_risk_threshold", 7):
            flags.append("High Risk Process")

        process_obj.risk_score = score
        process_obj.risk_flags = flags
        process_obj.mitre_techniques = list(mitre_tags)

        return process_obj

    # ==========================================================
    # Scheduled Task Analysis
    # ==========================================================

    def analyze_scheduled_task(self, task_obj):

        score = 0
        flags = []
        mitre_tags = set()

        command = self._normalize(task_obj.task_to_run)
        exe_path = self._normalize(self._extract_executable(task_obj.task_to_run))

        suspicious_dirs = self.rules.get("suspicious_directories", [])
        scripting_engines = set(self.rules.get("scripting_engines", []))

        for directory in suspicious_dirs:
            if directory.lower() in command:
                score += self.rules.get("suspicious_dir_score", 3)
                flags.append("Task runs from high-risk directory")
                self._add_mitre(mitre_tags, "T1547")
                break

        for engine in scripting_engines:
            if engine in command:
                score += self.rules.get("scripting_engine_score", 4)
                flags.append("Scheduled task uses scripting engine")
                self._add_mitre(mitre_tags, "T1059")
                break

        if task_obj.run_as_user and "system" in task_obj.run_as_user.lower():
            score += self.rules.get("system_context_score", 3)
            flags.append("Task runs as SYSTEM")
            self._add_mitre(mitre_tags, "T1068")

        score = self._apply_signature_logic(exe_path, score, flags)
        score = max(score, 0)

        if score >= self.rules.get("high_risk_threshold", 7):
            flags.append("High Risk Scheduled Task")

        task_obj.risk_score = score
        task_obj.risk_flags = flags
        task_obj.mitre_techniques = list(mitre_tags)

        return task_obj

    # ==========================================================
    # Service Analysis
    # ==========================================================

    def analyze_service(self, service_obj):

        score = 0
        flags = []
        mitre_tags = set()

        exe_path = self._normalize(getattr(service_obj, "path", ""))
        privileges = getattr(service_obj, "privileges", [])
        blacklist = set(self.rules.get("blacklist_processes", []))

        for rule in self.rules.get("service_path_rules", []):
            if exe_path.startswith(rule.get("path_startswith", "").lower()):
                score += rule.get("score", 3)
                flags.append(rule.get("reason", "Suspicious service path"))
                self._add_mitre(mitre_tags, "T1543")

        for rule in self.rules.get("service_privilege_rules", []):
            if any(p.lower() in [x.lower() for x in privileges]
                   for p in rule.get("privileges", [])):
                score += rule.get("score", 3)
                flags.append(rule.get("reason", "Suspicious privilege"))
                self._add_mitre(mitre_tags, "T1068")

        if service_obj.name.lower() in blacklist:
            score += self.rules.get("blacklist_score", 6)
            flags.append("Service in blacklist")
            self._add_mitre(mitre_tags, "T1543")

        score = max(score, 0)

        if score >= self.rules.get("high_risk_threshold", 7):
            flags.append("High Risk Service")

        service_obj.risk_score = score
        service_obj.risk_flags = flags
        service_obj.mitre_techniques = list(mitre_tags)

        return service_obj