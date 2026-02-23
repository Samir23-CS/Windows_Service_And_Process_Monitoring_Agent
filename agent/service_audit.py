import win32service
import win32serviceutil
import os
import uuid
import shlex
from dataclasses import dataclass, field
from typing import List
from agent.utils import get_severity, calculate_sha256, get_digital_signature_status
from agent.risk_engine import RiskEngine


# ================================
# Service Object
# ================================
@dataclass
class ServiceObject:
    name: str
    display_name: str
    status: int
    start_type: int
    binary_path: str
    risk_score: int = 0
    risk_flags: List[str] = field(default_factory=list)


# ================================
# Service Audit (Data Collector Only)
# ================================
class ServiceAudit:

    def __init__(self, risk_engine=None):
        self.risk_engine = risk_engine or RiskEngine()

    # =============================
    # Enumerate Windows Services
    # =============================
    def enumerate_services(self) -> List[ServiceObject]:
        services = []

        try:
            sc_manager = win32service.OpenSCManager(
                None, None, win32service.SC_MANAGER_ENUMERATE_SERVICE
            )
            service_list = win32service.EnumServicesStatusEx(
                sc_manager,
                win32service.SERVICE_WIN32,
                win32service.SERVICE_STATE_ALL
            )
        except Exception as e:
            print(f"[ServiceAudit Error] {e}")
            return []

        for svc in service_list:
            try:
                name = getattr(svc, "ServiceName", None) or svc.get("ServiceName", "")
                display_name = getattr(svc, "DisplayName", None) or svc.get("DisplayName", name)

                try:
                    config = win32serviceutil.QueryServiceConfig(name)
                    start_type = config[1]
                    binary_path = config[3] or ""
                except Exception:
                    start_type = None
                    binary_path = ""

                try:
                    status = win32serviceutil.QueryServiceStatus(name)[1]
                except Exception:
                    status = None

                service_obj = ServiceObject(
                    name=name,
                    display_name=display_name,
                    status=status,
                    start_type=start_type,
                    binary_path=binary_path
                )

                services.append(service_obj)

            except Exception:
                continue

        try:
            win32service.CloseServiceHandle(sc_manager)
        except Exception:
            pass

        return services

    # =============================
    # Extract Executable Path
    # =============================
    def _extract_executable(self, command: str) -> str:
        try:
            parts = shlex.split(command, posix=False)
            if parts:
                return parts[0].strip('"')
        except Exception:
            pass
        return None

    # =============================
    # Generate Findings (Uses RiskEngine)
    # =============================
    def generate_findings(self) -> List[dict]:

        services = self.enumerate_services()
        findings = []

        for svc in services:

            # 🔥 Risk scoring is fully delegated to RiskEngine
            analyzed = self.risk_engine.analyze_service(svc)

            if analyzed.risk_score == 0:
                continue

            executable = self._extract_executable(analyzed.binary_path)
            sha256_hash = calculate_sha256(executable) if executable and os.path.exists(executable) else None
            signature_status = (
                get_digital_signature_status(executable)
                if executable and os.path.exists(executable)
                else "Unknown"
            )

            findings.append({
                "alert_id": str(uuid.uuid4()),
                "module": "service_audit",
                "type": "service",
                "service_name": analyzed.name,
                "display_name": analyzed.display_name,
                "binary_path": analyzed.binary_path,
                "sha256": sha256_hash,
                "digital_signature": signature_status,
                "status": "Running" if analyzed.status == 4 else "Stopped",
                "startup_type": {
                    2: "Automatic",
                    3: "Manual",
                    4: "Disabled"
                }.get(analyzed.start_type, "Unknown"),
                "severity": get_severity(analyzed.risk_score),
                "score": analyzed.risk_score,
                "reasons": analyzed.risk_flags
            })

        return findings


# ================================
# Standalone Test
# ================================
if __name__ == "__main__":
    audit = ServiceAudit()
    results = audit.generate_findings()

    for r in results:
        print(f"[ALERT] {r['service_name']} | Score: {r['score']} | Reasons: {r['reasons']}")
