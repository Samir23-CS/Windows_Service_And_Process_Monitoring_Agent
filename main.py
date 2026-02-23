from agent.process_monitor import ProcessMonitor
from agent.risk_engine import RiskEngine
from agent.startup_audit import StartupAudit
from agent.scheduled_task_audit import ScheduledTaskAudit
from agent.service_audit import ServiceAudit
from agent.utils import get_severity, calculate_sha256, get_digital_signature_status
from agent.whitelist_manager import WhitelistManager
from agent.process_baseline import update_baseline

import sys
import uuid
import json
import socket
from datetime import datetime, UTC
import time
import os


# --------------------------
# Logging utility
# --------------------------
def log(msg: str):
    print(f"[{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}] {msg}")


# --------------------------
# Process Monitoring
# --------------------------
def process_monitoring(monitor, risk_engine, new_execs, baseline, already_alerted):
    processes = monitor.enumerate_processes()
    findings = []

    log(f"Total processes found: {len(processes)}")

    for proc in processes:
        try:
            # Ignore kernel/system pseudo processes
            if proc.pid in (0, 4):
                continue
            if not proc.name:
                continue
            if not proc.exe_path:
                continue

            parent = monitor.get_parent_for_analysis(proc)
            analyzed = risk_engine.analyze(proc, parent_process=parent, baseline=baseline)

            exe_path = analyzed.exe_path.lower()
            process_key = (analyzed.pid, exe_path)

            # Apply "new executable" logic (without double baseline scoring)
            if (
                exe_path
                and exe_path in new_execs
                and "Unauthorized process (not in baseline)" not in analyzed.risk_flags
            ):
                analyzed.risk_score += 5
                analyzed.risk_flags.append("New executable not in baseline")

            # Deduplicated alerting logic
            if analyzed.risk_score > 0 and process_key not in already_alerted:

                already_alerted[process_key] = time.time()

                severity = get_severity(analyzed.risk_score)

                finding = {
                    "alert_id": str(uuid.uuid4()),
                    "module": "process_monitor",
                    "type": "process",
                    "process_name": analyzed.name,
                    "pid": analyzed.pid,
                    "parent": parent.name if parent else None,
                    "file_path": analyzed.exe_path,
                    "sha256": calculate_sha256(analyzed.exe_path),
                    "digital_signature": get_digital_signature_status(analyzed.exe_path),
                    "severity": severity,
                    "score": analyzed.risk_score,
                    "reasons": analyzed.risk_flags
                }

                findings.append(finding)

                log(
                    f"[{severity}] {analyzed.name} (PID {analyzed.pid}) "
                    f"Score: {analyzed.risk_score} | Flags: {analyzed.risk_flags}"
                )

        except Exception as e:
            log(f"[Process Monitoring Error] {e}")
            continue

    return processes, findings


# --------------------------
# Scheduled Task Audit
# --------------------------
def scheduled_task_audit():
    audit = ScheduledTaskAudit()
    tasks = audit.enumerate_tasks()

    findings = []
    for task in tasks:
        if task.risk_score > 0:
            findings.append({
                "alert_id": str(uuid.uuid4()),
                "module": "scheduled_task_audit",
                "type": "persistence",
                "name": task.name,
                "command": task.task_to_run,
                "run_as": task.run_as_user,
                "severity": get_severity(task.risk_score),
                "score": task.risk_score,
                "reasons": task.risk_flags
            })

    log(f"Scheduled Task Audit completed. Findings: {len(findings)}")
    return findings


# --------------------------
# Startup Audit
# --------------------------
def startup_audit():
    audit = StartupAudit()
    items = audit.enumerate_startup_items()
    findings = []

    for item in items:
        if item.risk_score > 0:
            findings.append({
                "alert_id": str(uuid.uuid4()),
                "module": "startup_audit",
                "type": "persistence",
                "name": item.name,
                "command": item.path,
                "severity": get_severity(item.risk_score),
                "score": item.risk_score,
                "reasons": item.risk_flags
            })

    log(f"Startup Audit completed. Findings: {len(findings)}")
    return findings


# --------------------------
# Service Audit
# --------------------------
def service_audit():
    audit = ServiceAudit()
    services = audit.generate_findings()

    findings = []
    for svc in services:
        if svc.risk_score > 0:
            findings.append({
                "alert_id": str(uuid.uuid4()),
                "module": "service_audit",
                "type": "service",
                "name": svc.name,
                "path": svc.path,
                "severity": get_severity(svc.risk_score),
                "score": svc.risk_score,
                "reasons": svc.risk_flags
            })

    log(f"Service Audit completed. Findings: {len(findings)}")
    return findings


# --------------------------
# Generate Final Report
# --------------------------
def generate_report(process_findings, task_findings, startup_findings, service_findings):

    all_alerts = (
        process_findings +
        task_findings +
        startup_findings +
        service_findings
    )

    timestamp = datetime.now(UTC).strftime("%Y%m%d_%H%M%S")

    report = {
        "agent_version": "1.2",
        "host": socket.gethostname(),
        "timestamp": datetime.now(UTC).isoformat(),
        "modules": {
            "process_monitor": process_findings,
            "scheduled_task_audit": task_findings,
            "startup_audit": startup_findings,
            "service_audit": service_findings
        },
        "summary": {
            "total_alerts": len(all_alerts),
            "critical": sum(1 for a in all_alerts if a["severity"] == "Critical"),
            "high": sum(1 for a in all_alerts if a["severity"] == "High"),
            "medium": sum(1 for a in all_alerts if a["severity"] == "Medium"),
            "low": sum(1 for a in all_alerts if a["severity"] == "Low"),
        }
    }

    filename = f"agent_report_{timestamp}.json"
    with open(filename, "w") as f:
        json.dump(report, f, indent=4)

    log(f"Report generated: {filename}")
    return report


# --------------------------
# Main Loop
# --------------------------
if __name__ == "__main__":

    monitor = ProcessMonitor(debug=False, simulate_parent=False)
    whitelist_manager = WhitelistManager()

    with open("config/rules.json", "r") as f:
        rules = json.load(f)

    risk_engine = RiskEngine(rules=rules)

    processes = monitor.enumerate_processes()

    if "--baseline" in sys.argv:
        whitelist_manager.create_baseline(processes)
        log("Baseline created. Exiting.")
        sys.exit(0)

    current_execs = {p.exe_path.lower() for p in processes if p.exe_path}
    baseline, new_execs = update_baseline(current_execs)

    # Dedup tracking dictionary
    already_alerted = {}

    log("=== Starting Real-Time Monitoring Agent ===")

    try:
        while True:

            processes, process_findings = process_monitoring(
                monitor, risk_engine, new_execs, baseline, already_alerted
            )

            # Cleanup dead processes from dedup memory
            current_pids = {p.pid for p in processes}
            already_alerted = {
                k: v for k, v in already_alerted.items()
                if k[0] in current_pids
            }

            task_findings = scheduled_task_audit()
            startup_findings = startup_audit()
            service_findings = service_audit()

            report = generate_report(
                process_findings,
                task_findings,
                startup_findings,
                service_findings
            )

            log("=== Report Summary ===")
            log(f"Total Alerts: {report['summary']['total_alerts']}")
            log(f"Critical: {report['summary']['critical']}")
            log(f"High: {report['summary']['high']}")
            log(f"Medium: {report['summary']['medium']}")
            log(f"Low: {report['summary']['low']}")

            time.sleep(5)

    except KeyboardInterrupt:
        log("Real-Time Monitoring Stopped by User")