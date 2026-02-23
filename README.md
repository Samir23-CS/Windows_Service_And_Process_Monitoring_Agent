Windows Service & Process Monitoring Agent

Secure, Detect, Alert – Your Windows System Guardian!

This Python-based monitoring agent is designed to safeguard Windows endpoints by detecting suspicious and unauthorized processes and services in real time. It’s an ideal tool for SOC teams, IR analysts, and security enthusiasts who want hands-on experience with practical threat detection.

Key Features

Parent–Child Process Monitoring: Detect anomalous chains like winword.exe → powershell.exe.

Startup Service Auditing: Identify unknown, newly added, or misconfigured services.

Unauthorized Process Detection: Flag unknown, unsigned, or high-risk processes.

Behavior & Rule-Based Alerts: Combines whitelist/blacklist rules with behavioral monitoring.

Detailed Reporting: Timestamped logs, summary reports, and structured detection output.

Workflow

Enumerate active processes & services.

Build process tree and analyze parent–child relationships.

Audit startup services for anomalies.

Detect unauthorized or suspicious processes.

Generate alerts and logs.

Export comprehensive detection report.

Tools & Technologies

Programming Languages: Python, PowerShell (optional)

Modules: psutil, wmi, win32service, win32process

Documentation: Word/Google Docs, Draw.io

Practical Learning Outcomes

Understand Windows process & service architecture

Detect malware persistence & privilege escalation techniques

Implement real-time monitoring & defensive security engineering

Example Outputs

Suspicious child process: winword.exe → powershell.exe

New unknown service: UnknownServiceXYZ

Unauthorized process in temp folder
