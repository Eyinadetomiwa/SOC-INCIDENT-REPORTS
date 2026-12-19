## 📁 Incident Case Studies & Investigations-SOC Incident Reports

Hands-on Tier-1 security operations investigations, log analysis, and incident documentation.

## Completed Investigations
- [Investigating Windows](./Reports/Investigating%20Windows/README.md) — Analyzed Windows endpoint artifacts, running processes, scheduled tasks, and event logs on TryHackMe to identify unauthorized persistence and malicious activity.
- [Datacom Cyber Security Operations Simulation (Forage)](Datacom-Forage-Simulation/README.md) — Completed a cybersecurity risk assessment for RetailNova Pty Ltd, and a ransomware breach impact report for Orion Health Services covering `.orionlock` encryption, `Mimikatz` credential harvesting, regulatory impact, containment steps, and IOCs.
- [SOC337: Lazarus Phishing Campaign (LetsDefend)](./LetDefend-Alerts/SOC337%20-%20Lazarus%20Phishing%20/README.md) — Investigated a ClickFix phishing lure targeting `Ellen@letsdefend.io`, tracing `explorer.exe` which generated `curl.exe` and `powershell.exe` (`Expand-Archive`) execution, mapping MITRE ATT&CK techniques, and documenting IOCs and containment steps.
- [SOC333: Denis Malware Activity (LetsDefend)](LetDefend-Alerts/SOC333-Denis-Malware/README.md) — Investigated a phishing-to-RAT chain targeting `brendan@letsdefend.io` on `BRENDAN` (`172.16.17.135`), tracing a spoofed lure (`support@appofficedrive.com`), PowerShell stager reconnaissance (`setup.v1.0.0.3.ps1` and `outlook.officebetas.com` DNS lookup), `7z.exe` extraction of `denis.zip`, and `denis.exe` (`APT32` / `trojan.denis/doina`) execution with MITRE ATT&CK mapping, IOCs, and containment notes.
- [Juicy Details: Web Brute-Force Investigation (TryHackMe)](Reports/Brute-Force%20Investigation/README.md) — Analyzed an automated `Hydra` brute-force attack against a web login endpoint across 600 requests, separating failed `401` responses and server errors from a suspicious `200` hit with MITRE ATT&CK mapping and forensic artifacts.
