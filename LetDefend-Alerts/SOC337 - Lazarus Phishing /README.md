# SECURITY INCIDENT REPORT — [SOC337: LAZARUS PHISHING COMPAIGN (APT38)]

| Field | Details |
| :--- | :--- |
| **Incident / Event ID** | SOC337 / EventID 315 |
| **Date & Time (UTC / Local) ** | 2025-03-06 07:15:00 +03:00(Alert); 2025-03-06 22:23:40 (Event Log); March 7, 2025, 00:24:56 - 00:27:37 (Endpoint Telemetry) |
| **Reported By / Analyst** | Eyinade Oluwatomiwa - Soc Analyst |
| **Severity / Priority** | High |
| **Threat Category / Campaign** |  Phishing / Lazarus (APT38) |
| **Affected Assets & Users** | EC2AMAZ-ILGVOIN(172.16.17.214), User: LetsDefend (Ellen@letdefend.io)|
| **Current Status** | Contained  |
| **Final Verdict** | True Positive  |

---

## 1. Executive Summary
On March 6, 2025, alert SOC337 (Event ID 315) triggered for a phishing lure targeting Ellen@letsdefend.io with the subject "Invitation: Coinbase Crypto Trader Hiring Assessment." Investigation confirmed the message bypassed email gateway controls (Allowed), the user visited a malicious hiring lure (blockchainjobhub[.]com), and built-in Windows utilities (curl.exe and powershell.exe) were launched via explorer.exe—consistent with a ClickFix execution workflow—to download nvidiaupdate.zip and extract its contents into C:\Users\LetsDefend\nvidiadrive. Filtering processes by Parent Path (explorer.exe) and reviewing outbound network connections around the extraction window did not show a confirmed secondary child executable or C2 callback in the visible logs.

## 2. Scope & Affected Systems
* **Users / Accounts:** Ellen@letsdefend.io ( local account LetsDefend on EC2AMAZ-ILGVOIN)
* **Endpoints / Hosts:** EC2AMAZ-ILGVOIN (172.16.17.214) — confirmed lure visit, archive download, and archive extraction; no confirmed secondary binary execution observed in available endpoint logs
* **Network & Mail Infrastructure:** Phishing lure (blockchainjobhub[.]com) and payload staging URL (api[.]drivercams[.]cloud/nvidia-al[.]update) identified; outbound connections around the extraction window showed standard cloud/CDN destinations without a confirmed C2 match in visible logs

## 3. MITRE ATT&CK Mapping
* **[T1566 — Phishing]: ** Malicious hiring assessment lure delivered to Ellen@letsdefend.io from trevorgreer9312@gmail.com (152[.]89[.]61[.]96).
* **[T1204.001 — User Execution: Malicious Link]: ** User accessed hxxps[:]//blockchainjobhub[.]com/invite/E3fM8yF7 in browser history.
* **[T1105 - Ingress Tool Transfer]: ** curl.exe (spawned by explorer.exe) downloaded nvidiaupdate.zip with -k from [https://api.drivercams.cloud/nvidia-al.update](https://api.drivercams.cloud/nvidia-al.update)
* **[T1509.001 - Command and Scripting Interpreter: PowerShell]: ** powershell.exe (spawned by explorer.exe) ran Expand-Archive to extract C:\Users\LetsDefend\nvidiaupdate.zip into C:\Users\LetsDefend\nvidiadrive
* **[T1598.002 - Phishing for Information: Spearphishing Attachment]: ** The mail was sent to only one user posing as a legitimate crypto hiring agent
  
## 4. Chronological Timeline & Technical Analysis
* **2025-03-06 07:15:00 +03:00 ** — Alert / Email Gateway: Alert SOC337 generated for an email from trevorgreer9312@gmail.com (152[.]89[.]61[.]96) to Ellen@letsdefend.io ("Invitation: Coinbase Crypto Trader Hiring Assessment") with status Allowed.
  
* **Threat Intelligence Enrichment (`VirusTotal`):** Confirmed `hxxps[:]//api[.]drivercams[.]cloud/nvidia-al[.]update` (`15/98` detections) and domain `api[.]drivercams[.]cloud` (`12/92` detections, resolving to `199[.]188[.]200[.]200`) as malicious staging infrastructure.
  ![VirusTotal Staging URL Detection](screenshots/01-virustotal-staging-url.png)
  ![VirusTotal Domain & DNS Records](screenshots/02-virustotal-domain-dns.png)

* **`2025-03-06 22:23:40` (Event Log) / `Mar 7 2025 00:25:05` (Endpoint `Processes`):** `curl.exe` (`PID 5124`), spawned by `explorer.exe`, downloaded `nvidiaupdate.zip` via `-k -o` from `https://api.drivercams.cloud/nvidia-al.update`, matching a ClickFix (`Win + R`) execution pattern.
  ![Processes Filtered by Parent explorer.exe](screenshots/03-processes-parent-explorer.png)

* **`Mar 7 2025 00:25:27–00:25:42` (Endpoint `Processes`):** `powershell.exe` (`PID 3592`), also spawned by `explorer.exe`, ran `Expand-Archive -Force -Path 'C:\Users\LetsDefend\nvidiaupdate.zip' -DestinationPath 'C:\Users\LetsDefend\nvidiadrive'` to extract the archive.
  ![PowerShell Expand-Archive Execution](screenshots/04-processes-expand-archive.png)

* **`Mar 7 2025 00:24:59–00:27:37` (`Network Action`):** Reviewing outbound connections around the extraction window showed routine cloud/CDN destinations (Google, Microsoft, AWS, Akamai) with no confirmed secondary C2 callback tied to `199[.]188[.]200[.]200`.
  ![Outbound Network Connections](screenshots/05-network-action-outbound-ips.png)
  
## 5. Indicators of Compromise (IOCs)
### Network & Email Indicators
* **Domains / URLs:**
  * hxxps[:]//blockchainjobhub[.]com/invite/E3fM8yF7 (blockchainjobhub[.]com) — VirusTotal 16/93 malicious
  * hxxps[:]//api[.]drivercams[.]cloud/nvidia-al[.]update — VirusTotal 15/98 malicious (spyware/malware)
  * api[.]drivercams[.]cloud / drivercams[.]cloud — VirusTotal 12/92 malicious
    
* **IP Addresses:**
   * 152[.]89[.]61[.]96 — Phishing sender / SMTP source IP
   * 91[.]231[.]86[.]6 — Associated with blockchainjobhub[.]com
   * 199[.]188[.]200[.]200 — Associated with api[.]drivercams[.]cloud
     
* **Email Artifacts:**
  * Sender: trevorgreer9312@gmail.com
  * Recipient: Ellen@letsdefend.io
  * Subject: Invitation: Coinbase Crypto Trader Hiring Assessment
  * Action: Allowed

### Host & File Indicators
* **File Paths & Names:**
  * C:\Users\LetsDefend\nvidiaupdate.zip
  * C:\Users\LetsDefend\nvidiadrive
* **File Hashes (SHA-256):** Not observed
* **Processes & Commands:**
  * curl.exe (PID 5124, parent explorer.exe) downloading nvidiaupdate.zip via -k
  * powershell.exe (PID 3592, parent explorer.exe) executing Expand-Archive to C:\Users\LetsDefend\nvidiadrive

## 6. Containment, Eradication & Recovery Actions
* **Containment:** Isolate EC2AMAZ-ILGVOIN (172.16.17.214) from the network; block blockchainjobhub[.]com, drivercams[.]cloud / api[.]drivercams[.]cloud, trevorgreer9312@gmail.com, and associated IPs across email security, web proxy, and firewall controls; reset credentials and revoke active sessions for Ellen@letsdefend.io.
* **Eradication:** Delete C:\Users\LetsDefend\nvidiaupdate.zip and C:\Users\LetsDefend\nvidiadrive, inspect scheduled tasks/startup/registry persistence, and run a full endpoint scan.
* **Recovery & Hardening:** Sweep mail and proxy logs for other recipients or visitors to the lure/staging infrastructure, perform targeted user awareness coaching on ClickFix (Win + R) lures, and monitor/alert on explorer.exe spawning curl.exe or powershell.exe.   

## 7. Open Questions, Limitations & Lessons Learned
* **Telemetry Differences Across Views:** The Expand-Archive PowerShell command appeared in the endpoint's Terminal History view rather than the Log Management query view checked earlier, highlighting the value of checking both centralized logs and host process/command telemetry.   
Timestamp Discrepancies: Timestamps varied across platform views (2025-03-06 22:23:40 in the event log vs. Mar 7 2025 00:25:05 in the endpoint process list), so correlation relied on host identity, parent process (explorer.exe), and file artifacts (nvidiaupdate.zip → nvidiadrive) while documenting both timestamps transparently. 
Unverified Post-Extraction Activity: While no secondary executable under explorer.exe or confirmed C2 callback appeared in the visible logs, short retention or unlogged child activity inside nvidiadrive cannot be ruled out without deeper disk and EDR forensics.
