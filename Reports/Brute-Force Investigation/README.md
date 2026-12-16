# Incident Detection Report: Web Login Brute-Force Investigation (Juicy Details)

- **Incident ID:** INC-2021-0411-BF
- **Date of Incident:** 11 April 2021
- **Severity:** High
- **Status:** Contained / Escalated for Credential & Access Review
- **Lead Investigator:** Eyinade Oluwatomiwa
- **Environment / SIEM:** TryHackMe (*Juicy Details*) - Splunk (`access.log`, `vsftpd.log`, `auth.log`)
- **Primary MITRE ATT&CK Mapping:** T1110.001 (Brute Force: Password Guessing), T1190 (Exploit Public-Facing Application), T1078 (Valid Accounts)

> **Timezone Note:** All incident timeline timestamps in this report are standardized to **UTC** as recorded inside raw server log entries (e.g., `11/Apr/2021:09:16:31 +0000`). Splunk UI table columns in the attached screenshots reflect a local display offset (`05:16:31`).

---

## 1. Executive Summary
Splunk log analysis identified an automated brute-force attack targeting the web login endpoint (`/rest/user/login`) from source IP `192.168.10.5` (`::ffff:192.168.10.5`). On **11 April 2021 between 09:16:27 and 09:16:32 UTC**, the attacker used **Hydra** to send 1,440 login requests, generating `715` failed authentication attempts (`HTTP 401`), `720` server errors (`HTTP 500`), and `5` successful responses (`HTTP 200`) at `09:16:31 UTC`.

Correlating additional logs confirmed that the compromise progressed beyond the initial login:
* **09:29:15 UTC (`access.log`):** SQL injection exploitation and data extraction attempts against `/rest/products/search` using `sqlmap`.
* **09:35:45–09:36:08 UTC (`vsftpd.log`):** Anonymous FTP access and download of backup files (`/www-data.bak` and `/coupons_2013.md.bak`).
* **09:41:19 UTC (`auth.log`):** Successful SSH login as `www-data` from `192.168.10.5`.

---

## 2. Log Scope & Endpoint Triage

An initial inventory across `access.log`, `vsftpd.log`, and `auth.log` established total log coverage across hosts `WEB`, `kali`, and `thunt`. Endpoint aggregation on `host="kali"` (`access.log`) showed `/rest/user/login` as the most heavily hit URI (`1,500` requests), ahead of `/rest/products/search` (`455` requests) and `/rest/user/whoami` (`340` requests).

* **Image:** `img/Screenshot 2026-12-16 223004.png` - Log source and sourcetype distribution (`stats count by host source sourcetype`).
* **Image:** `img/Screenshot 2026-12-16 215248.png` - Top targeted URIs on `host="kali"` showing `/rest/user/login` (`1,500` hits).

---

## 3. Brute-Force Detection & HTTP Response Analysis

Filtering `access.log` on `host="kali"`, `/rest/user/login`, and `"Hydra"` returned **1,440 events** during the `09:16:27–09:16:32 UTC` burst: **715** HTTP `401` rejections, **720** HTTP `500` errors, and **5** HTTP `200` responses at `09:16:31 UTC`.

Breaking down all **1,500** `/rest/user/login` requests on `host="kali"` by HTTP method and status code separates true credential brute-force attempts from general endpoint probing:

| HTTP Method | HTTP Status | Event Count | Analytical Interpretation |
| :--- | :--- | :--- | :--- |
| `POST` | `401` | 715 | Rejected authentication attempts (invalid credentials). |
| `GET` | `500` | 720 | Server errors on `GET` requests to `/rest/user/login`; excluded from failed `POST` credential login count. |
| `POST` | `500` | 50 | Server-side application errors on `POST` requests outside the `1,440`-event Hydra burst slice. |
| `POST` | `200` | 15 | Includes `5` Hydra `200` responses at `09:16:31 UTC` plus `10` Firefox (`192.168.10.4` referer) `200` events at `09:15:03` and `09:20:43 UTC`. |

![Breakdown of /rest/user/login requests by HTTP method and status code](img/03-method-status.png)
![1-minute timechart showing the concentrated spike during the 09:16 UTC minute window](img/04-timechart-spike.png)---

## 4. Successful Login & Post-Exploitation Timeline

Filtering Hydra `POST` requests to `/rest/user/login` confirmed a transition from repeated HTTP `401` failures to HTTP `200` responses under `Mozilla/5.0 (Hydra)` at `09:16:31 UTC` from `::ffff:192.168.10.5`. Correlating cross-log events from `192.168.10.5` established the broader attack progression:

| Time (UTC) | Log Source | Event / Activity | Forensic Evidence |
| :--- | :--- | :--- | :--- |
| `2021-04-11 09:16:27` | `access.log` | Initial login burst traffic | Earliest timestamp in the Hydra `/rest/user/login` `500` aggregation window (`09:16:27`–`09:16:31`). |
| `2021-04-11 09:16:28` | `access.log` | Failed brute-force logins (`401`) | `715` HTTP `401` responses recorded across `09:16:28`–`09:16:32` with `Mozilla/5.0 (Hydra)`. |
| `2021-04-11 09:16:31` | `access.log` | Potential successful login (`200`) | `5` `POST /rest/user/login` events returned HTTP `200` with `Mozilla/5.0 (Hydra)` from `::ffff:192.168.10.5`. |
| `2021-04-11 09:29:15` | `access.log` | Automated SQL injection probing | `GET /rest/products/search` requests containing `EXTRACTVALUE` / `SELECT` payloads with `sqlmap/1.5.2#stable` User-Agent from `::ffff:192.168.10.5`. |
| `2021-04-11 09:35:32–09:36:08` | `vsftpd.log` | FTP access & file downloads | Client `::ffff:192.168.10.5` connected and downloaded `/www-data.bak` (`09:35:45`) and `/coupons_2013.md.bak` (`09:36:08`). |
| `2021-04-11 09:41:19` | `auth.log` | SSH session authenticated | `sshd` on host `thunt` logged `Accepted password for www-data from 192.168.10.5 port 40112 ssh2`. |

* **Image:** `img/Screenshot 2026-12-16 222241.png` — Hydra `POST /rest/user/login` events showing HTTP `401` failures and HTTP `200` responses at `09:16:31 UTC`.
* **Image:** `img/Screenshot 2026-12-15 203102.png` — `sqlmap/1.5.2#stable` requests targeting `/rest/products/search` from `::ffff:192.168.10.5`.
* **Image:** `img/Screenshot 2026-12-16 112830.png` — `auth.log` entry showing `Accepted password for www-data from 192.168.10.5`.

---

## 5. Indicators of Compromise (IOCs)

| IOC Type | Value | Context |
| :--- | :--- | :--- |
| IPv4 / IPv6-Mapped | `192.168.10.5` / `::ffff:192.168.10.5` | Source of login brute-force, `sqlmap` requests, FTP downloads, and SSH login |
| HTTP User-Agent | `Mozilla/5.0 (Hydra)` | Automated credential brute-forcing against `/rest/user/login` |
| HTTP User-Agent | `sqlmap/1.5.2#stable (http://sqlmap.org)` | Automated SQL injection testing against `/rest/products/search`|
| Target Endpoint | `/rest/user/login` | Brute-forced authentication endpoint (`POST`) |
| Exfiltrated / Accessed Files | `/www-data.bak`, `/coupons_2013.md.bak` | Downloaded via FTP by `::ffff:192.168.10.5` |
| Account | `www-data` | Authenticated over SSH from `192.168.10.5` at `09:41:19 UTC` |

---

## 6. Remediation & Detection Recommendations

1. **Block & Contain Source Host:** Isolate or block `192.168.10.5` at firewall/network boundaries and audit all active sessions tied to `www-data`.
2. **Rotate Credentials & Remove Backup Artifacts:** Rotate passwords/keys for `www-data` and application accounts, and remove exposed backup files (`/www-data.bak`, `/coupons_2013.md.bak`) from accessible web/FTP directories.
3. **Harden Authentication & Input Handling:** Enforce rate limiting, account lockouts/progressive delays, and MFA on `/rest/user/login`, and patch SQL injection vulnerabilities in `/rest/products/search`.
4. **Deploy SIEM Correlation Rules:** Alert on spikes in HTTP `401` login responses, offensive User-Agents (`Hydra`, `sqlmap`), and correlated web-to-FTP/SSH activity from a single source IP.
