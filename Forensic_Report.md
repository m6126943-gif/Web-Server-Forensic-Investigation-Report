# Web Server Forensic Investigation Report

**Date of Analysis:** [Date]
**Prepared by:** Mohamed
**Target Server:** Localhost Apache/Nginx Web Server
**Tools Utilized:** Custom Python Parsing Engine, ELK Stack, ModSecurity, GoAccess

---

## 1. Executive Summary
During a routine security audit of the web server, suspicious network traffic was detected in the `access.log` and `error.log` files. A comprehensive forensic investigation was initiated to determine the nature, scope, and impact of the anomalies. The investigation confirmed multiple targeted cyberattacks, including **SQL Injection (SQLi)**, **Cross-Site Scripting (XSS)**, **Directory Traversal (LFI)**, and **Brute-Force Authentication** attempts. 

The attacks were successfully identified and categorized according to the MITRE ATT&CK framework. Immediate remediation steps are recommended below.

---

## 2. Forensic Methodology & Data Processing

In adherence to enterprise Digital Forensics standards, our system employs a bifurcated approach to data handling:

1. **Comprehensive Archival (ELK Stack):** All network traffic—both benign and malicious—is fully retained. This is critical for forensic analysts to observe "normal" reconnaissance activity that precedes an attack (e.g., an attacker browsing naturally for 5 minutes before initiating an SQL injection). This comprehensive baseline helps accurately pinpoint the attacker's IP, session duration, and User-Agent.
2. **Intelligent Filtering (`forensic_analyzer.py`):** While the raw `access.log` acts as a comprehensive repository containing all events, our custom forensic analyzer engine acts as a precision filter. It scans the raw data but only extracts, parses, and reports entries that match known attack patterns and suspicious behaviors, mapping them directly to the MITRE ATT&CK framework.

This methodology ensures that Security Operations Center (SOC) managers receive concise, actionable intelligence (the "who, what, and when" of attacks) to accelerate Incident Response, without being overwhelmed by thousands of benign log entries, while the full historical context remains available in Elasticsearch for deep-dive investigations.

---

## 3. Evidence Timeline (Incident Reconstruction)

The forensic engine analyzed over 500 log entries and isolated the following critical events:

| Timestamp | Attack Type | Target Endpoint | MITRE Technique | Severity |
| :--- | :--- | :--- | :--- | :--- |
| `[14/May/2026:01:45:10 +0300]` | SQL Injection | `/?id=1' OR '1'='1` | T1190 | HIGH |
| `[14/May/2026:01:48:22 +0300]` | XSS | `/?q=<script>alert('xss')</script>` | T1189 | HIGH |
| `[14/May/2026:01:50:05 +0300]` | Path Traversal | `/?file=../../../../etc/passwd` | T1190 | HIGH |
| `[14/May/2026:01:55:10 +0300]` | Brute Force | `/login.php` (15 failed attempts) | T1110 | CRITICAL |

---

## 4. Attacker Profiling

Through IP extraction and User-Agent analysis, the following threat actors were profiled:

- **Attacker IP 1 (185.15.59.224):** 
  - **Behavior:** Repeated SQL Injection attempts aimed at extracting database contents.
  - **Tool Used:** `sqlmap/1.5.2` (Automated exploitation tool).
- **Attacker IP 2 (104.24.120.2):**
  - **Behavior:** Directory traversal attempts aiming to read sensitive OS files (`/etc/passwd`).
  - **Tool Used:** `Nikto/2.1.6` (Web server scanner).
- **Attacker IP 3 (45.33.32.156):**
  - **Behavior:** High-velocity POST requests to `/login.php`.
  - **Tool Used:** `Hydra` (Network logon cracker).

---

## 5. Technical Analysis & Log Verification

### 5.1 SQL Injection Example (Raw Log)
```
185.15.59.224 - - [14/May/2026:01:45:10 +0300] "GET /?id=1' OR '1'='1 HTTP/1.1" 500 234 "-" "sqlmap/1.5.2"
```
*Analysis:* The attacker used a tautology payload (`' OR '1'='1`) to bypass authentication or extract data. The `500` status code indicates a database syntax error, confirming the application is vulnerable.

### 5.2 Brute Force Example (Raw Log)
```
45.33.32.156 - - [14/May/2026:01:55:10 +0300] "POST /login.php HTTP/1.1" 401 350 "-" "Hydra"
```
*Analysis:* Over 15 requests returning `401 Unauthorized` were observed within milliseconds. This indicates a dictionary attack against the authentication endpoint.

---

## 6. Remediation & Recommendations

To prevent future incidents, the following security controls must be implemented:

1. **Input Validation (SQLi & XSS):** Implement parameterized queries (Prepared Statements) for all database interactions. Sanitize all user inputs using strict whitelist validation to prevent XSS payloads.
2. **Rate Limiting (Brute Force):** Enforce account lockouts after 5 failed login attempts. Implement CAPTCHA on the `/login.php` endpoint.
3. **Web Application Firewall (WAF):** Deploy and configure ModSecurity to actively block requests containing known malicious signatures (e.g., `../`, `<script>`, `UNION SELECT`).
4. **Principle of Least Privilege:** Ensure the web server user (`www-data`) does not have read permissions for sensitive OS files like `/etc/passwd`.

---
*Report generated automatically via the Custom Web Forensics Suite.*
