# Internship Assignment Submission — API Security & IDOR/BOLA Assessment

**Project Title:** Black-Box API Reconnaissance and IDOR/BOLA Vulnerability Assessment Platform  
**Author / Researcher:** Rutuja  
**Assessment Date:** 2026-12-18  
**Reference Standard:** OWASP API Security Top 10 (2023) — **API1:2023 Broken Object Level Authorization** (CWE-639)

---

## 1. Executive Overview

This submission provides a working Python/Flask API security assessment platform together with a controlled local synthetic lab (`http://127.0.0.1:5001`), live assessment telemetry, sanitized evidence snapshots, automated test verification, a **Responsible Vulnerability Disclosure Report** (Markdown & PDF), a **16-Section Security Assessment Report** (Markdown & PDF), and an importable **Postman Collection JSON**.

---

## 2. Deliverable Checklist (Included in `submission/`)

| Deliverable | File | Description |
|---|---|---|
| **Responsible Vulnerability Disclosure Report (Markdown)** | [Responsible_Vulnerability_Disclosure_Report.md](./Responsible_Vulnerability_Disclosure_Report.md) | 15-section advisory covering title, type (`IDOR/BOLA`), preconditions, scope, reproduction steps, sanitized cURLs, expected vs. actual responses, PoC, CVSS 3.1 score & justification, remediation, and responsible disclosure statement. |
| **Responsible Vulnerability Disclosure Report (PDF)** | [Responsible_Vulnerability_Disclosure_Report.pdf](./Responsible_Vulnerability_Disclosure_Report.pdf) | Formatted ReportLab PDF export of the Responsible Vulnerability Disclosure Report. |
| **Full Assessment Report (Markdown & PDF)** | [API_Assessment_Report_16_Sections.md](./API_Assessment_Report_16_Sections.md) / [API_Assessment_Report_16_Sections.pdf](./API_Assessment_Report_16_Sections.pdf) | Complete 16-section security assessment report covering target scope, endpoint inventory, testing summary, findings, evidence with cURL commands, CVSS 3.1 assessment, and remediation. |
| **Postman Collection (v2.1 JSON)** | [idor_bola_postman_collection.json](./idor_bola_postman_collection.json) | Ready-to-import Postman suite with 6 synthetic test requests (Unauthenticated, Account A, Account B, Own-Object, Cross-Account BOLA, and Secure Endpoint Retest). |
| **Live Dashboard Screenshot** | [dashboard_screenshot.jpg](./dashboard_screenshot.jpg) | Screenshot of the running **API Security Assessment Center** showing live SQLite metrics (2 endpoints, 12 requests, 3 completed test runs, 4 confirmed findings). |

---

## 3. Summary of Verified Assessment Results

Testing was performed safely against the local synthetic lab (`http://127.0.0.1:5001`) using two synthetic identities (**Account A**: `userId=101` and **Account B**: `userId=102`) across **3 test runs** and **12 HTTP requests**:

1. **Secure Endpoint Verification (`GET /api/secure/profile?userId=102`)**
   - **Run #1 (Manual Request):** Account A (`101`) requesting `userId=102` returned **HTTP `403 Forbidden`** (`Access denied`). Ownership enforcement worked as intended.
2. **Vulnerable Endpoint Parameter & Auth Comparison (`GET /api/vulnerable/profile?userId=...`)**
   - **Unauthenticated Check (Runs #2 & #3):** Requesting `userId=101` or `userId=102` without cookies or `Authorization` header returned **HTTP `401 Unauthorized`** (`Authentication required`), confirming authentication is enforced at the gateway, while object-level authorization is missing after login.
   - **Cross-Account BOLA / IDOR Confirmed (Runs #2 & #3):**
     - **Account A (`101`)** requesting `userId=102` returned **HTTP `200 OK`** (`143 bytes`) with Account B's synthetic PII (`ownerId: 102`, `email`, `phone`, `accountBalance`).
     - **Account B (`102`)** requesting `userId=101` returned **HTTP `200 OK`** (`147 bytes`) with Account A's synthetic PII (`ownerId: 101`, `email`, `phone`, `accountBalance`).

---

## 4. Sanitized cURL Reproduction Commands

### Authenticated Cross-Account Reproduction (Account A -> Object `102`)
```bash
curl -i -X GET 'http://127.0.0.1:5001/api/vulnerable/profile?userId=102' \
  -H 'Accept: application/json' \
  -H 'Authorization: Bearer <SYNTHETIC_TEST_TOKEN>'
```

### Unauthenticated Baseline Verification (No Cookies / No Auth Header)
```bash
curl -i -X GET 'http://127.0.0.1:5001/api/vulnerable/profile?userId=102' \
  -H 'Accept: application/json'
```

*(All real session cookies, bearer tokens, and secrets are stripped from reproduction commands and redacted across logs, `evidence/`, and reports.)*

---

## 5. CVSS 3.1 Severity Rating Calculation

Calculated using the official FIRST.org CVSS v3.1 Base Score specification implemented in `modules/cvss_calculator.py`:

- **Vector String:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
- **Base Score:** **`6.5`**
- **Severity Level:** **`Medium`**
- **Metric Breakdown & Justification:**
  - **Attack Vector (`AV:N` — Network):** Endpoint is reachable over HTTP network requests.
  - **Attack Complexity (`AC:L` — Low):** Exploitable deterministically by changing the `userId` query parameter.
  - **Privileges Required (`PR:L` — Low):** Requires a standard low-privilege authenticated user token.
  - **User Interaction (`UI:N` — None):** No action required from the victim user.
  - **Scope (`S:U` — Unchanged):** Impact remains within the target API's authorization boundary.
  - **Confidentiality (`C:H` — High):** Exposes full private user profile records (email, phone, balance) belonging to other users.
  - **Integrity (`I:N` — None):** Read-only `GET` endpoint; no modification demonstrated.
  - **Availability (`A:N` — None):** No denial of service observed.

---

## 6. How Reviewers Can Verify Locally (Windows PowerShell)

```powershell
cd "C:\Users\rutup\Downloads\BlackBox API"

# 1. Run all 51 automated unit & integration tests
.\.venv\Scripts\python.exe -m pytest -v

# 2. (Optional) Start the local mock API & Assessment Center UI
# Terminal 1:
.\.venv\Scripts\python.exe app.py
# Terminal 2:
.\.venv\Scripts\python.exe -m tests.mock_api
```
