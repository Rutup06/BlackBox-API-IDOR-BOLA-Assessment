# Black-Box API IDOR/BOLA Security Assessment Report

## 1. Cover Page
- **Assessment Title:** Black-Box API IDOR/BOLA Security Assessment Report
- **Assessment Date:** 2026-12-18 07:35 UTC
- **Target URL(s):** http://127.0.0.1:5001, http://localhost:3000/api
- **Testing Status:** Completed
- **Prepared By:** Rutuja
- **Classification:** Confidential — Authorized Security Assessment

## 2. Executive Summary
This black-box API security assessment evaluated **2** documented endpoint(s) (2 tested across **3** test run(s) and **12** controlled HTTP requests). The assessment identified **4** Confirmed IDOR/BOLA vulnerability(ies), **0** Potential / Authentication finding(s) requiring review, **0** verified Authorization Enforced check(s), and **0** Inconclusive test outcome(s).

### Severity Distribution
| Severity | Count |
|---|---|
| Critical | 0 |
| High | 0 |
| Medium | 4 |
| Low | 0 |
| Informational | 0 |

## 3. Assessment Objective
Identify, verify, and document Insecure Direct Object Reference (IDOR) and Broken Object Level Authorization (BOLA) weaknesses (OWASP API1:2023) using controlled multi-account boundary comparisons and safe parameter manipulation.

## 4. Scope and Authorization
- **Local Mock Lab** (`http://127.0.0.1:5001`) — Environment: `localhost`, Authorization Confirmed: `True`. Notes: Local synthetic lab for IDOR/BOLA testing
- **Local Mock Lab** (`http://localhost:3000/api`) — Environment: `localhost`, Authorization Confirmed: `True`. Notes: No additional scope notes.

## 5. Testing Methodology
1. **Endpoint Documentation:** Manual inventory and validated JSON/CSV ingestion.
2. **Controlled Parameter Testing:** Sequential replacement of up to 10 configured object IDs.
3. **Authentication & Boundary Comparison:** Account A vs Account B vs Unauthenticated access checks.
4. **Response Analysis:** Evaluation of HTTP status codes, JSON structure, returned owner IDs, and masked sensitive fields.
5. **Verification Rule:** Findings are marked *Confirmed IDOR/BOLA* only when evidence establishes cross-account access to another identity's private object.

## 6. Target Information
| Target Name | Base URL | Application URL | Environment | Timeout (s) | Authorized |
|---|---|---|---|---|---|
| Local Mock Lab | `http://127.0.0.1:5001` | `http://127.0.0.1:5001` | localhost | 10 | True |
| Local Mock Lab | `http://localhost:3000/api` | `http://localhost:3000` | localhost | 10 | True |

## 7. Endpoint Inventory
| Method | Endpoint URL | Parameter | Access Policy | Category |
|---|---|---|---|---|
| GET | `http://127.0.0.1:5001/api/secure/profile` | `userId` | owner_only | User Profile |
| GET | `http://127.0.0.1:5001/api/vulnerable/profile` | `userId` | owner_only | User Profile |

## 8. Testing Summary
- **Endpoints Documented:** 2
- **Endpoints Tested:** 2
- **Test Runs Executed:** 3
- **Total Controlled Requests:** 12

## 9. Vulnerability Findings
Findings below explicitly separate confirmed BOLA/IDOR vulnerabilities from potential findings, inconclusive results, and verified authorization controls.

### Finding 1: Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile
- **Classification:** Confirmed IDOR/BOLA
- **Severity:** Medium
- **Verification Status:** Confirmed
- **Endpoint:** `GET http://127.0.0.1:5001/api/vulnerable/profile`
- **Parameter:** `userId`
- **Identity / Ownership:** Account=`Account A`, Expected Owner=`101`, Actual Owner=`102`
- **HTTP Status:** 200
- **Description:** Account A (expected owner 101) accessed object '102' belonging to '102' on an owner-only endpoint without authorization enforcement.

### Finding 2: Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile
- **Classification:** Confirmed IDOR/BOLA
- **Severity:** Medium
- **Verification Status:** Confirmed
- **Endpoint:** `GET http://127.0.0.1:5001/api/vulnerable/profile`
- **Parameter:** `userId`
- **Identity / Ownership:** Account=`Account B`, Expected Owner=`102`, Actual Owner=`101`
- **HTTP Status:** 200
- **Description:** Account B (expected owner 102) accessed object '101' belonging to '101' on an owner-only endpoint without authorization enforcement.

### Finding 3: Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile
- **Classification:** Confirmed IDOR/BOLA
- **Severity:** Medium
- **Verification Status:** Confirmed
- **Endpoint:** `GET http://127.0.0.1:5001/api/vulnerable/profile`
- **Parameter:** `userId`
- **Identity / Ownership:** Account=`Account A`, Expected Owner=`101`, Actual Owner=`102`
- **HTTP Status:** 200
- **Description:** Account A (expected owner 101) accessed object '102' belonging to '102' on an owner-only endpoint without authorization enforcement.

### Finding 4: Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile
- **Classification:** Confirmed IDOR/BOLA
- **Severity:** Medium
- **Verification Status:** Confirmed
- **Endpoint:** `GET http://127.0.0.1:5001/api/vulnerable/profile`
- **Parameter:** `userId`
- **Identity / Ownership:** Account=`Account B`, Expected Owner=`102`, Actual Owner=`101`
- **HTTP Status:** 200
- **Description:** Account B (expected owner 102) accessed object '101' belonging to '101' on an owner-only endpoint without authorization enforcement.

## 10. Evidence and Reproduction Steps
### Evidence 1: Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile
- **Sanitized Evidence:** Run #3: Account A (expected owner '101') requested userId='102' on GET http://127.0.0.1:5001/api/vulnerable/profile and received HTTP 200 (143 bytes) containing owner identifier '102' and fields ['accountBalance', 'email', 'phone'].
- **Reproduction Steps:**
1. Authenticate as synthetic Account A (owner ID: 101).
2. Send GET request to http://127.0.0.1:5001/api/vulnerable/profile with userId=102.
3. Observe HTTP 200 returning record owned by '102' instead of HTTP 403/404.
- **Sanitized cURL Command (Authenticated):**
```bash
curl -i -X GET 'http://127.0.0.1:5001/api/vulnerable/profile?userId=102' \
  -H 'Accept: application/json' \
  -H 'Authorization: Bearer <SYNTHETIC_TEST_TOKEN>'
```
- **Sanitized cURL Command (Unauthenticated):**
```bash
curl -i -X GET 'http://127.0.0.1:5001/api/vulnerable/profile?userId=102' \
  -H 'Accept: application/json'
```

### Evidence 2: Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile
- **Sanitized Evidence:** Run #3: Account B (expected owner '102') requested userId='101' on GET http://127.0.0.1:5001/api/vulnerable/profile and received HTTP 200 (147 bytes) containing owner identifier '101' and fields ['accountBalance', 'email', 'phone'].
- **Reproduction Steps:**
1. Authenticate as synthetic Account B (owner ID: 102).
2. Send GET request to http://127.0.0.1:5001/api/vulnerable/profile with userId=101.
3. Observe HTTP 200 returning record owned by '101' instead of HTTP 403/404.
- **Sanitized cURL Command (Authenticated):**
```bash
curl -i -X GET 'http://127.0.0.1:5001/api/vulnerable/profile?userId=101' \
  -H 'Accept: application/json' \
  -H 'Authorization: Bearer <SYNTHETIC_TEST_TOKEN>'
```
- **Sanitized cURL Command (Unauthenticated):**
```bash
curl -i -X GET 'http://127.0.0.1:5001/api/vulnerable/profile?userId=101' \
  -H 'Accept: application/json'
```

### Evidence 3: Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile
- **Sanitized Evidence:** Run #2: Account A (expected owner '101') requested userId='102' on GET http://127.0.0.1:5001/api/vulnerable/profile and received HTTP 200 (143 bytes) containing owner identifier '102' and fields ['accountBalance', 'email', 'phone'].
- **Reproduction Steps:**
1. Authenticate as synthetic Account A (owner ID: 101).
2. Send GET request to http://127.0.0.1:5001/api/vulnerable/profile with userId=102.
3. Observe HTTP 200 returning record owned by '102' instead of HTTP 403/404.
- **Sanitized cURL Command (Authenticated):**
```bash
curl -i -X GET 'http://127.0.0.1:5001/api/vulnerable/profile?userId=102' \
  -H 'Accept: application/json' \
  -H 'Authorization: Bearer <SYNTHETIC_TEST_TOKEN>'
```
- **Sanitized cURL Command (Unauthenticated):**
```bash
curl -i -X GET 'http://127.0.0.1:5001/api/vulnerable/profile?userId=102' \
  -H 'Accept: application/json'
```

### Evidence 4: Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile
- **Sanitized Evidence:** Run #2: Account B (expected owner '102') requested userId='101' on GET http://127.0.0.1:5001/api/vulnerable/profile and received HTTP 200 (147 bytes) containing owner identifier '101' and fields ['accountBalance', 'email', 'phone'].
- **Reproduction Steps:**
1. Authenticate as synthetic Account B (owner ID: 102).
2. Send GET request to http://127.0.0.1:5001/api/vulnerable/profile with userId=101.
3. Observe HTTP 200 returning record owned by '101' instead of HTTP 403/404.
- **Sanitized cURL Command (Authenticated):**
```bash
curl -i -X GET 'http://127.0.0.1:5001/api/vulnerable/profile?userId=101' \
  -H 'Accept: application/json' \
  -H 'Authorization: Bearer <SYNTHETIC_TEST_TOKEN>'
```
- **Sanitized cURL Command (Unauthenticated):**
```bash
curl -i -X GET 'http://127.0.0.1:5001/api/vulnerable/profile?userId=101' \
  -H 'Accept: application/json'
```

## 11. Impact Analysis
- **Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile (Medium):** Authenticated users can read or manipulate other users' private objects by modifying the object identifier parameter (OWASP API1:2023 Broken Object Level Authorization).
- **Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile (Medium):** Authenticated users can read or manipulate other users' private objects by modifying the object identifier parameter (OWASP API1:2023 Broken Object Level Authorization).
- **Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile (Medium):** Authenticated users can read or manipulate other users' private objects by modifying the object identifier parameter (OWASP API1:2023 Broken Object Level Authorization).
- **Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile (Medium):** Authenticated users can read or manipulate other users' private objects by modifying the object identifier parameter (OWASP API1:2023 Broken Object Level Authorization).

## 12. CVSS 3.1 Assessment
- **Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile** — Score: `6.5` | Vector: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
  - *Assumptions & Justification:* Assumptions: Attack Vector (AV:N - Network): API endpoint is accessible over HTTP network (AV:N). | Attack Complexity (AC:L - Low): Exploitable directly via parameter replacement without race conditions (AC:L). | Privileges Required (PR:L - Low): Requires an authenticated low-privilege synthetic test account (PR:L). | User Interaction (UI:N - None): No victim user interaction required (UI:N). | Scope (S:U - Unchanged): Impact remains within the target API's authorization scope (S:U). | Confidentiality (C:H - High): High confidentiality impact due to confirmed cross-account PII/private object disclosure (C:H). | Integrity (I:N - None): Read-only test observed; integrity impact not demonstrated (I:N). | Availability (A:N - None): No availability disruption observed (A:N).
- **Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile** — Score: `6.5` | Vector: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
  - *Assumptions & Justification:* Assumptions: Attack Vector (AV:N - Network): API endpoint is accessible over HTTP network (AV:N). | Attack Complexity (AC:L - Low): Exploitable directly via parameter replacement without race conditions (AC:L). | Privileges Required (PR:L - Low): Requires an authenticated low-privilege synthetic test account (PR:L). | User Interaction (UI:N - None): No victim user interaction required (UI:N). | Scope (S:U - Unchanged): Impact remains within the target API's authorization scope (S:U). | Confidentiality (C:H - High): High confidentiality impact due to confirmed cross-account PII/private object disclosure (C:H). | Integrity (I:N - None): Read-only test observed; integrity impact not demonstrated (I:N). | Availability (A:N - None): No availability disruption observed (A:N).
- **Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile** — Score: `6.5` | Vector: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
  - *Assumptions & Justification:* CVSS 3.1 Metric Justification: Attack Vector (AV:N - Network): Exploitable remotely over the network (e.g., HTTP API endpoint). | Attack Complexity (AC:L - Low): No specialized conditions or race conditions required; repeatable directly. | Privileges Required (PR:L - Low): Attacker requires basic standard-user authentication (changed scope: 0.68). | User Interaction (UI:N - None): Exploitable directly via API call without another user's action. | Scope (S:U - Unchanged): Impact is confined to the vulnerable API/component's security authority. | Confidentiality (C:H - High): Direct disclosure of private user records, PII, or protected objects. | Integrity (I:N - None): No data modification or tampering is possible. | Availability (A:N - None): No disruption to service or resource availability.
- **Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile** — Score: `6.5` | Vector: `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
  - *Assumptions & Justification:* Assumptions: Attack Vector (AV:N - Network): API endpoint is accessible over HTTP network (AV:N). | Attack Complexity (AC:L - Low): Exploitable directly via parameter replacement without race conditions (AC:L). | Privileges Required (PR:L - Low): Requires an authenticated low-privilege synthetic test account (PR:L). | User Interaction (UI:N - None): No victim user interaction required (UI:N). | Scope (S:U - Unchanged): Impact remains within the target API's authorization scope (S:U). | Confidentiality (C:H - High): High confidentiality impact due to confirmed cross-account PII/private object disclosure (C:H). | Integrity (I:N - None): Read-only test observed; integrity impact not demonstrated (I:N). | Availability (A:N - None): No availability disruption observed (A:N).

## 13. Remediation Recommendations
### Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile
1. Enforce server-side object-level authorization (BOLA check) on every request using 'userId': derive the authenticated principal from the verified session/JWT (never from client-supplied IDs) and verify ownership (resource.owner_id == current_user.id) before returning or modifying data.
2. Return HTTP 403 Forbidden (or 404 Not Found) consistently when ownership checks fail.
3. Consider indirect/non-predictable UUID identifiers as defense-in-depth alongside strict authorization checks.
4. Add automated negative authorization tests (Account A requesting Account B's object) to CI/CD.

### Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile
1. Enforce server-side object-level authorization (BOLA check) on every request using 'userId': derive the authenticated principal from the verified session/JWT (never from client-supplied IDs) and verify ownership (resource.owner_id == current_user.id) before returning or modifying data.
2. Return HTTP 403 Forbidden (or 404 Not Found) consistently when ownership checks fail.
3. Consider indirect/non-predictable UUID identifiers as defense-in-depth alongside strict authorization checks.
4. Add automated negative authorization tests (Account A requesting Account B's object) to CI/CD.

### Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile
1. Enforce server-side object-level authorization (BOLA check) on every request using 'userId': derive the authenticated principal from the verified session/JWT (never from client-supplied IDs) and verify ownership (resource.owner_id == current_user.id) before returning or modifying data.
2. Return HTTP 403 Forbidden (or 404 Not Found) consistently when ownership checks fail.
3. Consider indirect/non-predictable UUID identifiers as defense-in-depth alongside strict authorization checks.
4. Add automated negative authorization tests (Account A requesting Account B's object) to CI/CD.

### Confirmed IDOR/BOLA via 'userId' on http://127.0.0.1:5001/api/vulnerable/profile
1. Enforce server-side object-level authorization (BOLA check) on every request using 'userId': derive the authenticated principal from the verified session/JWT (never from client-supplied IDs) and verify ownership (resource.owner_id == current_user.id) before returning or modifying data.
2. Return HTTP 403 Forbidden (or 404 Not Found) consistently when ownership checks fail.
3. Consider indirect/non-predictable UUID identifiers as defense-in-depth alongside strict authorization checks.
4. Add automated negative authorization tests (Account A requesting Account B's object) to CI/CD.

## 14. Retesting Results
- No findings have been marked Retested or Remediated yet.

## 15. Conclusion
Based on the controlled assessment conducted on 2026-12-18 07:35 UTC, 4 confirmed IDOR/BOLA issue(s) and 0 potential/authentication issue(s) were documented. All confirmed and potential authorization issues should be remediated and retested before production deployment.

## 16. References
- OWASP API Security Top 10 (2023) — API1:2023 Broken Object Level Authorization
- CWE-639: Authorization Bypass Through User-Controlled Key
- OWASP Application Security Verification Standard (ASVS) v4.0 — V4 Access Control
- NIST SP 800-115: Technical Guide to Information Security Testing and Assessment
