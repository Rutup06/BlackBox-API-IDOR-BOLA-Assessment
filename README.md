# Black-Box API Reconnaissance and IDOR/BOLA Vulnerability Assessment Platform

**API Security Assessment Center** is a Flask-based web platform designed for cybersecurity students, application security interns, and penetration testers to document API endpoints, run controlled parameter manipulation and multi-account authorization comparisons against authorized local/private-lab targets, analyze responses, store redacted evidence in SQLite, and generate professional 16-section Markdown and PDF assessment reports.

---

## Responsible Testing Disclaimer

> **IMPORTANT:** This platform is intended strictly for authorized security testing, educational laboratories, and local development environments (`localhost`, `127.0.0.1`, or private RFC1918 lab networks where you hold explicit written permission). Public internet targets, embedded URL credentials, and cloud metadata addresses (`169.254.0.0/16`) are blocked by design. Do not use this tool against systems you do not own or lack explicit authorization to test.

---

## Problem Statement

Broken Object Level Authorization (BOLA / IDOR — **OWASP API1:2023**) remains one of the most prevalent and high-impact API vulnerabilities. Beginners and QA teams often either rely on manual ad-hoc `curl` commands without structured evidence, or misclassify any HTTP `200 OK` response as a confirmed vulnerability without checking intended access policies and object ownership boundaries.

## Project Objectives

1. Document authorized target APIs and endpoint inventories manually or via JSON/CSV import.
2. Identify configurable object identifier parameters (query and path parameters).
3. Execute controlled, rate-limited parameter replacement tests (capped at 10 IDs per run).
4. Compare unauthenticated, Account A, and Account B responses side by side.
5. Analyze HTTP status codes, response timings, payload lengths, JSON structures, and masked sensitive fields.
6. Distinguish **Confirmed IDOR/BOLA** (established cross-account owner mismatch) from **Potential IDOR/BOLA**, **Authentication weakness**, **Authorization enforced**, and **Inconclusive** outcomes.
7. Store sanitized evidence and findings in SQLite with Fernet-encrypted test credentials.
8. Generate structured Markdown and ReportLab PDF reports with CVSS 3.1 justification and remediation advice.

---

## Features

- **Target Configuration & SSRF Guardrails**: Validates URL syntax, enforces `http://`/`https://`, blocks public IPs and link-local metadata (`169.254.0.0/16`), requires explicit authorization confirmation, and supports configurable request timeouts.
- **API Endpoint Inventory**: Full CRUD, searchable/filterable table, access policy tagging (`owner_only`, `authenticated`, `public`), and validated `.json`/`.csv` import.
- **Encrypted Test Accounts**: Synthetic test credentials (Bearer tokens, session cookies, custom headers) encrypted at rest with Fernet (`cryptography`) and masked in UI, logs, evidence files, and reports.
- **Controlled HTTP Request Console**: Executes single requests with `allow_redirects=False`, destructive method gating (`PUT`/`PATCH`/`DELETE` disabled by default), and timeout/connection error handling.
- **URL Parameter Manipulation Matrix**: Sequential parameter replacement up to 10 configured IDs with polite pacing and automatic early abort on repeated errors or HTTP `429` rate limits.
- **Authentication & Authorization Comparison**: Evaluates the 5-case Account A vs. Account B vs. Unauthenticated boundary matrix against endpoint access policies.
- **Response Analyzer & Rule-Based Detector**: Compares JSON schema keys, object/owner identifiers, and configurable sensitive fields; records CVSS 3.1 scores only with explicit assumptions and justification.
- **Live Cybersecurity Dashboard**: Dark navy/blue UI powered by Bootstrap 5, Bootstrap Icons, and Chart.js querying real SQLite metrics.
- **Findings Management & 16-Section Reports**: Search/filter findings, update verification status (`Unverified`, `Confirmed`, `False Positive`, `Remediated`, `Retested`), and export sanitized Markdown & PDF reports.

---

## Architecture

```text
BlackBox API/
├── app.py                          # Flask app factory, CSRF, security headers, routes
├── config.py                       # Environment-backed config & safe testing limits
├── requirements.txt                # Pinned Python dependencies
├── .env.example                    # Environment variable template
├── README.md
├── database/
│   ├── models.py                   # SQLAlchemy models (Target, TestAccount, Endpoint, TestRun, TestResult, Finding)
│   └── db_manager.py               # DB initialization & live dashboard queries
├── modules/
│   ├── security_utils.py           # Fernet credential encryption & secret-redacting filters
│   ├── endpoint_manager.py         # SSRF/URL validation, Target/Endpoint CRUD, JSON/CSV import
│   ├── request_tester.py           # Controlled Requests HTTP engine & sanitized evidence storage
│   ├── parameter_tester.py         # Controlled URL parameter replacement & safe-limit matrix
│   ├── authentication_tester.py    # Account A vs Account B vs Unauthenticated comparison
│   ├── response_analyzer.py        # Status, latency, size, JSON schema, & PII masking analyzer
│   ├── vulnerability_detector.py   # Rule-based BOLA classifier & CVSS 3.1 justification
│   └── report_generator.py         # 16-section Markdown & ReportLab PDF generator
├── templates/                      # Jinja2 Bootstrap 5 dark-theme templates
├── static/                         # Custom CSS and CSP-safe modular JS
├── tests/
│   ├── mock_api.py                 # Local-only synthetic lab API (secure & vulnerable endpoints)
│   ├── test_phase1_setup.py
│   ├── test_endpoint_manager.py
│   ├── test_request_tester.py
│   ├── test_parameter_tester.py
│   ├── test_authentication_tester.py
│   ├── test_response_analyzer.py
│   ├── test_vulnerability_detector.py
│   └── test_report_generator.py
├── evidence/                       # Redacted JSON evidence snapshots
├── reports/                        # Generated Markdown and PDF reports
└── instance/                       # Local SQLite database & auto-generated local dev keys
```

---

## Technologies Used

- **Backend**: Python 3.12, Flask 3, Flask-WTF (CSRF), Flask-SQLAlchemy, SQLAlchemy 2, Requests, Cryptography (Fernet), python-dotenv
- **Database**: SQLite
- **Frontend**: HTML5, CSS3, Bootstrap 5.3, Bootstrap Icons, Chart.js 4, Vanilla JavaScript
- **Reporting**: Markdown, ReportLab (PDF)
- **Testing**: Pytest + local threaded Flask/Werkzeug Mock API

---

## Installation Steps (Windows 11 PowerShell)

```powershell
# 1. Open PowerShell in the project folder
cd "C:\Users\rutup\Downloads\BlackBox API"

# 2. Create a Python virtual environment
python -m venv .venv

# 3. Activate the virtual environment
.\.venv\Scripts\Activate.ps1

# 4. Upgrade pip and install dependencies
python -m pip install --upgrade pip
pip install -r requirements.txt
```

---

## Configuration

Copy `.env.example` to `.env` and adjust values as needed (optional — if `SECRET_KEY` and `CREDENTIAL_ENCRYPTION_KEY` are left blank, the application generates secure local keys in `instance/`):

```powershell
Copy-Item .env.example .env
```

Key environment variables:
- `SECRET_KEY`: Flask session & CSRF signing secret.
- `CREDENTIAL_ENCRYPTION_KEY`: Fernet key used to encrypt stored test account tokens/cookies.
- `MAX_TEST_IDS_PER_RUN`: Maximum test IDs per parameter test run (default `10`).
- `DEFAULT_REQUEST_TIMEOUT`: Request timeout in seconds (default `10`).
- `DEFAULT_REQUEST_DELAY`: Delay between sequential test requests in seconds (default `0.5`).
- `MAX_CONSECUTIVE_ERRORS`: Auto-abort threshold on consecutive transport/5xx/429 responses (default `3`).
- `ALLOW_PRIVATE_LAB_TARGETS`: Permits RFC1918 private lab networks in addition to `localhost` (`true`).

---

## How to Run the Application (Windows PowerShell)

```powershell
.\.venv\Scripts\Activate.ps1
python app.py
```

Open `http://127.0.0.1:5000` in your browser.

---

## How to Configure and Run the Local Mock API

The project includes a local-only synthetic mock API (`tests/mock_api.py`) bound exclusively to `127.0.0.1:5001` for safe, repeatable demonstrations:

```powershell
# In a second PowerShell terminal:
.\.venv\Scripts\Activate.ps1
python -m tests.mock_api
```

Synthetic Mock API Routes & Credentials:
- **Account A** (`userId=101`): Bearer token `token-user-a-synthetic` or Cookie `session=cookie-user-a-synthetic`
- **Account B** (`userId=102`): Bearer token `token-user-b-synthetic` or Cookie `session=cookie-user-b-synthetic`
- `GET /api/public/health` — Public health check (`200`)
- `GET /api/auth-check` — Requires authentication (`401` if missing)
- `GET /api/secure/profile?userId=101` — Enforces ownership (`200` for own ID, `403` for another user's ID, `401` unauthenticated)
- `GET /api/vulnerable/profile?userId=101` — Local lab-only route omitting ownership enforcement (`200` for cross-account IDs when authenticated)

---

## How to Run Automated Tests

```powershell
.\.venv\Scripts\python.exe -m pytest -v
```

All tests use an isolated in-memory SQLite database and spin up `LocalMockAPIServer` on an ephemeral `127.0.0.1` port—no external internet access required.

---

## Example Assessment Workflow

1. Start the local mock API (`python -m tests.mock_api`) and the assessment platform (`python app.py`).
2. Go to **Target Configuration** (`/targets`):
   - Add Target Name `Local Mock Lab`, Base URL `http://127.0.0.1:5001`, check **Authorization Confirmed**, and save.
   - Add **Account A** (`expected_owner_id=101`, `bearer`, `token-user-a-synthetic`) and **Account B** (`expected_owner_id=102`, `bearer`, `token-user-b-synthetic`).
3. Go to **API Endpoints** (`/endpoints`):
   - Add `/api/secure/profile` (`GET`, parameter `userId`, test IDs `101, 102`, policy `owner_only`).
   - Add `/api/vulnerable/profile` (`GET`, parameter `userId`, test IDs `101, 102`, policy `owner_only`).
4. Go to **Authentication Testing** (`/testing/auth`) or **Parameter Testing** (`/testing/parameters`):
   - Run the controlled test matrix against both endpoints and inspect the **Side-by-Side Response Comparison Matrix** on `/results/<run_id>`.
5. Go to **Vulnerability Findings** (`/findings`):
   - Verify that `/api/secure/profile` records **Authorization enforced** (`Informational`), while `/api/vulnerable/profile` records **Confirmed IDOR/BOLA** (`High`, CVSS 3.1 `7.5`).
6. Go to **Reports** (`/reports`):
   - Generate and download the sanitized 16-section Markdown and PDF assessment reports.

---

## Sample Findings

- **Confirmed IDOR/BOLA (`High`, CVSS 3.1: `7.5`)**:
  - Endpoint: `GET http://127.0.0.1:5001/api/vulnerable/profile`
  - Evidence: `Account A (expected owner '101') requested userId='102' and received HTTP 200 containing owner identifier '102' and fields ['accountBalance', 'email', 'phone', 'username']`.
  - Remediation: Enforce `resource.owner_id == current_user.id` server-side using the authenticated session principal and return HTTP `403 Forbidden`.
- **Authorization Enforced (`Informational`)**:
  - Endpoint: `GET http://127.0.0.1:5001/api/secure/profile`
  - Evidence: Cross-account probes returned HTTP `403` and unauthenticated requests returned HTTP `401`.

---

## Screenshots

Once running locally, capture screenshots for your portfolio from:
- `http://127.0.0.1:5000/` — **API Security Assessment Center Dashboard**
- `http://127.0.0.1:5000/targets` — **Target & Encrypted Test Account Configuration**
- `http://127.0.0.1:5000/testing/parameters` — **Controlled Parameter IDOR Testing**
- `http://127.0.0.1:5000/findings` — **Findings, Evidence & CVSS Justification**
- `http://127.0.0.1:5000/reports` — **Markdown & PDF Report Generator**

*(Recommended: save screenshots under `static/images/` and embed them here.)*

---

## Limitations

- Designed for controlled black-box authorization testing on local and private-lab HTTP/HTTPS APIs; does not perform automated internet crawling or high-volume brute-force fuzzing.
- Establishing **Confirmed IDOR/BOLA** automatically requires synthetic responses to include distinguishable owner/object identifiers or clear cross-account signals; otherwise, findings are conservatively marked **Potential IDOR/BOLA** for human review.
- GraphQL nested object queries and multi-step OAuth flows are outside the current scope.

## Future Scope

- Optional OWASP ZAP local API import/integration for passive OpenAPI/Swagger endpoint discovery.
- Support for GraphQL variable manipulation and nested JSON body ID testing.
- Exportable SARIF format for CI/CD security pipeline integration.

---

## References

- [OWASP API Security Top 10 (2023) — API1:2023 Broken Object Level Authorization](https://owasp.org/API-Security/editions/2023/en/0xa1-broken-object-level-authorization/)
- [CWE-639: Authorization Bypass Through User-Controlled Key](https://cwe.mitre.org/data/definitions/639.html)
- [OWASP Application Security Verification Standard (ASVS)](https://owasp.org/www-project-application-security-verification-standard/)
- [NIST SP 800-115: Technical Guide to Information Security Testing and Assessment](https://csrc.nist.gov/publications/detail/sp/800-115/final)
