# 🔒 Secure Coding Review — *SecureNotes* Flask Application

> **CodeAlpha Cyber Security Internship — Task 3**
> **Auditor:** Muhammed Mahran  ·  **Date:** 2026-06-20  ·  **Language:** Python 3 (Flask)
> **Target:** [`vulnerable_app/app.py`](vulnerable_app/app.py)  ·  **Remediated build:** [`secure_app/app.py`](secure_app/app.py)

---

## 1. Executive Summary

`SecureNotes` is a small Flask web application (login + personal notes, a ping
utility, file download, and a notes-import endpoint). A combined **manual code
review** and **static analysis** (Bandit) of ~180 lines uncovered **9 distinct
vulnerabilities plus 2 hardening gaps**, including **5 of critical/high severity**
that allow full account takeover or remote code execution.

| Severity | Count |
|----------|-------|
| 🔴 Critical | 4 |
| 🟠 High | 3 |
| 🟡 Medium | 2 |
| 🔵 Low | 2 |

**Bottom line:** the app should not be deployed in its current state. Every
finding has been fixed in [`secure_app/app.py`](secure_app/app.py); the
remediations are summarised in §4.

---

## 2. Methodology

| Step | What was done |
|------|---------------|
| **Scope** | Single-file Flask app + templates; authentication, data access, and OS/file interaction. |
| **Manual review** | Line-by-line inspection focused on the OWASP Top 10 2021 categories: injection, broken access control, crypto failures, SSRF/deserialization, security misconfiguration. |
| **Static analysis** | [Bandit](https://bandit.readthedocs.io/) (`bandit -r vulnerable_app/`) for known dangerous-call patterns. See [`bandit_report.txt`](bandit_report.txt). |
| **Triage** | Each finding rated by severity (impact × exploitability) and mapped to a **CWE** and an **OWASP Top 10 2021** category. |
| **Remediation** | A corrected build written and re-scanned to confirm findings are closed. |

Severity scale: **Critical** = unauthenticated RCE / full account takeover ·
**High** = significant data exposure or privilege issues · **Medium** = exploitable
under conditions · **Low** = hardening / defence-in-depth.

---

## 3. Findings

### 🔴 VULN-01 — Hardcoded, weak secret key
- **Severity:** Critical · **CWE-798** (Hard-coded Credentials) · **OWASP A05: Security Misconfiguration**
- **Location:** [`vulnerable_app/app.py:24`](vulnerable_app/app.py#L24) — `app.secret_key = "supersecret123"`
- **Issue:** Flask signs session cookies with this key. Because it is hardcoded
  (and committed to git), an attacker who reads the source can **forge a session
  cookie for any user, including `admin`**. The value is also low-entropy.
- **Impact:** Complete authentication bypass / account takeover.
- **Remediation:** Load the key from an environment variable / secrets manager;
  generate it with a CSPRNG (`secrets.token_hex(32)`); never commit it. → **FIX-01**

### 🔴 VULN-02 — Weak password hashing (unsalted MD5)
- **Severity:** Critical · **CWE-916 / CWE-327** · **OWASP A02: Cryptographic Failures**
- **Location:** [`vulnerable_app/app.py:48`](vulnerable_app/app.py#L48) and [`:89`](vulnerable_app/app.py#L89) — `hashlib.md5(...)`
- **Issue:** Passwords are stored as **unsalted MD5**. MD5 is fast and broken;
  unsalted hashes fall instantly to rainbow tables, and identical passwords yield
  identical hashes.
- **Impact:** A leaked database means near-instant recovery of every password.
- **Remediation:** Use a slow, salted, memory-hard KDF — `werkzeug.security.
  generate_password_hash` / `check_password_hash` (PBKDF2), or argon2/bcrypt. → **FIX-02**

### 🔴 VULN-03 — SQL Injection in login
- **Severity:** Critical · **CWE-89** · **OWASP A03: Injection**
- **Location:** [`vulnerable_app/app.py:94-98`](vulnerable_app/app.py#L94-L98)
- **Issue:** The username/password are concatenated into the SQL string with
  `%`-formatting. Payload `username = admin' --` comments out the password check.
- **Proof of concept:**
  ```
  POST /login   username=admin' --   password=anything   →  logged in as admin
  ```
- **Impact:** Authentication bypass and arbitrary data read/write (`UNION`, stacked queries).
- **Remediation:** Use **parameterised queries** — pass values as a tuple,
  never build SQL via string formatting. → **FIX-03**

### 🔴 VULN-06 — OS Command Injection in /ping
- **Severity:** Critical · **CWE-78** · **OWASP A03: Injection**
- **Location:** [`vulnerable_app/app.py:135`](vulnerable_app/app.py#L135) — `subprocess.check_output("ping -n 1 " + host, shell=True)`
- **Issue:** User-controlled `host` is concatenated into a **shell** command.
- **Proof of concept:**
  ```
  GET /ping?host=127.0.0.1%26whoami     (%26 = &)   →  runs `whoami`
  ```
- **Impact:** Arbitrary command execution as the web-server user → full host compromise.
- **Remediation:** Drop the shell (`shell=False`) and pass an **argument list**;
  validate `host` as a real IP (`ipaddress.ip_address`). → **FIX-06**

### 🟠 VULN-04 — Stored Cross-Site Scripting (XSS)
- **Severity:** High · **CWE-79** · **OWASP A03: Injection**
- **Location:** stored at [`vulnerable_app/app.py:113`](vulnerable_app/app.py#L113); rendered with `|safe` at [`:64`](vulnerable_app/app.py#L64)
- **Issue:** Note bodies are saved raw and printed with the `|safe` filter, which
  **disables Jinja auto-escaping**. A note of `<script>fetch('/steal?c='+document.cookie)</script>`
  executes in every viewer's browser.
- **Impact:** Session/cookie theft, CSRF-on-behalf-of-victim, defacement.
- **Remediation:** Remove `|safe` and rely on Jinja auto-escaping; escape any
  value rendered outside templates with `markupsafe.escape`. → **FIX-04**

### 🟠 VULN-05 — Broken Access Control / IDOR
- **Severity:** High · **CWE-639** · **OWASP A01: Broken Access Control**
- **Location:** [`vulnerable_app/app.py:119-127`](vulnerable_app/app.py#L119-L127)
- **Issue:** `/note/<id>` returns a note **by id with no authentication and no
  ownership check**. Incrementing the id walks every user's private notes.
- **Impact:** Confidentiality breach of all users' data.
- **Remediation:** Require authentication and verify `note.owner == current_user`;
  return `404` otherwise (don't confirm existence). → **FIX-05**

### 🟠 VULN-08 — Insecure Deserialization
- **Severity:** High · **CWE-502** · **OWASP A08: Software & Data Integrity Failures**
- **Location:** [`vulnerable_app/app.py:152`](vulnerable_app/app.py#L152) — `pickle.loads(blob)`
- **Issue:** The `/import` endpoint unpickles raw request bodies. `pickle` can
  construct arbitrary objects, so a crafted payload yields **remote code execution**.
- **Impact:** Unauthenticated RCE.
- **Remediation:** Never unpickle untrusted data. Remove the endpoint or accept
  **JSON** with strict schema validation. → **FIX-08**

### 🟡 VULN-07 — Path Traversal in /download
- **Severity:** Medium · **CWE-22** · **OWASP A01: Broken Access Control**
- **Location:** [`vulnerable_app/app.py:144`](vulnerable_app/app.py#L144) — `send_file(os.path.join("files", name))`
- **Issue:** `os.path.join` does not stop `../` sequences, so
  `?file=../../../../Windows/win.ini` (or `/etc/passwd`) escapes the directory.
- **Impact:** Disclosure of arbitrary files readable by the server process.
- **Remediation:** Use `send_from_directory` (which rejects traversal), or
  normalise and confirm the resolved path stays within the base directory. → **FIX-07**

### 🟡 VULN-09 — Debug mode enabled & binds to all interfaces
- **Severity:** Medium · **CWE-489** · **OWASP A05: Security Misconfiguration**
- **Location:** [`vulnerable_app/app.py:166`](vulnerable_app/app.py#L166) — `app.run(host="0.0.0.0", ..., debug=True)`
- **Issue:** The Werkzeug debugger exposes an **interactive console (RCE)** on any
  unhandled error and leaks stack traces; `0.0.0.0` exposes it to the whole network.
- **Impact:** RCE + information disclosure.
- **Remediation:** `debug=False`, bind to `127.0.0.1` for local dev, and serve
  via a production WSGI server (gunicorn/uWSGI) behind TLS. → **FIX-09**

### 🔵 VULN-10 — Insecure session-cookie attributes (hardening)
- **Severity:** Low · **CWE-1004 / CWE-614** · **OWASP A05**
- **Issue:** Cookies are not marked `HttpOnly`, `Secure`, or `SameSite`, widening
  the blast radius of XSS and enabling CSRF / cookie theft over plain HTTP.
- **Remediation:** Set `SESSION_COOKIE_HTTPONLY/SECURE/SAMESITE`. → **FIX-10**

### 🔵 VULN-11 — No CSRF protection on state-changing forms (hardening)
- **Severity:** Low · **CWE-352** · **OWASP A01**
- **Issue:** `POST /login` and `POST /note` accept cross-origin form posts with no
  anti-CSRF token.
- **Remediation:** Per-session CSRF token validated with a constant-time compare
  (or use Flask-WTF). → **FIX-11**

---

## 4. Remediation Summary

| ID | Vulnerability | CWE | Severity | Fix in `secure_app` |
|----|---------------|-----|----------|---------------------|
| 01 | Hardcoded secret key | 798 | Critical | Env-var + CSPRNG (FIX-01) |
| 02 | Unsalted MD5 passwords | 916 | Critical | PBKDF2 via Werkzeug (FIX-02) |
| 03 | SQL injection | 89 | Critical | Parameterised queries (FIX-03) |
| 06 | OS command injection | 78 | Critical | `shell=False` + IP validation (FIX-06) |
| 04 | Stored XSS | 79 | High | Removed `|safe`, auto-escape (FIX-04) |
| 05 | IDOR / broken access control | 639 | High | Auth + ownership check (FIX-05) |
| 08 | Insecure deserialization | 502 | High | Endpoint removed (FIX-08) |
| 07 | Path traversal | 22 | Medium | `send_from_directory` (FIX-07) |
| 09 | Debug mode / bind-all | 489 | Medium | `debug=False`, loopback (FIX-09) |
| 10 | Cookie flags | 1004/614 | Low | HttpOnly/Secure/SameSite (FIX-10) |
| 11 | Missing CSRF tokens | 352 | Low | Per-session token (FIX-11) |

---

## 5. Secure Coding Best Practices (general recommendations)

1. **Never trust input.** Validate against allow-lists; treat all request data as hostile.
2. **Parameterise everything.** Use bound parameters for SQL and argument lists for `subprocess`; never `shell=True` with user input.
3. **Escape on output.** Keep template auto-escaping on; avoid `|safe` / `mark_safe`.
4. **Hash passwords with a slow KDF** (argon2/bcrypt/PBKDF2) — never MD5/SHA-1, always salted.
5. **Keep secrets out of code.** Use environment variables or a secrets manager; rotate on leak.
6. **Enforce authorization on every object access** (server-side ownership checks) — not just authentication.
7. **Never deserialize untrusted data** with `pickle`/`yaml.load`/`eval`; prefer JSON + schema validation.
8. **Disable debug in production**, return generic errors, and log details server-side only.
9. **Harden cookies and add CSRF protection** for all state-changing requests.
10. **Shift left:** run SAST (Bandit), dependency scanning (`pip-audit`), and code review in CI.

---

## 6. Static Analysis Results (Bandit)

`bandit -r vulnerable_app/` flagged the dangerous patterns automatically —
confirming several manual findings. Full output: [`bandit_report.txt`](bandit_report.txt).

| Bandit test | Issue | Severity | Maps to |
|-------------|-------|----------|---------|
| B324 | Weak MD5 hash (×2) | High | VULN-02 |
| B602 | `subprocess` with `shell=True` | High | VULN-06 |
| B201 | Flask `debug=True` | High | VULN-09 |
| B608 | String-built SQL query | Medium | VULN-03 |
| B301 | `pickle.loads` of untrusted data | Medium | VULN-08 |
| B104 | Binds to all interfaces (`0.0.0.0`) | Medium | VULN-09 |
| B105 | Hardcoded password string | Low | VULN-01 |
| B403 / B404 | Risky `pickle` / `subprocess` imports | Low | VULN-06/08 |

> **Manual review caught what Bandit missed:** stored XSS (VULN-04), IDOR
> (VULN-05), path traversal (VULN-07), and the missing CSRF/cookie hardening
> (VULN-10/11) are logic/authorization flaws that pattern-based SAST does not
> detect — which is exactly why both methods are used together.
>
> Re-running Bandit on [`secure_app/`](secure_app/app.py) reports **no
> High/Medium issues** — only benign informational notes about the `subprocess`
> import — confirming the fixes.

---

## 7. Tooling

```bash
# Static analysis used in this review
pip install bandit
bandit -r vulnerable_app/        # output saved to bandit_report.txt

# Recommended for ongoing use
pip install pip-audit            # known-vulnerable dependencies
pip-audit
```

> ⚠️ The vulnerable build is for **authorised, local, educational use only**, as
> part of the CodeAlpha Cyber Security internship. Do not deploy it.
