# LLMShield — Phase 7 Security Findings Register

**Audit Date:** 2026-11-24  
**Audit Scope:** LLMShield Architecture, Backend Services, Frontend Dashboard, Reporting Engine, and Deployment Configurations at Commit `2ceea29`  
**Auditor:** Independent Principal Product Security & QA Lead

---

## 1. Summary of Findings by Severity

| Severity | Confirmed Vulnerabilities | Configuration Weaknesses | Hardening Recommendations | Total |
|---|---|---|---|---|
| **CRITICAL** | 0 | 0 | 0 | **0** |
| **HIGH** | 0 | 0 | 0 | **0** |
| **MEDIUM** | 0 | 1 | 0 | **1** |
| **LOW** | 0 | 0 | 2 | **2** |
| **INFORMATIONAL** | 0 | 1 | 1 | **2** |
| **TOTAL** | **0** | **2** | **3** | **5** |

---

## 2. Detailed Findings Register

### Finding SEC-01: Missing Content Security Policy (CSP) & Standard HTTP Security Headers
- **Severity:** **MEDIUM** (CVSS: 4.8 / CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:L/I:L/A:N)
- **Category:** Configuration Weakness / Browser Defense in Depth
- **Status:** **CONFIRMED**
- **Affected Component:** `backend/app/main.py`
- **Description:**  
  The FastAPI application serves the Single Page Application (`/dashboard`) and API endpoints without defining HTTP security headers:
  - `Content-Security-Policy` (CSP)
  - `X-Content-Type-Options: nosniff`
  - `X-Frame-Options: DENY`
  - `Strict-Transport-Security` (HSTS)
  - `Referrer-Policy: strict-origin-when-cross-origin`
- **Evidence:**  
  Inspecting `backend/app/main.py` lines 80-120 reveals `CORSMiddleware` is configured, but no custom security header middleware is attached. HTTP response inspection confirms absence of `Content-Security-Policy` and `X-Frame-Options`.
- **Impact:**  
  In the event of an XSS edge-case, the browser would not restrict inline script execution or exfiltration connections. Additionally, the dashboard could potentially be embedded in a malicious iframe (Clickjacking risk).
- **Likelihood:** Low (mitigated by existing HTML escaping in frontend).
- **Recommended Remediation (Phase 8 Backlog):**  
  Implement a Starlette/FastAPI middleware appending standard security headers:
  ```python
  @app.middleware("http")
  async def add_security_headers(request: Request, call_next):
      response = await call_next(request)
      response.headers["Content-Security-Policy"] = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self';"
      response.headers["X-Content-Type-Options"] = "nosniff"
      response.headers["X-Frame-Options"] = "DENY"
      response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
      return response
  ```

---

### Finding SEC-02: JWT Access Tokens Stored in Browser `localStorage`
- **Severity:** **LOW**
- **Category:** Hardening Recommendation / Session Security
- **Status:** **CONFIRMED**
- **Affected Component:** `backend/app/static/js/api.js` (lines 14-25)
- **Description:**  
  The frontend API client stores the Bearer JWT token in browser `localStorage`:
  ```javascript
  localStorage.setItem('llmshield_token', token);
  ```
- **Evidence:**  
  Direct inspection of `backend/app/static/js/api.js` lines 14-25.
- **Impact:**  
  `localStorage` is accessible to any JavaScript running within the same origin. If any DOM-based XSS were ever introduced, an attacker could access the stored token.
- **Likelihood:** Low (requires an independent XSS vulnerability).
- **Recommended Remediation (Phase 8 Backlog):**  
  For high-security enterprise deployments, consider migrating session management to an `HttpOnly`, `SameSite=Lax`, `Secure` cookie session with an anti-CSRF double-submit token, while retaining optional Bearer token support for programmatic CLI consumers.

---

### Finding SEC-03: Dynamic Forensic Hash Reference Rendered Without Escaping in Frontend Card
- **Severity:** **LOW**
- **Category:** Hardening Recommendation / Output Encoding Consistency
- **Status:** **CONFIRMED**
- **Affected Component:** `backend/app/static/js/app.js` (line 285)
- **Description:**  
  While finding titles, categories, evidence excerpts, and remediation text are strictly sanitized using `this.escape(...)`, the `forensic_hash_ref` string is interpolated directly:
  ```javascript
  <p style="color: var(--text-muted); font-size: 13px; margin-bottom: 12px;">Forensic Hash Ref: <code>${f.forensic_hash_ref}</code></p>
  ```
- **Evidence:**  
  Line 285 of `backend/app/static/js/app.js`.
- **Impact:**  
  Currently, `forensic_hash_ref` is generated server-side as `sha256:<hex_digest>`, which contains only alphanumeric characters and colons, making exploitation infeasible. However, failing to apply escaping consistently violates defensive-in-depth principles.
- **Likelihood:** Negligible.
- **Recommended Remediation (Phase 8 Backlog):**  
  Wrap all dynamic template interpolations in `this.escape(f.forensic_hash_ref)`.

---

### Finding OPS-01: Inactive Docker Daemon on Local Windows Host Prevents Runtime Validation
- **Severity:** **INFORMATIONAL**
- **Category:** Environment / Operational Limitation
- **Status:** **CONFIRMED**
- **Affected Component:** Docker Multi-Container Runtime Orchestration
- **Description:**  
  Docker CLI version 29.6.1 is present on the host, but the Docker daemon (`//./pipe/docker_engine`) is not running.
- **Evidence:**  
  Command output from `docker ps`:
  `failed to connect to the docker API at npipe:////./pipe/docker_engine: The system cannot find the file specified.`
- **Impact:**  
  The Docker configuration, container hardening (`read_only: true`, `cap_drop: ALL`, non-root user `10001:10001`), and compose networking were validated statically via `test_docker_config.py`. However, multi-container runtime spin-up, postgres volume retention, and redis ping healthchecks could not be validated dynamically in this session.
- **Likelihood:** N/A (operational limitation of host).
- **Recommended Remediation (Phase 8 Backlog):**  
  Execute Docker runtime smoke tests in a CI/CD environment or virtual machine where Docker Engine / Docker Desktop daemon is running.

---

### Finding SEC-04: Permissive CORS Configuration When `DEBUG=True`
- **Severity:** **INFORMATIONAL**
- **Category:** Configuration Defense in Depth
- **Status:** **CONFIRMED**
- **Affected Component:** `backend/app/main.py` (line 85)
- **Description:**  
  In `backend/app/main.py`:
  ```python
  allow_origins=["*"] if settings.DEBUG else ["http://localhost:3000", "http://127.0.0.1:3000"]
  ```
- **Evidence:**  
  Line 85 of `backend/app/main.py`.
- **Impact:**  
  When running locally with `DEBUG=True`, any web page open in the operator's browser could make requests to `http://localhost:8000`. Although production (`DEBUG=False`) restricts origins to localhost, local developers could be exposed to intranet pivot attacks if visiting untrusted websites while debugging.
- **Likelihood:** Low.
- **Recommended Remediation (Phase 8 Backlog):**  
  Restrict default `allow_origins` to explicitly permitted origins even in DEBUG mode (e.g. `["http://localhost:8000", "http://127.0.0.1:8000", "http://localhost:3000"]`).

---

## 3. Untested & Limited Areas

1. **Docker Live Container Lifecycle:** As noted in `OPS-01`, static files were audited, but live daemon was inactive.
2. **Kali Linux Native Runtime:** Audited in Windows environment; Linux kernel-specific behaviors (e.g. `read_only` tmpfs enforcement) are validated through unit mocks and static tests, pending Phase 10 Kali Linux milestone.
