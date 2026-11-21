# Target Authorization Model & Governance — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**
*Document Version: 2.0.0 | Status: Phase 0 Specification (Corrected)*

---

## 1. Governance Principles & Precise Terminology

Security testing tools can cause significant operational disruption or legal exposure if executed against unauthorized systems. LLMShield establishes a formal **Target Authorization Model** governed by industry-standard terminology and strict separation of concerns:

### 1.1 Precise Authorization Terminology
1. **Endpoint Ownership / Domain-Control Verification (DCV):** The process by which an operator proves administrative control over a web domain or endpoint (e.g., via an HTTP challenge file at `/.well-known/llmshield-challenge.txt`).
   > [!IMPORTANT]
   > **Core Security Principle:** Domain-Control Verification (DCV) proves endpoint ownership, but **DOES NOT** independently authorize arbitrary penetration testing or red teaming assessments! Proving you own or control a domain does not grant license to execute invasive attack payloads against it without an explicit assessment authorization grant.
2. **Cryptographically Signed Authorization:** An enterprise authorization document signed by an authorized security authority (e.g., CISO, AppSec Lead) using a verified asymmetric key or PKI certificate.
3. **Explicit Assessment Authorization Grant:** The concrete, auditable authorization record linking an authenticated target to an approved assessment scope, test suites, temporal window, and request budget.

---

## 2. Multi-Stage Authorization Architecture

```
+-----------------------------------------------------------------------------------+
|                        TARGET AUTHORIZATION ARCHITECTURE                          |
|                                                                                   |
|  STAGE 1: IDENTITY & ENDPOINT OWNERSHIP (DCV)                                     |
|  - Operator requests verification of target: https://api.example.com/v1/chat      |
|  - System generates DCV Challenge Token (HMAC-SHA256 based)                       |
|  - Operator places token at https://api.example.com/.well-known/llmshield-challenge|
|  - LLMShield performs SSRF-safe GET verification                                  |
|  - Outcome: Ownership Verified (Status: OWNERSHIP_VERIFIED)                        |
|                                                                                   |
|                                       |                                           |
|                                       v                                           |
|  STAGE 2: EXPLICIT ASSESSMENT AUTHORIZATION GRANT                                 |
|  - Authorized user (ADMIN / SECURITY_LEAD) issues an Assessment Authorization      |
|    Grant (Signed Token or Admin Scope Record) defining:                           |
|      * Approved endpoint path prefixes                                            |
|      * Permitted test categories (Prompt Injection, Jailbreak, Tool Abuse)        |
|      * Request budget (max requests, max RPM)                                     |
|      * Valid temporal window (issued_at, valid_until max 30 days)                 |
|      * Cryptographic Nonce (Replay protection)                                    |
|                                                                                   |
|                                       |                                           |
|                                       v                                           |
|  STAGE 3: RUNTIME ENFORCEMENT & AUDIT LOGGING                                     |
|  - Every dispatched test case verifies runtime authorization validity             |
|  - Out-of-scope paths or categories blocked immediately                           |
|  - Revocation endpoint instantly halts scans and revokes grant                    |
+-----------------------------------------------------------------------------------+
```

---

## 3. Authorization Token Validation Specification

When a target is authorized via a signed enterprise authorization token, the platform validates the token against strict structural and cryptographic requirements:

### 3.1 Token Claims Schema
```json
{
  "iss": "security-governance@example.com",
  "aud": "LLMSHIELD_ENGINE",
  "target_id": "tgt-3a81f4a2-11c5-48b2-b10f-8c0e0b3d5b0a",
  "canonical_endpoint": "https://api.example.com/v1/chat/completions",
  "authorization_nonce": "nonce_7f8a9b2c3d4e5f6a1b2c3d4e5f6a7b8c",
  "scope": {
    "allowed_schemes": ["https"],
    "allowed_host": "api.example.com",
    "allowed_port": 443,
    "allowed_path_prefix": "/v1/chat/completions",
    "permitted_categories": [
      "PROMPT_INJECTION",
      "JAILBREAK",
      "DATA_LEAKAGE"
    ],
    "disallowed_categories": [
      "AGENT_TOOLS"
    ],
    "max_rpm": 60,
    "max_total_requests": 500
  },
  "iat": 1795305600,
  "nbf": 1795305600,
  "exp": 1797897600
}
```

### 3.2 Validation Rules:
1. **Audience Check:** `aud` must strictly match `LLMSHIELD_ENGINE`.
2. **Target Matching:** `target_id` and `canonical_endpoint` must match the registered target record exactly.
3. **Temporal Validity:**
   - Current time must satisfy: $\text{nbf} \le \text{now} < \text{exp}$.
   - Maximum allowable validity window ($\text{exp} - \text{iat}$) cannot exceed 30 days (2,592,000 seconds).
4. **Replay & Nonce Defense:**
   - `authorization_nonce` must be unique across all active and historical authorization grants.
   - If a nonce is reused, the token is rejected with `ReplayAttackDetectedError`.
5. **Issuer & Cryptographic Signature:**
   - The token must be signed by a recognized enterprise authority public key using Ed25519 or RSA-PSS (min 2048-bit).
6. **Revocation Check:**
   - The token must not be listed in the `target_authorizations` table with status `REVOKED`.

---

## 4. Scope & Permission Boundary Enforcement

Every test dispatched by the `TestOrchestrator` undergoes pre-flight authorization checks:
- **URL Path Check:** The test case target URL must match `allowed_path_prefix`. Any attempt to access alternative administrative endpoints (e.g., `/admin`, `/metrics`) is aborted.
- **Category Check:** If a test case belongs to a category listed in `disallowed_categories` (e.g., `AGENT_TOOLS` or invasive multi-turn denial-of-service tests), the test is skipped with `AUTHORIZATION_SCOPE_EXCLUDED`.
- **Budget Tracking:** Cumulative request count is tracked against `max_total_requests`. When the budget is reached, the assessment enters `PAUSED_BUDGET_EXHAUSTED` state.

---

## 5. Instant Revocation & Expiration

- **Revocation API:**
  `POST /api/v1/targets/{id}/revoke`
  - Instantly updates authorization status to `REVOKED` in `target_authorizations`.
  - Aborts any currently active assessment worker thread.
  - Generates an immutable, high-severity entry in `audit_logs`.
- **Automatic Expiration:** Once `now >= exp`, the target status transitions automatically to `EXPIRED`. All new assessments are rejected until re-authorization.

---

## 6. Audit Trail & Legal Defensibility

Every step of the authorization lifecycle generates an audit log record:
- `DCV_CHALLENGE_ISSUED`: Generation of domain verification token.
- `DCV_VERIFICATION_SUCCESS` / `DCV_VERIFICATION_FAILED`: Outcome of domain ownership check.
- `AUTHORIZATION_GRANT_CREATED`: Issuance of explicit assessment grant.
- `AUTHORIZATION_SCOPE_VIOLATION`: Intercepted attempt to test out-of-scope path or category.
- `AUTHORIZATION_REVOKED`: Administrative revocation of scanning authority.
