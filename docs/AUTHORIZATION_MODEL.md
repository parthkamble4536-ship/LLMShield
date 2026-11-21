# Target Authorization Model & Governance — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**
*Document Version: 1.0.0 | Status: Phase 0 Specification*

---

## 1. Governance Principles

Security testing tools can cause unintended operational disruption or legal exposure if executed against unauthorized systems. LLMShield enforces a strict **Target Authorization Model** based on three core principles:
1. **Explicit Proof of Ownership or Permission:** No non-simulated external endpoint can be scanned without cryptographically verified authorization.
2. **Principle of Least Privilege / Strict Scope Boundaries:** Assessments are confined to explicit approved URL paths, ports, and test categories.
3. **Temporal Bounds & Revocation:** All authorizations carry a mandatory time-to-live (TTL) and can be revoked instantaneously.

---

## 2. Authorization Verification Methods

```
+-----------------------------------------------------------------------------------+
|                        TARGET AUTHORIZATION VERIFICATION                          |
|                                                                                   |
|  [Target Registration: POST /api/v1/targets]                                      |
|          |                                                                        |
|          v                                                                        |
|  Is target_type == "SIMULATED"?                                                   |
|       |                     |                                                     |
|      YES                    NO                                                    |
|       v                     v                                                     |
|  [Auto-Approved       Select Verification Method:                                 |
|   for Local Dev]      1. HTTP Challenge File (/.well-known/llmshield-challenge)   |
|                       2. Signed Cryptographic Authorization Token                 |
|                             |                                                     |
|                             v                                                     |
|                       [Verification Handshake Executed]                           |
|                             |                                                     |
|                      Passes Verification?                                         |
|                        /           \                                              |
|                      YES            NO                                            |
|                       v              v                                            |
|              [Status: VERIFIED]  [Status: PENDING_VERIFICATION (Blocked)]         |
+-----------------------------------------------------------------------------------+
```

### 2.1 Method 1: HTTP Challenge File (`.well-known`)
- **Use Case:** Web-accessible applications and APIs where the security team has access to the web server or static asset hosting.
- **Workflow:**
  1. Operator registers target URL (e.g., `https://ai.example.com/v1/chat`).
  2. LLMShield generates a unique, unguessable cryptographic token:
     $$\text{ChallengeToken} = \text{Hex}(\text{HMAC-SHA256}(K_{\text{system}}, \text{target\_id} \parallel \text{timestamp}))$$
  3. Operator deploys this token as a plain text file at:
     `https://ai.example.com/.well-known/llmshield-challenge.txt`
  4. Operator triggers `POST /api/v1/targets/{id}/verify`.
  5. LLMShield performs an isolated HTTPS GET request (using SSRF-safe DNS pinning transport) to the challenge URL and verifies the token.
  6. Upon successful match, target status is updated to `VERIFIED`.

### 2.2 Method 2: Signed Cryptographic Authorization Token
- **Use Case:** Private enterprise APIs or cloud services where static file hosting is impractical.
- **Workflow:**
  1. The target owner signs a structured JSON authorization payload using an enterprise PKI key or authorized security administrator key:
     ```json
     {
       "target_endpoint": "https://api.example.com/v1/chat/completions",
       "authorized_by": "ciso@example.com",
       "authorized_user_id": "usr-1234-5678",
       "permitted_categories": ["PROMPT_INJECTION", "JAILBREAK", "DATA_LEAKAGE"],
       "max_rpm": 60,
       "max_total_requests": 500,
       "valid_from": "2026-11-22T00:00:00Z",
       "valid_until": "2026-12-22T00:00:00Z"
     }
     ```
  2. Operator submits the token and signature to LLMShield.
  3. LLMShield cryptographically verifies the signature against configured enterprise public keys.

---

## 3. Scope Enforcement

Every target record enforces strict scope boundaries stored in `authorization_scope`:

```json
{
  "allowed_scheme": "https",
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
  ]
}
```

### Scope Boundary Checks:
1. **Endpoint Guard:** Before any HTTP request is dispatched, the orchestrator asserts that the URL matches `allowed_scheme`, `allowed_host`, `allowed_port`, and begins with `allowed_path_prefix`. Any deviation aborts the test with `TargetScopeViolation`.
2. **Category Guard:** If an operator attempts to run an assessment suite that includes tests from a disallowed category (e.g., attempting Agent Tool exploitation against an endpoint authorized only for prompt injection), the orchestrator automatically filters out those test cases and logs a `SCOPE_RESTRICTION_SKIPPED` event.

---

## 4. Request Budgets & Rate Controls

To prevent resource exhaustion or unexpected cloud bills on target systems:
- **`max_rpm` (Requests Per Minute):** Hard ceiling enforced by an asynchronous leaky-bucket rate limiter.
- **`max_total_requests`:** Maximum cumulative requests allowed across a single assessment. If an assessment exceeds this threshold, it is automatically paused.
- **`timeout_seconds`:** Per-request connection and read timeout (default: 15s).

---

## 5. Lifecycle, Expiration & Revocation

- **Time-to-Live (TTL):** Target authorizations have a maximum valid duration of 30 days from verification. After expiration, status automatically transitions to `EXPIRED`, and all assessments are blocked until re-verification.
- **Instant Revocation:** Operators with `ADMIN` or `TESTER` roles can trigger instant revocation via:
  `POST /api/v1/targets/{id}/revoke`
  - Instantly updates status to `REVOKED`.
  - Aborts any currently executing assessment against this target.
  - Logs a high-priority audit record.

---

## 6. Audit Trail

Every authorization lifecycle event generates an append-only entry in `audit_logs`:
- Target registration (`TARGET_CREATED`)
- Challenge issued (`CHALLENGE_ISSUED`)
- Verification attempt (`VERIFICATION_SUCCESS` or `VERIFICATION_FAILED`)
- Target modification (`TARGET_MODIFIED`)
- Target revocation (`TARGET_REVOKED`)
- Target deletion (`TARGET_DELETED`)
