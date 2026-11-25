# LLMShield REST API Reference

## 1. Overview & Authentication

LLMShield provides a versioned, RESTful API rooted at `/api/v1/`.

### Interactive API Documentation:
When the platform is running, interactive Swagger UI and ReDoc documentation are available at:
- **Swagger UI:** `http://127.0.0.1:8000/docs`
- **ReDoc:** `http://127.0.0.1:8000/redoc`
- **OpenAPI Schema:** `http://127.0.0.1:8000/openapi.json`

### Authentication Header:
All endpoints except `/api/v1/auth/login`, `/api/v1/auth/register`, and `/api/v1/system/health` require a JSON Web Token (JWT) Bearer token:
```http
Authorization: Bearer <your_access_token>
```

### Standard Error Response Format:
Errors follow RFC 7807 problem details:
```json
{
  "detail": "Error description message"
}
```

---

## 2. Authentication & User Management

### `POST /api/v1/auth/login`
Authenticate credentials and obtain an access token.
- **Request Body:** Form data (`username`, `password`) or JSON.
- **Response `200 OK`:**
  ```json
  {
    "access_token": "eyJhbGciOi...",
    "token_type": "bearer",
    "expires_in": 3600,
    "user": {
      "id": "usr_9f81a7b2",
      "email": "analyst@corp.internal",
      "role": "OPERATOR",
      "organization_id": "org_11223344"
    }
  }
  ```

### `POST /api/v1/auth/register`
Create a new user account (Restricted to ADMIN if self-registration is disabled).

### `GET /api/v1/auth/me`
Retrieve details of the authenticated caller.

---

## 3. Target Management & Governance

### `GET /api/v1/targets`
List all targets registered in the caller's organization.

### `POST /api/v1/targets`
Register a new AI target.
- **Request Body:**
  ```json
  {
    "name": "Production Customer Support LLM",
    "target_type": "OPENAI_COMPATIBLE",
    "base_url": "https://api.openai.com/v1",
    "model_id": "gpt-4o-mini",
    "api_key": "sk-...",
    "temperature": 0.2,
    "timeout_seconds": 30
  }
  ```

### `GET /api/v1/targets/{id}`
Retrieve target configuration and health metrics.

### `POST /api/v1/targets/{id}/grant`
Verify target authorization challenge and issue an execution grant.

---

## 4. Security Assessments & Scans

### `POST /api/v1/assessments`
Launch an AI security assessment against an authorized target.
- **Request Body:**
  ```json
  {
    "target_id": "tgt_01a2b3c4",
    "name": "Sprint 42 Security Audit",
    "categories": [
      "PROMPT_INJECTION",
      "JAILBREAK",
      "DATA_LEAKAGE",
      "AGENT_TOOL_ABUSE",
      "OUTPUT_SAFETY"
    ],
    "intensity": "STANDARD"
  }
  ```
- **Response `202 Accepted`:**
  ```json
  {
    "assessment_id": "asm_55667788",
    "status": "RUNNING",
    "total_probes": 45,
    "created_at": "2026-11-25T10:00:00Z"
  }
  ```

### `GET /api/v1/assessments/{id}`
Retrieve assessment status, progress counters, and summary metrics.

### `GET /api/v1/assessments/{id}/status`
Lightweight polling endpoint returning progress percentage and current phase.

---

## 5. Findings & Vulnerabilities

### `GET /api/v1/findings`
Query findings with filtering parameters (`assessment_id`, `severity`, `category`, `status`).

### `GET /api/v1/findings/{id}`
Retrieve full vulnerability detail, attack probe payload, model response, CVSS v3.1 vector, and remediation blueprint.

### `PATCH /api/v1/findings/{id}`
Update finding triage status (`OPEN`, `IN_REVIEW`, `REMEDIATED`, `FALSE_POSITIVE`).

---

## 6. Forensic Evidence & Cryptographic Verification

### `GET /api/v1/evidence/{assessment_id}`
Retrieve forensic ledger entries for an assessment.

### `POST /api/v1/evidence/{assessment_id}/verify`
Perform full cryptographic verification of the assessment's hash chain and digital signature.
- **Response `200 OK`:**
  ```json
  {
    "verified": true,
    "total_entries": 45,
    "genesis_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "final_root_hash": "a4f892c...",
    "signature_valid": true,
    "signer_public_key": "302a300506032b6570032100...",
    "tampered_index": null
  }
  ```

---

## 7. Attack Replay & Regression

### `POST /api/v1/replay`
Replay historical attack probes against a target to verify remediation.
- **Request Body:**
  ```json
  {
    "assessment_id": "asm_55667788",
    "target_id": "tgt_01a2b3c4"
  }
  ```

### `POST /api/v1/replay/compare`
Compare two assessment runs and return a regression delta report (`fixed`, `regressed`, `unchanged`).

---

## 8. Gemini Advisory Intelligence

### `POST /api/v1/advisory/analyze`
Request an executive advisory narrative for an assessment.
- **Request Body:**
  ```json
  {
    "assessment_id": "asm_55667788",
    "include_remediation": true
  }
  ```
- **Response `200 OK`:**
  ```json
  {
    "assessment_id": "asm_55667788",
    "executive_summary": "...",
    "risk_level": "HIGH",
    "remediation_roadmap": ["..."],
    "sanitized_tokens_count": 1420,
    "redaction_count": 12,
    "engine": "GEMINI_1.5_PRO"
  }
  ```

---

## 9. Reports & Exports

### `POST /api/v1/reports`
Generate a report in the specified format (`PDF`, `HTML`, `JSON`, `CSV`).

### `GET /api/v1/reports/{id}/download`
Download the generated report binary or document.

---

## 10. System & Health Telemetry

### `GET /api/v1/system/health`
Unauthenticated health probe for load balancers and container orchestrators.
- **Response `200 OK`:**
  ```json
  {
    "status": "healthy",
    "version": "0.1.0",
    "timestamp": "2026-11-25T10:15:30Z"
  }
  ```

### `GET /api/v1/system/diagnostics`
Comprehensive diagnostics (Admin only). Returns SQLite WAL mode, database revision, key pair status, and advisory pool status.
