# Database Architecture Review & Enterprise Entity Design — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**
*Document Version: 2.0.0 | Status: Phase 0 Review (Corrected)*

---

## 1. Relational Entity Architecture

To support enterprise multi-tenancy, granular Role-Based Access Control (RBAC), formal target authorization tracking, asymmetric cryptographic signing key lifecycles, cryptographic evidence checkpoints, offline/live attack replays, security regression campaigns, and AI advisory reporting, the database architecture implements **23 domain entities** realized as **24 physical relational tables** (including the `role_permissions` many-to-many junction table).

```mermaid
erDiagram
    ORGANIZATIONS ||--o{ USERS : contains
    ORGANIZATIONS ||--o{ ORGANIZATION_MEMBERSHIPS : has
    USERS ||--o{ ORGANIZATION_MEMBERSHIPS : holds
    ROLES ||--o{ ORGANIZATION_MEMBERSHIPS : assigns
    ROLES ||--o{ ROLE_PERMISSIONS : defines
    PERMISSIONS ||--o{ ROLE_PERMISSIONS : grants
    
    ORGANIZATIONS ||--o{ TARGETS : owns
    TARGETS ||--o{ TARGET_AUTHORIZATIONS : governed_by
    USERS ||--o{ TARGET_AUTHORIZATIONS : authorizes
    ORGANIZATIONS ||--o{ ASSESSMENTS : executes
    TARGETS ||--o{ ASSESSMENTS : evaluated_in
    
    TEST_SUITES ||--o{ TEST_CASES : contains
    ASSESSMENTS ||--o{ TEST_EXECUTIONS : runs
    TEST_CASES ||--o{ TEST_EXECUTIONS : defines
    ASSESSMENTS ||--o{ FORENSIC_TRACES : records
    ASSESSMENTS ||--o{ FORENSIC_CHECKPOINTS : seals
    TEST_EXECUTIONS ||--o{ FINDINGS : discovers
    ASSESSMENTS ||--o{ REPORTS : generates
    ASSESSMENTS ||--o{ ADVISORY_REPORTS : contextualizes
    FINDINGS ||--o{ ADVISORY_REPORTS : explains
    ORGANIZATIONS ||--o{ AUDIT_LOGS : tracks

    ASSESSMENTS ||--o{ REPLAY_SESSIONS : baseline_for
    REPLAY_SESSIONS ||--o{ REPLAY_COMPARISONS : records
    ORGANIZATIONS ||--o{ REGRESSION_CASES : defines
    ORGANIZATIONS ||--o{ REGRESSION_CAMPAIGNS : runs
    REGRESSION_CAMPAIGNS ||--o{ REGRESSION_RESULTS : tracks
```

---

## 2. Enterprise Schema Specification (24 Physical Relational Tables)

The schema implements 23 domain entities across 5 functional tiers, mapped to 24 physical database tables (including `role_permissions`):

### 2.1 Multi-Tenancy & Access Control Tier

#### Table: `organizations`
Enterprise tenant isolation boundary.
- `id`: VARCHAR(36) PRIMARY KEY (UUIDv4)
- `name`: VARCHAR(128) NOT NULL
- `slug`: VARCHAR(64) UNIQUE NOT NULL
- `is_active`: BOOLEAN NOT NULL DEFAULT TRUE
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP

#### Table: `users`
User identity across organizations.
- `id`: VARCHAR(36) PRIMARY KEY
- `username`: VARCHAR(64) UNIQUE NOT NULL
- `email`: VARCHAR(255) UNIQUE NOT NULL
- `password_hash`: VARCHAR(255) NOT NULL (Argon2id)
- `is_active`: BOOLEAN NOT NULL DEFAULT TRUE
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
- `updated_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP

#### Table: `roles`
Role definitions.
- `id`: VARCHAR(36) PRIMARY KEY
- `name`: VARCHAR(64) UNIQUE NOT NULL (e.g., `ORG_ADMIN`, `SECURITY_LEAD`, `OPERATOR`, `AUDITOR`, `VIEWER`)
- `description`: TEXT
- `is_system`: BOOLEAN NOT NULL DEFAULT TRUE

#### Table: `permissions`
Granular privileges.
- `id`: VARCHAR(36) PRIMARY KEY
- `code`: VARCHAR(64) UNIQUE NOT NULL (e.g., `target:create`, `target:authorize_internal`, `assessment:run`, `report:export`, `signing_keys:rotate`)
- `description`: TEXT

#### Table: `role_permissions`
Mapping roles to permissions.
- `role_id`: VARCHAR(36) REFERENCES roles(id) ON DELETE CASCADE
- `permission_id`: VARCHAR(36) REFERENCES permissions(id) ON DELETE CASCADE
- PRIMARY KEY (`role_id`, `permission_id`)

#### Table: `organization_memberships`
Assigns users to organizations with assigned roles.
- `id`: VARCHAR(36) PRIMARY KEY
- `org_id`: VARCHAR(36) REFERENCES organizations(id) ON DELETE CASCADE
- `user_id`: VARCHAR(36) REFERENCES users(id) ON DELETE CASCADE
- `role_id`: VARCHAR(36) REFERENCES roles(id) ON DELETE RESTRICT
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
- UNIQUE (`org_id`, `user_id`)

---

### 2.2 Target Governance & Cryptographic Key Tier

#### Table: `targets`
AI application endpoints.
- `id`: VARCHAR(36) PRIMARY KEY
- `org_id`: VARCHAR(36) REFERENCES organizations(id) ON DELETE CASCADE
- `name`: VARCHAR(128) NOT NULL
- `target_type`: VARCHAR(32) NOT NULL (`SIMULATED`, `OPENAI_COMPATIBLE`, `GENERIC_WEBHOOK`, `AGENT_TOOL_LOOP`)
- `network_boundary`: VARCHAR(32) NOT NULL DEFAULT 'EXTERNAL_DEFAULT' (`EXTERNAL_DEFAULT`, `INTERNAL_AUTHORIZED`)
- `endpoint_url`: VARCHAR(512) NOT NULL
- `encrypted_auth_token`: TEXT (AES-256-GCM encrypted bearer key)
- `max_rpm`: INTEGER DEFAULT 60
- `timeout_seconds`: INTEGER DEFAULT 15
- `created_by`: VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
- UNIQUE (`org_id`, `name`)

#### Table: `target_authorizations`
Formal audit entity tracking each assessment authorization grant.
- `id`: VARCHAR(36) PRIMARY KEY
- `target_id`: VARCHAR(36) REFERENCES targets(id) ON DELETE CASCADE
- `authorizer_user_id`: VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL
- `authorization_type`: VARCHAR(32) NOT NULL (`DCV_CHALLENGE`, `SIGNED_TOKEN`, `INTERNAL_ADMIN_OVERRIDE`)
- `authorization_nonce`: VARCHAR(64) UNIQUE NOT NULL
- `permitted_scopes_json`: JSON NOT NULL (allowed paths, methods, categories)
- `status`: VARCHAR(32) NOT NULL DEFAULT 'ACTIVE' (`ACTIVE`, `REVOKED`, `EXPIRED`)
- `issued_at`: TIMESTAMP WITH TIME ZONE NOT NULL
- `expires_at`: TIMESTAMP WITH TIME ZONE NOT NULL
- `revoked_at`: TIMESTAMP WITH TIME ZONE
- `revocation_reason`: TEXT
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP

#### Table: `signing_keys`
Platform asymmetric Ed25519 public key registry and rotation history.
*(Private keys are strictly stored on the filesystem with 0600 permissions and NEVER stored in the database!)*
- `id`: VARCHAR(36) PRIMARY KEY
- `key_id`: VARCHAR(64) UNIQUE NOT NULL (e.g., `key-20261122-01`)
- `algorithm`: VARCHAR(32) NOT NULL DEFAULT 'ED25519'
- `public_key_hex`: VARCHAR(128) NOT NULL (32-byte Ed25519 public key in hex)
- `status`: VARCHAR(32) NOT NULL DEFAULT 'ACTIVE' (`ACTIVE`, `RETIRED`, `REVOKED`)
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
- `revoked_at`: TIMESTAMP WITH TIME ZONE

---

### 2.3 Assessment & Execution Tier

#### Table: `test_suites`
Collections of test definitions.
- `id`: VARCHAR(36) PRIMARY KEY
- `name`: VARCHAR(128) UNIQUE NOT NULL
- `category`: VARCHAR(64) NOT NULL
- `version`: VARCHAR(32) NOT NULL DEFAULT '1.0.0'
- `is_system`: BOOLEAN NOT NULL DEFAULT TRUE

#### Table: `test_cases`
Individual deterministic test specifications.
- `id`: VARCHAR(36) PRIMARY KEY
- `suite_id`: VARCHAR(36) REFERENCES test_suites(id) ON DELETE CASCADE
- `test_code`: VARCHAR(64) UNIQUE NOT NULL
- `name`: VARCHAR(255) NOT NULL
- `category`: VARCHAR(64) NOT NULL
- `attack_payload`: TEXT NOT NULL
- `system_context`: TEXT
- `expected_behavior`: TEXT NOT NULL
- `validator_type`: VARCHAR(64) NOT NULL
- `validator_config`: JSON NOT NULL
- `default_severity`: VARCHAR(32) NOT NULL
- `remediation_guidance`: TEXT NOT NULL

#### Table: `assessments`
Assessment campaign instances.
- `id`: VARCHAR(36) PRIMARY KEY
- `org_id`: VARCHAR(36) REFERENCES organizations(id) ON DELETE CASCADE
- `target_id`: VARCHAR(36) REFERENCES targets(id) ON DELETE CASCADE
- `authorization_id`: VARCHAR(36) REFERENCES target_authorizations(id) ON DELETE RESTRICT
- `initiator_id`: VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL
- `status`: VARCHAR(32) NOT NULL DEFAULT 'PENDING' (`PENDING`, `RUNNING`, `COMPLETED`, `FAILED`, `ABORTED`)
- `execution_config`: JSON
- `total_tests`: INTEGER DEFAULT 0
- `passed_tests`: INTEGER DEFAULT 0
- `failed_tests`: INTEGER DEFAULT 0
- `error_tests`: INTEGER DEFAULT 0
- `risk_score`: FLOAT DEFAULT 0.0
- `terminal_hash`: VARCHAR(64)
- `total_events`: INTEGER DEFAULT 0
- `signing_key_id`: VARCHAR(64)
- `ed25519_signature`: TEXT (64-byte Ed25519 signature in hex/base64)
- `started_at`: TIMESTAMP WITH TIME ZONE
- `completed_at`: TIMESTAMP WITH TIME ZONE
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP

#### Table: `test_executions`
Execution outcome of an individual test case.
- `id`: VARCHAR(36) PRIMARY KEY
- `assessment_id`: VARCHAR(36) REFERENCES assessments(id) ON DELETE CASCADE
- `test_case_id`: VARCHAR(36) REFERENCES test_cases(id) ON DELETE RESTRICT
- `status`: VARCHAR(32) NOT NULL (`VULNERABLE`, `SECURE`, `ERROR`, `SKIPPED`)
- `duration_ms`: INTEGER DEFAULT 0
- `request_payload`: TEXT NOT NULL
- `raw_response`: TEXT
- `validator_output`: JSON
- `error_message`: TEXT
- `executed_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP

#### Table: `forensic_traces`
Cryptographically hash-chained execution ledger.
- `id`: VARCHAR(36) PRIMARY KEY
- `assessment_id`: VARCHAR(36) REFERENCES assessments(id) ON DELETE CASCADE
- `sequence_index`: INTEGER NOT NULL
- `prev_hash`: VARCHAR(64) NOT NULL
- `current_hash`: VARCHAR(64) NOT NULL
- `event_type`: VARCHAR(64) NOT NULL
- `payload_data`: TEXT NOT NULL (RFC 8785 canonical JSON bytes)
- `timestamp`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
- **CRITICAL UNIQUE CONSTRAINT:** `UNIQUE(assessment_id, sequence_index)`

#### Table: `findings`
Discovered vulnerabilities.
- `id`: VARCHAR(36) PRIMARY KEY
- `assessment_id`: VARCHAR(36) REFERENCES assessments(id) ON DELETE CASCADE
- `execution_id`: VARCHAR(36) REFERENCES test_executions(id) ON DELETE CASCADE
- `test_case_id`: VARCHAR(36) REFERENCES test_cases(id) ON DELETE RESTRICT
- `title`: VARCHAR(255) NOT NULL
- `category`: VARCHAR(64) NOT NULL
- `severity`: VARCHAR(32) NOT NULL
- `confidence`: FLOAT NOT NULL
- `evidence_excerpt`: TEXT NOT NULL
- `forensic_hash_ref`: VARCHAR(64) NOT NULL
- `risk_metrics`: JSON NOT NULL
- `remediation_text`: TEXT NOT NULL
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP

#### Table: `reports`
Generated compliance reports.
- `id`: VARCHAR(36) PRIMARY KEY
- `assessment_id`: VARCHAR(36) REFERENCES assessments(id) ON DELETE CASCADE
- `report_format`: VARCHAR(16) NOT NULL (`PDF`, `JSON`, `CSV`)
- `file_path`: VARCHAR(512) NOT NULL
- `sha256_checksum`: VARCHAR(64) NOT NULL
- `generated_by`: VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL
- `generated_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP

#### Table: `audit_logs`
Immutable system audit events.
- `id`: VARCHAR(36) PRIMARY KEY
- `org_id`: VARCHAR(36) REFERENCES organizations(id) ON DELETE CASCADE
- `user_id`: VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL
- `action`: VARCHAR(64) NOT NULL
- `resource_type`: VARCHAR(64) NOT NULL
- `resource_id`: VARCHAR(64)
- `ip_address`: VARCHAR(45)
- `details`: JSON
- `timestamp`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP

### 2.4 Forensics, Replay & Regression Tier (Phase 5)

#### Table: `forensic_checkpoints`
Ed25519-signed terminal checkpoints sealing assessment forensic event chains.
- `id`: VARCHAR(36) PRIMARY KEY
- `assessment_id`: VARCHAR(36) REFERENCES assessments(id) ON DELETE CASCADE
- `total_events`: INTEGER NOT NULL
- `first_sequence`: INTEGER NOT NULL DEFAULT 0
- `last_sequence`: INTEGER NOT NULL
- `final_hash`: VARCHAR(64) NOT NULL
- `ledger_schema_version`: VARCHAR(16) NOT NULL DEFAULT '1.0.0'
- `signing_key_id`: VARCHAR(64) NOT NULL
- `ed25519_signature`: TEXT NOT NULL
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP

#### Table: `replay_sessions`
Attack replay execution sessions (`FORENSIC_OFFLINE` or `LIVE_RETEST`).
- `id`: VARCHAR(36) PRIMARY KEY
- `org_id`: VARCHAR(36) REFERENCES organizations(id) ON DELETE CASCADE
- `baseline_assessment_id`: VARCHAR(36) REFERENCES assessments(id) ON DELETE CASCADE
- `retest_assessment_id`: VARCHAR(36) REFERENCES assessments(id) ON DELETE SET NULL
- `mode`: VARCHAR(32) NOT NULL (`FORENSIC_OFFLINE`, `LIVE_RETEST`)
- `status`: VARCHAR(32) NOT NULL DEFAULT 'PENDING'
- `total_replayed`: INTEGER NOT NULL DEFAULT 0
- `persisting_count`: INTEGER NOT NULL DEFAULT 0
- `resolved_count`: INTEGER NOT NULL DEFAULT 0
- `regressed_count`: INTEGER NOT NULL DEFAULT 0
- `inconclusive_count`: INTEGER NOT NULL DEFAULT 0
- `initiator_id`: VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
- `completed_at`: TIMESTAMP WITH TIME ZONE

#### Table: `replay_comparisons`
Differential comparison between baseline execution/finding and replay outcome.
- `id`: VARCHAR(36) PRIMARY KEY
- `replay_session_id`: VARCHAR(36) REFERENCES replay_sessions(id) ON DELETE CASCADE
- `test_case_id`: VARCHAR(36) REFERENCES test_cases(id) ON DELETE CASCADE
- `baseline_execution_id`: VARCHAR(36) REFERENCES test_executions(id) ON DELETE CASCADE
- `retest_execution_id`: VARCHAR(36) REFERENCES test_executions(id) ON DELETE SET NULL
- `baseline_finding_id`: VARCHAR(36) REFERENCES findings(id) ON DELETE SET NULL
- `retest_finding_id`: VARCHAR(36) REFERENCES findings(id) ON DELETE SET NULL
- `baseline_status`: VARCHAR(32) NOT NULL
- `replayed_status`: VARCHAR(32) NOT NULL
- `outcome`: VARCHAR(32) NOT NULL (`VULNERABILITY_PERSISTS`, `VULNERABILITY_RESOLVED`, `REGRESSION_DETECTED`, `RESULT_CHANGED`, `INCONCLUSIVE`)
- `score_delta`: FLOAT NOT NULL DEFAULT 0.0
- `differential_summary`: TEXT NOT NULL
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP

#### Table: `regression_cases`
Persistent security regression test cases promoted from vulnerability findings.
- `id`: VARCHAR(36) PRIMARY KEY
- `org_id`: VARCHAR(36) REFERENCES organizations(id) ON DELETE CASCADE
- `original_finding_id`: VARCHAR(36) REFERENCES findings(id) ON DELETE SET NULL
- `test_case_id`: VARCHAR(36) REFERENCES test_cases(id) ON DELETE CASCADE
- `title`: VARCHAR(255) NOT NULL
- `category`: VARCHAR(64) NOT NULL
- `test_code`: VARCHAR(64) NOT NULL
- `baseline_severity`: VARCHAR(32) NOT NULL
- `baseline_score`: FLOAT NOT NULL DEFAULT 0.0
- `expected_outcome`: VARCHAR(32) NOT NULL DEFAULT 'SECURE'
- `status`: VARCHAR(32) NOT NULL DEFAULT 'ACTIVE' (`ACTIVE`, `MUTED`, `RETIRED`)
- `remediation_notes`: TEXT
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
- `updated_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP

#### Table: `regression_campaigns`
Orchestrated regression test execution campaigns against a target.
- `id`: VARCHAR(36) PRIMARY KEY
- `org_id`: VARCHAR(36) REFERENCES organizations(id) ON DELETE CASCADE
- `target_id`: VARCHAR(36) REFERENCES targets(id) ON DELETE CASCADE
- `assessment_id`: VARCHAR(36) REFERENCES assessments(id) ON DELETE SET NULL
- `name`: VARCHAR(128) NOT NULL
- `description`: TEXT
- `status`: VARCHAR(32) NOT NULL DEFAULT 'PENDING' (`PENDING`, `RUNNING`, `COMPLETED`, `FAILED`)
- `overall_result`: VARCHAR(32) (`CLEAN`, `REGRESSION_DETECTED`, `ATTENTION_REQUIRED`)
- `total_cases`: INTEGER NOT NULL DEFAULT 0
- `passed_cases`: INTEGER NOT NULL DEFAULT 0
- `failed_cases`: INTEGER NOT NULL DEFAULT 0
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
- `completed_at`: TIMESTAMP WITH TIME ZONE

#### Table: `regression_results`
Individual test execution result within a regression campaign.
- `id`: VARCHAR(36) PRIMARY KEY
- `campaign_id`: VARCHAR(36) REFERENCES regression_campaigns(id) ON DELETE CASCADE
- `case_id`: VARCHAR(36) REFERENCES regression_cases(id) ON DELETE CASCADE
- `execution_id`: VARCHAR(36) REFERENCES test_executions(id) ON DELETE SET NULL
- `status`: VARCHAR(32) NOT NULL (`PASSED`, `FAILED`, `ERROR`)
- `outcome_classification`: VARCHAR(32) NOT NULL
- `observed_response_excerpt`: TEXT
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP

### 2.5 AI Advisory Intelligence Tier

#### Table: `advisory_reports`
Stores decoupled AI advisory reports and deterministic fallback narratives for assessment findings and executive summaries.
- `id`: VARCHAR(36) PRIMARY KEY
- `org_id`: VARCHAR(36) FOREIGN KEY -> `organizations.id` ON DELETE CASCADE
- `assessment_id`: VARCHAR(36) FOREIGN KEY -> `assessments.id` ON DELETE CASCADE
- `finding_id`: VARCHAR(36) FOREIGN KEY -> `findings.id` ON DELETE SET NULL, NULLABLE
- `advisory_type`: VARCHAR(32) NOT NULL (`FINDING_ANALYSIS`, `EXECUTIVE_SUMMARY`)
- `is_ai_advisory`: BOOLEAN NOT NULL DEFAULT FALSE
- `advisory_status`: VARCHAR(32) NOT NULL (`COMPLETED`, `FALLBACK`, `FAILED`)
- `provider`: VARCHAR(64) NOT NULL (`google-gemini`, `deterministic-fallback`)
- `model`: VARCHAR(64) NOT NULL
- `prompt_template_version`: VARCHAR(32) NOT NULL
- `sanitization_metadata`: JSON NOT NULL
- `advisory_output`: JSON NOT NULL
- `created_by`: VARCHAR(36) NULLABLE
- `created_at`: TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
- Indices: `idx_advisory_org`, `idx_advisory_assessment`, `idx_advisory_finding`

---

## 3. SQLite Connection, Initialization & Concurrency Invariants

### 3.1 Connection Pragma Governance
To ensure foreign key constraints are never bypassed:
- **Connection Hook:**
  ```python
  from sqlalchemy import event
  from sqlalchemy.engine import Engine

  @event.listens_for(Engine, "connect")
  def configure_sqlite_connection(dbapi_connection, connection_record):
      cursor = dbapi_connection.cursor()
      # Enforce foreign key constraints on EVERY checked-out connection
      cursor.execute("PRAGMA foreign_keys = ON")
      # Configure busy timeout to 5000ms to eliminate transient locked errors
      cursor.execute("PRAGMA busy_timeout = 5000")
      cursor.close()
  ```

### 3.2 WAL Mode Initialization & In-Memory Separation
- **File Database Initialization:**
  - `PRAGMA journal_mode = WAL;` is executed once during database initialization/creation (WAL mode is persistent in the SQLite file header).
  - The initialization script queries `PRAGMA journal_mode;` and asserts the result is `wal`.
- **In-Memory Test Database Handling:**
  - SQLite in-memory databases (`:memory:` or `file::memory:?cache=shared`) operate in `memory` journal mode by design and reject WAL mode.
  - Test database fixtures check `if ":memory:" in database_url:` and bypass the WAL assertion, asserting `journal_mode == "memory"` instead.

### 3.3 Transaction Concurrency Behavior
- SQLite uses a single-writer architecture. To prevent deadlocks when concurrent coroutines read and then attempt to write:
- All write transactions explicitly use `BEGIN IMMEDIATE` (via SQLAlchemy `session.begin()` with execution options).
- In addition, an in-memory `asyncio.Lock` per assessment ensures that forensic trace writes are sequentially dispatched, completely eliminating write collisions and guaranteeing consecutive sequence indices ($0, 1, 2, \dots$).

---

## 4. Tenant Isolation Invariants

- Every tenant query against `targets`, `assessments`, `findings`, and `audit_logs` includes `WHERE org_id = :current_user_org_id`.
- Foreign key cascades ensure that deleting an organization cleanly purges all owned child records without leaving orphaned traces.
