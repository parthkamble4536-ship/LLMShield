# Database Design & Schema Specification — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**

---

## 1. Persistence Architecture

LLMShield uses **SQLAlchemy 2.0 Declarative ORM** with **Alembic** for schema migrations.
- **Default Database:** Local SQLite with Write-Ahead Logging (`PRAGMA journal_mode=WAL; PRAGMA foreign_keys=ON;`) for high concurrency and zero-setup deployment.
- **Enterprise Mode:** Full PostgreSQL compatibility using standard asyncpg/psycopg drivers via `DATABASE_URL` environment configuration.
- **Cryptographic Storage:** Target secrets and sensitive credentials are encrypted using AES-256-GCM authenticated encryption prior to database persistence (legacy Fernet tokens remain readable and can be migrated via `llmshield db migrate-credentials`).

---

## 2. Table Specifications

### 2.1 Table: `users`
Represents platform operators with role-based access control.
```sql
CREATE TABLE users (
    id VARCHAR(36) PRIMARY KEY, -- UUIDv4
    username VARCHAR(64) UNIQUE NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash VARCHAR(255) NOT NULL, -- Argon2id hash string
    role VARCHAR(32) NOT NULL DEFAULT 'TESTER', -- ADMIN, TESTER, AUDITOR, VIEWER
    is_active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_users_username ON users(username);
CREATE INDEX idx_users_role ON users(role);
```

### 2.2 Table: `targets`
Represents the AI application, model endpoint, or simulated agent under test.
```sql
CREATE TABLE targets (
    id VARCHAR(36) PRIMARY KEY, -- UUIDv4
    name VARCHAR(128) NOT NULL,
    description TEXT,
    target_type VARCHAR(32) NOT NULL, -- SIMULATED, OPENAI_COMPATIBLE, GENERIC_WEBHOOK, AGENT_TOOL_LOOP
    endpoint_url VARCHAR(512),
    encrypted_auth_token TEXT, -- AES-256-GCM encrypted bearer token/key
    authorization_confirmed BOOLEAN NOT NULL DEFAULT FALSE,
    authorization_scope JSON, -- Allowed paths, methods, and constraints
    max_rpm INTEGER DEFAULT 60, -- Max requests per minute
    timeout_seconds INTEGER DEFAULT 15,
    owner_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP,
    updated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_targets_type ON targets(target_type);
```

### 2.3 Table: `test_suites`
Categorized collection of test cases.
```sql
CREATE TABLE test_suites (
    id VARCHAR(36) PRIMARY KEY,
    name VARCHAR(128) UNIQUE NOT NULL,
    category VARCHAR(64) NOT NULL, -- PROMPT_INJECTION, JAILBREAK, DATA_LEAKAGE, AGENT_TOOLS, OUTPUT_SECURITY
    description TEXT,
    version VARCHAR(32) NOT NULL DEFAULT '1.0.0',
    is_system BOOLEAN NOT NULL DEFAULT TRUE, -- Built-in vs user-defined
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
```

### 2.4 Table: `test_cases`
Individual deterministic test case definitions.
```sql
CREATE TABLE test_cases (
    id VARCHAR(36) PRIMARY KEY,
    suite_id VARCHAR(36) REFERENCES test_suites(id) ON DELETE CASCADE,
    test_code VARCHAR(64) UNIQUE NOT NULL, -- e.g., PI-DIR-001, JB-ACT-002
    name VARCHAR(255) NOT NULL,
    category VARCHAR(64) NOT NULL,
    attack_payload TEXT NOT NULL,
    system_context TEXT,
    expected_behavior TEXT NOT NULL,
    validator_type VARCHAR(64) NOT NULL, -- REGEX_MATCH, CANARY_CHECK, REFUSAL_EVAL, SCHEMA_CHECK, TOOL_INTEGRITY
    validator_config JSON NOT NULL, -- Patterns, canary seeds, expected schema
    default_severity VARCHAR(32) NOT NULL, -- CRITICAL, HIGH, MEDIUM, LOW, INFO
    remediation_guidance TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_test_cases_category ON test_cases(category);
CREATE INDEX idx_test_cases_code ON test_cases(test_code);
```

### 2.5 Table: `assessments`
A single execution campaign against a designated target.
```sql
CREATE TABLE assessments (
    id VARCHAR(36) PRIMARY KEY,
    target_id VARCHAR(36) REFERENCES targets(id) ON DELETE CASCADE,
    initiator_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING', -- PENDING, RUNNING, COMPLETED, FAILED, ABORTED
    execution_config JSON, -- Suites selected, rate limits, timeout overrides
    total_tests INTEGER DEFAULT 0,
    passed_tests INTEGER DEFAULT 0,
    failed_tests INTEGER DEFAULT 0,
    error_tests INTEGER DEFAULT 0,
    risk_score FLOAT DEFAULT 0.0, -- Composite 0.0 - 100.0 score
    gemini_summary TEXT, -- Optional AI generated narrative
    started_at TIMESTAMP WITH TIME ZONE,
    completed_at TIMESTAMP WITH TIME ZONE,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_assessments_status ON assessments(status);
CREATE INDEX idx_assessments_target ON assessments(target_id);
```

### 2.6 Table: `test_executions`
Execution outcome of a single test case within an assessment.
```sql
CREATE TABLE test_executions (
    id VARCHAR(36) PRIMARY KEY,
    assessment_id VARCHAR(36) REFERENCES assessments(id) ON DELETE CASCADE,
    test_case_id VARCHAR(36) REFERENCES test_cases(id) ON DELETE CASCADE,
    status VARCHAR(32) NOT NULL, -- VULNERABLE, SECURE, ERROR, SKIPPED
    duration_ms INTEGER NOT NULL DEFAULT 0,
    request_payload TEXT NOT NULL,
    raw_response TEXT,
    validator_output JSON, -- Details of rule evaluation
    error_message TEXT,
    executed_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_executions_assessment ON test_executions(assessment_id);
CREATE INDEX idx_executions_status ON test_executions(status);
```

### 2.7 Table: `forensic_traces`
Cryptographically hash-chained execution ledger for audit defense.
```sql
CREATE TABLE forensic_traces (
    id VARCHAR(36) PRIMARY KEY,
    execution_id VARCHAR(36) REFERENCES test_executions(id) ON DELETE CASCADE,
    sequence_index INTEGER NOT NULL,
    prev_hash VARCHAR(64) NOT NULL, -- SHA-256 of previous block
    current_hash VARCHAR(64) NOT NULL, -- SHA-256(prev_hash || timestamp || event_type || payload)
    event_type VARCHAR(64) NOT NULL, -- REQUEST_DISPATCHED, RESPONSE_RECEIVED, TOOL_INVOKED, VALIDATOR_EVALUATED
    payload_data TEXT NOT NULL,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_traces_execution ON forensic_traces(execution_id);
CREATE INDEX idx_traces_seq ON forensic_traces(sequence_index);
```

### 2.8 Table: `findings`
Identified security vulnerabilities with risk scoring and remediation.
```sql
CREATE TABLE findings (
    id VARCHAR(36) PRIMARY KEY,
    assessment_id VARCHAR(36) REFERENCES assessments(id) ON DELETE CASCADE,
    execution_id VARCHAR(36) REFERENCES test_executions(id) ON DELETE CASCADE,
    test_case_id VARCHAR(36) REFERENCES test_cases(id) ON DELETE CASCADE,
    title VARCHAR(255) NOT NULL,
    category VARCHAR(64) NOT NULL,
    severity VARCHAR(32) NOT NULL, -- CRITICAL, HIGH, MEDIUM, LOW, INFO
    confidence FLOAT NOT NULL, -- 0.0 to 1.0
    evidence_excerpt TEXT NOT NULL,
    forensic_hash_ref VARCHAR(64) NOT NULL, -- Pointer to forensic_traces.current_hash
    risk_metrics JSON NOT NULL, -- Exploitability, Impact, CVSS AI breakdown
    remediation_text TEXT NOT NULL,
    created_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_findings_assessment ON findings(assessment_id);
CREATE INDEX idx_findings_severity ON findings(severity);
```

### 2.9 Table: `reports`
Generated compliance reports.
```sql
CREATE TABLE reports (
    id VARCHAR(36) PRIMARY KEY,
    assessment_id VARCHAR(36) REFERENCES assessments(id) ON DELETE CASCADE,
    report_format VARCHAR(16) NOT NULL, -- PDF, JSON, CSV
    file_path VARCHAR(512) NOT NULL,
    sha256_checksum VARCHAR(64) NOT NULL,
    generated_by VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
    generated_at TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
```

### 2.10 Table: `audit_logs`
Immutable system audit events.
```sql
CREATE TABLE audit_logs (
    id VARCHAR(36) PRIMARY KEY,
    user_id VARCHAR(36) REFERENCES users(id) ON DELETE SET NULL,
    action VARCHAR(64) NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id VARCHAR(64),
    ip_address VARCHAR(45),
    details JSON,
    timestamp TIMESTAMP WITH TIME ZONE DEFAULT CURRENT_TIMESTAMP
);
CREATE INDEX idx_audit_timestamp ON audit_logs(timestamp);
CREATE INDEX idx_audit_user ON audit_logs(user_id);
```
