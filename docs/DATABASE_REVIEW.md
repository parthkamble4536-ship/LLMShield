# Database Architecture Review & Invariant Audit — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**
*Document Version: 1.0.0 | Status: Phase 0 Review*

---

## 1. Overview

This review establishes the database integrity invariants, transactional boundaries, indexing strategies, and lifecycle state machines governing the persistence layer in LLMShield.

---

## 2. Invariant & Foreign Key Governance

### 2.1 SQLite Foreign Key Enforcement
SQLite disables foreign key constraint checking by default. To guarantee relational integrity:
- **Connection Hook:** The SQLAlchemy engine registers an event listener on the `connect` event:
  ```python
  from sqlalchemy import event
  from sqlalchemy.engine import Engine

  @event.listens_for(Engine, "connect")
  def set_sqlite_pragma(dbapi_connection, connection_record):
      cursor = dbapi_connection.cursor()
      cursor.execute("PRAGMA foreign_keys=ON")
      cursor.execute("PRAGMA journal_mode=WAL")
      cursor.execute("PRAGMA synchronous=NORMAL")
      cursor.close()
  ```
- **Verification:** Unit tests assert that attempting to insert a `test_executions` record with a non-existent `assessment_id` raises an `IntegrityError`.

### 2.2 Referential Deletion Actions

| Table | Foreign Key Column | Target Table | Deletion Action | Invariant Rationale |
|---|---|---|---|---|
| `targets` | `owner_id` | `users(id)` | `ON DELETE SET NULL` | Deleting a user must not orphan or delete target definitions needed for compliance records. |
| `assessments` | `target_id` | `targets(id)` | `ON DELETE CASCADE` | Deleting a target removes associated historical assessments. |
| `assessments` | `initiator_id` | `users(id)` | `ON DELETE SET NULL` | Preserves assessment history even if the originating user account is decommissioned. |
| `test_executions` | `assessment_id` | `assessments(id)`| `ON DELETE CASCADE` | Executions are strictly owned by their parent assessment. |
| `test_executions` | `test_case_id` | `test_cases(id)` | `ON DELETE RESTRICT`| Prevents deletion of test cases referenced by historical execution records. |
| `forensic_traces` | `assessment_id` | `assessments(id)`| `ON DELETE CASCADE` | Ledger events are strictly owned by the assessment. |
| `findings` | `assessment_id` | `assessments(id)`| `ON DELETE CASCADE` | Findings are strictly owned by the assessment. |
| `reports` | `assessment_id` | `assessments(id)`| `ON DELETE CASCADE` | Reports are strictly owned by the assessment. |
| `audit_logs` | `user_id` | `users(id)` | `ON DELETE SET NULL` | Audit records are immutable and must survive user deletion. |

---

## 3. Unique Constraints & Index Strategy

### 3.1 Critical Unique Constraints
1. **`users`:** `UNIQUE(username)`, `UNIQUE(email)`.
2. **`targets`:** `UNIQUE(owner_id, name)`.
3. **`test_cases`:** `UNIQUE(test_code)`.
4. **`forensic_traces`:** `UNIQUE(assessment_id, sequence_index)` — **Essential invariant.** Prevents any fork or duplicate sequence number within an assessment's hash chain.

### 3.2 Performance Index Strategy
To support rapid dashboard queries and forensic verification without table scans:
- `idx_forensic_traces_chain`: `(assessment_id, sequence_index ASC)` (used for rapid sequential chain verification).
- `idx_test_executions_lookup`: `(assessment_id, status)` (used for real-time progress counters).
- `idx_findings_severity`: `(assessment_id, severity)` (used for risk scoring and dashboard summary cards).
- `idx_audit_logs_timeline`: `(timestamp DESC)` (used for audit trail pagination).
- `idx_assessments_target_status`: `(target_id, status)` (used to verify if an active assessment is already running on a target).

---

## 4. Atomic Transaction Boundaries

To prevent split-brain states where test execution completes but forensic trace logging fails:
1. **Assessment State Transition:**
   ```
   [BEGIN TRANSACTION]
   Update assessment status (e.g., PENDING -> RUNNING)
   Insert forensic event (EVENT_ASSESSMENT_STARTED)
   Insert audit_log (ASSESSMENT_STARTED)
   [COMMIT TRANSACTION]
   ```
2. **Test Case Completion:**
   ```
   [BEGIN TRANSACTION]
   Insert / Update test_executions record
   Insert forensic_traces event (EVENT_TEST_COMPLETED)
   If status == VULNERABLE:
       Insert findings record
   Update assessment progress counters (passed_tests, failed_tests)
   [COMMIT TRANSACTION]
   ```
3. If any step within the block fails, the entire transaction rolls back, preventing dangling findings or orphaned trace blocks.

---

## 5. Assessment Lifecycle State Machine

Assessments adhere to a strict finite state machine (FSM):

```
               +--------------------------------------+
               |                                      |
               v                                      |
         +-----------+    Start Scan    +-----------+ | Cancel
         |  PENDING  | ---------------> |  RUNNING  | |
         +-----------+                  +-----------+ |
               |                              |       |
               | Cancel                       |       |
               |                              v       v
               |                        +-----------+ |
               +----------------------> |  ABORTED  | |
                                        +-----------+ |
                                              |       |
                               +--------------+-------+
                               |              |
                               v              v
                        +-----------+   +-----------+
                        | COMPLETED |   |  FAILED   |
                        +-----------+   +-----------+
```

### Transition Matrix & Invariants:
- `PENDING` $\to$ `RUNNING`: Valid (worker picks up task).
- `PENDING` $\to$ `ABORTED`: Valid (operator cancels queued assessment).
- `RUNNING` $\to$ `COMPLETED`: Valid (all test cases finished normally).
- `RUNNING` $\to$ `FAILED`: Valid (unrecoverable system or database error).
- `RUNNING` $\to$ `ABORTED`: Valid (operator halts active assessment).
- **Illegal Transitions:**
  - `COMPLETED` $\to$ `RUNNING` (Closed assessments cannot be re-opened; replay creates a *new* assessment).
  - `FAILED` $\to$ `RUNNING` (Failed assessments cannot be re-opened).
  - `ABORTED` $\to$ `RUNNING` (Aborted assessments cannot be resumed).
  - Any illegal transition attempt raises `InvalidStateTransitionError`.

---

## 6. Migration Reversibility Requirements

Every Alembic migration script must satisfy the following criteria:
1. **Symmetric Operations:** For every `op.create_table()` or `op.add_column()` in `upgrade()`, there must be an equivalent `op.drop_table()` or `op.drop_column()` in `downgrade()`.
2. **Deterministic Foreign Key & Index Names:** Explicit naming conventions for all constraints and indexes (e.g., `fk_executions_assessment_id`, `idx_traces_assessment_seq`) to ensure clean dropping on SQLite.
3. **Automated Migration Cycle Test:** The test suite contains an automated test (`test_migrations.py`) that applies all migrations (`alembic upgrade head`), downgrades completely to base (`alembic downgrade base`), and upgrades back to head (`alembic upgrade head`), asserting zero orphaned tables or schema errors.
