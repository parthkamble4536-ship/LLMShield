# LLMShield — Defect Register & Milestone Plan

**Audit Date:** 2026-12-26  
**Baseline Commit:** `51c9c785abb417564caed49762822d99a3d1f327`  
**CI/CD Check (`.github/workflows/`):** No `.github/workflows/` directory exists in repository; no existing CI pipeline checks exist to disrupt.

---

## Defect Register

| Defect ID | Severity | Module | Summary | Root Cause | Target Milestone |
|---|---|---|---|---|---|
| **DEF-001** | **P0** | Security / Reports | Raw JWT bearer token exposed in URL query strings (`?token=...&org_id=...`) for report links/downloads (CWE-598). | `deps.py` accepted `token`/`org_id` query parameters and `app.js` built query-authenticated URLs. | Milestone 1 |
| **DEF-002** | **P1** | PDF Generation | `render_pdf()` raises `ValueError: paraparser: syntax error` on findings/targets containing `<`, `>`, `&`. | ReportLab `Paragraph(...)` parses RML/XML and dynamic strings in `pdf.py` were not XML-escaped. | Milestone 2 |
| **DEF-003** | **P1** | Auth / Session Race | Early unauthenticated requests returning `401` after `login()` wipe newly stored `this.token`; `/favicon.ico` returns 404. | `api.js` unconditionally calls `this.clearSession()` on any `401` response without matching the failed request's token; `index.html` lacks inline icon. | Milestone 1 |
| **DEF-004** | **P1** | Advisory & Reports Integration | Gemini advisory click fails (`404` on `/api/v1/advisory/findings/{id}`); Advisory status shows blank model; HTML/PDF reports omit generated advisories. | Wrong URL & field (`force_regenerate` vs `force_refresh`) in `api.js`; `app.js` reads `status.model` vs `status.configured_model`; `reporting/service.py`/`html.py`/`pdf.py` read wrong JSON keys. | Milestone 2 |
| **DEF-005** | **P1** | Organizations & Tenancy | No org details/edit endpoint or GUI; empty form silently submits `'Default Organization'`; duplicate slug silently mutates; modal retains stale values on cancel. | Missing `GET/PATCH /organizations/{id}`; missing client validation & reset in `app.js`; missing Org Workspace panel. | Milestone 3 |
| **DEF-006** | **P1** | Replay & Regression | "Run Regression Campaign" button is a fake toast stub; `api.js` hits nonexistent replay/regression URLs. | Placeholder `onclick="window.showToast(...)"` in `index.html`; missing list endpoints & real UI wiring. | Milestone 5 |
| **DEF-007** | **P1** | Target Governance | Register Target offers invalid `HTTP_JSON`/`ANTHROPIC_COMPATIBLE` types (`422` failure); Targets table hardcodes `AUTHORIZED` badge; silent empty defaults; wrong `revoke` URL. | Mismatch between `index.html` options and `TargetCreateRequest`/`ExecutionEngine`; missing live `authorization_status`; missing Edit/Delete/Validate/Revoke actions. | Milestone 4 |
| **DEF-008** | **P2** | Findings & Assessments UX | Findings Explorer only checks `recent_assessments[0]` with no assessment selector/filter/search; Assessments omits Target Name, execution inspector, cancel, and double-click guards. | Hardcoded `assessments[0]` in `load_findings()`; minimal table rendering and missing button disable/loading guards in `app.js`. | Milestone 5 |
| **DEF-009** | **P2** | Audit Logs & Dead Nav | `app.js` lists nonexistent `users`/`settings` views while real Audit Logs & Test Suites endpoints lack UI. | Unused entries in `titles` map; no UI panel for `GET /api/v1/audit-logs/` or `GET /api/v1/test-suites/`. | Milestone 5 |
| **DEF-010** | **P3** | UI/UX & Responsiveness | Modals lack `Escape`/backdrop close and focus management; layout lacks responsive breakpoints below `960px`. | Missing modal keyboard/backdrop listeners & `@media` CSS rules in `dashboard.css`. | Milestone 5 |

---

## Execution Milestones

1. **Milestone 1 (`fix(auth): remove JWT query token auth and fix session race + favicon`)** — DEF-001, DEF-003
2. **Milestone 2 (`fix(reports): XML-escape PDF paragraphs and repair advisory integration`)** — DEF-002, DEF-004
3. **Milestone 3 (`feat(organizations): add org details/edit API, validation, and isolation verification`)** — DEF-005
4. **Milestone 4 (`fix(targets): align adapters, expose real authorization status, and wire CRUD/actions`)** — DEF-007
5. **Milestone 5 (`feat(workflows): implement live replay/regression, findings filters, audit logs, and UX polish`)** — DEF-006, DEF-008, DEF-009, DEF-010
6. **Milestone 6 (`docs(audit): complete Windows Docker & local verification, regression suite, and acceptance report`)** — Full Docker + Local Windows runtime, Stage L/M/20 final acceptance
