# LLMShield — Windows Complete Application Feature Inventory (Stage A)

**Audit Date:** 2026-12-26  
**Baseline Commit:** `51c9c785abb417564caed49762822d99a3d1f327` (`main`)  
**Verification Method:** Full static inspection of frontend (`index.html`, `app.js`, `api.js`, `dashboard.css`) + backend (`api/v1/*.py`, `services/*.py`, `reporting/`, `schemas/*.py`) + live headless Microsoft Edge CDP execution + `pytest` baseline (`249 passed`).

---

## 1. Frontend Views & Navigation (`backend/app/static/index.html`, `app.js`)

| Component | Location | Frontend File | Backend Endpoint(s) | DB Dependencies | Expected Behavior | Observed Behavior | Status | Defects |
|---|---|---|---|---|---|---|---|---|
| Sidebar Navigation (9 links) | `.sidebar nav` | `index.html`, `app.js` | Hash routing `#dashboard`..`#reports` | None | Switches `.view-panel` & calls `load_<view>()` | All 9 tabs switch; `titles` object also references nonexistent `users`/`settings` views | PARTIAL | DEF-009 |
| Organization Selector + `+ New Org` | `.top-header` | `index.html`, `app.js`, `api.js` | `GET /api/v1/organizations/`, `POST /api/v1/organizations/` | `Organization`, `OrganizationMembership` | Lists orgs, switches `X-Organization-ID`, opens org modal | Lists & switches orgs; empty/duplicate org validation silently falls back; no view/edit org details | PARTIAL | DEF-005 |
| User Profile Badge & Role Switcher (`authModal`) | `.top-header`, `#authModal` | `index.html`, `app.js`, `api.js` | `POST /api/v1/auth/login`, `GET /api/v1/auth/me` | `User`, `Role`, `OrganizationMembership` | Switches `ORG_ADMIN`, `SECURITY_LEAD`, `AUDITOR` JWT sessions | Works when waited; fast navigation before `checkAuth` completes causes race `401` logout | PARTIAL | DEF-003 |
| Dashboard View (`view-dashboard`) | `#view-dashboard` | `index.html`, `app.js` | `GET /api/v1/dashboard/summary` | `Target`, `Assessment`, `Finding` | 4 KPI cards, 5 severity tiles, Recent Assessments + Findings tables | Renders live data cleanly once authenticated | WORKING | DEF-003 (init race) |
| Targets View (`view-targets`, `registerTargetModal`) | `#view-targets`, `#registerTargetModal` | `index.html`, `app.js`, `api.js` | `GET / POST / PUT / DELETE /api/v1/targets/`, `authorizations`, `revoke`, `validate-connection` | `Target`, `TargetAuthorization` | List/register/validate/edit/delete targets & manage grants | Hardcodes green `AUTHORIZED` badge; dropdown offers unsupported `HTTP_JSON`/`ANTHROPIC_COMPATIBLE`; silent defaults on empty submit; wrong revoke URL | DEFECTIVE | DEF-007 |
| Assessments View (`view-assessments`, `startAssessmentModal`) | `#view-assessments`, `#startAssessmentModal` | `index.html`, `app.js`, `api.js` | `GET / POST /api/v1/assessments/`, `/{id}/start`, `/{id}/cancel`, `/{id}/executions` | `Assessment`, `TargetAuthorization`, `TestCase`, `TestExecution`, `Finding` | Create/run/monitor/cancel assessments; navigate to Report or Ledger | Launches `VULNERABLE`/`MIXED`/`SECURE` & completes; omits target name, lacks cancel/executions details & double-click guard; `Ledger` & `Report` links work | PARTIAL | DEF-008 |
| Findings Explorer (`view-findings`, `consentModal`) | `#view-findings`, `#consentModal` | `index.html`, `app.js`, `api.js` | `GET /assessments/{id}/findings`, `POST /assessments/{id}/findings/{fid}/advisory` | `Finding`, `AdvisoryReport` | Browse findings across assessments, filter/search, trigger Gemini advisory | Only queries `recent_assessments[0]`; clicking Gemini advisory hits 404 `/api/v1/advisory/findings/{id}` | BROKEN | DEF-004, DEF-008 |
| Risk Posture (`view-risk`) | `#view-risk` | `index.html`, `app.js` | `GET /api/v1/dashboard/summary` | `Assessment`, `Finding` | Displays ARS score (0–100) & posture tier | Displays overall ARS KPI gauge cleanly | WORKING | — |
| Forensic Ledger (`view-forensics`) | `#view-forensics` | `index.html`, `app.js`, `api.js` | `GET /forensics/assessments/{id}/traces`, `POST /forensics/assessments/{id}/verify` | `ForensicEvent`, `ForensicCheckpoint`, `SigningKey` | Shows hash-chained blocks & verifies SHA-256 chain + Ed25519 signature | Lists blocks & verifies integrity via toast; pre-selects when clicked from Assessments | WORKING | — |
| Replay & Regression (`view-replay`) | `#view-replay` | `index.html`, `app.js`, `api.js` | `POST /replay/assessments/{id}/offline`, `/live-retest`, `/regression/cases`, `/regression/campaigns/{id}/run` | `ReplaySession`, `ReplayComparison`, `RegressionCase`, `RegressionCampaign` | Execute offline replay, live retest, and regression campaigns | "Run Regression Campaign" button is a fake toast stub (`showToast` only); `api.js` endpoints return 404 | BROKEN (STUB) | DEF-006 |
| Gemini AI Advisory (`view-advisory`) | `#view-advisory` | `index.html`, `app.js` | `GET /api/v1/advisory/status` | Config / env | Displays credentials status, active Gemini model, pool count, fallback status | Active Gemini Model renders blank `""` because JS reads `status.model` instead of `status.configured_model` | DEFECTIVE | DEF-004 |
| Reports & Exports (`view-reports`) | `#view-reports` | `index.html`, `app.js`, `api.js` | `GET /assessments/{id}/report/{html,pdf,json,csv,data}` | `Assessment`, `Target`, `Finding`, `AdvisoryReport`, `ForensicCheckpoint` | Preview HTML & download PDF/HTML/JSON/CSV securely | Downloads pass raw JWT in `?token=` query string (CWE-598); PDF crashes on `<`, `>`, `&` characters; advisory blocks absent in exports | DEFECTIVE | DEF-001, DEF-002, DEF-004 |

---

## 2. Backend Endpoint Summary (`backend/app/api/v1/`)

- **System/Health:** `GET /health`, `GET /readiness`, `GET /api/v1/system/status`, `GET /api/v1/system/public-key`
- **Auth:** `POST /api/v1/auth/register`, `POST /api/v1/auth/login`, `GET /api/v1/auth/me`
- **Organizations:** `POST /api/v1/organizations/`, `GET /api/v1/organizations/`, `POST /api/v1/organizations/{org_id}/members`, `GET /api/v1/organizations/{org_id}/members` *(missing GET single & PATCH update)*
- **Dashboard:** `GET /api/v1/dashboard/summary`
- **Targets & Auth Grants:** `POST/GET /api/v1/targets/`, `GET/PUT/DELETE /api/v1/targets/{id}`, `POST/GET /authorizations`, `POST /authorizations/verify`, `POST /revoke`, `POST /validate-connection`
- **Assessments & Suites:** `POST/GET /api/v1/assessments/`, `GET /{id}`, `POST /{id}/start`, `POST /{id}/cancel`, `GET /{id}/executions`, `GET /{id}/findings`, `GET /{id}/findings/{fid}`, `GET /{id}/security-posture`, `GET /{id}/framework-mappings`, `GET /api/v1/test-suites/`, `/cases`, `/{suite_id}/cases`
- **Reports:** `GET /api/v1/assessments/{id}/report/{data,html,pdf,json,csv}`
- **Forensics:** `GET /api/v1/forensics/assessments/{id}/traces`, `GET /checkpoint`, `POST /verify`, `GET /public-keys`, `GET /evidence/findings/{fid}`
- **Replay & Regression:** `POST /replay/assessments/{id}/{offline,live-retest}`, `GET /replay/sessions/{sid}`, `/comparisons`; `POST/GET /regression/cases`, `POST /regression/campaigns`, `GET /campaigns/{cid}`, `POST /campaigns/{cid}/run` *(missing `GET /replay/sessions` & `GET /regression/campaigns` list endpoints)*
- **Advisory:** `POST /api/v1/assessments/{id}/findings/{fid}/advisory`, `POST /api/v1/assessments/{id}/executive-summary`, `GET /api/v1/advisory/status`
- **Audit Logs:** `GET /api/v1/audit-logs/`
