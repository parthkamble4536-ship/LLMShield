# LLMShield Phase 10 Stage 1: Network & Port Security Audit

**Milestone:** Phase 10 — Stage 1 (Windows Docker Deployment & Runtime Verification)  
**Date:** November 2026  
**Auditor:** Principal DevSecOps Engineer & Enterprise Security Auditor  
**Result:** **PASS** (Strict network segmentation verified; zero unwanted port exposure)  

---

## 1. Network Architecture & Topology

LLMShield implements strict network segmentation across two bridge networks:

```
[Host Interface (0.0.0.0 / 127.0.0.1)]
       │
       │ Host Port 8000 (HTTP / Ingress)
       ▼
+─────────────────────────────────────────────────────────────────────────────+
| Container: llmshield-api                                                    |
| Attached to: internal-net & egress-net                                      |
+─────────────────────────────────────────────────────────────────────────────+
       │                                                      │
       │ (internal-net: Internal Bridge)                      │ (egress-net)
       ▼                                                      ▼
+──────────────────────────────+             +────────────────────────────────+
| Container: llmshield-db      |             | Outbound Security Probes       |
| PostgreSQL (Port 5432)       |             | (Authorized External Targets)  |
| NO HOST PORT MAPPING         |             +────────────────────────────────+
+──────────────────────────────+
       ▲
       │ (internal-net: Internal Bridge)
+──────────────────────────────+
| Container: llmshield-redis   |
| Redis (Port 6379)            |
| NO HOST PORT MAPPING         |
+──────────────────────────────+
```

---

## 2. Port Exposure Audit on Host

Live container status (`docker ps --filter "name=llmshield"`):
```
CONTAINER ID   IMAGE                     STATUS                    PORTS
f124e6872d42   llmshield-llmshield-api   Up 15 minutes (healthy)   0.0.0.0:8000->8000/tcp, [::]:8000->8000/tcp
3ebe2f928461   postgres:16-alpine        Up 15 minutes (healthy)   5432/tcp
1274e08f0d43   redis:7-alpine            Up 15 minutes (healthy)   6379/tcp
```

### Host Listening Port Audit
Inspection via PowerShell `Get-NetTCPConnection`:
- **Port 8000 (API):** Bound and listening on host (Expected).
- **Port 5432 (PostgreSQL):** **NOT BOUND** on host (Verified).
- **Port 6379 (Redis):** **NOT BOUND** on host (Verified).

**Security Finding:** Neither PostgreSQL nor Redis can be accessed from outside the Docker host or by other local applications running on Windows. Access is restricted exclusively to containers attached to `llmshield_internal-net`.

---

## 3. Network Segmentation & Isolation Inspection

Inspection of `docker network inspect llmshield_internal-net`:
```json
{
  "Name": "llmshield_internal-net",
  "Driver": "bridge",
  "Scope": "local",
  "Internal": true,
  "Subnet": "172.18.0.0/16",
  "Containers": {
    "llmshield-redis": "172.18.0.3/16",
    "llmshield-db": "172.18.0.2/16",
    "llmshield-api": "172.18.0.4/16"
  }
}
```

### Key Architectural Controls:
1. **`Internal: true`:** Prevents external ingress and egress on the database tier. PostgreSQL and Redis cannot establish outbound connections or receive inbound external connections.
2. **Dual-Homed API:** `llmshield-api` is attached to `internal-net` for database/cache communication, and `egress-net` to reach authorized target endpoints when executing security assessments.
3. **SSRF Mitigation:** Target adapters enforce private IP blocking, domain resolution validation, and schema restrictions preventing probe attacks against `internal-net`.
