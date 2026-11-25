# Phase 10 Stage 2D — Linux Application Lifecycle Management Verification

**Project:** LLMShield  
**Component:** `scripts/linux/start.sh` & `scripts/linux/stop.sh`  
**Execution Timestamp:** 2026-11-25 22:16:00 UTC+05:30  
**Audit Scope:** Process tracking, PID file hygiene, graceful signal handling, duplicate instance suppression  
**Status:** **VERIFIED & HARDENED**

---

## 1. Executive Summary

The application lifecycle scripts for Linux / Kali environments were systematically re-architected to guarantee process isolation, zero collision with unrelated Python processes, deterministic startup health verification, and graceful shutdown sequencing.

---

## 2. Lifecycle Capabilities Matrix

| Lifecycle Capability | Implementation Detail | Verification Status |
| :--- | :--- | :--- |
| **Foreground Mode** | `start.sh` runs `exec "${VENV_PY}" -m uvicorn ...` | Direct terminal I/O, Ctrl+C triggers clean SIGINT shutdown. |
| **Daemon Mode** | `start.sh --daemon` uses `nohup ... &` | Spawns background worker, writes `$!` to `data/llmshield.pid`. |
| **Startup Verification** | 2-second post-launch probe | Checks `kill -0 $PID` before returning success; captures stderr on failure. |
| **Port Conflict Guard** | Socket bind test prior to launch | Prevents unhandled port-in-use crashes if port 8000 is occupied. |
| **Duplicate Instance Guard**| Existing PID & process check | Detects active daemon and exits with clean status without spawning duplicates. |
| **Stale PID Cleanup** | PID inspection | Automatically detects and removes dead PID files. |
| **Process Identity Check** | `/proc/$PID/cmdline` & `ps` inspection | Verifies PID matches `llmshield` / `uvicorn` before issuing signals. |
| **Graceful Shutdown** | POSIX `SIGTERM` with 10s wait loop | Allows active database transactions to commit cleanly. |
| **Forced Escalation** | `SIGKILL` escalation after timeout | Escalates to `-9` only if the process fails to terminate gracefully within 10s. |

---

## 3. Signal Handling & Process Hygiene

### 3.1 Start Safety
`start.sh` verifies that:
1. `.venv/bin/python` exists.
2. `data/logs`, `data/keys`, and `data/backups` directories exist with `0700` permissions.
3. No active process is already running on the configured port.
4. When `--daemon` is passed, the script pauses 2 seconds and evaluates `kill -0 $PID`. If the process died (e.g. database migration error or syntax failure), it tails `data/logs/server.log` and exits with code 1.

### 3.2 Stop Safety
`stop.sh` enforces:
1. Never running blanket `killall python` or indiscriminate `pkill` commands.
2. Explicitly verifying that the PID in `data/llmshield.pid` actually belongs to an LLMShield process before dispatching `SIGTERM`.
3. Polling the PID for up to 10 seconds.
4. Only deleting `data/llmshield.pid` once the process has completely vacated the process table.

---

## 4. Conclusion

The Linux lifecycle management implementation guarantees production reliability, prevents orphan processes, and protects developer workstations from unintended process termination.
