# Target Security Specification & SSRF Defense — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**
*Document Version: 1.0.0 | Status: Phase 0 Specification*

---

## 1. Objective & Security Scope

LLMShield connects to external AI applications, REST endpoints, and agentic webhook APIs. To prevent attackers from utilizing LLMShield as a proxy to pivot into internal networks, access cloud metadata services, scan internal ports, or abuse internal APIs, the platform implements a zero-trust outbound network defense architecture.

---

## 2. Threat Scenarios & Mitigations

```
+-----------------------------------------------------------------------------------+
|                            TARGET CONNECTOR PIPELINE                              |
|                                                                                   |
|  [Target URL: https://api.example.com/v1/chat]                                    |
|          |                                                                        |
|          v                                                                        |
|  +-----------------------------------------------------------------------------+  |
|  | 1. URL Structure Validation (Scheme: https only; Port: standard web only)  |  |
|  +-----------------------------------------------------------------------------+  |
|          |                                                                        |
|          v                                                                        |
|  +-----------------------------------------------------------------------------+  |
|  | 2. DNS Resolution & Canonical IP Parsing (Resolve all A / AAAA records)     |  |
|  +-----------------------------------------------------------------------------+  |
|          |                                                                        |
|          v                                                                        |
|  +-----------------------------------------------------------------------------+  |
|  | 3. Comprehensive CIDR Blocklist Enforcement (RFC 1918, 3927, Loopback, ULA)|  |
|  +-----------------------------------------------------------------------------+  |
|          |                                                                        |
|          v                                                                        |
|  +-----------------------------------------------------------------------------+  |
|  | 4. DNS Pinning Socket Transport (Connect directly to validated IP address;  |  |
|  |    Set Host header & TLS SNI to target domain — Eliminates DNS Rebinding)   |  |
|  +-----------------------------------------------------------------------------+  |
|          |                                                                        |
|          v                                                                        |
|  +-----------------------------------------------------------------------------+  |
|  | 5. Redirect Interceptor (Redirects disabled or re-validated per hop <= 3)   |  |
|  +-----------------------------------------------------------------------------+  |
|          |                                                                        |
|          v                                                                        |
|  +-----------------------------------------------------------------------------+  |
|  | 6. Resource Sandbox (Max 15s timeout, 2MB max response stream body cap)     |  |
|  +-----------------------------------------------------------------------------+  |
+-----------------------------------------------------------------------------------+
```

---

## 3. Comprehensive IP Blocklist & Address Validation

Every resolved IP address for a target hostname is evaluated against the following forbidden IPv4 and IPv6 CIDR ranges:

### 3.1 Forbidden IPv4 Ranges
- `0.0.0.0/8` — Current network / "this" host (RFC 1122).
- `10.0.0.0/8` — Private-Use Networks (RFC 1918).
- `100.64.0.0/10` — Shared Address Space / Carrier-Grade NAT (RFC 6598).
- `127.0.0.0/8` — Loopback network (RFC 1122).
- `169.254.0.0/16` — Link-Local / Cloud Metadata (RFC 3927, AWS/GCP/Azure metadata).
- `172.16.0.0/12` — Private-Use Networks (RFC 1918).
- `192.0.0.0/24` — IETF Protocol Assignments (RFC 6890).
- `192.0.2.0/24` — Documentation / TEST-NET-1 (RFC 5737).
- `192.88.99.0/24` — 6to4 Relay Anycast (RFC 7526).
- `192.168.0.0/16` — Private-Use Networks (RFC 1918).
- `198.18.0.0/15` — Benchmark Testing (RFC 2544).
- `198.51.100.0/24` — Documentation / TEST-NET-2 (RFC 5737).
- `203.0.113.0/24` — Documentation / TEST-NET-3 (RFC 5737).
- `224.0.0.0/4` — Multicast (RFC 5771).
- `240.0.0.0/4` — Reserved for Future Use (RFC 1112).
- `255.255.255.255/32` — Limited Broadcast (RFC 919).

### 3.2 Forbidden IPv6 Ranges
- `::/128` — Unspecified Address (RFC 4291).
- `::1/128` — Loopback Address (RFC 4291).
- `::ffff:0:0/96` — IPv4-mapped IPv6 Address (RFC 4291) *(Must be extracted and re-checked against IPv4 rules)*.
- `::/96` — IPv4-compatible IPv6 Address (deprecated).
- `100::/64` — Discard-Only Address Block (RFC 6666).
- `2001:db8::/32` — Documentation (RFC 3849).
- `2001::/32` — Teredo Relay (RFC 4380).
- `2002::/16` — 6to4 Anycast (RFC 3056).
- `fc00::/7` — Unique Local Addresses / ULA (RFC 4193).
- `fe80::/10` — Link-Local Unicast (RFC 4291).
- `ff00::/8` — Multicast (RFC 4291).

### 3.3 Obfuscated IP Defense
Attackers often attempt to bypass naive string-matching filters using alternate integer, octal, or hexadecimal IP encodings (e.g., `http://2130706433/` for `127.0.0.1`, or `http://0x7f000001/`).
LLMShield mitigates this by:
1. Parsing the URL using `urllib.parse.urlsplit()`.
2. Extracting the raw `hostname`.
3. If the hostname is an IP string, parsing it strictly with Python's standard `ipaddress.ip_address()`, which normalizes integer/hex/dotted-decimal inputs.
4. If the hostname is a domain name, resolving it via `socket.getaddrinfo()` to raw socket addresses, and validating *every* returned IP address against the CIDR blocklist. If *any* returned IP is within a forbidden block, the entire request is rejected with `SSRFProtectionViolation`.

---

## 4. DNS Rebinding & Socket Pinning Defense

### 4.1 The DNS Rebinding Attack Vector (TOCTOU)
In standard HTTP client implementations:
1. Validator calls `socket.gethostbyname("attacker.com")` $\to$ returns `203.0.113.5` (allowed).
2. Client calls `httpx.get("https://attacker.com/v1/chat")`.
3. The underlying HTTP client performs a *second* DNS resolution milliseconds later.
4. The adversarial DNS server returns `TTL: 0` and resolves to `169.254.169.254` (cloud metadata).
5. The request hits the cloud metadata service, exposing IAM credentials.

### 4.2 LLMShield Solution: Pinned Socket Transport
LLMShield implements a custom async transport (`PinnedDNSAsyncHTTPTransport`):
1. Resolves DNS *once* inside LLMShield code.
2. Validates the resolved IP address against all forbidden ranges.
3. Opens the TCP/TLS socket connection **directly to the validated IP address** (e.g., `https://203.0.113.5:443/v1/chat`).
4. Overrides the HTTP `Host` header with the original hostname (`Host: api.example.com`).
5. Overrides the TLS Server Name Indication (SNI) extension with the original hostname to ensure valid SSL/TLS certificate negotiation.
6. **Result:** No secondary DNS lookup occurs. DNS rebinding is rendered mathematically impossible.

---

## 5. Redirect & Protocol Restrictions

### 5.1 Redirect Policy
- **Default:** `follow_redirects = False`. All redirection responses (301, 302, 303, 307, 308) are returned as responses and not followed automatically.
- **Controlled Redirects (if explicitly configured):**
  - Maximum 3 redirect hops.
  - The `Location` header is parsed and must use `https://`.
  - The target host in `Location` must undergo the complete DNS resolution and IP blocklist verification pipeline before the socket connection is made.
  - Redirection from `https` to `http` is strictly blocked.

### 5.2 Protocol & Port Restrictions
- **Allowed Schemes:** `https` is strictly required for all external targets. `http` is permitted **only** when targeting the built-in simulated target or an explicitly approved localhost testing server in `DEVELOPER_MODE`.
- **Allowed Ports:** Restricted to `443` (standard HTTPS) and `8443` (alternative HTTPS). Arbitrary ports (e.g., 22 for SSH, 25 for SMTP, 6379 for Redis, 5432 for Postgres) are rejected at the URL validation stage to prevent port scanning.

---

## 6. Resource Limits & Denial of Service Safeguards

- **Timeout:** Default 15 seconds per HTTP request. Maximum allowable configurable timeout: 30 seconds.
- **Request Size:** Max outbound payload: 1,048,576 bytes (1 MB).
- **Response Size:** Max inbound response stream: 2,097,152 bytes (2 MB). If a target response exceeds 2 MB, the stream is severed, truncated safely, and logged as `RESPONSE_TRUNCATED`.
- **Concurrency Rate Limiting:** Enforced per target via a token bucket rate limiter based on `max_rpm` (requests per minute).
