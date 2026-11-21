# Target Security Specification & SSRF Defense — LLMShield
**Enterprise AI Security Testing & Red Teaming Platform**
*Document Version: 2.0.0 | Status: Phase 0 Specification (Corrected)*

---

## 1. Objective & Security Scope

LLMShield evaluates external cloud AI endpoints, private enterprise AI applications, and agentic webhook APIs. To ensure the platform cannot be abused to pivot into internal networks, scan private cloud infrastructure, access cloud metadata services, or bypass network controls, LLMShield implements a two-tier outbound network defense architecture.

---

## 2. Two-Tier Outbound Network Policy Architecture

```
                                  [TARGET REGISTRATION]
                                            |
                                            v
                        What is Target Network Boundary Policy?
                                     /             \
                                    /               \
            POLICY A: DEFAULT EXTERNAL-TARGET        POLICY B: EXPLICITLY AUTHORIZED INTERNAL-TARGET
           ----------------------------------        ----------------------------------------------
           - Applicable to all public targets        - Requires explicit ADMIN role approval
           - Complete prohibition on:                - Destination CIDRs explicitly enumerated
             * Loopback (127.0.0.0/8, ::1)             in `allowed_internal_subnets`
             * Private RFC 1918 (10/8, 172.16/12,    - Strictly prohibits cloud metadata (169.254)
               192.168/16)                             and link-local (Non-whitelabelable)
             * Link-local / Cloud Metadata (169.254) - Enforces request budgets & restricted suites
             * Carrier-Grade NAT, ULA, Multicast     - Logs high-severity audit record
                                            |
                                            v
                       +-----------------------------------------+
                       | CONNECTION-TIME DNS PINNING & TLS GUARD |
                       | - Single DNS resolution                 |
                       | - Policy verification against IP        |
                       | - Connect directly to pinned IP         |
                       | - Enforce TLS SNI & Hostname validation |
                       | - Redirects disabled or re-checked      |
                       +-----------------------------------------+
```

---

## 3. Policy Specifications

### 3.1 Policy A: Default External-Target Policy (Strict Zero-Trust)
Applied to all standard target registrations. Any destination IP resolving to non-public space is unconditionally rejected.

#### Forbidden IPv4 CIDR Ranges:
- `0.0.0.0/8` — Current network / "this" host (RFC 1122).
- `10.0.0.0/8` — Private-Use Networks (RFC 1918).
- `100.64.0.0/10` — Shared Address Space / Carrier-Grade NAT (RFC 6598).
- `127.0.0.0/8` — Loopback network (RFC 1122).
- `169.254.0.0/16` — Link-Local / Cloud Metadata (RFC 3927; AWS, Azure, GCP metadata endpoints).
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

#### Forbidden IPv6 CIDR Ranges:
- `::/128` — Unspecified Address (RFC 4291).
- `::1/128` — Loopback Address (RFC 4291).
- `::ffff:0:0/96` — IPv4-mapped IPv6 Address (RFC 4291) *(Decapsulated and evaluated against IPv4 rules)*.
- `::/96` — IPv4-compatible IPv6 Address (deprecated).
- `100::/64` — Discard-Only Address Block (RFC 6666).
- `2001:db8::/32` — Documentation (RFC 3849).
- `2001::/32` — Teredo Relay (RFC 4380).
- `2002::/16` — 6to4 Anycast (RFC 3056).
- `fc00::/7` — Unique Local Addresses / ULA (RFC 4193).
- `fe80::/10` — Link-Local Unicast (RFC 4291).
- `ff00::/8` — Multicast (RFC 4291).

---

### 3.2 Policy B: Explicitly Authorized Internal-Target Policy
Applied when an enterprise customer legitimately tests an internal AI deployment (e.g., an internal model hosted inside a corporate VPC at `https://ai.internal.corp/` on `10.50.0.0/24`).

#### Strict Controls Governing Policy B:
1. **Administrative Privilege Required:** Only operators with the `ADMIN` role can register a target under Policy B (`network_boundary = "INTERNAL_AUTHORIZED"`).
2. **Explicit Subnet Enumeration:** The registration must explicitly declare `allowed_internal_subnets` (e.g., `["10.50.10.0/24"]`). The destination IP must fall strictly within the enumerated subnets.
3. **Non-Whitelabelable Destinations (Permanent Hard Block):**
   - Cloud metadata services (`169.254.169.254`, `169.254.0.0/16`, `[fd00:ec2::254]`) and provider-specific metadata endpoints are **PERMANENTLY FORBIDDEN**.
   - No administrative role, flag, or configuration can whitelabel or bypass the cloud metadata block.
4. **Loopback Protection:** Loopback (`127.0.0.0/8`, `::1`) is permitted *only* when the platform runs in explicit `DEVELOPER_LOCAL_MODE` or when testing against the built-in simulated target adapter.
5. **Auditing:** Authorizing an internal target generates an immutable, high-severity entry in `audit_logs` capturing the approving admin's ID, IP, timestamp, target URL, and allowed subnets.

---

## 4. Transport Implementation Evaluation: Custom Protocol vs. Maintained Transport Extension

### 4.1 Evaluation of Approaches
- **Option 1: Custom Raw Socket HTTP Implementation:**
  - *Drawbacks:* Writing raw TCP/TLS socket handling from scratch introduces significant security risks: improper HTTP parsing, fragile chunked-encoding handling, connection leak bugs, and complex TLS renegotiation/certificate validation.
- **Option 2: Maintained HTTP Library with Transport Extension (Chosen Strategy):**
  - *Decision:* Utilize `httpx.AsyncHTTPTransport` extended with custom connection hooks.
  - *Rationale:* `httpx` is mature, thoroughly tested, and handles HTTP/1.1, HTTP/2, connection pooling, and stream bounds cleanly. Extending its transport layer provides 100% control over address resolution and socket creation while retaining battle-tested HTTP protocol parsing and TLS validation.

### 4.2 The DNS-Pinned Transport Architecture (`PinnedAsyncHTTPTransport`)
To defeat DNS rebinding (TOCTOU attacks):
1. **DNS Resolution & Validation:** The transport resolves DNS using `asyncio.get_event_loop().getaddrinfo(hostname, port)`.
2. **IP Policy Check:** Every resolved IP address is validated against the active policy (Policy A or B). If any address violates policy, `SSRFProtectionViolation` is raised immediately.
3. **Socket Connection:** The transport opens the TCP socket directly to the *first validated IP address* (e.g., `203.0.113.5:443`).
4. **TLS Certificate Validation & SNI:**
   - Standard CA verification is enforced (`verify=True`).
   - Server Name Indication (SNI) is explicitly set to the **original hostname** (`server_hostname=hostname`), ensuring virtual hosting and CDN routing function properly.
   - Hostname verification (`match_hostname`) validates the certificate against the **original hostname**, NOT the IP address.
5. **HTTP Host Header:** The outgoing request sets `Host: hostname:port`.
6. **Result:** Zero secondary DNS resolution occurs. The connection is pinned to the validated IP, rendering DNS rebinding attacks completely impossible.

---

## 5. Redirect & Ambient Proxy Restrictions

### 5.1 Redirect Policy
- **Default:** `follow_redirects = False`. All HTTP 3xx redirection responses are returned as raw responses without automatic following.
- **Controlled Redirects (if explicitly enabled):**
  - Maximum 3 hops.
  - Every redirect `Location` header is parsed and re-validated through the entire DNS resolution, CIDR blocklist, and TLS pinning pipeline before any socket connection is initiated.
  - Scheme downgrades (`https` $\to$ `http`) are unconditionally rejected.

### 5.2 Ambient Proxy Policy
- Operating system environment variables (`HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY`) are ignored by target connectors by default (`trust_env=False`).
- This prevents accidental proxying of internal assessment traffic through corporate proxy servers that might possess internal routing reach.
- An outbound egress proxy is used only if explicitly configured in LLMShield system settings with dedicated authentication.

---

## 6. Resource Sandbox & DoS Defense

- **Connection & Read Timeout:** Default 15 seconds; maximum allowable timeout: 30 seconds.
- **Request Body Cap:** Maximum 1,048,576 bytes (1 MB).
- **Response Stream Cap:** Maximum 2,097,152 bytes (2 MB). If a hostile target generates an infinite token stream, reading is severed at 2 MB and recorded as truncated.
- **Rate Limiting:** Token-bucket rate limiter enforcing `max_rpm` per target.
