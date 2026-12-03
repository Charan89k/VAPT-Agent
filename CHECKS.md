# What each agent tests (per testbed)

Every agent runs the same pipeline: **recon → analyzers → evidence → CVSS v4.0 → CERT-In report + coverage.**
All automated checks produce **Detected** findings only; a human promotes them to **Confirmed** with evidence
via `validation_cli`. Items marked *manual* / *coverage* are attempted and recorded in the **coverage report**,
not counted as findings.

Legend: **F** = can raise a Detected finding · **C** = coverage/corroboration only · **M** = manual step recorded.

---

## Testbed 1 — AI Browser (desktop + server) — `aibrowser-agent`

**Analyzers:** `desktop_static → ghidra → container_scan → docker_exposure → server_http → pairing_flow`

### Static — desktop client (.exe)
| Check | Type | CWE |
|---|---|---|
| Executable identification (type/arch/signature/mitigations) | C | — |
| Not Authenticode-signed | F | CWE-347 |
| Built without ASLR | F | CWE-1419 |
| Built without DEP/NX | F | CWE-119 |
| Built without Control Flow Guard | F | CWE-1419 |
| Hard-coded secrets / credentials in binary | F | CWE-798 |
| Cleartext HTTP endpoint referenced (PKI/CRL URLs filtered out) | F | CWE-319 |
| Use of dangerous API functions (imports) | F | CWE-676 |
| DLL search-order hijack candidate (vs the real install path only) | F | CWE-427 |
| FLOSS / ILSpy corroboration | C | — |

### Static — Ghidra (native)
| Check | Type | CWE |
|---|---|---|
| Ghidra-confirmed dangerous-API cross-references (xref > 0) | F | CWE-676 |

### Container / server posture
| Check | Type | CWE |
|---|---|---|
| Container image CVE scan (Trivy / Syft+Grype) | F/C | — |
| docker-compose: privileged container | F | CWE-250 |
| docker-compose: sensitive host mount (docker.sock, `/`, `/etc`) | F | CWE-668 |
| Search-server binary not signed | F | CWE-347 |
| Search-server binary hard-coded secret | F | CWE-798 |
| Unauthenticated Docker Engine API exposed (loopback probe) | F | CWE-306 |
| Default-credentials check | M | — |

### Dynamic — server HTTP API (benign, non-destructive)
| Check | Type | CWE |
|---|---|---|
| API served over cleartext HTTP | F | CWE-319 |
| Missing HTTP security headers (CSP/HSTS/XCTO/XFO) | F | CWE-693 |
| Sensitive endpoint reachable without authentication | F | CWE-306 |
| Verbose error / stack-trace disclosure | F | CWE-209 |
| Unsanitised reflected input (reflected-XSS candidate) | F | CWE-79 |
| Database error on quote probe (SQLi candidate) | F | CWE-89 |
| Authorization / IDOR (needs two identities) | M | — |
| Session / token strength | M | — |
| Rate limiting | C | — |
| QR-pairing material served without a challenge | F | CWE-306 |
| Pairing-token strength | M | — |

---

## Testbed 2 — ModernPaint (Windows thick client) — `modernpaint-agent`

**Analyzers:** `static → ghidra → filesystem → dependency → network → dynamic → thick_client`

### Static
| Check | Type | CWE |
|---|---|---|
| Not Authenticode-signed | F | CWE-347 |
| Built without ASLR / DEP / CFG | F | CWE-1419 / CWE-119 |
| Hard-coded secrets / credentials | F | CWE-798 |
| Cleartext HTTP endpoint referenced | F | CWE-319 |
| Use of dangerous API functions | F | CWE-676 |
| High-entropy sections (possible packing) | F | CWE-506 |
| Ghidra-confirmed dangerous-API cross-references | F | CWE-676 |

### Filesystem / dependency / network
| Check | Type | CWE |
|---|---|---|
| Application directory writable by a non-privileged user | F | CWE-276 |
| DLL search-order hijacking candidate | F | CWE-427 |
| Outdated / known-vulnerable bundled components | F | CWE-1104 |
| Network service/TLS exposure of in-scope hosts (nmap) | F | CWE-200 |

### Dynamic / thick-client coverage
| Check | Type | CWE |
|---|---|---|
| Runtime behaviour capture (Procmon) — gated | M | — |
| Thick-client ASVS: local storage, entitlement/authorization, insecure file handling, IPC, update channel, memory | C/M | — |

> Note: ModernPaint.exe is a **Kafka client** — dynamic runs need a broker on `localhost:9092` (see the agent README).

---

## Testbed 1 — AI Browser (Android APK) — `aibrowser-apk-agent`

**Analyzers:** `manifest → code → dependency → dynamic`  ·  Standard: OWASP **MASVS/MASTG**

### Static — manifest & packaging
| Check | Type | CWE |
|---|---|---|
| APK identification (package/SDKs/signing) | C | — |
| Debuggable release build (`android:debuggable=true`) | F | CWE-489 |
| Backup allowed (`android:allowBackup`) | F | CWE-530 |
| Cleartext (HTTP) traffic permitted / no network-security-config | F | CWE-319 |
| Signed with v1 scheme only (Janus) | F | CWE-347 |
| Exported components reachable without a permission | F | CWE-926 |
| Requested permissions inventory | C | — |

### Static — code & dependencies
| Check | Type | CWE |
|---|---|---|
| Hard-coded secrets / keys / private keys (DEX/assets sweep) | F | CWE-798 |
| Cleartext HTTP endpoint referenced (PKI URLs filtered) | F | CWE-319 |
| WebView / insecure-API review (needs decompile) | M | — |
| jadx full decompile | C | — |
| Known-vulnerable bundled native libraries | F | CWE-1104 |
| SBOM → CVE (Syft/Grype) | C | — |

### Dynamic — emulator (adb/Frida, benign, opt-in via `adb_serial`)
| Check | Type | CWE |
|---|---|---|
| Install + launch on emulator | C | — |
| Sensitive data written to logcat | F | CWE-532 |
| Sensitive data in cleartext app-private storage (run-as pull) | F | CWE-312 |
| Exported-component reachability (benign `am start`) | C | — |
| App instrumentable at runtime / weak resilience (Frida probe) | F | CWE-919 |
| Network interception (TLS/pinning via mitmproxy/Burp) | M | — |
| QR-pairing / trust flow (app side) | M | — |

---

## Unit tests (pytest) per agent

These are the automated **software** tests that keep each agent correct (run `pytest -q` in the agent folder):

| Agent | Tests |
|---|---|
| `aibrowser-agent` | CVSS v4.0 scoring; scope/broker safety (incl. no basename-only auth, shell-metachar rejection); no auto-promotion; promotion requires human + evidence; self-directory guard; end-to-end 0-Confirmed; Detected-only discovery — **14 passing** |
| `modernpaint-agent` | CVSS engine; scope/broker; end-to-end pipeline incl. Ghidra wiring (skips cleanly) — **11 passing** |
| `aibrowser-apk-agent` | Human-confirm gate; manifest analyzer finding logic; dynamic adb/Frida wiring degrades to coverage when absent; end-to-end 0-Confirmed — **8 passing** |

All three enforce the same invariants: **automated = Detected only**, **Confirmed = human + evidence**,
**coverage ≠ findings**, and **nothing fabricated when a tool/target is absent**.
