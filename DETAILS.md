# QPSS — Quantum-Proof Systems Scanner

> Scan any server across all protocols and determine its Post-Quantum Cryptography readiness — before "Harvest Now, Decrypt Later" attacks break your encryption.

---

## Table of Contents

- [Overview](#overview)
- [The Threat: Harvest Now, Decrypt Later](#the-threat-harvest-now-decrypt-later)
- [Architecture Diagrams](#architecture-diagrams)
- [Pipeline Deep Dive](#pipeline-deep-dive)
- [PQC Classification System](#pqc-classification-system)
- [Output Formats](#output-formats)
- [Project Structure](#project-structure)
- [Installation](#installation)
- [Usage](#usage)
- [Web UI](#web-ui)
- [Known Limitations & Roadmap](#known-limitations--roadmap)

---

## Architecture Diagrams

All architecture diagrams are rendered as [Mermaid](https://mermaid.js.org/) in [`DIAGRAMS.md`](DIAGRAMS.md). They render natively on GitHub. Covers:

| # | Diagram | Description |
|---|---|---|
| 1 | System Architecture | CLI, Backend, DB, UI component interaction |
| 2 | Endpoint Discovery Flow | nmap → service classification → protocol routing |
| 3 | Scanning Pipeline | TLS/STARTTLS, SSH, Banner paths with tools |
| 4 | Protocol Decision Tree | `scan_target()` routing logic |
| 5 | Data Flow | Target → nmap → pqcscan2 → openssl → CBOM |
| 6 | PQC Classification | 5-category decision tree |
| 7 | CLI vs Web UI | Both produce identical results |
| 8 | SSE Streaming | Real-time scan progress via Server-Sent Events |
| 9 | CBOM Dependency Graph | Service → Protocol → Algorithm → Certificate |
| 10 | Scan State Machine | pending → running → scanning → complete |
| 11 | pqcscan2 Architecture | 8 protocol subcommands, shared TLS core |
| 12 | Deep Research Flow | Subdomain enum + web crawl + full scan |
| 13 | Database Schema | Asset, ScanResult, CBOMDependency, ScanRun, ResearchRun |
| 14 | Web UI Navigation | Page structure and API actions |

---

## Overview

QPSS is a comprehensive security scanning tool that discovers cryptographic assets on remote servers and evaluates their resilience against quantum computing threats. It works across **all major protocols** — not just HTTPS.

| Protocol | Scan Method | Details |
|---|---|---|
| TLS/HTTPS | Direct TLS handshake | Cipher suite, key exchange, cert chain |
| SSH | KEX interception | Key exchange algorithms, host key types |
| SMTP | STARTTLS upgrade | EHLO → STARTTLS → TLS handshake |
| IMAP | STARTTLS upgrade | Capability → STARTTLS → TLS handshake |
| POP3 | STLS upgrade | STLS → TLS handshake |
| FTP | AUTH TLS upgrade | AUTH TLS → PBSZ/PROT → TLS handshake |
| PostgreSQL | SSLRequest binary | 8-byte SSLRequest → TLS handshake |
| MySQL | SSLRequest binary | HandshakeV10 → SSLRequest → TLS handshake |

QPSS produces **Cryptographic Bill of Materials (CBOM)** in two formats:
- **CERT-In SRS CBOM v1.0** — Indian government compliance standard
- **CycloneDX 1.7** — International standard with `cryptoProperties`

---

## The Threat: Harvest Now, Decrypt Later

Nation-state adversaries are **recording encrypted traffic today** with the intent to decrypt it once quantum computers become capable. This means:

- Your TLS-protected banking data harvested in 2025 could be decrypted in 2035
- RSA-2048 and ECDH-P256 will fall to Shor's algorithm
- Even AES-128 halves its effective security under Grover's algorithm

QPSS tells you **exactly which cryptographic assets are vulnerable, when they'll break, and what to do about it.**

---

## Architecture

> **Interactive Mermaid diagrams**: See [`DIAGRAMS.md`](DIAGRAMS.md) for 14 rendered diagrams covering system architecture, pipeline flows, protocol routing, PQC classification, database schema, and more.

### High-Level System Architecture

```
┌─────────────────────────────────────────────────────────────────────┐
│                         QPSS System                                 │
│                                                                     │
│  ┌─────────────┐    SSE/WebSocket    ┌────────────────────────┐    │
│  │   Web UI    │◄───────────────────►│    FastAPI Backend     │    │
│  │ (Jinja2 +  │   HTTP/REST API      │   (uvicorn :8000)      │    │
│  │  Tailwind)  │◄───────────────────►│                        │    │
│  └─────────────┘                     │  ┌──────────────────┐  │    │
│                                      │  │  scanner.py      │  │    │
│                                      │  │  (thin adapter)  │  │    │
│                                      │  └────────┬─────────┘  │    │
│                                      │           │ imports     │    │
│                                      └───────────┼─────────────┘    │
│                                                  │                  │
│                                                  ▼                  │
│                                      ┌──────────────────────────┐  │
│                                      │       qpss.py            │  │
│                                      │   (CLI + Pipeline Core)  │  │
│                                      │                          │  │
│                                      │  ┌────────────────────┐  │  │
│                                      │  │     pqc.py         │  │  │
│                                      │  │  (PQC Classifier)  │  │  │
│                                      │  └────────────────────┘  │  │
│                                      └──────────────────────────┘  │
│                                                                     │
│  ┌─────────────┐    SQLite          ┌──────────────────────────┐   │
│  │   qpss.db   │◄──────────────────│       db.py              │   │
│  │  (persist)  │──────────────────►│  (SQLAlchemy models)     │   │
│  └─────────────┘                    └──────────────────────────┘   │
└─────────────────────────────────────────────────────────────────────┘
```

### Scanner Pipeline Architecture

```
                    ┌──────────────┐
                    │   Target IP  │
                    │  or Hostname │
                    └──────┬───────┘
                           │
              ┌────────────▼────────────┐
              │  STAGE 1: nmap          │
              │  Service Discovery      │
              │                         │
              │  nmap -Pn -sV --open    │
              │  Returns: port, service │
              │  name, product info     │
              └────────────┬────────────┘
                           │
              ┌────────────▼────────────┐
              │  Service Classification │
              │                         │
              │  is_tls?    → TLS path  │
              │  is_starttls? → TLS path│
              │  is_ssh?    → SSH path  │
              │  else       → Banner    │
              └────────────┬────────────┘
                           │
         ┌─────────────────┼──────────────────┐
         │                 │                  │
    ┌────▼────┐      ┌────▼─────┐      ┌─────▼────┐
    │ TLS /   │      │  SSH     │      │ Banner   │
    │ STARTTLS│      │  Path    │      │ Path     │
    │  Path   │      │          │      │          │
    └────┬────┘      └────┬─────┘      └─────┬────┘
         │                │                   │
    ┌────▼────┐      ┌────▼─────┐      ┌─────▼────┐
    │ STAGE 2 │      │ STAGE 2  │      │ STAGE 2  │
    │pqcscan2 │      │ zgrab2   │      │ zgrab2   │
    │ PQC     │      │ SSH KEX  │      │ Banner   │
    │ probing │      │ extract  │      │ extract  │
    └────┬────┘      └────┬─────┘      └─────┬────┘
         │                │                   │
    ┌────▼────┐      ┌────▼─────┐             │
    │ STAGE 3 │      │ STAGE 3  │             │
    │openssl  │      │pqcscan2  │             │
    │ cert +  │      │ PQC      │             │
    │ TLS info│      │ probing  │             │
    └────┬────┘      └────┬─────┘             │
         │                │                   │
         └────────┬───────┘───────────────────┘
                  │
    ┌────▼────────────────────────────────────────────┐
    │  STAGE 4: testssl (optional, +45s)               │
    │  Detailed Cipher Enumeration                     │
    │                                                  │
    │  testssl -p -e -S --jsonfile                     │
    │  Returns:                                        │
    │  • All supported cipher suites (23+)             │
    │  • Protocol support (SSLv2 → TLS1.3)             │
    │  • Certificate key size + type                   │
    │  • Intermediate cert chain                       │
    └────┬────────────────────────────────────────────┘
         │
    ┌────▼────────────────────────────────────────────┐
    │  CBOM ASSEMBLY                                   │
    │                                                  │
    │  ┌──────────────────────────────────────────┐    │
    │  │ pqc.py — PQC Classification Engine       │    │
    │  │                                          │    │
    │  │  Classifies each algorithm into:         │    │
    │  │  ┌────────────────────────────────────┐  │    │
    │  │  │ Safe          │ PQC, AES-256,SHA-2│  │    │
    │  │  │ Transitional  │ RSA-4096, ECDSA   │  │    │
    │  │  │ Deprecated    │ MD5, SHA-1, RC4   │  │    │
    │  │  │ Unsafe        │ RSA-1024, DSA     │  │    │
    │  │  │ Unknown       │ Unclassifiable    │  │    │
    │  │  └────────────────────────────────────┘  │    │
    │  │                                          │    │
    │  │  Each category includes a break year     │    │
    │  │  estimate (when quantum computers will   │    │
    │  │  be able to break the algorithm).        │    │
    │  └──────────────────────────────────────────┘    │
    │                                                  │
    │  Output:                                         │
    │  • SRS CERT-In v1.0 CBOM (JSON)                  │
    │  • CycloneDX 1.7 CBOM (JSON)                     │
    │  • Dependency graph (SERVICE→PROTO→CIPHER→ALGO)  │
    │  • PQC readiness score (0-100)                   │
    └──────────────────────────────────────────────────┘
```

### pqcscan2 Extended Architecture

```
┌──────────────────────────────────────────────────────────┐
│                    pqcscan2 (Rust)                        │
│                                                          │
│  ┌──────────────────────────────────────────────────┐    │
│  │                  main.rs                         │    │
│  │  CLI with 8 subcommands:                        │    │
│  │  tls-scan, ssh-scan, smtp-scan, imap-scan,      │    │
│  │  pop3-scan, ftp-scan, postgres-scan, mysql-scan  │    │
│  └──────────────────┬───────────────────────────────┘    │
│                     │                                    │
│  ┌──────────────────▼───────────────────────────────┐    │
│  │              Protocol Modules                     │    │
│  │                                                   │    │
│  │  ┌─────────┐ ┌─────────┐ ┌─────────┐ ┌─────────┐│    │
│  │  │ smtp.rs │ │ imap.rs │ │ pop3.rs │ │ ftp.rs  ││    │
│  │  │         │ │         │ │         │ │         ││    │
│  │  │ EHLO →  │ │ CAPA →  │ │ STLS →  │ │ AUTH    ││    │
│  │  │STARTTLS │ │STARTTLS │ │ TLS     │ │ TLS →   ││    │
│  │  └────┬────┘ └────┬────┘ └────┬────┘ │ PBSZ/   ││    │
│  │       │           │           │      │ PROT    ││    │
│  │       └─────────┬─┴───────────┘      └────┬────┘│    │
│  │                 │                         │      │    │
│  │  ┌──────────────┼─────────────────────────┘      │    │
│  │  │              │                                │    │
│  │  │  ┌───────────▼──────────────────────────┐     │    │
│  │  │  │  postgres.rs                         │     │    │
│  │  │  │  8-byte SSLRequest binary frame      │     │    │
│  │  │  └──────────────────────────────────────┘     │    │
│  │  │                                               │    │
│  │  │  ┌──────────────────────────────────────┐     │    │
│  │  │  │  mysql.rs                            │     │    │
│  │  │  │  HandshakeV10 → SSLRequest binary    │     │    │
│  │  │  └──────────────────────────────────────┘     │    │
│  │  └───────────────────────────────────────────────┘    │
│  │                                                       │
│  │  ┌───────────────────────────────────────────────┐    │
│  │  │  Existing (from original pqcscan)             │    │
│  │  │  tls.rs — Direct TLS + group probing          │    │
│  │  │  ssh.rs — SSH KEX algorithm scanning           │    │
│  │  └───────────────────────────────────────────────┘    │
│  │                                                       │
│  │  All modules funnel through:                          │
│  │  tls_connect_with_group() → PQC detection             │
│  └───────────────────────────────────────────────────────┘
└──────────────────────────────────────────────────────────┘
```

---

## Pipeline Deep Dive

### Stage 1: Nmap Service Discovery

**File**: `qpss.py:224-288` — `nmap_scan()`

Nmap scans the target with `-Pn -sV --open` to discover all open TCP ports and identify running services. The output is grepped for service names (e.g., `ssl|https`, `smtp`, `ssh`).

**Key design decision**: No hardcoded port-to-service mappings. Nmap's service detection (`-sV`) determines what's actually running. If nmap says port 8443 is `ssl|https`, we use the TLS module. If it says 587 is `smtp`, we use the SMTP module.

The `resolve_zgrab_module()` function at line 291-328 maps nmap service names to zgrab2 modules via the `NMAP_TO_ZGRAB` dictionary (40+ entries). The lookup cascade:

1. If service has `ssl` in it → always use `tls` module
2. Direct lookup in `NMAP_TO_ZGRAB` dict
3. Partial match fallback (handles nmap variations like `mysql?`)
4. Last resort: check if raw service name is itself a zgrab2 module

### Stage 2: ZGrab2 Multi-Protocol Interception (SSH + Banner only)

**File**: `qpss.py:347-501` — `zgrab2_intercept()`

zgrab2 is used **only** for SSH and non-TLS services:

- **SSH**: Extracts the full algorithm inventory (kex algorithms, host key types, cipher suites, MACs) needed for the SSH CBOM. This is the only tool that provides this data.
- **Banner-only services** (Redis, MongoDB, AMQP, etc.): Extracts the service banner via protocol-specific handshake.

For TLS and STARTTLS services, zgrab2 is **skipped** — see the pqcscan2 + openssl path below.

### Stage 2b: pqcscan2 + OpenSSL (TLS/STARTTLS path — no zgrab2)

**File**: `qpss.py:1640-1690` — TLS/STARTTLS block in `scan_target()`

For TLS direct and STARTTLS services, the pipeline skips zgrab2 entirely and uses only:

1. **pqcscan2**: PQC key exchange probing
2. **openssl**: Certificate extraction + TLS negotiation details

This reduces the connection count from 3 (zgrab2 + pqcscan2 + openssl) to 2 (pqcscan2 + openssl), saving ~2-5 seconds per endpoint.

The openssl `-starttls` flag handles STARTTLS natively:
```
openssl s_client -starttls smtp -connect mail.example.com:587
```

**File**: `qpss.py:610` — `openssl_cert_info(starttls=...)`

The function now accepts a direct `starttls` parameter (e.g., `"smtp"`, `"ftp"`) in addition to the existing `zgrab_module` parameter.

### Stage 3: pqcscan2 Quantum Safety Check

**File**: `qpss.py:519-592` — `pqcscan_check()`, `pqcscan_ssh_check()`

pqcscan2 connects to the target using the appropriate subcommand and probes for post-quantum key exchange groups:

```bash
# Example: Check TLS endpoint for PQC support
pqcscan2 tls-scan -t cloudflare.com:443 -o /dev/stdout

# Example: Check SMTP for STARTTLS PQC
pqcscan2 smtp-scan -t mail.example.com:587 -o /dev/stdout
```

The output is JSON with:
- `pqc_supported: true/false` — Does the server accept PQC groups?
- `hybrid_algos: ["X25519MLKEM768"]` — Hybrid classical+PQC groups
- `pqc_algos: ["MLKEM768"]` — Pure PQC groups
- `nonpqc_algos: ["x25519", "prime256v1"]` — Classical-only groups

The response parsing handles both `Tls` and `StartTls` result variants (line 550):
```python
tls_data = result.get("Tls") or result.get("StartTls", {}).get("details") or {}
```

### Stage 4: OpenSSL Certificate Extraction

**File**: `qpss.py:598-691` — `openssl_cert_info()`

OpenSSL is used for two purposes:
1. **Certificate extraction**: `openssl s_client -connect host:port` piped to `openssl x509 -text`
2. **Negotiation details**: Parse the s_client output for TLS version, cipher, temp key

The function automatically derives `-starttls` flags from the zgrab2 module name via `ZGRAB_TO_OPENSSL_STARTTLS` (line 98-106):

```python
ZGRAB_TO_OPENSSL_STARTTLS = {
    "ftp": "ftp", "smtp": "smtp", "imap": "imap",
    "pop3": "pop3", "mysql": "mysql", "postgres": "postgres",
}
```

**OpenSSL 3.x compatibility**: The parser handles both old and new output formats:
- Old: `Protocol  : TLSv1.3` (space before colon)
- New: `Protocol: TLSv1.3` (no space) and `New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384`

### Stage 5: testssl Detailed Enumeration (Optional)

**File**: `qpss.py:696-877` — `testssl_scan()`, `_parse_testssl_json()`

When the "Detailed scan" toggle is enabled in the UI, testssl runs with `-p -e -S` flags to enumerate:

- **All supported cipher suites** (23+ for a typical TLS 1.3 + 1.2 server)
- **Protocol support** (SSLv2, SSLv3, TLS1, TLS1_1, TLS1_2, TLS1_3)
- **Certificate key size** (e.g., "RSA 2048 bits", "EC 256 bits")
- **Intermediate certificate chain**
- **Vulnerability status** (Heartbleed, ROBOT, POODLE, etc.)

The JSON parsing handles testssl's unique column format:
```
x1302   TLS_AES_256_GCM_SHA384  ECDH/MLKEM AESGCM  256  TLS_AES_256_GCM_SHA384
```

Split on 2+ spaces to get: `[hex_code, cipher_name, kex_encryption, bits, iana_name]`

`enrich_cbom_with_testssl()` at line 880-964 merges the testssl results into the existing CBOM, adding new cipher suite entries with full PQC classification, cert key sizes, and dependency graph edges.

### CBOM Assembly

**File**: `qpss.py:1050-1362` — `generate_cbom()`

The CBOM assembler combines data from all previous stages into a structured output with:

- **Metadata**: target, protocol, PQC readiness, risk label, break year summary
- **Algorithms**: Each cipher/sig/kex algorithm with full PQC classification
- **Keys**: Server key with KEX group, hybrid status, PQC algorithms
- **Protocols**: TLS/SSH version, cipher suites, PQC support flag
- **Certificates**: Subject, issuer, validity, signature algorithm, classification
- **Dependencies**: SERVICE → PROTOCOL → CIPHER → ALGORITHM graph

Three CBOM variants are generated depending on the protocol type:
1. **SSH CBOM**: KEX algorithms, host keys, cipher suites (line 1055-1161)
2. **Banner-only CBOM**: For databases without TLS (line 1164-1193)
3. **TLS CBOM**: Full analysis with all fields (line 1196-1362)

---

## PQC Classification System

The `pqc.py` module implements a 5-category classification system based on NIST IR 8413 and NSA CNSA 2.0 guidelines.

### Categories

| Category | Meaning | Readiness Score | Examples |
|---|---|---|---|
| **Safe** | Quantum-resistant | 100 | ML-KEM, ML-DSA, SLH-DSA, X25519MLKEM768, AES-256-GCM, SHA-256 |
| **Transitional** | Classical but acceptable for now | 60 | RSA-4096, ECDSA-P384, Ed25519, AES-128-GCM |
| **Deprecated** | Insecure even classically | 20 | MD5, SHA-1, RC4, DES, 3DES |
| **Unsafe** | Broken by known attacks | 0 | RSA-1024, DSA-1024, Diffie-Hellman Group1 |
| **Unknown** | Cannot classify | 50 | Unrecognized algorithm names |

### Break Year Estimates

Each classified algorithm includes an estimated break year — when quantum computers will be capable of breaking it:

| Break Year | Confidence | Examples |
|---|---|---|
| **2030** | High | RSA-1024, DSA, DH Group1 |
| **2035** | Medium | RSA-2048, ECDSA-P256, Ed25519 |
| **2040** | Medium | RSA-3072, ECDSA-P384 |
| **2045** | Low | RSA-4096, ECDSA-P521 |
| **null** | N/A | Safe algorithms (PQC, AES-256, SHA-2) |

### Algorithm Name Normalization

The classifier normalizes algorithm names from various sources before classification:

```python
# Kernel crypto API format
"gcm(aes)" → "AES-256-GCM"

# TLS cipher suite format
"TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384" → "AES-256-GCM"

# Separator normalization
"AES_256_GCM" → "AES-256-GCM"
"AES-256-GCM" → "AES-256-GCM"
```

### Readiness Score Computation

The overall readiness score (0-100) is computed as the average of all algorithm classifications:

```python
weights = {
    "Safe": 100,
    "Transitional": 60,
    "Deprecated": 20,
    "Unsafe": 0,
    "Unknown": 50,
}
score = sum(weights[cat] for cat in all_classifications) / len(classifications)
```

---

## Output Formats

### CERT-In SRS CBOM v1.0

The Indian government compliance format with full algorithm details:

```json
{
  "cbom_metadata": {
    "spec_version": "CERT-In CBOM v1.0",
    "generated_at": "2026-03-24T10:30:00Z",
    "scanner": "QPSS",
    "target": "cloudflare.com:443",
    "protocol": "TLS",
    "quantum_safe": true,
    "risk_label": "Quantum-Safe",
    "pqc_readiness_score": 100.0,
    "break_year_summary": {
      "2030": 0, "2035": 0, "2040": 0, "2045": 0,
      "safe": 2, "unknown": 0
    }
  },
  "algorithms": [
    {
      "name": "AES-256-GCM",
      "asset_type": "algorithm",
      "primitive": "encryption",
      "mode": "gcm",
      "crypto_functions": ["encryption", "decryption", "authentication"],
      "classical_security_level": "256 bits",
      "oid": "2.16.840.1.101.3.4.1.46",
      "quantum_vulnerable": false,
      "pqc_category": "Safe",
      "break_year": null,
      "hybrid": false
    }
  ],
  "keys": [...],
  "protocols": [...],
  "certificates": [...],
  "dependencies": [
    {
      "ref": "service:cloudflare.com:443",
      "dependsOn": ["protocol:tls-tls-1-3", "algo:aes256gcm", "algo:ecdsasha256"]
    }
  ]
}
```

### CycloneDX 1.7 CBOM

International standard using CycloneDX's `cryptoProperties` schema:

```json
{
  "bomFormat": "CycloneDX",
  "specVersion": "1.7",
  "serialNumber": "urn:uuid:550e8400-e29b-41d4-a716-446655440000",
  "version": 1,
  "metadata": {
    "timestamp": "2026-03-24T10:30:00Z",
    "tools": {
      "components": [
        {"type": "application", "name": "QPSS", "version": "0.4.0"}
      ]
    },
    "component": {
      "type": "application",
      "name": "cloudflare.com:443",
      "bom-ref": "service:cloudflare.com:443"
    },
    "properties": [
      {"name": "cbom:pqc:readiness_score", "value": "100.0"},
      {"name": "cbom:pqc:safe_count", "value": "3"},
      {"name": "cbom:pqc:unsafe_count", "value": "0"}
    ]
  },
  "components": [
    {
      "type": "cryptographic-asset",
      "bom-ref": "algo:aes-256-gcm-4821",
      "name": "AES-256-GCM",
      "cryptoProperties": {
        "assetType": "algorithm",
        "algorithmProperties": {
          "primitive": "encryption",
          "executionEnvironment": "software-plain-ram",
          "implementationPlatform": "software",
          "cryptoFunctions": ["encrypt", "decrypt", "authenticate"]
        },
        "relatedCryptoMaterialProperties": {"length": 256}
      },
      "properties": [
        {"name": "cbom:algo:pqc_status", "value": "Safe"}
      ]
    }
  ],
  "dependencies": [
    {
      "ref": "service:cloudflare.com:443",
      "dependsOn": ["algo:aes-256-gcm-4821", "protocol:tls-tls-1-3-7291"]
    }
  ]
}
```

---

## Project Structure

```
/home/rdksupe/qpss/
│
├── qpss.py                          # Main CLI scanner (1783 lines)
│   # The core pipeline: nmap → zgrab2 → pqcscan2 → openssl → CBOM
│   # Also contains: testssl integration, CycloneDX conversion, report generation
│   # CLI entry point with argparse (--target, --ports, --output, --cyclonedx)
│
├── pqc.py                           # PQC classifier (440 lines)
│   # 5-category classification engine
│   # Algorithm name normalization (kernel API, TLS cipher suites)
│   # Break year estimates, readiness score computation
│   # Key classes: PqcCategory, classify_algorithm(), classify_cipher_suite()
│
├── pqcscan2                         # Extended pqcscan binary (8.9MB, compiled)
│   # Supports 8 protocols via subcommands
│   # Built from pqcscan-repo/ with Rust
│
├── pqcscan-repo/                    # Extended pqcscan Rust source
│   ├── Cargo.toml                   # name=pqcscan2, v0.9.0
│   └── src/
│       ├── main.rs                  # CLI: 8 subcommands via clap
│       ├── scan.rs                  # ScanResult enum with StartTls variant
│       ├── tls.rs                   # tls_connect_with_group() — PQC probing core
│       ├── ssh.rs                   # SSH KEX algorithm scanning
│       ├── smtp.rs                  # EHLO → STARTTLS preamble
│       ├── imap.rs                  # CAPABILITY → STARTTLS preamble
│       ├── pop3.rs                  # STLS preamble
│       ├── ftp.rs                   # AUTH TLS → PBSZ → PROT preamble
│       ├── postgres.rs              # 8-byte SSLRequest binary frame
│       ├── mysql.rs                 # HandshakeV10 → SSLRequest binary
│       ├── config.rs                # TlsConfig, Config structs
│       ├── utils.rs                 # socket_create_and_connect
│       └── tlsconstants.rs          # TLS cipher suite constants
│
├── backend/
│   ├── main.py                      # FastAPI app (909 lines)
│   # Routes: /, /history, /research, /dependencies
│   # API: /api/scan/stream (SSE), /api/cbom/{endpoint}, /api/cyclonedx/{endpoint}
│   # API: /api/report/{scan_id}, /api/research/stream (SSE), /api/research/export (PDF)
│   #
│   ├── scanner.py                   # Thin adapter (84 lines)
│   # Imports from qpss.py: nmap_scan, zgrab2_intercept, pqcscan_check, etc.
│   # analyze_single_endpoint() — runs stages 2-4 + CBOM for a known host:port
│   #
│   ├── db.py                        # SQLAlchemy models (1038 lines)
│   # Models: Asset, ScanResult, CBOMDependency, ResearchRun, ScanRun
│   # Helpers: cbom_extract(), save_cbom_to_db(), scan_to_cyclonedx(), cbom_to_cyclonedx()
│   #
│   ├── discover.py                  # Nmap network discovery (72 lines)
│   # discover_endpoints() — scans CIDR ranges for open ports
│   #
│   ├── deep_research.py             # Subdomain + web crawl (117 lines)
│   # get_subdomains() — subfinder + crt.sh fallback
│   # get_recursive_dependencies() — BFS crawl for external domains
│   #
│   └── state.py                     # Global cancellation flags (3 lines)
│
├── templates/
│   ├── index.html                   # Scanner page (360 lines)
│   # SSE live scan, progress bars, console, nmap/detailed toggles
│   # Dual CBOM download buttons (SRS + CycloneDX), multi-target support
│   #
│   ├── history.html                 # History page (260 lines)
│   # Deep research runs table, scanned assets table
│   # Collapsible CBOM details, JSON viewer with copy-to-clipboard
│   #
│   ├── research.html                # Deep research page (235 lines)
│   # SSE streaming, progress bar, live terminal, result cards
│   # PDF/TXT export buttons
│   #
│   ├── dependencies.html            # Dependencies page (86 lines)
│   # Asset table with PQC status badges and dependency lists
│   #
│   └── pdf_report.html              # PDF export template (129 lines)
│   # xhtml2pdf format, CERT-In compliant recommendations
│
├── subfinder                        # Subfinder binary for subdomain enumeration
├── qpss.db                          # SQLite database (auto-created)
├── Software Requirement Specification (SRS).md  # Original SRS document
├── CONVERSATION_LOG.md              # Development conversation log
├── LICENSE.md                       # MIT License
└── README.md                        # This file
```

---

## Installation

### Prerequisites

| Tool | Version | Purpose | Install |
|---|---|---|---|
| **Python** | 3.10+ | CLI + Backend | System package manager |
| **nmap** | 7.80+ | Port/service discovery | `apt install nmap` |
| **zgrab2** | Latest | Protocol interception | `go install github.com/zmap/zgrab2/cmd/zgrab2@latest` |
| **openssl** | 3.x | Certificate extraction | System package manager |
| **testssl** | 3.2+ | Detailed cipher enumeration | `git clone https://github.com/drwetter/testssl.sh` |
| **Rust** | 1.70+ | Build pqcscan2 | `curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \| sh` |
| **subfinder** | Latest | Subdomain enumeration | `go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest` |

### Quick Start

```bash
# 1. Clone and enter directory
git clone <repo-url> qpss && cd qpss

# 2. Create Python virtual environment
python3 -m venv .venv
source .venv/bin/activate

# 3. Install Python dependencies
pip install fastapi uvicorn jinja2 sqlalchemy xhtml2pdf beautifulsoup4 requests python-multipart

# 4. Build pqcscan2 (if not already compiled)
cd pqcscan-repo && cargo build --release && cd ..
cp pqcscan-repo/target/release/pqcscan2 ./pqcscan2

# 5. Verify tools are in PATH
which nmap zgrab2 openssl testssl

# 6. Place subfinder binary in project root (or install globally)
# The deep_research.py looks for ./subfinder in the project directory
```

### Verify Installation

```bash
# Test pqcscan2
./pqcscan2 tls-scan -t cloudflare.com:443 -o /dev/stdout

# Test the CLI pipeline
python3 qpss.py -t cloudflare.com -p 443

# Test the web UI
cd backend && python3 -m uvicorn main:app --reload --port 8000 && cd ..
```

---

## Usage

### CLI

```bash
# Scan a single host (auto-discovers ports via nmap)
python3 qpss.py cloudflare.com

# Scan with explicit target flag
python3 qpss.py -t cloudflare.com

# Scan specific ports only
python3 qpss.py -t example.com -p 443,8443

# Output to JSON file
python3 qpss.py -t cloudflare.com -o report.json

# Output in CycloneDX 1.7 format
python3 qpss.py -t cloudflare.com --cyclonedx -o cbom.cdx.json

# JSON-only output (suppress progress logs)
python3 qpss.py -t cloudflare.com --json
```

### Web UI

```bash
# Start the FastAPI server
cd backend
python3 -m uvicorn main:app --host 0.0.0.0 --port 8000 --reload

# Open in browser
# http://localhost:8000
```

### API Endpoints

| Method | Endpoint | Description |
|---|---|---|
| `GET` | `/` | Scanner page |
| `POST` | `/` | Sync scan (form-based) |
| `GET` | `/research` | Deep research page |
| `GET` | `/history` | Scan history page |
| `GET` | `/dependencies` | Asset dependencies page |
| `GET` | `/api/scan/stream?target=...&nmap=...&detailed=...` | SSE scan stream |
| `POST` | `/api/scan/stop` | Cancel running scan |
| `GET` | `/api/scan/status?scan_id=...` | Poll scan status |
| `GET` | `/api/scan?endpoint=...` | Quick single-endpoint scan |
| `GET` | `/api/cbom/{endpoint}` | Get SRS CERT-In CBOM |
| `GET` | `/api/cbom/{endpoint}?download=true` | Download SRS CBOM as file |
| `GET` | `/api/cyclonedx/{endpoint}` | Get CycloneDX 1.7 CBOM |
| `GET` | `/api/cyclonedx/{endpoint}?download=true` | Download CycloneDX as file |
| `GET` | `/api/report/{scan_id}` | Download detailed text report |
| `GET` | `/api/history` | All scanned assets |
| `GET` | `/api/history/{endpoint}` | Scan history for endpoint |
| `GET` | `/api/research/stream?domain=...` | SSE deep research stream |
| `POST` | `/api/research/stop` | Cancel deep research |
| `GET` | `/api/research/history` | All research runs |
| `GET` | `/api/research/history/{run_id}` | Research run detail |
| `GET` | `/api/research/export?domain=...&run_id=...` | PDF export |

---

## Web UI

### Scanner Page (`/`)

- **Multi-target input**: Enter multiple hostnames/IPs, one per line
- **Nmap toggle**: Enable/disable nmap port discovery (slower but comprehensive)
- **Detailed toggle**: Enable/disable testssl cipher enumeration (+45s per port)
- **SSE live stream**: Real-time progress bar, console log, per-port result cards
- **CBOM download**: Per-result SRS and CycloneDX download buttons
- **Report download**: Full raw tool output as formatted text file
- **Stop button**: Cancel running scan mid-execution

### History Page (`/history`)

- **Deep Research Runs**: Table with domain, status, total/safe/vulnerable counts, JSON viewer
- **Scanned Assets**: Collapsible cards with CBOM details, PQC categories, dependency lists
- **JSON Viewer**: Syntax-highlighted raw JSON with copy-to-clipboard
- **Download buttons**: SRS CBOM, CycloneDX, raw JSON per asset

### Research Page (`/research`)

- **Domain input**: Enter base domain for deep architectural scan
- **Subdomain enumeration**: Uses subfinder + crt.sh (max 35 subdomains)
- **Dependency crawling**: BFS web crawl (max 15 pages, depth 2) for external domains
- **Full scan**: Scans all discovered targets through the main pipeline
- **SSE streaming**: Live terminal showing discovery and scan progress

### Dependencies Page (`/dependencies`)

- **Asset table**: All scanned endpoints with PQC status badges
- **Dependency lists**: Per-asset cryptographic dependencies with Safe/Unsafe indicators

---

## Known Limitations & Roadmap

### Known Issues

| Issue | Impact | Status |
|---|---|---|
| `createResultCard` undefined in research.html | Research page result cards don't render | Open |
| TXT export endpoint missing (`/api/research/export/txt`) | TXT download button 404s | Open |
| `_run_stages_2_4` double-runs zgrab2 | Wastes 2s per port in SSE scans | Open |
| `_scan_reports` in-memory dict | Reports lost on server restart | Open |
| `ScanRun.results_json` never populated | History table shows empty results | Open |
| N+1 query in `get_all_assets_with_scans` | Slow history page with many assets | Open |
| SQLite concurrent write locks | "database is locked" under heavy SSE traffic | Open |

### Roadmap

- [ ] **Phase 1**: Fix critical deep research bugs (createResultCard, TXT export, zgrab2 double-run)
- [ ] **Phase 2**: Implement TTL-based caching (Safe=24h, Vulnerable=30min, Unknown=1h)
- [ ] **Phase 3**: Deep research improvements (rate limiting, robots.txt, retry logic, concurrent scanning)
- [ ] **Phase 4**: UI redesign (PQC readiness gauge, cert chain visualization, cipher matrix, break year timeline)
- [ ] **Phase 5**: AI explanation bot (rule-based template system for CBOM Q&A)
- [ ] **Phase 6**: PostgreSQL backend option (replace SQLite for production)
- [ ] **Phase 7**: REST API authentication and rate limiting
- [ ] **Phase 8**: Docker compose deployment
- [ ] **Phase 9**: Prometheus metrics and Grafana dashboards

---

## License

MIT License — see [LICENSE.md](LICENSE.md) for details.
