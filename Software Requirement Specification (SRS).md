---
title: Software Requirement Specification (SRS)

---

# Software Requirement Specification (SRS)
## PSB Hackathon 2026

**Project Name:** Quantum-Proof Systems Scanner (QPSS)
**Theme:** Hackathon Cyber Security: Quantum-Proof Systems
**Team:** QuantumCap
**Date:** March 15, 2026

---
## Declaration

The purpose of this Software Requirements Specification (SRS) document is to identify and document the user requirements for the **Quantum-Proof Systems Scanne**. The end deliverable software that will be supplied by **QuantumCap** will comprise of all the requirements documented in the current document and will be operated in the manner specified in the document. The Source code will be developed subsequently based on these requirements and will formally go through code review during testing process.

### Team Member Details:

| Member 1 | Member 2 | Member 3 |
|---|---|---|
| Rishi Divyakirti | Harshit Tomar | Akshat Jain |
| **IIT Kanpur** | **IIT Kanpur** | **IIT Kanpur** |
| Developer | Developer | Developer |

### 1. Introduction

#### 1.1 Purpose
The purpose of this document is to define the functional and non-functional requirements for the **Quantum-Proof Systems Scanner (QPSS)**. This system is designed to identify, inventory, and validate the quantum-readiness of public-facing applications (Web Servers, APIs, VPNs, Mail Servers) to mitigate "Harvest Now, Decrypt Later" (HNDL) threats.

#### 1.2 Scope
*   **Discovery:** Multi-stage automated identification of assets:
    *   **Subdomain Enumeration:** Using `Subfinder` and `crt.sh`.
    *   **Web Surface Crawling:** Recursive `BeautifulSoup4` (BS4) scraping to extract all internal/external domain links for comprehensive surface mapping.
    *   **Network Probing:** Large-scale port scanning using `Nmap` and `Masscan`.
*   **Analysis:** Deep inspection of cryptographic controls:
    *   **Protocol-Specific Handshakes:** Using `zgrab2` for high-speed, multi-protocol (HTTPS, SMTP, SSH, etc.) banner grabbing and TLS metadata extraction.
    *   **Comprehensive SSL/TLS Testing:** Using `testssl.sh` for exhaustive vulnerability and cipher suite analysis.
    *   **PQC Validation:** Direct inspection using the `pqcscan` Rust engine for NIST-standardized Post-Quantum algorithms (ML-KEM, ML-DSA).
*   **Multi-Protocol Support:** Specialized handling for protocols with unique TLS revelation methods (e.g., SMTP STARTTLS, SSH key exchange, RDP).
*   **Inventory:** Creation of a Cryptographic Bill of Materials (CBOM) compliant with CERT-In standards.
*   **Reporting:** Automated PDF report generation with risk scoring and remediation advice.
*   **Management:** A centralized GUI console for enterprise-wide risk monitoring and scoring.

#### 1.3 Intended Audience
*   PNB Cybersecurity Team
*   IT Administrators and Infrastructure Leads
*   Compliance and Risk Management Officers
*   Hackathon Evaluators

---

### 2. Overall Description

#### 2.1 Product Perspective
QPSS is a modular security tool consisting of a distributed scanning engine (Python/FastAPI) and high-performance binary components (`pqcscan`, `subfinder`, `zgrab2`, `masscan`). It addresses the challenge that different protocols (SMTP, SSH, HTTPS) reveal their TLS capabilities through different handshake mechanisms.

#### 2.2 Product Functions
1.  **Multi-Stage Discovery Pipeline:** 
    *   Subdomain enumeration -> BS4 scraping (all links) -> Recursive BS4 (domain-wide link collection) -> Endpoint consolidation.
2.  **Network-Level Scanning Pipeline:** 
    *   `masscan`/`nmap` (Port Discovery) -> `ZGrab2` (Multi-protocol Banner Grabbing) -> `testssl.sh` (Deep TLS Audit).
3.  **Cross-Protocol TLS Inspection:** Handles protocol-specific TLS wrappers (e.g., STARTTLS for Mail servers, SSH-KEX).
4.  **PQC Cryptographic Analysis:** Validates hybrid and pure PQC key exchange mechanisms using the specialized `pqcscan` engine.
5.  **CBOM & Risk Scoring:** Generates machine-readable inventory and visualizes HNDL (Harvest Now, Decrypt Later) risks.

#### 2.3 User Classes and Characteristics
*   **Admin User (PNB Officials):** Full access to configuration, scheduling scans, and user management.
*   **Security Analyst (PNB Checker):** View reports, analyze CBOM, and download actionable remediation steps.

#### 2.4 Operating Environment
*   **Operating System:** Linux (Ubuntu 22.04 LTS or RHEL 8+)
*   **Database:** SQLite (Current) / PostgreSQL 15+ (Intended for Production)
*   **Backend:** Python 3.10+ (FastAPI) / Rust (for `pqcscan` binary)
*   **Frontend:** HTML5, Tailwind CSS, Jinja2 Templates
*   **API:** RESTful API for third-party integrations

#### 2.5 Design and Implementation Constraints
*   **NIST Compliance:** Must adhere to NIST SP 800-227 and standardized PQC algorithms (ML-KEM, ML-DSA).
*   **Non-Intrusive:** Scanning must not disrupt live banking services; utilizes non-intrusive handshakes.
*   **Performance:** High-performance scanning via Rust-based analysis tools and asynchronous Python logic.
*   **Standard Formats:** Reports available in JSON (API) and PDF (User Export).

#### 2.6 Assumptions and Dependencies
*   **Assumptions:** Public endpoints are reachable via standard ports (443, 8443, 25, 22).
*   **Dependencies:** Availability of updated PQC algorithm libraries (e.g., liboqs) and scanning binaries (`pqcscan`, `subfinder`, `nmap`, `zgrab2`, `masscan`).

---

### 3. System Architecture and Specific Requirements

```mermaid
graph TD
    User((User/Admin)) -->|Web Interface| UI[Frontend: Jinja2/Tailwind]
    UI -->|REST API| API[Backend: FastAPI]
    
    subgraph "Discovery Pipeline"
        API -->|Subdomain Enum| SF[Subfinder]
        SF --> SC[BS4 Crawler]
        SC -->|Recursive Link Extraction| SC
        SC --> Targets[(Consolidated Targets)]
    end

    subgraph "Network & Protocol Engine"
        Targets --> MS[Masscan / Nmap]
        MS --> ZG[ZGrab2: Multi-Protocol Grab]
        ZG -->|SMTP, SSH, HTTPS| TS[testssl.sh: TLS Audit]
        TS --> PQ[pqcscan: PQC Validator]
    end
    
    PQ --> Results[Analysis Results]
    
    Results --> DB[(SQLite / PostgreSQL)]
    Results --> PDF[PDF Report Generator]
    
    DB --> UI
    PDF --> User
```

---



#### 3.1 Functional Requirements
*   **FR-1: Recursive Link Discovery:** System shall perform multi-depth BS4 scraping on discovered domains to find all hidden/linked service endpoints.
*   **FR-2: High-Speed Network Discovery:** System shall utilize `Masscan` for rapid CIDR-wide port discovery before detailed inspection.
*   **FR-3: Multi-Protocol Handshaking:** System shall support `ZGrab2` to perform protocol-aware TLS handshakes for non-HTTPS services (SMTP, SSH, Telnet).
*   **FR-4: Exhaustive TLS Auditing:** System shall use `testssl.sh` to check for 300+ cipher suites and known classical vulnerabilities (Heartbleed, ROBOT).
*   **FR-5: Hybrid PQC Detection:** System shall identify hybrid PQC key exchanges (e.g., X25519 + ML-KEM) in TLS handshakes.
*   **FR-6: CBOM Reporting:** System shall generate a machine-readable CBOM for every public asset.
*   **FR-7: Quantum Labeling:** System shall automatically flag assets using NIST-standardized PQC as "Quantum-Safe".
*   **FR-8: Remediation Engine:** System shall provide specific configuration changes to upgrade non-PQC assets.

#### 3.2 External Interface Requirements
*   **3.2.1 User Interfaces:** Web-based responsive dashboard with real-time scan progress via Server-Sent Events (SSE).
*   **3.2.2 Software Interfaces:** Integration with internal PNB asset management via REST API.

#### 3.3 System Features
*   **Deep Research Mode:** Combined subdomain enumeration, crawling, and scanning in a single pipeline.
*   **Network Discovery:** CIDR-based scanning to find exposed TLS endpoints.
*   **PDF Export:** Professional security reports for compliance and auditing.

#### 3.4 Non-functional Requirements
*   **Performance:** Ability to scan 1,000 endpoints per hour utilizing parallel execution.
*   **Scalability:** Support for horizontal scaling of scanning nodes.
*   **Security:** Multi-factor authentication (MFA) for Admin users.

---

### 4. Technological Requirements
*   **Backend:** FastAPI (Python), Uvicorn.
*   **Analysis Tools:** 
    *   `pqcscan` (Rust) for PQC-specific inspection.
    *   `zgrab2` (Go) for multi-protocol banner grabbing.
    *   `testssl.sh` (Bash) for comprehensive TLS auditing.
*   **Discovery Tools:** `subfinder` (Go), `masscan` \(C), `nmap` (C/C++), `BeautifulSoup4` (Python).
*   **Database:** SQLAlchemy ORM with SQLite (Current) / PostgreSQL.
*   **Deployment:** Docker / Kubernetes (Planned).

---

### 5. Security Requirements
*   **Audit Trails:** Logs for all user actions including login, scan initiation, and report downloads.
*   **Segregation of Duties:** Separate roles for scan configuration and report approval.
*   **Communication:** All internal tool traffic must be TLS 1.3 encrypted.

---

### Annexure-A (CERT-In CBOM Elements)
The generated CBOM will include:
*   **Algorithm Name and Strength:** e.g., AES-256-GCM, ML-KEM-768.
*   **Key Exchange Group:** e.g., X25519, P-256-ML-KEM-768.
*   **Implementation Version:** TLS version (1.2, 1.3).
*   **Certificate Authority (CA) and Expiry Date:** Issuer details and validity period.
*   **Signature Algorithm:** e.g., RSA-2048, ML-DSA-65.
*   **Usage:** Signature, Encryption, Key Exchange.

A detailed list of parameters collected and reported can be found in the table below:

| Cryptographic Asset Type | Element | Description |
| --- | --- | --- |
| **Algorithms** | Name | The name of the cryptographic algorithm or asset. For example, "AES-128-GCM" refers to the AES algorithm with a 128-bit key in Galois/Counter Mode (GCM). |
| **Algorithms** | Asset Type | Specifies the type of cryptographic asset. For algorithms, the asset type is "algorithm". |
| **Algorithms** | Primitive | Describes the cryptographic primitive. For "SHA512withRSA", the primitive is "signature" as it's used for digital signing. |
|  **Algorithms**| Mode | The operational mode used by the algorithm. For example, "gcm" refers to the Galois/Counter Mode used with AES encryption. |
|  **Algorithms**| Crypto Functions | The cryptographic functions supported by the asset. For example, the functions in the case of "AES-128-GCM" are key generation, encryption, decryption, and authentication tag generation. |
|**Algorithms**  | Classical security level | The classical security level represents the strength of the cryptographic asset in terms of its resistance to attacks using classical (non-quantum) methods. For AES-128, it's 128 bits. |
|**Algorithms**  | OID | The Object Identifier (OID) is a globally unique identifier used to refer to the algorithm. It helps in distinguishing algorithms across different systems. For example, "2.16.840.1.101.3.4.1.6" for AES-128-GCM, "1.2.840.113549.1.1.13" for SHA512withRSA. |
|**Algorithms**  | List | Lists the cryptographic algorithms employed by the quantum device or system, allowing for an assessment of its security capabilities, especially in the context of post-quantum encryption standards. |
| **Keys** | Name | The name of the key, which is a unique identifier for the key used in cryptographic operations. |
|**Keys**  | Asset Type | Defines the type of cryptographic asset. For keys, the asset type is typically "key". |
|**Keys**  | id | A unique identifier for the key, such as a key ID or reference number. |
|**Keys**  | state | The state of the key, such as whether it is active, revoked, or expired. |
|**Keys**  | size | The size of the key, typically measured in bits. For example, a 128-bit key or a 2048-bit RSA key. |
|**Keys**  | Creation Date | The date when the key was created. |
|**Keys**  | Activation Date | The date when the key became operational or was first used. |
| **Protocols** | Name | The name of the cryptographic protocol, such as TLS, IPsec, or SSH. |
|**Protocols**  | Asset Type | Defines the type of cryptographic asset. In this case, it would be a "protocol". |
|**Protocols**  | Version | The version of the protocol used, such as TLS 1.2 or TLS 1.3. |
|**Protocols**  | Cipher Suites | The set of cryptographic algorithms and parameters supported by the protocol for tasks like encryption, key exchange, and integrity checking. |
|**Protocols**  | OID | The Object Identifier (OID) associated with the protocol, identifying its unique specifications. |
|**Certificates** | Name | The name of the certificate, typically referring to its subject or the entity it represents (e.g., a website). |
|**Certificates**  | Asset Type | Defines the type of cryptographic asset. For certificates, the asset type is "certificate". |
|**Certificates**  | Subject Name | This refers to the Distinguished Name (DN) of the entity that the certificate represents. It typically contains information about the organization, domain name. |
|**Certificates**  | Issuer Name | The issuer is the Certificate Authority (CA) that issued and signed the certificate. This field contains the DN of the CA that verified and issued the certificate. |
|**Certificates**  | Not Valid Before | This specifies the date and time from which the certificate is valid. |
|**Certificates**  | Not Valid After | This specifies the expiration date and time of the certificate. The certificate becomes invalid after this timestamp. |
|**Certificates**  | Signature Algorithm Reference | This refers to the cryptographic algorithm used to sign the certificate. It provides a reference to the algorithm and its OID (Object Identifier). |
|**Certificates**  | Subject Public Key Reference | This points to the public key used by the subject (the entity being identified in the certificate). It provides a reference to the key's details, including the algorithm. |
|**Certificates**  | Certificate Format | Specifies the format of the certificate. Common formats include X.509, which is the most widely used format for certificates. |
|**Certificates**  | Certificate Extension | This refers to the file extension associated with the certificate. It is commonly .crt for certificates in the X.509 format. |