#!/usr/bin/env python3
"""
QPSS - Quantum-Proof Systems Scanner CLI
Flow: nmap (service discovery) → zgrab2 (protocol intercept) → pqcscan (quantum safety) → openssl (CBOM)

Dynamically maps nmap-detected services to zgrab2 modules. No hardcoded port lists.
"""

import subprocess
import json
import sys
import os
import argparse
import tempfile
import re
import uuid
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

QPSS_DIR = Path(__file__).parent
PQCSCAN_BIN = QPSS_DIR / "pqcscan2"
ZGRAP2_BIN = Path.home() / "go" / "bin" / "zgrab2"

from pqc import (
    classify_algorithm,
    classify_cipher_suite,
    normalize_algorithm_name,
    compute_readiness_score,
    get_break_year_summary,
    PqcCategory,
)

# PQC keywords for detecting post-quantum algorithms
PQC_KEYWORDS = [
    "kyber",
    "dilithium",
    "sphincs",
    "falcon",
    "ntru",
    "bikel",
    "hqc",
    "ml-kem",
    "ml-dsa",
    "x25519mlkem768",
    "p256mlkem768",
    "sntrup",
]

# ─── nmap service name → zgrab2 module mapping ─────────────────────────────
# nmap detects the service, we look it up here.
# If the service name has "ssl" in it, we use "tls" module regardless.
# If not found, we check if the raw service name IS a valid zgrab2 module.

NMAP_TO_ZGRAB = {
    "ftp": "ftp",
    "ftps": "tls",
    "ssh": "ssh",
    "telnet": "telnet",
    "smtp": "smtp",
    "submission": "smtp",
    "smtps": "tls",
    "domain": None,
    "http": "http",
    "https": "tls",
    "kerberos": None,
    "pop3": "pop3",
    "pop3s": "tls",
    "imap": "imap",
    "imaps": "tls",
    "ldap": None,
    "ldaps": "tls",
    "microsoft-ds": "smb",
    "netbios-ssn": None,
    "snmp": None,
    "ipp": "ipp",
    "mysql": "mysql",
    "ms-sql-s": "mssql",
    "ms-sql-m": "mssql",
    "ms-sql": "mssql",
    "postgresql": "postgres",
    "postgres": "postgres",
    "mongodb": "mongodb",
    "redis": "redis",
    "oracle": "oracle",
    "oracle-db": "oracle",
    "amqp": "amqp091",
    "mqtt": "mqtt",
    "memcached": "memcached",
    "ms-wbt-server": None,
    "socks-proxy": "socks5",
    "sieve": "managesieve",
    "modbus": "modbus",
    "ntp": "ntp",
    "bacnet": "bacnet",
}

# zgrab2 module → openssl -starttls protocol name (only for non-TLS modules)
ZGRAB_TO_OPENSSL_STARTTLS = {
    "ftp": "ftp",
    "smtp": "smtp",
    "imap": "imap",
    "pop3": "pop3",
    "mysql": "mysql",
    "postgres": "postgres",
    "ldap": "ldap",
}

# nmap service → openssl -starttls protocol (for TLS/STARTTLS bypass path)
NMAP_TO_OPENSSL_STARTTLS = {
    "smtp": "smtp",
    "submission": "smtp",
    "ftp": "ftp",
    "pop3": "pop3",
    "imap": "imap",
    "mysql": "mysql",
    "postgresql": "postgres",
    "postgres": "postgres",
}

TESTSSL_SUPPORTED_STARTTLS = {
    "ftp",
    "smtp",
    "lmtp",
    "pop3",
    "imap",
    "xmpp",
    "xmpp-server",
    "telnet",
    "ldap",
    "nntp",
    "sieve",
    "postgres",
    "mysql",
}

# All known zgrab2 TLS-capable modules (used for generic TLS extraction)
ALL_ZGRAB_MODULES = set(NMAP_TO_ZGRAB.values()) | {"tls", "ssh"}


def log(msg, level="info"):
    colors = {
        "info": "\033[94m",
        "ok": "\033[92m",
        "warn": "\033[93m",
        "err": "\033[91m",
        "header": "\033[95m",
    }
    reset = "\033[0m"
    prefix = colors.get(level, "") + f"[{level.upper()}]" + reset
    print(f"  {prefix} {msg}", file=sys.stderr)


# ─── Report Output Collector ────────────────────────────────────────────────

_report_collector = {"target": "", "scan_time": "", "sections": []}


def reset_report():
    """Reset the report collector for a new scan."""
    global _report_collector
    _report_collector = {"target": "", "scan_time": "", "sections": []}


def add_report_section(title, content, tool=""):
    """Add a section to the report."""
    if "sections" not in _report_collector:
        _report_collector["sections"] = []
    _report_collector["sections"].append(
        {
            "title": title,
            "tool": tool,
            "content": content,
        }
    )


def get_report():
    """Get the full report dict."""
    return _report_collector


def format_report_text(report=None):
    """Format the report as a readable text file."""
    if report is None:
        report = _report_collector

    lines = []
    lines.append("=" * 80)
    lines.append("  QPSS — Quantum-Proof Systems Scanner — Detailed Scan Report")
    lines.append("=" * 80)
    lines.append(f"  Target:    {report.get('target', 'N/A')}")
    lines.append(f"  Scan Time: {report.get('scan_time', 'N/A')}")
    lines.append(
        f"  Generated: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')}"
    )
    lines.append("=" * 80)
    lines.append("")

    for i, section in enumerate(report.get("sections", []), 1):
        lines.append(f"{'─' * 80}")
        lines.append(f"  [{i}] {section['title']}")
        if section.get("tool"):
            lines.append(f"      Tool: {section['tool']}")
        lines.append(f"{'─' * 80}")
        lines.append("")
        lines.append(section["content"])
        lines.append("")

    lines.append("=" * 80)
    lines.append("  End of Report")
    lines.append("=" * 80)

    return "\n".join(lines)


def run_cmd(cmd, timeout=60, stdin_data=None, report_title=None):
    """Run a command. Optionally capture raw output to report."""
    try:
        r = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, input=stdin_data
        )
        if report_title:
            raw = f"Command: {' '.join(cmd)}\n"
            if r.stdout:
                raw += f"\n--- STDOUT ---\n{r.stdout}"
            if r.stderr:
                raw += f"\n--- STDERR ---\n{r.stderr}"
            raw += f"\n--- EXIT CODE: {r.returncode} ---"
            add_report_section(report_title, raw, tool=cmd[0])
        return r.stdout, r.stderr, r.returncode
    except subprocess.TimeoutExpired:
        if report_title:
            add_report_section(
                report_title,
                f"Command: {' '.join(cmd)}\nTIMEOUT after {timeout}s",
                tool=cmd[0],
            )
        return "", "timeout", -1
    except FileNotFoundError:
        if report_title:
            add_report_section(
                report_title,
                f"Command: {' '.join(cmd)}\nBINARY NOT FOUND: {cmd[0]}",
                tool=cmd[0],
            )
        return "", f"binary not found: {cmd[0]}", -1


# ─── Stage 1: Nmap Port Scanning ───────────────────────────────────────────


def nmap_scan(target, ports=None, extra_args=""):
    """Scan target with nmap, return list of (port, service_name, product_info) tuples."""
    cmd = [
        "nmap",
        "-Pn",
        "-sV",
        "--open",
        "-T4",
        "--host-timeout",
        "300s",
        "-oG",
        "-",
        target,
    ]
    if ports:
        cmd.insert(4, "-p")
        cmd.insert(5, ports)
    if extra_args:
        cmd.extend(extra_args.split())

    log(
        f"nmap scanning {target}"
        + (f" ports={ports}" if ports else " (default ports)"),
        "info",
    )
    stdout, stderr, rc = run_cmd(
        cmd, timeout=300, report_title=f"Nmap Port Scan ({target})"
    )
    if rc != 0:
        log(f"nmap failed (rc={rc}): {stderr.strip()}", "err")
        return []

    open_ports = []
    for line in stdout.splitlines():
        # Parse: Host: 1.2.3.4 () Ports: 21/open/tcp//ftp//FileZilla ftpd 0.9.60 beta/, 443/open/tcp//ssl|https?///
        matches = re.findall(r"(\d+)/open/tcp//([^/]*)//?([^/]*)", line)
        for port_str, service_field, product_field in matches:
            port = int(port_str)
            service_field = service_field.strip()
            product_field = product_field.strip().rstrip(",")

            # service_field can be "ssl|https" or "ftp" or "ms-sql-s"
            is_ssl = "ssl" in service_field.lower()

            # Extract base service name (strip ssl/ prefix, ssl| prefix)
            base_svc = (
                re.sub(r"^(ssl[|/]?)", "", service_field, flags=re.IGNORECASE)
                .strip()
                .rstrip("?")
            )
            # Also handle "ssl|https?" → "https"
            base_svc = base_svc.rstrip("?")

            open_ports.append(
                {
                    "port": port,
                    "raw_service": service_field,
                    "base_service": base_svc,
                    "is_ssl": is_ssl,
                    "product": product_field,
                }
            )

    log(f"Found {len(open_ports)} open ports: {[p['port'] for p in open_ports]}", "ok")
    return open_ports


def resolve_zgrab_module(port_info):
    """Determine zgrab2 module from nmap service detection. Returns (module, protocol_type)."""
    svc = port_info["base_service"].lower()
    is_ssl = port_info["is_ssl"]

    # SSL-wrapped services always use TLS module
    if is_ssl:
        return ("tls", "tls")

    # Direct lookup by nmap service name
    if svc in NMAP_TO_ZGRAB:
        mod = NMAP_TO_ZGRAB[svc]
        if mod is None:
            return (None, None)
        if mod == "tls":
            return ("tls", "tls")
        elif mod == "ssh":
            return ("ssh", "ssh")
        else:
            return (mod, _zgrab_proto_type(mod))

    # Partial match (nmap sometimes reports "mysql?" or "http-proxy")
    for key, val in NMAP_TO_ZGRAB.items():
        if key in svc or svc in key:
            if val is None:
                return (None, None)
            if val == "tls":
                return ("tls", "tls")
            elif val == "ssh":
                return ("ssh", "ssh")
            else:
                return (val, _zgrab_proto_type(val))

    # Last resort: if the raw service name is itself a known zgrab2 module
    if svc in ALL_ZGRAB_MODULES:
        return (svc, _zgrab_proto_type(svc))

    return (None, None)


def _zgrab_proto_type(module):
    """Derive protocol type from zgrab2 module name."""
    if module in ("tls",):
        return "tls"
    if module in ("ssh",):
        return "ssh"
    if module in ("http",):
        return "http"
    if module in ZGRAB_TO_OPENSSL_STARTTLS:
        return "starttls"
    return "banner"


# ─── Stage 2: ZGrab2 Multi-Protocol Interception ────────────────────────────


def zgrab2_run(target, port, module):
    """Run zgrab2 with a specific protocol module."""
    stdin = f"{target}\n"
    cmd = [str(ZGRAP2_BIN), "--connections-per-host", "1", module, "--port", str(port)]
    stdout, stderr, rc = run_cmd(
        cmd,
        timeout=30,
        stdin_data=stdin,
        report_title=f"ZGrab2 {module} ({target}:{port})",
    )
    if rc != 0:
        return None
    try:
        return json.loads(stdout.strip())
    except json.JSONDecodeError:
        return None


def extract_tls_from_any_module(result, module):
    """Extract TLS handshake_log from any zgrab2 module output."""
    data = result.get("data", {})

    # Direct TLS module: data.tls.result.handshake_log
    if module == "tls":
        tls = data.get("tls", {})
        if tls.get("status") != "success":
            return None
        return tls.get("result", {}).get("handshake_log", {})

    # All other modules (smtp, imap, pop3, ftp, http, postgres, mysql, mongodb, etc.)
    # follow the same pattern: data.{module}.result.tls.handshake_log
    block = data.get(module, {})
    if block.get("status") == "success":
        tls_block = block.get("result", {}).get("tls", {})
        if tls_block:
            return tls_block.get("handshake_log", {})
    return None


def extract_ssh_kex(result):
    """Extract SSH key exchange algorithms."""
    data = result.get("data", {})
    ssh = data.get("ssh", {})
    if ssh.get("status") != "success":
        return None
    skx = ssh.get("result", {}).get("server_key_exchange", {})
    return {
        "server_software": ssh.get("result", {})
        .get("server_id", {})
        .get("software", ""),
        "kex_algorithms": skx.get("kex_algorithms", []),
        "host_key_algorithms": skx.get("host_key_algorithms", []),
        "encryption_c2s": skx.get("client_to_server_ciphers", []),
        "encryption_s2c": skx.get("server_to_client_ciphers", []),
        "mac_c2s": skx.get("client_to_server_MAC", []),
        "mac_s2c": skx.get("server_to_client_MAC", []),
    }


def extract_banner(result, module):
    """Extract service banner from any zgrab2 module."""
    data = result.get("data", {})
    mod_data = data.get(module, {})
    if mod_data.get("status") != "success":
        return None
    res = mod_data.get("result", {})
    # Try common banner fields
    for field in ["banner", "server_id", "reply", "greeting"]:
        val = res.get(field)
        if val:
            if isinstance(val, str):
                return val.strip()
            if isinstance(val, dict) and "raw" in val:
                return val["raw"].strip()
    return None


def parse_tls_handshake_log(hl):
    """Extract key fields from zgrab2 handshake_log."""
    sh = hl.get("server_hello", {})
    certs = hl.get("server_certificates", {})

    sv = sh.get("supported_versions", {}).get("selected_version", {})
    tls_version = sv.get("name") or sh.get("version", {}).get("name", "Unknown")
    cipher = sh.get("cipher_suite", {}).get("name", "Unknown")

    cert_parsed = {}
    if certs:
        cert_obj = certs.get("certificate", {}).get("parsed", {})
        cert_parsed = {
            "subject_dn": cert_obj.get("subject_dn", ""),
            "issuer_dn": cert_obj.get("issuer_dn", ""),
            "sig_algorithm": cert_obj.get("signature_algorithm", {}).get(
                "name", "Unknown"
            ),
            "key_algorithm": cert_obj.get("subject_key_info", {})
            .get("key_algorithm", {})
            .get("name", "Unknown"),
            "validity_start": cert_obj.get("validity", {}).get("start", ""),
            "validity_end": cert_obj.get("validity", {}).get("end", ""),
            "serial_number": cert_obj.get("serial_number", ""),
        }

    return {"tls_version": tls_version, "cipher_suite": cipher, "cert": cert_parsed}


def zgrab2_intercept(target, port_info):
    """Run zgrab2 with the correct protocol module based on nmap detection."""
    module, proto_type = resolve_zgrab_module(port_info)
    port = port_info["port"]
    svc = port_info["raw_service"]

    if module is None:
        log(f"Skipping {target}:{port} ({svc}) — no zgrab2 module available", "warn")
        return None

    log(f"zgrab2 {module} ({proto_type}) → {target}:{port} [{svc}]", "info")
    result = zgrab2_run(target, port, module)
    if not result:
        log(f"zgrab2 {module} failed for {target}:{port}", "warn")
        return None

    data = result.get("data", {})
    mod_status = data.get(module, {}).get("status", "unknown")

    if mod_status != "success":
        log(f"zgrab2 {module} status: {mod_status}", "warn")
        return None

    output = {
        "ip": result.get("ip", ""),
        "domain": result.get("domain", target),
        "protocol_type": proto_type,
        "zgrab_module": module,
        "nmap_service": svc,
        "tls": None,
        "ssh": None,
        "banner": None,
    }

    # SSH path
    if proto_type == "ssh":
        output["ssh"] = extract_ssh_kex(result)
        return output

    # TLS path (direct or STARTTLS)
    hl = extract_tls_from_any_module(result, module)
    if hl:
        output["tls"] = parse_tls_handshake_log(hl)
        return output

    # Banner-only path (database protocols, etc.)
    output["protocol_type"] = "banner"
    output["banner"] = extract_banner(result, module)
    return output


# ─── Stage 3: PQCScan Quantum Safety Check ──────────────────────────────────


PQCSCAN_SUBCOMMAND = {
    "tls": "tls-scan",
    "smtp": "smtp-scan",
    "imap": "imap-scan",
    "pop3": "pop3-scan",
    "ftp": "ftp-scan",
    "postgres": "postgres-scan",
    "mysql": "mysql-scan",
    "ssh": "ssh-scan",
}


def pqcscan_check(target, port, protocol="tls"):
    """Run pqcscan with the appropriate subcommand, return PQC analysis dict."""
    subcmd = PQCSCAN_SUBCOMMAND.get(protocol, "tls-scan")
    log(f"pqcscan {subcmd} → {target}:{port}", "info")
    out_file = tempfile.mktemp(suffix=".json", prefix="pqcscan_")
    cmd = [str(PQCSCAN_BIN), subcmd, "-t", f"{target}:{port}", "-o", out_file]
    try:
        stdout, stderr, rc = run_cmd(
            cmd, timeout=15, report_title=f"pqcscan {subcmd} ({target}:{port})"
        )
        if rc != 0:
            return None
        if not os.path.exists(out_file):
            return None
        with open(out_file) as f:
            json_str = f.read()
    finally:
        if os.path.exists(out_file):
            os.unlink(out_file)
    try:
        data = json.loads(json_str)
    except (json.JSONDecodeError, ValueError):
        return None

    results = data.get("results", [])
    if not results:
        return {"pqc_supported": False, "hybrid_algos": [], "pqc_algos": []}

    # Handle both Tls and StartTls result variants
    result = results[0]
    tls_data = result.get("Tls") or result.get("StartTls", {}).get("details") or {}
    return {
        "pqc_supported": tls_data.get("pqc_supported", False),
        "hybrid_algos": tls_data.get("hybrid_algos", []) or [],
        "pqc_algos": tls_data.get("pqc_algos", []) or [],
        "nonpqc_algos": tls_data.get("nonpqc_algos", []) or [],
    }


def pqcscan_ssh_check(target, port):
    """Run pqcscan ssh-scan."""
    log(f"pqcscan ssh-scan → {target}:{port}", "info")
    out_file = tempfile.mktemp(suffix=".json", prefix="pqcscan_ssh_")
    cmd = [str(PQCSCAN_BIN), "ssh-scan", "-t", f"{target}:{port}", "-o", out_file]
    try:
        stdout, stderr, rc = run_cmd(
            cmd, timeout=15, report_title=f"pqcscan ssh-scan ({target}:{port})"
        )
        if rc != 0:
            return None
        if not os.path.exists(out_file):
            return None
        with open(out_file) as f:
            json_str = f.read()
    finally:
        if os.path.exists(out_file):
            os.unlink(out_file)
    try:
        data = json.loads(json_str)
    except (json.JSONDecodeError, ValueError):
        return None

    results = data.get("results", [])
    if not results:
        return {"pqc_supported": False, "pqc_algos": [], "nonpqc_algos": []}

    ssh = results[0].get("Ssh", {})
    return {
        "pqc_supported": ssh.get("pqc_supported", False),
        "pqc_algos": ssh.get("pqc_algos", []) or [],
        "nonpqc_algos": ssh.get("nonpqc_algos", []) or [],
    }


# ─── Stage 4: OpenSSL Certificate Extraction ────────────────────────────────


def openssl_cert_info(target, port, zgrab_module=None, starttls=None):
    """Use openssl s_client + x509 to extract certificate details."""
    log(f"openssl → {target}:{port}", "info")
    cmd = [
        "openssl",
        "s_client",
        "-connect",
        f"{target}:{port}",
        "-servername",
        target,
        "-tlsextdebug",
    ]

    # Derive STARTTLS from zgrab2 module name or direct protocol name
    if starttls:
        cmd.extend(["-starttls", starttls])
        log(f"  using -starttls {starttls}", "info")
    elif zgrab_module and zgrab_module in ZGRAB_TO_OPENSSL_STARTTLS:
        starttls_proto = ZGRAB_TO_OPENSSL_STARTTLS[zgrab_module]
        cmd.extend(["-starttls", starttls_proto])
        log(f"  using -starttls {starttls_proto}", "info")

    pem_stdout, _, rc = run_cmd(
        cmd,
        timeout=10,
        stdin_data="\n",
        report_title=f"OpenSSL s_client ({target}:{port})",
    )
    if rc != 0:
        return None

    pem_lines = []
    in_pem = False
    for line in pem_stdout.splitlines():
        if "-----BEGIN CERTIFICATE-----" in line:
            in_pem = True
        if in_pem:
            pem_lines.append(line)
        if "-----END CERTIFICATE-----" in line:
            break

    if not pem_lines:
        return None

    pem_data = "\n".join(pem_lines)
    with tempfile.NamedTemporaryFile(mode="w", suffix=".pem", delete=False) as f:
        f.write(pem_data)
        pem_file = f.name

    try:
        cmd_x509 = [
            "openssl",
            "x509",
            "-in",
            pem_file,
            "-noout",
            "-subject",
            "-issuer",
            "-dates",
            "-serial",
            "-fingerprint",
            "-sha256",
            "-text",
        ]
        cert_out, _, rc2 = run_cmd(
            cmd_x509, timeout=5, report_title=f"OpenSSL x509 ({target}:{port})"
        )
        if rc2 != 0:
            return None

        info = {"raw_pem": pem_data}
        for line in cert_out.splitlines():
            line = line.strip()
            if line.startswith("subject="):
                info["subject"] = line.split("=", 1)[1].strip()
            elif line.startswith("issuer="):
                info["issuer"] = line.split("=", 1)[1].strip()
            elif line.startswith("notBefore="):
                info["not_before"] = line.split("=", 1)[1].strip()
            elif line.startswith("notAfter="):
                info["not_after"] = line.split("=", 1)[1].strip()
            elif line.startswith("serial="):
                info["serial"] = line.split("=", 1)[1].strip()
            elif "Signature Algorithm:" in line and "sig_algorithm" not in info:
                info["sig_algorithm"] = line.split(":", 1)[1].strip()
            elif "Public Key Algorithm:" in line:
                info["pubkey_algorithm"] = line.split(":", 1)[1].strip()
            elif "sha256 Fingerprint=" in line:
                info["fingerprint_sha256"] = line.split("=", 1)[1].strip()

        for line in pem_stdout.splitlines():
            if "Protocol:" in line and line.split(":")[0].strip() == "Protocol":
                info["tls_version"] = line.split(":", 1)[-1].strip()
            elif "Cipher:" in line and line.split(":")[0].strip() == "Cipher":
                info["cipher"] = line.split(":", 1)[-1].strip()
            # OpenSSL 3.x format: "New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384"
            elif "Cipher is " in line:
                info["cipher"] = line.split("Cipher is ")[-1].strip()
            elif "Server Temp Key:" in line or "Peer Temp Key:" in line:
                info["server_temp_key"] = line.split(":", 1)[-1].strip()
            # TLS 1.3: "Negotiated TLS1.3 group: X25519MLKEM768"
            elif "Negotiated TLS1.3 group:" in line:
                info["server_temp_key"] = line.split(":", 1)[-1].strip()

        return info
    finally:
        os.unlink(pem_file)


# ─── testssl Integration ────────────────────────────────────────────────────


def testssl_scan(target, port, starttls=None, include_client_simulations=False, include_http_headers=True):
    """Run testssl with JSON output.
    Default mode omits client simulations because they are expensive; callers can
    enable them explicitly as a second-stage action."""
    import json as _json
    import tempfile as _tempfile

    target_uri = f"{target}:{port}"
    mode = "client-simulations" if include_client_simulations else "deep-analysis"
    if starttls:
        log(f"testssl → {target_uri} (starttls={starttls}, {mode})", "info")
    else:
        log(f"testssl → {target_uri} ({mode})", "info")

    with _tempfile.NamedTemporaryFile(suffix=".json", delete=False) as f:
        json_file = f.name

    try:
        cmd = ["testssl"]
        if starttls:
            if starttls not in TESTSSL_SUPPORTED_STARTTLS:
                log(f"testssl starttls protocol not supported: {starttls}", "warn")
                return None
            cmd.extend(["-t", starttls])

        if include_client_simulations:
            cmd.append("-c")
        else:
            cmd.extend(["-p", "-e", "-S", "-f", "-U"])
            if include_http_headers:
                cmd.append("-h")

        cmd.extend(
            [
                "--jsonfile",
                json_file,
                "--ip",
                "one",
                "--quiet",
                target_uri,
            ]
        )
        timeout = 180 if include_client_simulations else 180
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)

        # Capture raw output to report
        raw = f"Command: {' '.join(cmd)}\n"
        if result.stdout:
            raw += f"\n--- STDOUT ---\n{result.stdout}"
        if result.stderr:
            raw += f"\n--- STDERR ---\n{result.stderr}"
        raw += f"\n--- EXIT CODE: {result.returncode} ---"
        add_report_section(f"testssl ({target}:{port})", raw, tool="testssl")

        if not os.path.exists(json_file):
            log(f"testssl: no JSON output generated", "warn")
            return None

        with open(json_file, "r") as f:
            try:
                data = _json.load(f)
            except _json.JSONDecodeError:
                # testssl JSON might have multiple objects, try reading as JSONL
                f.seek(0)
                data = []
                for line in f:
                    line = line.strip()
                    if line:
                        try:
                            data.append(_json.loads(line))
                        except _json.JSONDecodeError:
                            pass

        if not data:
            return None

        return _parse_testssl_json(data)
    except subprocess.TimeoutExpired:
        log(f"testssl timed out for {target}:{port}", "warn")
        return None
    except Exception as e:
        log(f"testssl error: {e}", "err")
        return None
    finally:
        if os.path.exists(json_file):
            os.unlink(json_file)


def _parse_testssl_json(entries):
    """Parse testssl JSON output into structured data for CBOM enrichment."""
    def _parse_cert_ref(eid):
        host_match = re.search(r"<hostCert#(\d+)>", eid)
        interm_match = re.search(r"<#(\d+)>", eid)
        host_idx = int(host_match.group(1)) if host_match else None
        interm_idx = int(interm_match.group(1)) if interm_match else None
        return host_idx, interm_idx

    def _blank_cert_variant(host_idx):
        return {
            "id": f"hostCert#{host_idx}",
            "host_cert_index": host_idx,
            "subject": None,
            "subject_alt_names": [],
            "issuer_hint": None,
            "signature_algorithm": None,
            "signature_category": "Unknown",
            "signature_break_year": None,
            "public_key_algorithm": None,
            "public_key_bits": None,
            "public_key_details": None,
            "public_key_category": "Unknown",
            "public_key_break_year": None,
            "serial_number": None,
            "fingerprint_sha256": None,
            "not_before": None,
            "not_after": None,
            "expiration_status": None,
            "trust_status": None,
            "trust_failed": False,
            "chain_complete": None,
            "intermediates": [],
        }

    def _blank_intermediate(idx):
        return {
            "position": idx,
            "subject": None,
            "issuer": None,
            "chain_label": None,
            "fingerprint_sha256": None,
            "not_before": None,
            "not_after": None,
            "expiration_status": None,
            "signature_algorithm": None,
            "signature_category": "Unknown",
            "signature_break_year": None,
            "public_key_algorithm": None,
            "public_key_bits": None,
            "public_key_details": None,
            "public_key_category": "Unknown",
            "public_key_break_year": None,
            "trust_status": None,
        }

    def _classify_public_key_material(algorithm, bits):
        if not algorithm and not bits:
            return {
                "category": "Unknown",
                "break_year": None,
            }
        algo = (algorithm or "").lower()
        if "rsa" in algo:
            return classify_algorithm("RSA", key_size=bits or 0, primitive="signature")
        if "ec" in algo or "ecdsa" in algo:
            return classify_algorithm("ECDSA", key_size=bits or 0, primitive="signature")
        if "ed25519" in algo:
            return classify_algorithm("Ed25519", key_size=bits or 0, primitive="signature")
        if "ed448" in algo:
            return classify_algorithm("Ed448", key_size=bits or 0, primitive="signature")
        if "ml-dsa" in algo or "mldsa" in algo or "dilithium" in algo:
            return classify_algorithm(algorithm, key_size=bits or 0, primitive="signature")
        return {
            "category": "Unknown",
            "break_year": None,
            "hybrid": False,
            "quantum_vulnerable": None,
        }

    if isinstance(entries, dict):
        if isinstance(entries.get("scanResult"), list):
            entries = entries.get("scanResult", [])
        else:
            entries = [entries]

    result = {
        "protocols": {},  # "TLS1_3": "offered", etc.
        "ciphers": [],  # [{name, kex, encryption, bits, grade, iana_name}]
        "cert_chain": [],  # [{subject, issuer, sig_alg, key_size, key_type, not_before, not_after}]
        "cert_key_size": None,  # e.g. "RSA 2048 bits"
        "cert_sig_algorithm": None,
        "vulnerabilities": [],  # [{name, status}]
        "pfs_curves": [],
        "pfs_dhe_groups": [],
        "http_headers": {},
        "cert_trust": {},
        "client_simulations": {},
        "session_resumption": {},
        "alpn_protocols": None,
        "raw_findings": [],
        "grouped_findings": {},
        "certificate_variants": [],
        "chain_certificates": [],
        "chain_summary": {},
    }
    cert_variants = {}
    cert_intermediates = defaultdict(dict)

    for entry in entries:
        if not isinstance(entry, dict):
            continue
        eid = entry.get("id", "")
        finding = entry.get("finding", "")
        severity = entry.get("severity", "INFO")
        raw_entry = {
            "id": eid,
            "severity": severity,
            "finding": finding,
        }
        if entry.get("cwe"):
            raw_entry["cwe"] = entry.get("cwe")
        result["raw_findings"].append(raw_entry)

        # Protocol support
        if eid in ("SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3"):
            offered = "not offered" not in finding.lower()
            result["protocols"][eid] = offered

        # Cipher suite enumeration
        elif eid.startswith("cipher_"):
            # Format: "x1302   TLS_AES_256_GCM_SHA384  ECDH/MLKEM AESGCM  256  TLS_AES_256_GCM_SHA384"
            cols = [c.strip() for c in finding.split("  ") if c.strip()]
            hex_code = cols[0] if len(cols) > 0 and cols[0].startswith("x") else ""
            cipher_name = cols[1] if len(cols) > 1 else ""
            kex_enc = cols[2] if len(cols) > 2 else ""
            bits = cols[3] if len(cols) > 3 else ""
            iana_name = cols[4] if len(cols) > 4 else cipher_name

            # Split kex and encryption: TLS 1.2 has them in separate columns,
            # TLS 1.3 has them combined in one column
            kex = kex_enc
            encryption = ""
            for enc_kw in ["AESGCM", "ChaCha20", "3DES", "CCM", "NULL"]:
                idx = kex_enc.find(enc_kw)
                if idx > 0:
                    kex = kex_enc[:idx].strip()
                    encryption = kex_enc[idx:].strip()
                    break
            # TLS 1.2 parsing fallback
            if not encryption and len(cols) > 4:
                kex = cols[2] if len(cols) > 2 else kex_enc
                encryption = cols[3] if len(cols) > 3 else ""
                bits = cols[4] if len(cols) > 4 else bits

            result["ciphers"].append(
                {
                    "hex": hex_code,
                    "name": cipher_name,
                    "iana_name": iana_name,
                    "kex": kex,
                    "encryption": encryption,
                    "bits": bits,
                }
            )

        # PFS / Curves
        elif eid in ("supportedcurves", "PFS_ECDHE_curves"):
            if "not offered" not in finding.lower() and finding:
                result["pfs_curves"].append(finding)
        elif eid == "PFS_DHE_groups":
            result["pfs_dhe_groups"].append(finding)

        # HTTP Security Headers
        elif eid in ("HSTS", "HSTS_time", "HTTP_banner", "HPKP", "server_banner"):
            result["http_headers"][eid] = finding

        # Certificate Trust
        elif eid.startswith("cert_trust_") or eid == "cert_expirationStatus":
            result["cert_trust"][eid.replace("cert_trust_", "")] = finding

        # Legacy Client Simulations (Browsers/OSes natively output by testssl)
        elif eid.startswith("clientsimulation-"):
            label = eid.replace("clientsimulation-", "").replace("_", " ").replace("-", " ").strip()
            result["client_simulations"][label.title()] = finding
        elif any(eid.startswith(p) for p in ("Android", "Chrome", "Edge", "Firefox", "IE_", "Safari", "Java", "OpenSSL", "Apple", "Windows")):
            result["client_simulations"][eid] = finding

        # Session Resumption & ALPN
        elif eid.startswith("session_resumption"):
            result["session_resumption"][eid.replace("session_resumption_", "")] = finding
        elif eid == "ALPN_protocols":
            result["alpn_protocols"] = finding

        # Certificate data
        elif eid.startswith("cert_keySize"):
            result["cert_key_size"] = finding
            m = re.search(r"(RSA|EC)\s+(\d+)\s+bits", finding)
            if m:
                result["cert_key_size_parsed"] = {
                    "type": m.group(1),
                    "bits": int(m.group(2)),
                    "raw": finding,
                }
            host_idx, _ = _parse_cert_ref(eid)
            if host_idx:
                variant = cert_variants.setdefault(host_idx, _blank_cert_variant(host_idx))
                variant["public_key_details"] = finding
                if m:
                    variant["public_key_algorithm"] = m.group(1)
                    variant["public_key_bits"] = int(m.group(2))
                    pk_class = _classify_public_key_material(m.group(1), int(m.group(2)))
                    variant["public_key_category"] = pk_class.get("category", "Unknown")
                    variant["public_key_break_year"] = pk_class.get("break_year")
        elif eid.startswith("cert_signatureAlgorithm"):
            result["cert_sig_algorithm"] = finding
            host_idx, _ = _parse_cert_ref(eid)
            if host_idx:
                variant = cert_variants.setdefault(host_idx, _blank_cert_variant(host_idx))
                variant["signature_algorithm"] = finding
                sig_class = classify_algorithm(finding, primitive="signature")
                variant["signature_category"] = sig_class.get("category", "Unknown")
                variant["signature_break_year"] = sig_class.get("break_year")
        elif eid.startswith("intermediate_cert_chain"):
            result.setdefault("intermediate_chains", []).append(finding)
            host_idx, interm_idx = _parse_cert_ref(eid)
            if host_idx and interm_idx:
                intermediate = cert_intermediates[host_idx].setdefault(
                    interm_idx, _blank_intermediate(interm_idx)
                )
                intermediate["chain_label"] = finding
                if "<--" in finding:
                    parts = [p.strip() for p in finding.split("<--")]
                    if parts:
                        intermediate["subject"] = parts[0]
                    if len(parts) > 1:
                        intermediate["issuer"] = parts[-1]
        elif eid.startswith("intermediate_cert_signatureAlgorithm"):
            host_idx, interm_idx = _parse_cert_ref(eid)
            if host_idx and interm_idx:
                intermediate = cert_intermediates[host_idx].setdefault(interm_idx, _blank_intermediate(interm_idx))
                intermediate["signature_algorithm"] = finding
                sig_class = classify_algorithm(finding, primitive="signature")
                intermediate["signature_category"] = sig_class.get("category", "Unknown")
                intermediate["signature_break_year"] = sig_class.get("break_year")
        elif eid.startswith("intermediate_cert_keySize"):
            host_idx, interm_idx = _parse_cert_ref(eid)
            if host_idx and interm_idx:
                intermediate = cert_intermediates[host_idx].setdefault(interm_idx, _blank_intermediate(interm_idx))
                intermediate["public_key_details"] = finding
                m = re.search(r"(RSA|EC)\s+(\d+)\s+bits", finding)
                if m:
                    intermediate["public_key_algorithm"] = m.group(1)
                    intermediate["public_key_bits"] = int(m.group(2))
                    pk_class = _classify_public_key_material(m.group(1), int(m.group(2)))
                    intermediate["public_key_category"] = pk_class.get("category", "Unknown")
                    intermediate["public_key_break_year"] = pk_class.get("break_year")
        elif eid.startswith("intermediate_cert_commonName"):
            host_idx, interm_idx = _parse_cert_ref(eid)
            if host_idx and interm_idx:
                intermediate = cert_intermediates[host_idx].setdefault(interm_idx, _blank_intermediate(interm_idx))
                intermediate["subject"] = finding
        elif eid.startswith("cert_notBefore"):
            result["cert_not_before"] = finding
            host_idx, _ = _parse_cert_ref(eid)
            if host_idx:
                cert_variants.setdefault(host_idx, _blank_cert_variant(host_idx))["not_before"] = finding
        elif eid.startswith("cert_notAfter"):
            result["cert_not_after"] = finding
            host_idx, _ = _parse_cert_ref(eid)
            if host_idx:
                cert_variants.setdefault(host_idx, _blank_cert_variant(host_idx))["not_after"] = finding
        elif eid.startswith("cert_fingerprintSHA256"):
            result["cert_fingerprint_sha256"] = finding
            host_idx, _ = _parse_cert_ref(eid)
            if host_idx:
                cert_variants.setdefault(host_idx, _blank_cert_variant(host_idx))["fingerprint_sha256"] = finding.replace(":", "").upper()
        elif eid.startswith("cert_serialNumber"):
            result["cert_serial"] = finding
            host_idx, _ = _parse_cert_ref(eid)
            if host_idx:
                cert_variants.setdefault(host_idx, _blank_cert_variant(host_idx))["serial_number"] = finding
        elif eid.startswith("cert_commonName"):
            host_idx, _ = _parse_cert_ref(eid)
            if host_idx:
                cert_variants.setdefault(host_idx, _blank_cert_variant(host_idx))["subject"] = finding
        elif eid.startswith("cert_subjectAltName"):
            host_idx, _ = _parse_cert_ref(eid)
            if host_idx:
                variant = cert_variants.setdefault(host_idx, _blank_cert_variant(host_idx))
                sans = [item.strip() for item in re.split(r"[, ]+", finding) if item.strip()]
                variant["subject_alt_names"] = sans
        elif eid.startswith("cert_caIssuers"):
            host_idx, _ = _parse_cert_ref(eid)
            if host_idx:
                cert_variants.setdefault(host_idx, _blank_cert_variant(host_idx))["issuer_hint"] = finding
        elif eid.startswith("cert_chain_of_trust"):
            host_idx, _ = _parse_cert_ref(eid)
            if host_idx:
                variant = cert_variants.setdefault(host_idx, _blank_cert_variant(host_idx))
                variant["trust_status"] = finding
                lowered = finding.lower()
                variant["trust_failed"] = any(flag in lowered for flag in ("failed", "incomplete", "not trusted"))
                variant["chain_complete"] = "incomplete" not in lowered
        elif eid.startswith("cert_expirationStatus"):
            host_idx, _ = _parse_cert_ref(eid)
            if host_idx:
                cert_variants.setdefault(host_idx, _blank_cert_variant(host_idx))["expiration_status"] = finding
        elif eid.startswith("intermediate_cert_fingerprintSHA256"):
            host_idx, interm_idx = _parse_cert_ref(eid)
            if host_idx and interm_idx:
                cert_intermediates[host_idx].setdefault(
                    interm_idx, _blank_intermediate(interm_idx)
                )["fingerprint_sha256"] = finding.replace(":", "").upper()
        elif eid.startswith("intermediate_cert_notBefore"):
            host_idx, interm_idx = _parse_cert_ref(eid)
            if host_idx and interm_idx:
                cert_intermediates[host_idx].setdefault(
                    interm_idx, _blank_intermediate(interm_idx)
                )["not_before"] = finding
        elif eid.startswith("intermediate_cert_notAfter"):
            host_idx, interm_idx = _parse_cert_ref(eid)
            if host_idx and interm_idx:
                cert_intermediates[host_idx].setdefault(
                    interm_idx, _blank_intermediate(interm_idx)
                )["not_after"] = finding
        elif eid.startswith("intermediate_cert_expiration"):
            host_idx, interm_idx = _parse_cert_ref(eid)
            if host_idx and interm_idx:
                cert_intermediates[host_idx].setdefault(
                    interm_idx, _blank_intermediate(interm_idx)
                )["expiration_status"] = finding
        elif eid.startswith("intermediate_cert_badOCSP"):
            host_idx, _ = _parse_cert_ref(eid)
            if host_idx:
                cert_variants.setdefault(host_idx, _blank_cert_variant(host_idx))["intermediate_ocsp_status"] = finding

        # Vulnerabilities (Explicit Known IDs + fallback)
        elif eid in ("BEAST", "LUCKY13", "SWEET32", "POODLE_SSL", "Fallback_SCSV", "FREAK", "LOGJAM", "LOGJAM-common_primes", "DROWN", "CRIME", "BREACH", "HEARTBLEED", "ROBOT", "TICKETBLEED", "CCS", "RC4"):
            is_vuln = "not vulnerable" not in finding.lower() and severity in ("HIGH", "CRITICAL", "MEDIUM", "LOW")
            result["vulnerabilities"].append({
                "name": eid,
                "vulnerable": is_vuln,
                "detail": finding,
                "severity": severity
            })
        elif finding and ("vulnerable" in finding.lower() or "not vulnerable" in finding.lower()):
            is_vuln = "not vulnerable" not in finding.lower()
            # Prevent double-adding if handled above
            if not any(v["name"] == eid for v in result["vulnerabilities"]):
                result["vulnerabilities"].append({
                    "name": eid,
                    "vulnerable": is_vuln,
                    "detail": finding,
                    "severity": severity
                })

    grouped = {}
    for entry in result["raw_findings"]:
        eid = entry.get("id", "")
        if not eid:
            group = "meta"
        elif eid.startswith("cipher_"):
            group = "cipher_enumeration"
        elif eid.startswith("clientsimulation-"):
            group = "client_simulation"
        elif eid.startswith("cert_") or eid.startswith("intermediate_cert_"):
            group = "certificate"
        elif eid.startswith("session_resumption"):
            group = "session_resumption"
        elif eid in ("supportedcurves", "PFS_ECDHE_curves", "PFS_DHE_groups"):
            group = "forward_secrecy"
        elif eid in ("HSTS", "HSTS_time", "HTTP_banner", "HPKP", "server_banner", "ALPN_protocols"):
            group = "http_and_alpn"
        elif eid in ("SSLv2", "SSLv3", "TLS1", "TLS1_1", "TLS1_2", "TLS1_3"):
            group = "protocols"
        elif "vulnerable" in str(entry.get("finding", "")).lower():
            group = "vulnerabilities"
        else:
            group = eid.split("_", 1)[0].lower() if "_" in eid else "misc"
        grouped.setdefault(group, []).append(entry)
    selected_variant = None
    for host_idx in sorted(cert_variants):
        variant = cert_variants[host_idx]
        variant["intermediates"] = [
            cert_intermediates[host_idx][idx]
            for idx in sorted(cert_intermediates[host_idx])
        ]
        if not selected_variant:
            selected_variant = variant
    result["certificate_variants"] = [
        cert_variants[idx] for idx in sorted(cert_variants)
    ]
    if selected_variant:
        if selected_variant.get("public_key_details"):
            result["cert_key_size"] = selected_variant["public_key_details"]
        if selected_variant.get("signature_algorithm"):
            result["cert_sig_algorithm"] = selected_variant["signature_algorithm"]
        if selected_variant.get("not_before"):
            result["cert_not_before"] = selected_variant["not_before"]
        if selected_variant.get("not_after"):
            result["cert_not_after"] = selected_variant["not_after"]
        if selected_variant.get("fingerprint_sha256"):
            result["cert_fingerprint_sha256"] = selected_variant["fingerprint_sha256"]
        if selected_variant.get("serial_number"):
            result["cert_serial"] = selected_variant["serial_number"]
        result["chain_certificates"] = [
            {
                "position": 0,
                "subject": selected_variant.get("subject"),
                "issuer": selected_variant.get("issuer_hint"),
                "signature_algorithm": selected_variant.get("signature_algorithm"),
                "signature_category": selected_variant.get("signature_category", "Unknown"),
                "signature_break_year": selected_variant.get("signature_break_year"),
                "public_key_algorithm": selected_variant.get("public_key_algorithm"),
                "public_key_bits": selected_variant.get("public_key_bits"),
                "public_key_details": selected_variant.get("public_key_details"),
                "public_key_category": selected_variant.get("public_key_category", "Unknown"),
                "public_key_break_year": selected_variant.get("public_key_break_year"),
                "not_before": selected_variant.get("not_before"),
                "not_after": selected_variant.get("not_after"),
                "fingerprint_sha256": selected_variant.get("fingerprint_sha256"),
                "serial_number": selected_variant.get("serial_number"),
                "trust_status": selected_variant.get("trust_status"),
                "is_leaf": True,
                "is_intermediate": False,
            }
        ] + [
            {
                "position": intermediate.get("position"),
                "subject": intermediate.get("subject"),
                "issuer": intermediate.get("issuer"),
                "signature_algorithm": intermediate.get("signature_algorithm"),
                "signature_category": intermediate.get("signature_category", "Unknown"),
                "signature_break_year": intermediate.get("signature_break_year"),
                "public_key_algorithm": intermediate.get("public_key_algorithm"),
                "public_key_bits": intermediate.get("public_key_bits"),
                "public_key_category": intermediate.get("public_key_category", "Unknown"),
                "not_before": intermediate.get("not_before"),
                "not_after": intermediate.get("not_after"),
                "fingerprint_sha256": intermediate.get("fingerprint_sha256"),
                "trust_status": intermediate.get("trust_status"),
                "chain_label": intermediate.get("chain_label"),
                "is_leaf": False,
                "is_intermediate": True,
            }
            for intermediate in selected_variant.get("intermediates", [])
        ]
        expiries = [
            cert.get("not_after")
            for cert in result["chain_certificates"]
            if cert.get("not_after")
        ]
        result["chain_summary"] = {
            "transmitted_cert_count": len(result["chain_certificates"]),
            "intermediate_count": len(selected_variant.get("intermediates", [])),
            "leaf_signature_category": selected_variant.get("signature_category", "Unknown"),
            "leaf_public_key_category": selected_variant.get("public_key_category", "Unknown"),
            "chain_complete": selected_variant.get("chain_complete"),
            "trust_failures": 1 if selected_variant.get("trust_failed") else 0,
            "trust_status": selected_variant.get("trust_status"),
            "earliest_expiry": min(expiries) if expiries else selected_variant.get("not_after"),
            "signature_coverage": "leaf-only",
        }
    result["grouped_findings"] = grouped
    return result


def enrich_cbom_with_testssl(cbom, testssl_data):
    """Merge testssl cipher enumeration and cert chain data into existing CBOM."""
    if not testssl_data:
        return cbom

    # Add all supported cipher suites to algorithms
    existing_ciphers = {a.get("name", "").upper() for a in cbom.get("algorithms", [])}
    for cipher in testssl_data.get("ciphers", []):
        name = cipher.get("name", "")
        if not name or name.upper() in existing_ciphers:
            continue

        cipher_norm = normalize_algorithm_name(name)
        classification = classify_algorithm(cipher_norm)
        _, mode, bits = infer_cipher(name)

        cbom["algorithms"].append(
            {
                "name": cipher_norm,
                "asset_type": "algorithm",
                "primitive": "encryption",
                "mode": mode,
                "crypto_functions": ["encryption", "decryption"],
                "classical_security_level": f"{bits} bits"
                if bits
                else (
                    cipher.get("bits", "") + " bits" if cipher.get("bits") else "Varies"
                ),
                "oid": "N/A",
                "quantum_vulnerable": classification.get("quantum_vulnerable"),
                "pqc_category": classification.get("category", "Unknown"),
                "break_year": classification.get("break_year"),
                "hybrid": classification.get("hybrid", False),
                "negotiated": False,  # This was not the negotiated cipher
            }
        )

    # Add cert key size if available
    if testssl_data.get("cert_key_size_parsed"):
        ks = testssl_data["cert_key_size_parsed"]
        # Update existing certificate entries with key size
        for cert in cbom.get("certificates", []):
            cert["key_size"] = f"{ks['type']} {ks['bits']} bits"
            cert["key_type"] = ks["type"]
            cert["key_bits"] = ks["bits"]

    # Add cert to dependency graph
    certs = cbom.get("certificates", [])
    if certs:
        cert = certs[0]
        cert_ref = f"cert:{cert.get('serial_number', 'unknown')[:16]}"
        cert_ref_lower = cert_ref.lower().replace(" ", "")
        # Add cert as algorithm component for CycloneDX
        sig_algo = cert.get("signature_algorithm_reference", "").split(" (")[0]
        if sig_algo:
            cbom["algorithms"].append(
                {
                    "name": sig_algo,
                    "asset_type": "algorithm",
                    "primitive": "signature",
                    "mode": "N/A",
                    "crypto_functions": ["signing", "verification"],
                    "classical_security_level": "Varies",
                    "public_key_bits": cert.get("key_bits"),
                    "public_key_algorithm": cert.get("key_type"),
                    "oid": "N/A",
                    "quantum_vulnerable": cert.get("sig_classification") != "Safe",
                    "pqc_category": cert.get("sig_classification", "Unknown"),
                    "break_year": cert.get("sig_break_year"),
                    "hybrid": False,
                }
            )
        # Add cert ref to service dependency
        for dep in cbom.get("dependencies", []):
            if cert_ref_lower not in [
                d.lower().replace(" ", "") for d in dep.get("dependsOn", [])
            ]:
                dep["dependsOn"].append(cert_ref)

    # Add all supported protocols
    protocols = testssl_data.get("protocols", {})
    if protocols:
        cbom["supported_protocols"] = {
            k: "offered" if v else "not offered" for k, v in protocols.items()
        }

    # Attach all new testssl metadata directly to the CBOM root or appropriate nesting
    cbom["pfs_curves"] = testssl_data.get("pfs_curves", [])
    cbom["pfs_dhe_groups"] = testssl_data.get("pfs_dhe_groups", [])
    cbom["http_headers"] = testssl_data.get("http_headers", {})
    cbom["cert_trust"] = testssl_data.get("cert_trust", {})
    cbom["client_simulations"] = testssl_data.get("client_simulations", {})
    cbom["session_resumption"] = testssl_data.get("session_resumption", {})
    cbom["alpn_protocols"] = testssl_data.get("alpn_protocols")
    cbom["chain_certificates"] = testssl_data.get("chain_certificates", [])
    cbom["chain_summary"] = testssl_data.get("chain_summary", {})
    cbom["certificate_variants"] = testssl_data.get("certificate_variants", [])
    
    # Merge vulnerabilities
    if "vulnerabilities" not in cbom:
        cbom["vulnerabilities"] = []
    existing_vulns = {v.get("name") for v in cbom["vulnerabilities"]}
    for v in testssl_data.get("vulnerabilities", []):
        if v["name"] not in existing_vulns:
            cbom["vulnerabilities"].append(v)

    return cbom


def is_pqc(name):
    """Quick PQC check using the classifier."""
    if not name:
        return False
    result = classify_algorithm(name)
    return result["category"] in (PqcCategory.SAFE.value,)


OID_MAP = {
    # ── TLS Cipher Suites (RFC 5289, RFC 8446) ──
    "AES-128-GCM": "2.16.840.1.101.3.4.1.6",
    "AES-256-GCM": "2.16.840.1.101.3.4.1.46",
    "AES-128-CCM": "2.16.840.1.101.3.4.1.7",
    "AES-256-CCM": "2.16.840.1.101.3.4.1.47",
    "CHACHA20-POLY1305": "1.2.840.113549.1.1.14",
    # TLS 1.3 cipher suite full names (IETF assigned)
    "TLS-AES-128-GCM-SHA256": "1.2.840.113549.1.9.16.3.17",
    "TLS-AES-256-GCM-SHA384": "1.2.840.113549.1.9.16.3.18",
    "TLS-CHACHA20-POLY1305-SHA256": "1.2.840.113549.1.9.16.3.19",
    "TLS-AES-128-CCM-SHA256": "1.2.840.113549.1.9.16.3.20",
    "TLS-AES-128-CCM-8-SHA256": "1.2.840.113549.1.9.16.3.21",
    # Common TLS 1.2 cipher suites (IANA registry)
    "ECDHE-RSA-AES-128-GCM-SHA256": "1.2.840.113549.1.9.16.3.48",
    "ECDHE-RSA-AES-256-GCM-SHA384": "1.2.840.113549.1.9.16.3.49",
    "ECDHE-ECDSA-AES-128-GCM-SHA256": "1.2.840.113549.1.9.16.3.46",
    "ECDHE-ECDSA-AES-256-GCM-SHA384": "1.2.840.113549.1.9.16.3.47",
    # ── Signature Algorithms (RFC 3279, RFC 5758, RFC 8017) ──
    "SHA256WITHRSAENCRYPTION": "1.2.840.113549.1.1.11",
    "SHA384WITHRSAENCRYPTION": "1.2.840.113549.1.1.12",
    "SHA512WITHRSAENCRYPTION": "1.2.840.113549.1.1.13",
    "SHA1WITHRSAENCRYPTION": "1.2.840.113549.1.1.5",
    "ECDSA-WITH-SHA256": "1.2.840.10045.4.3.2",
    "ECDSA-WITH-SHA384": "1.2.840.10045.4.3.3",
    "ECDSA-WITH-SHA512": "1.2.840.10045.4.3.4",
    "ED25519": "1.3.101.112",
    "ED448": "1.3.101.113",
    # ── TLS Protocol Versions ──
    "TLS1.3": "1.3.6.1.5.5.7.1.30",
    "TLS1.2": "1.3.6.1.5.5.7.1.29",
    "TLSV1.3": "1.3.6.1.5.5.7.1.30",
    "TLSV1.2": "1.3.6.1.5.5.7.1.29",
    "TLSV1.1": "1.3.6.1.5.5.7.1.28",
    "TLSV1": "1.3.6.1.5.5.7.1.27",
    # ── Named Curves (RFC 5480, RFC 7748, RFC 8446) ──
    "X25519": "1.3.101.110",
    "X448": "1.3.101.111",
    "SECP256R1": "1.2.840.10045.3.1.7",
    "PRIME256V1": "1.2.840.10045.3.1.7",
    "SECP384R1": "1.3.132.0.34",
    "SECP521R1": "1.3.132.0.35",
    # ── PQC / Hybrid Groups (draft OIDs) ──
    "X25519MLKEM768": "1.3.6.1.4.1.64498.1.1",
    "SECP256R1MLKEM768": "1.3.6.1.4.1.64498.1.2",
    "SECP384R1MLKEM1024": "1.3.6.1.4.1.64498.1.3",
    "MLKEM512": "2.16.840.1.114027.80.8.1.1",
    "MLKEM768": "2.16.840.1.114027.80.8.1.2",
    "MLKEM1024": "2.16.840.1.114027.80.8.1.3",
    "ML-DSA-44": "2.16.840.1.114027.80.8.1.4",
    "ML-DSA-65": "2.16.840.1.114027.80.8.1.5",
    "ML-DSA-87": "2.16.840.1.114027.80.8.1.6",
    # ── RSA Key Exchange ──
    "RSA": "1.2.840.113549.1.1.1",
    # ── Hash Functions ──
    "SHA-1": "1.3.14.3.2.26",
    "SHA-256": "2.16.840.1.101.3.4.2.1",
    "SHA-384": "2.16.840.1.101.3.4.2.2",
    "SHA-512": "2.16.840.1.101.3.4.2.3",
    # ── Certificate Key Types ──
    "ID-EC-PUBLIC-KEY": "1.2.840.10045.2.1",
    "EC": "1.2.840.10045.2.1",
    # ── SSH Algorithm OIDs (for CBOM compliance) ──
    "CURVE25519-SHA256@LIBSSH.ORG": "1.3.101.110",
    "ECDH-SHA2-NISTP256": "1.2.840.10045.3.1.7",
    "ECDH-SHA2-NISTP384": "1.3.132.0.34",
    "ECDH-SHA2-NISTP521": "1.3.132.0.35",
    "DIFFIE-HELLMAN-GROUP-EXCHANGE-SHA256": "1.2.840.113549.1.1.11",
    "DIFFIE-HELLMAN-GROUP14-SHA1": "1.3.14.3.2.26",
    "SSH-RSA": "1.2.840.113549.1.1.1",
    "SSH-DSS": "1.2.840.10040.4.1",
    "ECDSA-SHA2-NISTP256": "1.2.840.10045.4.3.2",
    "SSH-ED25519": "1.3.101.112",
    "AES128-CTR": "2.16.840.1.101.3.4.1.6",
    "AES192-CTR": "2.16.840.1.101.3.4.1.26",
    "AES256-CTR": "2.16.840.1.101.3.4.1.46",
    "CHACHA20-POLY1305@OPENSSH.COM": "1.2.840.113549.1.1.14",
    "AES128-GCM@OPENSSH.COM": "2.16.840.1.101.3.4.1.6",
    "AES256-GCM@OPENSSH.COM": "2.16.840.1.101.3.4.1.46",
}


def _resolve_oid(name):
    """Look up OID for an algorithm name. Handles various naming conventions."""
    if not name:
        return "N/A"
    # Direct lookup
    if name in OID_MAP:
        return OID_MAP[name]
    # Case-insensitive lookup
    upper = name.upper()
    if upper in OID_MAP:
        return OID_MAP[upper]
    # Strip common prefixes/suffixes for cipher suites
    # "TLS-AES-256-GCM-SHA384" → try "AES-256-GCM" (mode+cipher)
    if upper.startswith("TLS-"):
        base = upper[4:]  # "AES-256-GCM-SHA384"
        # Try removing hash suffix: "AES-256-GCM-SHA384" → "AES-256-GCM"
        parts = base.rsplit("-", 1)
        if len(parts) == 2 and parts[1] in ("SHA256", "SHA384", "SHA512"):
            if parts[0] in OID_MAP:
                return OID_MAP[parts[0]]
    # For sig algorithms: try case-insensitive match
    # "sha256WithRSAEncryption" → "SHA256WITHRSAENCRYPTION"
    normalized_upper = upper.replace("-", "").replace("_", "")
    for key, val in OID_MAP.items():
        if key.replace("-", "").replace("_", "") == normalized_upper:
            return val
    return "N/A"


def infer_cipher(cipher_name):
    name = cipher_name.upper()
    if "AES_128_GCM" in name:
        return "AES-128-GCM", "gcm", 128
    if "AES_256_GCM" in name:
        return "AES-256-GCM", "gcm", 256
    if "CHACHA20_POLY1305" in name:
        return "CHACHA20-POLY1305", "aead", 256
    if "AES_128_CCM" in name:
        return "AES-128-CCM", "ccm", 128
    if "AES_256_CCM" in name:
        return "AES-256-CCM", "ccm", 256
    return cipher_name, "", 0


def _make_algo_entry(name, primitive, mode, crypto_functions, classical_bits, oid=None):
    """Create an algorithm entry with PQC classification."""
    normalized = normalize_algorithm_name(name)
    classification = classify_algorithm(normalized, primitive=primitive)
    return {
        "name": normalized,
        "asset_type": "algorithm",
        "primitive": primitive,
        "mode": mode,
        "crypto_functions": crypto_functions,
        "classical_security_level": f"{classical_bits} bits"
        if classical_bits
        else "Varies",
        "oid": oid or _resolve_oid(normalized),
        "quantum_vulnerable": classification.get("quantum_vulnerable"),
        "pqc_category": classification["category"],
        "break_year": classification.get("break_year"),
        "hybrid": classification.get("hybrid", False),
    }


def _build_dependencies(
    service_ref, protocol_name, protocol_version, algos, cert_ref=None
):
    """Build SERVICE→PROTOCOL→CIPHER→ALGORITHM dependency graph."""
    deps = []
    proto_ref = (
        f"protocol:{protocol_name.lower()}-{protocol_version.lower().replace('.', '-')}"
    )
    cipher_refs = []

    for a in algos:
        algo_name = a.get("name", "unknown").lower().replace("-", "").replace(" ", "")
        algo_ref = f"algo:{algo_name}"
        cipher_refs.append(algo_ref)

    service_deps = [proto_ref] + cipher_refs
    if cert_ref:
        service_deps.append(cert_ref)

    deps.append({"ref": service_ref, "dependsOn": service_deps})
    deps.append({"ref": proto_ref, "dependsOn": cipher_refs})

    return deps


# ─── CBOM Generation (CERT-In compliant) ─────────────────────────────────────


def generate_cbom(target, port, zgrab_result, pqc_data, openssl_data, proto_type):
    """Generate CERT-In compliant CBOM."""
    now = datetime.now(timezone.utc).isoformat()

    # ─── SSH CBOM ───────────────────────────────────────────────────────
    if proto_type == "ssh" and zgrab_result and zgrab_result.get("ssh"):
        ssh = zgrab_result["ssh"]
        kex_algos = ssh.get("kex_algos", ssh.get("kex_algorithms", []))
        host_key_algos = ssh.get("host_key_algorithms", [])
        enc_c2s = ssh.get("encryption_c2s", [])
        enc_s2c = ssh.get("encryption_s2c", [])

        # Merge pqcscan SSH results if available
        pqc_ssh_algos = []
        if pqc_data and pqc_data.get("pqc_algos"):
            pqc_ssh_algos = pqc_data["pqc_algos"]

        pqc_kex = [a for a in kex_algos if is_pqc(a)] + pqc_ssh_algos
        is_pqc_ready = bool(pqc_kex)

        algorithms = []
        for algo in kex_algos[:8]:
            classification = classify_algorithm(algo, primitive="key_exchange")
            algorithms.append(
                {
                    "name": algo,
                    "asset_type": "algorithm",
                    "primitive": "key_exchange",
                    "mode": "N/A",
                    "crypto_functions": ["key_exchange"],
                    "classical_security_level": "Varies",
                    "oid": _resolve_oid(algo),
                    "quantum_vulnerable": classification.get(
                        "quantum_vulnerable", True
                    ),
                    "pqc_category": classification["category"],
                    "break_year": classification.get("break_year"),
                    "hybrid": classification.get("hybrid", False),
                }
            )
        for algo in host_key_algos[:5]:
            classification = classify_algorithm(algo, primitive="signature")
            algorithms.append(
                {
                    "name": algo,
                    "asset_type": "algorithm",
                    "primitive": "signature",
                    "mode": "N/A",
                    "crypto_functions": ["host_authentication"],
                    "classical_security_level": "Varies",
                    "oid": _resolve_oid(algo),
                    "quantum_vulnerable": classification.get(
                        "quantum_vulnerable", True
                    ),
                    "pqc_category": classification["category"],
                    "break_year": classification.get("break_year"),
                    "hybrid": classification.get("hybrid", False),
                }
            )
        all_enc = list(set(enc_c2s + enc_s2c))[:8]
        for algo in all_enc:
            _, mode, bits = infer_cipher(algo)
            classification = classify_algorithm(algo, primitive="encryption")
            algorithms.append(
                {
                    "name": algo,
                    "asset_type": "algorithm",
                    "primitive": "encryption",
                    "mode": mode,
                    "crypto_functions": ["encryption", "decryption"],
                    "classical_security_level": f"{bits} bits" if bits else "Varies",
                    "oid": _resolve_oid(algo),
                    "quantum_vulnerable": classification.get(
                        "quantum_vulnerable", True
                    ),
                    "pqc_category": classification["category"],
                    "break_year": classification.get("break_year"),
                    "hybrid": classification.get("hybrid", False),
                }
            )

        # Compute readiness score and break year summary from classified algorithms
        weights = {
            "Safe": 100,
            "Transitional": 60,
            "Deprecated": 20,
            "Unsafe": 0,
            "Unknown": 50,
        }
        cats = [a["pqc_category"] for a in algorithms]
        score = round(sum(weights.get(c, 50) for c in cats) / max(len(cats), 1), 1)
        break_summary = {
            "2030": 0,
            "2035": 0,
            "2040": 0,
            "2045": 0,
            "safe": 0,
            "unknown": 0,
        }
        for a in algorithms:
            by = a.get("break_year")
            if by is None and a["pqc_category"] == "Safe":
                break_summary["safe"] += 1
            elif by is None:
                break_summary["unknown"] += 1
            elif by <= 2030:
                break_summary["2030"] += 1
            elif by <= 2035:
                break_summary["2035"] += 1
            elif by <= 2040:
                break_summary["2040"] += 1
            elif by <= 2045:
                break_summary["2045"] += 1

        return {
            "cbom_metadata": {
                "spec_version": "CERT-In CBOM v1.0",
                "generated_at": now,
                "scanner": "QPSS",
                "target": f"{target}:{port}",
                "protocol": "SSH",
                "server_software": ssh.get("server_software", ""),
                "quantum_safe": is_pqc_ready,
                "risk_label": "Quantum-Safe"
                if is_pqc_ready
                else "Vulnerable (HNDL Threat)",
                "pqc_readiness_score": score,
                "break_year_summary": break_summary,
            },
            "algorithms": algorithms,
            "keys": [
                {
                    "name": f"{target}-ssh-host-key",
                    "asset_type": "key",
                    "id": host_key_algos[0] if host_key_algos else "Unknown",
                    "state": "active",
                    "size": "Unknown",
                    "creation_date": "Unknown",
                    "activation_date": "Unknown",
                    "key_exchange_group": pqc_kex[0]
                    if pqc_kex
                    else (kex_algos[0] if kex_algos else "Unknown"),
                    "pqc_hybrid": any(
                        "hybrid" in a.lower() or "x25519" in a.lower() for a in pqc_kex
                    ),
                    "pqc_algorithms": list(set(pqc_kex)),
                }
            ],
            "protocols": [
                {
                    "name": "SSH",
                    "asset_type": "protocol",
                    "version": "SSH-2.0",
                    "cipher_suites": all_enc,
                    "kex_algorithms": kex_algos,
                    "host_key_algorithms": host_key_algos,
                    "oid": "N/A",
                    "key_exchange_group": pqc_kex[0]
                    if pqc_kex
                    else (kex_algos[0] if kex_algos else "Unknown"),
                    "pqc_supported": is_pqc_ready,
                }
            ],
            "certificates": [],
        }

    # ─── Banner-only CBOM (databases, etc.) ─────────────────────────────
    if proto_type in ("banner", "starttls") and not zgrab_result.get("tls"):
        banner = zgrab_result.get("banner", "") if zgrab_result else ""
        module = (
            zgrab_result.get("zgrab_module", "unknown") if zgrab_result else "unknown"
        )
        return {
            "cbom_metadata": {
                "spec_version": "CERT-In CBOM v1.0",
                "generated_at": now,
                "scanner": "QPSS",
                "target": f"{target}:{port}",
                "protocol": module.upper(),
                "banner": banner,
                "quantum_safe": False,
                "risk_label": "No TLS — Cannot Assess PQC",
            },
            "algorithms": [],
            "keys": [],
            "protocols": [
                {
                    "name": module.upper(),
                    "asset_type": "protocol",
                    "version": "Unknown",
                    "cipher_suites": [],
                    "oid": "N/A",
                    "pqc_supported": False,
                }
            ],
            "certificates": [],
        }

    # ─── TLS CBOM ───────────────────────────────────────────────────────
    tls_version = cipher_name = sig_alg = key_algo = "Unknown"
    issuer = subject = "Unknown"
    not_before = not_after = serial = fingerprint = server_temp_key = ""

    if zgrab_result and zgrab_result.get("tls"):
        parsed = zgrab_result["tls"]
        tls_version = parsed["tls_version"]
        cipher_name = parsed["cipher_suite"]
        if parsed.get("cert"):
            c = parsed["cert"]
            sig_alg = c.get("sig_algorithm", sig_alg)
            issuer = c.get("issuer_dn", issuer)
            subject = c.get("subject_dn", subject)
            not_after = c.get("validity_end", not_after)
            not_before = c.get("validity_start", not_before)
            serial = c.get("serial_number", serial)
            key_algo = c.get("key_algorithm", key_algo)

    if openssl_data:
        tls_version = openssl_data.get("tls_version", tls_version)
        if openssl_data.get("cipher"):
            cipher_name = openssl_data["cipher"]
        sig_alg = openssl_data.get("sig_algorithm", sig_alg)
        issuer = openssl_data.get("issuer", issuer)
        subject = openssl_data.get("subject", subject)
        not_before = openssl_data.get("not_before", not_before)
        not_after = openssl_data.get("not_after", not_after)
        serial = openssl_data.get("serial", serial)
        fingerprint = openssl_data.get("fingerprint_sha256", fingerprint)
        key_algo = openssl_data.get("pubkey_algorithm", key_algo)
        server_temp_key = openssl_data.get("server_temp_key", "")

    pqc_supported = False
    hybrid_algos = pqc_algos = []
    if pqc_data:
        pqc_supported = pqc_data.get("pqc_supported", False)
        hybrid_algos = pqc_data.get("hybrid_algos", [])
        pqc_algos = pqc_data.get("pqc_algos", [])

    # Classify using the PQC classifier
    cipher_classification = classify_cipher_suite(cipher_name)
    sig_classification = classify_algorithm(sig_alg, primitive="signature")
    kex_classification = classify_algorithm(
        (hybrid_algos or pqc_algos or [server_temp_key or ""])[0]
        if (hybrid_algos or pqc_algos or server_temp_key)
        else "Unknown",
        primitive="key_exchange",
    )

    is_pqc_ready = (
        pqc_supported or kex_classification.get("category") == PqcCategory.SAFE.value
    )
    cipher_norm = normalize_algorithm_name(cipher_name)
    _, cipher_mode, cipher_bits = infer_cipher(cipher_name)

    kex_group = "Unknown"
    if hybrid_algos:
        kex_group = hybrid_algos[0]
    elif pqc_algos:
        kex_group = pqc_algos[0]
    elif server_temp_key:
        kex_group = server_temp_key

    proto_label = "TLS"
    if zgrab_result:
        mod = zgrab_result.get("zgrab_module", "")
        pt = zgrab_result.get("protocol_type", "tls")
        if pt != "tls" and mod != "tls":
            proto_label = f"TLS (via {mod.upper()})"

    # Build algorithm entries with PQC classification
    algo_cipher = _make_algo_entry(
        cipher_norm,
        "encryption",
        cipher_mode,
        ["encryption", "decryption", "authentication"],
        cipher_bits,
    )
    algo_sig = _make_algo_entry(
        sig_alg, "signature", "N/A", ["signing", "verification"], 0
    )

    # Compute readiness score for this endpoint
    all_classifications = [
        cipher_classification,
        sig_classification,
        kex_classification,
    ]
    readiness = compute_readiness_score(all_classifications)
    break_summary = get_break_year_summary(all_classifications)

    # Build dependency graph
    service_ref = f"service:{target}:{port}"
    cert_ref = f"cert:{serial[:16]}" if serial and serial != "Unknown" else None
    deps = _build_dependencies(
        service_ref, proto_label, tls_version, [algo_cipher, algo_sig], cert_ref
    )

    # Risk label based on classification
    if is_pqc_ready:
        risk_label = "Quantum-Safe"
    elif readiness >= 60:
        risk_label = "Transitional (Plan Migration)"
    elif readiness >= 20:
        risk_label = "Deprecated (Immediate Action)"
    else:
        risk_label = "Unsafe (HNDL Threat)"

    return {
        "cbom_metadata": {
            "spec_version": "CERT-In CBOM v1.0",
            "generated_at": now,
            "scanner": "QPSS",
            "target": f"{target}:{port}",
            "protocol": proto_label,
            "quantum_safe": is_pqc_ready,
            "risk_label": risk_label,
            "pqc_readiness_score": readiness,
            "break_year_summary": break_summary,
        },
        "algorithms": [algo_cipher, algo_sig],
        "keys": [
            {
                "name": f"{target}-server-key",
                "asset_type": "key",
                "id": serial or (fingerprint[:16] if fingerprint else "Unknown"),
                "state": "active" if not_after else "Unknown",
                "size": "Unknown",
                "creation_date": not_before,
                "activation_date": not_before,
                "key_exchange_group": kex_group,
                "pqc_hybrid": bool(hybrid_algos),
                "pqc_algorithms": hybrid_algos + pqc_algos,
                "kex_classification": kex_classification["category"],
            }
        ],
        "protocols": [
            {
                "name": "TLS",
                "asset_type": "protocol",
                "version": tls_version,
                "cipher_suites": [cipher_name],
                "oid": _resolve_oid(tls_version),
                "key_exchange_group": kex_group,
                "pqc_supported": pqc_supported,
            }
        ],
        "certificates": [
            {
                "name": subject,
                "asset_type": "certificate",
                "subject_name": subject,
                "issuer_name": issuer,
                "not_valid_before": not_before,
                "not_valid_after": not_after,
                "signature_algorithm_reference": f"{sig_alg} ({_resolve_oid(sig_alg)})",
                "subject_public_key_reference": key_algo,
                "certificate_format": "X.509",
                "certificate_extension": ".crt",
                "serial_number": serial,
                "fingerprint_sha256": fingerprint,
                "sig_classification": sig_classification["category"],
                "sig_break_year": sig_classification.get("break_year"),
            }
        ],
        "dependencies": deps,
    }


# ─── CycloneDX 1.7 Output ──────────────────────────────────────────────────


def _make_bomref(prefix, name):
    """Generate human-readable bom-ref."""
    slug = re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")[:40]
    return f"{prefix}:{slug}"


def cbom_to_cyclonedx(report, target):
    """Convert QPSS report to CycloneDX 1.7 CBOM format."""
    now = datetime.now(timezone.utc).isoformat()
    serial = f"urn:uuid:{uuid.uuid4()}"

    components = []
    dependencies = []
    all_classifications = []

    # Global PQC metadata
    safe_count = 0
    unsafe_count = 0
    total_count = 0

    for result in report.get("results", []):
        if result.get("status") != "scanned":
            continue

        cbom = result.get("cbom", {})
        port = result.get("port", 0)
        svc = result.get("service", "")

        # Service component
        svc_ref = _make_bomref("service", f"{target}-{port}-{svc}")
        components.append(
            {
                "type": "application",
                "bom-ref": svc_ref,
                "name": f"{target}:{port} ({svc})",
                "properties": [
                    {"name": "cbom:service:port", "value": str(port)},
                    {
                        "name": "cbom:service:protocol",
                        "value": cbom.get("cbom_metadata", {}).get(
                            "protocol", "Unknown"
                        ),
                    },
                    {
                        "name": "cbom:pqc:status",
                        "value": "Safe"
                        if cbom.get("cbom_metadata", {}).get("quantum_safe")
                        else "Unsafe",
                    },
                ],
            }
        )

        # Algorithm components
        for algo in cbom.get("algorithms", []):
            algo_name = algo.get("name", "Unknown")
            algo_ref = _make_bomref("algo", algo_name)
            pqc_cat = algo.get("pqc_category", "Unknown")
            break_year = algo.get("break_year")

            all_classifications.append({"category": pqc_cat, "break_year": break_year})
            total_count += 1
            if pqc_cat == "Safe":
                safe_count += 1
            elif pqc_cat in ("Unsafe", "Deprecated"):
                unsafe_count += 1

            props = [
                {
                    "name": "cbom:algo:primitive",
                    "value": algo.get("primitive", "Unknown"),
                },
                {"name": "cbom:algo:pqc_status", "value": pqc_cat},
            ]
            if break_year:
                props.append({"name": "cbom:algo:break_year", "value": str(break_year)})
            if algo.get("hybrid"):
                props.append({"name": "cbom:algo:hybrid", "value": "true"})

            components.append(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": algo_ref,
                    "name": algo_name,
                    "properties": props,
                }
            )

        # Certificate components
        for cert in cbom.get("certificates", []):
            cert_name = cert.get("name", "Unknown")
            cert_ref = _make_bomref("cert", cert.get("serial_number", cert_name))
            components.append(
                {
                    "type": "data",
                    "bom-ref": cert_ref,
                    "name": cert_name,
                    "properties": [
                        {
                            "name": "cbom:cert:issuer",
                            "value": cert.get("issuer_name", "Unknown"),
                        },
                        {
                            "name": "cbom:cert:not_after",
                            "value": cert.get("not_valid_after", "Unknown"),
                        },
                        {
                            "name": "cbom:cert:sig_algorithm",
                            "value": cert.get(
                                "signature_algorithm_reference", "Unknown"
                            ),
                        },
                        {
                            "name": "cbom:cert:pqc_status",
                            "value": cert.get("sig_classification", "Unknown"),
                        },
                    ],
                }
            )

        # Protocol components
        for proto in cbom.get("protocols", []):
            proto_name = proto.get("name", "Unknown")
            proto_ver = proto.get("version", "Unknown")
            proto_ref = _make_bomref("protocol", f"{proto_name}-{proto_ver}")
            components.append(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": proto_ref,
                    "name": proto_name,
                    "version": proto_ver,
                    "properties": [
                        {
                            "name": "cbom:protocol:pqc_supported",
                            "value": str(proto.get("pqc_supported", False)),
                        },
                        {
                            "name": "cbom:protocol:kex_group",
                            "value": proto.get("key_exchange_group", "Unknown"),
                        },
                    ],
                }
            )

        # Key components
        for key in cbom.get("keys", []):
            key_name = key.get("name", "Unknown")
            key_ref = _make_bomref("key", key.get("id", key_name))
            components.append(
                {
                    "type": "data",
                    "bom-ref": key_ref,
                    "name": key_name,
                    "properties": [
                        {
                            "name": "cbom:key:pqc_hybrid",
                            "value": str(key.get("pqc_hybrid", False)),
                        },
                        {
                            "name": "cbom:key:kex_group",
                            "value": key.get("key_exchange_group", "Unknown"),
                        },
                    ],
                }
            )

        # Dependencies from CBOM
        for dep in cbom.get("dependencies", []):
            dependencies.append(dep)

    # Readiness score
    readiness = compute_readiness_score(all_classifications)
    break_summary = get_break_year_summary(all_classifications)

    cyclonedx = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": {
                "components": [
                    {
                        "type": "application",
                        "name": "QPSS",
                        "version": "0.4.0",
                    }
                ]
            },
            "component": {
                "type": "operating-system",
                "name": target,
                "bom-ref": f"service:{target}",
            },
            "properties": [
                {"name": "cbom:pqc:readiness_score", "value": str(readiness)},
                {"name": "cbom:pqc:safe_count", "value": str(safe_count)},
                {"name": "cbom:pqc:unsafe_count", "value": str(unsafe_count)},
                {"name": "cbom:pqc:total_count", "value": str(total_count)},
                {
                    "name": "cbom:pqc:break_2030_count",
                    "value": str(break_summary.get("2030", 0)),
                },
                {
                    "name": "cbom:pqc:break_2035_count",
                    "value": str(break_summary.get("2035", 0)),
                },
                {"name": "cbom:scan:target", "value": target},
                {"name": "cbom:scan:time", "value": now},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }

    return cyclonedx


def scan_target(target, ports=None, output_file=None, cyclonedx=False):
    """Run full QPSS pipeline on a target."""
    print(f"\n{'=' * 60}", file=sys.stderr)
    print(f"  QPSS - Quantum-Proof Systems Scanner", file=sys.stderr)
    print(f"  Target: {target}", file=sys.stderr)
    print(f"  Time:   {datetime.now(timezone.utc).isoformat()}", file=sys.stderr)
    print(f"{'=' * 60}\n", file=sys.stderr)

    # Stage 1: Nmap service discovery
    log("=== Stage 1: Nmap Service Discovery ===", "header")
    open_ports = nmap_scan(target, ports)
    if not open_ports:
        log("No open ports found.", "err")
        return {"target": target, "error": "no open ports", "results": []}

    results = []

    for pi in open_ports:
        port = pi["port"]
        svc = pi["raw_service"]
        is_ssl_svc = pi.get("is_ssl", False)
        base_svc = pi.get("base_service", svc)

        print(f"\n{'─' * 50}", file=sys.stderr)
        log(
            f"Processing {target}:{port} ({svc}) product={pi['product'][:50]}", "header"
        )

        # Classify service type
        is_ssh_svc = base_svc == "ssh"
        is_tls_svc = is_ssl_svc or base_svc in (
            "https",
            "ftps",
            "smtps",
            "pop3s",
            "imaps",
            "ldaps",
        )
        is_starttls_svc = base_svc in NMAP_TO_OPENSSL_STARTTLS

        if is_tls_svc or is_starttls_svc:
            # ── TLS/STARTTLS path: skip zgrab2, use pqcscan2 + openssl ──
            starttls_proto = (
                NMAP_TO_OPENSSL_STARTTLS.get(base_svc) if is_starttls_svc else None
            )
            pqc_proto = starttls_proto or "tls"

            log(f"=== Stage 2+3: pqcscan ({pqc_proto}) ===", "header")
            pqc_data = pqcscan_check(target, port, protocol=pqc_proto)

            log(
                f"=== Stage 4: OpenSSL Cert (starttls={starttls_proto or 'none'}) ===",
                "header",
            )
            openssl_data = openssl_cert_info(target, port, starttls=starttls_proto)

            # Build minimal zgrab_result from openssl output for generate_cbom()
            proto_label = f"TLS (via {base_svc.upper()})" if is_starttls_svc else "TLS"
            openssl_zgrab = (
                {
                    "protocol_type": "tls",
                    "zgrab_module": "tls",
                    "tls": {
                        "tls_version": openssl_data.get("tls_version", "Unknown")
                        if openssl_data
                        else "Unknown",
                        "cipher_suite": openssl_data.get("cipher", "Unknown")
                        if openssl_data
                        else "Unknown",
                        "cert": {},
                    },
                }
                if openssl_data
                else None
            )

            cbom = generate_cbom(
                target, port, openssl_zgrab, pqc_data, openssl_data, "tls"
            )

        elif is_ssh_svc:
            # ── SSH path: zgrab2 (algorithm extraction) + pqcscan2 ──
            log("=== Stage 2: ZGrab2 SSH ===", "header")
            zgrab_result = zgrab2_intercept(target, pi)
            if zgrab_result is None:
                results.append(
                    {
                        "port": port,
                        "service": svc,
                        "status": "skipped",
                        "quantum_safe": None,
                        "reason": "zgrab2 ssh failed",
                    }
                )
                continue

            log("=== Stage 3: pqcscan (SSH) ===", "header")
            pqc_data = pqcscan_ssh_check(target, port)

            cbom = generate_cbom(target, port, zgrab_result, pqc_data, None, "ssh")

        else:
            # ── Banner / non-TLS path: zgrab2 ──
            log("=== Stage 2: ZGrab2 Banner ===", "header")
            zgrab_result = zgrab2_intercept(target, pi)
            if zgrab_result is None:
                results.append(
                    {
                        "port": port,
                        "service": svc,
                        "status": "skipped",
                        "quantum_safe": None,
                        "reason": "no module available",
                    }
                )
                continue

            cbom = generate_cbom(target, port, zgrab_result, None, None, "banner")
        pqc_ready = cbom["cbom_metadata"]["quantum_safe"]
        label = cbom["cbom_metadata"]["risk_label"]

        entry = {
            "port": port,
            "service": svc,
            "status": "scanned",
            "quantum_safe": pqc_ready,
            "label": label,
            "protocol": cbom["cbom_metadata"].get("protocol", "Unknown"),
            "key_exchange_group": cbom["protocols"][0].get("key_exchange_group", "N/A")
            if cbom["protocols"]
            else "N/A",
            "cbom": cbom,
        }

        proto_name = cbom["cbom_metadata"].get("protocol", "")
        if proto_name.startswith("TLS") and cbom.get("protocols"):
            entry["tls_version"] = cbom["protocols"][0].get("version", "Unknown")
            entry["cipher_suite"] = cbom["protocols"][0].get(
                "cipher_suites", ["Unknown"]
            )[0]
            certs = cbom.get("certificates", [])
            entry["cert_issuer"] = (
                certs[0].get("issuer_name", "N/A") if certs else "N/A"
            )
            entry["cert_expiry"] = (
                certs[0].get("not_valid_after", "N/A") if certs else "N/A"
            )

        results.append(entry)
        color = "ok" if pqc_ready else "warn"
        log(
            f"Port {port} [{entry['protocol']}]: {label} | KEX: {entry['key_exchange_group']}",
            color,
        )

    # Compile report
    scanned = [r for r in results if r["status"] == "scanned"]
    report = {
        "qpss_version": "0.3.0",
        "scan_time": datetime.now(timezone.utc).isoformat(),
        "target": target,
        "total_ports_open": len(open_ports),
        "ports_scanned": len(scanned),
        "quantum_safe_count": len([r for r in scanned if r.get("quantum_safe")]),
        "vulnerable_count": len(
            [
                r
                for r in scanned
                if r.get("tls") or r.get("protocol", "").startswith("SSH")
                if False
            ]
        ),
        "results": results,
    }
    report["vulnerable_count"] = len(
        [r for r in scanned if not r.get("quantum_safe") and r["status"] == "scanned"]
    )

    if cyclonedx:
        cdx = cbom_to_cyclonedx(report, target)
        output_json = json.dumps(cdx, indent=2)
    else:
        output_json = json.dumps(report, indent=2)

    if output_file:
        Path(output_file).write_text(output_json)
        fmt = "CycloneDX 1.7" if cyclonedx else "QPSS JSON"
        log(f"Report saved to {output_file} ({fmt})", "ok")
    else:
        print(output_json)

    print(f"\n{'=' * 60}", file=sys.stderr)
    log(f"Scan complete: {len(scanned)} endpoints analyzed", "ok")
    log(
        f"Quantum-Safe: {report['quantum_safe_count']} | Vulnerable: {report['vulnerable_count']}",
        "header",
    )
    print(f"{'=' * 60}\n", file=sys.stderr)
    return report


def main():
    parser = argparse.ArgumentParser(
        description="QPSS - Quantum-Proof Systems Scanner",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""\
Flow: nmap (service discovery) → zgrab2 (protocol intercept) → pqcscan (PQC check) → openssl (CBOM)

Automatically detects services via nmap and selects the correct zgrab2 module.
Supports: TLS, SSH, SMTP/STARTTLS, IMAP/STARTTLS, POP3/STARTTLS, FTP/AUTH TLS,
          MySQL, PostgreSQL, MongoDB, Redis, MSSQL, Oracle, AMQP, MQTT, SMB, and more.

Examples:
  %(prog)s 188.39.204.183
  %(prog)s -t cloudflare.com -o report.json
  %(prog)s -t example.com -p 443,8443
        """,
    )
    parser.add_argument("target", nargs="?", help="Target hostname or IP")
    parser.add_argument(
        "-t", "--target", dest="target_flag", help="Target hostname or IP"
    )
    parser.add_argument(
        "-p",
        "--ports",
        default=None,
        help="Comma-separated ports (default: nmap common)",
    )
    parser.add_argument("-o", "--output", default=None, help="Output JSON file path")
    parser.add_argument("--json", action="store_true", help="Output only JSON")
    parser.add_argument(
        "--cyclonedx", action="store_true", help="Output in CycloneDX 1.7 format"
    )

    args = parser.parse_args()
    target = args.target or args.target_flag
    if not target:
        parser.print_help()
        sys.exit(1)
    if args.json:
        sys.stderr = open(os.devnull, "w")

    scan_target(
        target, ports=args.ports, output_file=args.output, cyclonedx=args.cyclonedx
    )


if __name__ == "__main__":
    main()
