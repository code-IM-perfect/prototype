"""Thin adapter that imports the full QPSS pipeline from qpss.py.
No reimplemented logic — everything comes from qpss.py."""

import re
import os
from typing import Any, Dict, Optional
from urllib.parse import urlparse

import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from qpss import (
    nmap_scan,
    resolve_zgrab_module,
    zgrab2_intercept,
    pqcscan_check,
    pqcscan_ssh_check,
    openssl_cert_info,
    generate_cbom,
    scan_target as qpss_scan_target,
    NMAP_TO_OPENSSL_STARTTLS,
)

RESEARCH_FALLBACK_WEB_PORTS = ((443, "https"), (80, "http"))
RESEARCH_NMAP_WEB_PORTS = "80,443,8080,8443,9443"


def run_full_scan(target: str, ports: str = None):
    """Runs the full qpss.py pipeline (nmap → zgrab2 → pqcscan → openssl → CBOM).
    Returns the complete report dict."""
    return qpss_scan_target(target, ports=ports)


def analyze_single_endpoint(target: str, port: int, service: str = ""):
    """Runs stages 2-4 + CBOM for a known host:port.
    Bypasses nmap — caller must provide port and service.
    Returns the CBOM dict, or None on failure."""
    is_ssl = "ssl" in service.lower() or "https" in service.lower()
    base_svc = (
        re.sub(r"^(ssl[|/]?)", "", service, flags=re.IGNORECASE).strip().rstrip("?")
    )
    if not base_svc:
        base_svc = service or "unknown"

    port_info = {
        "port": port,
        "raw_service": service or base_svc,
        "base_service": base_svc,
        "is_ssl": is_ssl,
        "product": "",
    }

    is_tls_svc = is_ssl or base_svc in (
        "https",
        "ftps",
        "smtps",
        "pop3s",
        "imaps",
        "ldaps",
    )
    is_starttls_svc = (not is_ssl) and base_svc in NMAP_TO_OPENSSL_STARTTLS

    # TLS/STARTTLS path: skip zgrab2, use pqcscan2 + openssl directly
    if is_tls_svc or is_starttls_svc:
        starttls_proto = (
            NMAP_TO_OPENSSL_STARTTLS.get(base_svc) if is_starttls_svc else None
        )
        pqc_proto = starttls_proto or "tls"
        pqc_data = pqcscan_check(target, port, protocol=pqc_proto)
        openssl_data = openssl_cert_info(target, port, starttls=starttls_proto)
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
        return generate_cbom(target, port, openssl_zgrab, pqc_data, openssl_data, "tls")

    # SSH path: zgrab2 + pqcscan2
    if base_svc == "ssh":
        zgrab_result = zgrab2_intercept(target, port_info)
        if zgrab_result is None:
            return None
        pqc_data = pqcscan_ssh_check(target, port)
        return generate_cbom(target, port, zgrab_result, pqc_data, None, "ssh")

    # Banner path: zgrab2 only (redis, mongodb, amqp, etc.)
    zgrab_result = zgrab2_intercept(target, port_info)
    if zgrab_result is None:
        return None
    return generate_cbom(target, port, zgrab_result, None, None, "banner")


def resolve_port_info(
    target: str, port: int, service: str = "", use_nmap_probe: bool = False
) -> Optional[Dict[str, Any]]:
    """Build a port_info dict from a target:port. Probes with nmap if service is unknown."""
    if service and service not in ("", "unknown"):
        is_ssl = "ssl" in service.lower() or "https" in service.lower()
        base_svc = (
            re.sub(r"^(ssl[|/]?)", "", service, flags=re.IGNORECASE).strip().rstrip("?")
        )
        return {
            "port": port,
            "raw_service": service,
            "base_service": base_svc,
            "is_ssl": is_ssl,
            "product": "",
        }
    if use_nmap_probe:
        try:
            probed = nmap_scan(target, ports=str(port))
            if probed:
                return probed[0]
        except Exception:
            pass
    return {
        "port": port,
        "raw_service": service or "unknown",
        "base_service": service or "unknown",
        "is_ssl": False,
        "product": "",
    }


def run_port_pipeline(
    target: str, port_info: Dict[str, Any]
) -> Optional[Dict[str, Any]]:
    """Runs stages 2-4 + CBOM for a resolved port_info dict."""
    return analyze_single_endpoint(
        target, int(port_info["port"]), port_info.get("raw_service", "")
    )


def _summarize_cbom(target: str, port: int, service: str, cbom: Dict[str, Any]) -> Dict[str, Any]:
    from backend.db import cbom_extract

    flat = cbom_extract(cbom)
    protocol = flat.get("protocol", "Unknown")
    negotiated_group = flat.get("negotiated_group", "Unknown")
    cipher_suite = flat.get("cipher_suite", "Unknown")
    tls_version = flat.get("tls_version", "Unknown")

    summary_bits = []
    if protocol.startswith("TLS"):
        if tls_version and tls_version != "Unknown":
            summary_bits.append(tls_version)
        if negotiated_group and negotiated_group != "Unknown":
            summary_bits.append(negotiated_group)
        elif cipher_suite and cipher_suite != "Unknown":
            summary_bits.append(cipher_suite)
    else:
        summary_bits.append(protocol)
        label = flat.get("label")
        if label:
            summary_bits.append(label)

    summary = " / ".join(summary_bits) if summary_bits else flat.get("label", "Scan complete")
    return {
        "endpoint": f"{target}:{port}",
        "port": port,
        "service": service,
        "status": "scanned",
        "quantum_safe": flat.get("is_pqc_ready"),
        "label": flat.get("label"),
        "protocol": protocol,
        "tls_version": tls_version,
        "cipher_suite": cipher_suite,
        "key_exchange_group": negotiated_group,
        "signature_algorithm": flat.get("signature_algorithm", "Unknown"),
        "pqc_readiness_score": flat.get("pqc_readiness_score", 0),
        "summary": summary,
        "cbom": cbom,
    }


def _normalize_research_report(target: str, report: Dict[str, Any]) -> Dict[str, Any]:
    normalized_results = []
    for entry in report.get("results", []):
        cbom = entry.get("cbom")
        if cbom:
            normalized_results.append(
                _summarize_cbom(
                    target,
                    int(entry.get("port", 0)),
                    entry.get("service", ""),
                    cbom,
                )
            )
            continue

        normalized_results.append(
            {
                "endpoint": f"{target}:{entry.get('port', 'unknown')}",
                "port": entry.get("port"),
                "service": entry.get("service", ""),
                "status": entry.get("status", "skipped"),
                "quantum_safe": entry.get("quantum_safe"),
                "label": entry.get("label") or entry.get("reason") or "No crypto data",
                "protocol": entry.get("protocol", "Unknown"),
                "summary": entry.get("reason") or entry.get("label") or report.get("error") or "No crypto data",
                "cbom": None,
            }
        )

    scored = [item for item in normalized_results if item.get("cbom")]
    if scored:
        scored.sort(
            key=lambda item: (
                0 if str(item.get("protocol", "")).startswith("TLS") else 1,
                0 if item.get("port") == 443 else 1,
                0 if item.get("quantum_safe") is True else 1,
            )
        )
        best = scored[0]
        return {
            "status": "complete",
            "best_endpoint": best["endpoint"],
            "is_pqc_ready": best.get("quantum_safe"),
            "summary": best.get("summary", "Scan complete"),
            "results": normalized_results,
        }

    summary = report.get("error") or "No reachable cryptographic service"
    return {
        "status": "skipped",
        "best_endpoint": f"{target}:443",
        "is_pqc_ready": None,
        "summary": summary,
        "results": normalized_results,
    }


def _normalize_web_target(target: str) -> str:
    raw = (target or "").strip()
    if not raw:
        return ""
    parsed = urlparse(raw if "://" in raw else f"https://{raw}")
    host = parsed.netloc or parsed.path
    return host.split("/", 1)[0].strip().lower()


def _normalize_cached_result(endpoint: str, cached: Dict[str, Any]) -> Dict[str, Any]:
    cbom = cached.get("cbom", {})
    summary_bits = []
    protocol = cbom.get("protocol", "Unknown")
    tls_version = cbom.get("tls_version", "Unknown")
    negotiated_group = cbom.get("negotiated_group", "Unknown")
    cipher_suite = cbom.get("cipher_suite", "Unknown")

    if str(protocol).startswith("TLS"):
        if tls_version and tls_version != "Unknown":
            summary_bits.append(tls_version)
        if negotiated_group and negotiated_group != "Unknown":
            summary_bits.append(negotiated_group)
        elif cipher_suite and cipher_suite != "Unknown":
            summary_bits.append(cipher_suite)
    else:
        summary_bits.append(protocol)
        if cached.get("label"):
            summary_bits.append(cached["label"])

    port = int(endpoint.rsplit(":", 1)[1]) if ":" in endpoint else None
    return {
        "endpoint": endpoint,
        "port": port,
        "service": "https" if port == 443 else ("http" if port == 80 else "http"),
        "status": "scanned",
        "quantum_safe": cached.get("is_pqc_ready"),
        "label": cached.get("label"),
        "protocol": protocol,
        "tls_version": tls_version,
        "cipher_suite": cipher_suite,
        "key_exchange_group": negotiated_group,
        "signature_algorithm": cbom.get("signature_algorithm", "Unknown"),
        "pqc_readiness_score": cbom.get("pqc_readiness_score", 0),
        "summary": " / ".join(summary_bits) if summary_bits else cached.get("label", "Cached scan"),
        "cbom": None,
    }


def _scan_cached_or_fresh_web_endpoint(host: str, port: int, service: str) -> Optional[Dict[str, Any]]:
    from backend.db import SessionLocal, get_latest_scan, save_cbom_to_db

    endpoint = f"{host}:{port}"
    db = SessionLocal()
    try:
        cached = get_latest_scan(db, endpoint)
        if cached:
            return _normalize_cached_result(endpoint, cached)
    finally:
        db.close()

    cbom = analyze_single_endpoint(host, port, service)
    if not cbom:
        return None

    db = SessionLocal()
    try:
        save_cbom_to_db(db, host, port, service, cbom)
    finally:
        db.close()
    return _summarize_cbom(host, port, service, cbom)


def _summarize_research_results(host: str, normalized_results: list[Dict[str, Any]]) -> Dict[str, Any]:
    if not normalized_results:
        return {
            "status": "skipped",
            "best_endpoint": f"{host}:443",
            "is_pqc_ready": None,
            "summary": "No reachable web endpoint",
            "results": [],
        }

    normalized_results.sort(
        key=lambda item: (
            0 if str(item.get("protocol", "")).startswith("TLS") else 1,
            0 if item.get("port") == 443 else 1,
            0 if item.get("quantum_safe") is True else 1,
        )
    )
    best = normalized_results[0]
    return {
        "status": "complete",
        "best_endpoint": best["endpoint"],
        "is_pqc_ready": best.get("quantum_safe"),
        "summary": best.get("summary", "Scan complete"),
        "results": normalized_results,
    }


def run_research_web_scan(target: str, use_nmap: bool = False) -> Dict[str, Any]:
    """Run a web-first research scan using the existing single-endpoint logic."""
    host = _normalize_web_target(target)
    if not host:
        return {
            "status": "error",
            "best_endpoint": "",
            "is_pqc_ready": None,
            "summary": "Invalid target",
            "results": [],
        }

    normalized_results = []
    if use_nmap:
        try:
            open_ports = nmap_scan(host, ports=RESEARCH_NMAP_WEB_PORTS)
        except Exception:
            open_ports = []

        for port_info in open_ports:
            port = int(port_info["port"])
            raw_service = (port_info.get("raw_service") or "").lower()
            base_service = (port_info.get("base_service") or "").lower()
            if (
                "http" not in raw_service
                and "http" not in base_service
                and not port_info.get("is_ssl")
                and port not in {80, 443, 8080, 8443, 9443}
            ):
                continue
            result = _scan_cached_or_fresh_web_endpoint(
                host,
                port,
                port_info.get("raw_service") or ("https" if port_info.get("is_ssl") else "http"),
            )
            if result:
                normalized_results.append(result)
        return _summarize_research_results(host, normalized_results)

    for port, service in RESEARCH_FALLBACK_WEB_PORTS:
        result = _scan_cached_or_fresh_web_endpoint(host, port, service)
        if result:
            normalized_results.append(result)
            if port == 443:
                break
    return _summarize_research_results(host, normalized_results)
