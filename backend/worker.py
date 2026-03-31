"""Background worker for deep analysis jobs."""

import json
import threading
import time
from datetime import datetime
from queue import Queue

job_queue = Queue()
notification_callbacks = []


def register_notification_callback(cb):
    """Register a callback that gets called when a deep analysis completes."""
    notification_callbacks.append(cb)


STARTTLS_PORT_MAP = {
    21: "ftp",
    25: "smtp",
    110: "pop3",
    143: "imap",
    389: "ldap",
    587: "smtp",
    5432: "postgres",
    3306: "mysql",
    4190: "sieve",
}
NATIVE_TLS_PORTS = {443, 465, 636, 993, 995}


def enqueue_deep_analysis(scan_id: str, endpoint: str, db, job_type: str = "deep"):
    """Create a job record and enqueue it."""
    from backend.db import DeepAnalysisJob

    job = DeepAnalysisJob(scan_id=scan_id, endpoint=endpoint, job_type=job_type, status="pending")
    db.add(job)
    db.commit()
    db.refresh(job)
    job_queue.put(job.id)
    return job.id


def deep_analysis_worker():
    """Background thread that processes deep analysis jobs."""
    while True:
        job_id = job_queue.get()
        try:
            _process_job(job_id)
        except Exception as e:
            _mark_failed(job_id, str(e))
        job_queue.task_done()


def _process_job(job_id: int):
    """Execute deep analysis: testssl + cert chain + CBOM enrichment."""
    import sys, os

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

    from backend.db import SessionLocal, DeepAnalysisJob, Asset
    import qpss

    db = SessionLocal()
    try:
        job = db.query(DeepAnalysisJob).get(job_id)
        if not job:
            return

        job.status = "running"
        job.started_at = datetime.utcnow()
        db.commit()

        endpoint = job.endpoint
        if ":" in endpoint:
            host, port = endpoint.rsplit(":", 1)
            port = int(port)
        else:
            host, port = endpoint, 443

        asset = db.query(Asset).filter(Asset.endpoint == endpoint).first()
        asset_protocol = (asset.protocol if asset else "") or ""
        asset_service = ((asset.service if asset else "") or "").strip().lower().rstrip("?")
        if asset_service.startswith("ssl|"):
            asset_service = asset_service[4:]
        if asset_service.startswith("ssl/"):
            asset_service = asset_service[4:]
        starttls = None
        if asset_service in STARTTLS_PORT_MAP.values():
            starttls = asset_service
        elif port in STARTTLS_PORT_MAP and port not in NATIVE_TLS_PORTS:
            starttls = STARTTLS_PORT_MAP[port]

        result = {}

        # 1. testssl analysis
        try:
            testssl_data = qpss.testssl_scan(
                host,
                port,
                starttls=starttls,
                include_client_simulations=(job.job_type == "client_simulation"),
                include_http_headers=(port in {80, 443, 8080, 8443, 9443} or str(asset_protocol).upper().startswith("HTTP") or port in NATIVE_TLS_PORTS),
            )
            if testssl_data:
                result["client_simulations"] = testssl_data.get("client_simulations", {})
                if job.job_type == "deep":
                    result["testssl_ciphers"] = testssl_data.get("ciphers", [])
                    result["testssl_protocols"] = testssl_data.get("protocols", [])
                    result["pfs_curves"] = testssl_data.get("pfs_curves", [])
                    result["pfs_dhe_groups"] = testssl_data.get("pfs_dhe_groups", [])
                    result["http_headers"] = testssl_data.get("http_headers", {})
                    result["cert_trust"] = testssl_data.get("cert_trust", {})
                    result["session_resumption"] = testssl_data.get("session_resumption", {})
                    result["alpn_protocols"] = testssl_data.get("alpn_protocols")
                    result["vulnerabilities"] = testssl_data.get("vulnerabilities", [])
                    result["testssl_raw_findings"] = testssl_data.get("raw_findings", [])
                    result["testssl_grouped_findings"] = testssl_data.get("grouped_findings", {})
                    result["cert_key_size"] = testssl_data.get("cert_key_size")
                    result["cert_sig_algorithm"] = testssl_data.get("cert_sig_algorithm")
                    result["intermediate_chains"] = testssl_data.get("intermediate_chains", [])
                    result["cert_not_before"] = testssl_data.get("cert_not_before")
                    result["cert_not_after"] = testssl_data.get("cert_not_after")
                    result["cert_fingerprint_sha256"] = testssl_data.get("cert_fingerprint_sha256")
                    result["cert_serial"] = testssl_data.get("cert_serial")
                    result["certificate_variants"] = testssl_data.get("certificate_variants", [])
                    result["chain_certificates"] = testssl_data.get("chain_certificates", [])
                    result["chain_summary"] = testssl_data.get("chain_summary", {})
        except Exception as e:
            result["testssl_error"] = str(e)

        # 2. Certificate chain analysis
        if job.job_type == "deep":
            try:
                cert_chain = qpss.openssl_cert_info(host, port, starttls=starttls)
                if cert_chain:
                    result["cert_chain"] = {
                        "subject": cert_chain.get("subject", ""),
                        "issuer": cert_chain.get("issuer", ""),
                        "sig_algorithm": cert_chain.get("sig_algorithm", ""),
                        "serial": cert_chain.get("serial", ""),
                        "fingerprint": cert_chain.get("fingerprint_sha256", ""),
                        "not_before": cert_chain.get("not_before", ""),
                        "not_after": cert_chain.get("not_after", ""),
                    }
            except Exception as e:
                result["cert_chain_error"] = str(e)

        # 3. Vulnerability checks (from testssl output)
        if job.job_type == "deep" and "testssl_ciphers" in result:
            from pqc import classify_algorithm

            for c in result["testssl_ciphers"]:
                name = c.get("name", "")
                cat = classify_algorithm(name).get("category", "Unknown")
                c["category"] = cat

        # 4. Compute updated score
        if job.job_type == "deep" and "testssl_ciphers" in result:
            from pqc import classify_algorithm

            cats = [c.get("category", "Unknown") for c in result["testssl_ciphers"]]
            weights = {
                "Safe": 100,
                "Transitional": 60,
                "Deprecated": 20,
                "Unsafe": 0,
                "Unknown": 50,
            }
            if cats:
                result["deep_readiness_score"] = round(
                    sum(weights.get(c, 50) for c in cats) / len(cats), 1
                )

        job.status = "complete"
        job.result_json = json.dumps(result)
        job.completed_at = datetime.utcnow()
        db.commit()

        # Notify all listeners
        for cb in notification_callbacks:
            try:
                cb(endpoint, job_id, "complete")
            except Exception:
                pass

    finally:
        db.close()


def _mark_failed(job_id: int, error: str):
    """Mark a job as failed."""
    from backend.db import SessionLocal, DeepAnalysisJob

    db = SessionLocal()
    try:
        job = db.query(DeepAnalysisJob).get(job_id)
        if job:
            job.status = "failed"
            job.error_message = error
            job.completed_at = datetime.utcnow()
            db.commit()
    finally:
        db.close()


# Start worker thread
worker_thread = threading.Thread(target=deep_analysis_worker, daemon=True)
worker_thread.start()
