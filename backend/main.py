from fastapi import FastAPI, Request, Form, Query, Cookie, BackgroundTasks
from fastapi.responses import (
    HTMLResponse,
    StreamingResponse,
    Response,
    JSONResponse,
    RedirectResponse,
)
from fastapi.templating import Jinja2Templates
from typing import Dict, List
import uvicorn
import os
import sys
import json as _json
import asyncio
import io
import uuid
import ipaddress
import re
from datetime import datetime
from urllib.parse import quote, urlparse
from xhtml2pdf import pisa

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from backend.scanner import (
    analyze_single_endpoint,
    resolve_port_info,
    run_port_pipeline,
)
from backend.discover import discover_endpoints
from backend.db import (
    init_db,
    get_db,
    Asset,
    ScanResult,
    CBOMDependency,
    ResearchRun,
    ResearchNode,
    SubnetRun,
    ScanRun,
    User,
    DeepAnalysisJob,
    save_cbom_to_db,
    cbom_extract,
    get_latest_scan,
    get_all_assets_with_scans,
    get_scan_history,
    get_all_research_runs,
    get_research_run,
    get_all_subnet_runs,
    get_subnet_run,
    build_subnet_report,
    build_research_report,
    get_cyclonedx_for_asset,
    get_cbom_for_asset,
    create_scan_run,
    update_scan_run,
    get_scan_run,
    get_all_scan_runs,
    create_subnet_run,
    update_subnet_run,
)
from backend.state import (
    broadcast_notification,
    cancellation_flags,
    notification_clients,
    notification_loop,
    research_queues,
    research_tasks,
    scan_cancel_events,
    subnet_cancellation_flags,
    subnet_queues,
    subnet_tasks,
)
from backend.auth import (
    hash_password,
    verify_password,
    create_session_token,
    parse_session_token,
    get_current_user,
    require_auth,
    SESSION_COOKIE,
)

app = FastAPI(title="Quantum-Proof Systems Scanner (QPSS)")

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

base_dir = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
templates = Jinja2Templates(directory=os.path.join(base_dir, "templates"))

# Scan event broadcaster: {scan_id: [asyncio.Queue, ...]}
scan_queues: Dict[str, List[asyncio.Queue]] = {}
# Result cache for re-attaching to finished scans: {scan_id: [event1, event2, ...]}
scan_history_cache: Dict[str, List[dict]] = {}

from backend.researcher import crawl_and_scan
from backend.subnet_runner import run_subnet_discovery


def _notify_deep_complete(endpoint: str, job_id: int, status: str):
    """Broadcast deep analysis completion to all connected notification clients.
    Thread-safe: uses call_soon_threadsafe since worker runs in a background thread."""
    msg = {
        "type": "deep_complete",
        "endpoint": endpoint,
        "job_id": job_id,
        "status": status,
        "url": f"/scan/{endpoint}",
    }
    from backend import state as _state

    loop = _state.notification_loop
    if loop is None:
        return
    for q in notification_clients.values():
        try:
            loop.call_soon_threadsafe(q.put_nowait, msg)
        except Exception:
            pass


@app.on_event("startup")
async def on_startup():
    init_db()
    from backend import state as _state

    _state.notification_loop = asyncio.get_running_loop()
    # Create default admin user if none exists
    from backend.db import SessionLocal

    db = SessionLocal()
    try:
        if not db.query(User).first():
            admin = User(
                username="admin",
                email="admin@qpss.local",
                password_hash=hash_password("qpss2026"),
                role="admin",
            )
            db.add(admin)
            db.commit()
    finally:
        db.close()
    # Start deep analysis worker
    from backend.worker import register_notification_callback

    register_notification_callback(_notify_deep_complete)


# ─── Helpers ────────────────────────────────────────────────────────────────


def _send(msg_type, data):
    return f"data: {_json.dumps({'type': msg_type, 'data': data})}\n\n"


def _user(request: Request) -> dict:
    """Get current user from cookie, or None."""
    return get_current_user(request)


def _deep_analysis_support(endpoint: str, asset_protocol: str, asset_service: str = ""):
    host, port, _ = _extract_host_port(endpoint)
    protocol = (asset_protocol or "").upper()
    service = (asset_service or "").strip().lower().rstrip("?")
    if service.startswith("ssl|"):
        service = service[4:]
    if service.startswith("ssl/"):
        service = service[4:]
    starttls = None
    if service in STARTTLS_PORT_MAP.values():
        starttls = service
    elif port not in NATIVE_TLS_PORTS:
        starttls = STARTTLS_PORT_MAP.get(port)

    if not protocol.startswith("TLS") and not starttls:
        return {
            "supported": False,
            "reason": "Deep analysis is only available for TLS or supported STARTTLS services.",
            "host": host,
            "port": port,
            "starttls": None,
            "target": f"{host}:{port}",
        }
    return {
        "supported": True,
        "reason": None,
        "host": host,
        "port": port,
        "starttls": starttls,
        "target": f"{host}:{port}",
    }


def _template_ctx(request: Request, **extra) -> dict:
    ctx = {
        "request": request, 
        "current_user": _user(request)
    }
    ctx.update(extra)
    return ctx


def _extract_host_port(endpoint: str):
    """Parse 'host:port' or just 'host' into (host, port, service_hint).
    Strips schemes (http/https) and path components first."""
    endpoint = endpoint.strip()
    
    # Strip scheme if present
    if "://" in endpoint:
        try:
            parsed = urlparse(endpoint)
            # Use netloc (host:port) or first part of path if netloc failed
            endpoint = parsed.netloc or parsed.path.split("/")[0]
        except Exception:
            pass

    # Strip any remaining path/trailing slashes
    if "/" in endpoint:
        endpoint = endpoint.split("/")[0]

    if ":" in endpoint:
        parts = endpoint.rsplit(":", 1)
        if parts[1].isdigit():
            host, port = parts[0], int(parts[1])
            return host, port, ""
    return endpoint, 443, "https"



# print(_extract_host_port("https://thine.com"))

# assert False 
# ─── Auth Routes ────────────────────────────────────────────────────────────


@app.get("/login", response_class=HTMLResponse)
async def login_page(request: Request, error: str = None):
    return templates.TemplateResponse("login.html", _template_ctx(request, error=error))


@app.post("/login")
async def login_action(
    request: Request, username: str = Form(...), password: str = Form(...)
):
    from backend.db import SessionLocal

    db = SessionLocal()
    try:
        user = db.query(User).filter(User.username == username).first()
        if not user or not verify_password(password, user.password_hash):
            return templates.TemplateResponse(
                "login.html",
                _template_ctx(request, error="Invalid username or password"),
                status_code=401,
            )
        token = create_session_token(user.id, user.username, user.role)
        resp = RedirectResponse(url="/", status_code=302)
        resp.set_cookie(SESSION_COOKIE, token, httponly=True, max_age=86400 * 30)
        return resp
    finally:
        db.close()


@app.get("/register", response_class=HTMLResponse)
async def register_page(request: Request, error: str = None, success: str = None):
    user = _user(request)
    if not user or user.get("role") != "admin":
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse(
        "register.html", _template_ctx(request, error=error, success=success)
    )


@app.post("/register")
async def register_action(
    request: Request,
    username: str = Form(...),
    email: str = Form(...),
    password: str = Form(...),
    role: str = Form("viewer"),
):
    user = _user(request)
    if not user or user.get("role") != "admin":
        return RedirectResponse(url="/login", status_code=302)
    from backend.db import SessionLocal

    db = SessionLocal()
    try:
        if db.query(User).filter(User.username == username).first():
            return templates.TemplateResponse(
                "register.html",
                _template_ctx(request, error="Username already exists"),
            )
        new_user = User(
            username=username,
            email=email,
            password_hash=hash_password(password),
            role=role,
        )
        db.add(new_user)
        db.commit()
        return templates.TemplateResponse(
            "register.html",
            _template_ctx(
                request, success=f"User '{username}' created with role '{role}'"
            ),
        )
    finally:
        db.close()


@app.get("/logout")
async def logout():
    resp = RedirectResponse(url="/login", status_code=302)
    resp.delete_cookie(SESSION_COOKIE)
    return resp


# ─── Notification SSE ───────────────────────────────────────────────────────


@app.get("/api/notifications/stream")
async def notification_stream(request: Request):
    """SSE stream for real-time toast notifications."""
    client_id = str(uuid.uuid4())
    queue = asyncio.Queue()
    notification_clients[client_id] = queue

    async def generate():
        try:
            while True:
                if await request.is_disconnected():
                    break
                try:
                    msg = await asyncio.wait_for(queue.get(), timeout=30)
                    yield f"data: {_json.dumps(msg)}\n\n"
                except asyncio.TimeoutError:
                    yield ": keepalive\n\n"
        finally:
            notification_clients.pop(client_id, None)

    return StreamingResponse(generate(), media_type="text/event-stream")


# ─── Deep Analysis API ──────────────────────────────────────────────────────


@app.post("/api/scan/{scan_id}/deep-analyze")
async def enqueue_deep_analyze(scan_id: str, request: Request, job_type: str = Form("deep")):
    """Enqueue a deep analysis job for a completed scan."""
    user = _user(request)
    if not user:
        return JSONResponse(content={"error": "Not authenticated"}, status_code=401)

    from backend.db import SessionLocal
    from backend.worker import enqueue_deep_analysis

    db = SessionLocal()
    try:
        run = db.query(ScanRun).filter(ScanRun.scan_uuid == scan_id).first()
        if not run:
            return JSONResponse(content={"error": "Scan not found"}, status_code=404)
        target = run.target
        # Determine endpoint from scan target using normalized extraction
        host, port, _ = _extract_host_port(target)
        endpoint = f"{host}:{port}"
        asset = db.query(Asset).filter(Asset.endpoint == endpoint).first()
        support = _deep_analysis_support(endpoint, asset.protocol if asset else "", asset.service if asset else "")
        if not support["supported"]:
            return JSONResponse(content={"error": support["reason"]}, status_code=400)
        normalized_type = job_type if job_type in ("deep", "client_simulation") else "deep"
        job_id = enqueue_deep_analysis(scan_id, endpoint, db, job_type=normalized_type)
        return JSONResponse(content={"status": "queued", "job_id": job_id, "job_type": normalized_type})
    finally:
        db.close()


@app.get("/api/scan/{scan_id}/deep-status")
async def deep_analysis_status(scan_id: str, job_type: str = Query("deep")):
    """Get the status of deep analysis for a scan."""
    from backend.db import SessionLocal

    db = SessionLocal()
    try:
        job = (
            db.query(DeepAnalysisJob)
            .filter(DeepAnalysisJob.scan_id == scan_id)
            .filter(DeepAnalysisJob.job_type == job_type)
            .order_by(DeepAnalysisJob.created_at.desc())
            .first()
        )
        if not job:
            return JSONResponse(content={"status": "not_found"})
        result = None
        if job.result_json:
            try:
                result = _json.loads(job.result_json)
            except Exception:
                pass
        return JSONResponse(
            content={
                "status": job.status,
                "endpoint": job.endpoint,
                "job_type": job.job_type,
                "created_at": job.created_at.isoformat() if job.created_at else None,
                "completed_at": job.completed_at.isoformat()
                if job.completed_at
                else None,
                "result": result,
            }
        )
    finally:
        db.close()


# ─── Scan Detail Page (SSL Labs Style) ─────────────────────────────────────


@app.get("/scan/{endpoint:path}", response_class=HTMLResponse)
async def scan_detail(request: Request, endpoint: str):
    """SSL Labs-style detailed scan results page."""
    user = _user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    from backend.db import SessionLocal

    db = SessionLocal()
    try:
        asset = db.query(Asset).filter(Asset.endpoint == endpoint).first()
        if not asset:
            return templates.TemplateResponse(
                "scan_detail.html",
                _template_ctx(
                    request, endpoint=endpoint, error="No scan found for this endpoint"
                ),
            )

        # Get latest scan
        scan = (
            db.query(ScanResult)
            .filter(ScanResult.asset_id == asset.id)
            .order_by(ScanResult.scanned_at.desc())
            .first()
        )

        # Get previous scan for diff mode
        prev_scan = (
            db.query(ScanResult)
            .filter(ScanResult.asset_id == asset.id)
            .order_by(ScanResult.scanned_at.desc())
            .offset(1)
            .first()
        )

        # Get full CBOM
        cbom = get_cbom_for_asset(db, endpoint)
        if not cbom:
            return templates.TemplateResponse(
                "scan_detail.html",
                _template_ctx(
                    request, endpoint=endpoint, error="No CBOM data available"
                ),
            )

        meta = cbom.get("cbom_metadata", {})
        score = meta.get("pqc_readiness_score", 0)
        protocols = cbom.get("protocols", [])
        algorithms = cbom.get("algorithms", [])
        certs = cbom.get("certificates", [])
        keys = cbom.get("keys", [])
        deps = cbom.get("dependencies", [])
        break_summary = meta.get("break_year_summary", {})

        # Deep analysis job
        deep_job = (
            db.query(DeepAnalysisJob)
            .filter(DeepAnalysisJob.endpoint == endpoint)
            .filter(DeepAnalysisJob.job_type == "deep")
            .order_by(DeepAnalysisJob.created_at.desc())
            .first()
        )
        client_job = (
            db.query(DeepAnalysisJob)
            .filter(DeepAnalysisJob.endpoint == endpoint)
            .filter(DeepAnalysisJob.job_type == "client_simulation")
            .order_by(DeepAnalysisJob.created_at.desc())
            .first()
        )
        deep_job_data = None
        if deep_job:
            deep_job_data = {
                "status": deep_job.status,
                "error_message": deep_job.error_message,
                "result": _json.loads(deep_job.result_json)
                if deep_job.result_json
                else None,
            }
        client_job_data = None
        if client_job:
            client_job_data = {
                "status": client_job.status,
                "error_message": client_job.error_message,
                "result": _json.loads(client_job.result_json)
                if client_job.result_json
                else None,
            }

        deep_result = (
            deep_job_data.get("result")
            if deep_job_data and deep_job_data.get("status") == "complete"
            else {}
        )

        # Dimension scores
        cipher_score = _cat_score(algorithms, "encryption")
        kex_score = _resolve_kex_score(scan, keys, protocols, algorithms)
        proto_score = 100 if protocols else 0
        chain_certificates, chain_summary, auth_evidence = _build_chain_analysis(
            scan, certs, deep_result
        )
        leaf_signature_score = _category_score(
            chain_summary.get("leaf_signature_category") or (scan.sig_category if scan else "Unknown")
        )
        public_key_score = _category_score(
            chain_summary.get("leaf_public_key_category", "Unknown")
        )
        weakest_chain_sig_score = _category_score(
            chain_summary.get("worst_signature_category", chain_summary.get("leaf_signature_category", "Unknown"))
        )
        trust_score = 100
        trust_status_text = str(chain_summary.get("trust_status") or "").lower()
        if chain_summary.get("trust_failures"):
            trust_score = 20
        elif trust_status_text and any(flag in trust_status_text for flag in ("incomplete", "warn", "expired", "fail")):
            trust_score = 45
        elif auth_evidence == "Leaf Only":
            trust_score = 50

        confidentiality_score = round((kex_score * 0.70) + (proto_score * 0.20) + (cipher_score * 0.10), 1)
        if auth_evidence == "Leaf Only":
            authentication_score = round((leaf_signature_score * 0.80) + (public_key_score * 0.20), 1)
            authentication_formula = f"80% Leaf Signature ({leaf_signature_score}) + 20% Leaf Public Key ({public_key_score})"
        else:
            authentication_score = round(
                (weakest_chain_sig_score * 0.55)
                + (leaf_signature_score * 0.20)
                + (trust_score * 0.15)
                + (public_key_score * 0.10),
                1,
            )
            authentication_formula = (
                f"55% Weakest Chain Signature ({weakest_chain_sig_score}) + "
                f"20% Leaf Signature ({leaf_signature_score}) + "
                f"15% Chain Trust ({trust_score}) + "
                f"10% Leaf Public Key ({public_key_score})"
            )
        overall_score = round((confidentiality_score * 0.60) + (authentication_score * 0.40), 1)
        grade, grade_class = _grade_from_score(overall_score)
        posture_label, posture_reason = _build_posture(
            confidentiality_score, authentication_score, auth_evidence, chain_summary
        )

        score_dimensions = [
            {
                "label": "Confidentiality Readiness",
                "value": confidentiality_score,
                "tooltip": "Measures how well session secrecy holds up against harvest-now-decrypt-later risk. Weighted toward negotiated key exchange, then protocol and cipher posture.",
                "gradient": _score_gradient(confidentiality_score),
                "band": _score_band(confidentiality_score),
                "formula": f"70% KEX ({kex_score}) + 20% Protocol ({proto_score}) + 10% Cipher ({cipher_score})",
            },
            {
                "label": "Authentication Readiness",
                "value": authentication_score,
                "tooltip": "Measures how ready certificate-based identity is for post-quantum verification. This score is evidence-aware and marked provisional when only leaf data exists.",
                "gradient": _score_gradient(authentication_score),
                "band": "safe-light" if (65 <= authentication_score < 85) else _score_band(authentication_score),
                "formula": authentication_formula,
            },
        ]
        parameter_scores = [
            {
                "label": "Cipher Strength",
                "value": cipher_score,
                "color_class": _bar_class(cipher_score),
                "tooltip": "Cryptographic strength and PQC classification of negotiated encryption algorithms.",
            },
            {
                "label": "Leaf Signature",
                "value": leaf_signature_score,
                "color_class": _bar_class(leaf_signature_score),
                "tooltip": "PQC category of the leaf certificate signature algorithm currently seen on the endpoint.",
            },
            {
                "label": "Key Exchange",
                "value": kex_score,
                "color_class": _bar_class(kex_score),
                "tooltip": "Readiness of the negotiated key establishment method against harvest-now-decrypt-later risk.",
            },
            {
                "label": "Leaf Public Key",
                "value": public_key_score,
                "color_class": _bar_class(public_key_score),
                "tooltip": "PQC category of the leaf certificate public key material, including size when known.",
            },
        ]
        grading_logic = [
            "Confidentiality = 70% key exchange + 20% protocol posture + 10% cipher posture.",
            f"Authentication evidence scope: {auth_evidence}.",
            "When only leaf evidence exists, authentication = 80% leaf signature + 20% leaf public key.",
            "When chain evidence exists, authentication = 55% weakest chain signature + 20% leaf signature + 15% chain trust/completeness + 10% leaf public key.",
            "Overall score = 60% confidentiality readiness + 40% authentication readiness.",
            "Letter grades: A+ 95+, A 85+, B 70+, C 55+, D 35+, F below 35.",
        ]

        # Category helpers
        cipher_cat = scan.cipher_category if scan else "Unknown"
        sig_cat = chain_summary.get("leaf_signature_category") or (scan.sig_category if scan else "Unknown")
        kex_cat = scan.kex_category if scan else "Unknown"

        # Scan ID (latest scan_run that contains this endpoint)
        scan_id = None
        latest_run = (
            db.query(ScanRun)
            .filter(ScanRun.target.like(f"%{endpoint.split(':')[0]}%"))
            .order_by(ScanRun.started_at.desc())
            .first()
        )
        if latest_run:
            scan_id = latest_run.scan_uuid

        can_scan = user and user.get("role") in ("admin", "operator")
        deep_support = _deep_analysis_support(endpoint, asset.protocol, asset.service)

        # Merge deep analysis results into cbom so the UI can render the new testssl cards
        if deep_job_data and deep_job_data.get("status") == "complete" and deep_job_data.get("result"):
            dj_res = deep_job_data["result"]
            cbom["pfs_curves"] = dj_res.get("pfs_curves", [])
            cbom["pfs_dhe_groups"] = dj_res.get("pfs_dhe_groups", [])
            cbom["http_headers"] = dj_res.get("http_headers", {})
            cbom["cert_trust"] = dj_res.get("cert_trust", {})
            cbom["client_simulations"] = dj_res.get("client_simulations", {})
            cbom["session_resumption"] = dj_res.get("session_resumption", {})
            cbom["alpn_protocols"] = dj_res.get("alpn_protocols")
            cbom["vulnerabilities"] = dj_res.get("vulnerabilities", [])
            cbom["testssl_raw_findings"] = dj_res.get("testssl_raw_findings", [])
            cbom["testssl_grouped_findings"] = dj_res.get("testssl_grouped_findings", {})
            cbom["intermediate_chains"] = dj_res.get("intermediate_chains", [])
            cbom["cert_key_size"] = dj_res.get("cert_key_size")
            cbom["certificate_variants"] = dj_res.get("certificate_variants", [])
            cbom["chain_certificates"] = chain_certificates
            cbom["chain_summary"] = chain_summary
        if client_job_data and client_job_data.get("status") == "complete" and client_job_data.get("result"):
            cbom["client_simulations"] = client_job_data["result"].get("client_simulations", {})

        operational_summary = _build_operational_summary(
            cbom.get("vulnerabilities", []),
            cbom.get("cert_trust", {}),
            cbom.get("http_headers", {}),
            cbom.get("testssl_grouped_findings", {}),
        )
        compatibility_summary = _build_compatibility_summary(
            cbom.get("client_simulations", {})
        )
        pqc_summary = _build_pqc_summary(
            confidentiality_score,
            authentication_score,
            overall_score,
            kex_cat,
            sig_cat,
            cipher_cat,
            posture_label,
            posture_reason,
            scan.negotiated_group if scan else "Unknown",
            scan.sig_break_year if scan else None,
            auth_evidence,
            chain_summary,
        )
        key_findings = _build_key_findings(
            pqc_summary, operational_summary, compatibility_summary
        )
        action_tracks = _build_action_tracks(
            pqc_summary,
            operational_summary,
            compatibility_summary,
            cbom.get("http_headers", {}),
            certs,
        )

        return templates.TemplateResponse(
            "scan_detail.html",
            _template_ctx(
                request,
                endpoint=endpoint,
                scan_id=scan_id,
                scan_time=scan.scanned_at.strftime("%Y-%m-%d %H:%M UTC")
                if scan and scan.scanned_at
                else "N/A",
                protocol=meta.get("protocol", "Unknown"),
                pqc_supported=meta.get("quantum_safe", False),
                risk_label=meta.get("risk_label", "Unknown"),
                posture_label=posture_label,
                posture_reason=posture_reason,
                score=overall_score,
                base_score=score,
                grade=grade,
                grade_class=grade_class,
                score_dimensions=score_dimensions,
                parameter_scores=parameter_scores,
                grading_logic=grading_logic,
                confidentiality_score=confidentiality_score,
                authentication_score=authentication_score,
                cipher_cat=cipher_cat,
                sig_cat=sig_cat,
                kex_cat=kex_cat,
                cipher_cat_class=_tag_class(cipher_cat),
                sig_cat_class=_tag_class(sig_cat),
                kex_cat_class=_tag_class(kex_cat),
                sig_break_year=scan.sig_break_year if scan else None,
                negotiated_group=scan.negotiated_group if scan else "Unknown",
                auth_evidence=auth_evidence,
                chain_summary=chain_summary,
                chain_certificates=chain_certificates,
                authentication_is_provisional=chain_summary.get("authentication_provisional", False),
                protocols=protocols,
                algorithms=algorithms,
                certificates=certs,
                cert_key_size=cbom.get("cert_key_size") or (chain_certificates[0].get("public_key_details") if chain_certificates else None),
                keys=keys,
                dependencies=deps,
                break_year_summary=break_summary,
                pfs_curves=cbom.get("pfs_curves", []),
                pfs_dhe_groups=cbom.get("pfs_dhe_groups", []),
                http_headers=cbom.get("http_headers", {}),
                cert_trust=cbom.get("cert_trust", {}),
                client_simulations=cbom.get("client_simulations", {}),
                session_resumption=cbom.get("session_resumption", {}),
                alpn_protocols=cbom.get("alpn_protocols"),
                vulnerabilities=cbom.get("vulnerabilities", []),
                pqc_summary=pqc_summary,
                operational_summary=operational_summary,
                compatibility_summary=compatibility_summary,
                key_findings=key_findings,
                action_tracks=action_tracks,
                testssl_raw_findings=cbom.get("testssl_raw_findings", []),
                testssl_grouped_findings=cbom.get("testssl_grouped_findings", {}),
                intermediate_chains=cbom.get("intermediate_chains", []),
                deep_job=deep_job_data,
                client_job=client_job_data,
                can_scan=can_scan,
                can_deep_analyze=bool(can_scan and deep_support["supported"] and scan_id),
                deep_analysis_reason=deep_support["reason"],
                scan=scan,
                prev_scan=prev_scan,
            ),
        )
    except Exception as e:
        log(f"Error viewing scan detail for {endpoint}: {e}", "err")
    finally:
        db.close()


def _cat_score(algorithms, primitive):
    """Compute score for a specific algorithm primitive."""
    from pqc import classify_algorithm

    relevant = [a for a in algorithms if a.get("primitive") == primitive]
    if not relevant:
        return 50
    cats = []
    for a in relevant:
        if "pqc_category" in a:
            cats.append(a["pqc_category"])
        else:
            c = classify_algorithm(a.get("name", ""), primitive=primitive)
            cats.append(c.get("category", "Unknown"))
    return round(sum(_category_score(c) for c in cats) / len(cats), 0)


def _category_score(category: str) -> int:
    weights = {
        "Safe": 100,
        "Transitional": 65,
        "Deprecated": 25,
        "Unsafe": 0,
        "Unknown": 50,
    }
    return weights.get(category or "Unknown", 50)


def _normalize_fingerprint(value: str) -> str:
    return re.sub(r"[^A-Fa-f0-9]", "", str(value or "")).upper()


def _classify_public_key_material(algorithm: str, bits):
    from pqc import classify_algorithm

    bits = int(bits) if bits not in (None, "") else 0
    algo = (algorithm or "").lower()
    if "rsa" in algo:
        return classify_algorithm("RSA", key_size=bits, primitive="signature")
    if "ec" in algo or "ecdsa" in algo:
        return classify_algorithm("ECDSA", key_size=bits, primitive="signature")
    if "ed25519" in algo:
        return classify_algorithm("Ed25519", key_size=bits, primitive="signature")
    if "ed448" in algo:
        return classify_algorithm("Ed448", key_size=bits, primitive="signature")
    if "ml-dsa" in algo or "mldsa" in algo or "dilithium" in algo:
        return classify_algorithm(algorithm or "ML-DSA", key_size=bits, primitive="signature")
    return {
        "category": "Unknown",
        "break_year": None,
        "hybrid": False,
        "quantum_vulnerable": None,
    }


def _pick_selected_variant(scan, certificates, deep_result):
    variants = (deep_result or {}).get("certificate_variants", []) or []
    if not variants:
        return None

    wanted_fingerprints = {
        _normalize_fingerprint((deep_result or {}).get("cert_fingerprint_sha256")),
        _normalize_fingerprint(scan.cert_fingerprint if scan else None),
        _normalize_fingerprint(certificates[0].get("fingerprint_sha256") if certificates else None),
    }
    wanted_fingerprints.discard("")

    for variant in variants:
        if _normalize_fingerprint(variant.get("fingerprint_sha256")) in wanted_fingerprints:
            return variant

    wanted_serials = {
        str((deep_result or {}).get("cert_serial") or "").upper(),
        str(scan.cert_serial if scan else "").upper(),
        str(certificates[0].get("serial_number") if certificates else "").upper(),
    }
    wanted_serials.discard("")
    for variant in variants:
        if str(variant.get("serial_number") or "").upper() in wanted_serials:
            return variant

    return variants[0]


def _build_chain_analysis(scan, certificates, deep_result):
    deep_result = deep_result or {}
    selected_variant = _pick_selected_variant(scan, certificates, deep_result)
    leaf_cert = certificates[0] if certificates else {}
    chain_certificates = []

    if selected_variant:
        leaf_sig = selected_variant.get("signature_algorithm") or deep_result.get("cert_sig_algorithm") or scan.signature_algorithm
        leaf_sig_meta = _classify_public_key_material(
            selected_variant.get("public_key_algorithm"),
            selected_variant.get("public_key_bits"),
        )
        leaf_entry = {
            "position": 0,
            "subject": leaf_cert.get("subject_name") or selected_variant.get("subject"),
            "issuer": leaf_cert.get("issuer_name") or selected_variant.get("issuer_hint"),
            "signature_algorithm": leaf_sig,
            "signature_category": selected_variant.get("signature_category") or scan.sig_category or "Unknown",
            "signature_break_year": selected_variant.get("signature_break_year") or scan.sig_break_year,
            "public_key_algorithm": leaf_cert.get("subject_public_key_reference") or selected_variant.get("public_key_algorithm") or scan.cert_pubkey_alg,
            "public_key_bits": selected_variant.get("public_key_bits"),
            "public_key_details": selected_variant.get("public_key_details") or deep_result.get("cert_key_size"),
            "public_key_category": leaf_sig_meta.get("category", "Unknown"),
            "public_key_break_year": leaf_sig_meta.get("break_year"),
            "serial_number": leaf_cert.get("serial_number") or selected_variant.get("serial_number") or scan.cert_serial,
            "fingerprint_sha256": leaf_cert.get("fingerprint_sha256") or deep_result.get("cert_fingerprint_sha256") or scan.cert_fingerprint,
            "not_before": leaf_cert.get("not_valid_before") or deep_result.get("cert_not_before") or scan.cert_not_before,
            "not_after": leaf_cert.get("not_valid_after") or deep_result.get("cert_not_after") or scan.cert_not_after,
            "trust_status": selected_variant.get("trust_status"),
            "expiration_status": selected_variant.get("expiration_status"),
            "is_leaf": True,
            "is_intermediate": False,
        }
        chain_certificates.append(leaf_entry)
        for intermediate in selected_variant.get("intermediates", []):
            chain_certificates.append(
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
                    "chain_label": intermediate.get("chain_label"),
                    "fingerprint_sha256": intermediate.get("fingerprint_sha256"),
                    "not_before": intermediate.get("not_before"),
                    "not_after": intermediate.get("not_after"),
                    "expiration_status": intermediate.get("expiration_status"),
                    "trust_status": intermediate.get("trust_status"),
                    "is_leaf": False,
                    "is_intermediate": True,
                }
            )
    else:
        pk_meta = _classify_public_key_material(
            leaf_cert.get("subject_public_key_reference") or (scan.cert_pubkey_alg if scan else "Unknown"),
            None # Bits handled inside _classify if not provided
        )
        leaf_entry = {
            "position": 0,
            "subject": leaf_cert.get("subject_name"),
            "issuer": leaf_cert.get("issuer_name"),
            "signature_algorithm": scan.signature_algorithm if scan else "Unknown",
            "signature_category": scan.sig_category if scan else "Unknown",
            "signature_break_year": scan.sig_break_year if scan else None,
            "public_key_algorithm": leaf_cert.get("subject_public_key_reference") or (scan.cert_pubkey_alg if scan else "Unknown"),
            "public_key_bits": None,
            "public_key_details": deep_result.get("cert_key_size"),
            "public_key_category": pk_meta.get("category", "Unknown"),
            "public_key_break_year": pk_meta.get("break_year"),
            "serial_number": leaf_cert.get("serial_number") or (scan.cert_serial if scan else ""),
            "fingerprint_sha256": leaf_cert.get("fingerprint_sha256") or (scan.cert_fingerprint if scan else ""),
            "not_before": leaf_cert.get("not_valid_before") or (scan.cert_not_before if scan else ""),
            "not_after": leaf_cert.get("not_valid_after") or (scan.cert_not_after if scan else ""),
            "trust_status": None,
            "expiration_status": None,
            "is_leaf": True,
            "is_intermediate": False,
        }
        chain_certificates.append(leaf_entry)

    summary = dict(deep_result.get("chain_summary") or {})
    summary.setdefault("transmitted_cert_count", len(chain_certificates))
    summary.setdefault(
        "intermediate_count",
        len([item for item in chain_certificates if item.get("is_intermediate")]),
    )
    summary.setdefault("leaf_signature_category", chain_certificates[0].get("signature_category", "Unknown"))
    summary.setdefault("leaf_public_key_category", chain_certificates[0].get("public_key_category", "Unknown"))
    summary.setdefault("trust_status", selected_variant.get("trust_status") if selected_variant else None)
    if "chain_complete" not in summary:
        summary["chain_complete"] = selected_variant.get("chain_complete") if selected_variant else None
    summary.setdefault("trust_failures", 1 if (selected_variant and selected_variant.get("trust_failed")) else 0)
    summary.setdefault("signature_coverage", "leaf-only")
    if summary.get("trust_failures") and not summary.get("trust_status"):
        summary["trust_status"] = "Trust checks failed"

    if summary.get("trust_failures") or summary.get("chain_complete") is not None:
        auth_evidence = "Leaf + Transmitted Chain + Trust"
    elif summary.get("intermediate_count"):
        auth_evidence = "Leaf + Intermediate Chain"
    else:
        auth_evidence = "Leaf Only"

    signature_categories = [
        item.get("signature_category")
        for item in chain_certificates
        if item.get("signature_category") not in (None, "", "Unknown")
    ]
    summary["worst_signature_category"] = min(
        signature_categories,
        key=lambda cat: _category_score(cat),
    ) if signature_categories else summary.get("leaf_signature_category", "Unknown")
    summary["selected_variant_id"] = selected_variant.get("id") if selected_variant else None
    summary["authentication_provisional"] = auth_evidence == "Leaf Only"
    return chain_certificates, summary, auth_evidence


def _build_posture(confidentiality_score, authentication_score, auth_evidence, chain_summary):
    trust_failures = chain_summary.get("trust_failures", 0) if chain_summary else 0
    if auth_evidence == "Unavailable":
        return "Insufficient Evidence", "Authentication evidence was not available."
    
    # 2024-2026 Refined Posture Labels
    # Ready = High score + Deep evidence
    if confidentiality_score >= 90 and authentication_score >= 85 and auth_evidence != "Leaf Only" and not trust_failures:
        return "Post-Quantum Ready", "Both confidentiality (KEX) and identity (PKI) utilize NIST-standardized PQC algorithms across the verified chain."
    
    # KEX-Ready / Secrecy Resilient
    if confidentiality_score >= 85:
        if authentication_score >= 70:
            return "PQC-Secrecy Resilient", "Session secrecy is protected by hybrid PQC (FIPS 203), and authentication follows modern classical best practices (Transition State)."
        else:
            return "KEX-Ready, PKI-Legacy", "Session secrecy is protected, but certificate authentication uses older or less resilient classical signatures."

    # Transitional Milestone (Most of the internet as of 2024-2026)
    if confidentiality_score >= 65 and authentication_score >= 60:
        return "Transitional (2024-2026 Milestone)", "Endpoint utilizes modern classical security (ECC/RSA-3072) that is 'safe for now' but requires planned PQC migration."
    
    # Vulnerable
    if confidentiality_score < 65 or authentication_score < 60:
        return "Quantum-Vulnerable / At Risk", "One or more cryptographic layers utilize deprecated algorithms (RSA-2048 or lower) that are at immediate risk from quantum advances."
    
    return "Transitional / Review Required", "The cryptographic posture is mixed; review specific component findings for migration priority."


def _resolve_kex_score(scan, keys, protocols, algorithms) -> int:
    from pqc import classify_algorithm

    if scan and scan.kex_category and scan.kex_category != "Unknown":
        return _category_score(scan.kex_category)

    for key in keys or []:
        key_class = key.get("kex_classification")
        if key_class and key_class != "Unknown":
            return _category_score(key_class)

    for key in keys or []:
        if key.get("pqc_hybrid") or key.get("pqc_algorithms"):
            return _category_score("Safe")

    negotiated_group = None
    if scan and scan.negotiated_group and scan.negotiated_group != "Unknown":
        negotiated_group = scan.negotiated_group
    elif protocols:
        negotiated_group = protocols[0].get("key_exchange_group")

    if negotiated_group and negotiated_group != "Unknown":
        kex_meta = classify_algorithm(negotiated_group, primitive="key_exchange")
        kex_category = kex_meta.get("category", "Unknown")
        if kex_category != "Unknown":
            return _category_score(kex_category)

    relevant = [a for a in algorithms or [] if a.get("primitive") == "key_exchange"]
    if relevant:
        return _cat_score(algorithms, "key_exchange")

    if protocols and any(p.get("pqc_supported") for p in protocols):
        return _category_score("Safe")

    return _category_score("Unknown")


def _bar_class(score):
    if score >= 80:
        return "chart-bar-green"
    if score >= 40:
        return "chart-bar-amber"
    return "chart-bar-red"


def _tag_class(category):
    return (
        category.lower()
        if category.lower()
        in ("safe", "transitional", "deprecated", "unsafe", "unknown")
        else "unknown"
    )


def _score_band(score: float) -> str:
    if score >= 85:
        return "safe"
    if score >= 65:
        return "transitional"
    if score >= 40:
        return "deprecated"
    return "unsafe"


def _score_gradient(score: float) -> str:
    band = _score_band(score)
    if band == "safe":
        return "from-emerald-400 via-cyan-400 to-blue-500"
    if band == "transitional":
        return "from-amber-300 via-orange-400 to-amber-500"
    if band == "deprecated":
        return "from-yellow-300 via-amber-400 to-orange-500"
    return "from-rose-400 via-red-500 to-red-700"


def _grade_from_score(score: float):
    if score >= 95:
        return "A+", "grade-a"
    if score >= 85:
        return "A", "grade-a"
    if score >= 70:
        return "B", "grade-b"
    if score >= 55:
        return "C", "grade-c"
    if score >= 35:
        return "D", "grade-d"
    return "F", "grade-f"


def _compatibility_label(result: str):
    lowered = (result or "").lower()
    if "no connection" in lowered:
        return "limited", "No Connection"
    if "tlsv1.3" in lowered and any(
        marker in lowered for marker in ("mlkem", "kyber", "sntrup")
    ):
        return "broad", "Hybrid / Strong"
    if "tlsv1.3" in lowered:
        return "broad", "Modern TLS"
    if "tlsv1.2" in lowered:
        return "moderate", "Legacy TLS"
    return "unknown", "Unclassified"


def _build_compatibility_summary(client_simulations):
    counts = {"broad": 0, "moderate": 0, "limited": 0, "unknown": 0}
    for result in (client_simulations or {}).values():
        bucket, _ = _compatibility_label(result)
        counts[bucket] += 1

    total = sum(counts.values())
    score = 0
    if total:
        score = round(
            (
                counts["broad"] * 100
                + counts["moderate"] * 60
                + counts["limited"] * 10
                + counts["unknown"] * 40
            )
            / total,
            1,
        )

    if total == 0:
        posture = "Unknown"
        summary = "No client simulation data recorded yet."
    elif counts["limited"] == 0 and counts["moderate"] <= max(1, counts["broad"] // 4):
        posture = "Broad"
        summary = "Modern clients negotiate cleanly with little visible compatibility drag."
    elif counts["limited"] > 0:
        posture = "Limited"
        summary = "Some client families fail or require legacy negotiation paths."
    else:
        posture = "Moderate"
        summary = "Reach is decent, but some client families still rely on older TLS behavior."

    return {
        "score": score,
        "posture": posture,
        "summary": summary,
        "counts": counts,
        "total": total,
    }


def _build_operational_summary(vulnerabilities, cert_trust, http_headers, grouped_findings):
    vuln_issues = [v for v in (vulnerabilities or []) if v.get("vulnerable")]
    cert_issues = []
    for key, value in (cert_trust or {}).items():
        text = f"{key} {value}".lower()
        if any(flag in text for flag in ("fail", "incomplete", "expired", "warn", "not trusted")):
            cert_issues.append({"name": key, "detail": value})

    cert_findings = []
    for item in (grouped_findings or {}).get("certificate", []):
        if item.get("severity") in ("CRITICAL", "HIGH", "MEDIUM"):
            cert_findings.append(item)

    header_issues = []
    for key, value in (http_headers or {}).items():
        text = str(value).lower()
        if any(flag in text for flag in ("not offered", "no support", "--")):
            header_issues.append({"name": key, "detail": value})

    issue_count = len(vuln_issues) + len(cert_issues) + len(cert_findings) + len(header_issues)
    severity = "Low"
    if any(v.get("severity") == "CRITICAL" for v in vuln_issues) or any(
        i.get("severity") == "CRITICAL" for i in cert_findings
    ):
        severity = "Critical"
    elif any(v.get("severity") in ("HIGH", "MEDIUM") for v in vuln_issues) or cert_issues or cert_findings:
        severity = "Elevated"
    elif issue_count:
        severity = "Moderate"

    if issue_count == 0:
        summary = "No notable operational TLS issues are visible from the current evidence set."
    else:
        summary = f"{issue_count} operational findings need review across vulnerability, trust, or header posture."

    return {
        "severity": severity,
        "summary": summary,
        "issue_count": issue_count,
        "vulnerability_count": len(vuln_issues),
        "cert_issue_count": len(cert_issues) + len(cert_findings),
        "header_issue_count": len(header_issues),
        "vuln_issues": vuln_issues[:6],
    }


def _build_pqc_summary(
    confidentiality_score,
    authentication_score,
    overall_score,
    kex_cat,
    sig_cat,
    cipher_cat,
    posture_label,
    posture_reason,
    negotiated_group,
    sig_break_year,
    auth_evidence,
    chain_summary,
):
    blockers = []
    if kex_cat != "Safe":
        blockers.append("Key exchange is not yet hybrid/PQC-safe.")
    else:
        blockers.append(f"Negotiated key exchange is {negotiated_group or 'unknown'} and classified safe.")
    if sig_cat != "Safe":
        if sig_break_year:
            blockers.append(f"Certificate signatures remain {sig_cat.lower()} with estimated break year {sig_break_year}.")
        else:
            blockers.append(f"Certificate signatures remain {sig_cat.lower()}.")
    if cipher_cat != "Safe":
        blockers.append("Cipher posture is not fully quantum-resilient.")
    if auth_evidence == "Leaf Only":
        blockers.append("Authentication scoring is provisional because only leaf-certificate evidence is available.")
    elif chain_summary.get("trust_failures"):
        blockers.append("Transmitted-chain trust issues are pulling authentication readiness down.")
    if not blockers:
        blockers.append("No major PQC blockers identified in the current scan.")

    return {
        "overall_score": overall_score,
        "posture": posture_label,
        "summary": posture_reason,
        "blockers": blockers[:3],
        "auth_evidence": auth_evidence,
        "confidentiality_score": confidentiality_score,
        "authentication_score": authentication_score,
    }


def _build_key_findings(pqc_summary, operational_summary, compatibility_summary):
    findings = []
    findings.append(
        {
            "domain": "PQC",
            "headline": pqc_summary["posture"],
            "detail": pqc_summary["blockers"][0] if pqc_summary["blockers"] else pqc_summary["summary"],
        }
    )
    findings.append(
        {
            "domain": "Operational",
            "headline": operational_summary["severity"],
            "detail": operational_summary["summary"],
        }
    )
    findings.append(
        {
            "domain": "Compatibility",
            "headline": compatibility_summary["posture"],
            "detail": compatibility_summary["summary"],
        }
    )
    return findings


def _build_action_tracks(pqc_summary, operational_summary, compatibility_summary, http_headers, certificates):
    pqc_actions = []
    if "Key exchange is not yet hybrid/PQC-safe." in pqc_summary["blockers"]:
        pqc_actions.append("Prioritize hybrid ML-KEM (FIPS 203) key exchange migration to address 'harvest now, decrypt later' risk immediately.")
    if any("Certificate signatures remain" in blocker for blocker in pqc_summary["blockers"]):
        pqc_actions.append("Maintain crypto-agility for PKI; monitor CA/Browser readiness for ML-DSA (FIPS 204) while keeping current RSA/ECDSA roots.")
    if pqc_summary.get("auth_evidence") == "Leaf Only":
        pqc_actions.append("Run Deep Analysis to verify the full transmitted chain; leaf-only evidence does not reflect intermediate CA security.")
    if not pqc_actions:
        pqc_actions.append("Monitor the 2025-2026 roadmap for pure PQC (non-hybrid) defaults as ecosystem support matures.")

    operational_actions = []
    if operational_summary["vulnerability_count"]:
        operational_actions.append("Remediate identified TLS vulnerabilities (e.g. BEAST, Lucky13) before they are exploited in the field.")
    if operational_summary["cert_issue_count"]:
        operational_actions.append("Resolve certificate trust or chain completeness issues to prevent client-side availability outages.")
    if any(str(v).lower() == "not offered" for v in (http_headers or {}).values()):
        operational_actions.append("Deploy missing security headers (HSTS, CSP) to harden the endpoint against protocol downgrade attacks.")
    if not operational_actions:
        operational_actions.append("Continue routine automated scanning to detect configuration drift or new vulnerability disclosures.")

    compatibility_actions = []
    if compatibility_summary["total"] == 0:
        compatibility_actions.append("Execute Client Simulation to establish a reach baseline before tightening protocol constraints.")
    elif compatibility_summary["counts"]["limited"]:
        compatibility_actions.append("Analyze failing client families (e.g. legacy Java/OpenSSL) to determine if they require a compatibility exception.")
    elif compatibility_summary["counts"]["moderate"]:
        compatibility_actions.append("Evaluate decommissioning TLS 1.2 support if your audience has fully migrated to TLS 1.3.")
    else:
        compatibility_actions.append("Current compatibility reach is broad; maintain existing settings to support the widest possible client set.")

    return {
        "pqc": pqc_actions,
        "operational": operational_actions,
        "compatibility": compatibility_actions,
    }


# ─── Page Routes ────────────────────────────────────────────────────────────


@app.get("/", response_class=HTMLResponse)
async def index(request: Request):
    user = _user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse(
        "index.html",
        _template_ctx(request, results=None, endpoints_input="", active_tab="/"),
    )


@app.get("/jobs", response_class=HTMLResponse)
async def jobs_page(request: Request):
    user = _user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse("jobs.html", _template_ctx(request))


@app.post("/", response_class=HTMLResponse)
async def scan_post(
    request: Request, endpoints: str = Form(None), network: str = Form(None)
):
    """Synchronous scan — runs full pipeline and returns rendered HTML."""
    user = _user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    urls = []
    results = []
    endpoints_input = ""

    if endpoints:
        urls = [url.strip() for url in endpoints.splitlines() if url.strip()]
        endpoints_input = endpoints
    elif network:
        discovered = discover_endpoints(network)
        if isinstance(discovered, dict) and "error" in discovered:
            return templates.TemplateResponse(
                "index.html",
                {
                    "request": request,
                    "results": [
                        {
                            "status": "error",
                            "endpoint": network,
                            "message": f"Nmap Error: {discovered['error']}",
                        }
                    ],
                    "endpoints_input": "",
                    "active_tab": "scan",
                },
            )
        urls = [f"{ep['host']}:{ep['port']}" for ep in discovered]
        endpoints_input = "\n".join(urls)

    for url in urls:
        host, port, service = _extract_host_port(url)
        try:
            loop = asyncio.get_running_loop()
            cbom = await loop.run_in_executor(
                None, analyze_single_endpoint, host, port, service
            )
            if cbom:
                flat = cbom_extract(cbom)
                results.append(
                    {
                        "status": "success",
                        "is_pqc_ready": flat["is_pqc_ready"],
                        "label": flat["label"],
                        "recommendations": []
                        if flat["is_pqc_ready"]
                        else [
                            "Configure server to prioritize Hybrid PQC groups (e.g., X25519MLKEM768).",
                            "Ensure OpenSSL/BoringSSL/LibreSSL version supports NIST PQC standards.",
                            f"Plan migration from {flat['signature_algorithm']} to ML-DSA (Post-Quantum) certificates.",
                        ],
                        "cbom": flat,
                        "reasons": []
                        if flat["is_pqc_ready"]
                        else [
                            f"KEX group ({flat['negotiated_group']}) is classical.",
                            f"Signature ({flat['signature_algorithm']}) is classical.",
                        ],
                    }
                )
                # Save to DB
                db_gen = get_db()
                db = next(db_gen)
                try:
                    save_cbom_to_db(db, host, port, service, cbom)
                finally:
                    db.close()
            else:
                results.append(
                    {
                        "status": "error",
                        "endpoint": f"{host}:{port}",
                        "message": "No crypto data extractable (no TLS/SSH detected)",
                    }
                )
        except Exception as e:
            results.append(
                {"status": "error", "endpoint": f"{host}:{port}", "message": str(e)}
            )

    return templates.TemplateResponse(
        "index.html",
        {
            "request": request,
            "results": results,
            "endpoints_input": endpoints_input,
            "active_tab": "scan",
        },
    )


@app.get("/history", response_class=HTMLResponse)
async def history(request: Request):
    user = _user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    db_gen = get_db()
    db = next(db_gen)
    try:
        assets = get_all_assets_with_scans(db)
        research_runs = get_all_research_runs(db)
        subnet_runs = get_all_subnet_runs(db)
        scan_runs = get_all_scan_runs(db)
        return templates.TemplateResponse(
            "history.html",
            _template_ctx(
                request,
                assets=assets,
                research_runs=research_runs,
                subnet_runs=subnet_runs,
                scan_runs=scan_runs,
                active_tab="/history",
            ),
        )
    finally:
        db.close()


@app.get("/dependencies", response_class=HTMLResponse)
async def dependencies(request: Request):
    user = _user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    db_gen = get_db()
    db = next(db_gen)
    try:
        assets = db.query(Asset).all()
        return templates.TemplateResponse(
            "dependencies.html",
            _template_ctx(request, assets=assets, active_tab="/dependencies"),
        )
    finally:
        db.close()


@app.get("/research", response_class=HTMLResponse)
async def research_page(request: Request, mission_id: int = Query(None)):
    user = _user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    return templates.TemplateResponse(
        "research.html", _template_ctx(request, active_tab="/research", mission_id=mission_id)
    )


@app.get("/research/report/{run_id}", response_class=HTMLResponse)
async def research_report_page(request: Request, run_id: int):
    user = _user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    db_gen = get_db()
    db = next(db_gen)
    try:
        report = build_research_report(db, run_id)
        if not report:
            return Response(content="Research run not found", status_code=404)
        return templates.TemplateResponse(
            "research_report.html",
            _template_ctx(request, report=report, active_tab="/research"),
        )
    finally:
        db.close()


@app.get("/subnets/{run_id}", response_class=HTMLResponse)
async def subnet_report_page(request: Request, run_id: int):
    user = _user(request)
    if not user:
        return RedirectResponse(url="/login", status_code=302)
    db_gen = get_db()
    db = next(db_gen)
    try:
        report = build_subnet_report(db, run_id)
        if not report:
            return Response(content="Subnet run not found", status_code=404)
        return templates.TemplateResponse(
            "subnet_report.html",
            _template_ctx(request, report=report, active_tab="/"),
        )
    finally:
        db.close()


# ─── SSE Scan Streaming ────────────────────────────────────────────────────

async def _broadcast_scan_event(scan_id: str, event_type: str, data: any):
    """Send event to all attached SSE clients for this scan_id and record it in cache."""
    event = {"type": event_type, "data": data}
    if scan_id not in scan_history_cache:
        scan_history_cache[scan_id] = []
    scan_history_cache[scan_id].append(event)
    if scan_id in scan_queues:
        for q in scan_queues[scan_id]:
            try:
                await q.put(event)
            except Exception:
                pass

async def run_standard_scan(scan_id: str, target: str, ports: str = None, nmap: bool = False, detailed: bool = False):
    """Background task for standard scanning (PQC + testssl)."""
    db_gen = get_db()
    db = next(db_gen)
    create_scan_run(db, scan_id, target, ports)
    db.close()

    await _broadcast_scan_event(scan_id, "init", {"scan_id": scan_id, "target": target})
    await _broadcast_scan_event(scan_id, "log", f"Scan #{scan_id} started for {target}")
    loop = asyncio.get_running_loop()
    
    scan_status = "complete"
    try:
        import qpss as _qpss_mod
        _qpss_mod.reset_report()
        _qpss_mod._report_collector["target"] = target
        _qpss_mod._report_collector["scan_time"] = datetime.utcnow().isoformat() + "Z"
        scan_host = target

        if nmap:
            await _broadcast_scan_event(scan_id, "progress", {"percent": 5, "text": "Running nmap service discovery..."})
            try:
                import qpss
                open_ports = await loop.run_in_executor(None, lambda: qpss.nmap_scan(target, ports))
            except Exception as e:
                await _broadcast_scan_event(scan_id, "error", f"nmap failed: {e}")
                scan_status = "error"
                return
        else:
            host, port, service = _extract_host_port(target)
            scan_host = host
            use_nmap_probe = service in ("", "unknown")
            open_ports = []
        if ports:
            if use_nmap_probe:
                await _broadcast_scan_event(scan_id, "progress", {"percent": 5, "text": "Probing specified port(s) with nmap..."})
                open_ports = await loop.run_in_executor(None, lambda: _qpss_mod.nmap_scan(host, ports) if host else [])
            if not open_ports:
                for p in ports.split(","):
                    p = p.strip()
                    if p.isdigit():
                        open_ports.append({"port": int(p), "raw_service": "unknown", "base_service": "unknown", "is_ssl": False, "product": ""})
        else:
            port_info = await loop.run_in_executor(None, resolve_port_info, host, port, service, use_nmap_probe)
            open_ports = [port_info]
        await _broadcast_scan_event(scan_id, "log", f"Scanning {len(open_ports)} port(s) directly")

        if not open_ports:
            await _broadcast_scan_event(scan_id, "error", "No open ports found")
            scan_status = "complete"
            return

        total = len(open_ports)
        db2_gen = get_db()
        db2 = next(db2_gen)
        update_scan_run(db2, scan_id, total_ports=total, progress_text=f"Found {total} open ports")
        db2.close()

        await _broadcast_scan_event(scan_id, "log", f"Found {total} open ports: {[p['port'] for p in open_ports]}")
        await _broadcast_scan_event(scan_id, "total_ports", total)

        scanned = 0
        all_results = []

        for i, pi in enumerate(open_ports):
            if scan_cancel_events.get(scan_id):
                await _broadcast_scan_event(scan_id, "log", "Scan cancelled by user")
                scan_status = "aborted"
                break

            port = pi["port"]
            service = pi.get("raw_service", "")
            pct = int(10 + (i / total) * 85)

            db3_gen = get_db()
            db3 = next(db3_gen)
            update_scan_run(db3, scan_id, progress_pct=pct, progress_text=f"Scanning port {port} ({service})", scanned_ports=scanned)
            db3.close()

            await _broadcast_scan_event(scan_id, "progress", {"percent": pct, "text": f"Scanning port {port} ({service})"})
            await _broadcast_scan_event(scan_id, "log", f"[Stage 2-4] Port {port} ({service}): scanning...")

            try:
                cbom = await loop.run_in_executor(None, lambda p=pi: run_port_pipeline(scan_host, p))
                if cbom:
                    if detailed and cbom.get("cbom_metadata", {}).get("protocol", "").startswith("TLS"):
                        await _broadcast_scan_event(scan_id, "log", f"  [testssl] Enumerating ciphers + cert chain on port {pi['port']}...")
                        await _broadcast_scan_event(scan_id, "progress", {"percent": pct + 5, "text": f"testssl port {pi['port']}..."})
                        try:
                            import qpss as _qpss
                            from backend.db import DeepAnalysisJob
                            ts_data = await loop.run_in_executor(None, _qpss.testssl_scan, scan_host, pi["port"])
                            if ts_data:
                                await _broadcast_scan_event(scan_id, "log", f"  [testssl] Found {len(ts_data.get('ciphers', []))} cipher suites")
                                cbom = _qpss.enrich_cbom_with_testssl(cbom, ts_data)
                                dj_result = {
                                    "testssl_ciphers": ts_data.get("ciphers", []),
                                    "testssl_protocols": ts_data.get("protocols", []),
                                    "pfs_curves": ts_data.get("pfs_curves", []),
                                    "pfs_dhe_groups": ts_data.get("pfs_dhe_groups", []),
                                    "http_headers": ts_data.get("http_headers", {}),
                                    "cert_trust": ts_data.get("cert_trust", {}),
                                    "client_simulations": ts_data.get("client_simulations", {}),
                                    "session_resumption": ts_data.get("session_resumption", {}),
                                    "alpn_protocols": ts_data.get("alpn_protocols"),
                                    "vulnerabilities": ts_data.get("vulnerabilities", []),
                                    "testssl_raw_findings": ts_data.get("raw_findings", []),
                                    "testssl_grouped_findings": ts_data.get("grouped_findings", {}),
                                    "cert_key_size": ts_data.get("cert_key_size"),
                                    "cert_sig_algorithm": ts_data.get("cert_sig_algorithm"),
                                    "intermediate_chains": ts_data.get("intermediate_chains", []),
                                    "cert_not_before": ts_data.get("cert_not_before"),
                                    "cert_not_after": ts_data.get("cert_not_after"),
                                    "cert_fingerprint_sha256": ts_data.get("cert_fingerprint_sha256"),
                                    "cert_serial": ts_data.get("cert_serial"),
                                }
                                certs = cbom.get("certificates", [])
                                if certs:
                                    c = certs[0]
                                    dj_result["cert_chain"] = {
                                        "subject": c.get("subject_name", ""),
                                        "issuer": c.get("issuer_name", ""),
                                        "sig_algorithm": c.get("signature_algorithm_reference", ""),
                                        "serial": c.get("serial_number", ""),
                                        "fingerprint": c.get("fingerprint_sha256", ""),
                                        "not_before": c.get("not_valid_before", ""),
                                        "not_after": c.get("not_valid_after", ""),
                                    }
                                db_job_gen = get_db()
                                db_job = next(db_job_gen)
                                ep_str = f"{scan_host}:{pi['port']}"
                                db_job.query(DeepAnalysisJob).filter(DeepAnalysisJob.endpoint == ep_str).delete()
                                new_job = DeepAnalysisJob(scan_id=scan_id, endpoint=ep_str, job_type="deep", status="complete", result_json=_json.dumps(dj_result), created_at=datetime.utcnow(), started_at=datetime.utcnow(), completed_at=datetime.utcnow())
                                db_job.add(new_job)
                                db_job.commit()
                                db_job.close()
                        except Exception as e:
                            await _broadcast_scan_event(scan_id, "log", f"  [testssl] Error: {e}")

                    flat = cbom_extract(cbom)
                    db4_gen = get_db()
                    db4 = next(db4_gen)
                    save_cbom_to_db(db4, scan_host, pi["port"], service, cbom)
                    db4.close()

                    result = {
                        "host": scan_host, "port": pi["port"], "service": service, "status": "scanned",
                        "quantum_safe": flat["is_pqc_ready"], "label": flat["label"], "protocol": flat["protocol"],
                        "key_exchange_group": flat["negotiated_group"], "pqc_readiness_score": flat["pqc_readiness_score"],
                        "cipher_suite": flat["cipher_suite"], "tls_version": flat["tls_version"],
                        "sig_algorithm": flat["signature_algorithm"], "sig_category": flat["sig_category"],
                    }
                    all_results.append(result)
                    scanned += 1
                    await _broadcast_scan_event(scan_id, "result", result)
                    await _broadcast_scan_event(scan_id, "log", f"  Port {pi['port']}: {flat['label']} | KEX: {flat['negotiated_group']}")
                else:
                    result = {"host": target, "port": pi["port"], "service": service, "status": "skipped", "quantum_safe": None, "label": "No crypto data"}
                    all_results.append(result)
                    await _broadcast_scan_event(scan_id, "result", result)
                    await _broadcast_scan_event(scan_id, "log", f"  Port {pi['port']}: skipped (no TLS/SSH)")
            except Exception as e:
                await _broadcast_scan_event(scan_id, "log", f"  Port {pi['port']}: error - {e}")
                all_results.append({"port": pi["port"], "service": service, "status": "error", "message": str(e)})

        safe_count = len([r for r in all_results if r.get("quantum_safe")])
        vuln_count = len([r for r in all_results if r.get("status") == "scanned" and not r.get("quantum_safe")])

        await _broadcast_scan_event(scan_id, "progress", {"percent": 100, "text": "Scan complete"})
        await _broadcast_scan_event(scan_id, "log", f"Scan complete: {scanned} scanned, {safe_count} safe, {vuln_count} vulnerable")
        await _broadcast_scan_event(scan_id, "summary", {"total": total, "scanned": scanned, "safe": safe_count, "vulnerable": vuln_count})

        report = _qpss_mod.get_report()
        if report and report.get("sections"):
            db_report_gen = get_db()
            db_report = next(db_report_gen)
            update_scan_run(db_report, scan_id, results_json=_json.dumps(report))
            db_report.close()
            await _broadcast_scan_event(scan_id, "report_ready", {"scan_id": scan_id, "sections": len(report["sections"])})

        await _broadcast_scan_event(scan_id, "done", None)

        notification_url = f"/?attach={quote(scan_id)}&target={quote(target, safe='')}"
        if len(all_results) == 1 and all_results[0].get("status") == "scanned":
            notification_url = f"/scan/{scan_host}:{all_results[0]['port']}"
        await broadcast_notification(
            {
                "type": "scan_complete",
                "scan_id": scan_id,
                "target": target,
                "url": notification_url,
            }
        )

    except Exception as e:
        scan_status = "error"
        await _broadcast_scan_event(scan_id, "error", f"Fatal scan error: {e}")
    finally:
        _finish(db_gen, scan_id, scan_status)


@app.post("/api/scan/start")
async def scan_start(
    background_tasks: BackgroundTasks,
    target: str = Form(...),
    ports: str = Form(None),
    nmap: bool = Form(False),
    detailed: bool = Form(False),
):
    scan_id = str(uuid.uuid4())[:8]
    scan_cancel_events[scan_id] = False
    background_tasks.add_task(run_standard_scan, scan_id, target, ports, nmap, detailed)
    return {"scan_id": scan_id}


@app.get("/api/scan/stream/{scan_id}")
async def scan_stream_id(scan_id: str):
    """Wait for events on a specific scan_id."""
    async def generate():
        # 1. Dump historical logs so the UI catches up instantly
        history = scan_history_cache.get(scan_id, [])
        for ev in history:
            yield _send(ev["type"], ev["data"])
            
        # 2. Register a new queue for live events
        q = asyncio.Queue()
        if scan_id not in scan_queues:
            scan_queues[scan_id] = []
        scan_queues[scan_id].append(q)
        
        try:
            while True:
                # Wait for new events
                event = await q.get()
                yield _send(event["type"], event["data"])
                
                # Check for terminal events
                if event["type"] in ("done", "error"):
                    break
        except asyncio.CancelledError:
            pass
        finally:
            if scan_id in scan_queues and q in scan_queues[scan_id]:
                scan_queues[scan_id].remove(q)
                if not scan_queues[scan_id]:
                    del scan_queues[scan_id]
                    # Retain history in memory so later ui attachments work
                    # if scan_id in scan_history_cache:
                    #     del scan_history_cache[scan_id]

    return StreamingResponse(generate(), media_type="text/event-stream")


def _finish(db_gen, scan_id, status, error_msg=None):
    """Update scan status only if current status is 'running' (idempotent).
    Creates its own DB session to avoid generator exhaustion issues."""
    try:
        db = next(db_gen)
    except StopIteration:
        db = next(get_db())
    current = get_scan_run(db, scan_id)
    if current and current.status != "running":
        return
    kwargs = {"status": status, "completed_at": datetime.utcnow()}
    if error_msg:
        kwargs["error_message"] = error_msg
    update_scan_run(db, scan_id, **kwargs)
    db.close()


@app.post("/api/scan/stop")
async def stop_scan(scan_id: str = Form(...)):
    scan_cancel_events[scan_id] = True
    return {"status": "stopping", "scan_id": scan_id}


@app.get("/api/scan/status")
async def scan_status(scan_id: str = Query(...)):
    db_gen = get_db()
    db = next(db_gen)
    try:
        run = get_scan_run(db, scan_id)
        if not run:
            return JSONResponse(content={"error": "Scan not found"}, status_code=404)
        return {
            "scan_uuid": run.scan_uuid,
            "target": run.target,
            "status": run.status,
            "progress_pct": run.progress_pct,
            "progress_text": run.progress_text,
            "total_ports": run.total_ports,
            "scanned_ports": run.scanned_ports,
            "started_at": run.started_at.isoformat() if run.started_at else None,
            "completed_at": run.completed_at.isoformat() if run.completed_at else None,
        }
    finally:
        db.close()


# ─── API Routes ─────────────────────────────────────────────────────────────


@app.get("/api/scan")
async def api_scan(endpoint: str):
    """Get cached scan from DB or run a quick scan."""
    explicit_port = _has_explicit_port(endpoint)
    db_gen = get_db()
    db = next(db_gen)
    try:
        cached = get_latest_scan(db, endpoint) if not explicit_port else None
        if cached:
            return cached
    finally:
        db.close()
    # Run scan
    host, port, service = _extract_host_port(endpoint)
    use_nmap_probe = service in ("", "unknown")

    loop = asyncio.get_running_loop()
    port_info = await loop.run_in_executor(
        None, resolve_port_info, host, port, service, use_nmap_probe
    )
    cbom = await loop.run_in_executor(None, run_port_pipeline, host, port_info)
    if cbom:
        flat = cbom_extract(cbom)
        resolved_service = port_info.get("raw_service", service or "unknown")
        db_gen2 = get_db()
        db2 = next(db_gen2)
        try:
            save_cbom_to_db(db2, host, port, resolved_service, cbom)
        finally:
            db2.close()
        return {
            "status": "success",
            "is_pqc_ready": flat["is_pqc_ready"],
            "label": flat["label"],
            "cbom": flat,
            "reasons": [],
            "recommendations": []
            if flat["is_pqc_ready"]
            else [
                "Configure server to prioritize Hybrid PQC groups.",
                f"Plan migration from {flat['signature_algorithm']} to ML-DSA.",
            ],
        }
    return JSONResponse(
        content={"error": "No crypto data extractable"}, status_code=404
    )


@app.get("/api/report/{scan_id}")
async def api_report_download(scan_id: str):
    """Download the detailed scan report as a formatted text file."""
    import qpss as _qpss_mod

    report = None
    # Try DB first
    db_gen = get_db()
    db = next(db_gen)
    try:
        run = get_scan_run(db, scan_id)
        if run and run.results_json:
            report = _json.loads(run.results_json)
    finally:
        db.close()

    if not report:
        # Fallback to in-memory (latest scan only)
        report = _qpss_mod.get_report()
        if not report or not report.get("sections"):
            return JSONResponse(
                content={"error": "No report available"}, status_code=404
            )

    text = _qpss_mod.format_report_text(report)
    safe_name = report.get("target", "scan").replace(":", "_").replace("/", "_")
    return Response(
        content=text,
        media_type="text/plain",
        headers={
            "Content-Disposition": f"attachment; filename=QPSS_Report_{safe_name}_{scan_id}.txt"
        },
    )


@app.get("/api/cbom/{endpoint:path}")
async def api_cbom_srs(endpoint: str, download: bool = False):
    """Get SRS CERT-In format CBOM. Add ?download=true for file attachment."""
    db_gen = get_db()
    db = next(db_gen)
    try:
        cbom = get_cbom_for_asset(db, endpoint)
        if not cbom:
            return JSONResponse(content={"error": "No scan found"}, status_code=404)
        if download:
            safe_name = endpoint.replace(":", "_").replace("/", "_")
            return Response(
                content=_json.dumps(cbom, indent=2),
                media_type="application/json",
                headers={
                    "Content-Disposition": f"attachment; filename=QPSS_CBOM_{safe_name}.json"
                },
            )
        return JSONResponse(content=cbom)
    finally:
        db.close()


@app.get("/api/cyclonedx/{endpoint:path}")
async def api_cyclonedx(endpoint: str, download: bool = False):
    db_gen = get_db()
    db = next(db_gen)
    try:
        cdx = get_cyclonedx_for_asset(db, endpoint)
        if not cdx:
            return JSONResponse(content={"error": "No scan found"}, status_code=404)
        if download:
            safe_name = endpoint.replace(":", "_").replace("/", "_")
            return Response(
                content=_json.dumps(cdx, indent=2),
                media_type="application/json",
                headers={
                    "Content-Disposition": f"attachment; filename=QPSS_CBOM_{safe_name}.cdx.json"
                },
            )
        return JSONResponse(content=cdx)
    finally:
        db.close()


@app.get("/api/history")
async def api_history():
    db_gen = get_db()
    db = next(db_gen)
    try:
        return get_all_assets_with_scans(db)
    finally:
        db.close()


@app.get("/api/jobs")
async def api_jobs(request: Request):
    """List all active and recent jobs."""
    user = _user(request)
    if not user:
        return JSONResponse({"error": "Not authenticated"}, status_code=401)
    
    db_gen = get_db()
    db = next(db_gen)
    try:
        scans = get_all_scan_runs(db)
        # We already sort by started_at desc in get_all_scan_runs
        
        deep_jobs = db.query(DeepAnalysisJob).order_by(DeepAnalysisJob.created_at.desc()).limit(20).all()
        # Research missions
        missions = db.query(ResearchRun).order_by(ResearchRun.started_at.desc()).all()
        subnet_runs = db.query(SubnetRun).order_by(SubnetRun.started_at.desc()).all()
        
        return {
            "active_scans": [
                {
                    "id": s.scan_uuid,
                    "target": s.target,
                    "status": s.status,
                    "progress": s.progress_pct,
                    "text": s.progress_text,
                    "started_at": s.started_at.isoformat() if s.started_at else None
                } for s in scans if s.status == "running"
            ],
            "recent_scans": [
                {
                    "id": s.scan_uuid,
                    "target": s.target,
                    "status": s.status,
                    "completed_at": s.completed_at.isoformat() if s.completed_at else None
                } for s in scans if s.status != "running"
            ][:10],
            "deep_jobs": [
                {
                    "id": j.id,
                    "endpoint": j.endpoint,
                    "job_type": getattr(j, "job_type", "deep"),
                    "status": j.status,
                    "created_at": j.created_at.isoformat() if j.created_at else None
                } for j in deep_jobs
            ],
            "research_missions": [
                {
                    "id": m.id,
                    "domain": m.domain,
                    "status": m.status,
                    "started_at": m.started_at.isoformat() if m.started_at else None,
                    "completed_at": m.completed_at.isoformat() if m.completed_at else None,
                    "total_nodes": m.total_nodes,
                    "safe_count": m.safe_count,
                    "vulnerable_count": m.vulnerable_count,
                    "max_depth": m.max_depth,
                    "scope": m.scope,
                    "use_nmap": bool(m.use_nmap),
                } for m in missions
            ],
            "subnet_runs": [
                {
                    "id": r.id,
                    "network": r.network,
                    "status": r.status,
                    "port_mode": r.port_mode,
                    "custom_ports": r.custom_ports,
                    "started_at": r.started_at.isoformat() if r.started_at else None,
                    "completed_at": r.completed_at.isoformat() if r.completed_at else None,
                    "total_hosts": r.total_hosts,
                    "total_endpoints": r.total_endpoints,
                    "scanned_endpoints": r.scanned_endpoints,
                    "safe_count": r.safe_count,
                    "vulnerable_count": r.vulnerable_count,
                } for r in subnet_runs
            ]
        }
    finally:
        db.close()


@app.get("/api/history/{endpoint:path}")
async def api_history_endpoint(endpoint: str):
    db_gen = get_db()
    db = next(db_gen)
    try:
        return {"endpoint": endpoint, "scans": get_scan_history(db, endpoint)}
    finally:
        db.close()


# ─── Subnet Discovery ───────────────────────────────────────────────────────


@app.post("/api/subnet/start")
async def start_subnet_run(
    network: str = Form(...),
    port_mode: str = Form("common"),
    custom_ports: str = Form(None),
):
    network = (network or "").strip()
    try:
        ipaddress.ip_network(network, strict=False)
    except ValueError:
        return JSONResponse(content={"error": "Invalid subnet/CIDR"}, status_code=400)

    normalized_mode = port_mode if port_mode in ("common", "custom", "all") else "common"
    db_gen = get_db()
    db = next(db_gen)
    try:
        run = create_subnet_run(db, network, normalized_mode, custom_ports if normalized_mode == "custom" else None)
        run_id = run.id
        subnet_cancellation_flags[run_id] = False
        task = asyncio.create_task(run_subnet_discovery(run_id, network, normalized_mode, custom_ports))
        subnet_tasks[run_id] = task
        return {"status": "started", "run_id": run_id}
    finally:
        db.close()


@app.get("/api/subnet/stream/{run_id}")
async def subnet_stream(run_id: int):
    async def generate():
        q = asyncio.Queue()
        subnet_queues.setdefault(run_id, []).append(q)
        try:
            while True:
                msg = await q.get()
                yield f"data: {_json.dumps(msg)}\n\n"
                if msg["type"] in ("run_complete", "run_error"):
                    break
        except asyncio.CancelledError:
            pass
        finally:
            if run_id in subnet_queues and q in subnet_queues[run_id]:
                subnet_queues[run_id].remove(q)
                if not subnet_queues[run_id]:
                    del subnet_queues[run_id]

    return StreamingResponse(generate(), media_type="text/event-stream")


@app.post("/api/subnet/{run_id}/stop")
async def stop_subnet_run(run_id: int):
    db_gen = get_db()
    db = next(db_gen)
    try:
        run = update_subnet_run(db, run_id, status="stopping")
        if not run:
            return JSONResponse(content={"error": "Subnet run not found"}, status_code=404)
        subnet_cancellation_flags[run_id] = True
        return {"status": "stopping", "run_id": run_id}
    finally:
        db.close()


@app.get("/api/subnet/{run_id}/report")
async def api_subnet_report(run_id: int):
    db_gen = get_db()
    db = next(db_gen)
    try:
        report = build_subnet_report(db, run_id)
        if not report:
            return JSONResponse(content={"error": "Subnet run not found"}, status_code=404)
        return report
    finally:
        db.close()


@app.get("/api/subnet/history/{run_id}")
async def api_subnet_detail(run_id: int):
    db_gen = get_db()
    db = next(db_gen)
    try:
        run = get_subnet_run(db, run_id)
        if not run:
            return JSONResponse(content={"error": "Not found"}, status_code=404)
        return run
    finally:
        db.close()


# ─── Deep Research ──────────────────────────────────────────────────────────


@app.post("/api/research/start")
async def start_research(
    domain: str = Form(...),
    depth: int = Form(1),
    scope: str = Form("domain"),
    use_nmap: bool = Form(False),
):
    db_gen = get_db()
    db = next(db_gen)
    try:
        normalized_scope = scope if scope in ("domain", "subdomains", "external") else "domain"
        mission = ResearchRun(
            domain=domain.strip(),
            max_depth=depth,
            scope=normalized_scope,
            use_nmap=use_nmap,
            status="running",
        )
        db.add(mission)
        db.commit()
        db.refresh(mission)
        mission_id = mission.id

        seed_url = f"https://{mission.domain}" if not mission.domain.startswith("http") else mission.domain
        task = asyncio.create_task(crawl_and_scan(mission_id, seed_url, depth, normalized_scope))
        research_tasks[mission_id] = task
        cancellation_flags[mission_id] = False

        return {
            "status": "started",
            "mission_id": mission_id,
            "use_nmap": use_nmap,
        }
    finally:
        db.close()


@app.get("/api/research/stream/{mission_id}")
async def research_stream_v2(mission_id: int):
    async def generate():
        q = asyncio.Queue()
        if mission_id not in research_queues:
            research_queues[mission_id] = []
        research_queues[mission_id].append(q)
        
        try:
            while True:
                msg = await q.get()
                yield f"data: {_json.dumps(msg)}\n\n"
        except asyncio.CancelledError:
            if mission_id in research_queues and q in research_queues[mission_id]:
                research_queues[mission_id].remove(q)
                if not research_queues[mission_id]:
                    del research_queues[mission_id]
    
    return StreamingResponse(generate(), media_type="text/event-stream")


@app.get("/api/research/{mission_id}/graph")
async def get_research_graph(mission_id: int):
    db_gen = get_db()
    db = next(db_gen)
    try:
        mission = get_research_run(db, mission_id)
        if not mission:
            return JSONResponse(content={"error": "Mission not found"}, status_code=404)
            
        nodes_objs = db.query(ResearchNode).filter(ResearchNode.mission_id == mission_id).all()
        nodes = []
        links = []
        for n in nodes_objs:
            nodes.append({
                "id": n.id,
                "url": n.url,
                "asset_endpoint": n.asset_endpoint,
                "parent_id": n.parent_id,
                "depth": n.depth,
                "kind": n.kind or "subdomain",
                "discovery_source": n.discovery_source or "seed",
                "status": n.status,
                "is_pqc_ready": n.is_pqc_ready,
                "summary": n.result_summary
            })
            if n.parent_id:
                links.append({"source": n.parent_id, "target": n.id})
        
        return {
            "mission": mission,
            "nodes": nodes,
            "links": links
        }
    finally:
        db.close()


@app.post("/api/research/{mission_id}/stop")
async def stop_research(mission_id: int):
    from backend.db import SessionLocal, set_research_status
    db = SessionLocal()
    try:
        mission = set_research_status(db, mission_id, "stopping")
        if not mission:
            return JSONResponse(content={"error": "Mission not found"}, status_code=404)
        
        # Signal cancellation
        cancellation_flags[mission_id] = True

        return {"status": "stopping", "mission_id": mission_id}
    finally:
        db.close()


@app.get("/api/research/history")
async def api_research_history():
    db_gen = get_db()
    db = next(db_gen)
    try:
        return get_all_research_runs(db)
    finally:
        db.close()


@app.get("/api/research/history/{run_id}")
async def api_research_detail(run_id: int):
    db_gen = get_db()
    db = next(db_gen)
    try:
        run = get_research_run(db, run_id)
        if not run:
            return JSONResponse(content={"error": "Not found"}, status_code=404)
        return run
    finally:
        db.close()


@app.get("/api/research/{run_id}/report")
async def api_research_report(run_id: int):
    db_gen = get_db()
    db = next(db_gen)
    try:
        report = build_research_report(db, run_id)
        if not report:
            return JSONResponse(content={"error": "Not found"}, status_code=404)
        return report
    finally:
        db.close()


@app.get("/api/research/export")
async def export_report(run_id: int = Query(None), domain: str = Query(None)):
    db_gen = get_db()
    db = next(db_gen)
    try:
        if run_id:
            mission = db.query(ResearchRun).get(run_id)
            nodes = db.query(ResearchNode).filter(ResearchNode.mission_id == run_id).all()
            target_domain = mission.domain if mission else "Unknown"
        else:
            mission = db.query(ResearchRun).filter(ResearchRun.domain == domain).order_by(ResearchRun.started_at.desc()).first()
            if not mission: return Response(content="Not found", status_code=404)
            nodes = db.query(ResearchNode).filter(ResearchNode.mission_id == mission.id).all()
            target_domain = domain

        results = []
        for n in nodes:
            results.append({
                "endpoint": n.url,
                "is_pqc_ready": n.is_pqc_ready,
                "label": "Quantum-Safe" if n.is_pqc_ready else "Vulnerable",
                "cbom": {
                    "endpoint": n.url,
                    "protocol": "HTTPS",
                    "tls_version": n.result_summary or "N/A"
                }
            })

        safe = len([r for r in results if r.get("is_pqc_ready")])
        ctx = {
            "domain": target_domain,
            "date": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "total_scans": len(results),
            "safe_count": safe,
            "vulnerable_count": len(results) - safe,
            "results": results,
        }
        html = templates.get_template("pdf_report.html").render(ctx)
        buf = io.BytesIO()
        pisa.CreatePDF(io.BytesIO(html.encode("utf-8")), dest=buf)
        buf.seek(0)
        return Response(
            content=buf.getvalue(),
            media_type="application/pdf",
            headers={"Content-Disposition": f"attachment; filename=mission_briefing_{target_domain}.pdf"},
        )
    finally:
        db.close()


@app.get("/api/research/export/txt")
async def export_report_txt(run_id: int = Query(None), domain: str = Query(None)):
    db_gen = get_db()
    db = next(db_gen)
    try:
        if run_id:
            mission = db.query(ResearchRun).get(run_id)
            nodes = db.query(ResearchNode).filter(ResearchNode.mission_id == run_id).all()
            target_domain = mission.domain if mission else "Unknown"
        else:
            mission = db.query(ResearchRun).filter(ResearchRun.domain == domain).order_by(ResearchRun.started_at.desc()).first()
            if not mission: return Response(content="Not found", status_code=404)
            nodes = db.query(ResearchNode).filter(ResearchNode.mission_id == mission.id).all()
            target_domain = domain

        lines = [f"QPSS MISSION DEBUG LOG: {target_domain}", "="*50, f"Date: {datetime.now()}", ""]
        for n in nodes:
            status = "Quantum-Safe" if n.is_pqc_ready else "Vulnerable"
            lines.append(f"[{status}] {n.url}")
            if n.result_summary: lines.append(f"  Summary: {n.result_summary}")
            lines.append("")
            
        return Response(
            content="\n".join(lines),
            media_type="text/plain",
            headers={"Content-Disposition": f"attachment; filename=mission_debug_{target_domain}.txt"},
        )
    finally:
        db.close()


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("backend.main:app", host="0.0.0.0", port=8000, reload=True)
