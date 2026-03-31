from sqlalchemy import (
    create_engine,
    Column,
    Integer,
    String,
    Boolean,
    DateTime,
    ForeignKey,
    Text,
    Float,
    inspect,
)
from sqlalchemy.orm import declarative_base, sessionmaker, relationship
import datetime
import json
import re

Base = declarative_base()


class Asset(Base):
    __tablename__ = "assets"
    id = Column(Integer, primary_key=True)
    endpoint = Column(String, unique=True, index=True)
    service = Column(String, default="unknown")
    is_pqc_ready = Column(Boolean, default=False)
    pqc_readiness_score = Column(Float, default=0.0)
    risk_label = Column(String, default="Unknown")
    protocol = Column(String, default="Unknown")
    last_scanned = Column(DateTime, default=datetime.datetime.utcnow)
    scans = relationship("ScanResult", back_populates="asset")
    dependencies = relationship("CBOMDependency", back_populates="asset")


class ScanResult(Base):
    __tablename__ = "scan_results"
    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("assets.id"))
    scanned_at = Column(DateTime, default=datetime.datetime.utcnow)
    is_pqc_ready = Column(Boolean)
    label = Column(String)
    tls_version = Column(String)
    cipher_suite = Column(String)
    negotiated_group = Column(String)
    signature_algorithm = Column(String)
    pqc_readiness_score = Column(Float, default=0.0)
    cipher_category = Column(String, default="Unknown")
    sig_category = Column(String, default="Unknown")
    kex_category = Column(String, default="Unknown")
    sig_break_year = Column(Integer, nullable=True)

    cert_subject = Column(String, nullable=True)
    cert_issuer = Column(String, nullable=True)
    cert_serial = Column(String, nullable=True)
    cert_fingerprint = Column(String, nullable=True)
    cert_not_before = Column(String, nullable=True)
    cert_not_after = Column(String, nullable=True)
    cert_pubkey_alg = Column(String, nullable=True)

    asset = relationship("Asset", back_populates="scans")


class CBOMDependency(Base):
    __tablename__ = "cbom_dependencies"
    id = Column(Integer, primary_key=True)
    asset_id = Column(Integer, ForeignKey("assets.id"))
    component_type = Column(String)
    component_name = Column(String)
    pqc_category = Column(String, default="Unknown")
    is_quantum_safe = Column(Boolean)
    break_year = Column(Integer, nullable=True)

    asset = relationship("Asset", back_populates="dependencies")


class ResearchRun(Base):
    """Stores a deep research session (Mission)."""

    __tablename__ = "research_runs"
    id = Column(Integer, primary_key=True)
    domain = Column(String, index=True)
    started_at = Column(DateTime, default=datetime.datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    status = Column(String, default="running")  # running, stopping, complete, error, stopped
    max_depth = Column(Integer, default=1)
    scope = Column(String, default="domain")  # domain, subdomains, external
    use_nmap = Column(Boolean, default=False)
    
    total_nodes = Column(Integer, default=0)
    safe_count = Column(Integer, default=0)
    vulnerable_count = Column(Integer, default=0)
    
    results_json = Column(Text, default="[]") # Aggregated summary data
    
    nodes = relationship("ResearchNode", back_populates="mission", cascade="all, delete-orphan")


class ResearchNode(Base):
    """Stores a discovered endpoint within a Research Mission tree."""

    __tablename__ = "research_nodes"
    id = Column(Integer, primary_key=True)
    mission_id = Column(Integer, ForeignKey("research_runs.id"))
    url = Column(String, index=True)
    kind = Column(String, default="subdomain") # root, subdomain, dependency, page
    discovery_source = Column(String, default="seed")
    asset_endpoint = Column(String, nullable=True)
    parent_id = Column(Integer, ForeignKey("research_nodes.id"), nullable=True)
    depth = Column(Integer, default=0)
    status = Column(String, default="discovered") # discovered, scanning, complete, error, skipped
    
    # Link to a specific scan run if one was triggered for this node
    scan_run_uuid = Column(String, nullable=True)
    
    is_pqc_ready = Column(Boolean, nullable=True)
    result_summary = Column(String, nullable=True) # Short summary (e.g. "TLS 1.3 / AES_256_GCM")

    mission = relationship("ResearchRun", back_populates="nodes")


class ScanRun(Base):
    """Stores a scan session with per-port progress for SSE streaming."""

    __tablename__ = "scan_runs"
    id = Column(Integer, primary_key=True)
    scan_uuid = Column(String, unique=True, index=True)
    target = Column(String, index=True)
    ports = Column(String, nullable=True)
    started_at = Column(DateTime, default=datetime.datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    status = Column(String, default="running")  # running, complete, aborted, error
    progress_pct = Column(Integer, default=0)
    progress_text = Column(String, default="")
    total_ports = Column(Integer, default=0)
    scanned_ports = Column(Integer, default=0)
    results_json = Column(Text, default="[]")
    error_message = Column(String, nullable=True)


class SubnetRun(Base):
    """Stores a subnet discovery + scan session."""

    __tablename__ = "subnet_runs"
    id = Column(Integer, primary_key=True)
    network = Column(String, index=True)
    status = Column(String, default="running")  # running, stopping, complete, error, stopped
    port_mode = Column(String, default="common")
    custom_ports = Column(String, nullable=True)
    started_at = Column(DateTime, default=datetime.datetime.utcnow)
    completed_at = Column(DateTime, nullable=True)
    total_hosts = Column(Integer, default=0)
    total_endpoints = Column(Integer, default=0)
    scanned_endpoints = Column(Integer, default=0)
    safe_count = Column(Integer, default=0)
    vulnerable_count = Column(Integer, default=0)
    results_json = Column(Text, default="[]")
    error_message = Column(String, nullable=True)

    endpoints = relationship("SubnetEndpoint", back_populates="run", cascade="all, delete-orphan")


class SubnetEndpoint(Base):
    """Stores a discovered endpoint within a subnet run."""

    __tablename__ = "subnet_endpoints"
    id = Column(Integer, primary_key=True)
    run_id = Column(Integer, ForeignKey("subnet_runs.id"))
    host = Column(String, index=True)
    port = Column(Integer)
    service = Column(String, default="unknown")
    product = Column(String, default="")
    endpoint = Column(String, index=True)
    status = Column(String, default="discovered")  # discovered, scanning, complete, skipped, error
    scan_run_uuid = Column(String, nullable=True)
    is_pqc_ready = Column(Boolean, nullable=True)
    result_summary = Column(String, nullable=True)
    protocol = Column(String, nullable=True)
    risk_label = Column(String, nullable=True)

    run = relationship("SubnetRun", back_populates="endpoints")


class User(Base):
    """User model for RBAC authentication."""

    __tablename__ = "users"
    id = Column(Integer, primary_key=True)
    username = Column(String, unique=True, index=True)
    email = Column(String, unique=True)
    password_hash = Column(String)
    role = Column(String, default="viewer")  # admin, operator, viewer
    created_at = Column(DateTime, default=datetime.datetime.utcnow)


class DeepAnalysisJob(Base):
    """Background deep analysis job queue."""

    __tablename__ = "deep_analysis_jobs"
    id = Column(Integer, primary_key=True)
    scan_id = Column(String, index=True)
    endpoint = Column(String, index=True)
    job_type = Column(String, default="deep")  # deep, client_simulation
    status = Column(String, default="pending")  # pending/running/complete/failed
    result_json = Column(Text, nullable=True)
    error_message = Column(String, nullable=True)
    created_at = Column(DateTime, default=datetime.datetime.utcnow)
    started_at = Column(DateTime, nullable=True)
    completed_at = Column(DateTime, nullable=True)


# Create engine and tables
engine = create_engine("sqlite:///qpss.db", connect_args={"check_same_thread": False})
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


def init_db():
    Base.metadata.create_all(bind=engine)
    _migrate_assets()
    _migrate_research_runs()


def _migrate_assets():
    inspector = inspect(engine)
    if "assets" not in inspector.get_table_names():
        return
    columns = {col["name"] for col in inspector.get_columns("assets")}
    alter_statements = []
    if "service" not in columns:
        alter_statements.append(
            "ALTER TABLE assets ADD COLUMN service VARCHAR DEFAULT 'unknown'"
        )
    if not alter_statements:
        return
    with engine.begin() as conn:
        for stmt in alter_statements:
            conn.exec_driver_sql(stmt)


def _migrate_research_runs():
    """Apply lightweight SQLite migrations for research mission fields."""
    inspector = inspect(engine)
    if "research_runs" not in inspector.get_table_names():
        return

    columns = {col["name"] for col in inspector.get_columns("research_runs")}
    alter_statements = []
    if "use_nmap" not in columns:
        alter_statements.append(
            "ALTER TABLE research_runs ADD COLUMN use_nmap BOOLEAN DEFAULT 0"
        )

    if not alter_statements:
        _migrate_research_nodes()
        return

    with engine.begin() as conn:
        for stmt in alter_statements:
            conn.exec_driver_sql(stmt)
    _migrate_research_nodes()


def _migrate_research_nodes():
    inspector = inspect(engine)
    if "research_nodes" not in inspector.get_table_names():
        return

    columns = {col["name"] for col in inspector.get_columns("research_nodes")}
    alter_statements = []
    if "asset_endpoint" not in columns:
        alter_statements.append(
            "ALTER TABLE research_nodes ADD COLUMN asset_endpoint VARCHAR"
        )
    if "discovery_source" not in columns:
        alter_statements.append(
            "ALTER TABLE research_nodes ADD COLUMN discovery_source VARCHAR DEFAULT 'seed'"
        )
    if not alter_statements:
        _migrate_deep_analysis_jobs()
        return
    with engine.begin() as conn:
        for stmt in alter_statements:
            conn.exec_driver_sql(stmt)
    _migrate_deep_analysis_jobs()


def _migrate_deep_analysis_jobs():
    inspector = inspect(engine)
    if "deep_analysis_jobs" not in inspector.get_table_names():
        return

    columns = {col["name"] for col in inspector.get_columns("deep_analysis_jobs")}
    alter_statements = []
    if "job_type" not in columns:
        alter_statements.append(
            "ALTER TABLE deep_analysis_jobs ADD COLUMN job_type VARCHAR DEFAULT 'deep'"
        )
    if not alter_statements:
        return
    with engine.begin() as conn:
        for stmt in alter_statements:
            conn.exec_driver_sql(stmt)


def get_db():
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


# ─── CBOM helpers for qpss.py shape ─────────────────────────────────────────


def _clean_kex(kex_raw):
    """Clean KEX string: 'X25519, 253 bits' → 'X25519', 'ECDH, prime256v1, 256 bits' → 'ECDH-P256'."""
    if not kex_raw:
        return "Unknown"
    kex = kex_raw.split(",")[0].strip()  # Take first part
    if kex_raw and "prime" in kex_raw.lower():
        # ECDH curves: "ECDH, prime256v1, 256 bits" → "ECDH-P256"
        for curve in [
            "prime256v1",
            "secp256r1",
            "prime384v1",
            "secp384r1",
            "prime512v1",
        ]:
            if curve in kex_raw:
                size = "256" if "256" in curve else ("384" if "384" in curve else "512")
                return f"ECDH-P{size}"
    return kex


def _find_pqc_kex(algos):
    """Find the PQC key exchange algorithm from the algorithms list."""
    pqc_kw = [
        "kyber",
        "mlkem",
        "ml-kem",
        "sntrup",
        "x25519mlkem",
        "p256mlkem",
        "dilithium",
        "mldsa",
        "ml-dsa",
        "sphincs",
        "falcon",
    ]
    for a in algos:
        if a.get("primitive") == "key_exchange":
            name = a.get("name", "").lower()
            if any(kw in name for kw in pqc_kw):
                return a.get("name", "Unknown"), a.get("pqc_category", "Safe")
    # No PQC found - return first KEX
    for a in algos:
        if a.get("primitive") == "key_exchange":
            return a.get("name", "Unknown"), a.get("pqc_category", "Unknown")
    return "Unknown", "Unknown"


def cbom_extract(cbom: dict):
    """Extract flat fields from qpss.py nested CBOM shape for DB storage."""
    meta = cbom.get("cbom_metadata", {})
    proto = cbom.get("protocols", [{}])[0]
    certs = cbom.get("certificates", [])
    cert = certs[0] if certs else {}
    algos = cbom.get("algorithms", [])

    # Cipher suite
    cipher_suite = (
        proto.get("cipher_suites", ["Unknown"])[0]
        if proto.get("cipher_suites")
        else "Unknown"
    )
    if cipher_suite == "Unknown" and algos:
        for a in algos:
            if a.get("primitive") == "encryption":
                cipher_suite = a.get("name", "Unknown")
                break

    # KEX group - clean up openssl format and prefer PQC algo
    kex_raw = proto.get("key_exchange_group", "Unknown")
    negotiated_group = _clean_kex(kex_raw)

    # For SSH, check if PQC algo is in the list (zgrab2 may have found sntrup761x25519)
    kex_name, kex_cat = _find_pqc_kex(algos)
    if kex_name != "Unknown" and kex_name != negotiated_group:
        # Override with PQC algo name from the list
        negotiated_group = kex_name

    # Sig algorithm - clean up
    sig_algo = cert.get("signature_algorithm_reference", "Unknown")
    if sig_algo and " (" in sig_algo:
        sig_algo = sig_algo.split(" (")[0]  # Remove OID part

    # Sig category from cert or from algos
    sig_category = cert.get("sig_classification", "Unknown")
    if sig_category == "Unknown":
        for a in algos:
            if a.get("primitive") == "signature":
                sig_category = a.get("pqc_category", "Unknown")
                break

    # KEX category — read from keys section (generate_cbom puts it there)
    keys = cbom.get("keys", [])
    key_entry = keys[0] if keys else {}
    kex_cat = key_entry.get("kex_classification", "Unknown")
    # Fallback: search algorithms list
    if kex_cat == "Unknown":
        for a in algos:
            if (
                a.get("primitive") == "key_exchange"
                and a.get("name", "") == negotiated_group
            ):
                kex_cat = a.get("pqc_category", "Unknown")
                break

    # Cipher category
    cipher_cat = "Unknown"
    for a in algos:
        if a.get("primitive") == "encryption":
            cipher_cat = a.get("pqc_category", "Unknown")
            break

    return {
        "endpoint": meta.get("target", "Unknown"),
        "protocol": meta.get("protocol", "Unknown"),
        "is_pqc_ready": meta.get("quantum_safe", False),
        "label": meta.get("risk_label", "Unknown"),
        "pqc_readiness_score": meta.get("pqc_readiness_score", 0),
        "tls_version": proto.get("version", "Unknown"),
        "cipher_suite": cipher_suite,
        "negotiated_group": negotiated_group,
        "signature_algorithm": sig_algo,
        "cipher_category": cipher_cat,
        "sig_category": sig_category,
        "kex_category": kex_cat,
        "sig_break_year": cert.get("sig_break_year"),
        "break_year_summary": meta.get("break_year_summary", {}),
    }


def save_cbom_to_db(db, target: str, port: int, service: str, cbom: dict):
    """Save a single-port CBOM from qpss.py generate_cbom() to DB."""
    flat = cbom_extract(cbom)
    endpoint = f"{target}:{port}"
    normalized_service = (
        (service or "unknown")
        .replace("ssl|", "")
        .replace("ssl/", "")
        .strip()
        .rstrip("?")
        .lower()
        or "unknown"
    )

    asset = db.query(Asset).filter(Asset.endpoint == endpoint).first()
    if not asset:
        asset = Asset(
            endpoint=endpoint,
            service=normalized_service,
            is_pqc_ready=flat["is_pqc_ready"],
            pqc_readiness_score=flat["pqc_readiness_score"],
            risk_label=flat["label"],
            protocol=flat["protocol"],
        )
        db.add(asset)
    else:
        asset.service = normalized_service
        asset.is_pqc_ready = flat["is_pqc_ready"]
        asset.pqc_readiness_score = flat["pqc_readiness_score"]
        asset.risk_label = flat["label"]
        asset.protocol = flat["protocol"]
        asset.last_scanned = datetime.datetime.utcnow()
    db.commit()
    db.refresh(asset)

    certs = cbom.get("certificates", [])
    cert = certs[0] if certs else {}

    scan = ScanResult(
        asset_id=asset.id,
        is_pqc_ready=flat["is_pqc_ready"],
        label=flat["label"],
        tls_version=flat["tls_version"],
        cipher_suite=flat["cipher_suite"],
        negotiated_group=flat["negotiated_group"],
        signature_algorithm=flat["signature_algorithm"],
        pqc_readiness_score=flat["pqc_readiness_score"],
        cipher_category=flat["cipher_category"],
        sig_category=flat["sig_category"],
        kex_category=flat["kex_category"],
        sig_break_year=flat["sig_break_year"],
        cert_subject=cert.get("subject_name", "Unknown"),
        cert_issuer=cert.get("issuer_name", "Unknown"),
        cert_serial=cert.get("serial_number", ""),
        cert_fingerprint=cert.get("fingerprint_sha256", ""),
        cert_not_before=cert.get("not_valid_before", ""),
        cert_not_after=cert.get("not_valid_after", ""),
        cert_pubkey_alg=cert.get("subject_public_key_reference", "Unknown"),
    )
    db.add(scan)

    # Replace old deps
    db.query(CBOMDependency).filter(CBOMDependency.asset_id == asset.id).delete()
    for algo in cbom.get("algorithms", []):
        db.add(
            CBOMDependency(
                asset_id=asset.id,
                component_type=algo.get("primitive", "Unknown"),
                component_name=algo.get("name", "Unknown"),
                pqc_category=algo.get("pqc_category", "Unknown"),
                is_quantum_safe=not algo.get("quantum_vulnerable", True),
                break_year=algo.get("break_year"),
            )
        )
    db.commit()
    return asset


# ─── Query helpers ──────────────────────────────────────────────────────────


def _scan_to_dict(asset, scan):
    return {
        "status": "success",
        "is_pqc_ready": scan.is_pqc_ready,
        "label": scan.label,
        "recommendations": []
        if scan.is_pqc_ready
        else [
            "Configure server to prioritize Hybrid PQC groups (e.g., X25519MLKEM768).",
            "Ensure OpenSSL/BoringSSL/LibreSSL version supports NIST PQC standards.",
            f"Plan migration from {scan.signature_algorithm} to ML-DSA (Post-Quantum) certificates.",
        ],
        "cbom": {
            "endpoint": asset.endpoint,
            "protocol": asset.protocol,
            "tls_version": scan.tls_version,
            "cipher_suite": scan.cipher_suite,
            "negotiated_group": scan.negotiated_group,
            "signature_algorithm": scan.signature_algorithm,
            "pqc_readiness_score": scan.pqc_readiness_score,
            "cipher_category": scan.cipher_category,
            "sig_category": scan.sig_category,
            "kex_category": scan.kex_category,
            "sig_break_year": scan.sig_break_year,
            "scanned_at": scan.scanned_at.isoformat() + "Z"
            if scan.scanned_at
            else None,
        },
        "reasons": []
        if scan.is_pqc_ready
        else [
            f"Negotiated group ({scan.negotiated_group}) is classical.",
            f"Certificate signature ({scan.signature_algorithm}) is classical.",
        ],
    }


def get_latest_scan(db, endpoint: str):
    asset = db.query(Asset).filter(Asset.endpoint == endpoint).first()
    if not asset:
        return None
    scan = (
        db.query(ScanResult)
        .filter(ScanResult.asset_id == asset.id)
        .order_by(ScanResult.scanned_at.desc())
        .first()
    )
    if not scan:
        return None
    return _scan_to_dict(asset, scan)


def get_all_assets_with_scans(db):
    assets = db.query(Asset).order_by(Asset.last_scanned.desc()).all()
    results = []
    for asset in assets:
        latest = (
            db.query(ScanResult)
            .filter(ScanResult.asset_id == asset.id)
            .order_by(ScanResult.scanned_at.desc())
            .first()
        )
        deps = (
            db.query(CBOMDependency).filter(CBOMDependency.asset_id == asset.id).all()
        )
        scan_count = (
            db.query(ScanResult).filter(ScanResult.asset_id == asset.id).count()
        )
        results.append(
            {
            "asset": {
                "id": asset.id,
                "endpoint": asset.endpoint,
                "service": asset.service,
                "is_pqc_ready": asset.is_pqc_ready,
                "pqc_readiness_score": asset.pqc_readiness_score,
                "risk_label": asset.risk_label,
                "protocol": asset.protocol,
                    "last_scanned": asset.last_scanned.isoformat()
                    if asset.last_scanned
                    else None,
                },
                "latest_scan": _scan_to_dict(asset, latest) if latest else None,
                "dependencies": [
                    {
                        "type": d.component_type,
                        "name": d.component_name,
                        "pqc_category": d.pqc_category,
                        "safe": d.is_quantum_safe,
                        "break_year": d.break_year,
                    }
                    for d in deps
                ],
                "scan_count": scan_count,
            }
        )
    return results


def get_scan_history(db, endpoint: str):
    asset = db.query(Asset).filter(Asset.endpoint == endpoint).first()
    if not asset:
        return []
    scans = (
        db.query(ScanResult)
        .filter(ScanResult.asset_id == asset.id)
        .order_by(ScanResult.scanned_at.desc())
        .all()
    )
    return [_scan_to_dict(asset, s) for s in scans]


def get_all_research_runs(db):
    runs = db.query(ResearchRun).order_by(ResearchRun.started_at.desc()).all()
    return [
        {
            "id": r.id,
            "domain": r.domain,
            "started_at": r.started_at.isoformat() if r.started_at else None,
            "completed_at": r.completed_at.isoformat() if r.completed_at else None,
            "total_nodes": r.total_nodes,
            "safe_count": r.safe_count,
            "vulnerable_count": r.vulnerable_count,
            "status": r.status,
            "max_depth": r.max_depth,
            "scope": r.scope,
            "use_nmap": bool(r.use_nmap),
        }
        for r in runs
    ]


def get_all_subnet_runs(db):
    runs = db.query(SubnetRun).order_by(SubnetRun.started_at.desc()).all()
    return [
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
            "error_message": r.error_message,
        }
        for r in runs
    ]


def get_research_run(db, run_id: int):
    r = db.query(ResearchRun).filter(ResearchRun.id == run_id).first()
    if not r:
        return None
    import json

    results = json.loads(r.results_json) if r.results_json else []
    if not results:
        nodes = (
            db.query(ResearchNode)
            .filter(ResearchNode.mission_id == run_id)
            .order_by(ResearchNode.id.asc())
            .all()
        )
        results = [
            {
                "id": n.id,
                "url": n.url,
                "kind": n.kind,
                "discovery_source": n.discovery_source,
                "asset_endpoint": n.asset_endpoint,
                "parent_id": n.parent_id,
                "depth": n.depth,
                "status": n.status,
                "is_pqc_ready": n.is_pqc_ready,
                "summary": n.result_summary,
            }
            for n in nodes
        ]

    return {
        "id": r.id,
        "domain": r.domain,
        "started_at": r.started_at.isoformat() if r.started_at else None,
        "completed_at": r.completed_at.isoformat() if r.completed_at else None,
        "total_nodes": r.total_nodes,
        "safe_count": r.safe_count,
        "vulnerable_count": r.vulnerable_count,
        "status": r.status,
        "max_depth": r.max_depth,
        "scope": r.scope,
        "use_nmap": bool(r.use_nmap),
        "results": results,
    }


def get_subnet_run(db, run_id: int):
    run = db.query(SubnetRun).filter(SubnetRun.id == run_id).first()
    if not run:
        return None

    endpoints = (
        db.query(SubnetEndpoint)
        .filter(SubnetEndpoint.run_id == run_id)
        .order_by(SubnetEndpoint.host.asc(), SubnetEndpoint.port.asc())
        .all()
    )
    return {
        "id": run.id,
        "network": run.network,
        "status": run.status,
        "port_mode": run.port_mode,
        "custom_ports": run.custom_ports,
        "started_at": run.started_at.isoformat() if run.started_at else None,
        "completed_at": run.completed_at.isoformat() if run.completed_at else None,
        "total_hosts": run.total_hosts,
        "total_endpoints": run.total_endpoints,
        "scanned_endpoints": run.scanned_endpoints,
        "safe_count": run.safe_count,
        "vulnerable_count": run.vulnerable_count,
        "error_message": run.error_message,
        "results": [
            {
                "id": ep.id,
                "host": ep.host,
                "port": ep.port,
                "service": ep.service,
                "product": ep.product,
                "endpoint": ep.endpoint,
                "status": ep.status,
                "scan_run_uuid": ep.scan_run_uuid,
                "is_pqc_ready": ep.is_pqc_ready,
                "summary": ep.result_summary,
                "protocol": ep.protocol,
                "risk_label": ep.risk_label,
            }
            for ep in endpoints
        ],
    }


# ─── Research helpers ───────────────────────────────────────────────────────


def create_research_node(db, mission_id: int, url: str, kind: str = "subdomain", parent_id: int = None, depth: int = 0, discovery_source: str = "seed"):
    node = ResearchNode(
        mission_id=mission_id,
        url=url,
        kind=kind,
        discovery_source=discovery_source,
        asset_endpoint=None,
        parent_id=parent_id,
        depth=depth,
        status="discovered"
    )
    db.add(node)
    db.commit()
    db.refresh(node)
    
    # Increment total_nodes in mission
    mission = db.query(ResearchRun).filter(ResearchRun.id == mission_id).first()
    if mission:
        mission.total_nodes += 1
        db.commit()
        
    return node


def update_research_node(db, node_id: int, **kwargs):
    node = db.query(ResearchNode).filter(ResearchNode.id == node_id).first()
    if not node:
        return None
    
    old_ready = node.is_pqc_ready
    
    for k, v in kwargs.items():
        if hasattr(node, k):
            setattr(node, k, v)
    
    db.commit()
    
    # If is_pqc_ready changed, recompute mission counts
    if "is_pqc_ready" in kwargs and kwargs["is_pqc_ready"] != old_ready:
        recompute_research_counts(db, node.mission_id)
        
    return node


def set_research_status(db, mission_id: int, status: str):
    mission = db.query(ResearchRun).filter(ResearchRun.id == mission_id).first()
    if mission:
        mission.status = status
        if status in ("complete", "stopped", "error"):
            mission.completed_at = datetime.datetime.utcnow()
        db.commit()
    return mission


def recompute_research_counts(db, mission_id: int):
    mission = db.query(ResearchRun).filter(ResearchRun.id == mission_id).first()
    if not mission:
        return
    
    nodes = db.query(ResearchNode).filter(ResearchNode.mission_id == mission_id).all()
    mission.total_nodes = len(nodes)
    mission.safe_count = len([n for n in nodes if n.is_pqc_ready is True])
    mission.vulnerable_count = len([n for n in nodes if n.is_pqc_ready is False])
    db.commit()


def create_subnet_run(db, network: str, port_mode: str, custom_ports: str = None):
    run = SubnetRun(
        network=network,
        port_mode=port_mode,
        custom_ports=custom_ports,
        status="running",
    )
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def update_subnet_run(db, run_id: int, **kwargs):
    run = db.query(SubnetRun).filter(SubnetRun.id == run_id).first()
    if not run:
        return None
    for k, v in kwargs.items():
        if hasattr(run, k):
            setattr(run, k, v)
    if kwargs.get("status") in ("complete", "stopped", "error"):
        run.completed_at = datetime.datetime.utcnow()
    db.commit()
    return run


def create_subnet_endpoint(
    db,
    run_id: int,
    host: str,
    port: int,
    service: str = "unknown",
    product: str = "",
):
    endpoint = SubnetEndpoint(
        run_id=run_id,
        host=host,
        port=port,
        service=service or "unknown",
        product=product or "",
        endpoint=f"{host}:{port}",
        status="discovered",
    )
    db.add(endpoint)
    db.commit()
    db.refresh(endpoint)
    recompute_subnet_counts(db, run_id)
    return endpoint


def update_subnet_endpoint(db, endpoint_id: int, **kwargs):
    endpoint = db.query(SubnetEndpoint).filter(SubnetEndpoint.id == endpoint_id).first()
    if not endpoint:
        return None
    for k, v in kwargs.items():
        if hasattr(endpoint, k):
            setattr(endpoint, k, v)
    db.commit()
    recompute_subnet_counts(db, endpoint.run_id)
    return endpoint


def recompute_subnet_counts(db, run_id: int):
    run = db.query(SubnetRun).filter(SubnetRun.id == run_id).first()
    if not run:
        return
    endpoints = db.query(SubnetEndpoint).filter(SubnetEndpoint.run_id == run_id).all()
    run.total_endpoints = len(endpoints)
    run.total_hosts = len({ep.host for ep in endpoints})
    run.scanned_endpoints = len([ep for ep in endpoints if ep.status in ("complete", "skipped", "error")])
    run.safe_count = len([ep for ep in endpoints if ep.is_pqc_ready is True])
    run.vulnerable_count = len([ep for ep in endpoints if ep.is_pqc_ready is False])
    db.commit()


def build_subnet_report(db, run_id: int):
    run = db.query(SubnetRun).filter(SubnetRun.id == run_id).first()
    if not run:
        return None
    endpoints = (
        db.query(SubnetEndpoint)
        .filter(SubnetEndpoint.run_id == run_id)
        .order_by(SubnetEndpoint.host.asc(), SubnetEndpoint.port.asc())
        .all()
    )

    port_counts = {}
    service_counts = {}
    protocol_counts = {}
    status_counts = {}
    host_rows = {}
    vulnerable = []

    for ep in endpoints:
        port_key = str(ep.port)
        port_counts[port_key] = port_counts.get(port_key, 0) + 1
        service_key = ep.service or "unknown"
        service_counts[service_key] = service_counts.get(service_key, 0) + 1
        protocol_key = ep.protocol or "Unknown"
        protocol_counts[protocol_key] = protocol_counts.get(protocol_key, 0) + 1
        status_key = ep.status or "unknown"
        status_counts[status_key] = status_counts.get(status_key, 0) + 1

        host_row = host_rows.setdefault(
            ep.host,
            {"host": ep.host, "endpoint_count": 0, "safe_count": 0, "vulnerable_count": 0, "ports": []},
        )
        host_row["endpoint_count"] += 1
        host_row["ports"].append(ep.port)
        if ep.is_pqc_ready is True:
            host_row["safe_count"] += 1
        elif ep.is_pqc_ready is False:
            host_row["vulnerable_count"] += 1
            vulnerable.append(
                {
                    "endpoint": ep.endpoint,
                    "host": ep.host,
                    "port": ep.port,
                    "service": ep.service,
                    "summary": ep.result_summary,
                    "risk_label": ep.risk_label or "Vulnerable",
                }
            )

    host_summary = []
    for item in host_rows.values():
        item["ports"] = sorted(set(item["ports"]))
        host_summary.append(item)
    host_summary.sort(key=lambda item: (-item["endpoint_count"], item["host"]))

    return {
        "run": get_subnet_run(db, run_id),
        "stats": {
            "status_counts": status_counts,
            "port_counts": dict(sorted(port_counts.items(), key=lambda item: (-item[1], int(item[0])))),
            "service_counts": dict(sorted(service_counts.items(), key=lambda item: (-item[1], item[0]))),
            "protocol_counts": dict(sorted(protocol_counts.items(), key=lambda item: (-item[1], item[0]))),
        },
        "hosts": host_summary,
        "vulnerable_endpoints": vulnerable[:25],
    }


def build_research_report(db, run_id: int):
    run = db.query(ResearchRun).filter(ResearchRun.id == run_id).first()
    if not run:
        return None
    nodes = (
        db.query(ResearchNode)
        .filter(ResearchNode.mission_id == run_id)
        .order_by(ResearchNode.depth.asc(), ResearchNode.id.asc())
        .all()
    )

    kind_counts = {}
    source_counts = {}
    depth_counts = {}
    protocol_counts = {}
    status_counts = {}
    vulnerable = []

    for node in nodes:
        kind_counts[node.kind or "unknown"] = kind_counts.get(node.kind or "unknown", 0) + 1
        source_counts[node.discovery_source or "seed"] = source_counts.get(node.discovery_source or "seed", 0) + 1
        depth_key = str(node.depth or 0)
        depth_counts[depth_key] = depth_counts.get(depth_key, 0) + 1
        status_counts[node.status or "unknown"] = status_counts.get(node.status or "unknown", 0) + 1

        protocol = "Unknown"
        if node.asset_endpoint:
            latest = get_latest_scan(db, node.asset_endpoint)
            if latest:
                protocol = latest.get("cbom", {}).get("protocol", "Unknown")
        protocol_counts[protocol] = protocol_counts.get(protocol, 0) + 1

        if node.is_pqc_ready is False:
            vulnerable.append(
                {
                    "url": node.url,
                    "endpoint": node.asset_endpoint,
                    "kind": node.kind,
                    "summary": node.result_summary,
                    "depth": node.depth,
                    "discovery_source": node.discovery_source,
                }
            )

    return {
        "run": get_research_run(db, run_id),
        "stats": {
            "kind_counts": dict(sorted(kind_counts.items(), key=lambda item: (-item[1], item[0]))),
            "source_counts": dict(sorted(source_counts.items(), key=lambda item: (-item[1], item[0]))),
            "depth_counts": dict(sorted(depth_counts.items(), key=lambda item: (int(item[0]), item[0]))),
            "protocol_counts": dict(sorted(protocol_counts.items(), key=lambda item: (-item[1], item[0]))),
            "status_counts": dict(sorted(status_counts.items(), key=lambda item: (-item[1], item[0]))),
        },
        "vulnerable_nodes": vulnerable[:25],
    }


# ─── ScanRun helpers ────────────────────────────────────────────────────────


def create_scan_run(db, scan_uuid: str, target: str, ports: str = None):
    run = ScanRun(scan_uuid=scan_uuid, target=target, ports=ports, status="running")
    db.add(run)
    db.commit()
    db.refresh(run)
    return run


def update_scan_run(db, scan_uuid: str, **kwargs):
    run = db.query(ScanRun).filter(ScanRun.scan_uuid == scan_uuid).first()
    if not run:
        return None
    for k, v in kwargs.items():
        if hasattr(run, k):
            setattr(run, k, v)
    db.commit()
    return run


def get_scan_run(db, scan_uuid: str):
    return db.query(ScanRun).filter(ScanRun.scan_uuid == scan_uuid).first()


def get_all_scan_runs(db):
    return db.query(ScanRun).order_by(ScanRun.started_at.desc()).all()


def _cdx_algo_ref(name):
    """Generate a unique bom-ref for an algorithm."""
    slug = re.sub(r"[^a-z0-9]", "", name.lower())[:30]
    return f"algo:{slug}-{abs(hash(name)) % 10000}"


def _cdx_crypto_props(
    primitive,
    asset_type="algorithm",
    key_bits=0,
    pqc_category="Unknown",
    break_year=None,
    hybrid=False,
):
    """Build CycloneDX 1.6+ cryptoProperties."""
    props = {
        "assetType": asset_type,
        "algorithmProperties": {
            "primitive": primitive,
            "executionEnvironment": "software-plain-ram",
            "implementationPlatform": "software",
            "cryptoFunctions": {
                "encryption": ["encrypt", "decrypt", "authenticate"],
                "signature": ["sign", "verify"],
                "key_exchange": ["keyExchange"],
                "mac": ["authenticate"],
            }.get(primitive, []),
        },
    }
    if key_bits > 0:
        props["relatedCryptoMaterialProperties"] = {"length": key_bits}
    return props


def scan_to_cyclonedx(asset, scan, deps=None):
    """Convert Asset + ScanResult to CycloneDX 1.7 CBOM. Uses cryptoProperties."""
    import json, uuid

    now = datetime.datetime.utcnow().isoformat()
    serial = f"urn:uuid:{uuid.uuid4()}"
    components = []
    dependencies = []
    dep_refs = []
    svc_ref = f"service:{asset.endpoint}"

    # ─── Service component ───────────────────────────────────────────
    components.append(
        {
            "type": "application",
            "bom-ref": svc_ref,
            "name": asset.endpoint,
            "properties": [
                {
                    "name": "cbom:pqc:status",
                    "value": "Safe" if scan.is_pqc_ready else "Unsafe",
                },
                {"name": "cbom:protocol", "value": asset.protocol or "Unknown"},
                {
                    "name": "cbom:readiness_score",
                    "value": str(scan.pqc_readiness_score or 0),
                },
            ],
        }
    )

    # ─── Cipher suite (as protocol-level component) ──────────────────
    if scan.cipher_suite and scan.cipher_suite != "Unknown":
        ref = _cdx_algo_ref(scan.cipher_suite)
        dep_refs.append(ref)
        cipher_bits = 0
        if "256" in scan.cipher_suite:
            cipher_bits = 256
        elif "128" in scan.cipher_suite:
            cipher_bits = 128
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": scan.cipher_suite,
                "cryptoProperties": _cdx_crypto_props(
                    "encryption",
                    key_bits=cipher_bits,
                    pqc_category=scan.cipher_category or "Unknown",
                ),
            }
        )

    # ─── Key exchange ────────────────────────────────────────────────
    if scan.negotiated_group and scan.negotiated_group != "Unknown":
        ref = _cdx_algo_ref(scan.negotiated_group)
        dep_refs.append(ref)
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": scan.negotiated_group,
                "cryptoProperties": _cdx_crypto_props(
                    "key_exchange", pqc_category=scan.kex_category or "Unknown"
                ),
            }
        )

    # ─── Signature algorithm ─────────────────────────────────────────
    if scan.signature_algorithm and scan.signature_algorithm != "Unknown":
        ref = _cdx_algo_ref(scan.signature_algorithm)
        dep_refs.append(ref)
        props = [
            {"name": "cbom:algo:pqc_status", "value": scan.sig_category or "Unknown"},
        ]
        if scan.sig_break_year:
            props.append(
                {"name": "cbom:algo:break_year", "value": str(scan.sig_break_year)}
            )
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": ref,
                "name": scan.signature_algorithm,
                "cryptoProperties": _cdx_crypto_props(
                    "signature", pqc_category=scan.sig_category or "Unknown"
                ),
                "properties": props,
            }
        )

    # ─── Protocol ────────────────────────────────────────────────────
    proto_ref = f"protocol:{(asset.protocol or 'unknown').lower().replace(' ', '-')}-{(scan.tls_version or 'unknown').lower().replace('.', '-')}"
    dep_refs.append(proto_ref)
    components.append(
        {
            "type": "cryptographic-asset",
            "bom-ref": proto_ref,
            "name": asset.protocol or "Unknown",
            "version": scan.tls_version or "Unknown",
            "cryptoProperties": {
                "assetType": "protocol",
                "protocolProperties": {
                    "name": asset.protocol or "Unknown",
                    "version": scan.tls_version or "Unknown",
                },
            },
            "properties": [
                {
                    "name": "cbom:protocol:pqc_supported",
                    "value": str(scan.is_pqc_ready),
                },
                {
                    "name": "cbom:protocol:kex_group",
                    "value": scan.negotiated_group or "Unknown",
                },
            ],
        }
    )

    # ─── Certificate from deps ───────────────────────────────────────
    if deps:
        for d in deps:
            dep_ref = _cdx_algo_ref(f"{d.component_type}-{d.component_name}")
            dep_refs.append(dep_ref)
            components.append(
                {
                    "type": "cryptographic-asset",
                    "bom-ref": dep_ref,
                    "name": d.component_name,
                    "cryptoProperties": _cdx_crypto_props(
                        d.component_type.lower().replace(" ", "_"),
                        asset_type="certificate"
                        if "cert" in d.component_type.lower()
                        else "algorithm",
                        pqc_category=d.pqc_category or "Unknown",
                    ),
                    "properties": [
                        {"name": "cbom:dep:type", "value": d.component_type},
                        {
                            "name": "cbom:dep:pqc_status",
                            "value": d.pqc_category or "Unknown",
                        },
                    ],
                }
            )

    # ─── Dependencies ────────────────────────────────────────────────
    dependencies.append({"ref": svc_ref, "dependsOn": dep_refs})

    # ─── Build CDX ───────────────────────────────────────────────────
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": {
                "components": [
                    {"type": "application", "name": "QPSS", "version": "0.4.0"}
                ]
            },
            "component": {
                "type": "application",
                "name": asset.endpoint,
                "bom-ref": svc_ref,
            },
            "properties": [
                {
                    "name": "cbom:pqc:readiness_score",
                    "value": str(scan.pqc_readiness_score or 0),
                },
                {"name": "cbom:pqc:status", "value": scan.label or "Unknown"},
                {"name": "cbom:scan:target", "value": asset.endpoint},
                {
                    "name": "cbom:scan:time",
                    "value": scan.scanned_at.isoformat() + "Z"
                    if scan.scanned_at
                    else now,
                },
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }


def cbom_to_cyclonedx(cbom: dict):
    """Convert a qpss.py CBOM dict to CycloneDX 1.7. Includes all algorithms (testssl enriched).
    Fixes: unique bom-refs, cryptographic-asset types, cryptoProperties, no orphans."""
    import json, uuid

    now = datetime.datetime.utcnow().isoformat()
    serial = f"urn:uuid:{uuid.uuid4()}"
    components = []
    dependencies = []
    dep_refs = []

    meta = cbom.get("cbom_metadata", {})
    target = meta.get("target", "Unknown")
    svc_ref = f"service:{target}"

    # Service component
    components.append(
        {
            "type": "application",
            "bom-ref": svc_ref,
            "name": target,
            "properties": [
                {
                    "name": "cbom:pqc:status",
                    "value": "Safe" if meta.get("quantum_safe") else "Unsafe",
                },
                {"name": "cbom:protocol", "value": meta.get("protocol", "Unknown")},
                {
                    "name": "cbom:readiness_score",
                    "value": str(meta.get("pqc_readiness_score", 0)),
                },
            ],
        }
    )

    # All algorithms → unique bom-refs, cryptoProperties
    seen_refs = set()
    for algo in cbom.get("algorithms", []):
        name = algo.get("name", "Unknown")
        ref = _cdx_algo_ref(name)
        while ref in seen_refs:
            ref = _cdx_algo_ref(name + str(len(seen_refs)))
        seen_refs.add(ref)
        dep_refs.append(ref)

        primitive = algo.get("primitive", "encryption")
        bits = 0
        raw_bits = algo.get("classical_security_level", "0")
        m = re.search(r"(\d+)", str(raw_bits))
        if m:
            bits = int(m.group(1))

        comp = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": name,
            "cryptoProperties": _cdx_crypto_props(
                primitive,
                key_bits=bits,
                pqc_category=algo.get("pqc_category", "Unknown"),
            ),
        }
        # Add PQC metadata as properties
        extra_props = []
        if algo.get("pqc_category"):
            extra_props.append(
                {"name": "cbom:algo:pqc_status", "value": algo["pqc_category"]}
            )
        if algo.get("break_year"):
            extra_props.append(
                {"name": "cbom:algo:break_year", "value": str(algo["break_year"])}
            )
        if algo.get("hybrid"):
            extra_props.append({"name": "cbom:algo:hybrid", "value": "true"})
        if extra_props:
            comp["properties"] = extra_props

        components.append(comp)

    # Protocol component
    protocols = cbom.get("protocols", [])
    for proto in protocols:
        proto_name = proto.get("name", "Unknown")
        proto_ver = proto.get("version", "Unknown")
        proto_ref = (
            f"protocol:{proto_name.lower()}-{proto_ver.lower().replace('.', '-')}"
        )
        dep_refs.append(proto_ref)
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": proto_ref,
                "name": proto_name,
                "version": proto_ver,
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {"name": proto_name, "version": proto_ver},
                },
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

    # Certificate components
    for cert in cbom.get("certificates", []):
        cert_name = cert.get("name", cert.get("subject_name", "Unknown"))
        cert_ref = _cdx_algo_ref(f"cert-{cert.get('serial_number', cert_name)}")
        dep_refs.append(cert_ref)

        cert_props = [
            {"name": "cbom:cert:issuer", "value": cert.get("issuer_name", "Unknown")},
            {
                "name": "cbom:cert:sig_algorithm",
                "value": cert.get("signature_algorithm_reference", "Unknown"),
            },
            {
                "name": "cbom:cert:not_after",
                "value": cert.get("not_valid_after", "Unknown"),
            },
        ]
        if cert.get("sig_classification"):
            cert_props.append(
                {"name": "cbom:cert:pqc_status", "value": cert["sig_classification"]}
            )
        if cert.get("key_size"):
            cert_props.append({"name": "cbom:cert:key_size", "value": cert["key_size"]})
        if cert.get("sig_break_year"):
            cert_props.append(
                {"name": "cbom:cert:break_year", "value": str(cert["sig_break_year"])}
            )

        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": cert_ref,
                "name": cert_name,
                "cryptoProperties": {
                    "assetType": "certificate",
                    "certificateProperties": {
                        "subjectName": cert.get("subject_name", "Unknown"),
                        "issuerName": cert.get("issuer_name", "Unknown"),
                        "serialNumber": cert.get("serial_number", "Unknown"),
                    },
                },
                "properties": cert_props,
            }
        )

    # Key components
    for key in cbom.get("keys", []):
        key_ref = _cdx_algo_ref(f"key-{key.get('id', key.get('name', 'unknown'))}")
        dep_refs.append(key_ref)
        components.append(
            {
                "type": "cryptographic-asset",
                "bom-ref": key_ref,
                "name": key.get("name", "Unknown"),
                "cryptoProperties": {
                    "assetType": "crypto-asset",
                },
                "properties": [
                    {
                        "name": "cbom:key:kex_group",
                        "value": key.get("key_exchange_group", "Unknown"),
                    },
                    {
                        "name": "cbom:key:pqc_hybrid",
                        "value": str(key.get("pqc_hybrid", False)),
                    },
                ],
            }
        )

    # Dependencies
    dependencies.append({"ref": svc_ref, "dependsOn": dep_refs})

    # Carry forward existing dependency edges from CBOM
    for dep in cbom.get("dependencies", []):
        if dep.get("ref") != svc_ref:
            dependencies.append(dep)

    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.7",
        "serialNumber": serial,
        "version": 1,
        "metadata": {
            "timestamp": now,
            "tools": {
                "components": [
                    {"type": "application", "name": "QPSS", "version": "0.4.0"}
                ]
            },
            "component": {"type": "application", "name": target, "bom-ref": svc_ref},
            "properties": [
                {
                    "name": "cbom:pqc:readiness_score",
                    "value": str(meta.get("pqc_readiness_score", 0)),
                },
                {"name": "cbom:pqc:status", "value": meta.get("risk_label", "Unknown")},
                {"name": "cbom:scan:target", "value": target},
                {"name": "cbom:scan:time", "value": meta.get("generated_at", now)},
            ],
        },
        "components": components,
        "dependencies": dependencies,
    }


def get_cyclonedx_for_asset(db, endpoint: str):
    import json

    asset = db.query(Asset).filter(Asset.endpoint == endpoint).first()
    if not asset:
        return None
    scan = (
        db.query(ScanResult)
        .filter(ScanResult.asset_id == asset.id)
        .order_by(ScanResult.scanned_at.desc())
        .first()
    )
    if not scan:
        return None
    deps = db.query(CBOMDependency).filter(CBOMDependency.asset_id == asset.id).all()
    return scan_to_cyclonedx(asset, scan, deps)


def get_cbom_for_asset(db, endpoint: str):
    """Get SRS CERT-In format CBOM dict for an endpoint."""
    import sys, os

    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from qpss import _resolve_oid

    asset = db.query(Asset).filter(Asset.endpoint == endpoint).first()
    if not asset:
        return None
    scan = (
        db.query(ScanResult)
        .filter(ScanResult.asset_id == asset.id)
        .order_by(ScanResult.scanned_at.desc())
        .first()
    )
    if not scan:
        return None

    algos = []
    deps = db.query(CBOMDependency).filter(CBOMDependency.asset_id == asset.id).all()
    for d in deps:
        oid = _resolve_oid(d.component_name)
        algos.append(
            {
                "name": d.component_name,
                "asset_type": "algorithm",
                "primitive": d.component_type,
                "mode": "N/A",
                "crypto_functions": [],
                "classical_security_level": "Varies",
                "oid": oid,
                "quantum_vulnerable": d.pqc_category not in ("Safe",),
                "pqc_category": d.pqc_category or "Unknown",
                "break_year": d.break_year,
            }
        )

    now = (
        scan.scanned_at.isoformat() + "Z"
        if scan.scanned_at
        else datetime.datetime.utcnow().isoformat() + "Z"
    )

    sig_ref = f"{scan.signature_algorithm or 'Unknown'} ({_resolve_oid(scan.signature_algorithm)})"
    proto_name = asset.protocol or "Unknown"
    is_ssh = proto_name == "SSH"

    # Compute break year summary from stored categories
    weights = {
        "Safe": 100,
        "Transitional": 60,
        "Deprecated": 20,
        "Unsafe": 0,
        "Unknown": 50,
    }
    cats = [a["pqc_category"] for a in algos]
    score = round(sum(weights.get(c, 50) for c in cats) / max(len(cats), 1), 1)
    break_summary = {
        "2030": 0,
        "2035": 0,
        "2040": 0,
        "2045": 0,
        "safe": 0,
        "unknown": 0,
    }
    for a in algos:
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

    # Enrich algorithm entries with crypto_functions and classical_security_level
    for a in algos:
        if a["primitive"] == "key_exchange":
            a["crypto_functions"] = ["key_exchange"]
        elif a["primitive"] == "signature":
            a["crypto_functions"] = (
                ["host_authentication"]
                if is_ssh
                else ["signature_generation", "signature_verification"]
            )
        elif a["primitive"] == "encryption":
            a["crypto_functions"] = ["encryption", "decryption"]
            # Try to get bit size from algorithm name
            name_up = a["name"].upper()
            if "256" in name_up:
                a["classical_security_level"] = "256 bits"
            elif "192" in name_up:
                a["classical_security_level"] = "192 bits"
            elif "128" in name_up:
                a["classical_security_level"] = "128 bits"

    # Build protocol entry
    protocol_entry = {
        "name": proto_name,
        "asset_type": "protocol",
        "version": scan.tls_version or "Unknown",
        "cipher_suites": [scan.cipher_suite] if scan.cipher_suite else [],
        "oid": _resolve_oid(scan.tls_version) if not is_ssh else "N/A",
        "key_exchange_group": scan.negotiated_group or "Unknown",
        "pqc_supported": scan.is_pqc_ready,
    }
    # For SSH, add algorithm lists from deps
    if is_ssh:
        kex_list = [a["name"] for a in algos if a["primitive"] == "key_exchange"]
        host_key_list = [a["name"] for a in algos if a["primitive"] == "signature"]
        enc_list = [a["name"] for a in algos if a["primitive"] == "encryption"]
        protocol_entry["kex_algorithms"] = kex_list
        protocol_entry["host_key_algorithms"] = host_key_list
        protocol_entry["cipher_suites"] = enc_list

    # Certificate section (empty for SSH, populated for TLS)
    certs = []
    if not is_ssh:
        certs = [
            {
                "name": asset.endpoint,
                "asset_type": "certificate",
                "subject_name": scan.cert_subject or "Unknown",
                "issuer_name": scan.cert_issuer or "Unknown",
                "not_valid_before": scan.cert_not_before or "",
                "not_valid_after": scan.cert_not_after or "",
                "signature_algorithm_reference": sig_ref,
                "subject_public_key_reference": scan.cert_pubkey_alg or "Unknown",
                "certificate_format": "X.509",
                "certificate_extension": ".crt",
                "serial_number": scan.cert_serial or "",
                "fingerprint_sha256": scan.cert_fingerprint or "",
                "sig_classification": scan.sig_category or "Unknown",
                "sig_break_year": scan.sig_break_year,
            }
        ]

    return {
        "cbom_metadata": {
            "spec_version": "CERT-In CBOM v1.0",
            "generated_at": now,
            "scanner": "QPSS",
            "target": asset.endpoint,
            "protocol": proto_name,
            "quantum_safe": scan.is_pqc_ready,
            "risk_label": scan.label or "Unknown",
            "pqc_readiness_score": score,
            "break_year_summary": break_summary,
        },
        "algorithms": algos,
        "keys": [
            {
                "name": f"{asset.endpoint}-server-key",
                "asset_type": "key",
                "id": "from-db",
                "state": "active",
                "size": "Unknown",
                "key_exchange_group": scan.negotiated_group or "Unknown",
                "pqc_hybrid": scan.kex_category == "Safe",
                "pqc_algorithms": [scan.negotiated_group]
                if scan.kex_category == "Safe"
                else [],
                "kex_classification": scan.kex_category or "Unknown",
            }
        ],
        "protocols": [protocol_entry],
        "certificates": certs,
        "dependencies": [
            {
                "ref": f"service:{asset.endpoint}",
                "dependsOn": [a["name"].lower().replace(" ", "") for a in algos],
            }
        ],
    }
