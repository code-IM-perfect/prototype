import asyncio
import json
import logging

from backend.db import (
    SessionLocal,
    SubnetEndpoint,
    SubnetRun,
    build_subnet_report,
    create_subnet_endpoint,
    recompute_subnet_counts,
    update_subnet_endpoint,
    update_subnet_run,
)
from backend.discover import discover_endpoints
from backend.scanner import run_port_pipeline
from backend.state import subnet_cancellation_flags, subnet_queues, subnet_tasks
from backend.state import broadcast_notification

logger = logging.getLogger(__name__)


async def broadcast_subnet_event(run_id: int, event_type: str, data: dict):
    msg = {"type": event_type, "run_id": run_id, "data": data}
    if run_id not in subnet_queues:
        return
    for q in list(subnet_queues[run_id]):
        await q.put(msg)


def _is_cancelled(run_id: int) -> bool:
    return bool(subnet_cancellation_flags.get(run_id))


async def _finish_if_cancelled(db, run_id: int) -> bool:
    if not _is_cancelled(run_id):
        return False
    run = db.query(SubnetRun).get(run_id)
    update_subnet_run(db, run_id, status="stopped")
    await broadcast_subnet_event(run_id, "run_status", {"message": "Subnet run stopped by user."})
    await broadcast_subnet_event(run_id, "run_complete", {"run_id": run_id, "status": "stopped"})
    await broadcast_notification(
        {
            "type": "subnet_complete",
            "run_id": run_id,
            "network": run.network if run else f"run {run_id}",
            "status": "stopped",
            "url": f"/subnets/{run_id}",
        }
    )
    return True


async def run_subnet_discovery(run_id: int, network: str, port_mode: str, custom_ports: str = None):
    db = SessionLocal()
    try:
        run = db.query(SubnetRun).get(run_id)
        if not run:
            logger.error("Subnet run %s not found", run_id)
            return

        await broadcast_subnet_event(
            run_id,
            "run_status",
            {"message": f"Starting subnet discovery for {network}..."},
        )

        discovered = await asyncio.to_thread(discover_endpoints, network, port_mode, custom_ports)
        if isinstance(discovered, dict) and "error" in discovered:
            update_subnet_run(db, run_id, status="error", error_message=discovered["error"])
            await broadcast_subnet_event(run_id, "run_error", {"error": discovered["error"]})
            return

        if await _finish_if_cancelled(db, run_id):
            return

        seen = set()
        for item in discovered:
            endpoint = f"{item['host']}:{item['port']}"
            if endpoint in seen:
                continue
            seen.add(endpoint)
            row = create_subnet_endpoint(
                db,
                run_id,
                item["host"],
                int(item["port"]),
                item.get("service", "unknown"),
                item.get("product", ""),
            )
            await broadcast_subnet_event(
                run_id,
                "endpoint_discovery",
                {
                    "id": row.id,
                    "host": row.host,
                    "port": row.port,
                    "service": row.service,
                    "product": row.product,
                    "endpoint": row.endpoint,
                    "status": row.status,
                },
            )

        recompute_subnet_counts(db, run_id)
        await broadcast_subnet_event(
            run_id,
            "run_status",
            {"message": f"Discovered {len(seen)} endpoints. Starting endpoint analysis..."},
        )

        rows = (
            db.query(SubnetEndpoint)
            .filter(SubnetEndpoint.run_id == run_id)
            .order_by(SubnetEndpoint.host.asc(), SubnetEndpoint.port.asc())
            .all()
        )
        results = []
        for row in rows:
            if await _finish_if_cancelled(db, run_id):
                return

            row = update_subnet_endpoint(db, row.id, status="scanning")
            await broadcast_subnet_event(
                run_id, "endpoint_update", {"id": row.id, "status": row.status}
            )

            try:
                cbom = await asyncio.to_thread(
                    run_port_pipeline,
                    row.host,
                    {
                        "port": row.port,
                        "raw_service": row.service,
                        "base_service": row.service,
                        "is_ssl": "ssl" in (row.service or "").lower() or "https" in (row.service or "").lower(),
                        "product": row.product,
                    },
                )
                if cbom:
                    from backend.db import SessionLocal as _DB, cbom_extract, save_cbom_to_db

                    flat = cbom_extract(cbom)
                    db_asset = _DB()
                    try:
                        save_cbom_to_db(db_asset, row.host, row.port, row.service, cbom)
                    finally:
                        db_asset.close()

                    row = update_subnet_endpoint(
                        db,
                        row.id,
                        status="complete",
                        is_pqc_ready=flat.get("is_pqc_ready"),
                        result_summary=flat.get("label"),
                        protocol=flat.get("protocol"),
                        risk_label=flat.get("label"),
                    )
                else:
                    row = update_subnet_endpoint(
                        db,
                        row.id,
                        status="skipped",
                        result_summary="No crypto data extractable",
                        protocol="Unknown",
                        risk_label="No crypto data",
                    )
                await broadcast_subnet_event(
                    run_id,
                    "endpoint_update",
                    {
                        "id": row.id,
                        "status": row.status,
                        "is_pqc_ready": row.is_pqc_ready,
                        "summary": row.result_summary,
                        "protocol": row.protocol,
                        "risk_label": row.risk_label,
                    },
                )
                results.append(
                    {
                        "id": row.id,
                        "endpoint": row.endpoint,
                        "status": row.status,
                        "is_pqc_ready": row.is_pqc_ready,
                        "summary": row.result_summary,
                        "protocol": row.protocol,
                    }
                )
            except Exception as exc:
                logger.error("Subnet endpoint scan failed for %s: %s", row.endpoint, exc)
                row = update_subnet_endpoint(
                    db,
                    row.id,
                    status="error",
                    result_summary=str(exc),
                    risk_label="Error",
                )
                await broadcast_subnet_event(
                    run_id,
                    "endpoint_update",
                    {"id": row.id, "status": row.status, "summary": row.result_summary},
                )
                results.append(
                    {
                        "id": row.id,
                        "endpoint": row.endpoint,
                        "status": row.status,
                        "summary": row.result_summary,
                    }
                )

        update_subnet_run(db, run_id, status="complete", results_json=json.dumps(results))
        report = build_subnet_report(db, run_id)
        await broadcast_subnet_event(
            run_id,
            "run_complete",
            {
                "run_id": run_id,
                "status": "complete",
                "stats": report["run"] if report else {},
            },
        )
        await broadcast_notification(
            {
                "type": "subnet_complete",
                "run_id": run_id,
                "network": network,
                "status": "complete",
                "url": f"/subnets/{run_id}",
            }
        )
    finally:
        subnet_tasks.pop(run_id, None)
        db.close()
