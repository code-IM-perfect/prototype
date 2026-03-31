import asyncio
import json
import logging

from backend.db import (
    SessionLocal,
    ResearchNode,
    ResearchRun,
    create_research_node,
    recompute_research_counts,
    set_research_status,
    update_research_node,
)
from backend.deep_research import get_recursive_dependencies, get_subdomains, is_host_alive
from backend.scanner import run_research_web_scan
from backend.state import cancellation_flags, research_queues, research_tasks
from backend.state import broadcast_notification

logger = logging.getLogger(__name__)


async def broadcast_research_event(mission_id: int, event_type: str, data: dict):
    """Notify all SSE clients listening to this mission."""
    msg = {"type": event_type, "mission_id": mission_id, "data": data}
    if mission_id not in research_queues:
        return
    for q in list(research_queues[mission_id]):
        await q.put(msg)


def _is_cancelled(mission_id: int) -> bool:
    return bool(cancellation_flags.get(mission_id))


async def _finish_if_cancelled(db, mission_id: int) -> bool:
    if not _is_cancelled(mission_id):
        return False
    set_research_status(db, mission_id, "stopped")
    await broadcast_research_event(
        mission_id,
        "mission_status",
        {"message": "Mission stopped by user."},
    )
    await broadcast_research_event(
        mission_id,
        "mission_complete",
        {"mission_id": mission_id, "status": "stopped"},
    )
    mission = db.query(ResearchRun).get(mission_id)
    await broadcast_notification(
        {
            "type": "research_complete",
            "mission_id": mission_id,
            "domain": mission.domain if mission else f"mission {mission_id}",
            "status": "stopped",
            "url": f"/research/report/{mission_id}",
        }
    )
    return True


async def crawl_and_scan(mission_id: int, seed_url: str, max_depth: int, scope: str):
    """
    Main Research Worker:
    1. Phase 1: Passive subdomain discovery.
    2. Phase 2: Recursive first-party crawling with optional third-party dependency tracking.
    3. Phase 3: Web-first PQC scans for discovered URLs, with optional Nmap web-port enumeration.
    """
    db = SessionLocal()
    try:
        mission = db.query(ResearchRun).get(mission_id)
        if not mission:
            logger.error("Mission %s not found in DB.", mission_id)
            return

        domain = mission.domain
        use_nmap = bool(mission.use_nmap)
        include_external = mission.scope == "external"

        await broadcast_research_event(
            mission_id,
            "mission_status",
            {"message": f"Initializing research mission for {domain}..."},
        )

        root_node = create_research_node(
            db,
            mission_id,
            seed_url,
            kind="root",
            depth=0,
            discovery_source="seed",
        )
        await broadcast_research_event(
            mission_id,
            "node_discovery",
            {
                "id": root_node.id,
                "url": root_node.url,
                "parent_id": None,
                "depth": 0,
                "kind": "root",
                "discovery_source": "seed",
                "status": "discovered",
                "is_pqc_ready": None,
                "summary": None,
            },
        )

        if await _finish_if_cancelled(db, mission_id):
            return

        await broadcast_research_event(
            mission_id,
            "mission_status",
            {"message": "Phase 1: Enumerating subdomains (passive + crt.sh)..."},
        )
        subdomains = await asyncio.to_thread(get_subdomains, domain, mission_id)
        if await _finish_if_cancelled(db, mission_id):
            return

        discovered_hosts = {domain.lower()}
        for host in subdomains:
            if await _finish_if_cancelled(db, mission_id): return
            if not await asyncio.to_thread(is_host_alive, host):
                logger.debug("Skipping dead subdomain: %s", host)
                continue
                
            node_url = f"https://{host}"
            exists = (
                db.query(ResearchNode)
                .filter(
                    ResearchNode.mission_id == mission_id,
                    ResearchNode.url == node_url,
                )
                .first()
            )
            if exists:
                discovered_hosts.add(host.lower())
                continue
            node = create_research_node(
                db,
                mission_id,
                node_url,
                kind="subdomain",
                parent_id=root_node.id,
                depth=1,
                discovery_source="passive_enum",
            )
            discovered_hosts.add(host.lower())
            await broadcast_research_event(
                mission_id,
                "node_discovery",
                {
                    "id": node.id,
                    "url": node.url,
                    "parent_id": root_node.id,
                    "depth": 1,
                    "kind": "subdomain",
                    "discovery_source": "passive_enum",
                    "status": node.status,
                    "is_pqc_ready": None,
                    "summary": None,
                },
            )

        if await _finish_if_cancelled(db, mission_id):
            return

        phase_two_msg = (
            "Phase 2: Crawling first-party pages and mapping external dependencies..."
            if include_external
            else "Phase 2: Crawling first-party pages for related hosts..."
        )
        await broadcast_research_event(
            mission_id,
            "mission_status",
            {"message": phase_two_msg},
        )
        crawl_result = await asyncio.to_thread(
            get_recursive_dependencies,
            domain,
            mission_id,
            max_pages=20,
            max_depth=max_depth,
        )
        if await _finish_if_cancelled(db, mission_id):
            return

        first_party_hosts = crawl_result.get("first_party_hosts", [])
        third_party_hosts = crawl_result.get("third_party_hosts", []) if include_external else []

        for item in first_party_hosts:
            host = item["host"]
            if await _finish_if_cancelled(db, mission_id): return
            if host.lower() in discovered_hosts:
                continue
                
            if not await asyncio.to_thread(is_host_alive, host):
                logger.debug("Skipping dead crawled host: %s", host)
                continue
            node = create_research_node(
                db,
                mission_id,
                f"https://{host}",
                kind="subdomain",
                parent_id=root_node.id,
                depth=host_depth,
                discovery_source="recursive_crawl",
            )
            discovered_hosts.add(host.lower())
            await broadcast_research_event(
                mission_id,
                "node_discovery",
                {
                    "id": node.id,
                    "url": node.url,
                    "parent_id": root_node.id,
                    "depth": host_depth,
                    "kind": node.kind,
                    "discovery_source": "recursive_crawl",
                    "status": node.status,
                    "is_pqc_ready": None,
                    "summary": None,
                },
            )

        for item in third_party_hosts:
            host = item["host"]
            if await _finish_if_cancelled(db, mission_id): return
            host_depth = max(1, int(item.get("depth", 1)))
            node_url = f"https://{host}"
            
            if not await asyncio.to_thread(is_host_alive, host):
                logger.debug("Skipping dead third-party host: %s", host)
                continue
                
            exists = (
                db.query(ResearchNode)
                .filter(
                    ResearchNode.mission_id == mission_id,
                    ResearchNode.url == node_url,
                )
                .first()
            )
            if exists:
                continue
            node = create_research_node(
                db,
                mission_id,
                node_url,
                kind="dependency",
                parent_id=root_node.id,
                depth=host_depth,
                discovery_source="recursive_crawl",
            )
            await broadcast_research_event(
                mission_id,
                "node_discovery",
                {
                    "id": node.id,
                    "url": node.url,
                    "parent_id": root_node.id,
                    "depth": host_depth,
                    "kind": node.kind,
                    "discovery_source": "recursive_crawl",
                    "status": node.status,
                    "is_pqc_ready": None,
                    "summary": None,
                },
            )

        if await _finish_if_cancelled(db, mission_id):
            return

        scan_mode = "Nmap web-port enumeration" if use_nmap else "direct web scan"
        await broadcast_research_event(
            mission_id,
            "mission_status",
            {
                "message": f"Phase 3: Launching {scan_mode} for discovered web targets..."
            },
        )

        nodes = (
            db.query(ResearchNode)
            .filter(
                ResearchNode.mission_id == mission_id,
                ResearchNode.status == "discovered",
                ResearchNode.kind != "root",
            )
            .order_by(ResearchNode.depth.asc(), ResearchNode.id.asc())
            .all()
        )
        for node in nodes:
            if await _finish_if_cancelled(db, mission_id):
                return

            updated_node = update_research_node(db, node.id, status="scanning")
            await broadcast_research_event(
                mission_id,
                "node_update",
                {"id": node.id, "status": updated_node.status},
            )

            try:
                scan_result = await asyncio.to_thread(
                    run_research_web_scan,
                    node.url,
                    use_nmap,
                )
                final_status = scan_result.get("status", "complete")
                updated_node = update_research_node(
                    db,
                    node.id,
                    status=final_status,
                    asset_endpoint=scan_result.get("best_endpoint"),
                    is_pqc_ready=scan_result.get("is_pqc_ready"),
                    result_summary=scan_result.get("summary", "Scan complete"),
                )
                await broadcast_research_event(
                    mission_id,
                    "node_update",
                    {
                        "id": updated_node.id,
                        "status": updated_node.status,
                        "asset_endpoint": updated_node.asset_endpoint,
                        "is_pqc_ready": updated_node.is_pqc_ready,
                        "summary": updated_node.result_summary,
                    },
                )
            except Exception as exc:
                logger.error("Scan failed for %s: %s", node.url, exc)
                updated_node = update_research_node(
                    db,
                    node.id,
                    status="error",
                    result_summary=str(exc),
                )
                await broadcast_research_event(
                    mission_id,
                    "node_update",
                    {
                        "id": updated_node.id,
                        "status": updated_node.status,
                        "summary": updated_node.result_summary,
                    },
                )

        if await _finish_if_cancelled(db, mission_id):
            return
        recompute_research_counts(db, mission_id)
        mission = db.query(ResearchRun).get(mission_id)
        if mission:
            mission.results_json = json.dumps(
                [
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
                    for n in db.query(ResearchNode)
                    .filter(ResearchNode.mission_id == mission_id)
                    .order_by(ResearchNode.id.asc())
                    .all()
                ]
            )
            db.commit()
        set_research_status(db, mission_id, "complete")
        await broadcast_research_event(
            mission_id,
            "mission_complete",
            {"mission_id": mission_id, "status": "complete"},
        )
        await broadcast_notification(
            {
                "type": "research_complete",
                "mission_id": mission_id,
                "domain": domain,
                "status": "complete",
                "url": f"/research/report/{mission_id}",
            }
        )
    except Exception as exc:
        logger.error("Mission %s failed: %s", mission_id, exc)
        set_research_status(db, mission_id, "error")
        await broadcast_research_event(
            mission_id,
            "mission_error",
            {"error": str(exc)},
        )
    finally:
        db.close()
        research_tasks.pop(mission_id, None)
