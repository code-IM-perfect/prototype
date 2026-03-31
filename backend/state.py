import asyncio

# Global state for managing scan cancellations
cancellation_flags = {}  # mission_id -> True if cancelled
scan_cancel_events = {}  # scan_uuid -> True

# Research Mission Registries
research_tasks = {}      # mission_id -> asyncio.Task
research_queues = {}     # mission_id -> [asyncio.Queue]
notification_clients = {} # client_id -> asyncio.Queue
notification_loop = None

# Subnet Run Registries
subnet_tasks = {}        # run_id -> asyncio.Task
subnet_queues = {}       # run_id -> [asyncio.Queue]
subnet_cancellation_flags = {}  # run_id -> True if cancelled


async def broadcast_notification(message: dict):
    for q in list(notification_clients.values()):
        try:
            await q.put(message)
        except Exception:
            pass
