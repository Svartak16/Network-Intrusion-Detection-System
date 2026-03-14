"""
websocket.py — WebSocket connection manager.

Handles multiple concurrent clients. Broadcasts JSON events to all
connected clients or to specific subscriptions.
"""
from __future__ import annotations

import asyncio
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional, Set

from fastapi import WebSocket, WebSocketDisconnect

logger = logging.getLogger(__name__)


def _default_serializer(obj):
    if isinstance(obj, datetime):
        return obj.isoformat()
    raise TypeError(f"Object of type {type(obj)} is not JSON serializable")


class ConnectionManager:
    def __init__(self) -> None:
        self._connections: Dict[str, WebSocket] = {}  # client_id -> ws
        self._lock = asyncio.Lock()
        self._message_queue: asyncio.Queue = asyncio.Queue(maxsize=1000)
        self._broadcast_task: Optional[asyncio.Task] = None

    async def start(self) -> None:
        self._broadcast_task = asyncio.create_task(self._broadcast_worker())
        logger.info("WebSocket manager started")

    async def stop(self) -> None:
        if self._broadcast_task:
            self._broadcast_task.cancel()

    async def connect(self, websocket: WebSocket, client_id: str) -> None:
        await websocket.accept()
        async with self._lock:
            self._connections[client_id] = websocket
        logger.info("WebSocket client connected: %s (total: %d)", client_id, len(self._connections))
        # send welcome
        await self._send_one(websocket, {
            "event": "connected",
            "data": {"client_id": client_id, "ts": datetime.utcnow().isoformat()}
        })

    async def disconnect(self, client_id: str) -> None:
        async with self._lock:
            self._connections.pop(client_id, None)
        logger.info("WebSocket client disconnected: %s", client_id)

    async def broadcast(self, event: str, data: dict) -> None:
        """Enqueue a broadcast to all connected clients."""
        try:
            self._message_queue.put_nowait({"event": event, "data": data})
        except asyncio.QueueFull:
            logger.warning("WebSocket broadcast queue full — dropping event '%s'", event)

    async def _broadcast_worker(self) -> None:
        while True:
            try:
                msg = await self._message_queue.get()
                payload = json.dumps(msg, default=_default_serializer)
                async with self._lock:
                    clients = list(self._connections.items())

                dead: List[str] = []
                for client_id, ws in clients:
                    try:
                        await asyncio.wait_for(ws.send_text(payload), timeout=2.0)
                    except (WebSocketDisconnect, asyncio.TimeoutError, Exception):
                        dead.append(client_id)

                for client_id in dead:
                    await self.disconnect(client_id)

            except asyncio.CancelledError:
                break
            except Exception as exc:
                logger.exception("Broadcast worker error: %s", exc)

    async def _send_one(self, ws: WebSocket, msg: dict) -> None:
        try:
            await ws.send_text(json.dumps(msg, default=_default_serializer))
        except Exception:
            pass

    @property
    def client_count(self) -> int:
        return len(self._connections)
