"""
main.py — FastAPI application entry point.

Wires together the capture engine, detector, responder, database,
and WebSocket manager into a unified REST + WebSocket API.
"""
from __future__ import annotations

import asyncio
import logging
import logging.config
import os
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timedelta
from typing import List, Optional

import yaml
from fastapi import Depends, FastAPI, HTTPException, Query, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import func, select, desc
from sqlalchemy.ext.asyncio import AsyncSession

from database import (
    AlertModel, BlockedIPModel, MetricSnapshotModel, RuleModel,
    get_db, init_db,
)
from detector import Alert, Detector
from engine import CaptureEngine
from models import (
    AlertListResponse, AlertOut, BlockedIPOut, BlockIPRequest,
    MetricsOut, RuleOut,
)
from responder import Responder
from rules import load_rules_from_dir
from websocket import ConnectionManager

# ── Config ────────────────────────────────────────────────────────────────────

CONFIG_PATH = os.environ.get("NIDS_CONFIG", "./config/nids.yaml")


def load_config() -> dict:
    try:
        with open(CONFIG_PATH, "r") as f:
            return yaml.safe_load(f)
    except FileNotFoundError:
        return {}


cfg = load_config()

# ── Logging ───────────────────────────────────────────────────────────────────

os.makedirs("./data", exist_ok=True)
logging.basicConfig(
    level=getattr(logging, cfg.get("logging", {}).get("level", "INFO")),
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
)
logger = logging.getLogger("nids")

# ── Globals ───────────────────────────────────────────────────────────────────

ws_manager = ConnectionManager()
_alert_buffer: list[Alert] = []   # hold alerts before DB flush

# ── Alert callback (sync — called from detector thread) ───────────────────────

def _on_alert(alert: Alert) -> None:
    _alert_buffer.append(alert)


def _on_block(ip: str, reason: str, expiry: Optional[float]) -> None:
    pass   # handled via DB write in flush loop


# ── Build components ──────────────────────────────────────────────────────────

detect_cfg = cfg.get("detection", {})
resp_cfg = cfg.get("response", {})
cap_cfg = cfg.get("capture", {})

detector = Detector(
    rules_dir=detect_cfg.get("rules_dir", "./rules"),
    home_nets=detect_cfg.get("home_net", ["10.0.0.0/8", "192.168.0.0/16"]),
    on_alert=_on_alert,
)

responder = Responder(
    backend=resp_cfg.get("block_backend", "mock"),
    auto_block=resp_cfg.get("auto_block", True),
    auto_block_severities=resp_cfg.get("auto_block_severities", ["critical"]),
    block_duration=resp_cfg.get("block_duration", 3600),
)

engine = CaptureEngine(
    detector=detector,
    interface=cap_cfg.get("interface", "eth0"),
    simulate=cap_cfg.get("simulate", True),
)


# ── App lifespan ──────────────────────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    await init_db()
    await ws_manager.start()
    await _seed_rules_to_db()
    await engine.start()
    flush_task = asyncio.create_task(_flush_loop())
    logger.info("NIDS started — simulate=%s", cap_cfg.get("simulate", True))
    yield
    flush_task.cancel()
    await engine.stop()
    await ws_manager.stop()
    logger.info("NIDS stopped")


async def _seed_rules_to_db() -> None:
    """Write parsed rules to DB (on startup, upsert by SID)."""
    from sqlalchemy.dialects.sqlite import insert as sqlite_insert
    from database import AsyncSessionLocal

    rules = load_rules_from_dir(detect_cfg.get("rules_dir", "./rules"))
    if not rules:
        return

    async with AsyncSessionLocal() as db:
        for r in rules:
            existing = await db.execute(select(RuleModel).where(RuleModel.sid == r.sid))
            row = existing.scalar_one_or_none()
            if row is None:
                db.add(RuleModel(
                    sid=r.sid,
                    enabled=True,
                    msg=r.msg,
                    raw=r.raw,
                    classtype=r.classtype,
                    protocol=r.protocol,
                    severity=r.severity,
                    source_file=r.source_file,
                ))
        await db.commit()
    logger.info("Seeded %d rules to database", len(rules))


async def _flush_loop() -> None:
    """Periodically flush in-memory alerts to DB and broadcast via WS."""
    from database import AsyncSessionLocal

    while True:
        await asyncio.sleep(0.5)
        if not _alert_buffer:
            continue

        batch = _alert_buffer[:]
        _alert_buffer.clear()

        async with AsyncSessionLocal() as db:
            for alert in batch:
                blocked = responder.is_blocked(alert.src_ip)
                row = AlertModel(
                    timestamp=alert.timestamp,
                    severity=alert.severity,
                    sid=alert.sid,
                    rule_msg=alert.rule_msg,
                    protocol=alert.protocol,
                    src_ip=alert.src_ip,
                    src_port=alert.src_port,
                    dst_ip=alert.dst_ip,
                    dst_port=alert.dst_port,
                    classtype=alert.classtype,
                    payload_snippet=alert.payload_snippet,
                    blocked=blocked,
                )
                db.add(row)

                # Auto-block
                was_blocked = responder.handle_alert(alert)
                if was_blocked:
                    row.blocked = True
                    # persist block
                    existing_block = await db.execute(
                        select(BlockedIPModel).where(BlockedIPModel.ip == alert.src_ip)
                    )
                    if not existing_block.scalar_one_or_none():
                        from datetime import timezone
                        exp = None
                        if resp_cfg.get("block_duration", 3600) > 0:
                            exp = datetime.utcnow() + timedelta(seconds=resp_cfg.get("block_duration", 3600))
                        db.add(BlockedIPModel(
                            ip=alert.src_ip,
                            reason=alert.rule_msg,
                            expires_at=exp,
                            manual=False,
                        ))

                # Update rule hit count
                rule_row = await db.execute(select(RuleModel).where(RuleModel.sid == alert.sid))
                rule_obj = rule_row.scalar_one_or_none()
                if rule_obj:
                    rule_obj.hit_count = (rule_obj.hit_count or 0) + 1
                    rule_obj.last_hit = alert.timestamp

            await db.commit()

        # Broadcast to websocket clients
        for alert in batch:
            await ws_manager.broadcast("alert", {
                "severity": alert.severity,
                "sid": alert.sid,
                "rule_msg": alert.rule_msg,
                "protocol": alert.protocol,
                "src_ip": alert.src_ip,
                "src_port": alert.src_port,
                "dst_ip": alert.dst_ip,
                "dst_port": alert.dst_port,
                "classtype": alert.classtype,
                "timestamp": alert.timestamp.isoformat(),
            })

        # Broadcast metrics snapshot
        await ws_manager.broadcast("metrics", {
            "pps": round(engine.metrics.pps, 1),
            "bps": round(engine.metrics.bps, 0),
            "packets_total": engine.metrics.packets_total,
            "uptime": round(engine.metrics.uptime, 0),
        })


# ── App ───────────────────────────────────────────────────────────────────────

app = FastAPI(
    title="NIDS API",
    version="1.0.0",
    description="Network Intrusion Detection System REST API",
    lifespan=lifespan,
)

server_cfg = cfg.get("server", {})
app.add_middleware(
    CORSMiddleware,
    allow_origins=server_cfg.get("cors_origins", ["http://localhost:3000"]),
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Health ────────────────────────────────────────────────────────────────────

@app.get("/health")
async def health():
    return {"status": "ok", "uptime": round(engine.metrics.uptime, 1)}


# ── Alerts ────────────────────────────────────────────────────────────────────

@app.get("/api/alerts", response_model=AlertListResponse)
async def list_alerts(
    page: int = Query(1, ge=1),
    page_size: int = Query(50, ge=1, le=200),
    severity: Optional[str] = None,
    acknowledged: Optional[bool] = None,
    db: AsyncSession = Depends(get_db),
):
    q = select(AlertModel).order_by(desc(AlertModel.timestamp))
    if severity:
        q = q.where(AlertModel.severity == severity)
    if acknowledged is not None:
        q = q.where(AlertModel.acknowledged == acknowledged)

    count_q = select(func.count()).select_from(AlertModel)
    total = (await db.execute(count_q)).scalar_one()

    q = q.offset((page - 1) * page_size).limit(page_size)
    rows = (await db.execute(q)).scalars().all()
    return AlertListResponse(total=total, page=page, page_size=page_size, items=rows)


@app.get("/api/alerts/{alert_id}", response_model=AlertOut)
async def get_alert(alert_id: int, db: AsyncSession = Depends(get_db)):
    row = await db.get(AlertModel, alert_id)
    if not row:
        raise HTTPException(404, "Alert not found")
    return row


@app.post("/api/alerts/{alert_id}/acknowledge")
async def acknowledge_alert(alert_id: int, db: AsyncSession = Depends(get_db)):
    row = await db.get(AlertModel, alert_id)
    if not row:
        raise HTTPException(404, "Alert not found")
    row.acknowledged = True
    row.acknowledged_at = datetime.utcnow()
    await db.commit()
    return {"ok": True}


# ── Metrics ───────────────────────────────────────────────────────────────────

@app.get("/api/metrics", response_model=MetricsOut)
async def get_metrics(db: AsyncSession = Depends(get_db)):
    one_hour_ago = datetime.utcnow() - timedelta(hours=1)

    total_alerts = (await db.execute(select(func.count()).select_from(AlertModel))).scalar_one()
    hourly = (await db.execute(
        select(func.count()).select_from(AlertModel).where(AlertModel.timestamp >= one_hour_ago)
    )).scalar_one()
    blocked_total = (await db.execute(select(func.count()).select_from(BlockedIPModel))).scalar_one()
    rules_active = (await db.execute(
        select(func.count()).select_from(RuleModel).where(RuleModel.enabled == True)
    )).scalar_one()

    # Top source IPs
    top_ips_q = (
        select(AlertModel.src_ip, func.count().label("cnt"))
        .group_by(AlertModel.src_ip)
        .order_by(desc("cnt"))
        .limit(10)
    )
    top_ips = [{"ip": r.src_ip, "count": r.cnt} for r in (await db.execute(top_ips_q)).all()]

    # Severity counts
    sev_q = select(AlertModel.severity, func.count().label("cnt")).group_by(AlertModel.severity)
    sev_counts = {r.severity: r.cnt for r in (await db.execute(sev_q)).all()}

    return MetricsOut(
        packets_per_sec=round(engine.metrics.pps, 1),
        bytes_per_sec=round(engine.metrics.bps, 0),
        alerts_total=total_alerts,
        alerts_last_hour=hourly,
        blocked_total=blocked_total,
        rules_active=rules_active,
        uptime_seconds=round(engine.metrics.uptime, 1),
        top_src_ips=top_ips,
        severity_counts=sev_counts,
    )


# ── Rules ─────────────────────────────────────────────────────────────────────

@app.get("/api/rules", response_model=List[RuleOut])
async def list_rules(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(RuleModel).order_by(RuleModel.sid))).scalars().all()
    return rows


@app.post("/api/rules/{rule_id}/toggle")
async def toggle_rule(rule_id: int, db: AsyncSession = Depends(get_db)):
    row = await db.get(RuleModel, rule_id)
    if not row:
        raise HTTPException(404, "Rule not found")
    row.enabled = not row.enabled
    if row.enabled:
        detector.enable_rule(row.sid)
    else:
        detector.disable_rule(row.sid)
    await db.commit()
    return {"sid": row.sid, "enabled": row.enabled}


# ── Blocked IPs ───────────────────────────────────────────────────────────────

@app.get("/api/blocked", response_model=List[BlockedIPOut])
async def list_blocked(db: AsyncSession = Depends(get_db)):
    rows = (await db.execute(select(BlockedIPModel).order_by(desc(BlockedIPModel.blocked_at)))).scalars().all()
    return rows


@app.post("/api/blocked", response_model=BlockedIPOut)
async def block_ip(req: BlockIPRequest, db: AsyncSession = Depends(get_db)):
    existing = (await db.execute(select(BlockedIPModel).where(BlockedIPModel.ip == req.ip))).scalar_one_or_none()
    if existing:
        raise HTTPException(409, f"IP {req.ip} is already blocked")
    exp = None
    if req.duration_seconds:
        exp = datetime.utcnow() + timedelta(seconds=req.duration_seconds)
    row = BlockedIPModel(ip=req.ip, reason=req.reason, expires_at=exp, manual=True)
    db.add(row)
    await db.commit()
    await db.refresh(row)
    responder.block_ip(req.ip, reason=req.reason or "", duration=req.duration_seconds)
    await ws_manager.broadcast("block", {"ip": req.ip, "reason": req.reason, "manual": True})
    return row


@app.delete("/api/blocked/{ip}")
async def unblock_ip(ip: str, db: AsyncSession = Depends(get_db)):
    row = (await db.execute(select(BlockedIPModel).where(BlockedIPModel.ip == ip))).scalar_one_or_none()
    if not row:
        raise HTTPException(404, f"IP {ip} is not blocked")
    await db.delete(row)
    await db.commit()
    responder.unblock_ip(ip)
    return {"ok": True}


# ── Simulation trigger ────────────────────────────────────────────────────────

@app.post("/api/simulate/{attack_type}")
async def simulate_attack(attack_type: str):
    """Inject a simulated attack burst (scan|brute|malware|dos|exploit|full)."""
    valid = {"scan", "brute", "malware", "dos", "exploit", "full"}
    if attack_type not in valid:
        raise HTTPException(400, f"Unknown attack type. Valid: {sorted(valid)}")
    engine.inject_attack(attack_type)
    return {"ok": True, "attack_type": attack_type}


# ── WebSocket ─────────────────────────────────────────────────────────────────

@app.websocket("/ws/live")
async def ws_live(websocket: WebSocket):
    client_id = str(uuid.uuid4())[:8]
    await ws_manager.connect(websocket, client_id)
    try:
        while True:
            # Keep connection alive; receive any client messages
            try:
                data = await asyncio.wait_for(websocket.receive_text(), timeout=30)
            except asyncio.TimeoutError:
                await websocket.send_text('{"event":"ping"}')
    except WebSocketDisconnect:
        pass
    finally:
        await ws_manager.disconnect(client_id)


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    import uvicorn
    uvicorn.run(
        "main:app",
        host=server_cfg.get("host", "0.0.0.0"),
        port=server_cfg.get("port", 8000),
        reload=False,
        log_level="info",
    )
