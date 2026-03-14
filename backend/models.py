"""
models.py — Pydantic schemas for API request/response serialization.
"""
from __future__ import annotations

from datetime import datetime
from typing import List, Optional

from pydantic import BaseModel, Field


# ── Alert ─────────────────────────────────────────────────────────────────────

class AlertOut(BaseModel):
    id: int
    timestamp: datetime
    severity: str
    sid: Optional[int]
    rule_msg: str
    protocol: str
    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    classtype: Optional[str]
    payload_snippet: Optional[str]
    acknowledged: bool
    acknowledged_at: Optional[datetime]
    blocked: bool

    model_config = {"from_attributes": True}


class AlertListResponse(BaseModel):
    total: int
    page: int
    page_size: int
    items: List[AlertOut]


# ── Blocked IP ───────────────────────────────────────────────────────────────

class BlockedIPOut(BaseModel):
    id: int
    ip: str
    reason: Optional[str]
    blocked_at: datetime
    expires_at: Optional[datetime]
    manual: bool
    alert_count: int

    model_config = {"from_attributes": True}


class BlockIPRequest(BaseModel):
    ip: str = Field(..., pattern=r"^\d{1,3}(\.\d{1,3}){3}$")
    reason: Optional[str] = "Manual block"
    duration_seconds: Optional[int] = None   # None = permanent


# ── Rule ─────────────────────────────────────────────────────────────────────

class RuleOut(BaseModel):
    id: int
    sid: int
    enabled: bool
    msg: str
    raw: str
    classtype: Optional[str]
    protocol: Optional[str]
    severity: Optional[str]
    hit_count: int
    last_hit: Optional[datetime]
    source_file: Optional[str]

    model_config = {"from_attributes": True}


# ── Metrics ──────────────────────────────────────────────────────────────────

class MetricsOut(BaseModel):
    packets_per_sec: float
    bytes_per_sec: float
    alerts_total: int
    alerts_last_hour: int
    blocked_total: int
    rules_active: int
    uptime_seconds: float
    top_src_ips: List[dict]
    severity_counts: dict


# ── WebSocket event ───────────────────────────────────────────────────────────

class WSEvent(BaseModel):
    event: str                  # "alert" | "block" | "metric" | "rule_hit"
    data: dict
    ts: datetime = Field(default_factory=datetime.utcnow)
