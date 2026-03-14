"""
database.py — SQLite database setup using SQLAlchemy async ORM.
"""
from __future__ import annotations

import os
from datetime import datetime
from typing import Optional

from sqlalchemy import (
    Column, Integer, String, DateTime, Boolean, Text, Float, Index,
    event,
)
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase

# ── Engine ────────────────────────────────────────────────────────────────────

_DB_PATH: str = os.environ.get("NIDS_DB_PATH", "./data/nids.db")
os.makedirs(os.path.dirname(_DB_PATH), exist_ok=True)

engine = create_async_engine(
    f"sqlite+aiosqlite:///{_DB_PATH}",
    echo=False,
    connect_args={"check_same_thread": False},
)

AsyncSessionLocal = async_sessionmaker(
    engine, class_=AsyncSession, expire_on_commit=False
)


async def get_db() -> AsyncSession:
    async with AsyncSessionLocal() as session:
        yield session


async def init_db() -> None:
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


# ── Base ──────────────────────────────────────────────────────────────────────

class Base(DeclarativeBase):
    pass


# ── Models ───────────────────────────────────────────────────────────────────

class AlertModel(Base):
    __tablename__ = "alerts"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    severity = Column(String(16), nullable=False, index=True)   # critical|high|medium|low
    sid = Column(Integer, nullable=True, index=True)            # Suricata rule SID
    rule_msg = Column(String(512), nullable=False)
    protocol = Column(String(16), nullable=False)
    src_ip = Column(String(45), nullable=False, index=True)
    src_port = Column(Integer, nullable=True)
    dst_ip = Column(String(45), nullable=False)
    dst_port = Column(Integer, nullable=True)
    classtype = Column(String(64), nullable=True)
    payload_snippet = Column(Text, nullable=True)               # first 256 bytes hex
    acknowledged = Column(Boolean, default=False)
    acknowledged_at = Column(DateTime, nullable=True)
    blocked = Column(Boolean, default=False)

    __table_args__ = (
        Index("ix_alerts_src_ts", "src_ip", "timestamp"),
    )


class BlockedIPModel(Base):
    __tablename__ = "blocked_ips"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ip = Column(String(45), unique=True, nullable=False, index=True)
    reason = Column(String(512), nullable=True)
    blocked_at = Column(DateTime, default=datetime.utcnow, nullable=False)
    expires_at = Column(DateTime, nullable=True)          # None = permanent
    manual = Column(Boolean, default=False)
    alert_count = Column(Integer, default=1)


class RuleModel(Base):
    __tablename__ = "rules"

    id = Column(Integer, primary_key=True, autoincrement=True)
    sid = Column(Integer, unique=True, nullable=False, index=True)
    enabled = Column(Boolean, default=True)
    msg = Column(String(512), nullable=False)
    raw = Column(Text, nullable=False)
    classtype = Column(String(64), nullable=True)
    protocol = Column(String(16), nullable=True)
    severity = Column(String(16), nullable=True)
    hit_count = Column(Integer, default=0)
    last_hit = Column(DateTime, nullable=True)
    source_file = Column(String(256), nullable=True)


class MetricSnapshotModel(Base):
    __tablename__ = "metric_snapshots"

    id = Column(Integer, primary_key=True, autoincrement=True)
    timestamp = Column(DateTime, default=datetime.utcnow, nullable=False, index=True)
    packets_per_sec = Column(Float, default=0.0)
    bytes_per_sec = Column(Float, default=0.0)
    alerts_per_min = Column(Integer, default=0)
    blocked_total = Column(Integer, default=0)
