"""
responder.py — Automated incident response.

Supports:
  - iptables (Linux)
  - pfctl (macOS/BSD)
  - mock (no-op, for testing/Windows)
"""
from __future__ import annotations

import asyncio
import logging
import subprocess
import time
from datetime import datetime, timedelta
from typing import Dict, Optional, Set

from detector import Alert

logger = logging.getLogger(__name__)


class Responder:
    def __init__(
        self,
        backend: str = "mock",
        auto_block: bool = True,
        auto_block_severities: Optional[list] = None,
        block_duration: int = 3600,
        on_block: Optional[callable] = None,
        on_unblock: Optional[callable] = None,
    ) -> None:
        self.backend = backend
        self.auto_block = auto_block
        self.auto_block_severities = auto_block_severities or ["critical"]
        self.block_duration = block_duration
        self.on_block = on_block
        self.on_unblock = on_unblock
        # ip -> expiry timestamp (None = permanent)
        self._blocked: Dict[str, Optional[float]] = {}
        self._block_counts: Dict[str, int] = {}

    def handle_alert(self, alert: Alert) -> bool:
        """
        Called for every new alert. Returns True if IP was blocked.
        """
        if not self.auto_block:
            return False
        if alert.severity not in self.auto_block_severities:
            return False
        return self.block_ip(
            alert.src_ip,
            reason=f"Auto-blocked: {alert.rule_msg}",
        )

    def block_ip(self, ip: str, reason: str = "", duration: Optional[int] = None) -> bool:
        """
        Block an IP address. Returns True if newly blocked.
        """
        if ip in self._blocked:
            self._block_counts[ip] = self._block_counts.get(ip, 1) + 1
            return False

        dur = duration if duration is not None else self.block_duration
        expiry = time.time() + dur if dur > 0 else None
        self._blocked[ip] = expiry
        self._block_counts[ip] = 1

        self._apply_block(ip)
        logger.warning("Blocked IP %s — reason: %s (duration: %ss)", ip, reason, dur or "permanent")

        if self.on_block:
            self.on_block(ip, reason, expiry)
        return True

    def unblock_ip(self, ip: str) -> bool:
        """Remove block on an IP. Returns True if was blocked."""
        if ip not in self._blocked:
            return False
        del self._blocked[ip]
        self._block_counts.pop(ip, None)
        self._remove_block(ip)
        logger.info("Unblocked IP %s", ip)
        if self.on_unblock:
            self.on_unblock(ip)
        return True

    def is_blocked(self, ip: str) -> bool:
        return ip in self._blocked

    def get_blocked(self) -> Dict[str, Optional[float]]:
        """Return current blocked IPs with expiry timestamps."""
        self._expire_blocks()
        return dict(self._blocked)

    def _expire_blocks(self) -> None:
        now = time.time()
        expired = [ip for ip, exp in self._blocked.items() if exp and exp < now]
        for ip in expired:
            logger.info("Block expired for IP %s", ip)
            del self._blocked[ip]
            self._remove_block(ip)

    def _apply_block(self, ip: str) -> None:
        if self.backend == "iptables":
            self._run(["iptables", "-I", "INPUT", "-s", ip, "-j", "DROP"])
            self._run(["iptables", "-I", "OUTPUT", "-d", ip, "-j", "DROP"])
        elif self.backend == "pfctl":
            self._run(["pfctl", "-t", "nids_blocklist", "-T", "add", ip])
        else:
            logger.debug("[mock] Would block IP %s", ip)

    def _remove_block(self, ip: str) -> None:
        if self.backend == "iptables":
            self._run(["iptables", "-D", "INPUT", "-s", ip, "-j", "DROP"])
            self._run(["iptables", "-D", "OUTPUT", "-d", ip, "-j", "DROP"])
        elif self.backend == "pfctl":
            self._run(["pfctl", "-t", "nids_blocklist", "-T", "delete", ip])
        else:
            logger.debug("[mock] Would unblock IP %s", ip)

    @staticmethod
    def _run(cmd: list) -> bool:
        try:
            result = subprocess.run(cmd, capture_output=True, timeout=5)
            if result.returncode != 0:
                logger.error("Command failed %s: %s", " ".join(cmd), result.stderr.decode())
                return False
            return True
        except (subprocess.TimeoutExpired, FileNotFoundError) as exc:
            logger.error("Command error %s: %s", " ".join(cmd), exc)
            return False
