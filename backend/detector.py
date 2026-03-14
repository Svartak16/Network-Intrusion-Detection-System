"""
detector.py — Core threat detection logic.

Evaluates each packet against loaded rules and emits Alert objects.
Tracks threshold counters (per-src/per-dst) in memory.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import time
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime
from typing import Callable, Dict, List, Optional, Tuple

from rules import Rule, load_rules_from_dir

logger = logging.getLogger(__name__)


# ── Packet representation ─────────────────────────────────────────────────────

@dataclass
class Packet:
    timestamp: float          # unix epoch
    protocol: str             # tcp | udp | icmp | dns | http
    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    payload: bytes = b""
    flags: str = ""           # TCP flags string, e.g. "S", "SA", "F"
    raw_size: int = 0


# ── Alert representation ──────────────────────────────────────────────────────

@dataclass
class Alert:
    timestamp: datetime
    severity: str
    sid: int
    rule_msg: str
    protocol: str
    src_ip: str
    src_port: Optional[int]
    dst_ip: str
    dst_port: Optional[int]
    classtype: Optional[str]
    payload_snippet: Optional[str]   # hex of first 128 bytes


# ── Threshold tracker ─────────────────────────────────────────────────────────

class ThresholdTracker:
    """
    Tracks per-rule per-src-or-dst event counts within sliding windows.
    """

    def __init__(self) -> None:
        # {(sid, track_key): [(timestamp), ...]}
        self._windows: Dict[Tuple[int, str], List[float]] = defaultdict(list)

    def check(self, rule: Rule, packet: Packet) -> bool:
        """
        Returns True if threshold has been reached (alert should fire).
        Returns False if still below threshold.
        """
        if rule.threshold is None:
            return True   # no threshold — always alert

        th = rule.threshold
        track_key = packet.src_ip if "src" in th.track else packet.dst_ip
        key = (rule.sid, track_key)
        now = time.monotonic()
        window = th.seconds

        # prune old entries
        events = self._windows[key]
        cutoff = now - window
        while events and events[0] < cutoff:
            events.pop(0)

        events.append(now)

        if th.type in ("threshold", "both"):
            return len(events) >= th.count
        if th.type == "limit":
            return len(events) == 1   # alert only on first event
        return True


# ── Network membership helpers ───────────────────────────────────────────────

def _ip_in_networks(ip: str, networks: List[str]) -> bool:
    try:
        addr = ipaddress.ip_address(ip)
        for net in networks:
            if addr in ipaddress.ip_network(net, strict=False):
                return True
    except ValueError:
        pass
    return False


def _match_ip_spec(spec: str, ip: str, home_nets: List[str]) -> bool:
    spec = spec.strip()
    negate = spec.startswith("!")
    if negate:
        spec = spec[1:]
    if spec == "any":
        result = True
    elif spec == "$HOME_NET":
        result = _ip_in_networks(ip, home_nets)
    elif spec == "$HTTP_SERVERS":
        result = _ip_in_networks(ip, home_nets)
    elif "/" in spec:
        try:
            result = ipaddress.ip_address(ip) in ipaddress.ip_network(spec, strict=False)
        except ValueError:
            result = False
    else:
        result = ip == spec
    return (not result) if negate else result


def _match_port_spec(spec: str, port: Optional[int]) -> bool:
    if spec == "any":
        return True
    if port is None:
        return spec == "any"
    ports = []
    try:
        from rules import _parse_port_spec
        ports = _parse_port_spec(spec)
    except Exception:
        pass
    if not ports:
        return True   # "any" effectively
    return port in ports


# ── Content matching ──────────────────────────────────────────────────────────

def _match_content(rule: Rule, packet: Packet) -> bool:
    if not rule.content:
        return True
    payload_str = packet.payload.decode("latin-1", errors="replace")
    if rule.nocase:
        payload_str = payload_str.lower()
    for pattern in rule.content:
        p = pattern.lower() if rule.nocase else pattern
        # strip hex patterns like |00 00|
        if p.startswith("|") and p.endswith("|"):
            hex_bytes = bytes.fromhex(p[1:-1].replace(" ", ""))
            if hex_bytes not in packet.payload:
                return False
        else:
            if p not in payload_str:
                return False
    return True


def _match_flags(rule: Rule, packet: Packet) -> bool:
    if rule.flags is None:
        return True
    rule_flags = rule.flags.strip()
    if rule_flags == "0":
        return packet.flags == ""
    return all(f in packet.flags for f in rule_flags)


# ── Detector ─────────────────────────────────────────────────────────────────

class Detector:
    def __init__(
        self,
        rules_dir: str,
        home_nets: Optional[List[str]] = None,
        on_alert: Optional[Callable[[Alert], None]] = None,
    ) -> None:
        self.rules: List[Rule] = []
        self.home_nets = home_nets or ["10.0.0.0/8", "192.168.0.0/16", "172.16.0.0/12"]
        self.on_alert = on_alert
        self._tracker = ThresholdTracker()
        self._disabled_sids: set[int] = set()
        self.rules_dir = rules_dir
        self.reload_rules()

    def reload_rules(self) -> int:
        self.rules = load_rules_from_dir(self.rules_dir)
        return len(self.rules)

    def enable_rule(self, sid: int) -> None:
        self._disabled_sids.discard(sid)
        for r in self.rules:
            if r.sid == sid:
                r.enabled = True

    def disable_rule(self, sid: int) -> None:
        self._disabled_sids.add(sid)
        for r in self.rules:
            if r.sid == sid:
                r.enabled = False

    def inspect(self, packet: Packet) -> List[Alert]:
        """
        Evaluate a packet against all enabled rules.
        Returns list of triggered alerts.
        """
        alerts: List[Alert] = []

        for rule in self.rules:
            if not rule.enabled or rule.sid in self._disabled_sids:
                continue

            # Protocol match
            if rule.protocol not in ("any", packet.protocol):
                # "http" and "dns" rules also match tcp/udp
                if rule.protocol == "http" and packet.dst_port in (80, 443, 8080, 8443):
                    pass
                elif rule.protocol == "dns" and packet.dst_port == 53:
                    pass
                else:
                    continue

            # IP match
            if not _match_ip_spec(rule.src_ip, packet.src_ip, self.home_nets):
                continue
            if not _match_ip_spec(rule.dst_ip, packet.dst_ip, self.home_nets):
                continue

            # Port match
            if not _match_port_spec(rule.dst_port, packet.dst_port):
                continue

            # TCP flags match
            if not _match_flags(rule, packet):
                continue

            # Content match
            if not _match_content(rule, packet):
                continue

            # Threshold check
            if not self._tracker.check(rule, packet):
                continue

            rule.hit_count = getattr(rule, "hit_count", 0) + 1

            snippet = packet.payload[:128].hex() if packet.payload else None
            alert = Alert(
                timestamp=datetime.utcfromtimestamp(packet.timestamp),
                severity=rule.severity,
                sid=rule.sid,
                rule_msg=rule.msg,
                protocol=packet.protocol.upper(),
                src_ip=packet.src_ip,
                src_port=packet.src_port,
                dst_ip=packet.dst_ip,
                dst_port=packet.dst_port,
                classtype=rule.classtype,
                payload_snippet=snippet,
            )
            alerts.append(alert)

            if self.on_alert:
                self.on_alert(alert)

        return alerts
