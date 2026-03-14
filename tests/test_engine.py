"""
tests/test_engine.py — Unit tests for rule parser, detector, and responder.
"""
from __future__ import annotations

import sys
import os
import time
import pytest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from rules import parse_rule_line, Rule, _parse_port_spec
from detector import Detector, Packet, Alert, ThresholdTracker


# ── Rule Parser Tests ─────────────────────────────────────────────────────────

class TestRuleParser:
    def test_parse_simple_tcp_rule(self):
        line = 'alert tcp any any -> $HOME_NET 22 (msg:"SSH Scan"; flags:S; sid:1001; rev:1;)'
        rule = parse_rule_line(line)
        assert rule is not None
        assert rule.sid == 1001
        assert rule.protocol == "tcp"
        assert rule.dst_port == "22"
        assert rule.flags == "S"
        assert rule.msg == "SSH Scan"

    def test_parse_http_rule_with_content(self):
        line = 'alert http any any -> $HTTP_SERVERS any (msg:"SQL Injection"; content:"UNION SELECT"; nocase; classtype:web-application-attack; sid:2001; rev:2;)'
        rule = parse_rule_line(line)
        assert rule is not None
        assert rule.protocol == "http"
        assert "UNION SELECT" in rule.content
        assert rule.nocase is True
        assert rule.classtype == "web-application-attack"
        assert rule.severity == "high"

    def test_parse_rule_with_threshold(self):
        line = 'alert tcp any any -> $HOME_NET 22 (msg:"Brute"; threshold: type threshold, track by_src, count 10, seconds 60; sid:1002; rev:1;)'
        rule = parse_rule_line(line)
        assert rule is not None
        assert rule.threshold is not None
        assert rule.threshold.count == 10
        assert rule.threshold.seconds == 60
        assert rule.threshold.track == "by_src"

    def test_parse_invalid_line_returns_none(self):
        assert parse_rule_line("# comment") is None
        assert parse_rule_line("") is None
        assert parse_rule_line("not a rule at all") is None

    def test_parse_port_spec_single(self):
        assert _parse_port_spec("22") == [22]

    def test_parse_port_spec_any(self):
        assert _parse_port_spec("any") == []

    def test_parse_port_spec_group(self):
        ports = _parse_port_spec("[80,443,8080]")
        assert 80 in ports
        assert 443 in ports
        assert 8080 in ports

    def test_severity_from_classtype(self):
        line = 'alert tcp any any -> any any (msg:"Test"; classtype:trojan-activity; sid:9999; rev:1;)'
        rule = parse_rule_line(line)
        assert rule.severity == "critical"


# ── Threshold Tracker Tests ───────────────────────────────────────────────────

class TestThresholdTracker:
    def _make_packet(self, src="1.2.3.4"):
        return Packet(
            timestamp=time.time(), protocol="tcp",
            src_ip=src, src_port=12345,
            dst_ip="10.0.0.1", dst_port=22,
        )

    def _make_rule_with_threshold(self, count=3, seconds=60):
        from rules import Threshold
        line = f'alert tcp any any -> any 22 (msg:"T"; threshold: type threshold, track by_src, count {count}, seconds {seconds}; sid:5001; rev:1;)'
        return parse_rule_line(line)

    def test_below_threshold_no_alert(self):
        tracker = ThresholdTracker()
        rule = self._make_rule_with_threshold(count=5)
        pkt = self._make_packet()
        for _ in range(4):
            result = tracker.check(rule, pkt)
        assert result is False   # 4 < 5

    def test_at_threshold_fires(self):
        tracker = ThresholdTracker()
        rule = self._make_rule_with_threshold(count=3)
        pkt = self._make_packet()
        for _ in range(2):
            tracker.check(rule, pkt)
        assert tracker.check(rule, pkt) is True   # 3rd hit

    def test_no_threshold_always_true(self):
        tracker = ThresholdTracker()
        line = 'alert tcp any any -> any 22 (msg:"NoThresh"; sid:5002; rev:1;)'
        rule = parse_rule_line(line)
        pkt = self._make_packet()
        assert tracker.check(rule, pkt) is True


# ── Detector Tests ────────────────────────────────────────────────────────────

class TestDetector:
    def _make_detector(self, tmp_path, rule_text: str):
        rules_file = tmp_path / "test.rules"
        rules_file.write_text(rule_text)
        alerts = []
        det = Detector(
            rules_dir=str(tmp_path),
            home_nets=["10.0.0.0/8"],
            on_alert=alerts.append,
        )
        return det, alerts

    def test_detect_ssh_scan(self, tmp_path):
        rule = 'alert tcp any any -> $HOME_NET 22 (msg:"SSH"; flags:S; sid:6001; rev:1;)'
        det, alerts = self._make_detector(tmp_path, rule)
        pkt = Packet(
            timestamp=time.time(), protocol="tcp",
            src_ip="5.5.5.5", src_port=54321,
            dst_ip="10.0.1.15", dst_port=22,
            flags="S",
        )
        det.inspect(pkt)
        assert len(alerts) == 1
        assert alerts[0].sid == 6001

    def test_no_match_wrong_port(self, tmp_path):
        rule = 'alert tcp any any -> $HOME_NET 22 (msg:"SSH"; sid:6002; rev:1;)'
        det, alerts = self._make_detector(tmp_path, rule)
        pkt = Packet(
            timestamp=time.time(), protocol="tcp",
            src_ip="5.5.5.5", src_port=54321,
            dst_ip="10.0.1.15", dst_port=80,   # wrong port
        )
        det.inspect(pkt)
        assert len(alerts) == 0

    def test_content_matching(self, tmp_path):
        rule = 'alert http any any -> $HOME_NET any (msg:"SQLi"; content:"UNION SELECT"; nocase; sid:6003; rev:1;)'
        det, alerts = self._make_detector(tmp_path, rule)
        pkt = Packet(
            timestamp=time.time(), protocol="http",
            src_ip="5.5.5.5", src_port=54321,
            dst_ip="10.0.0.1", dst_port=80,
            payload=b"GET /?q=union+select+*+from+users HTTP/1.1\r\n",
        )
        det.inspect(pkt)
        assert len(alerts) == 1

    def test_disabled_rule_no_alert(self, tmp_path):
        rule = 'alert tcp any any -> $HOME_NET 22 (msg:"SSH"; sid:6004; rev:1;)'
        det, alerts = self._make_detector(tmp_path, rule)
        det.disable_rule(6004)
        pkt = Packet(
            timestamp=time.time(), protocol="tcp",
            src_ip="5.5.5.5", src_port=54321,
            dst_ip="10.0.1.15", dst_port=22,
        )
        det.inspect(pkt)
        assert len(alerts) == 0

    def test_enable_rule_after_disable(self, tmp_path):
        rule = 'alert tcp any any -> $HOME_NET 22 (msg:"SSH"; sid:6005; rev:1;)'
        det, alerts = self._make_detector(tmp_path, rule)
        det.disable_rule(6005)
        det.enable_rule(6005)
        pkt = Packet(
            timestamp=time.time(), protocol="tcp",
            src_ip="5.5.5.5", src_port=54321,
            dst_ip="10.0.1.15", dst_port=22,
        )
        det.inspect(pkt)
        assert len(alerts) == 1


# ── Responder Tests ───────────────────────────────────────────────────────────

class TestResponder:
    def test_auto_block_critical(self):
        from responder import Responder
        blocked = []
        r = Responder(backend="mock", auto_block=True, auto_block_severities=["critical"],
                      on_block=lambda ip, reason, exp: blocked.append(ip))
        alert = Alert(
            timestamp=__import__("datetime").datetime.utcnow(),
            severity="critical", sid=1, rule_msg="Test",
            protocol="TCP", src_ip="1.2.3.4",
            src_port=None, dst_ip="10.0.0.1", dst_port=22,
            classtype=None, payload_snippet=None,
        )
        r.handle_alert(alert)
        assert "1.2.3.4" in blocked
        assert r.is_blocked("1.2.3.4")

    def test_no_auto_block_high(self):
        from responder import Responder
        blocked = []
        r = Responder(backend="mock", auto_block=True, auto_block_severities=["critical"],
                      on_block=lambda ip, reason, exp: blocked.append(ip))
        alert = Alert(
            timestamp=__import__("datetime").datetime.utcnow(),
            severity="high", sid=1, rule_msg="Test",
            protocol="TCP", src_ip="1.2.3.5",
            src_port=None, dst_ip="10.0.0.1", dst_port=22,
            classtype=None, payload_snippet=None,
        )
        r.handle_alert(alert)
        assert "1.2.3.5" not in blocked

    def test_manual_block_unblock(self):
        from responder import Responder
        r = Responder(backend="mock")
        r.block_ip("9.9.9.9", reason="test")
        assert r.is_blocked("9.9.9.9")
        r.unblock_ip("9.9.9.9")
        assert not r.is_blocked("9.9.9.9")
