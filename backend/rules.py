"""
rules.py — Suricata rule file parser.

Parses .rules files into structured Rule objects that the detector
can evaluate against captured packets.
"""
from __future__ import annotations

import re
import os
import logging
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

logger = logging.getLogger(__name__)

# ── Severity mapping from classtype ──────────────────────────────────────────

CLASSTYPE_SEVERITY: Dict[str, str] = {
    "attempted-admin":        "critical",
    "attempted-user":         "high",
    "trojan-activity":        "critical",
    "web-application-attack": "high",
    "attempted-recon":        "medium",
    "denial-of-service":      "high",
    "misc-attack":            "medium",
    "policy-violation":       "low",
    "not-suspicious":         "low",
    "unknown":                "medium",
}

# ── Threshold descriptor ──────────────────────────────────────────────────────

@dataclass
class Threshold:
    type: str           # threshold | both | limit | suppress
    track: str          # by_src | by_dst
    count: int
    seconds: int


# ── Rule dataclass ────────────────────────────────────────────────────────────

@dataclass
class Rule:
    sid: int
    action: str                         # alert | drop | pass | reject
    protocol: str                       # tcp | udp | icmp | dns | http | any
    src_ip: str
    src_port: str
    dst_ip: str
    dst_port: str
    msg: str
    classtype: Optional[str] = None
    content: List[str] = field(default_factory=list)
    nocase: bool = False
    flags: Optional[str] = None         # TCP flags (e.g. "S", "SF", "0")
    threshold: Optional[Threshold] = None
    rev: int = 1
    raw: str = ""
    source_file: str = ""
    enabled: bool = True

    @property
    def severity(self) -> str:
        return CLASSTYPE_SEVERITY.get(self.classtype or "", "medium")

    @property
    def dst_ports(self) -> List[int]:
        """Return list of destination ports, empty = any."""
        return _parse_port_spec(self.dst_port)

    @property
    def src_ports(self) -> List[int]:
        return _parse_port_spec(self.src_port)


# ── Port spec parser ──────────────────────────────────────────────────────────

def _parse_port_spec(spec: str) -> List[int]:
    """Parse a Suricata port spec like '80', '!22', '[80,443]', 'any' -> list."""
    spec = spec.strip()
    if spec in ("any", "!any", ""):
        return []
    # strip negation for simplicity
    spec = spec.lstrip("!")
    # group: [80,443,8080]
    if spec.startswith("[") and spec.endswith("]"):
        parts = spec[1:-1].split(",")
        ports = []
        for p in parts:
            p = p.strip().lstrip("!")
            if ":" in p:
                lo, hi = p.split(":")
                ports.extend(range(int(lo), int(hi) + 1))
            elif p.isdigit():
                ports.append(int(p))
        return ports
    if ":" in spec:
        lo, hi = spec.split(":")
        return list(range(int(lo), int(hi) + 1))
    if spec.isdigit():
        return [int(spec)]
    return []


# ── Rule parser ───────────────────────────────────────────────────────────────

_OPTION_RE = re.compile(r'(\w+)\s*(?::\s*"([^"]*)"|\s*:\s*([^;]+)|)(;)')


def _parse_options(options_str: str) -> Dict[str, Optional[str]]:
    """Parse the options section of a Suricata rule."""
    opts: Dict[str, Optional[str]] = {}
    # Use a simple state machine instead of regex for robustness
    i = 0
    s = options_str.strip()
    while i < len(s):
        # skip whitespace
        while i < len(s) and s[i] in " \t\n":
            i += 1
        if i >= len(s):
            break
        # read keyword
        j = i
        while j < len(s) and s[j] not in (";", ":"):
            j += 1
        keyword = s[i:j].strip()
        if not keyword:
            i = j + 1
            continue
        if j >= len(s) or s[j] == ";":
            opts[keyword] = None
            i = j + 1
            continue
        # has value after ':'
        i = j + 1
        while i < len(s) and s[i] == " ":
            i += 1
        if i < len(s) and s[i] == '"':
            # quoted value
            i += 1
            k = i
            while k < len(s) and s[k] != '"':
                k += 1
            opts[keyword] = s[i:k]
            i = k + 1
            # skip to ;
            while i < len(s) and s[i] != ";":
                i += 1
            i += 1
        else:
            k = i
            while k < len(s) and s[k] != ";":
                k += 1
            opts[keyword] = s[i:k].strip()
            i = k + 1
    return opts


def _parse_threshold(threshold_str: str) -> Optional[Threshold]:
    """Parse a threshold option string."""
    try:
        t_type = re.search(r"type\s+(\w+)", threshold_str)
        t_track = re.search(r"track\s+(by_\w+)", threshold_str)
        t_count = re.search(r"count\s+(\d+)", threshold_str)
        t_secs = re.search(r"seconds\s+(\d+)", threshold_str)
        if not (t_type and t_track and t_count and t_secs):
            return None
        return Threshold(
            type=t_type.group(1),
            track=t_track.group(1),
            count=int(t_count.group(1)),
            seconds=int(t_secs.group(1)),
        )
    except Exception:
        return None


def parse_rule_line(line: str, source_file: str = "") -> Optional[Rule]:
    """Parse a single Suricata rule line into a Rule object."""
    line = line.strip()
    if not line or line.startswith("#"):
        return None

    # action proto src_ip src_port -> dst_ip dst_port (options)
    pattern = re.compile(
        r"^(\w+)\s+"           # action
        r"(\w+)\s+"            # protocol
        r"(\S+)\s+"            # src_ip
        r"(\S+)\s+"            # src_port
        r"->\s+"
        r"(\S+)\s+"            # dst_ip
        r"(\S+)\s+"            # dst_port
        r"\((.+)\)$",          # options
        re.DOTALL,
    )
    m = pattern.match(line)
    if not m:
        return None

    action, proto, src_ip, src_port, dst_ip, dst_port, opts_str = m.groups()
    opts = _parse_options(opts_str)

    sid_val = opts.get("sid")
    if not sid_val or not str(sid_val).strip().isdigit():
        return None

    content_list: List[str] = []
    for key, val in opts.items():
        if key == "content" and val:
            content_list.append(val)

    threshold = _parse_threshold(opts.get("threshold", "") or "")

    return Rule(
        sid=int(str(sid_val).strip()),
        action=action,
        protocol=proto.lower(),
        src_ip=src_ip,
        src_port=src_port,
        dst_ip=dst_ip,
        dst_port=dst_port,
        msg=opts.get("msg", "Unknown"),
        classtype=opts.get("classtype"),
        content=content_list,
        nocase="nocase" in opts,
        flags=opts.get("flags"),
        threshold=threshold,
        rev=int(str(opts.get("rev", "1")).strip()),
        raw=line,
        source_file=source_file,
    )


def load_rules_from_dir(rules_dir: str) -> List[Rule]:
    """Load all .rules files from a directory."""
    rules: List[Rule] = []
    if not os.path.isdir(rules_dir):
        logger.warning("Rules directory not found: %s", rules_dir)
        return rules

    for fname in sorted(os.listdir(rules_dir)):
        if not fname.endswith(".rules"):
            continue
        fpath = os.path.join(rules_dir, fname)
        try:
            with open(fpath, "r", encoding="utf-8", errors="ignore") as f:
                for lineno, line in enumerate(f, 1):
                    rule = parse_rule_line(line, source_file=fname)
                    if rule:
                        rules.append(rule)
        except OSError as exc:
            logger.error("Failed to read rules file %s: %s", fpath, exc)

    logger.info("Loaded %d rules from %s", len(rules), rules_dir)
    return rules
