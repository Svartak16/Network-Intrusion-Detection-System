# NIDS — Network Intrusion Detection System

A full-stack, production-grade Network Intrusion Detection System built with:

- **Backend**: Python 3.11+ / FastAPI / WebSockets / Scapy / SQLite
- **Frontend**: React 18 / TypeScript / Recharts / Tailwind CSS
- **Engine**: Suricata-compatible rule parser + custom packet inspector
- **Alerting**: Real-time WebSocket push + REST API
- **Response**: Automatic IP blocking via iptables / pfctl

---

## Architecture

```
nids/
├── backend/
│   ├── main.py              # FastAPI app entry point
│   ├── engine.py            # Packet capture & analysis engine
│   ├── rules.py             # Suricata rule parser
│   ├── detector.py          # Threat detection logic
│   ├── responder.py         # Auto-response (block/alert)
│   ├── database.py          # SQLite ORM (SQLAlchemy)
│   ├── models.py            # Pydantic + DB models
│   └── websocket.py         # Real-time WebSocket manager
├── frontend/
│   ├── src/
│   │   ├── App.tsx
│   │   ├── components/      # Reusable UI components
│   │   ├── pages/           # Dashboard, Alerts, Rules, Response
│   │   ├── hooks/           # useWebSocket, useAlerts, useMetrics
│   │   └── utils/           # API client, formatters
│   └── package.json
├── config/
│   ├── nids.yaml            # Main configuration
│   └── logging.yaml         # Logging configuration
├── rules/
│   ├── emerging-threats.rules
│   └── custom.rules
├── tests/
│   ├── test_engine.py
│   ├── test_rules.py
│   └── test_api.py
└── docker-compose.yml
```

---

## Quick Start

### Prerequisites
- Python 3.11+
- Node.js 18+
- libpcap-dev (Linux) or Npcap (Windows)
- Optional: Docker & Docker Compose

### Option 1 — Docker (recommended)

```bash
docker-compose up --build
```

Open http://localhost:3000

### Option 2 — Manual

**Backend:**
```bash
cd backend
python -m venv venv
source venv/bin/activate        # Windows: venv\Scripts\activate
pip install -r requirements.txt
# Run with sudo for raw packet capture
sudo python main.py
```

**Frontend:**
```bash
cd frontend
npm install
npm run dev
```

---

## Configuration

Edit `config/nids.yaml`:

```yaml
capture:
  interface: eth0        # Network interface to monitor
  promiscuous: true      # Enable promiscuous mode
  bpf_filter: ""         # BPF filter (e.g. "not port 22")

detection:
  rules_dir: ./rules
  threshold_window: 60   # seconds for threshold counting

response:
  auto_block: true       # Auto-block critical threats
  block_duration: 3600   # Block for 1 hour (0 = permanent)
  notify_email: ""       # Optional email alerts

database:
  path: ./nids.db
  retention_days: 30
```

---

## API Reference

| Method | Endpoint | Description |
|--------|----------|-------------|
| GET | `/api/alerts` | List alerts (paginated) |
| GET | `/api/alerts/{id}` | Alert detail |
| POST | `/api/alerts/{id}/acknowledge` | Acknowledge alert |
| GET | `/api/metrics` | Live metrics snapshot |
| GET | `/api/rules` | List detection rules |
| POST | `/api/rules/{id}/toggle` | Enable/disable rule |
| GET | `/api/blocked` | Blocked IPs list |
| POST | `/api/blocked` | Manually block IP |
| DELETE | `/api/blocked/{ip}` | Unblock IP |
| WS | `/ws/live` | Real-time event stream |

---

## Detection Rules

Rules follow Suricata syntax:

```
alert tcp any any -> $HOME_NET 22 (
  msg:"SSH Brute Force";
  flags:S;
  threshold: type threshold, track by_src, count 5, seconds 60;
  sid:1000001;
  rev:1;
)
```

Add custom rules to `rules/custom.rules`.

---

## Running Tests

```bash
cd backend
pytest tests/ -v
```

---

## Security Notes

- Raw packet capture requires root/administrator privileges
- In production, use `CAP_NET_RAW` capability instead of full root
- The REST API should be placed behind an authenticated reverse proxy
- Rotate the `SECRET_KEY` in `config/nids.yaml` before deployment
