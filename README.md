# IntelliGuard — AI-Powered Intrusion Detection System

```
  ██╗███╗   ██╗████████╗███████╗██╗     ██╗     ██╗ ██████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗
  ██║████╗  ██║╚══██╔══╝██╔════╝██║     ██║     ██║██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗
  ██║██╔██╗ ██║   ██║   █████╗  ██║     ██║     ██║██║  ███╗██║   ██║███████║██████╔╝██║  ██║
  ██║██║╚██╗██║   ██║   ██╔══╝  ██║     ██║     ██║██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║
  ██║██║ ╚████║   ██║   ███████╗███████╗███████╗██║╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝
  ╚═╝╚═╝  ╚═══╝   ╚═╝   ╚══════╝╚══════╝╚══════╝╚═╝ ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝
```

**A fully working AI-powered Network Intrusion Detection System with real-time dashboard, ML-based classification, signature rules, threat logging, and analytics.**

---

## Features

| Feature | Description |
|---|---|
| **AI Detection** | Random Forest + Isolation Forest trained on 20,000 synthetic network flows |
| **12 Attack Classes** | SQL Injection, DDoS (SYN/UDP), Port Scan, Brute Force, Lateral Movement, Data Exfiltration, DNS Tunneling, XSS, ARP Spoofing |
| **Rule Engine** | 8 signature-based rules that work alongside the ML model |
| **Real-time Dashboard** | Live threat feed, traffic chart, AI analysis panel via WebSocket |
| **Reports Page** | Threat analytics, severity breakdown, top IPs, rule hit counts |
| **Rules Page** | View all detection rules, AI model features and attack classes |
| **Threat Logging** | Every threat saved to JSON + CSV in the `logs/` folder |
| **REST API** | Full API for threats, stats, traffic, analysis, block IP |
| **Custom Packet Analysis** | Analyze any packet manually via the dashboard |
| **Simulation Mode** | Realistic traffic simulation with periodic attack injection (no root needed) |
| **Real Packet Capture** | Optional scapy-based live capture (requires root/admin) |

---

## Quick Start

### Windows
```
Double-click: run_windows.bat
```

### Linux / macOS
```bash
chmod +x run_linux_mac.sh
./run_linux_mac.sh
```

Then open your browser at: **http://127.0.0.1:5000**

---

## Manual Setup

```bash
# 1. Create virtual environment
python -m venv venv

# 2. Activate
# Windows:
venv\Scripts\activate
# Linux/Mac:
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Run
python app.py
```

### Options
```
python app.py --host 0.0.0.0 --port 8080   # custom host/port
python app.py --train                        # force retrain AI model
python app.py --debug                        # enable Flask debug mode
```

---

## Project Structure

```
intelliguard/
├── app.py                      # Main entry point
├── requirements.txt            # Python dependencies
├── run_windows.bat             # Windows one-click launcher
├── run_linux_mac.sh            # Linux/Mac one-click launcher
│
├── backend/
│   ├── __init__.py
│   ├── server.py               # Flask app + REST API + WebSocket
│   ├── ml_engine.py            # AI model (Random Forest + Isolation Forest)
│   ├── packet_analyzer.py      # Traffic simulator + real capture
│   ├── rule_engine.py          # Signature-based detection rules
│   └── threat_logger.py        # JSON + CSV threat persistence
│
├── frontend/
│   ├── index.html              # Main dashboard
│   ├── reports.html            # Analytics & reports
│   ├── rules.html              # Rules & model info
│   └── static/
│       ├── css/
│       │   ├── style.css       # Main styles
│       │   └── reports.css     # Reports/rules styles
│       └── js/
│           └── app.js          # Frontend logic + WebSocket client
│
├── models/                     # Auto-created — saved AI models
│   ├── ids_model.joblib
│   ├── scaler.joblib
│   ├── encoder.joblib
│   └── anomaly.joblib
│
└── logs/                       # Auto-created — threat logs
    ├── threats_YYYYMMDD_HHMMSS.json
    └── threats_YYYYMMDD_HHMMSS.csv
```

---

## REST API Reference

| Endpoint | Method | Description |
|---|---|---|
| `/api/threats` | GET | List threats (params: `severity`, `limit`) |
| `/api/threats/<id>` | GET | Get single threat by ID |
| `/api/stats` | GET | Live system statistics |
| `/api/traffic` | GET | 24-hour traffic data |
| `/api/analyze` | POST | Analyze a packet with AI |
| `/api/model` | GET | AI model information |
| `/api/rules` | GET | Detection rules & hit counts |
| `/api/block_ip` | POST | Block an IP address |
| `/api/clear_threats` | POST | Clear the threat log |
| `/api/system` | GET | CPU, memory, network stats |
| `/api/report` | GET | Full analytics report |
| `/api/logs` | GET | List saved log files |

### Example: Analyze a Packet
```bash
curl -X POST http://localhost:5000/api/analyze \
  -H "Content-Type: application/json" \
  -d '{
    "packet_size": 60,
    "ttl": 32,
    "protocol_tcp": 1,
    "flags_syn": 1,
    "flags_ack": 0,
    "packets_per_second": 5000,
    "payload_entropy": 0.4,
    "dst_port": 80,
    "src_port": 54321,
    "payload_length": 0,
    "bytes_per_second": 300000,
    "connection_duration": 0.1,
    "same_src_count": 1,
    "same_dst_count": 5000,
    "unique_ports_scanned": 1,
    "failed_auth_count": 0,
    "protocol_udp": 0,
    "protocol_icmp": 0
  }'
```

---

## AI Model Details

- **Algorithm**: Random Forest Classifier (100 trees) + Isolation Forest (anomaly detection)
- **Training data**: 20,000 synthetic network flows generated with realistic feature distributions
- **Features (20)**: packet_size, ttl, protocol flags, port numbers, SYN/ACK/FIN/RST flags, payload_length, packets_per_second, bytes_per_second, connection_duration, connection counts, unique_ports_scanned, failed_auth_count, payload_entropy
- **Accuracy**: ~98.7% on test set
- **Model files**: saved in `models/` directory, reloaded on startup

### Attack Classes Detected
1. NORMAL
2. SQL_INJECTION
3. XSS
4. DDOS_SYN_FLOOD
5. DDOS_UDP_FLOOD
6. PORT_SCAN
7. BRUTE_FORCE_SSH
8. BRUTE_FORCE_HTTP
9. LATERAL_MOVEMENT
10. DATA_EXFILTRATION
11. DNS_TUNNELING
12. ARP_SPOOFING

---

## Requirements
- Python 3.9+
- Internet connection (first run, for font CDN)
- ~200 MB disk space for dependencies
- No root/admin required (simulation mode)

---

## License
MIT License — Free for academic and personal use.

**Built for educational purposes. IntelliGuard demonstrates real ML-based network security concepts.**
