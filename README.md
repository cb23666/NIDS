[README.md](https://github.com/user-attachments/files/28282811/README.md)


# NIDS — Network Intrusion Detection System

![Python](https://img.shields.io/badge/Python-3.8+-3776AB?style=flat&logo=python&logoColor=white)
![Flask](https://img.shields.io/badge/Flask-3.0-000000?style=flat&logo=flask&logoColor=white)
![Scapy](https://img.shields.io/badge/Scapy-2.5-009688?style=flat)
![License](https://img.shields.io/badge/License-MIT-green?style=flat)

A real-time network intrusion detection system written in Python. Captures live packets, analyzes traffic patterns, detects common attack signatures, logs alerts to disk, and serves a live HTML dashboard — all in a single script.

> **No network access? No problem.** Run `--demo` mode to simulate realistic attack traffic (port scans, brute force, SYN floods) without root privileges or a live network.

---

## Dashboard Preview

```
╔══════════════════════════════════════════════════════════════╗
║  NIDS / Network Intrusion Detection System      ● MONITORING ║
╠══════════════════════════════════════════════════════════════╣
║  PACKETS CAPTURED   DATA ANALYZED   PACKET RATE   ALERTS    ║
║     142,831          198.4 MB         312/s          9       ║
╠══════════════════╦══════════════════╦═════════════════════════╣
║ Protocol Chart   ║  Threat Types    ║  Top Talkers            ║
║  TCP  ████ 78%   ║  Port Scan  ▓▓ 6 ║  45.33.32.156  ████    ║
║  UDP  ██   14%   ║  Brute Force▓  2 ║  185.220.101.x ███     ║
║  ICMP █    8%    ║  SYN Flood  ▓  1 ║  89.234.157.x  ██      ║
╠══════════════════╩══════════════════╩═════════════════════════╣
║ Packet Rate Timeline — last 60s                              ║
║  400 ╷   ╭─╮                                                 ║
║  200 ╷───╯ ╰──────────────────────────────────               ║
╠══════════════════════════════════════════════════════════════╣
║ LIVE THREAT FEED                                             ║
║  15:42:01  Port Scan    HIGH      45.33.32.156  → 10.0.0.5  ║
║  15:41:58  Brute Force  CRITICAL  89.234.157.25 → 10.0.0.3  ║
║  15:41:44  SYN Flood    CRITICAL  162.247.72.20 → 10.0.0.1  ║
╚══════════════════════════════════════════════════════════════╝
```

---

## Features

| Feature | Description |
|---|---|
| **Live Packet Capture** | Reads raw packets from any network interface using Scapy |
| **Port Scan Detection** | Flags any source IP that probes 15+ unique ports within 60 seconds |
| **Brute Force Detection** | Detects rapid SYN attempts against SSH, RDP, FTP, MySQL, and 7 other services |
| **SYN Flood Detection** | Identifies potential DoS attacks — 100+ SYNs from one IP in 10 seconds |
| **ICMP Flood Detection** | Catches ICMP-based ping floods (50+ packets / 10 seconds) |
| **Large Packet Flagging** | Flags oversized packets (≥ 8 KB) that may indicate data exfiltration |
| **Real-time Dashboard** | Auto-updating HTML dashboard with charts, stats, and a live alert feed |
| **Alert Cooldown** | Deduplicates alerts — same threat from same IP re-alerts at most once per minute |
| **File Logging** | All alerts written to `nids_alerts.log` with timestamps and severity levels |
| **Demo Mode** | Simulates realistic attack waves without root access or a live network |

---

## Tech Stack

- **Python 3.8+** — core engine and HTTP server
- **Scapy** — raw packet capture and parsing
- **Flask** — lightweight dashboard web server
- **Server-Sent Events** — real-time push from server to browser (no WebSocket needed)
- **Chart.js** — protocol distribution, threat breakdown, and timeline charts
- **Vanilla JS** — zero frontend framework dependencies

---

## Quick Start

### Option A — Demo mode (recommended for trying it out)

No root. No network. Works on any machine.

```bash
git clone https://github.com/YOUR_USERNAME/nids.git
cd nids
pip install -r requirements.txt
python3 nids.py --demo
```

Open **http://127.0.0.1:5000** — simulated port scans, brute force attempts, and SYN floods will begin appearing within seconds.

### Option B — Live capture

```bash
pip install -r requirements.txt
sudo python3 nids.py
```

Open **http://127.0.0.1:5000** to monitor real traffic on your machine.

---

## Installation

**Requirements:** Python 3.8 or higher

```bash
# 1. Clone the repository
git clone https://github.com/YOUR_USERNAME/nids.git
cd nids

# 2. (Optional) Create a virtual environment
python3 -m venv venv
source venv/bin/activate      # Windows: venv\Scripts\activate

# 3. Install dependencies
pip install -r requirements.txt
```

**Dependencies:**

```
scapy>=2.5.0    # packet capture and parsing
flask>=3.0.0    # dashboard web server
```

---

## Usage

```
python3 nids.py [OPTIONS]

Options:
  -i, --interface IFACE    Network interface to capture on (default: system default)
  --demo                   Run in demo mode with simulated attack traffic (no root required)
  --port PORT              Dashboard port (default: 5000)
  --list-interfaces        Print available network interfaces and exit
  -h, --help               Show this help message and exit
```

**Examples:**

```bash
# Demo mode — simulated traffic, no root needed
python3 nids.py --demo

# Demo on a custom port
python3 nids.py --demo --port 8080

# Live capture on default interface (requires root)
sudo python3 nids.py

# Live capture on a specific interface
sudo python3 nids.py -i en0

# See available interfaces
python3 nids.py --list-interfaces
```

---

## How It Works

### Architecture

```
                        ┌─────────────────────┐
  Network Interface ───▶│   Packet Analyzer   │
  (Scapy sniff)         │                     │
                        │  ┌───────────────┐  │
                        │  │PortScanDetect │  │
                        │  │BruteForceDetct│  │──▶ AlertManager ──▶ nids_alerts.log
                        │  │SYNFloodDetect │  │         │
                        │  │ICMPFloodDetect│  │         │
                        │  └───────────────┘  │         ▼
                        │  Traffic Stats      │    Flask Server
                        └─────────────────────┘         │
                                                         │  SSE (1s push)
                                                         ▼
                                                   Browser Dashboard
```

### Detection Logic

Each detector maintains a **sliding time window** per source IP. No state is stored to disk — everything lives in memory with fixed-size deques to cap memory usage.

| Detector | Window | Threshold | Severity |
|---|---|---|---|
| Port Scan | 60 s | 15 unique destination ports | HIGH |
| Brute Force | 30 s | 8 SYN packets to a single service port | CRITICAL |
| SYN Flood | 10 s | 100 SYN packets | CRITICAL |
| ICMP Flood | 10 s | 50 ICMP packets | HIGH |
| Large Packet | — | Single packet ≥ 8,000 bytes | MEDIUM |

**Brute force monitored ports:** SSH (22), Telnet (23), FTP (21), RDP (3389), VNC (5900), MSSQL (1433), MySQL (3306), PostgreSQL (5432), SMTP (25), POP3 (110), IMAP (143)

### Demo Mode Simulation

Running `--demo` starts a background thread that generates synthetic packets:

- **Background traffic** — randomized TCP/UDP/ICMP packets between fake internal and external IPs to populate the charts
- **Port scans** — waves of 18–30 SYN packets to random ports, every 30–75 seconds
- **Brute force** — bursts of SYN attempts to a randomly chosen service, every 20–55 seconds
- **SYN floods** — 110–150 rapid SYNs, every 55–110 seconds
- **ICMP floods** — 55–80 ICMP packets, every 28–75 seconds
- **Large packets** — randomly injected ~5% of the time

---

## Project Structure

```
nids/
├── nids.py               # Core engine — capture, detection, Flask server, CLI
├── templates/
│   └── dashboard.html    # Single-page dashboard (Chart.js + SSE)
├── requirements.txt
├── nids_alerts.log       # Created at runtime
└── README.md
```

---

## Alert Log Format

All alerts are written to `nids_alerts.log`:

```
2026-05-26 15:42:01 [ERROR]    [Port Scan]   45.33.32.156 -> 10.0.0.5:443  | Port scan: 17 unique ports probed in 60s
2026-05-26 15:41:58 [CRITICAL] [Brute Force] 89.234.157.25 -> 10.0.0.3:22 | Brute force on SSH (port 22): 10 attempts in 30s
2026-05-26 15:41:44 [CRITICAL] [SYN Flood]   162.247.72.20 -> 10.0.0.1:80 | SYN flood: 112 SYNs in 10s (11.2/s)
```

---

## Notes

- **macOS / Linux only** for live capture. Scapy requires raw socket access, which needs `sudo`.
- **Demo mode** runs entirely in userspace — no root, no network, no external calls.
- The dashboard is served on `127.0.0.1` (localhost only) by default. Do not expose it on a public interface without adding authentication.
- Packet payload content is never read or stored — only IP/TCP/UDP headers and packet sizes are inspected.

---

## License

MIT — see [LICENSE](LICENSE) for details.
