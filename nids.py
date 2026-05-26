#!/usr/bin/env python3
"""
Network Intrusion Detection System (NIDS)

Usage:
    sudo python3 nids.py                  # Live capture on default interface
    sudo python3 nids.py -i eth0          # Specific interface
    python3 nids.py --demo                # Demo mode (no root required)
    sudo python3 nids.py --port 8080      # Custom dashboard port
    python3 nids.py --list-interfaces     # List available interfaces

Requirements:
    pip install scapy flask
"""

import argparse
import json
import logging
import os
import random
import sys
import time
import threading
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, asdict, field
from datetime import datetime
from typing import Dict, List, Optional, Tuple

# ─── Optional dependencies ───────────────────────────────────────────────────

try:
    from scapy.all import sniff, IP, TCP, UDP, ICMP, get_if_list
    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

try:
    from flask import Flask, render_template, jsonify, Response, request
    import logging as _flog
    _flog.getLogger("werkzeug").setLevel(_flog.ERROR)
    FLASK_AVAILABLE = True
except ImportError:
    FLASK_AVAILABLE = False

# ─── Constants ───────────────────────────────────────────────────────────────

VERSION = "1.0.0"
DASHBOARD_HOST = "127.0.0.1"
DASHBOARD_PORT = 5000
LOG_FILE = "nids_alerts.log"
MAX_ALERTS_MEMORY = 500
ALERT_COOLDOWN = 60          # seconds between repeated alerts for same src/type

PORT_SCAN_WINDOW     = 60    # seconds
PORT_SCAN_THRESHOLD  = 15    # unique destination ports

BRUTE_WINDOW         = 30    # seconds
BRUTE_THRESHOLD      = 8     # SYN attempts to a single service port

SYN_FLOOD_WINDOW     = 10    # seconds
SYN_FLOOD_THRESHOLD  = 100   # SYN packets

ICMP_FLOOD_WINDOW    = 10    # seconds
ICMP_FLOOD_THRESHOLD = 50    # ICMP packets

LARGE_PKT_THRESHOLD  = 8000  # bytes

BRUTE_TARGETS: Dict[int, str] = {
    22: "SSH", 23: "Telnet", 21: "FTP", 3389: "RDP",
    5900: "VNC", 1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL",
    25: "SMTP", 110: "POP3", 143: "IMAP",
}

# ─── Data Model ──────────────────────────────────────────────────────────────

@dataclass
class Alert:
    id: str
    timestamp: str
    threat_type: str
    severity: str          # CRITICAL · HIGH · MEDIUM · LOW
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    description: str
    details: dict = field(default_factory=dict)


# ─── Detectors ───────────────────────────────────────────────────────────────

class PortScanDetector:
    def __init__(self):
        self._data: Dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        self._lock = threading.Lock()

    def process(self, src_ip: str, dst_port: int, ts: float) -> Optional[dict]:
        with self._lock:
            q = self._data[src_ip]
            cutoff = ts - PORT_SCAN_WINDOW
            q.append((ts, dst_port))
            while q and q[0][0] < cutoff:
                q.popleft()
            unique = {p for _, p in q}
            if len(unique) >= PORT_SCAN_THRESHOLD:
                return {"unique_ports": len(unique),
                        "sample_ports": sorted(unique)[:10],
                        "window": PORT_SCAN_WINDOW}
        return None


class BruteForceDetector:
    def __init__(self):
        self._data: Dict[Tuple, deque] = defaultdict(lambda: deque(maxlen=200))
        self._lock = threading.Lock()

    def process(self, src_ip: str, dst_port: int, is_syn: bool, ts: float) -> Optional[dict]:
        if not is_syn or dst_port not in BRUTE_TARGETS:
            return None
        with self._lock:
            key = (src_ip, dst_port)
            q = self._data[key]
            cutoff = ts - BRUTE_WINDOW
            q.append(ts)
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= BRUTE_THRESHOLD:
                return {"service": BRUTE_TARGETS[dst_port],
                        "attempts": len(q),
                        "window": BRUTE_WINDOW,
                        "port": dst_port}
        return None


class SYNFloodDetector:
    def __init__(self):
        self._data: Dict[str, deque] = defaultdict(lambda: deque(maxlen=1000))
        self._lock = threading.Lock()

    def process(self, src_ip: str, is_syn: bool, ts: float) -> Optional[dict]:
        if not is_syn:
            return None
        with self._lock:
            q = self._data[src_ip]
            cutoff = ts - SYN_FLOOD_WINDOW
            q.append(ts)
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= SYN_FLOOD_THRESHOLD:
                return {"count": len(q),
                        "window": SYN_FLOOD_WINDOW,
                        "rate": round(len(q) / SYN_FLOOD_WINDOW, 1)}
        return None


class ICMPFloodDetector:
    def __init__(self):
        self._data: Dict[str, deque] = defaultdict(lambda: deque(maxlen=500))
        self._lock = threading.Lock()

    def process(self, src_ip: str, ts: float) -> Optional[dict]:
        with self._lock:
            q = self._data[src_ip]
            cutoff = ts - ICMP_FLOOD_WINDOW
            q.append(ts)
            while q and q[0] < cutoff:
                q.popleft()
            if len(q) >= ICMP_FLOOD_THRESHOLD:
                return {"count": len(q),
                        "window": ICMP_FLOOD_WINDOW,
                        "rate": round(len(q) / ICMP_FLOOD_WINDOW, 1)}
        return None


# ─── Alert Manager ───────────────────────────────────────────────────────────

class AlertManager:
    def __init__(self, log_file: str = LOG_FILE):
        self._alerts: deque = deque(maxlen=MAX_ALERTS_MEMORY)
        self._new: deque = deque()
        self._lock = threading.Lock()
        self.total = 0
        self._setup_logging(log_file)

    def _setup_logging(self, log_file: str):
        self._logger = logging.getLogger("nids")
        self._logger.setLevel(logging.DEBUG)
        if self._logger.handlers:
            return
        fh = logging.FileHandler(log_file)
        fh.setLevel(logging.DEBUG)
        ch = logging.StreamHandler(sys.stdout)
        ch.setLevel(logging.WARNING)
        fmt = logging.Formatter("%(asctime)s [%(levelname)s] %(message)s", "%Y-%m-%d %H:%M:%S")
        fh.setFormatter(fmt)
        ch.setFormatter(fmt)
        self._logger.addHandler(fh)
        self._logger.addHandler(ch)

    def add(self, alert: Alert):
        with self._lock:
            self._alerts.append(alert)
            self._new.append(alert)
            self.total += 1
        level_map = {"CRITICAL": 50, "HIGH": 40, "MEDIUM": 30, "LOW": 20}
        self._logger.log(
            level_map.get(alert.severity, 20),
            f"[{alert.threat_type}] {alert.src_ip} -> "
            f"{alert.dst_ip}:{alert.dst_port} | {alert.description}",
        )

    def get_recent(self, n: int = 100) -> list:
        with self._lock:
            return [asdict(a) for a in list(self._alerts)[-n:]]

    def get_new_and_clear(self) -> list:
        with self._lock:
            result = [asdict(a) for a in self._new]
            self._new.clear()
            return result


# ─── Packet Analyzer ─────────────────────────────────────────────────────────

class PacketAnalyzer:
    def __init__(self, alert_mgr: AlertManager):
        self.am = alert_mgr
        self._port_scan   = PortScanDetector()
        self._brute_force = BruteForceDetector()
        self._syn_flood   = SYNFloodDetector()
        self._icmp_flood  = ICMPFloodDetector()

        self._lock      = threading.Lock()
        self._cd_lock   = threading.Lock()
        self._start     = time.time()
        self._cooldowns: Dict[str, float] = {}

        # Counters
        self.total_packets = 0
        self.total_bytes   = 0
        self.proto_counts: Dict[str, int] = defaultdict(int)
        self.threat_counts: Dict[str, int] = defaultdict(int)
        self.talkers: Dict[str, int] = defaultdict(int)

        # Rate / timeline tracking
        self._pkt_times: deque   = deque(maxlen=2000)
        self._byte_times: deque  = deque(maxlen=2000)
        self._timeline: deque    = deque(maxlen=60)
        self._last_sample        = time.time()
        self._count_since_sample = 0

    # ── public API ────────────────────────────────────────────────────────────

    def process(self, pkt):
        """Entry point for live scapy packets."""
        if not pkt.haslayer(IP):
            return
        is_tcp  = pkt.haslayer(TCP)
        is_icmp = pkt.haslayer(ICMP)
        self._process(
            src_ip    = pkt[IP].src,
            dst_ip    = pkt[IP].dst,
            pkt_len   = len(pkt),
            proto     = "TCP" if is_tcp else ("UDP" if pkt.haslayer(UDP) else ("ICMP" if is_icmp else "OTHER")),
            is_tcp    = is_tcp,
            is_icmp   = is_icmp,
            src_port  = (pkt[TCP].sport if is_tcp else (pkt[UDP].sport if pkt.haslayer(UDP) else 0)),
            dst_port  = (pkt[TCP].dport if is_tcp else (pkt[UDP].dport if pkt.haslayer(UDP) else 0)),
            tcp_flags = (pkt[TCP].flags if is_tcp else 0),
        )

    def process_simulated(self, src_ip: str, dst_ip: str, pkt_len: int, proto: str,
                           src_port: int, dst_port: int, tcp_flags: int = 0x18):
        """Entry point for demo simulator packets."""
        self._process(src_ip, dst_ip, pkt_len, proto,
                      proto == "TCP", proto == "ICMP",
                      src_port, dst_port, tcp_flags)

    def get_stats(self) -> dict:
        now = time.time()
        with self._lock:
            window = 5.0
            cutoff = now - window
            pps = sum(1 for t in self._pkt_times if t >= cutoff) / window
            bps = sum(b for t, b in self._byte_times if t >= cutoff) / window
            top = sorted(self.talkers.items(), key=lambda x: x[1], reverse=True)[:10]
            timeline = [{"ts": round(ts - self._start, 1), "pps": n}
                        for ts, n in self._timeline]
            return {
                "total_packets":  self.total_packets,
                "total_bytes":    self.total_bytes,
                "total_alerts":   self.am.total,
                "packets_per_sec": round(pps, 1),
                "bytes_per_sec":   round(bps, 0),
                "uptime":          int(now - self._start),
                "protocol_counts": dict(self.proto_counts),
                "threat_counts":   dict(self.threat_counts),
                "top_talkers":     dict(top),
                "timeline":        timeline,
            }

    # ── internals ────────────────────────────────────────────────────────────

    def _can_alert(self, key: str) -> bool:
        now = time.time()
        with self._cd_lock:
            if now - self._cooldowns.get(key, 0) >= ALERT_COOLDOWN:
                self._cooldowns[key] = now
                return True
        return False

    def _fire(self, threat_type: str, severity: str, src_ip: str, dst_ip: str,
              src_port: int, dst_port: int, desc: str, details: dict, cd_key: str):
        if not self._can_alert(cd_key):
            return
        alert = Alert(
            id=uuid.uuid4().hex[:8],
            timestamp=datetime.now().isoformat(timespec="seconds"),
            threat_type=threat_type,
            severity=severity,
            src_ip=src_ip, dst_ip=dst_ip,
            src_port=src_port, dst_port=dst_port,
            description=desc, details=details,
        )
        self.am.add(alert)
        with self._lock:
            self.threat_counts[threat_type] += 1

    def _process(self, src_ip: str, dst_ip: str, pkt_len: int, proto: str,
                 is_tcp: bool, is_icmp: bool, src_port: int, dst_port: int, tcp_flags: int):
        if src_ip.startswith("127.") or dst_ip.startswith("127."):
            return

        now    = time.time()
        is_syn = is_tcp and bool(tcp_flags & 0x02) and not bool(tcp_flags & 0x10)

        with self._lock:
            self.total_packets += 1
            self.total_bytes   += pkt_len
            self.proto_counts[proto] += 1
            self.talkers[src_ip]     += 1
            self._pkt_times.append(now)
            self._byte_times.append((now, pkt_len))
            self._count_since_sample += 1
            if now - self._last_sample >= 1.0:
                self._timeline.append((now, self._count_since_sample))
                self._count_since_sample = 0
                self._last_sample = now

        # ── Port Scan ──
        if is_tcp:
            r = self._port_scan.process(src_ip, dst_port, now)
            if r:
                self._fire("Port Scan", "HIGH", src_ip, dst_ip, src_port, dst_port,
                           f"Port scan: {r['unique_ports']} unique ports probed in {r['window']}s",
                           r, f"SCAN:{src_ip}")

        # ── Brute Force ──
        if is_tcp:
            r = self._brute_force.process(src_ip, dst_port, is_syn, now)
            if r:
                self._fire("Brute Force", "CRITICAL", src_ip, dst_ip, src_port, dst_port,
                           f"Brute force on {r['service']} (port {r['port']}): "
                           f"{r['attempts']} attempts in {r['window']}s",
                           r, f"BRUTE:{src_ip}:{dst_port}")

        # ── SYN Flood ──
        if is_tcp:
            r = self._syn_flood.process(src_ip, is_syn, now)
            if r:
                self._fire("SYN Flood", "CRITICAL", src_ip, dst_ip, src_port, dst_port,
                           f"SYN flood: {r['count']} SYNs in {r['window']}s ({r['rate']}/s)",
                           r, f"SYNFLOOD:{src_ip}")

        # ── ICMP Flood ──
        if is_icmp:
            r = self._icmp_flood.process(src_ip, now)
            if r:
                self._fire("ICMP Flood", "HIGH", src_ip, dst_ip, 0, 0,
                           f"ICMP flood: {r['count']} packets in {r['window']}s ({r['rate']}/s)",
                           r, f"ICMPFLOOD:{src_ip}")

        # ── Oversized Packet ──
        if pkt_len >= LARGE_PKT_THRESHOLD:
            self._fire("Large Packet", "MEDIUM", src_ip, dst_ip, src_port, dst_port,
                       f"Oversized packet: {pkt_len} bytes (threshold {LARGE_PKT_THRESHOLD})",
                       {"size": pkt_len, "threshold": LARGE_PKT_THRESHOLD},
                       f"LARGE:{src_ip}:{dst_port}")


# ─── Demo Simulator ──────────────────────────────────────────────────────────

class DemoSimulator:
    """Generates realistic fake traffic so the dashboard can be explored without root."""

    _INTERNAL = [f"192.168.1.{i}" for i in range(2, 25)]
    _EXTERNAL = [
        "45.33.32.156",   "192.241.145.30",  "104.131.186.241", "198.20.69.74",
        "185.220.101.42", "89.234.157.254",  "162.247.72.201",  "94.230.208.134",
        "178.73.215.171", "171.25.193.77",   "23.129.64.131",   "199.87.154.255",
        "77.109.139.87",  "46.166.148.142",  "62.102.148.67",   "5.196.174.18",
        "193.169.252.32", "176.10.99.200",   "130.185.250.3",   "209.141.45.69",
    ]
    _COMMON_PORTS = [80, 443, 8080, 8443, 53, 123, 22, 3306, 5432, 25, 110, 3389]

    def __init__(self, analyzer: PacketAnalyzer):
        self._a = analyzer
        self._stop = threading.Event()
        self._t = threading.Thread(target=self._run, daemon=True, name="demo-sim")

    def start(self):
        self._t.start()

    def stop(self):
        self._stop.set()

    def _src(self, external: bool = False) -> str:
        pool = self._EXTERNAL if external else (self._INTERNAL + self._EXTERNAL)
        return random.choice(pool)

    def _dst(self) -> str:
        return random.choice(self._INTERNAL)

    def _pkt(self, src: str, dst: str, proto: str,
             sport: int, dport: int, size: int, syn: bool = False):
        flags = 0x02 if syn else 0x18
        self._a.process_simulated(src, dst, size, proto, sport, dport, flags)

    def _run(self):
        # Schedule attacks so they come in waves
        schedule = {
            "port_scan":   time.time() + random.uniform(5,  12),
            "brute_force": time.time() + random.uniform(8,  18),
            "syn_flood":   time.time() + random.uniform(18, 35),
            "icmp_flood":  time.time() + random.uniform(12, 25),
        }

        while not self._stop.is_set():
            now = time.time()

            # ── background traffic ──────────────────────────────────────────
            for _ in range(random.randint(5, 18)):
                proto = random.choices(["TCP", "TCP", "UDP", "ICMP"], weights=[5, 3, 2, 1])[0]
                src   = self._src()
                dst   = self._dst()
                sport = random.randint(1024, 65535)
                dport = random.choice(self._COMMON_PORTS)
                size  = random.randint(60, 1500)
                self._pkt(src, dst, proto, sport, dport, size)

            # ── port scan ────────────────────────────────────────────────────
            if now >= schedule["port_scan"]:
                attacker = self._src(external=True)
                target   = self._dst()
                ports    = random.sample(range(1, 65536), PORT_SCAN_THRESHOLD + random.randint(3, 15))
                print(f"  [DEMO] Port scan:   {attacker} → {target}  ({len(ports)} ports)")
                for p in ports:
                    if self._stop.is_set(): return
                    self._pkt(attacker, target, "TCP", random.randint(1024, 65535), p, 60, syn=True)
                schedule["port_scan"] = now + random.uniform(30, 75)

            # ── brute force ──────────────────────────────────────────────────
            if now >= schedule["brute_force"]:
                attacker = self._src(external=True)
                target   = self._dst()
                dport    = random.choice(list(BRUTE_TARGETS.keys()))
                count    = BRUTE_THRESHOLD + random.randint(2, 10)
                print(f"  [DEMO] Brute force: {attacker} → {target}:{dport}"
                      f" ({BRUTE_TARGETS[dport]}, {count} attempts)")
                for _ in range(count):
                    if self._stop.is_set(): return
                    self._pkt(attacker, target, "TCP", random.randint(1024, 65535), dport, 60, syn=True)
                schedule["brute_force"] = now + random.uniform(20, 55)

            # ── SYN flood ────────────────────────────────────────────────────
            if now >= schedule["syn_flood"]:
                attacker = self._src(external=True)
                target   = self._dst()
                count    = SYN_FLOOD_THRESHOLD + random.randint(10, 50)
                print(f"  [DEMO] SYN flood:   {attacker} → {target}  ({count} SYNs)")
                for _ in range(count):
                    if self._stop.is_set(): return
                    self._pkt(attacker, target, "TCP",
                              random.randint(1024, 65535),
                              random.choice([80, 443, 8080]), 60, syn=True)
                schedule["syn_flood"] = now + random.uniform(55, 110)

            # ── ICMP flood ───────────────────────────────────────────────────
            if now >= schedule["icmp_flood"]:
                attacker = self._src(external=True)
                target   = self._dst()
                count    = ICMP_FLOOD_THRESHOLD + random.randint(5, 30)
                print(f"  [DEMO] ICMP flood:  {attacker} → {target}  ({count} packets)")
                for _ in range(count):
                    if self._stop.is_set(): return
                    self._pkt(attacker, target, "ICMP", 0, 0, 64)
                schedule["icmp_flood"] = now + random.uniform(28, 75)

            # ── occasional large packets ─────────────────────────────────────
            if random.random() < 0.04:
                src  = self._src(external=True)
                dst  = self._dst()
                size = random.randint(LARGE_PKT_THRESHOLD, 65000)
                self._pkt(src, dst, "TCP", random.randint(1024, 65535), 443, size)

            time.sleep(0.1)


# ─── Flask Application ───────────────────────────────────────────────────────

def create_app(analyzer: PacketAnalyzer, alert_mgr: AlertManager) -> "Flask":
    app = Flask(__name__, template_folder="templates")
    app.config["TEMPLATES_AUTO_RELOAD"] = True

    @app.route("/")
    def index():
        return render_template("dashboard.html", version=VERSION)

    @app.route("/api/stats")
    def api_stats():
        return jsonify(analyzer.get_stats())

    @app.route("/api/alerts")
    def api_alerts():
        n = request.args.get("n", 100, type=int)
        return jsonify(alert_mgr.get_recent(n))

    @app.route("/stream")
    def stream():
        """Server-Sent Events endpoint for real-time updates."""
        def generate():
            while True:
                payload = json.dumps({
                    "alerts": alert_mgr.get_new_and_clear(),
                    "stats":  analyzer.get_stats(),
                })
                yield f"data: {payload}\n\n"
                time.sleep(1)

        return Response(
            generate(),
            mimetype="text/event-stream",
            headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
        )

    return app


# ─── NIDS Orchestrator ───────────────────────────────────────────────────────

class NIDS:
    def __init__(self, interface: Optional[str], demo: bool, port: int):
        self.interface  = interface
        self.demo       = demo
        self.port       = port
        self.alert_mgr  = AlertManager()
        self.analyzer   = PacketAnalyzer(self.alert_mgr)
        self._simulator = None

    def start(self):
        if not FLASK_AVAILABLE:
            sys.exit("Flask is required.  Install with:  pip install flask")

        if self.demo:
            self._simulator = DemoSimulator(self.analyzer)
            self._simulator.start()
            mode_str = "Demo (simulated traffic — no root required)"
        else:
            if not SCAPY_AVAILABLE:
                sys.exit("Scapy is required for live capture.  Install with:  pip install scapy")
            if os.geteuid() != 0:
                sys.exit(
                    "Live packet capture requires root.\n"
                    "  Run:  sudo python3 nids.py\n"
                    "  Or:   python3 nids.py --demo"
                )
            threading.Thread(target=self._capture, daemon=True, name="capture").start()
            iface = self.interface or "default"
            mode_str = f"Live capture on {iface}"

        app = create_app(self.analyzer, self.alert_mgr)

        bar = "=" * 54
        print(f"\n{bar}")
        print(f"  NIDS v{VERSION}  —  Network Intrusion Detection System")
        print(bar)
        print(f"  Dashboard : http://{DASHBOARD_HOST}:{self.port}")
        print(f"  Mode      : {mode_str}")
        print(f"  Log file  : {LOG_FILE}")
        print(f"  Press Ctrl+C to stop")
        print(f"{bar}\n")

        try:
            app.run(host=DASHBOARD_HOST, port=self.port, threaded=True, debug=False, use_reloader=False)
        except KeyboardInterrupt:
            print("\n[NIDS] Shutting down…")
            if self._simulator:
                self._simulator.stop()

    def _capture(self):
        print(f"[NIDS] Capturing on {self.interface or 'default interface'} …")
        try:
            sniff(iface=self.interface, prn=self.analyzer.process, store=False, filter="ip")
        except Exception as exc:
            print(f"[NIDS] Capture error: {exc}", file=sys.stderr)


# ─── CLI Entry Point ─────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="Network Intrusion Detection System",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=(
            "Examples:\n"
            "  sudo python3 nids.py                  live capture\n"
            "  sudo python3 nids.py -i en0           specific interface\n"
            "  python3 nids.py --demo                demo (no root needed)\n"
            "  python3 nids.py --demo --port 8080    demo on custom port\n"
        ),
    )
    parser.add_argument("-i", "--interface", metavar="IFACE",
                        help="Network interface for live capture")
    parser.add_argument("--demo", action="store_true",
                        help="Run demo mode with simulated attacks (no root)")
    parser.add_argument("--port", type=int, default=DASHBOARD_PORT,
                        help=f"Dashboard port (default: {DASHBOARD_PORT})")
    parser.add_argument("--list-interfaces", action="store_true",
                        help="List available network interfaces and exit")

    args = parser.parse_args()

    if args.list_interfaces:
        if not SCAPY_AVAILABLE:
            sys.exit("scapy is required to list interfaces: pip install scapy")
        for iface in get_if_list():
            print(f"  {iface}")
        sys.exit(0)

    NIDS(interface=args.interface, demo=args.demo, port=args.port).start()


if __name__ == "__main__":
    main()
