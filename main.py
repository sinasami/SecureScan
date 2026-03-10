#!/usr/bin/env python3
"""
SecureScan - Main Orchestration Script (FIXED)
- FIX: sys.path now correctly points to project root so `modules.*` imports work
- FIX: config load errors no longer silently return {} — now logs and uses safe defaults
- FIX: _generate_html_report duration crash fixed via float() cast
- Added: --ports flag (common | full | custom range)
"""

import argparse
import sys
import json
from datetime import datetime
from pathlib import Path

# Ensure project root is in path so `modules.*` imports work regardless of CWD
ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))

try:
    import yaml
    HAS_YAML = True
except ImportError:
    HAS_YAML = False

from modules.logger import SecureScanLogger
from modules.database import SecureScanDatabase
from modules.host_discovery import HostDiscovery
from modules.port_scanner import PortScanner, COMMON_PORTS
from modules.service_detector import ServiceDetector
from modules.vulnerability_analyzer import VulnerabilityAnalyzer
from modules.attack_surface_analyzer import AttackSurfaceAnalyzer
from modules.risk_prioritizer import RiskPrioritizer
from modules.report_generator import ReportGenerator


DEFAULT_CONFIG = {
    "scan_config": {"timeout": 3, "retries": 1, "scan_rate": 100, "max_concurrent": 50},
    "ports": {"common": list(COMMON_PORTS.keys()), "udp": [53, 123, 161]},
    "vulnerability": {"api_rate_limit": 5, "cache_enabled": True, "cache_duration": 86400},
    "logging": {"level": "INFO", "log_file": "logs/securescan.log", "console_logging": True},
    "database": {"path": "db/securescan.db", "wal_mode": True},
}


class SecureScan:
    def __init__(self, config_path: str = "config/targets.yaml"):
        self.config = self._load_config(config_path)

        log_cfg = self.config.get("logging", {})
        self.logger = SecureScanLogger(
            log_level=log_cfg.get("level", "INFO"),
            log_file=log_cfg.get("log_file", "logs/securescan.log"),
            console_logging=log_cfg.get("console_logging", True),
        )

        db_cfg = self.config.get("database", {})
        self.db = SecureScanDatabase(
            db_path=db_cfg.get("path", "db/securescan.db"),
            wal_mode=db_cfg.get("wal_mode", True),
        )

        scan_cfg = self.config.get("scan_config", {})
        self.host_discovery = HostDiscovery(
            timeout=scan_cfg.get("timeout", 5),
            retries=scan_cfg.get("retries", 1),
            logger=self.logger,
        )
        self.port_scanner = PortScanner(
            timeout=scan_cfg.get("timeout", 3),
            max_concurrent=scan_cfg.get("max_concurrent", 50),
            rate_limit=scan_cfg.get("scan_rate", 100),
            logger=self.logger,
        )
        self.service_detector  = ServiceDetector(timeout=5, logger=self.logger)
        vuln_cfg = self.config.get("vulnerability", {})
        self.vuln_analyzer = VulnerabilityAnalyzer(
            api_rate_limit=vuln_cfg.get("api_rate_limit", 5),
            cache_enabled=vuln_cfg.get("cache_enabled", True),
            logger=self.logger,
        )
        self.attack_analyzer  = AttackSurfaceAnalyzer(logger=self.logger)
        self.risk_prioritizer = RiskPrioritizer(logger=self.logger)
        self.report_generator = ReportGenerator(output_dir="reports", logger=self.logger)

        self.logger.info("SecureScan initialized")

    def _load_config(self, path: str) -> dict:
        try:
            if HAS_YAML and Path(path).exists():
                with open(path) as f:
                    cfg = yaml.safe_load(f) or {}
                # Merge with defaults
                for key, val in DEFAULT_CONFIG.items():
                    cfg.setdefault(key, val)
                return cfg
        except Exception as e:
            print(f"[warn] Config load failed ({e}), using defaults")
        return DEFAULT_CONFIG.copy()

    def run_scan(self, targets: list, scan_name: str = None,
                 tcp_ports: list = None, udp_ports: list = None) -> int:
        if not scan_name:
            scan_name = f"Scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"

        ports_cfg  = self.config.get("ports", {})
        tcp_ports  = tcp_ports  or ports_cfg.get("common", list(COMMON_PORTS.keys()))
        udp_ports  = udp_ports  or ports_cfg.get("udp",    [53, 123, 161])

        target_str = ", ".join(targets)
        self.logger.log_scan_start(target_str, "full")

        scan_id = self.db.create_scan(scan_name, target_str, "full", self.config)
        start   = datetime.now()

        try:
            # 1. Host Discovery
            self.logger.info("── Step 1: Host Discovery")
            live_hosts = self.host_discovery.discover_hosts(targets)
            self.logger.info(f"   Found {len(live_hosts)} live host(s)")
            for h in live_hosts:
                self.db.add_host(scan_id, h["ip_address"], h.get("hostname"),
                                 response_time=h.get("response_time"))

            # 2. Port Scanning
            self.logger.info("── Step 2: Port Scanning")
            hosts_in_db = self.db.get_hosts_by_scan(scan_id)
            hid_map = {h["ip_address"]: h["id"] for h in hosts_in_db}

            for host in live_hosts:
                ip  = host["ip_address"]
                hid = hid_map[ip]

                open_tcp = self.port_scanner.scan_tcp_ports(ip, tcp_ports)
                for p in open_tcp:
                    self.db.add_port(hid, p["port_number"], "tcp", "open",
                                     p.get("service_name"), None, p.get("banner"))

                open_udp = self.port_scanner.scan_udp_ports(ip, udp_ports)
                for p in open_udp:
                    self.db.add_port(hid, p["port_number"], "udp", "open",
                                     p.get("service_name"))

            # 3. Service Detection
            self.logger.info("── Step 3: Service Detection")
            for host in hosts_in_db:
                ports = self.db.get_ports_by_host(host["id"])
                self.service_detector.detect_all_services(host["ip_address"], ports)

            # 4. Vulnerability Analysis
            self.logger.info("── Step 4: Vulnerability Analysis")
            all_vulns = []
            for host in hosts_in_db:
                ports = self.db.get_ports_by_host(host["id"])
                for port in ports:
                    vulns = self.vuln_analyzer.analyze_service(
                        host["ip_address"], port["port_number"],
                        port.get("service_name","Unknown"), port.get("service_version")
                    )
                    for v in vulns:
                        self.db.add_vulnerability(
                            port["id"], v.get("cve_id"),
                            v.get("title", v.get("cve_id","?")),
                            v.get("description"), v.get("severity","UNKNOWN"),
                            v.get("cvss_score"), None,
                            v.get("exploit_available", False),
                            None, v.get("remediation"),
                            json.dumps(v.get("references",[]))
                        )
                    all_vulns.extend(vulns)

            # 5. Risk Prioritization
            self.logger.info("── Step 5: Risk Prioritization")
            prioritized = self.risk_prioritizer.prioritize_vulnerabilities(all_vulns, live_hosts)

            # 6. Attack Surface
            self.logger.info("── Step 6: Attack Surface Analysis")
            for host in hosts_in_db:
                ports = self.db.get_ports_by_host(host["id"])
                self.attack_analyzer.analyze_host(host["ip_address"], ports)

            # 7. Finalize
            stats    = self.db.get_vulnerability_stats(scan_id)
            duration = (datetime.now() - start).total_seconds()
            self.db.update_scan_stats(scan_id, len(live_hosts), len(all_vulns),
                                      stats.get("CRITICAL",0), stats.get("HIGH",0),
                                      stats.get("MEDIUM",0), stats.get("LOW",0))
            self.db.update_scan_status(scan_id, "completed", duration)
            self.logger.log_scan_complete(target_str, "full", duration, len(all_vulns))

            print(f"\n✅ Scan complete | ID={scan_id} | {len(live_hosts)} hosts | {len(all_vulns)} vulns | {duration:.1f}s")
            print(f"   Critical={stats.get('CRITICAL',0)} High={stats.get('HIGH',0)} Medium={stats.get('MEDIUM',0)} Low={stats.get('LOW',0)}")
            return scan_id

        except Exception as e:
            self.logger.error(f"Scan failed: {e}")
            self.db.update_scan_status(scan_id, "failed")
            raise

    def export_results(self, scan_id: int, fmt: str = "json") -> str:
        data = self.db.get_full_scan_results(scan_id)
        if fmt == "html":
            return self.report_generator.generate_html_report(data)
        return self.report_generator.generate_json_report(data)


def main():
    parser = argparse.ArgumentParser(description="SecureScan v2.0 — Network Security Assessment")
    parser.add_argument("--target",  help="Single IP")
    parser.add_argument("--network", help="CIDR range (e.g. 192.168.1.0/24)")
    parser.add_argument("--config",  default="config/targets.yaml")
    parser.add_argument("--name",    help="Scan name")
    parser.add_argument("--export",  choices=["json","html"], default="json")
    parser.add_argument("--ports",   default="common",
                        help="Port set: 'common' | 'full' | comma-separated list e.g. 22,80,443")
    args = parser.parse_args()

    targets = []
    if args.target:  targets.append(args.target)
    if args.network: targets.append(args.network)
    if not targets:
        parser.error("Specify --target or --network")

    tcp_ports = None
    if args.ports == "full":
        tcp_ports = list(range(1, 65536))
    elif args.ports != "common":
        try:
            tcp_ports = [int(p) for p in args.ports.split(",")]
        except ValueError:
            parser.error("--ports must be 'common', 'full', or comma-separated integers")

    scanner = SecureScan(config_path=args.config)
    scan_id = scanner.run_scan(targets, scan_name=args.name, tcp_ports=tcp_ports)
    path    = scanner.export_results(scan_id, fmt=args.export)
    print(f"📄 Report: {path}")


if __name__ == "__main__":
    main()
