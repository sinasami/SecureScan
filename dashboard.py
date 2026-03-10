"""
SecureScan Dashboard — FastAPI Backend (NEW)
Provides REST API + Server-Sent Events for the React UI.

Run:  uvicorn dashboard:app --host 0.0.0.0 --port 8080 --reload
"""

import sys
import json
import asyncio
from pathlib import Path
from datetime import datetime
from typing import Optional, List

sys.path.insert(0, str(Path(__file__).parent))

from fastapi import FastAPI, BackgroundTasks, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse, FileResponse
from pydantic import BaseModel

from modules.logger import SecureScanLogger
from modules.database import SecureScanDatabase
from modules.host_discovery import HostDiscovery
from modules.port_scanner import PortScanner
from modules.service_detector import ServiceDetector
from modules.vulnerability_analyzer import VulnerabilityAnalyzer
from modules.attack_surface_analyzer import AttackSurfaceAnalyzer
from modules.risk_prioritizer import RiskPrioritizer
from modules.report_generator import ReportGenerator

# ── Init ───────────────────────────────────────────────────────────────────
logger = SecureScanLogger(log_file="logs/dashboard.log", console_logging=True)
db     = SecureScanDatabase(db_path="db/securescan.db")

app = FastAPI(title="SecureScan API", version="2.0.0")
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

# Track active scan SSE queues: scan_id → asyncio.Queue
_sse_queues: dict = {}


# ── Request Models ─────────────────────────────────────────────────────────
class ScanRequest(BaseModel):
    targets: List[str]
    scan_name: Optional[str] = None
    tcp_ports: Optional[List[int]] = None
    udp_ports: Optional[List[int]] = [53, 123, 161]
    scan_rate: int = 100
    timeout: int = 3


# ── Helpers ────────────────────────────────────────────────────────────────
async def _emit(scan_id: int, type_: str, msg: str):
    """Push a log line to the SSE queue for a scan."""
    q = _sse_queues.get(scan_id)
    if q:
        await q.put({"type": type_, "msg": msg, "time": datetime.now().strftime("%H:%M:%S")})


# ── Background scan task ───────────────────────────────────────────────────
async def _run_scan(scan_id: int, req: ScanRequest):
    loop = asyncio.get_event_loop()

    async def log(t, m):
        await _emit(scan_id, t, m)
        logger.info(f"[{scan_id}] {m}")

    try:
        await log("info", f"[*] SecureScan v2.0 initializing — scan #{scan_id}")
        await log("info", f"[*] Targets: {', '.join(req.targets)}")

        # ── Host Discovery ────────────────────────────────────────────────
        await log("info", "[*] Starting host discovery (ping + TCP fallback)...")
        discovery = HostDiscovery(timeout=req.timeout, logger=logger)
        live_hosts = await loop.run_in_executor(None, discovery.discover_hosts, req.targets)

        if not live_hosts:
            await log("warn", "[!] No live hosts found. Check targets and connectivity.")
            db.update_scan_status(scan_id, "completed", 0)
            await log("ok", "[+] Scan complete — 0 hosts found")
            return

        for h in live_hosts:
            db.add_host(scan_id, h["ip_address"], h.get("hostname"), response_time=h.get("response_time"))
            await log("ok", f"[+] {h['ip_address']} ALIVE  hostname={h.get('hostname','?')}  rtt={h.get('response_time','?')}ms")

        await log("info", f"[*] Discovery complete — {len(live_hosts)} host(s) found")

        # ── Port Scanning ─────────────────────────────────────────────────
        await log("info", "[*] Starting TCP port scan...")
        scanner = PortScanner(timeout=req.timeout, rate_limit=req.scan_rate, logger=logger)
        tcp_ports = req.tcp_ports or scanner.get_common_ports()

        hosts_in_db = db.get_hosts_by_scan(scan_id)
        host_id_map = {h["ip_address"]: h["id"] for h in hosts_in_db}

        all_open_ports: dict = {}  # ip → list of port dicts

        for host in live_hosts:
            ip = host["ip_address"]
            await log("info", f"[*] Scanning {ip} ({len(tcp_ports)} TCP ports)...")
            open_ports = await loop.run_in_executor(None, scanner.scan_tcp_ports, ip, tcp_ports)

            hid = host_id_map.get(ip)
            all_open_ports[ip] = open_ports
            for p in open_ports:
                db.add_port(hid, p["port_number"], "tcp", "open",
                            p.get("service_name"), None, p.get("banner"))
                await log("ok", f"[+] {ip}:{p['port_number']}/TCP  {p.get('service_name','?')}  banner={repr((p.get('banner') or '')[:60])}")

            # UDP (limited)
            udp_ports = req.udp_ports or []
            if udp_ports:
                udp_open = await loop.run_in_executor(None, scanner.scan_udp_ports, ip, udp_ports)
                for p in udp_open:
                    db.add_port(hid, p["port_number"], "udp", "open", p.get("service_name"))
                    await log("ok", f"[+] {ip}:{p['port_number']}/UDP  {p.get('service_name','?')}")

        # ── Service Detection ─────────────────────────────────────────────
        await log("info", "[*] Service detection and banner analysis...")
        detector = ServiceDetector(timeout=req.timeout, logger=logger)

        for ip, ports in all_open_ports.items():
            services = await loop.run_in_executor(None, detector.detect_all_services, ip, ports)
            for svc in services:
                await log("info", f"[*] {ip}:{svc.get('port')}  {svc.get('service_name','?')}  {svc.get('service_version','')}")

        # ── Vulnerability Analysis ────────────────────────────────────────
        await log("info", "[*] CVE / vulnerability analysis...")
        analyzer = VulnerabilityAnalyzer(logger=logger)
        all_vulns = []

        for host in hosts_in_db:
            hid = host["id"]
            ip  = host["ip_address"]
            ports_db = db.get_ports_by_host(hid)

            for port in ports_db:
                sname = port.get("service_name","Unknown")
                sver  = port.get("service_version")
                vulns = await loop.run_in_executor(
                    None, analyzer.analyze_service, ip, port["port_number"], sname, sver
                )
                for v in vulns:
                    pid = port["id"]
                    db.add_vulnerability(
                        pid, v.get("cve_id"), v.get("title", v.get("cve_id","?")),
                        v.get("description"), v.get("severity","UNKNOWN"),
                        v.get("cvss_score"), None, v.get("exploit_available",False),
                        None, v.get("remediation"),
                        json.dumps(v.get("references",[]))
                    )
                    logger.log_vulnerability_found(ip, port["port_number"], sname, v)
                    lvl = v.get("severity","?")
                    t = "err" if lvl in ("CRITICAL","HIGH") else "warn"
                    await log(t, f"[!] {v.get('cve_id','?')} ({lvl} CVSS {v.get('cvss_score','?')}) on {ip}:{port['port_number']} — {sname}")
                    all_vulns.append(v)

        # ── Finalize ──────────────────────────────────────────────────────
        stats = db.get_vulnerability_stats(scan_id)
        duration = (datetime.now() - datetime.fromisoformat(
            db.get_scan(scan_id)["start_time"].replace(" ","T")
        )).total_seconds()

        db.update_scan_stats(scan_id, len(live_hosts), len(all_vulns),
                             stats.get("CRITICAL",0), stats.get("HIGH",0),
                             stats.get("MEDIUM",0), stats.get("LOW",0))
        db.update_scan_status(scan_id, "completed", duration)
        db.add_audit_log("scan_complete", "system", {"scan_id": scan_id, "vulns": len(all_vulns)})

        await log("ok", f"[+] Scan #{scan_id} complete in {duration:.1f}s — {len(all_vulns)} vulnerabilities")
        await log("info", f"[*] Critical={stats.get('CRITICAL',0)} High={stats.get('HIGH',0)} Medium={stats.get('MEDIUM',0)} Low={stats.get('LOW',0)}")

    except Exception as e:
        logger.error(f"Scan {scan_id} failed: {e}")
        db.update_scan_status(scan_id, "failed")
        await _emit(scan_id, "err", f"[!] Scan failed: {e}")
    finally:
        # Signal stream end
        q = _sse_queues.get(scan_id)
        if q:
            await q.put(None)  # sentinel


# ── API Routes ─────────────────────────────────────────────────────────────
@app.get("/api/health")
def health():
    return {"status": "ok", "version": "2.0.0", "time": datetime.now().isoformat()}


@app.post("/api/scans")
async def start_scan(req: ScanRequest, bg: BackgroundTasks):
    name = req.scan_name or f"Scan_{datetime.now().strftime('%Y%m%d_%H%M%S')}"
    scan_id = db.create_scan(name, ", ".join(req.targets), "full")
    _sse_queues[scan_id] = asyncio.Queue()
    bg.add_task(_run_scan, scan_id, req)
    return {"scan_id": scan_id, "scan_name": name, "status": "started"}


@app.get("/api/scans/{scan_id}/stream")
async def stream_scan(scan_id: int):
    """Server-Sent Events stream for live scan log."""
    q = _sse_queues.get(scan_id)
    if not q:
        raise HTTPException(404, "Scan not found or not active")

    async def generator():
        while True:
            item = await q.get()
            if item is None:
                yield "data: {\"done\": true}\n\n"
                break
            yield f"data: {json.dumps(item)}\n\n"

    return StreamingResponse(generator(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache",
                                      "X-Accel-Buffering": "no"})


@app.get("/api/scans")
def list_scans(limit: int = 20):
    return db.get_all_scans(limit)


@app.get("/api/scans/{scan_id}")
def get_scan(scan_id: int):
    scan = db.get_scan(scan_id)
    if not scan:
        raise HTTPException(404, "Scan not found")
    return scan


@app.get("/api/scans/{scan_id}/results")
def get_results(scan_id: int):
    return db.get_full_scan_results(scan_id)


@app.get("/api/scans/{scan_id}/hosts")
def get_hosts(scan_id: int):
    return db.get_hosts_by_scan(scan_id)


@app.get("/api/scans/{scan_id}/vulnerabilities")
def get_vulns(scan_id: int, severity: Optional[str] = None):
    return db.get_vulnerabilities_by_scan(scan_id, severity)


@app.get("/api/scans/{scan_id}/report/html")
def download_html(scan_id: int):
    data = db.get_full_scan_results(scan_id)
    if not data:
        raise HTTPException(404, "Scan not found")
    gen = ReportGenerator(logger=logger)
    path = gen.generate_html_report(data, f"report_{scan_id}.html")
    return FileResponse(path, media_type="text/html",
                        filename=f"securescan_report_{scan_id}.html")


@app.get("/api/scans/{scan_id}/report/json")
def download_json(scan_id: int):
    data = db.get_full_scan_results(scan_id)
    if not data:
        raise HTTPException(404, "Scan not found")
    return data


@app.delete("/api/scans/{scan_id}")
def delete_scan(scan_id: int):
    db.delete_scan(scan_id)
    return {"deleted": scan_id}


@app.get("/api/audit")
def get_audit(limit: int = 50):
    return db.get_audit_logs(limit)


if __name__ == "__main__":
    import uvicorn
    uvicorn.run("dashboard:app", host="0.0.0.0", port=8080, reload=True)
