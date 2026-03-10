#!/usr/bin/env python3
"""
run_scan.py — Single-command SecureScan runner
Usage: python run_scan.py
"""
import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).parent))

from main import SecureScan

def run():
    print("╔══════════════════════════════════════╗")
    print("║     SecureScan v2.0  —  Quick Run    ║")
    print("╚══════════════════════════════════════╝")
    print()

    target = input("Enter target IP or CIDR range [127.0.0.1]: ").strip() or "127.0.0.1"
    name   = input("Scan name [QuickScan]: ").strip() or "QuickScan"
    fmt    = input("Report format (json/html) [html]: ").strip() or "html"

    print(f"\n🚀 Starting scan on {target}...\n")

    try:
        scanner = SecureScan(config_path="config/targets.yaml")
        scan_id = scanner.run_scan([target], scan_name=name)
        path    = scanner.export_results(scan_id, fmt=fmt)
        print(f"\n✅ Done! Report saved to: {path}")
        print(f"💡 Tip: Start the dashboard with:  uvicorn dashboard:app --port 8080")
    except KeyboardInterrupt:
        print("\n[interrupted]")
    except Exception as e:
        print(f"\n❌ Error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    run()
