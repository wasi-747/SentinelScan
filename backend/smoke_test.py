"""End-to-end verification script for SentinelScan (Stages 1-4 + Lab Target)."""

from __future__ import annotations

import subprocess
import sys
import time
from pathlib import Path

import requests

ROOT = Path(__file__).resolve().parent.parent
PY = str(ROOT / "backend" / ".venv" / "Scripts" / "python.exe")
BASE = "http://127.0.0.1:8000"


def main() -> None:
    lab = subprocess.Popen(
        [PY, str(ROOT / "demo_target" / "lab_services.py")],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    api = subprocess.Popen(
        [PY, "run.py"],
        cwd=str(ROOT / "backend"),
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        # Wait for FastAPI startup
        ready = False
        for _ in range(40):
            try:
                r = requests.get(f"{BASE}/api/health", timeout=1)
                if r.status_code == 200:
                    ready = True
                    break
            except Exception:
                time.sleep(0.25)

        if not ready:
            raise RuntimeError("FastAPI backend did not start within 10 seconds.")

        health = requests.get(f"{BASE}/api/health", timeout=5).json()
        print("HEALTH:", health["status"], "| SYN supported:", health["syn_capability"]["supported_for_non_loopback"])

        # 1. Verify Scope Guardrail blocks public IP
        bad = requests.post(f"{BASE}/api/scan", json={"target": "8.8.8.8", "ports": [80]}, timeout=10)
        print("SCOPE_GUARD (8.8.8.8):", bad.status_code, bad.json().get("detail"))
        assert bad.status_code == 403

        # 2. Clear SQLite cache and run Cold Scan (live NIST NVD API v2.0)
        requests.delete(f"{BASE}/api/cache", timeout=5)
        demo_ports = [18021, 18022, 18080, 18081, 18082]
        cold = requests.post(
            f"{BASE}/api/scan",
            json={"target": "127.0.0.1", "ports": demo_ports, "mode": "auto"},
            timeout=120,
        )
        assert cold.status_code == 200, cold.text
        c_data = cold.json()
        print("\nCOLD SCAN:", c_data["scan_id"], "| method:", c_data["scan_method_used"], "| total_ms:", c_data["duration_ms"])
        print("COLD SUMMARY:", c_data["summary"])
        for p in c_data["ports"]:
            print(
                f"  Port {p['port']}: product={p['product']} version={p['version']} "
                f"| fp={p['fingerprint_method']} | status={p['cve_status']} "
                f"| cves={len(p['cves'])} | cache_hit={p['cache_hit']}"
            )
        if c_data["warnings"]:
            print("WARNINGS:", c_data["warnings"])

        # Verify all 5 lab services were discovered
        assert c_data["summary"]["open_ports_count"] == 5
        # Verify port 18081 (nginx without version) triggered false-positive guard
        port_18081 = next(p for p in c_data["ports"] if p["port"] == 18081)
        assert port_18081["cve_status"] == "skipped_no_version"
        assert len(port_18081["cves"]) == 0

        # 3. Warm Scan (verify SQLite cache hits & speedup)
        warm = requests.post(
            f"{BASE}/api/scan",
            json={"target": "127.0.0.1", "ports": demo_ports, "mode": "auto"},
            timeout=30,
        )
        assert warm.status_code == 200, warm.text
        w_data = warm.json()
        print(
            f"\nWARM SCAN: {w_data['scan_id']} | total_ms={w_data['duration_ms']} "
            f"| cache_hits={w_data['summary']['cache_hits']} | live_nvd={w_data['summary']['live_nvd_queries']}"
        )
        assert w_data["summary"]["cache_hits"] >= 1
        assert w_data["summary"]["live_nvd_queries"] == 0

        # 4. Verify JSON & PDF Exports
        scan_id = w_data["scan_id"]
        exp_json = requests.get(f"{BASE}/api/scans/{scan_id}/export/json", timeout=10)
        exp_pdf = requests.get(f"{BASE}/api/scans/{scan_id}/export/pdf", timeout=10)
        print(f"\nEXPORT JSON: HTTP {exp_json.status_code} ({len(exp_json.content)} bytes)")
        print(f"EXPORT PDF : HTTP {exp_pdf.status_code} ({len(exp_pdf.content)} bytes, header={exp_pdf.content[:8]!r})")
        assert exp_json.status_code == 200
        assert exp_pdf.status_code == 200 and exp_pdf.content.startswith(b"%PDF-")

        print("\nALL END-TO-END CHECKS PASSED!")
    finally:
        lab.terminate()
        api.terminate()
        lab.wait(timeout=5)
        api.wait(timeout=5)


if __name__ == "__main__":
    main()
