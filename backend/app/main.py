from __future__ import annotations

import json
import os
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from .cve_engine import lookup_cves_for_service
from .database import (
    clear_cve_cache,
    delete_scan_report,
    get_scan_report,
    init_db,
    list_cache_entries,
    list_scan_history,
    save_scan_report,
)
from .embedded_lab import start_embedded_lab_services
from .fingerprint import fingerprint_open_ports
from .models import (
    CacheEntryInfo,
    CveFinding,
    PortFinding,
    RiskSummary,
    ScanHistoryItem,
    ScanReport,
    ScanRequest,
    StageTelemetry,
)
from .recon import check_syn_capability, run_port_recon
from .report_export import build_pdf_report
from .scope_guard import ScopeViolationError, validate_authorized_target

app = FastAPI(
    title="SentinelScan API",
    description="Automated Network Vulnerability Scanner (CSE 4531 • Authorized Lab Scope)",
    version="1.0.0",
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.on_event("startup")
def _startup() -> None:
    init_db()
    if os.getenv("SENTINELSCAN_EMBED_LAB_TARGET", "").strip().lower() in {"1", "true", "yes"}:
        start_embedded_lab_services()


def _overall_risk(max_cvss: float, total_cves: int) -> str:
    if total_cves == 0:
        return "CLEAN"
    if max_cvss >= 9.0:
        return "CRITICAL"
    if max_cvss >= 7.0:
        return "HIGH"
    if max_cvss >= 4.0:
        return "MEDIUM"
    return "LOW"


@app.get("/api/health")
def health_check() -> dict[str, Any]:
    cap = check_syn_capability()
    cache_entries = list_cache_entries()
    history = list_scan_history(limit=5)
    return {
        "status": "ok",
        "service": "SentinelScan Backend",
        "syn_capability": {
            "scapy_installed": cap.scapy_installed,
            "is_admin": cap.is_admin,
            "pcap_available": cap.pcap_available,
            "supported_for_non_loopback": cap.supported_for_non_loopback,
            "reason": cap.reason,
        },
        "cache_entries_count": len(cache_entries),
        "recent_scans_count": len(history),
    }


@app.post("/api/scan", response_model=ScanReport)
def execute_scan(req: ScanRequest) -> ScanReport:
    overall_start = time.perf_counter()
    warnings: list[str] = []

    try:
        authorized = validate_authorized_target(req.target)
    except ScopeViolationError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc

    if req.ports:
        ports_to_scan = sorted({p for p in req.ports if 1 <= p <= 65535})
    else:
        if req.port_end < req.port_start:
            raise HTTPException(status_code=400, detail="port_end must be >= port_start.")
        if (req.port_end - req.port_start) > 5000:
            raise HTTPException(
                status_code=400,
                detail="Maximum 5,000 ports per scan request to keep lab scans fast and non-intrusive.",
            )
        ports_to_scan = list(range(req.port_start, req.port_end + 1))

    if not ports_to_scan:
        raise HTTPException(status_code=400, detail="No valid TCP ports specified.")

    # Stage 1: Reconnaissance
    recon_res = run_port_recon(
        target_ip=authorized.resolved_ip,
        ports=ports_to_scan,
        is_loopback=authorized.is_loopback,
        mode=req.mode,
        timeout=req.timeout,
        max_workers=req.max_workers,
    )
    if recon_res.fallback_reason:
        warnings.append(recon_res.fallback_reason)

    stage1 = StageTelemetry(
        stage="1. Reconnaissance",
        status="completed",
        duration_ms=recon_res.duration_ms,
        detail=f"Scanned {recon_res.total_scanned} ports via {recon_res.method_used}; found {len(recon_res.open_ports)} open.",
    )

    # Stage 2: Fingerprinting
    fp_start = time.perf_counter()
    fp_results = fingerprint_open_ports(
        ip=authorized.resolved_ip,
        open_ports=recon_res.open_ports,
        timeout=max(req.timeout, 1.0),
    )
    fp_ms = int((time.perf_counter() - fp_start) * 1000)
    identified_versions = sum(1 for item in fp_results if item.version_detected)
    version_hidden = sum(1 for item in fp_results if item.product and not item.version_detected)

    stage2 = StageTelemetry(
        stage="2. Fingerprinting",
        status="completed",
        duration_ms=fp_ms,
        detail=f"Fingerprinted {len(fp_results)} open ports; {identified_versions} exact versions extracted ({version_hidden} version-hidden).",
    )

    # Stage 3: CVE Analysis Engine (SQLite Cache + NIST NVD API v2.0)
    cve_start = time.perf_counter()
    port_findings: list[PortFinding] = []
    all_vulns: list[CveFinding] = []
    cache_hits = 0
    live_nvd_queries = 0

    for fp in fp_results:
        if fp.version_detected and fp.product and fp.version:
            lookup = lookup_cves_for_service(
                product=fp.product,
                version=fp.version,
                port=fp.port,
                bypass_cache=req.bypass_cache,
            )
            if lookup.cache_hit:
                cache_hits += 1
            else:
                live_nvd_queries += 1

            if lookup.warning:
                warnings.append(lookup.warning)

            all_vulns.extend(lookup.findings)
            port_findings.append(
                PortFinding(
                    port=fp.port,
                    probe_method=recon_res.method_used,
                    service_guess=fp.service_guess,
                    product=fp.product,
                    version=fp.version,
                    version_detected=True,
                    fingerprint_method=fp.fingerprint_method,
                    raw_banner=fp.raw_banner,
                    http_headers=fp.http_headers,
                    cve_status=lookup.status,
                    cve_lookup_source=lookup.source,
                    cve_lookup_ms=lookup.lookup_ms,
                    cache_hit=lookup.cache_hit,
                    note=fp.note,
                    cves=lookup.findings,
                )
            )
        else:
            port_findings.append(
                PortFinding(
                    port=fp.port,
                    probe_method=recon_res.method_used,
                    service_guess=fp.service_guess,
                    product=fp.product,
                    version=None,
                    version_detected=False,
                    fingerprint_method=fp.fingerprint_method,
                    raw_banner=fp.raw_banner,
                    http_headers=fp.http_headers,
                    cve_status="skipped_no_version",
                    cve_lookup_source="false_positive_guard",
                    cve_lookup_ms=0,
                    cache_hit=False,
                    note=fp.note,
                    cves=[],
                )
            )

    cve_ms = int((time.perf_counter() - cve_start) * 1000)
    stage3 = StageTelemetry(
        stage="3. CVE Analysis Engine",
        status="completed",
        duration_ms=cve_ms,
        detail=f"Correlated {len(all_vulns)} CVEs ({cache_hits} SQLite cache hits, {live_nvd_queries} live NIST NVD queries).",
    )

    # Stage 4: CVSS Prioritization & Reporting
    rep_start = time.perf_counter()
    all_vulns.sort(key=lambda v: (v.cvss_score, v.cve_id), reverse=True)

    critical_count = sum(1 for v in all_vulns if v.severity == "CRITICAL")
    high_count = sum(1 for v in all_vulns if v.severity == "HIGH")
    medium_count = sum(1 for v in all_vulns if v.severity == "MEDIUM")
    low_count = sum(1 for v in all_vulns if v.severity == "LOW")
    max_cvss = max((v.cvss_score for v in all_vulns), default=0.0)
    overall_risk = _overall_risk(max_cvss, len(all_vulns))

    summary = RiskSummary(
        total_ports_scanned=recon_res.total_scanned,
        open_ports_count=len(port_findings),
        fingerprinted_services=identified_versions,
        version_hidden_count=version_hidden,
        total_cves=len(all_vulns),
        critical_count=critical_count,
        high_count=high_count,
        medium_count=medium_count,
        low_count=low_count,
        max_cvss=max_cvss,
        overall_risk=overall_risk,  # type: ignore[arg-type]
        cache_hits=cache_hits,
        live_nvd_queries=live_nvd_queries,
    )

    rep_ms = int((time.perf_counter() - rep_start) * 1000)
    stage4 = StageTelemetry(
        stage="4. Risk Scoring & Reporting",
        status="completed",
        duration_ms=rep_ms,
        detail=f"Ranked {len(all_vulns)} findings by CVSS (0.0-10.0). Overall risk: {overall_risk} (max {max_cvss:.1f}).",
    )

    total_ms = int((time.perf_counter() - overall_start) * 1000)
    scan_id = f"scan-{uuid.uuid4().hex[:10]}"

    report = ScanReport(
        scan_id=scan_id,
        target=authorized.original,
        resolved_ip=authorized.resolved_ip,
        scope_classification=authorized.classification,
        created_at=datetime.now(timezone.utc).isoformat(),
        duration_ms=total_ms,
        requested_mode=req.mode,
        scan_method_used=recon_res.method_used,
        fallback_reason=recon_res.fallback_reason,
        summary=summary,
        stages=[stage1, stage2, stage3, stage4],
        ports=port_findings,
        vulnerabilities=all_vulns,
        warnings=warnings,
    )

    save_scan_report(report.model_dump())
    return report


@app.get("/api/scans", response_model=list[ScanHistoryItem])
def get_scans() -> list[dict[str, Any]]:
    return list_scan_history(limit=25)


@app.get("/api/scans/{scan_id}", response_model=ScanReport)
def get_scan(scan_id: str) -> dict[str, Any]:
    report = get_scan_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan report not found.")
    return report


@app.delete("/api/scans/{scan_id}")
def remove_scan(scan_id: str) -> dict[str, Any]:
    deleted = delete_scan_report(scan_id)
    if not deleted:
        raise HTTPException(status_code=404, detail="Scan report not found.")
    return {"deleted": True, "scan_id": scan_id}


@app.get("/api/scans/{scan_id}/export/json")
def export_scan_json(scan_id: str) -> Response:
    report = get_scan_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan report not found.")
    body = json.dumps(report, indent=2)
    return Response(
        content=body,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="sentinelscan-{scan_id}.json"'},
    )


@app.get("/api/scans/{scan_id}/export/pdf")
def export_scan_pdf(scan_id: str) -> Response:
    report = get_scan_report(scan_id)
    if not report:
        raise HTTPException(status_code=404, detail="Scan report not found.")
    pdf_bytes = build_pdf_report(report)
    return Response(
        content=pdf_bytes,
        media_type="application/pdf",
        headers={"Content-Disposition": f'attachment; filename="sentinelscan-{scan_id}.pdf"'},
    )


@app.get("/api/cache", response_model=list[CacheEntryInfo])
def get_cache() -> list[dict[str, Any]]:
    return list_cache_entries()


@app.delete("/api/cache")
def purge_cache() -> dict[str, Any]:
    removed = clear_cve_cache()
    return {"cleared": True, "entries_removed": removed}


# Serve built React SPA when present (single-container production deployment)
_FRONTEND_DIST = Path(__file__).resolve().parent.parent.parent / "frontend" / "dist"
if _FRONTEND_DIST.is_dir():
    _ASSETS_DIR = _FRONTEND_DIST / "assets"
    if _ASSETS_DIR.is_dir():
        app.mount("/assets", StaticFiles(directory=str(_ASSETS_DIR)), name="assets")

    @app.get("/{full_path:path}", include_in_schema=False)
    def serve_spa(full_path: str) -> Response:
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found.")
        candidate = (_FRONTEND_DIST / full_path).resolve()
        if full_path and candidate.is_file() and str(candidate).startswith(str(_FRONTEND_DIST.resolve())):
            return FileResponse(str(candidate))
        return FileResponse(str(_FRONTEND_DIST / "index.html"))
