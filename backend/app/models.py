from __future__ import annotations

from typing import Literal, Optional
from pydantic import BaseModel, Field


ScanMode = Literal["auto", "syn", "connect"]
SeverityLevel = Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE"]


class ScanRequest(BaseModel):
    target: str = Field(..., description="Authorized lab target (localhost, 127.0.0.1, or RFC1918 private IP)")
    ports: Optional[list[int]] = Field(
        default=None,
        description="Explicit list of ports to scan. If omitted, port_start..port_end or lab defaults are used.",
    )
    port_start: int = Field(default=1, ge=1, le=65535)
    port_end: int = Field(default=1024, ge=1, le=65535)
    mode: ScanMode = Field(
        default="auto",
        description="auto = try Scapy SYN if supported else TCP connect; syn = request SYN with safe fallback; connect = standard socket",
    )
    timeout: float = Field(default=0.8, ge=0.1, le=5.0)
    max_workers: int = Field(default=64, ge=1, le=256)
    bypass_cache: bool = Field(
        default=False,
        description="If true, bypasses SQLite cache and queries NIST NVD live, then refreshes cache.",
    )


class CveFinding(BaseModel):
    cve_id: str
    cvss_score: float = Field(ge=0.0, le=10.0)
    cvss_version: str = "3.1"
    severity: SeverityLevel = "NONE"
    vector: Optional[str] = None
    description: str
    published: Optional[str] = None
    reference_url: str
    affected_service: str
    affected_version: str
    port: int
    cache_hit: bool = False


class PortFinding(BaseModel):
    port: int
    protocol: str = "tcp"
    state: str = "open"
    probe_method: str
    service_guess: str
    product: Optional[str] = None
    version: Optional[str] = None
    version_detected: bool = False
    fingerprint_method: str = "none"
    raw_banner: Optional[str] = None
    http_headers: dict[str, str] = Field(default_factory=dict)
    cve_status: str = "not_checked"
    cve_lookup_source: Optional[str] = None
    cve_lookup_ms: Optional[int] = None
    cache_hit: bool = False
    note: Optional[str] = None
    cves: list[CveFinding] = Field(default_factory=list)


class StageTelemetry(BaseModel):
    stage: str
    status: str
    duration_ms: int
    detail: str


class RiskSummary(BaseModel):
    total_ports_scanned: int
    open_ports_count: int
    fingerprinted_services: int
    version_hidden_count: int
    total_cves: int
    critical_count: int
    high_count: int
    medium_count: int
    low_count: int
    max_cvss: float
    overall_risk: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW", "CLEAN"]
    cache_hits: int
    live_nvd_queries: int


class ScanReport(BaseModel):
    scan_id: str
    target: str
    resolved_ip: str
    scope_classification: str
    created_at: str
    duration_ms: int
    requested_mode: ScanMode
    scan_method_used: str
    fallback_reason: Optional[str] = None
    summary: RiskSummary
    stages: list[StageTelemetry]
    ports: list[PortFinding]
    vulnerabilities: list[CveFinding]
    warnings: list[str] = Field(default_factory=list)


class ScanHistoryItem(BaseModel):
    scan_id: str
    target: str
    resolved_ip: str
    created_at: str
    duration_ms: int
    open_ports_count: int
    total_cves: int
    max_cvss: float
    overall_risk: str
    scan_method_used: str


class CacheEntryInfo(BaseModel):
    service_name: str
    version: str
    query_used: str
    cve_count: int
    max_cvss: float
    fetched_at: str
    source: str
