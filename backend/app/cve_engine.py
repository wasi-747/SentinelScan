from __future__ import annotations

import os
import re
import threading
import time
from dataclasses import dataclass
from typing import Any, Optional

import requests

from .database import get_cached_cves, save_cached_cves
from .models import CveFinding, SeverityLevel

NVD_API_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# Map canonical detected product names to known NVD CPE 2.3 product identifiers
CPE_PRODUCT_ALIASES: dict[str, set[str]] = {
    "apache http server": {"http_server", "apache"},
    "openssh": {"openssh"},
    "vsftpd": {"vsftpd"},
    "proftpd": {"proftpd"},
    "nginx": {"nginx"},
    "php": {"php"},
    "microsoft iis": {"internet_information_services", "iis"},
    "apache tomcat": {"tomcat"},
    "eclipse jetty": {"jetty"},
    "exim": {"exim"},
    "postfix": {"postfix"},
    "openssl": {"openssl"},
    "mariadb": {"mariadb"},
    "mysql": {"mysql"},
    "redis": {"redis"},
}

# Polite rate limiter for public NVD API (5 requests / 30s without API key)
_nvd_lock = threading.Lock()
_last_nvd_call = 0.0


@dataclass
class CveLookupResult:
    findings: list[CveFinding]
    cache_hit: bool
    source: str
    lookup_ms: int
    status: str
    warning: Optional[str] = None


def _score_to_severity(score: float) -> SeverityLevel:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def _normalize_query(product: str, version: str) -> str:
    p = product.strip()
    if p.lower() == "apache http server":
        return f"Apache HTTP Server {version}"
    return f"{p} {version}"


def _parse_version_tuple(ver: str) -> tuple[int, ...]:
    """
    Convert version strings like '7.3.1', '7.2p2', '2.4.49', '1.0.2k'
    into a comparable integer tuple.
    """
    cleaned = ver.strip().lower()
    parts: list[int] = []
    for token in re.findall(r"[0-9]+|[a-z]+", cleaned):
        if token.isdigit():
            parts.append(int(token))
        elif token == "p":
            # 'p' separator in OpenSSH (7.2p2 -> 7, 2, 2)
            continue
        elif len(token) == 1 and "a" <= token <= "z":
            # OpenSSL-style single-letter patch suffix (1.0.2k)
            parts.append(ord(token) - ord("a") + 1)
    return tuple(parts)


def _compare_versions(v1: str, v2: str) -> int:
    t1 = _parse_version_tuple(v1)
    t2 = _parse_version_tuple(v2)
    max_len = max(len(t1), len(t2))
    p1 = t1 + (0,) * (max_len - len(t1))
    p2 = t2 + (0,) * (max_len - len(t2))
    if p1 < p2:
        return -1
    if p1 > p2:
        return 1
    return 0


def _product_matches_cpe(product: str, cpe_product: str, cpe_vendor: str) -> bool:
    p_low = product.strip().lower()
    aliases = CPE_PRODUCT_ALIASES.get(p_low)
    if aliases:
        return cpe_product in aliases
    normalized = re.sub(r"[^a-z0-9]+", "_", p_low).strip("_")
    return normalized in cpe_product or cpe_product in normalized or normalized in cpe_vendor


def _split_base_and_update(ver: str) -> tuple[str, Optional[str]]:
    """Split OpenSSH-style versions like '7.2p2' into ('7.2', 'p2')."""
    m = re.match(r"^([0-9]+(?:\.[0-9]+)*)(p[0-9]+)$", ver.strip().lower())
    if m:
        return m.group(1), m.group(2)
    return ver.strip().lower(), None


def _version_in_cpe_match(target_version: str, match: dict[str, Any]) -> bool:
    criteria = match.get("criteria", "")
    parts = criteria.split(":")
    if len(parts) < 7:
        return False

    cpe_ver = parts[5].lower()
    cpe_update = parts[6].lower()
    target_base, target_update = _split_base_and_update(target_version)

    # Case 1: Specific version pinned in CPE criteria
    if cpe_ver not in ("*", "-"):
        target_low = target_version.strip().lower()
        if cpe_update not in ("*", "-"):
            combined = f"{cpe_ver}{cpe_update}" if cpe_update.startswith("p") else f"{cpe_ver}-{cpe_update}"
            if target_low == combined or _compare_versions(target_low, combined) == 0:
                return True
            return False
        if target_low == cpe_ver or target_base == cpe_ver:
            return True
        return _compare_versions(target_low, cpe_ver) == 0

    # Case 2: Wildcard CPE version with explicit range boundaries
    v_start_inc = match.get("versionStartIncluding")
    v_start_exc = match.get("versionStartExcluding")
    v_end_inc = match.get("versionEndIncluding")
    v_end_exc = match.get("versionEndExcluding")

    has_bound = any(x is not None for x in (v_start_inc, v_start_exc, v_end_inc, v_end_exc))
    if not has_bound:
        return False

    # If CPE puts patch level in the update field (e.g. cpe:2.3:a:openbsd:openssh:*:p2 + versionEndIncluding: 7.2)
    if cpe_update not in ("*", "-") and target_update is not None:
        if v_end_inc is not None:
            end_with_update = f"{v_end_inc}{cpe_update}"
            if _compare_versions(target_version, end_with_update) > 0:
                return False
            if v_start_inc is not None and _compare_versions(target_base, str(v_start_inc)) < 0:
                return False
            if v_start_exc is not None and _compare_versions(target_base, str(v_start_exc)) <= 0:
                return False
            return True

    if v_start_inc is not None and _compare_versions(target_version, str(v_start_inc)) < 0:
        return False
    if v_start_exc is not None and _compare_versions(target_version, str(v_start_exc)) <= 0:
        return False
    if v_end_inc is not None and _compare_versions(target_version, str(v_end_inc)) > 0:
        return False
    if v_end_exc is not None and _compare_versions(target_version, str(v_end_exc)) >= 0:
        return False

    return True


def _extract_cvss(metrics: dict[str, Any]) -> tuple[float, str, SeverityLevel, Optional[str]]:
    for key, ver_label in (
        ("cvssMetricV31", "3.1"),
        ("cvssMetricV30", "3.0"),
        ("cvssMetricV2", "2.0"),
    ):
        entries = metrics.get(key)
        if not entries:
            continue
        chosen = next((e for e in entries if e.get("type") == "Primary"), entries[0])
        cvss_data = chosen.get("cvssData", {})
        score = float(cvss_data.get("baseScore", 0.0))
        vector = cvss_data.get("vectorString")
        severity = _score_to_severity(score)
        return score, ver_label, severity, vector
    return 0.0, "N/A", "NONE", None


def _is_relevant_cve(cve_obj: dict[str, Any], product: str, version: str) -> bool:
    """
    Validate CVE applicability using NVD CPE 2.3 version ranges
    (versionStartIncluding / versionEndExcluding / exact version) to eliminate
    keyword-search boundary false positives like 'before 7.3.1' matching '7.3.1'.
    """
    product_cpe_seen = False
    for cfg in cve_obj.get("configurations", []):
        for node in cfg.get("nodes", []):
            for match in node.get("cpeMatch", []):
                if not match.get("vulnerable", True):
                    continue
                criteria = match.get("criteria", "")
                parts = criteria.split(":")
                if len(parts) < 7:
                    continue
                cpe_vendor = parts[3].lower()
                cpe_product = parts[4].lower()
                if not _product_matches_cpe(product, cpe_product, cpe_vendor):
                    continue
                product_cpe_seen = True
                if _version_in_cpe_match(version, match):
                    return True

    # If NVD supplied CPE configurations for this product and NONE covered our version,
    # reject it cleanly as a version-boundary false positive.
    if product_cpe_seen:
        return False

    # Fallback only when a CVE lacks product CPE configurations
    descriptions = cve_obj.get("descriptions", [])
    en_desc = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
    desc_lower = en_desc.lower()
    ver_lower = version.lower()

    product_tokens = [tok.lower() for tok in product.split() if len(tok) >= 3]
    if not any(tok in desc_lower for tok in product_tokens):
        return False

    # Explicitly reject boundary phrases such as "before 7.3.1" or "prior to 7.3.1"
    if re.search(rf"\b(?:before|prior to|fixed in)\s+{re.escape(ver_lower)}\b", desc_lower):
        return False

    return ver_lower in desc_lower


def _query_nvd_live(product: str, version: str) -> tuple[list[dict[str, Any]], str, Optional[str]]:
    global _last_nvd_call
    query = _normalize_query(product, version)
    api_key = os.getenv("NVD_API_KEY", "").strip()
    min_interval = 0.7 if api_key else 1.8

    with _nvd_lock:
        elapsed = time.monotonic() - _last_nvd_call
        if elapsed < min_interval:
            time.sleep(min_interval - elapsed)
        _last_nvd_call = time.monotonic()

    headers = {
        "User-Agent": "SentinelScan/1.0 (CSE4531 Academic Vulnerability Scanner)",
        "Accept": "application/json",
    }
    if api_key:
        headers["apiKey"] = api_key

    params = {
        "keywordSearch": query,
        "resultsPerPage": 20,
    }

    try:
        resp = requests.get(NVD_API_URL, params=params, headers=headers, timeout=14)
        if resp.status_code == 429:
            return [], query, "NIST NVD API rate limit (HTTP 429) reached. Retry in a few seconds or set NVD_API_KEY."
        if resp.status_code >= 400:
            return [], query, f"NIST NVD API returned HTTP {resp.status_code} for '{query}'."

        payload = resp.json()
        raw_vulns = payload.get("vulnerabilities", [])
        parsed: list[dict[str, Any]] = []
        for item in raw_vulns:
            cve_obj = item.get("cve", {})
            cve_id = cve_obj.get("id")
            if not cve_id or not _is_relevant_cve(cve_obj, product, version):
                continue

            score, cvss_ver, severity, vector = _extract_cvss(cve_obj.get("metrics", {}))
            descriptions = cve_obj.get("descriptions", [])
            en_desc = next(
                (d.get("value", "") for d in descriptions if d.get("lang") == "en"),
                "No English description provided by NVD.",
            )
            parsed.append(
                {
                    "cve_id": cve_id,
                    "cvss_score": score,
                    "cvss_version": cvss_ver,
                    "severity": severity,
                    "vector": vector,
                    "description": en_desc,
                    "published": cve_obj.get("published"),
                    "reference_url": f"https://nvd.nist.gov/vuln/detail/{cve_id}",
                }
            )

        parsed.sort(key=lambda c: (c["cvss_score"], c["cve_id"]), reverse=True)
        return parsed[:10], query, None
    except requests.Timeout:
        return [], query, f"NIST NVD API timed out while querying '{query}'."
    except requests.RequestException as exc:
        return [], query, f"Network error querying NIST NVD API for '{query}': {exc}"


def lookup_cves_for_service(
    product: str,
    version: str,
    port: int,
    bypass_cache: bool = False,
) -> CveLookupResult:
    """
    Stage 3: Correlate (product, version) against local SQLite CVE cache first,
    then fall back to live NIST NVD REST API v2.0 and cache the result locally.
    """
    start = time.perf_counter()

    if not bypass_cache:
        cached = get_cached_cves(product, version)
        if cached is not None:
            elapsed_ms = int((time.perf_counter() - start) * 1000)
            findings = [
                CveFinding(
                    **entry,
                    affected_service=product,
                    affected_version=version,
                    port=port,
                    cache_hit=True,
                )
                for entry in cached["cves"]
            ]
            return CveLookupResult(
                findings=findings,
                cache_hit=True,
                source="sqlite_cache",
                lookup_ms=elapsed_ms,
                status="matched_from_cache" if findings else "no_cves_cached",
            )

    raw_cves, query_used, warning = _query_nvd_live(product, version)
    elapsed_ms = int((time.perf_counter() - start) * 1000)

    if warning is None:
        save_cached_cves(
            service_name=product,
            version=version,
            query_used=query_used,
            cves=raw_cves,
            source="nist_nvd_api_v2",
        )
        status = "matched_live_nvd" if raw_cves else "no_cves_found"
    else:
        status = "nvd_lookup_error"

    findings = [
        CveFinding(
            **entry,
            affected_service=product,
            affected_version=version,
            port=port,
            cache_hit=False,
        )
        for entry in raw_cves
    ]

    return CveLookupResult(
        findings=findings,
        cache_hit=False,
        source="nist_nvd_api_v2",
        lookup_ms=elapsed_ms,
        status=status,
        warning=warning,
    )
