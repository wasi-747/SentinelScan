from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Optional

DB_PATH = Path(__file__).resolve().parent.parent / "sentinelscan.db"
CACHE_TTL_DAYS = 7


def _get_conn() -> sqlite3.Connection:
    conn = sqlite3.connect(DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    with _get_conn() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cve_cache (
                service_name TEXT NOT NULL,
                version TEXT NOT NULL,
                query_used TEXT NOT NULL,
                cves_json TEXT NOT NULL,
                fetched_at TEXT NOT NULL,
                source TEXT NOT NULL,
                PRIMARY KEY (service_name, version)
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                scan_id TEXT PRIMARY KEY,
                target TEXT NOT NULL,
                resolved_ip TEXT NOT NULL,
                created_at TEXT NOT NULL,
                duration_ms INTEGER NOT NULL,
                open_ports_count INTEGER NOT NULL,
                total_cves INTEGER NOT NULL,
                max_cvss REAL NOT NULL,
                overall_risk TEXT NOT NULL,
                scan_method_used TEXT NOT NULL,
                report_json TEXT NOT NULL
            )
            """
        )
        conn.commit()


def get_cached_cves(service_name: str, version: str) -> Optional[dict[str, Any]]:
    key_service = service_name.strip().lower()
    key_version = version.strip().lower()
    with _get_conn() as conn:
        row = conn.execute(
            """
            SELECT service_name, version, query_used, cves_json, fetched_at, source
            FROM cve_cache
            WHERE service_name = ? AND version = ?
            """,
            (key_service, key_version),
        ).fetchone()

    if not row:
        return None

    try:
        fetched_at = datetime.fromisoformat(row["fetched_at"])
        if datetime.now(timezone.utc) - fetched_at > timedelta(days=CACHE_TTL_DAYS):
            return None
    except ValueError:
        return None

    return {
        "service_name": row["service_name"],
        "version": row["version"],
        "query_used": row["query_used"],
        "cves": json.loads(row["cves_json"]),
        "fetched_at": row["fetched_at"],
        "source": row["source"],
    }


def save_cached_cves(
    service_name: str,
    version: str,
    query_used: str,
    cves: list[dict[str, Any]],
    source: str = "nist_nvd_api_v2",
) -> None:
    key_service = service_name.strip().lower()
    key_version = version.strip().lower()
    now_iso = datetime.now(timezone.utc).isoformat()
    with _get_conn() as conn:
        conn.execute(
            """
            INSERT INTO cve_cache (service_name, version, query_used, cves_json, fetched_at, source)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(service_name, version) DO UPDATE SET
                query_used = excluded.query_used,
                cves_json = excluded.cves_json,
                fetched_at = excluded.fetched_at,
                source = excluded.source
            """,
            (key_service, key_version, query_used, json.dumps(cves), now_iso, source),
        )
        conn.commit()


def list_cache_entries() -> list[dict[str, Any]]:
    with _get_conn() as conn:
        rows = conn.execute(
            """
            SELECT service_name, version, query_used, cves_json, fetched_at, source
            FROM cve_cache
            ORDER BY fetched_at DESC
            """
        ).fetchall()

    results = []
    for row in rows:
        cves = json.loads(row["cves_json"])
        max_cvss = max((float(item.get("cvss_score", 0.0)) for item in cves), default=0.0)
        results.append(
            {
                "service_name": row["service_name"],
                "version": row["version"],
                "query_used": row["query_used"],
                "cve_count": len(cves),
                "max_cvss": max_cvss,
                "fetched_at": row["fetched_at"],
                "source": row["source"],
            }
        )
    return results


def clear_cve_cache() -> int:
    with _get_conn() as conn:
        cursor = conn.execute("DELETE FROM cve_cache")
        conn.commit()
        return cursor.rowcount


def save_scan_report(report_dict: dict[str, Any]) -> None:
    summary = report_dict["summary"]
    with _get_conn() as conn:
        conn.execute(
            """
            INSERT OR REPLACE INTO scan_history (
                scan_id, target, resolved_ip, created_at, duration_ms,
                open_ports_count, total_cves, max_cvss, overall_risk,
                scan_method_used, report_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report_dict["scan_id"],
                report_dict["target"],
                report_dict["resolved_ip"],
                report_dict["created_at"],
                report_dict["duration_ms"],
                summary["open_ports_count"],
                summary["total_cves"],
                summary["max_cvss"],
                summary["overall_risk"],
                report_dict["scan_method_used"],
                json.dumps(report_dict),
            ),
        )
        conn.commit()


def list_scan_history(limit: int = 25) -> list[dict[str, Any]]:
    with _get_conn() as conn:
        rows = conn.execute(
            """
            SELECT scan_id, target, resolved_ip, created_at, duration_ms,
                   open_ports_count, total_cves, max_cvss, overall_risk, scan_method_used
            FROM scan_history
            ORDER BY created_at DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_scan_report(scan_id: str) -> Optional[dict[str, Any]]:
    with _get_conn() as conn:
        row = conn.execute(
            "SELECT report_json FROM scan_history WHERE scan_id = ?",
            (scan_id,),
        ).fetchone()
    if not row:
        return None
    return json.loads(row["report_json"])


def delete_scan_report(scan_id: str) -> bool:
    with _get_conn() as conn:
        cursor = conn.execute("DELETE FROM scan_history WHERE scan_id = ?", (scan_id,))
        conn.commit()
        return cursor.rowcount > 0
