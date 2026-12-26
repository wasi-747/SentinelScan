from __future__ import annotations

from typing import Any
from fpdf import FPDF


def _safe_text(value: Any, max_len: int = 400) -> str:
    text = str(value or "").replace("\r", " ").replace("\n", " ").strip()
    # Keep printable Latin-1 safe characters for standard Helvetica PDF fonts
    encoded = text.encode("latin-1", errors="replace").decode("latin-1")
    if len(encoded) > max_len:
        return encoded[: max_len - 3] + "..."
    return encoded


class AuditPDF(FPDF):
    def header(self) -> None:
        self.set_fill_color(15, 23, 42)
        self.rect(0, 0, 210, 24, style="F")
        self.set_text_color(248, 250, 252)
        self.set_font("Helvetica", "B", 14)
        self.set_xy(12, 6)
        self.cell(0, 7, "SentinelScan - Automated Network Vulnerability Audit Report")
        self.set_font("Helvetica", "", 8.5)
        self.set_xy(12, 14)
        self.set_text_color(148, 163, 184)
        self.cell(0, 5, "CSE 4531 Computer Security | Non-Intrusive Authorized Lab Assessment")
        self.set_xy(self.l_margin, 28)

    def footer(self) -> None:
        self.set_y(-14)
        self.set_font("Helvetica", "I", 8)
        self.set_text_color(100, 116, 139)
        self.cell(0, 8, f"SentinelScan Audit Log  |  Page {self.page_no()}/{{nb}}", align="C")


def build_pdf_report(report: dict[str, Any]) -> bytes:
    pdf = AuditPDF()
    pdf.alias_nb_pages()
    pdf.set_auto_page_break(auto=True, margin=18)
    pdf.add_page()

    summary = report["summary"]
    full_w = pdf.epw
    label_w = 46
    value_w = full_w - label_w

    # Section 1: Scan Metadata
    pdf.set_x(pdf.l_margin)
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(full_w, 8, "1. Scan Metadata & Authorized Scope", new_x="LMARGIN", new_y="NEXT")
    pdf.set_draw_color(203, 213, 225)
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(3)

    meta_rows = [
        ("Scan ID", report["scan_id"]),
        ("Target", f"{report['target']} ({report['resolved_ip']})"),
        ("Scope Verification", report["scope_classification"]),
        ("Timestamp (UTC)", report["created_at"]),
        ("Recon Method", report["scan_method_used"]),
        ("Total Duration", f"{report['duration_ms']} ms"),
        ("Overall Risk", f"{summary['overall_risk']} (Max CVSS: {summary['max_cvss']:.1f})"),
    ]
    if report.get("fallback_reason"):
        meta_rows.append(("Fallback Note", report["fallback_reason"]))

    for label, val in meta_rows:
        pdf.set_x(pdf.l_margin)
        pdf.set_font("Helvetica", "B", 9.5)
        pdf.cell(label_w, 6, f"{label}:", new_x="RIGHT", new_y="TOP")
        pdf.set_font("Helvetica", "", 9.5)
        pdf.multi_cell(value_w, 6, _safe_text(val, 220), new_x="LMARGIN", new_y="NEXT")

    pdf.ln(4)

    # Section 2: Executive KPI Summary
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(full_w, 8, "2. Executive Risk Summary", new_x="LMARGIN", new_y="NEXT")
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(3)

    pdf.set_font("Helvetica", "", 9.5)
    kpi_line = (
        f"Ports Scanned: {summary['total_ports_scanned']}  |  "
        f"Open Ports: {summary['open_ports_count']}  |  "
        f"Fingerprinted Versions: {summary['fingerprinted_services']}  |  "
        f"Total CVEs: {summary['total_cves']}"
    )
    pdf.multi_cell(full_w, 6, kpi_line, new_x="LMARGIN", new_y="NEXT")
    sev_line = (
        f"CRITICAL: {summary['critical_count']}  |  "
        f"HIGH: {summary['high_count']}  |  "
        f"MEDIUM: {summary['medium_count']}  |  "
        f"LOW: {summary['low_count']}  |  "
        f"SQLite Cache Hits: {summary['cache_hits']}  |  "
        f"Live NVD Queries: {summary['live_nvd_queries']}"
    )
    pdf.multi_cell(full_w, 6, sev_line, new_x="LMARGIN", new_y="NEXT")
    pdf.ln(4)

    # Section 3: Discovered Open Ports & Fingerprints
    pdf.set_x(pdf.l_margin)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(full_w, 8, "3. Discovered Open Ports & Service Fingerprints", new_x="LMARGIN", new_y="NEXT")
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(3)

    ports = report.get("ports", [])
    if not ports:
        pdf.set_font("Helvetica", "I", 9.5)
        pdf.cell(full_w, 6, "No open ports discovered in the requested range.", new_x="LMARGIN", new_y="NEXT")
    else:
        for p in ports:
            prod = p.get("product") or "Unknown"
            ver = p.get("version") or "Hidden / N/A"
            pdf.set_x(pdf.l_margin)
            pdf.set_text_color(15, 23, 42)
            pdf.set_font("Helvetica", "B", 9.5)
            pdf.multi_cell(
                full_w,
                6,
                _safe_text(f"Port {p['port']}/tcp  -  {prod} {ver}  ({p['service_guess']})", 140),
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.set_font("Helvetica", "", 8.5)
            if p.get("raw_banner"):
                pdf.set_x(pdf.l_margin)
                pdf.multi_cell(
                    full_w,
                    5,
                    _safe_text(f"Banner: {p['raw_banner']}", 240),
                    new_x="LMARGIN",
                    new_y="NEXT",
                )
            if p.get("note"):
                pdf.set_x(pdf.l_margin)
                pdf.set_text_color(180, 83, 9)
                pdf.multi_cell(
                    full_w,
                    5,
                    _safe_text(f"Note: {p['note']}", 240),
                    new_x="LMARGIN",
                    new_y="NEXT",
                )
                pdf.set_text_color(15, 23, 42)
            pdf.ln(1.5)

    pdf.ln(3)

    # Section 4: Prioritized Vulnerabilities (CVSS Descending)
    pdf.set_x(pdf.l_margin)
    pdf.set_text_color(15, 23, 42)
    pdf.set_font("Helvetica", "B", 11)
    pdf.cell(full_w, 8, "4. Prioritized CVE Findings (Ranked by CVSS Score)", new_x="LMARGIN", new_y="NEXT")
    pdf.line(pdf.l_margin, pdf.get_y(), pdf.w - pdf.r_margin, pdf.get_y())
    pdf.ln(3)

    vulns = report.get("vulnerabilities", [])
    if not vulns:
        pdf.set_font("Helvetica", "I", 9.5)
        pdf.cell(full_w, 6, "No correlated CVEs identified for detected software versions.", new_x="LMARGIN", new_y="NEXT")
    else:
        for v in vulns:
            sev = v["severity"]
            if sev == "CRITICAL":
                pdf.set_text_color(185, 28, 28)
            elif sev == "HIGH":
                pdf.set_text_color(194, 65, 12)
            elif sev == "MEDIUM":
                pdf.set_text_color(161, 98, 7)
            else:
                pdf.set_text_color(3, 105, 161)

            pdf.set_x(pdf.l_margin)
            pdf.set_font("Helvetica", "B", 9.5)
            source_tag = "SQLite Cache" if v.get("cache_hit") else "Live NVD API"
            header_txt = (
                f"{v['cve_id']}  |  CVSS {v['cvss_score']:.1f} ({sev})  |  "
                f"Port {v['port']} ({v['affected_service']} {v['affected_version']})  [{source_tag}]"
            )
            pdf.multi_cell(full_w, 5.5, _safe_text(header_txt, 160), new_x="LMARGIN", new_y="NEXT")

            pdf.set_x(pdf.l_margin)
            pdf.set_text_color(30, 41, 59)
            pdf.set_font("Helvetica", "", 8.5)
            pdf.multi_cell(full_w, 4.8, _safe_text(v["description"], 360), new_x="LMARGIN", new_y="NEXT")

            pdf.set_x(pdf.l_margin)
            pdf.set_text_color(71, 85, 105)
            pdf.multi_cell(
                full_w,
                4.5,
                _safe_text(f"Reference: {v['reference_url']}", 160),
                new_x="LMARGIN",
                new_y="NEXT",
            )
            pdf.ln(2.5)

    return bytes(pdf.output())
