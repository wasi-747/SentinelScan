from __future__ import annotations

import re
import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from typing import Optional


COMMON_PORT_SERVICES: dict[int, str] = {
    21: "ftp",
    22: "ssh",
    23: "telnet",
    25: "smtp",
    53: "dns",
    80: "http",
    110: "pop3",
    143: "imap",
    443: "https",
    445: "smb",
    1433: "mssql",
    2121: "ftp",
    2222: "ssh",
    3000: "http",
    3306: "mysql",
    3389: "rdp",
    5000: "http",
    5432: "postgresql",
    6379: "redis",
    8000: "http",
    8080: "http",
    8081: "http",
    8082: "http",
    8443: "https",
    8888: "http",
    9000: "http",
    18021: "ftp",
    18022: "ssh",
    18080: "http",
    18081: "http",
    18082: "http",
}

HTTP_LIKELY_PORTS = {80, 81, 443, 3000, 5000, 8000, 8008, 8080, 8081, 8082, 8088, 8443, 8888, 9000, 18080, 18081, 18082}


@dataclass
class FingerprintResult:
    port: int
    service_guess: str
    product: Optional[str] = None
    version: Optional[str] = None
    version_detected: bool = False
    fingerprint_method: str = "none"
    raw_banner: Optional[str] = None
    http_headers: dict[str, str] = field(default_factory=dict)
    note: Optional[str] = None


# Ordered signature patterns: (regex, canonical_product, service_name)
BANNER_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"OpenSSH[_/\s-]?([0-9]+\.[0-9]+(?:p[0-9]+)?)", re.IGNORECASE), "OpenSSH", "ssh"),
    (re.compile(r"vsFTPd\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE), "vsftpd", "ftp"),
    (re.compile(r"ProFTPD\s+([0-9]+\.[0-9]+(?:\.[0-9]+[a-z]?)?)", re.IGNORECASE), "ProFTPD", "ftp"),
    (re.compile(r"Apache(?:-Httpd)?/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE), "Apache HTTP Server", "http"),
    (re.compile(r"nginx/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE), "nginx", "http"),
    (re.compile(r"Microsoft-IIS/([0-9]+\.[0-9]+)", re.IGNORECASE), "Microsoft IIS", "http"),
    (re.compile(r"PHP/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE), "PHP", "http"),
    (re.compile(r"Apache-Coyote/([0-9]+\.[0-9]+)", re.IGNORECASE), "Apache Tomcat", "http"),
    (re.compile(r"Tomcat/([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE), "Apache Tomcat", "http"),
    (re.compile(r"Jetty\(?([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE), "Eclipse Jetty", "http"),
    (re.compile(r"Exim\s+([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE), "Exim", "smtp"),
    (re.compile(r"Postfix(?:\s+|/)([0-9]+\.[0-9]+(?:\.[0-9]+)?)", re.IGNORECASE), "Postfix", "smtp"),
    (re.compile(r"OpenSSL/([0-9]+\.[0-9]+\.[0-9]+[a-z]?)", re.IGNORECASE), "OpenSSL", "tls"),
    (re.compile(r"MariaDB-([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE), "MariaDB", "mysql"),
    (re.compile(r"MySQL[^\d]*([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE), "MySQL", "mysql"),
    (re.compile(r"redis_version:([0-9]+\.[0-9]+\.[0-9]+)", re.IGNORECASE), "Redis", "redis"),
]

# Product-only fallback patterns (no version number exposed -> false-positive guard!)
VERSIONLESS_PRODUCT_PATTERNS: list[tuple[re.Pattern[str], str, str]] = [
    (re.compile(r"\bnginx\b", re.IGNORECASE), "nginx", "http"),
    (re.compile(r"\bApache\b", re.IGNORECASE), "Apache HTTP Server", "http"),
    (re.compile(r"\bOpenSSH\b", re.IGNORECASE), "OpenSSH", "ssh"),
    (re.compile(r"\bMicrosoft-IIS\b", re.IGNORECASE), "Microsoft IIS", "http"),
    (re.compile(r"\bCloudflare\b", re.IGNORECASE), "Cloudflare", "http"),
    (re.compile(r"\bvsFTPd\b", re.IGNORECASE), "vsftpd", "ftp"),
    (re.compile(r"\bPostfix\b", re.IGNORECASE), "Postfix", "smtp"),
    (re.compile(r"\bExpress\b", re.IGNORECASE), "Express", "http"),
    (re.compile(r"\bWerkzeug\b", re.IGNORECASE), "Werkzeug", "http"),
    (re.compile(r"\buvicorn\b", re.IGNORECASE), "Uvicorn", "http"),
]


def _grab_passive_banner(ip: str, port: int, timeout: float) -> Optional[str]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        sock.connect((ip, port))
        data = sock.recv(1024)
        if not data:
            return None
        return data.decode("utf-8", errors="replace").strip()
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _probe_http_headers(ip: str, port: int, timeout: float) -> tuple[Optional[str], dict[str, str]]:
    for method in ("HEAD", "GET"):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            sock.connect((ip, port))
            req = (
                f"{method} / HTTP/1.1\r\n"
                f"Host: {ip}:{port}\r\n"
                f"User-Agent: SentinelScan/1.0 (Lab Security Audit)\r\n"
                f"Accept: */*\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
            sock.sendall(req)
            chunks: list[bytes] = []
            total = 0
            while total < 4096:
                chunk = sock.recv(1024)
                if not chunk:
                    break
                chunks.append(chunk)
                total += len(chunk)
                if b"\r\n\r\n" in b"".join(chunks):
                    break
            raw = b"".join(chunks).decode("utf-8", errors="replace")
            if not raw.startswith("HTTP/"):
                continue

            header_block = raw.split("\r\n\r\n", 1)[0]
            lines = header_block.splitlines()
            status_line = lines[0].strip() if lines else ""
            headers: dict[str, str] = {}
            for line in lines[1:]:
                if ":" in line:
                    k, v = line.split(":", 1)
                    headers[k.strip()] = v.strip()

            # If HEAD was rejected with 405, retry with GET
            if method == "HEAD" and "405" in status_line:
                continue

            return header_block.strip(), headers
        except OSError:
            continue
        finally:
            try:
                sock.close()
            except OSError:
                pass
    return None, {}


def _extract_product_version(
    text_sources: list[str],
    default_service: str,
) -> tuple[str, Optional[str], Optional[str], bool, Optional[str]]:
    combined = "\n".join(src for src in text_sources if src)
    if not combined.strip():
        return (
            default_service,
            None,
            None,
            False,
            "No service banner or HTTP header returned; skipped CVE lookup to prevent false positives.",
        )

    for pattern, product, service in BANNER_PATTERNS:
        match = pattern.search(combined)
        if match:
            return service, product, match.group(1), True, None

    # Generic Server: Product/Version regex fallback for HTTP headers
    generic_match = re.search(r"\b([A-Za-z][A-Za-z0-9._-]{2,24})/([0-9]+\.[0-9]+(?:\.[0-9]+[a-z0-9-]*)?)", combined)
    if generic_match:
        prod = generic_match.group(1)
        ver = generic_match.group(2)
        if prod.upper() not in {"HTTP", "SSH"}:
            return default_service, prod, ver, True, None

    for pattern, product, service in VERSIONLESS_PRODUCT_PATTERNS:
        if pattern.search(combined):
            return (
                service,
                product,
                None,
                False,
                f"Detected '{product}' without a version number. Skipped CVE correlation to prevent false positives.",
            )

    return (
        default_service,
        None,
        None,
        False,
        "Banner captured, but no identifiable software version was found; skipped CVE lookup to avoid false positives.",
    )


def fingerprint_port(ip: str, port: int, timeout: float = 1.2) -> FingerprintResult:
    """
    Stage 2: Service fingerprinting via passive socket.recv() banner grabbing
    and HTTP HEAD/GET Server: & X-Powered-By: header extraction.
    """
    default_service = COMMON_PORT_SERVICES.get(port, "unknown")

    banner: Optional[str] = None
    http_raw: Optional[str] = None
    http_headers: dict[str, str] = {}
    method = "none"

    if port in HTTP_LIKELY_PORTS:
        http_raw, http_headers = _probe_http_headers(ip, port, timeout)
        if http_raw:
            method = "http_header_extraction"
        else:
            banner = _grab_passive_banner(ip, port, min(timeout, 0.8))
            if banner:
                method = "banner_grab"
    else:
        banner = _grab_passive_banner(ip, port, min(timeout, 0.8))
        if banner:
            method = "banner_grab"
        else:
            http_raw, http_headers = _probe_http_headers(ip, port, timeout)
            if http_raw:
                method = "http_header_extraction"

    # Prioritize explicit HTTP Server / X-Powered-By headers when parsing
    parse_sources: list[str] = []
    if http_headers:
        for key in ("Server", "X-Powered-By", "server", "x-powered-by"):
            if key in http_headers:
                parse_sources.append(f"{key}: {http_headers[key]}")
    if banner:
        parse_sources.append(banner)

    service, product, version, version_detected, note = _extract_product_version(
        parse_sources, default_service
    )

    display_banner = banner
    if http_headers and not display_banner:
        header_summary = []
        if "Server" in http_headers:
            header_summary.append(f"Server: {http_headers['Server']}")
        if "X-Powered-By" in http_headers:
            header_summary.append(f"X-Powered-By: {http_headers['X-Powered-By']}")
        display_banner = " | ".join(header_summary) if header_summary else (http_raw.splitlines()[0] if http_raw else None)

    return FingerprintResult(
        port=port,
        service_guess=service,
        product=product,
        version=version,
        version_detected=version_detected,
        fingerprint_method=method,
        raw_banner=display_banner,
        http_headers=http_headers,
        note=note,
    )


def fingerprint_open_ports(ip: str, open_ports: list[int], timeout: float = 1.2) -> list[FingerprintResult]:
    if not open_ports:
        return []
    results: list[FingerprintResult] = []
    with ThreadPoolExecutor(max_workers=min(32, len(open_ports))) as executor:
        futures = [executor.submit(fingerprint_port, ip, port, timeout) for port in open_ports]
        for fut in as_completed(futures):
            results.append(fut.result())
    results.sort(key=lambda item: item.port)
    return results
