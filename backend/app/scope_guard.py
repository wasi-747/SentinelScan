from __future__ import annotations

import ipaddress
import socket
from dataclasses import dataclass


@dataclass(frozen=True)
class AuthorizedTarget:
    original: str
    resolved_ip: str
    classification: str
    is_loopback: bool


class ScopeViolationError(ValueError):
    """Raised when a scan target falls outside the authorized lab scope."""


def validate_authorized_target(target: str) -> AuthorizedTarget:
    """
    Strictly restrict SentinelScan to authorized, lab-owned targets:
    - Loopback addresses (localhost, 127.0.0.0/8, ::1)
    - RFC 1918 private lab networks (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16)
    - Link-local addresses (169.254.0.0/16)

    Public internet IPs and external domains are blocked by design.
    """
    cleaned = (target or "").strip()
    if not cleaned:
        raise ScopeViolationError("Target cannot be empty.")

    # Strip accidental scheme or path if pasted from a browser
    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    cleaned = cleaned.split("/", 1)[0].strip()

    # Strip optional port only for IPv4/hostnames (not raw IPv6)
    if cleaned.count(":") == 1 and not cleaned.startswith("["):
        cleaned = cleaned.split(":", 1)[0]

    try:
        ip_obj = ipaddress.ip_address(cleaned)
        resolved_ip = str(ip_obj)
    except ValueError:
        # Resolve hostname (prefer IPv4 for lab targets)
        if cleaned.lower() == "localhost":
            resolved_ip = "127.0.0.1"
            ip_obj = ipaddress.ip_address(resolved_ip)
        else:
            try:
                infos = socket.getaddrinfo(cleaned, None, family=socket.AF_INET)
                if not infos:
                    raise ScopeViolationError(f"Could not resolve hostname '{cleaned}'.")
                resolved_ip = infos[0][4][0]
                ip_obj = ipaddress.ip_address(resolved_ip)
            except socket.gaierror as exc:
                raise ScopeViolationError(f"Unable to resolve target '{cleaned}': {exc}") from exc

    if ip_obj.is_loopback:
        return AuthorizedTarget(
            original=cleaned,
            resolved_ip=resolved_ip,
            classification="Authorized Loopback (Localhost)",
            is_loopback=True,
        )

    if ip_obj.is_private:
        return AuthorizedTarget(
            original=cleaned,
            resolved_ip=resolved_ip,
            classification="Authorized Private Lab Network (RFC 1918)",
            is_loopback=False,
        )

    if ip_obj.is_link_local:
        return AuthorizedTarget(
            original=cleaned,
            resolved_ip=resolved_ip,
            classification="Authorized Link-Local Lab Segment",
            is_loopback=False,
        )

    raise ScopeViolationError(
        f"Target '{cleaned}' resolved to public IP '{resolved_ip}'. "
        "SentinelScan is strictly restricted to authorized lab-owned targets "
        "(localhost, 127.0.0.1, local VMs, or private RFC 1918 lab networks)."
    )
