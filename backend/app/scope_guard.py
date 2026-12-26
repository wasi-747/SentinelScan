from __future__ import annotations

import ipaddress
import os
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


def _is_cloud_sandbox_mode() -> bool:
    return os.getenv("SENTINELSCAN_CLOUD_SANDBOX", "").strip().lower() in {"1", "true", "yes"}


def validate_authorized_target(target: str) -> AuthorizedTarget:
    """
    Strictly restrict SentinelScan to authorized, lab-owned targets:
    - Always allows loopback addresses (localhost, 127.0.0.0/8, ::1)
    - In local lab mode, also allows RFC 1918 private lab networks (10/8, 172.16/12, 192.168/16)
    - In cloud sandbox mode (SENTINELSCAN_CLOUD_SANDBOX=true), restricts strictly to
      loopback (127.0.0.1 / localhost) to prevent cloud-internal SSRF or VPC probing.
    - Always blocks public internet IPs and link-local cloud metadata (169.254.0.0/16).
    """
    cleaned = (target or "").strip()
    if not cleaned:
        raise ScopeViolationError("Target cannot be empty.")

    if "://" in cleaned:
        cleaned = cleaned.split("://", 1)[1]
    cleaned = cleaned.split("/", 1)[0].strip()

    if cleaned.count(":") == 1 and not cleaned.startswith("["):
        cleaned = cleaned.split(":", 1)[0]

    try:
        ip_obj = ipaddress.ip_address(cleaned)
        resolved_ip = str(ip_obj)
    except ValueError:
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
        label = (
            "Authorized Cloud Sandbox Loopback (127.0.0.1)"
            if _is_cloud_sandbox_mode()
            else "Authorized Loopback (Localhost)"
        )
        return AuthorizedTarget(
            original=cleaned,
            resolved_ip=resolved_ip,
            classification=label,
            is_loopback=True,
        )

    if ip_obj.is_link_local:
        raise ScopeViolationError(
            f"Target '{cleaned}' ({resolved_ip}) is a link-local/metadata address and is blocked for security."
        )

    if _is_cloud_sandbox_mode():
        raise ScopeViolationError(
            f"Cloud Demo Sandbox mode restricts scans strictly to loopback (127.0.0.1 / localhost). "
            f"Target '{cleaned}' ({resolved_ip}) was blocked to prevent unauthorized external or VPC scanning."
        )

    if ip_obj.is_private:
        return AuthorizedTarget(
            original=cleaned,
            resolved_ip=resolved_ip,
            classification="Authorized Private Lab Network (RFC 1918)",
            is_loopback=False,
        )

    raise ScopeViolationError(
        f"Target '{cleaned}' resolved to public IP '{resolved_ip}'. "
        "SentinelScan is strictly restricted to authorized lab-owned targets "
        "(localhost, 127.0.0.1, local VMs, or private RFC 1918 lab networks)."
    )
