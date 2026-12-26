from __future__ import annotations

import ctypes
import os
import platform
import socket
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass
from typing import Optional

from .models import ScanMode


@dataclass
class SynCapability:
    scapy_installed: bool
    is_admin: bool
    pcap_available: bool
    supported_for_non_loopback: bool
    reason: str


@dataclass
class ReconResult:
    open_ports: list[int]
    total_scanned: int
    method_used: str
    fallback_reason: Optional[str]
    duration_ms: int
    syn_capability: SynCapability


def _is_privileged() -> bool:
    if platform.system() == "Windows":
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except Exception:
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0


def check_syn_capability() -> SynCapability:
    """Detect whether raw Scapy TCP SYN probing is usable in the current OS environment."""
    is_admin = _is_privileged()
    try:
        from scapy.config import conf  # type: ignore

        scapy_installed = True
        pcap_available = bool(getattr(conf, "use_pcap", False)) or platform.system() != "Windows"
    except Exception as exc:
        return SynCapability(
            scapy_installed=False,
            is_admin=is_admin,
            pcap_available=False,
            supported_for_non_loopback=False,
            reason=f"Scapy unavailable ({exc}); using standard TCP socket fallback.",
        )

    if platform.system() == "Windows":
        if not pcap_available:
            return SynCapability(
                scapy_installed=scapy_installed,
                is_admin=is_admin,
                pcap_available=False,
                supported_for_non_loopback=False,
                reason="Npcap/libpcap driver not active on Windows; using TCP socket fallback.",
            )
        if not is_admin:
            return SynCapability(
                scapy_installed=scapy_installed,
                is_admin=False,
                pcap_available=pcap_available,
                supported_for_non_loopback=False,
                reason="Administrator privileges required for raw Scapy SYN packets on Windows; using TCP socket fallback.",
            )
    else:
        if not is_admin:
            return SynCapability(
                scapy_installed=scapy_installed,
                is_admin=False,
                pcap_available=pcap_available,
                supported_for_non_loopback=False,
                reason="Root/CAP_NET_RAW privileges required for Scapy SYN scan; using TCP socket fallback.",
            )

    return SynCapability(
        scapy_installed=scapy_installed,
        is_admin=is_admin,
        pcap_available=pcap_available,
        supported_for_non_loopback=True,
        reason="Raw Scapy TCP SYN probing available.",
    )


def _probe_port_socket(ip: str, port: int, timeout: float) -> Optional[int]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.settimeout(timeout)
    try:
        result = sock.connect_ex((ip, port))
        if result == 0:
            return port
        return None
    except OSError:
        return None
    finally:
        try:
            sock.close()
        except OSError:
            pass


def _probe_port_scapy_syn(ip: str, port: int, timeout: float) -> Optional[int]:
    """Perform a single half-open TCP SYN probe and politely send RST on SYN-ACK."""
    from scapy.all import IP, TCP, RandShort, send, sr1  # type: ignore

    sport = int(RandShort())
    syn_pkt = IP(dst=ip) / TCP(sport=sport, dport=port, flags="S")
    resp = sr1(syn_pkt, timeout=timeout, verbose=0)
    if resp is not None and resp.haslayer(TCP):
        tcp_layer = resp.getlayer(TCP)
        # 0x12 == SYN + ACK
        if tcp_layer.flags == 0x12:
            rst_pkt = IP(dst=ip) / TCP(sport=sport, dport=port, flags="R")
            send(rst_pkt, verbose=0)
            return port
    return None


def run_port_recon(
    target_ip: str,
    ports: list[int],
    is_loopback: bool,
    mode: ScanMode = "auto",
    timeout: float = 0.8,
    max_workers: int = 64,
) -> ReconResult:
    """
    Stage 1: Multi-threaded port reconnaissance using ThreadPoolExecutor.
    Selects Scapy SYN probing when explicitly possible and falls back cleanly
    to standard TCP socket connect probing on Windows/unprivileged/loopback setups.
    """
    start = time.perf_counter()
    capability = check_syn_capability()

    use_syn = False
    fallback_reason: Optional[str] = None

    if mode == "connect":
        method_used = "TCP_CONNECT_SOCKET"
        fallback_reason = None
    else:
        if is_loopback and platform.system() == "Windows":
            method_used = "TCP_CONNECT_FALLBACK"
            fallback_reason = (
                "Windows loopback (127.0.0.1) bypasses standard NDIS raw packet capture; "
                "automatically fell back from Scapy SYN to TCP socket connect()."
            )
        elif capability.supported_for_non_loopback:
            use_syn = True
            method_used = "TCP_SYN_SCAPY"
        else:
            method_used = "TCP_CONNECT_FALLBACK"
            fallback_reason = capability.reason

    unique_ports = sorted({p for p in ports if 1 <= p <= 65535})
    worker_count = min(max_workers, max(1, len(unique_ports)))
    open_ports: list[int] = []

    if use_syn:
        # Test SYN execution safely; if OS/driver throws runtime error, fall back cleanly
        try:
            with ThreadPoolExecutor(max_workers=min(worker_count, 16)) as executor:
                futures = [
                    executor.submit(_probe_port_scapy_syn, target_ip, port, timeout)
                    for port in unique_ports
                ]
                for fut in as_completed(futures):
                    res = fut.result()
                    if res is not None:
                        open_ports.append(res)
        except Exception as exc:
            use_syn = False
            method_used = "TCP_CONNECT_FALLBACK"
            fallback_reason = f"Scapy SYN runtime fallback ({exc}); completed via TCP socket connect()."
            open_ports = []

    if not use_syn:
        with ThreadPoolExecutor(max_workers=worker_count) as executor:
            futures = [
                executor.submit(_probe_port_socket, target_ip, port, timeout)
                for port in unique_ports
            ]
            for fut in as_completed(futures):
                res = fut.result()
                if res is not None:
                    open_ports.append(res)

    open_ports.sort()
    duration_ms = int((time.perf_counter() - start) * 1000)

    return ReconResult(
        open_ports=open_ports,
        total_scanned=len(unique_ports),
        method_used=method_used,
        fallback_reason=fallback_reason,
        duration_ms=duration_ms,
        syn_capability=capability,
    )
