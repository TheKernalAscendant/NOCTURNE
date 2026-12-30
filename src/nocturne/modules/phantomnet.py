"""PHANTOMNET - local network inspection."""

from __future__ import annotations

import ipaddress
import shutil
import socket
import subprocess
from pathlib import Path
from typing import Any

import psutil


def _run_command(args: list[str], timeout: int = 5) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)


def get_interfaces() -> list[dict[str, Any]]:
    interfaces: list[dict[str, Any]] = []
    addrs = psutil.net_if_addrs()
    stats = psutil.net_if_stats()
    for name, addr_list in sorted(addrs.items()):
        iface: dict[str, Any] = {
            "name": name,
            "mac": "-",
            "ipv4": [],
            "ipv6": [],
            "is_up": None,
            "speed_mbps": None,
        }
        for addr in addr_list:
            family = getattr(addr, "family", None)
            if family == socket.AF_INET:
                ip = addr.address
                if addr.netmask:
                    try:
                        prefix = ipaddress.IPv4Network(f"0.0.0.0/{addr.netmask}").prefixlen
                        ip = f"{ip}/{prefix}"
                    except ValueError:
                        pass
                iface["ipv4"].append(ip)
            elif family == socket.AF_INET6:
                ip = addr.address.split("%")[0]
                iface["ipv6"].append(ip)
            elif family == getattr(psutil, "AF_LINK", object()) or family == socket.AF_PACKET:
                if addr.address:
                    iface["mac"] = addr.address
        st = stats.get(name)
        if st:
            iface["is_up"] = bool(st.isup)
            iface["speed_mbps"] = st.speed if st.speed and st.speed > 0 else None
        interfaces.append(iface)
    return interfaces


def get_dns_config() -> dict[str, Any]:
    path = Path("/etc/resolv.conf")
    nameservers: list[str] = []
    search: list[str] = []
    options: list[str] = []
    raw = ""
    if path.exists():
        try:
            raw = path.read_text(encoding="utf-8", errors="ignore")
            for line in raw.splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                parts = line.split()
                if parts[0] == "nameserver" and len(parts) >= 2:
                    nameservers.append(parts[1])
                elif parts[0] == "search":
                    search.extend(parts[1:])
                elif parts[0] == "options":
                    options.extend(parts[1:])
        except OSError as exc:
            return {"nameservers": [], "search": [], "options": [], "error": str(exc), "source": str(path)}
    return {
        "nameservers": nameservers,
        "search": search,
        "options": options,
        "source": str(path),
        "error": None if path.exists() else "/etc/resolv.conf not found",
    }


def detect_vpn(interfaces: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    if interfaces is None:
        interfaces = get_interfaces()
    vpn_name_hints = ("tun", "tap", "wg", "vpn", "tailscale", "zt", "ppp", "wireguard")
    active: list[str] = []
    for iface in interfaces:
        name = str(iface.get("name", "")).lower()
        if any(hint in name for hint in vpn_name_hints):
            # Consider up or with an IP as a signal
            if iface.get("is_up") or iface.get("ipv4") or iface.get("ipv6"):
                active.append(str(iface.get("name")))

    # Also check NetworkManager if available for active VPN connections
    nm_vpns: list[str] = []
    if shutil.which("nmcli"):
        try:
            proc = _run_command(["nmcli", "-t", "-f", "NAME,TYPE,DEVICE", "con", "show", "--active"], timeout=4)
            if proc.returncode == 0:
                for line in proc.stdout.splitlines():
                    parts = line.split(":")
                    if len(parts) >= 3 and parts[1] in {"vpn", "wireguard"}:
                        nm_vpns.append(parts[0])
        except Exception:
            pass

    combined = sorted(set(active + nm_vpns))
    return {"active": bool(combined), "connections": combined, "indicators": active}


def get_active_connections(limit: int = 25) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return [{"proto": "-", "laddr": "-", "raddr": "-", "status": "permission denied", "pid": "-", "process": "-"}]
    except Exception as exc:  # noqa: BLE001
        return [{"proto": "-", "laddr": "-", "raddr": "-", "status": f"unavailable: {exc}", "pid": "-", "process": "-"}]

    for conn in conns:
        if conn.status == psutil.CONN_LISTEN:
            continue
        proto = "tcp" if conn.type == socket.SOCK_STREAM else "udp"
        proc_name = "-"
        if conn.pid:
            try:
                proc_name = psutil.Process(conn.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_name = "?"
        laddr = f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "-"
        raddr = f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "-"
        rows.append(
            {
                "proto": proto,
                "laddr": laddr,
                "raddr": raddr,
                "status": conn.status,
                "pid": conn.pid or "-",
                "process": proc_name,
            }
        )

    # Prioritize established connections
    status_rank = {"ESTABLISHED": 0, "SYN_SENT": 1, "SYN_RECV": 2, "FIN_WAIT1": 3, "CLOSE_WAIT": 4}
    rows.sort(key=lambda r: (status_rank.get(str(r["status"]), 9), str(r["process"])))
    return rows[: max(1, limit)]


def collect_network(limit_connections: int = 25) -> dict[str, Any]:
    interfaces = get_interfaces()
    return {
        "interfaces": interfaces,
        "dns": get_dns_config(),
        "vpn": detect_vpn(interfaces),
        "connections": get_active_connections(limit=limit_connections),
    }
