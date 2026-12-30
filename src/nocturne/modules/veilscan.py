"""VEILSCAN - local Linux system inspection."""

from __future__ import annotations

import os
import platform
import shutil
import socket
import subprocess
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import psutil


def _read_os_release() -> dict[str, str]:
    data: dict[str, str] = {}
    path = Path("/etc/os-release")
    if not path.exists():
        return data
    try:
        for line in path.read_text(encoding="utf-8", errors="ignore").splitlines():
            if "=" not in line:
                continue
            key, value = line.split("=", 1)
            data[key.strip()] = value.strip().strip('"')
    except OSError:
        return {}
    return data


def get_system_info() -> dict[str, Any]:
    os_release = _read_os_release()
    distro = os_release.get("PRETTY_NAME") or os_release.get("NAME") or platform.system()
    boot_time = datetime.fromtimestamp(psutil.boot_time(), tz=timezone.utc).astimezone()
    return {
        "hostname": socket.gethostname(),
        "distro": distro,
        "kernel": platform.release(),
        "architecture": platform.machine(),
        "python": platform.python_version(),
        "boot_time": boot_time.strftime("%Y-%m-%d %H:%M:%S %Z"),
        "user": os.environ.get("USER") or os.environ.get("LOGNAME") or "unknown",
    }


def get_process_overview(limit: int = 15) -> list[dict[str, Any]]:
    processes: list[dict[str, Any]] = []
    for proc in psutil.process_iter(["pid", "name", "username", "cpu_percent", "memory_percent", "status"]):
        try:
            info = proc.info
            processes.append(
                {
                    "pid": info.get("pid"),
                    "name": info.get("name") or "?",
                    "user": info.get("username") or "?",
                    "cpu": float(info.get("cpu_percent") or 0.0),
                    "memory": float(info.get("memory_percent") or 0.0),
                    "status": info.get("status") or "?",
                }
            )
        except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
            continue
    # Prime cpu_percent values can be 0.0 on first pass; sort by memory then cpu for usefulness.
    processes.sort(key=lambda p: (p["memory"], p["cpu"]), reverse=True)
    return processes[: max(1, limit)]


def _format_addr(addr: Any) -> str:
    if not addr:
        return "-"
    ip = getattr(addr, "ip", None)
    port = getattr(addr, "port", None)
    if ip is None:
        return "-"
    if ":" in str(ip) and not str(ip).startswith("["):
        return f"[{ip}]:{port}"
    return f"{ip}:{port}"


def get_listening_ports(limit: int = 30) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    try:
        conns = psutil.net_connections(kind="inet")
    except (psutil.AccessDenied, PermissionError):
        return [
            {
                "proto": "-",
                "laddr": "-",
                "pid": "-",
                "process": "Permission denied (run with appropriate privileges for full view)",
            }
        ]
    except Exception as exc:  # noqa: BLE001 - surface safely
        return [{"proto": "-", "laddr": "-", "pid": "-", "process": f"Unavailable: {exc}"}]

    for conn in conns:
        if conn.status != psutil.CONN_LISTEN:
            continue
        proto = "tcp" if conn.type == socket.SOCK_STREAM else "udp"
        proc_name = "-"
        if conn.pid:
            try:
                proc_name = psutil.Process(conn.pid).name()
            except (psutil.NoSuchProcess, psutil.AccessDenied):
                proc_name = "?"
        results.append(
            {
                "proto": proto,
                "laddr": _format_addr(conn.laddr),
                "pid": conn.pid or "-",
                "process": proc_name,
            }
        )
    # Sort by port number when possible
    def port_key(item: dict[str, Any]) -> tuple[int, str]:
        addr = str(item["laddr"])
        try:
            port = int(addr.rsplit(":", 1)[-1].rstrip("]"))
        except ValueError:
            port = 999999
        return (port, item["proto"])

    results.sort(key=port_key)
    return results[: max(1, limit)]


def _run_command(args: list[str], timeout: int = 5) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        args,
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )


def get_firewall_status() -> dict[str, Any]:
    # Prefer firewalld on Fedora, then ufw, then nftables presence.
    if shutil.which("firewall-cmd"):
        try:
            proc = _run_command(["firewall-cmd", "--state"], timeout=4)
            state = proc.stdout.strip() or proc.stderr.strip() or "unknown"
            active = proc.returncode == 0 and state.lower() == "running"
            detail = state
            if active:
                default_zone = _run_command(["firewall-cmd", "--get-default-zone"], timeout=4)
                if default_zone.returncode == 0 and default_zone.stdout.strip():
                    detail = f"running (default zone: {default_zone.stdout.strip()})"
            return {"name": "firewalld", "active": active, "detail": detail}
        except Exception as exc:  # noqa: BLE001
            return {"name": "firewalld", "active": False, "detail": f"unavailable: {exc}"}

    if shutil.which("ufw"):
        try:
            proc = _run_command(["ufw", "status"], timeout=4)
            out = (proc.stdout or proc.stderr).strip()
            first = out.splitlines()[0] if out else "unknown"
            active = "active" in first.lower() and "inactive" not in first.lower()
            return {"name": "ufw", "active": active, "detail": first}
        except Exception as exc:  # noqa: BLE001
            return {"name": "ufw", "active": False, "detail": f"unavailable: {exc}"}

    if shutil.which("nft"):
        try:
            proc = _run_command(["nft", "list", "ruleset"], timeout=4)
            if proc.returncode != 0:
                msg = (proc.stderr or proc.stdout).strip() or "unable to read ruleset"
                return {"name": "nftables", "active": False, "detail": msg[:120]}
            rules = proc.stdout.strip()
            active = bool(rules)
            detail = "ruleset loaded" if active else "no ruleset loaded"
            return {"name": "nftables", "active": active, "detail": detail}
        except Exception as exc:  # noqa: BLE001
            return {"name": "nftables", "active": False, "detail": f"unavailable: {exc}"}

    return {"name": "none", "active": False, "detail": "No supported firewall tool detected"}


def get_update_status() -> dict[str, Any]:
    # Fedora-first: dnf check-update. Return code 100 means updates available, 0 means none.
    if shutil.which("dnf"):
        try:
            proc = _run_command(["dnf", "-q", "check-update"], timeout=20)
            if proc.returncode == 0:
                return {"manager": "dnf", "updates_available": False, "count": 0, "detail": "System is up to date"}
            if proc.returncode == 100:
                # Count package lines (ignore metadata/advisory lines)
                lines = [ln for ln in proc.stdout.splitlines() if ln.strip() and not ln.lower().startswith("last metadata")]
                # package lines usually have at least 3 columns
                pkgs = [ln for ln in lines if len(ln.split()) >= 3 and "." in ln.split()[0]]
                count = len(pkgs) if pkgs else len(lines)
                return {
                    "manager": "dnf",
                    "updates_available": True,
                    "count": count,
                    "detail": f"{count} update(s) available",
                }
            err = (proc.stderr or proc.stdout).strip().splitlines()
            detail = err[-1] if err else f"dnf exited with code {proc.returncode}"
            return {"manager": "dnf", "updates_available": None, "count": None, "detail": detail[:200]}
        except Exception as exc:  # noqa: BLE001
            return {"manager": "dnf", "updates_available": None, "count": None, "detail": f"unavailable: {exc}"}

    # Fallbacks (lightweight, non-modifying)
    if shutil.which("apt"):
        try:
            # apt list --upgradable does not modify system state but may be slower; keep timeout tight.
            proc = _run_command(["apt", "list", "--upgradable"], timeout=20)
            if proc.returncode != 0:
                return {"manager": "apt", "updates_available": None, "count": None, "detail": "unable to query updates"}
            lines = [ln for ln in proc.stdout.splitlines() if ln and not ln.startswith("Listing...")]
            return {"manager": "apt", "updates_available": bool(lines), "count": len(lines), "detail": f"{len(lines)} update(s) available"}
        except Exception as exc:  # noqa: BLE001
            return {"manager": "apt", "updates_available": None, "count": None, "detail": f"unavailable: {exc}"}

    return {"manager": "none", "updates_available": None, "count": None, "detail": "No supported package manager detected"}


def collect_scan(limit_processes: int = 15, limit_ports: int = 30) -> dict[str, Any]:
    """Collect a full VEILSCAN snapshot."""
    return {
        "system": get_system_info(),
        "processes": get_process_overview(limit=limit_processes),
        "ports": get_listening_ports(limit=limit_ports),
        "firewall": get_firewall_status(),
        "updates": get_update_status(),
    }
