"""Textual dashboard for NOCTURNE // VEIL V1."""

from __future__ import annotations

import asyncio
from datetime import datetime
from pathlib import Path
from typing import Any

from rich import box
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from textual.app import App, ComposeResult
from textual.binding import Binding
from textual.containers import Horizontal, Vertical
from textual.widgets import Button, Footer, Header, Input, Label, Static

from nocturne import __version__
from nocturne.modules import ciphercore, phantomnet, tracezero, veilscan

APP_TITLE = "NOCTURNE // VEIL"
TAGLINE = "Null Trust. Maximum Control."
DEVELOPER = "THE KERNEL ASCENDANT"

CSS = """
Screen {
    background: #050505;
    color: #d7c7ff;
}

#root {
    layout: horizontal;
    height: 1fr;
}

#sidebar {
    width: 34;
    min-width: 30;
    height: 1fr;
    background: #0a0710;
    border: heavy #a855f7;
    padding: 1 1;
}

#main {
    height: 1fr;
    border: heavy #6d28d9;
    background: #080808;
    padding: 0 1;
}

#banner {
    height: auto;
    border: round #a855f7;
    padding: 0 1;
    margin-bottom: 1;
    color: #c084fc;
    background: #0d0814;
}

#menu-title {
    color: #d8b4fe;
    margin: 0 0 1 0;
    text-style: bold;
}

.menu-btn {
    width: 100%;
    margin: 0 0 1 0;
    background: #120a1d;
    color: #e9d5ff;
    border: tall #7c3aed;
}

.menu-btn:hover {
    background: #2a1242;
    color: #f5f3ff;
    border: tall #c084fc;
}

.menu-btn.-primary {
    background: #1a0f2a;
}

#content-title {
    color: #e9d5ff;
    text-style: bold;
    padding: 1 0;
}

#content {
    height: 1fr;
    border: round #5b21b6;
    background: #050505;
    padding: 1;
    overflow: auto;
}

#status {
    height: 3;
    color: #c4b5fd;
    padding: 0 1;
}

#prompt-area {
    height: auto;
    border: round #4c1d95;
    padding: 1;
    margin-top: 1;
    display: none;
    background: #0b0811;
}

#prompt-area.visible {
    display: block;
}

#prompt-label {
    margin-bottom: 1;
    color: #d8b4fe;
}

#prompt-input {
    margin-bottom: 1;
}

#prompt-buttons {
    height: auto;
}

#prompt-buttons Button {
    margin-right: 1;
}

Header {
    background: #120a1d;
    color: #e9d5ff;
}

Footer {
    background: #120a1d;
    color: #c4b5fd;
}
"""


def _now() -> str:
    return datetime.now().astimezone().strftime("%Y-%m-%d %H:%M:%S %Z")


def _banner_text() -> Text:
    t = Text()
    t.append("NOCTURNE // VEIL\n", style="bold #d8b4fe")
    t.append(f"{TAGLINE}\n", style="#c084fc")
    t.append(f"Developer: {DEVELOPER}\n", style="#a78bfa")
    t.append(f"v{__version__}  |  local-first  |  no telemetry", style="#8b5cf6")
    return t


def _kv_table(title: str, rows: list[tuple[str, str]]) -> Table:
    table = Table(title=title, box=box.SIMPLE_HEAVY, border_style="#7c3aed", header_style="bold #d8b4fe")
    table.add_column("Field", style="#c084fc", no_wrap=True)
    table.add_column("Value", style="#e9d5ff")
    for k, v in rows:
        table.add_row(str(k), str(v))
    return table


class NocturneApp(App[None]):
    """NOCTURNE Textual application."""

    TITLE = APP_TITLE
    SUB_TITLE = TAGLINE
    CSS = CSS
    BINDINGS = [
        Binding("q", "quit", "Quit"),
        Binding("1", "show_veilscan", "Veilscan"),
        Binding("2", "show_phantomnet", "Phantomnet"),
        Binding("3", "show_ciphercore", "Ciphercore"),
        Binding("4", "show_tracezero", "Tracezero"),
        Binding("5", "show_system", "System"),
    ]

    def __init__(self) -> None:
        super().__init__()
        self._pending_action: str | None = None
        self._pending_payload: dict[str, Any] = {}

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="root"):
            with Vertical(id="sidebar"):
                yield Static(_banner_text(), id="banner")
                yield Label("MAIN MENU", id="menu-title")
                yield Button("[01] VEILSCAN", id="btn-veilscan", classes="menu-btn")
                yield Button("[02] PHANTOMNET", id="btn-phantomnet", classes="menu-btn")
                yield Button("[03] CIPHERCORE", id="btn-ciphercore", classes="menu-btn")
                yield Button("[04] TRACEZERO", id="btn-tracezero", classes="menu-btn")
                yield Button("[05] SYSTEM INFO", id="btn-system", classes="menu-btn")
                yield Button("[06] EXIT", id="btn-exit", classes="menu-btn")
            with Vertical(id="main"):
                yield Label("SYSTEM OVERVIEW", id="content-title")
                yield Static(id="content")
                yield Static("Ready.", id="status")
                with Vertical(id="prompt-area"):
                    yield Label("", id="prompt-label")
                    yield Input(placeholder="", id="prompt-input")
                    with Horizontal(id="prompt-buttons"):
                        yield Button("Run", id="prompt-run", variant="primary")
                        yield Button("Cancel", id="prompt-cancel")
        yield Footer()

    async def on_mount(self) -> None:
        self.query_one("#content", Static).update(self._welcome_renderable())
        self._set_status("Local-first mode. No telemetry. Ready.")

    def _set_status(self, message: str) -> None:
        self.query_one("#status", Static).update(f"[{_now()}] {message}")

    def _set_content(self, title: str, renderable: Any) -> None:
        self.query_one("#content-title", Label).update(title)
        self.query_one("#content", Static).update(renderable)

    def _show_prompt(self, label: str, placeholder: str, action: str, payload: dict[str, Any] | None = None, password: bool = False) -> None:
        self._pending_action = action
        self._pending_payload = payload or {}
        area = self.query_one("#prompt-area")
        area.add_class("visible")
        self.query_one("#prompt-label", Label).update(label)
        inp = self.query_one("#prompt-input", Input)
        inp.value = ""
        inp.placeholder = placeholder
        inp.password = password
        inp.focus()

    def _hide_prompt(self) -> None:
        self._pending_action = None
        self._pending_payload = {}
        area = self.query_one("#prompt-area")
        area.remove_class("visible")
        inp = self.query_one("#prompt-input", Input)
        inp.value = ""
        inp.password = False
        inp.placeholder = ""

    def _welcome_renderable(self) -> Panel:
        grid = Table.grid(expand=True)
        grid.add_column()
        grid.add_row(Text("NOCTURNE // VEIL V1", style="bold #d8b4fe"))
        grid.add_row(Text("Null Trust. Maximum Control.", style="#c084fc"))
        grid.add_row(Text(""))
        grid.add_row(Text("Select a module from the menu.", style="#e9d5ff"))
        grid.add_row(Text("All operations are local. No cloud. No telemetry.", style="#a78bfa"))
        grid.add_row(Text(""))
        grid.add_row(Text("Modules:", style="bold #d8b4fe"))
        grid.add_row(Text("  [01] VEILSCAN    - system inspection", style="#ddd6fe"))
        grid.add_row(Text("  [02] PHANTOMNET  - network inspection", style="#ddd6fe"))
        grid.add_row(Text("  [03] CIPHERCORE  - crypto utilities", style="#ddd6fe"))
        grid.add_row(Text("  [04] TRACEZERO   - metadata & exposure checks", style="#ddd6fe"))
        grid.add_row(Text("  [05] SYSTEM INFO - local system summary", style="#ddd6fe"))
        return Panel(grid, title="NOCTURNE", border_style="#7c3aed", box=box.HEAVY)

    # ---------- Actions / menu ----------

    def action_show_veilscan(self) -> None:
        self.run_worker(self._render_veilscan(), exclusive=True, group="module")

    def action_show_phantomnet(self) -> None:
        self.run_worker(self._render_phantomnet(), exclusive=True, group="module")

    def action_show_ciphercore(self) -> None:
        self.run_worker(self._render_ciphercore_menu(), exclusive=True, group="module")

    def action_show_tracezero(self) -> None:
        self.run_worker(self._render_tracezero_menu(), exclusive=True, group="module")

    def action_show_system(self) -> None:
        self.run_worker(self._render_system_info(), exclusive=True, group="module")

    async def on_button_pressed(self, event: Button.Pressed) -> None:
        bid = event.button.id or ""
        if bid == "btn-veilscan":
            self.action_show_veilscan()
        elif bid == "btn-phantomnet":
            self.action_show_phantomnet()
        elif bid == "btn-ciphercore":
            self.action_show_ciphercore()
        elif bid == "btn-tracezero":
            self.action_show_tracezero()
        elif bid == "btn-system":
            self.action_show_system()
        elif bid == "btn-exit":
            self.exit()
        elif bid == "prompt-cancel":
            self._hide_prompt()
            self._set_status("Action cancelled.")
        elif bid == "prompt-run":
            await self._handle_prompt_submit()

    async def on_input_submitted(self, event: Input.Submitted) -> None:
        if event.input.id == "prompt-input":
            await self._handle_prompt_submit()



    # ---------- Renderers ----------

    async def _render_veilscan(self) -> None:
        self._set_status("Running VEILSCAN...")
        data = await asyncio.to_thread(veilscan.collect_scan)
        self._set_content("VEILSCAN // SYSTEM INSPECTION", self._veilscan_renderable(data))
        self._set_status("VEILSCAN complete.")

    def _veilscan_renderable(self, data: dict[str, Any]) -> Any:
        sys = data["system"]
        fw = data["firewall"]
        upd = data["updates"]

        layout = Table.grid(expand=True)
        layout.add_column()

        layout.add_row(_kv_table("System", [
            ("Hostname", sys["hostname"]),
            ("Distro", sys["distro"]),
            ("Kernel", sys["kernel"]),
            ("Arch", sys["architecture"]),
            ("User", sys["user"]),
            ("Boot", sys["boot_time"]),
            ("Python", sys["python"]),
        ]))

        fw_status = "ACTIVE" if fw.get("active") else "INACTIVE/UNKNOWN"
        upd_detail = upd.get("detail", "-")
        layout.add_row(_kv_table("Security Posture", [
            ("Firewall", f"{fw.get('name', '-')}: {fw_status}"),
            ("Firewall Detail", fw.get("detail", "-")),
            ("Updates", f"{upd.get('manager', '-')}: {upd_detail}"),
        ]))

        proc_table = Table(title="Running Processes (top by memory)", box=box.SIMPLE_HEAVY, border_style="#7c3aed", header_style="bold #d8b4fe")
        proc_table.add_column("PID", style="#c084fc", justify="right")
        proc_table.add_column("Name", style="#e9d5ff")
        proc_table.add_column("User", style="#a78bfa")
        proc_table.add_column("CPU%", justify="right")
        proc_table.add_column("MEM%", justify="right")
        proc_table.add_column("Status")
        for p in data["processes"]:
            proc_table.add_row(str(p["pid"]), str(p["name"])[:28], str(p["user"])[:16], f"{p['cpu']:.1f}", f"{p['memory']:.2f}", str(p["status"]))
        layout.add_row(proc_table)

        port_table = Table(title="Listening Ports", box=box.SIMPLE_HEAVY, border_style="#7c3aed", header_style="bold #d8b4fe")
        port_table.add_column("Proto", style="#c084fc")
        port_table.add_column("Local Address", style="#e9d5ff")
        port_table.add_column("PID", justify="right")
        port_table.add_column("Process")
        for p in data["ports"]:
            port_table.add_row(str(p["proto"]), str(p["laddr"]), str(p["pid"]), str(p["process"]))
        layout.add_row(port_table)
        return Panel(layout, title="VEILSCAN", border_style="#a855f7", box=box.HEAVY)

    async def _render_phantomnet(self) -> None:
        self._set_status("Running PHANTOMNET...")
        data = await asyncio.to_thread(phantomnet.collect_network)
        self._set_content("PHANTOMNET // NETWORK INSPECTION", self._phantomnet_renderable(data))
        self._set_status("PHANTOMNET complete.")

    def _phantomnet_renderable(self, data: dict[str, Any]) -> Any:
        layout = Table.grid(expand=True)
        layout.add_column()

        iface_table = Table(title="Network Interfaces", box=box.SIMPLE_HEAVY, border_style="#7c3aed", header_style="bold #d8b4fe")
        iface_table.add_column("Name", style="#c084fc")
        iface_table.add_column("Up")
        iface_table.add_column("MAC")
        iface_table.add_column("IPv4")
        iface_table.add_column("IPv6")
        for iface in data["interfaces"]:
            up = "yes" if iface.get("is_up") else "no" if iface.get("is_up") is not None else "?"
            iface_table.add_row(
                str(iface.get("name")),
                up,
                str(iface.get("mac") or "-"),
                ", ".join(iface.get("ipv4") or []) or "-",
                ", ".join(iface.get("ipv6") or [])[:80] or "-",
            )
        layout.add_row(iface_table)

        dns = data["dns"]
        layout.add_row(_kv_table("DNS Configuration", [
            ("Source", dns.get("source", "-")),
            ("Nameservers", ", ".join(dns.get("nameservers") or []) or "-"),
            ("Search", ", ".join(dns.get("search") or []) or "-"),
            ("Options", ", ".join(dns.get("options") or []) or "-"),
            ("Error", dns.get("error") or "-"),
        ]))

        vpn = data["vpn"]
        layout.add_row(_kv_table("VPN Detection", [
            ("Active", "YES" if vpn.get("active") else "NO"),
            ("Connections/Indicators", ", ".join(vpn.get("connections") or []) or "-"),
        ]))

        conn_table = Table(title="Active Connections", box=box.SIMPLE_HEAVY, border_style="#7c3aed", header_style="bold #d8b4fe")
        conn_table.add_column("Proto", style="#c084fc")
        conn_table.add_column("Local")
        conn_table.add_column("Remote")
        conn_table.add_column("Status")
        conn_table.add_column("PID", justify="right")
        conn_table.add_column("Process")
        for c in data["connections"]:
            conn_table.add_row(str(c["proto"]), str(c["laddr"]), str(c["raddr"]), str(c["status"]), str(c["pid"]), str(c["process"]))
        layout.add_row(conn_table)
        return Panel(layout, title="PHANTOMNET", border_style="#a855f7", box=box.HEAVY)

    async def _render_system_info(self) -> None:
        self._set_status("Collecting system info...")
        sys = await asyncio.to_thread(veilscan.get_system_info)
        fw = await asyncio.to_thread(veilscan.get_firewall_status)
        upd = await asyncio.to_thread(veilscan.get_update_status)
        vpn = await asyncio.to_thread(phantomnet.detect_vpn)
        rows = [
            ("Hostname", sys["hostname"]),
            ("Distro", sys["distro"]),
            ("Kernel", sys["kernel"]),
            ("Architecture", sys["architecture"]),
            ("User", sys["user"]),
            ("Boot Time", sys["boot_time"]),
            ("Firewall", f"{fw.get('name')}: {fw.get('detail')}"),
            ("Updates", f"{upd.get('manager')}: {upd.get('detail')}"),
            ("VPN Active", "YES" if vpn.get("active") else "NO"),
            ("NOCTURNE Version", __version__),
        ]
        self._set_content("SYSTEM INFO // LOCAL STATUS", Panel(_kv_table("System Info", rows), border_style="#a855f7", box=box.HEAVY))
        self._set_status("System info ready.")

    async def _render_ciphercore_menu(self) -> None:
        menu = Table.grid(expand=True)
        menu.add_column()
        menu.add_row(Text("CIPHERCORE // CRYPTO UTILITIES", style="bold #d8b4fe"))
        menu.add_row(Text("Choose an action below. Files are never overwritten.", style="#c4b5fd"))
        menu.add_row(Text(""))
        menu.add_row(Text("[A] Generate secure password", style="#e9d5ff"))
        menu.add_row(Text("[B] SHA-256 hash a file", style="#e9d5ff"))
        menu.add_row(Text("[C] Verify file integrity (SHA-256)", style="#e9d5ff"))
        menu.add_row(Text("[D] Encrypt file (AES-256-GCM)", style="#e9d5ff"))
        menu.add_row(Text("[E] Decrypt file (AES-256-GCM)", style="#e9d5ff"))
        menu.add_row(Text(""))
        menu.add_row(Text("Use the prompt below to run an action.", style="#a78bfa"))

        # Show quick action buttons via prompt shortcuts
        action_table = Table(box=box.SIMPLE, border_style="#7c3aed")
        action_table.add_column("Command", style="#c084fc", no_wrap=True)
        action_table.add_column("What to enter", style="#e9d5ff")
        action_table.add_row("password", "Length (8-256), default 20")
        action_table.add_row("hash", "File path")
        action_table.add_row("verify", "File path, then expected hash")
        action_table.add_row("encrypt", "File path, then passphrase")
        action_table.add_row("decrypt", ".enc file path, then passphrase")

        wrapper = Table.grid(expand=True)
        wrapper.add_column()
        wrapper.add_row(Panel(menu, border_style="#7c3aed", box=box.HEAVY))
        wrapper.add_row(action_table)
        wrapper.add_row(Text("\nType an action name (password/hash/verify/encrypt/decrypt) and press Run.", style="#d8b4fe"))

        self._set_content("CIPHERCORE // CRYPTO UTILITIES", Panel(wrapper, border_style="#a855f7", box=box.HEAVY))
        # Use a single dispatcher prompt
        self._show_prompt("CIPHERCORE action (password/hash/verify/encrypt/decrypt):", "password", "cipher_dispatch")
        self._set_status("CIPHERCORE ready.")

    async def _render_tracezero_menu(self) -> None:
        menu = Table.grid(expand=True)
        menu.add_column()
        menu.add_row(Text("TRACEZERO // EXPOSURE CONTROL", style="bold #d8b4fe"))
        menu.add_row(Text("Inspect metadata, scan for exposed secrets, and check permissions.", style="#c4b5fd"))
        menu.add_row(Text("Secrets are always redacted in output.", style="#c4b5fd"))
        menu.add_row(Text(""))
        action_table = Table(box=box.SIMPLE, border_style="#7c3aed")
        action_table.add_column("Command", style="#c084fc")
        action_table.add_column("What to enter", style="#e9d5ff")
        action_table.add_row("meta", "Path to image/document/file")
        action_table.add_row("scan", "Directory to scan for exposed API keys/secrets")
        action_table.add_row("perms", "Directory to check sensitive file permissions")
        action_table.add_row("redact", "File path to redact discovered secrets (in-place)")
        wrapper = Table.grid(expand=True)
        wrapper.add_column()
        wrapper.add_row(Panel(menu, border_style="#7c3aed", box=box.HEAVY))
        wrapper.add_row(action_table)
        wrapper.add_row(Text("\nType an action name (meta/scan/perms/redact) and press Run.", style="#d8b4fe"))
        self._set_content("TRACEZERO // EXPOSURE CONTROL", Panel(wrapper, border_style="#a855f7", box=box.HEAVY))
        self._show_prompt("TRACEZERO action (meta/scan/perms/redact):", "scan", "trace_dispatch")
        self._set_status("TRACEZERO ready.")

    # ---------- Prompt dispatchers ----------

    async def _handle_dispatch(self, kind: str, value: str) -> None:
        v = value.strip().lower()
        if kind == "cipher":
            if v == "password":
                self._show_prompt("Password length (8-256):", "20", "cipher_password")
            elif v == "hash":
                self._show_prompt("File path to hash (SHA-256):", "/path/to/file", "cipher_hash")
            elif v == "verify":
                self._show_prompt("File path to verify:", "/path/to/file", "cipher_verify_path")
            elif v == "encrypt":
                self._show_prompt("File path to encrypt (output will be .enc):", "/path/to/file", "cipher_encrypt_path")
            elif v == "decrypt":
                self._show_prompt("Encrypted .enc file path to decrypt:", "/path/to/file.enc", "cipher_decrypt_path")
            else:
                self._set_status("Unknown CIPHERCORE action. Use password/hash/verify/encrypt/decrypt.")
        elif kind == "trace":
            if v == "meta":
                self._show_prompt("File path to inspect metadata:", "/path/to/file", "trace_meta")
            elif v == "scan":
                self._show_prompt("Directory to scan for exposed secrets:", ".", "trace_scan")
            elif v == "perms":
                self._show_prompt("Directory to check sensitive file permissions:", ".", "trace_perms")
            elif v == "redact":
                self._show_prompt("File path to redact secrets in-place (explicit action):", "/path/to/file", "trace_redact")
            else:
                self._set_status("Unknown TRACEZERO action. Use meta/scan/perms/redact.")

    # Hook dispatch actions through on_input/button handler
    async def on_input_changed(self, event: Input.Changed) -> None:
        # No-op: keeps UI responsive; validation is on submit.
        return

    async def _handle_prompt_submit_dispatch_override(self, action: str, value: str) -> bool:
        if action == "cipher_dispatch":
            self._hide_prompt()
            await self._handle_dispatch("cipher", value)
            return True
        if action == "trace_dispatch":
            self._hide_prompt()
            await self._handle_dispatch("trace", value)
            return True
        return False

    async def _handle_prompt_submit(self) -> None:
        action = self._pending_action
        payload = dict(self._pending_payload)
        value = self.query_one("#prompt-input", Input).value.strip()
        if not action:
            return
        if await self._handle_prompt_submit_dispatch_override(action, value):
            return
        # fall back to original logic by inlining the non-dispatch branches
        if action == "cipher_hash":
            self._hide_prompt()
            self.run_worker(self._do_hash(value), exclusive=True, group="module")
        elif action == "cipher_verify_path":
            if not value:
                self._set_status("Path required.")
                return
            payload["path"] = value
            self._show_prompt("Enter expected SHA-256 hash:", "hex digest", "cipher_verify_hash", payload)
        elif action == "cipher_verify_hash":
            self._hide_prompt()
            payload["expected"] = value
            self.run_worker(self._do_verify(payload["path"], payload["expected"]), exclusive=True, group="module")
        elif action == "cipher_encrypt_path":
            if not value:
                self._set_status("Path required.")
                return
            payload["path"] = value
            self._show_prompt("Enter passphrase for encryption:", "passphrase (input hidden)", "cipher_encrypt_pass", payload, password=True)
        elif action == "cipher_encrypt_pass":
            self._hide_prompt()
            self.run_worker(self._do_encrypt(payload["path"], value), exclusive=True, group="module")
        elif action == "cipher_decrypt_path":
            if not value:
                self._set_status("Path required.")
                return
            payload["path"] = value
            self._show_prompt("Enter passphrase for decryption:", "passphrase (input hidden)", "cipher_decrypt_pass", payload, password=True)
        elif action == "cipher_decrypt_pass":
            self._hide_prompt()
            self.run_worker(self._do_decrypt(payload["path"], value), exclusive=True, group="module")
        elif action == "cipher_password":
            self._hide_prompt()
            self.run_worker(self._do_password(value), exclusive=True, group="module")
        elif action == "trace_meta":
            self._hide_prompt()
            self.run_worker(self._do_metadata(value), exclusive=True, group="module")
        elif action == "trace_scan":
            self._hide_prompt()
            self.run_worker(self._do_secret_scan(value), exclusive=True, group="module")
        elif action == "trace_perms":
            self._hide_prompt()
            self.run_worker(self._do_perm_scan(value), exclusive=True, group="module")
        elif action == "trace_redact":
            self._hide_prompt()
            self.run_worker(self._do_redact(value), exclusive=True, group="module")
        else:
            self._hide_prompt()
            self._set_status("Unknown action.")

    # ---------- Module actions ----------

    async def _do_password(self, value: str) -> None:
        try:
            length = int(value) if value else 20
            pwd = await asyncio.to_thread(ciphercore.generate_password, length, True)
            table = _kv_table("Password Generated", [
                ("Length", str(len(pwd))),
                ("Symbols", "yes"),
                ("Password", pwd),
            ])
            self._set_content("CIPHERCORE // PASSWORD", Panel(table, border_style="#a855f7", box=box.HEAVY))
            self._set_status("Password generated locally.")
        except Exception as exc:  # noqa: BLE001
            self._show_error("CIPHERCORE", exc)

    async def _do_hash(self, path: str) -> None:
        try:
            if not path:
                raise ValueError("File path is required")
            digest = await asyncio.to_thread(ciphercore.sha256_file, path)
            table = _kv_table("SHA-256 Hash", [("File", path), ("SHA-256", digest)])
            self._set_content("CIPHERCORE // HASH", Panel(table, border_style="#a855f7", box=box.HEAVY))
            self._set_status("Hash computed.")
        except Exception as exc:  # noqa: BLE001
            self._show_error("CIPHERCORE", exc)

    async def _do_verify(self, path: str, expected: str) -> None:
        try:
            if not path or not expected:
                raise ValueError("File path and expected hash are required")
            result = await asyncio.to_thread(ciphercore.verify_file_integrity, path, expected)
            table = _kv_table("Integrity Verification", [
                ("File", result["path"]),
                ("Expected", result["expected"]),
                ("Actual", result["actual"]),
                ("Match", "YES" if result["match"] else "NO"),
            ])
            self._set_content("CIPHERCORE // VERIFY", Panel(table, border_style="#a855f7", box=box.HEAVY))
            self._set_status("Integrity check complete.")
        except Exception as exc:  # noqa: BLE001
            self._show_error("CIPHERCORE", exc)

    async def _do_encrypt(self, path: str, passphrase: str) -> None:
        try:
            if not path or not passphrase:
                raise ValueError("File path and passphrase are required")
            result = await asyncio.to_thread(ciphercore.encrypt_file, path, passphrase)
            table = _kv_table("File Encrypted", [
                ("Input", result["input"]),
                ("Output", result["output"]),
                ("Algorithm", result["algorithm"]),
                ("KDF", f"{result['kdf']} ({result['iterations']} iterations)"),
                ("Size", f"{result['size_bytes']} bytes"),
                ("Original overwritten", "NO"),
            ])
            self._set_content("CIPHERCORE // ENCRYPT", Panel(table, border_style="#a855f7", box=box.HEAVY))
            self._set_status("File encrypted.")
        except Exception as exc:  # noqa: BLE001
            self._show_error("CIPHERCORE", exc)

    async def _do_decrypt(self, path: str, passphrase: str) -> None:
        try:
            if not path or not passphrase:
                raise ValueError("File path and passphrase are required")
            result = await asyncio.to_thread(ciphercore.decrypt_file, path, passphrase)
            table = _kv_table("File Decrypted", [
                ("Input", result["input"]),
                ("Output", result["output"]),
                ("Algorithm", result["algorithm"]),
                ("Size", f"{result['size_bytes']} bytes"),
            ])
            self._set_content("CIPHERCORE // DECRYPT", Panel(table, border_style="#a855f7", box=box.HEAVY))
            self._set_status("File decrypted.")
        except Exception as exc:  # noqa: BLE001
            self._show_error("CIPHERCORE", exc)

    async def _do_metadata(self, path: str) -> None:
        try:
            if not path:
                raise ValueError("File path is required")
            info = await asyncio.to_thread(tracezero.inspect_metadata, path)
            rows = [
                ("File", info["path"]),
                ("Size", f"{info['size_bytes']} bytes"),
                ("Mode", info["mode"]),
                ("UID/GID", f"{info['uid']}/{info['gid']}"),
            ]
            details = info.get("details", {})
            for k, v in details.items():
                rows.append((str(k), str(v)))
            if info.get("warnings"):
                rows.append(("Warnings", "; ".join(info["warnings"])))
            self._set_content("TRACEZERO // METADATA", Panel(_kv_table("Metadata Inspection", rows), border_style="#a855f7", box=box.HEAVY))
            self._set_status("Metadata inspection complete.")
        except Exception as exc:  # noqa: BLE001
            self._show_error("TRACEZERO", exc)

    async def _do_secret_scan(self, path: str) -> None:
        try:
            target = path or "."
            findings = await asyncio.to_thread(tracezero.find_exposed_secrets, target)
            table = Table(title=f"Secret Scan Findings ({len(findings)})", box=box.SIMPLE_HEAVY, border_style="#7c3aed", header_style="bold #d8b4fe")
            table.add_column("Type", style="#c084fc")
            table.add_column("File", style="#e9d5ff")
            table.add_column("Line", justify="right")
            table.add_column("Redacted")
            for f in findings[:200]:
                table.add_row(str(f["type"]), str(f["file"]), str(f["line"]), str(f["redacted"]))
            if not findings:
                self._set_content("TRACEZERO // SECRET SCAN", Panel(Text("No exposed secrets detected by pattern scan.", style="#a7f3d0"), border_style="#a855f7", box=box.HEAVY))
            else:
                self._set_content("TRACEZERO // SECRET SCAN", Panel(table, border_style="#a855f7", box=box.HEAVY))
            self._set_status(f"Secret scan complete. {len(findings)} finding(s).")
        except Exception as exc:  # noqa: BLE001
            self._show_error("TRACEZERO", exc)

    async def _do_perm_scan(self, path: str) -> None:
        try:
            target = path or "."
            issues = await asyncio.to_thread(tracezero.check_sensitive_permissions, target)
            table = Table(title=f"Sensitive Permission Issues ({len(issues)})", box=box.SIMPLE_HEAVY, border_style="#7c3aed", header_style="bold #d8b4fe")
            table.add_column("Mode", style="#c084fc")
            table.add_column("File", style="#e9d5ff")
            table.add_column("Issue")
            for i in issues[:200]:
                table.add_row(str(i["mode"]), str(i["file"]), str(i["issue"]))
            if not issues:
                self._set_content("TRACEZERO // PERMISSIONS", Panel(Text("No risky permissions detected for sensitive files.", style="#a7f3d0"), border_style="#a855f7", box=box.HEAVY))
            else:
                self._set_content("TRACEZERO // PERMISSIONS", Panel(table, border_style="#a855f7", box=box.HEAVY))
            self._set_status(f"Permission scan complete. {len(issues)} issue(s).")
        except Exception as exc:  # noqa: BLE001
            self._show_error("TRACEZERO", exc)

    async def _do_redact(self, path: str) -> None:
        try:
            if not path:
                raise ValueError("File path is required")
            result = await asyncio.to_thread(tracezero.redact_file_secrets, path)
            table = _kv_table("Secret Redaction", [
                ("File", result["file"]),
                ("Replacements", str(result["replacements"])),
                ("Changed", "YES" if result["changed"] else "NO"),
            ])
            note = "Only matched secret patterns were replaced with [REDACTED]."
            grid = Table.grid(expand=True)
            grid.add_column()
            grid.add_row(table)
            grid.add_row(Text(note, style="#c4b5fd"))
            self._set_content("TRACEZERO // REDACT", Panel(grid, border_style="#a855f7", box=box.HEAVY))
            self._set_status("Redaction complete.")
        except Exception as exc:  # noqa: BLE001
            self._show_error("TRACEZERO", exc)

    def _show_error(self, module: str, exc: Exception) -> None:
        msg = str(exc) or exc.__class__.__name__
        panel = Panel(
            Text(f"{module} error: {msg}", style="bold #fca5a5"),
            title="ERROR",
            border_style="#ef4444",
            box=box.HEAVY,
        )
        self._set_content(f"{module} // ERROR", panel)
        self._set_status(f"Error: {msg}")


def run() -> None:
    NocturneApp().run()
