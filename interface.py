"""Adapter control: monitor mode on/off, channel switching, managed restore."""

from __future__ import annotations

import re
import sys

from utils import (
    ToolError,
    is_linux,
    require_linux,
    require_root,
    run,
    which,
)

# Matches the candidate interfaces in both classic
# ("monitor mode enabled on wlan0mon") and newer
# ("monitor mode vif enabled for [phy0]wlan0 on [phy0]wlan0mon") phrasing.
_IFACE_RE = re.compile(
    r"(?:on|for)\s+\[?(?:phy\d+\]?)?([A-Za-z0-9_.-]+)",
    re.IGNORECASE,
)


class MonitorSession:
    """Enable monitor mode on entry and restore managed mode on exit."""

    def __init__(self, iface: str, no_monitor: bool = False) -> None:
        self.requested = iface
        self.no_monitor = no_monitor
        self.active = iface
        self.created: str | None = None

    def __enter__(self) -> str:
        if not is_linux() or self.no_monitor:
            return self.active
        if interface_mode(self.requested) == "monitor":
            return self.active
        self.active = enable_monitor(self.requested)
        self.created = self.active
        print(f"[*] monitor mode enabled: {self.active}")
        return self.active

    def __exit__(self, exc_type, exc, tb) -> bool:
        if self.created:
            try:
                disable_monitor(self.created, self.requested)
                print(f"[*] restored {self.requested} to managed mode.")
            except ToolError as err:
                print(f"warning: could not restore managed mode: {err}", file=sys.stderr)
        return False


def list_interfaces() -> list[dict]:
    """Return wireless interfaces reported by ``iw dev``."""
    require_linux("Listing wireless interfaces")
    if which("iw") is None:
        raise ToolError("'iw' not found. Install it with: sudo apt install iw")

    proc = run(["iw", "dev"], check=False)
    interfaces: list[dict] = []
    current: dict | None = None

    for raw in proc.stdout.splitlines():
        line = raw.strip()
        if line.startswith("Interface "):
            current = {"name": line.split()[1], "type": None, "channel": None}
            interfaces.append(current)
        elif current is None:
            continue
        elif line.startswith("type "):
            current["type"] = line.split(None, 1)[1].strip()
        elif line.startswith("channel "):
            try:
                current["channel"] = int(line.split()[1])
            except (IndexError, ValueError):
                current["channel"] = None

    return interfaces


def interface_mode(name: str) -> str | None:
    """Return the current mode (managed/monitor/...) or None if unknown."""
    try:
        for iface in list_interfaces():
            if iface["name"] == name:
                return iface["type"]
    except ToolError:
        return None
    return None


def _parse_monitor_name(text: str) -> str | None:
    candidates: list[str] = []
    for line in text.splitlines():
        if "monitor mode" not in line.lower():
            continue
        for match in _IFACE_RE.finditer(line):
            candidate = match.group(1).strip("[]")
            if candidate not in candidates:
                candidates.append(candidate)
    if not candidates:
        return None

    # Newer airmon-ng output names both the base interface and the created
    # monitor VIF; prefer the one that is actually a monitor interface.
    for candidate in reversed(candidates):
        if candidate.endswith("mon") or interface_mode(candidate) == "monitor":
            return candidate
    return candidates[-1]


def _manual_enable(name: str) -> str:
    """Switch ``name`` to monitor mode, or create ``<name>mon`` if needed."""
    run(["ip", "link", "set", name, "down"], check=False)
    switched = run(["iw", "dev", name, "set", "type", "monitor"], check=False)
    if switched.returncode == 0:
        run(["ip", "link", "set", name, "up"], check=False)
        if interface_mode(name) == "monitor":
            return name

    # Some drivers cannot change the type of the existing interface; create a
    # dedicated monitor virtual interface instead.
    run(["ip", "link", "set", name, "up"], check=False)
    monitor = f"{name}mon"
    created = run(
        ["iw", "dev", name, "interface", "add", monitor, "type", "monitor"],
        check=False,
    )
    if created.returncode == 0:
        run(["ip", "link", "set", monitor, "up"], check=False)
        if interface_mode(monitor) == "monitor":
            return monitor

    detail = (created.stderr or created.stdout or "").strip()
    raise ToolError(
        f"Could not switch {name} to monitor mode. "
        f"The adapter/driver may not support it. {detail}"
    )


def enable_monitor(name: str) -> str:
    """Enable monitor mode and return the interface to use for capture."""
    require_linux("Monitor mode")
    require_root("Monitor mode")

    if interface_mode(name) == "monitor":
        return name

    if which("airmon-ng"):
        proc = run(["airmon-ng", "start", name], check=False)
        text = f"{proc.stdout}\n{proc.stderr}"
        monitor = _parse_monitor_name(text)
        if monitor and interface_mode(monitor) == "monitor":
            return monitor
        # airmon-ng renames in place on some drivers, appends "mon" on others.
        for candidate in (name, f"{name}mon"):
            if interface_mode(candidate) == "monitor":
                return candidate

    return _manual_enable(name)


def disable_monitor(monitor: str, base: str | None = None) -> None:
    """Restore a monitor interface to managed mode.

    Best effort: failures are reported but never leave the caller without a
    chance to fall back to ``base`` or a manual restore.
    """
    require_linux("Restoring managed mode")
    require_root("Restoring managed mode")

    if which("airmon-ng"):
        run(["airmon-ng", "stop", monitor], check=False)
        mode = interface_mode(monitor)
        if mode is None or mode == "managed":
            return

    if interface_mode(monitor) is not None:
        run(["ip", "link", "set", monitor, "down"], check=False)
        try:
            run(["iw", "dev", monitor, "set", "type", "managed"], check=False)
        finally:
            run(["ip", "link", "set", monitor, "up"], check=False)
        if interface_mode(monitor) == "managed":
            return

    if base and interface_mode(base) is not None:
        run(["ip", "link", "set", base, "down"], check=False)
        try:
            run(["iw", "dev", base, "set", "type", "managed"], check=False)
        finally:
            run(["ip", "link", "set", base, "up"], check=False)

    # NetworkManager often leaves the device unmanaged after monitor mode.
    if which("systemctl"):
        run(["systemctl", "restart", "NetworkManager"], check=False)


def set_channel(interface: str, channel: int) -> None:
    """Pin a monitor interface to a channel."""
    require_linux("Channel switching")
    require_root("Channel switching")

    proc = run(["iw", "dev", interface, "set", "channel", str(channel)], check=False)
    if proc.returncode != 0:
        proc = run(["iwconfig", interface, "channel", str(channel)], check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise ToolError(f"Failed to set {interface} to channel {channel}: {detail}")
