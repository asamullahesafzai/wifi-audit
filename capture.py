"""Packet capture: record a target's traffic and detect a WPA handshake."""

from __future__ import annotations

import glob
import os
import re
import sys
import time
from dataclasses import dataclass
from pathlib import Path

from utils import (
    ToolError,
    require_linux,
    require_root,
    require_tool,
    run,
    spawn,
    stop,
    which,
)

_HANDSHAKE_RE = re.compile(r"(\d+)\s+handshake", re.IGNORECASE)


@dataclass
class Capture:
    bssid: str
    channel: int
    cap_path: Path
    csv_path: Path | None = None
    handshakes: int | None = None

    @property
    def has_handshake(self) -> bool:
        return bool(self.handshakes)


def _safe(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", value).strip("_") or "capture"


def _files(prefix: Path, suffix: str) -> list[Path]:
    paths = [Path(p) for p in glob.glob(f"{prefix}-*.{suffix}")]
    try:
        paths.sort(key=os.path.getmtime)
    except OSError:
        # Airodump may rotate files while we poll; keep the last paths anyway.
        paths.sort()
    return paths


def handshake_count(cap_path: str | Path, bssid: str | None = None) -> int | None:
    """Count handshakes in a capture.

    Returns ``None`` when aircrack-ng is unavailable (count unknown) and ``0``
    when the capture holds no usable handshake.
    """
    path = Path(cap_path)
    if not path.is_file():
        raise ToolError(f"Capture file not found: {path}")
    if which("aircrack-ng") is None:
        return None

    args = ["aircrack-ng"]
    if bssid:
        args += ["-b", bssid]
    args.append(str(path))

    proc = run(args, check=False)
    text = f"{proc.stdout}\n{proc.stderr}"
    counts = [int(match) for match in _HANDSHAKE_RE.findall(text)]
    return max(counts) if counts else 0


def deauth(
    interface: str,
    bssid: str,
    client: str | None = None,
    count: int = 5,
) -> None:
    """Send deauthentication frames to prompt a client to reconnect.

    This briefly disrupts the target and must only be used against networks
    you own or are explicitly authorized to test.
    """
    require_linux("Deauthentication")
    require_root("Deauthentication")
    require_tool("aireplay-ng")

    args = ["aireplay-ng", "--deauth", str(max(1, count)), "-a", bssid]
    if client:
        args += ["-c", client]
    args.append(interface)
    run(args, check=False, timeout=30)


def capture(
    interface: str,
    bssid: str,
    channel: int,
    duration: int = 60,
    out_dir: str | Path = "captures",
    name: str | None = None,
    *,
    send_deauth: bool = False,
    client: str | None = None,
    deauth_count: int = 5,
    stop_on_handshake: bool = True,
) -> Capture:
    """Capture traffic for ``bssid`` on ``channel`` and save a .cap/.csv pair."""
    require_linux("Packet capture")
    require_root("Packet capture")
    require_tool("airodump-ng")

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"{_safe(name or bssid)}-{time.strftime('%Y%m%d-%H%M%S')}"
    prefix = out / stem

    proc = spawn(
        [
            "airodump-ng",
            "-c",
            str(channel),
            "--bssid",
            bssid,
            "-w",
            str(prefix),
            "--output-format",
            "pcap,csv",
            interface,
        ]
    )

    deadline = time.time() + max(1, duration)
    try:
        # Let airodump-ng lock the channel before injecting anything.
        time.sleep(min(3.0, max(1.0, duration / 4)))

        if send_deauth:
            try:
                deauth(interface, bssid, client=client, count=deauth_count)
            except ToolError as err:
                print(f"warning: deauthentication failed: {err}", file=sys.stderr)

        while time.time() < deadline:
            time.sleep(min(5.0, max(1.0, deadline - time.time())))
            if proc.poll() is not None:
                break
            if stop_on_handshake:
                caps = _files(prefix, "cap")
                if caps and handshake_count(caps[-1], bssid):
                    break
    finally:
        stop(proc)

    caps = _files(prefix, "cap")
    csvs = _files(prefix, "csv")
    if not caps:
        raise ToolError(
            "Capture produced no .cap file. Is the adapter in monitor mode and "
            "tuned to the target channel?"
        )

    result = Capture(bssid=bssid, channel=channel, cap_path=caps[-1])
    if csvs:
        result.csv_path = csvs[-1]
    result.handshakes = handshake_count(result.cap_path, bssid)
    return result
