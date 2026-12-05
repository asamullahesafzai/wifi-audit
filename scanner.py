"""Discovery: scan for live wireless networks and parse/display the results.

On Linux this drives ``airodump-ng`` in CSV mode. On Windows it falls back to
a read-only ``netsh`` scan so the discovery step still works without monitor
mode (the rest of the toolkit still requires Linux).
"""

from __future__ import annotations

import csv
import glob
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Iterable

from utils import (
    ToolError,
    is_windows,
    require_linux,
    require_root,
    require_tool,
    run,
    sleep_with_process,
    spawn,
    stop,
)


@dataclass
class Network:
    bssid: str
    channel: int
    signal: int
    privacy: str
    cipher: str
    auth: str
    essid: str

    @property
    def secured(self) -> bool:
        return self.privacy.upper() not in {"", "OPN", "OPEN"}

    @property
    def is_open(self) -> bool:
        return not self.secured

    @property
    def is_wep(self) -> bool:
        return "WEP" in self.privacy.upper()

    @property
    def is_wpa3(self) -> bool:
        combined = f"{self.privacy} {self.auth}".upper()
        return "WPA3" in combined or "SAE" in combined

    @property
    def security(self) -> str:
        return self.privacy or "OPEN"


# ---------------------------------------------------------------------------
# Linux: airodump-ng CSV parsing
# ---------------------------------------------------------------------------

def parse_airodump_csv(path: str | Path) -> list[Network]:
    """Parse the access-point section of an airodump-ng CSV file."""
    networks: list[Network] = []
    headers_seen = False

    try:
        with Path(path).open("r", encoding="utf-8", errors="replace", newline="") as fh:
            for row in csv.reader(fh):
                if not row or not row[0].strip():
                    # Blank lines are separators; never treat them as end-of-file.
                    continue

                first = row[0].strip().upper()
                if first == "STATION MAC":
                    break  # Start of the client section; AP rows are done.
                if first == "BSSID":
                    headers_seen = True
                    continue

                if not headers_seen or len(row) < 14:
                    continue

                try:
                    networks.append(
                        Network(
                            bssid=row[0].strip(),
                            channel=int(row[3].strip() or 0),
                            signal=int(row[8].strip() or 0),
                            privacy=row[5].strip(),
                            cipher=row[6].strip(),
                            auth=row[7].strip(),
                            essid=row[13].strip(),
                        )
                    )
                except ValueError:
                    # Skip malformed rows rather than aborting the whole scan.
                    continue
    except FileNotFoundError:
        return []

    return networks


def _newest(prefix: Path, suffix: str) -> Path | None:
    matches = glob.glob(f"{prefix}-*.{suffix}")
    if not matches:
        return None
    try:
        matches.sort(key=lambda p: Path(p).stat().st_mtime)
    except OSError:
        # A file can disappear between glob() and stat(); fall back to name order.
        matches.sort()
    return Path(matches[-1])


def scan(
    interface: str,
    duration: int = 20,
    out_dir: str | Path = "captures",
    band: str | None = None,
) -> list[Network]:
    """Run a live scan and return the discovered networks."""
    if is_windows():
        return scan_windows()

    require_linux("Scanning")
    require_root("Scanning")
    require_tool("airodump-ng")

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    prefix = out / "scan"

    # Remove CSV files left by previous scans so we never parse stale data.
    for old in glob.glob(f"{prefix}-*.csv"):
        Path(old).unlink(missing_ok=True)

    args = [
        "airodump-ng",
        "--write-interval",
        "1",
        "-w",
        str(prefix),
        "--output-format",
        "csv",
    ]
    if band:
        args += ["--band", band]
    args.append(interface)

    proc = spawn(args)
    try:
        sleep_with_process(proc, max(1, duration))
    finally:
        stop(proc)

    csv_path = _newest(prefix, "csv")
    if csv_path is None:
        raise ToolError("Scan produced no CSV output. Is the adapter in monitor mode and up?")

    networks = parse_airodump_csv(csv_path)
    networks.sort(key=lambda net: net.signal, reverse=True)
    return networks


# ---------------------------------------------------------------------------
# Windows: read-only netsh fallback
# ---------------------------------------------------------------------------

_PAT_SSID = re.compile(r"^SSID\s+\d+\s*:\s*(.*)$", re.IGNORECASE)
_PAT_AUTH = re.compile(r"^Authentication\s*:\s*(.*)$", re.IGNORECASE)
_PAT_ENC = re.compile(r"^Encryption\s*:\s*(.*)$", re.IGNORECASE)
_PAT_BSSID = re.compile(r"^BSSID\s+\d+\s*:\s*([0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5})", re.IGNORECASE)
_PAT_SIGNAL = re.compile(r"^Signal\s*:\s*(\d+)%", re.IGNORECASE)
_PAT_CHANNEL = re.compile(r"^Channel\s*:\s*(\d+)", re.IGNORECASE)


def scan_windows() -> list[Network]:
    """Best-effort read-only scan using ``netsh`` (English Windows output)."""
    try:
        proc = run(["netsh", "wlan", "show", "networks", "mode=bssid"])
    except ToolError as exc:
        detail = str(exc).lower()
        hint = ""
        if "location" in detail:
            hint = (
                " Enable Windows location services (Settings > Privacy & security "
                "> Location) and try again."
            )
        elif "elevation" in detail or "administrator" in detail:
            hint = " Run the terminal as Administrator and try again."
        raise ToolError(f"Windows scan failed: {exc}{hint}") from exc

    networks: list[Network] = []
    essid = ""
    auth = ""
    cipher = ""

    for raw in proc.stdout.splitlines():
        line = raw.strip()

        if match := _PAT_SSID.match(line):
            essid = match.group(1).strip()
            continue
        if match := _PAT_AUTH.match(line):
            auth = match.group(1).strip()
            continue
        if match := _PAT_ENC.match(line):
            cipher = match.group(1).strip()
            continue
        if match := _PAT_BSSID.match(line):
            networks.append(
                Network(
                    bssid=match.group(1).upper(),
                    channel=0,
                    signal=0,
                    privacy=auth,
                    cipher=cipher,
                    auth=auth,
                    essid=essid,
                )
            )
            continue
        if not networks:
            continue
        if match := _PAT_SIGNAL.match(line):
            networks[-1].signal = int(match.group(1))
            continue
        if match := _PAT_CHANNEL.match(line):
            networks[-1].channel = int(match.group(1))

    if not networks:
        raise ToolError(
            "No networks parsed from netsh. Non-English Windows changes the output; "
            "use an English locale or run the scanner on Linux."
        )

    networks.sort(key=lambda net: net.signal, reverse=True)
    return networks


# ---------------------------------------------------------------------------
# Presentation and cache helpers
# ---------------------------------------------------------------------------

def print_table(networks: Iterable[Network]) -> None:
    rows = list(networks)
    if not rows:
        print("No networks found.")
        return

    print(f"{'#':>3}  {'BSSID':17}  {'CH':>3}  {'SIGNAL':>7}  {'SECURITY':<16}  ESSID")
    print("-" * 82)
    for index, net in enumerate(rows, 1):
        security = net.privacy or "OPEN"
        signal = f"{net.signal} dBm" if net.signal < 0 else f"{net.signal}%"
        print(
            f"{index:>3}  {net.bssid:17}  {net.channel:>3}  {signal:>7}  "
            f"{security:<16}  {net.essid or '<hidden>'}"
        )


def save_networks(networks: Iterable[Network], out_dir: str | Path = "captures") -> Path:
    path = Path(out_dir) / "networks.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    payload = [asdict(net) for net in networks]
    path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
    return path


def load_networks(out_dir: str | Path = "captures") -> list[Network]:
    path = Path(out_dir) / "networks.json"
    if not path.is_file():
        return []
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        return [Network(**row) for row in data]
    except (ValueError, TypeError, KeyError):
        return []


def resolve_target(networks: list[Network], target: str) -> Network | None:
    """Resolve a scan index, BSSID or ESSID to a network."""
    target = target.strip()
    if target.isdigit():
        index = int(target) - 1
        if 0 <= index < len(networks):
            return networks[index]

    lowered = target.lower()
    for net in networks:
        if net.bssid.lower() == lowered:
            return net
    for net in networks:
        if net.essid.lower() == lowered:
            return net
    return None
