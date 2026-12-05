"""Client discovery: enumerate stations seen by airodump-ng.

Station data is what turns a passive scan into targeted auditing: which client
belongs to which AP, how strong it is, and on which channel it can be reached.
"""

from __future__ import annotations

import csv
import glob
import os
from dataclasses import dataclass
from pathlib import Path

from utils import (
    ToolError,
    require_linux,
    require_root,
    require_tool,
    sleep_with_process,
    spawn,
    stop,
)


@dataclass
class Station:
    mac: str
    power: int
    packets: int
    bssid: str
    probed: str = ""


def parse_airodump_stations(path: str | Path) -> list[Station]:
    """Parse the station (client) section of an airodump-ng CSV file."""
    stations: list[Station] = []
    in_section = False

    try:
        with Path(path).open("r", encoding="utf-8", errors="replace", newline="") as fh:
            for row in csv.reader(fh):
                if not row or not row[0].strip():
                    continue

                first = row[0].strip().upper()
                if first == "STATION MAC":
                    in_section = True
                    continue
                if not in_section or len(row) < 6:
                    continue

                try:
                    stations.append(
                        Station(
                            mac=row[0].strip(),
                            power=int(row[3].strip() or 0),
                            packets=int(row[4].strip() or 0),
                            bssid=row[5].strip(),
                            probed=", ".join(part.strip() for part in row[6:] if part.strip()),
                        )
                    )
                except ValueError:
                    continue
    except FileNotFoundError:
        return []

    return stations


def _newest_csv(prefix: Path) -> Path | None:
    matches = glob.glob(f"{prefix}-*.csv")
    if not matches:
        return None
    matches.sort(key=os.path.getmtime)
    return Path(matches[-1])


def scan_stations(
    interface: str,
    duration: int = 20,
    out_dir: str | Path = "captures",
    bssid: str | None = None,
    channel: int | None = None,
) -> list[Station]:
    """Listen for client frames and return the stations that were seen."""
    require_linux("Station discovery")
    require_root("Station discovery")
    require_tool("airodump-ng")

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    prefix = out / "stations"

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
    if channel:
        args += ["-c", str(channel)]
    if bssid:
        args += ["--bssid", bssid]
    args.append(interface)

    proc = spawn(args)
    try:
        sleep_with_process(proc, max(1, duration))
    finally:
        stop(proc)

    csv_path = _newest_csv(prefix)
    if csv_path is None:
        raise ToolError("Station scan produced no CSV output.")

    stations = parse_airodump_stations(csv_path)
    if bssid:
        wanted = bssid.lower()
        stations = [sta for sta in stations if sta.bssid.lower() == wanted]

    stations.sort(key=lambda sta: sta.power, reverse=True)
    return stations


def print_table(stations: list[Station]) -> None:
    if not stations:
        print("No clients found.")
        return

    print(f"{'#':>3}  {'STATION MAC':17}  {'PWR':>4}  {'PKTS':>6}  {'BSSID':17}  PROBES")
    print("-" * 84)
    for index, sta in enumerate(stations, 1):
        probed = sta.probed or ""
        if len(probed) > 28:
            probed = probed[:27] + "~"
        print(
            f"{index:>3}  {sta.mac:17}  {sta.power:>4}  {sta.packets:>6}  "
            f"{sta.bssid:17}  {probed}"
        )
