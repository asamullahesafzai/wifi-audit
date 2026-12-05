"""Persistent engagement reporting (JSON state + Markdown summary)."""

from __future__ import annotations

import json
import time
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any

SCHEMA = 2


def _now() -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S")


def _clean(value: Any) -> Any:
    if is_dataclass(value) and not isinstance(value, type):
        value = asdict(value)
    if isinstance(value, dict):
        return {str(key): _clean(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_clean(item) for item in value]
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    return str(value)


def _cell(value: Any) -> str:
    text = "" if value is None else str(value)
    return text.replace("|", "\\|").replace("\n", " ").strip()


def _signal(value: Any) -> str:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return _cell(value)
    return f"{number} dBm" if number < 0 else f"{number}%"


class Report:
    """Load/save ``report.json`` and render it as Markdown."""

    def __init__(self, out_dir: str | Path = "captures") -> None:
        self.out_dir = Path(out_dir)
        self.json_path = self.out_dir / "report.json"
        self.markdown_path = self.out_dir / "report.md"
        self.data = self._empty()

        if self.json_path.is_file():
            try:
                loaded = json.loads(self.json_path.read_text(encoding="utf-8"))
                if isinstance(loaded, dict):
                    self.data.update(loaded)
            except (OSError, ValueError):
                pass

        for key, default in self._empty().items():
            self.data.setdefault(key, default)

    @staticmethod
    def _empty() -> dict:
        return {
            "schema": SCHEMA,
            "created": _now(),
            "updated": _now(),
            "networks": [],
            "stations": [],
            "captures": [],
            "pmkid": [],
            "wps": [],
            "wps_attacks": [],
            "keys": [],
        }

    # -- recording ---------------------------------------------------------

    def set_scan(self, networks: Any) -> None:
        self.data["networks"] = _clean(list(networks))
        self.save()

    def set_stations(self, stations: Any) -> None:
        self.data["stations"] = _clean(list(stations))
        self.save()

    def set_wps(self, networks: Any) -> None:
        self.data["wps"] = _clean(list(networks))
        self.save()

    def add_capture(self, capture: Any, essid: str | None = None) -> None:
        entry = _clean(capture)
        if isinstance(entry, dict):
            entry["essid"] = essid or entry.get("essid", "")
        self.data["captures"].append(entry)
        self.save()

    def add_pmkid(self, pmkid: Any, essid: str | None = None) -> None:
        entry = _clean(pmkid)
        if isinstance(entry, dict):
            entry["essid"] = essid or ""
        self.data["pmkid"].append(entry)
        self.save()

    def add_wps_result(self, result: Any, essid: str | None = None, method: str = "reaver") -> None:
        entry = _clean(result)
        if isinstance(entry, dict):
            entry.pop("output", None)
            entry["essid"] = essid or ""
            entry["method"] = method
        self.data["wps_attacks"].append(entry)
        self.save()

    def add_key(
        self,
        bssid: str | None,
        essid: str | None,
        key: str,
        method: str,
    ) -> None:
        if not key:
            return
        for existing in self.data["keys"]:
            if existing.get("bssid") == (bssid or "") and existing.get("key") == key:
                return
        self.data["keys"].append(
            {
                "bssid": bssid or "",
                "essid": essid or "",
                "key": key,
                "method": method,
                "recovered": _now(),
            }
        )
        self.save()

    # -- persistence -------------------------------------------------------

    def save(self) -> Path:
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.data["updated"] = _now()
        self.json_path.write_text(
            json.dumps(_clean(self.data), indent=2),
            encoding="utf-8",
        )
        return self.json_path

    # -- rendering ---------------------------------------------------------

    def markdown(self) -> str:
        data = self.data
        captures = data.get("captures", [])
        handshakes = sum(1 for cap in captures if cap.get("handshakes"))

        lines = [
            "# Wi-Fi Audit Report",
            "",
            f"Generated: {_now()}",
            "",
            "## Summary",
            "",
            f"- Networks discovered: {len(data.get('networks', []))}",
            f"- Clients observed: {len(data.get('stations', []))}",
            f"- Captures: {len(captures)} (with handshake: {handshakes})",
            f"- PMKID captures: {len(data.get('pmkid', []))}",
            f"- WPS networks: {len(data.get('wps', []))}",
            f"- WPS attacks: {len(data.get('wps_attacks', []))}",
            f"- Recovered keys: {len(data.get('keys', []))}",
            "",
        ]

        networks = data.get("networks", [])
        lines += ["## Networks", ""]
        if networks:
            lines += ["| # | BSSID | CH | Signal | Security | ESSID |", "|---|-------|----|--------|----------|-------|"]
            for index, net in enumerate(networks, 1):
                lines.append(
                    f"| {index} | {_cell(net.get('bssid'))} | {_cell(net.get('channel'))} | "
                    f"{_signal(net.get('signal'))} | {_cell(net.get('privacy') or 'OPEN')} | "
                    f"{_cell(net.get('essid') or '<hidden>')} |"
                )
        else:
            lines.append("_No scan data._")
        lines.append("")

        stations = data.get("stations", [])
        if stations:
            lines += ["## Clients", "", "| MAC | Power | Packets | BSSID | Probes |", "|-----|-------|---------|-------|--------|"]
            for sta in stations:
                lines.append(
                    f"| {_cell(sta.get('mac'))} | {_cell(sta.get('power'))} | "
                    f"{_cell(sta.get('packets'))} | {_cell(sta.get('bssid'))} | "
                    f"{_cell(sta.get('probed'))} |"
                )
            lines.append("")

        keys = data.get("keys", [])
        lines += ["## Recovered keys", ""]
        if keys:
            lines += ["| ESSID | BSSID | Key | Method |", "|-------|-------|-----|--------|"]
            for entry in keys:
                lines.append(
                    f"| {_cell(entry.get('essid'))} | {_cell(entry.get('bssid'))} | "
                    f"`{_cell(entry.get('key'))}` | {_cell(entry.get('method'))} |"
                )
        else:
            lines.append("_No keys recovered._")
        lines.append("")

        if captures:
            lines += ["## Captures", "", "| ESSID | BSSID | CH | Handshakes | File |", "|-------|-------|----|------------|------|"]
            for cap in captures:
                hs = cap.get("handshakes")
                lines.append(
                    f"| {_cell(cap.get('essid'))} | {_cell(cap.get('bssid'))} | "
                    f"{_cell(cap.get('channel'))} | {'-' if hs is None else hs} | "
                    f"{_cell(cap.get('cap_path'))} |"
                )
            lines.append("")

        pmkid = data.get("pmkid", [])
        if pmkid:
            lines += ["## PMKID", "", "| Capture | PMKID | EAPOL | Hash file |", "|---------|-------|-------|-----------|"]
            for item in pmkid:
                lines.append(
                    f"| {_cell(item.get('pcapng_path'))} | {_cell(item.get('pmkid'))} | "
                    f"{_cell(item.get('eapol'))} | {_cell(item.get('hash_path'))} |"
                )
            lines.append("")

        wps_networks = data.get("wps", [])
        if wps_networks:
            lines += ["## WPS", "", "| BSSID | CH | Signal | WPS | Locked | Vendor | ESSID |", "|-------|----|--------|-----|--------|--------|-------|"]
            for net in wps_networks:
                lines.append(
                    f"| {_cell(net.get('bssid'))} | {_cell(net.get('channel'))} | "
                    f"{_signal(net.get('signal'))} | {_cell(net.get('wps'))} | "
                    f"{'yes' if net.get('locked') else 'no'} | {_cell(net.get('vendor'))} | "
                    f"{_cell(net.get('essid') or '<hidden>')} |"
                )
            lines.append("")

        wps_attacks = data.get("wps_attacks", [])
        if wps_attacks:
            lines += ["## WPS results", "", "| BSSID | PIN | Key | ESSID |", "|-------|-----|-----|-------|"]
            for item in wps_attacks:
                lines.append(
                    f"| {_cell(item.get('bssid'))} | {_cell(item.get('pin'))} | "
                    f"{_cell(item.get('key'))} | {_cell(item.get('essid'))} |"
                )
            lines.append("")

        lines += [
            "---",
            "",
            "_Generated by the Wi-Fi Audit Toolkit for authorized testing only._",
            "",
        ]
        return "\n".join(lines)

    def write_markdown(self) -> Path:
        self.out_dir.mkdir(parents=True, exist_ok=True)
        self.markdown_path.write_text(self.markdown(), encoding="utf-8")
        return self.markdown_path
