"""PMKID capture via hcxdumptool, with automatic conversion to Hashcat 22000.

A PMKID can be requested directly from an AP, so this works without waiting for
a client to reconnect. hcxdumptool handles monitor mode and the association
dance; hcxpcapngtool (via :mod:`hashcat`) converts the pcapng into crackable
hashes.
"""

from __future__ import annotations

import glob
import os
import re
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Sequence

import hashcat as hashcat_mod
from utils import (
    ToolError,
    require_linux,
    require_root,
    require_tool,
    run,
    sleep_with_process,
    spawn,
    stop,
)


@dataclass
class PmkidCapture:
    pcapng_path: Path
    hash_path: Path | None
    pmkid: int
    eapol: int
    output: str = ""


def _safe(value: str) -> str:
    return re.sub(r"[^A-Za-z0-9_.-]", "_", value).strip("_") or "pmkid"


def _help_text() -> str:
    proc = run(["hcxdumptool", "--help"], check=False, timeout=20)
    return f"{proc.stdout or ''}\n{proc.stderr or ''}"


def _write_bpf(bssids: str | Sequence[str], path: Path) -> Path:
    """Compile a capture filter so APs outside the target set are not touched."""
    if isinstance(bssids, str):
        bssids = [bssids]
    terms: list[str] = []
    for bssid in bssids:
        mac = bssid.replace(":", "").replace("-", "").lower()
        if mac:
            terms.append(
                f"(wlan addr1 {mac} or wlan addr2 {mac} or wlan addr3 {mac})"
            )
    if not terms:
        raise ToolError("No target BSSID supplied for the PMKID capture filter.")

    expression = " or ".join(terms)
    proc = run(["hcxdumptool", f"--bpfc={expression}"], check=False, timeout=20)
    text = (proc.stdout or "").strip()
    if not text:
        detail = (proc.stderr or "").strip()
        raise ToolError(
            "hcxdumptool could not build a BPF filter for the target. "
            f"Refusing to run unfiltered. {detail}"
        )
    path.write_text(text + "\n", encoding="utf-8")
    return path


def _capture_files(prefix: Path) -> list[Path]:
    """Return non-empty capture files for ``prefix``.

    hcxdumptool writes to the exact filename it is given, while older builds
    append a numeric suffix; accept both layouts.
    """
    candidates = [Path(f"{prefix}.pcapng"), Path(f"{prefix}.pcap")]
    candidates += [Path(p) for p in glob.glob(f"{prefix}-*.pcapng")]
    candidates += [Path(p) for p in glob.glob(f"{prefix}-*.pcap")]
    files: list[Path] = []
    for path in candidates:
        try:
            if path.is_file() and path.stat().st_size > 0:
                files.append(path)
        except OSError:
            continue
    files.sort(key=os.path.getmtime)
    return files


def capture_pmkid(
    interface: str,
    duration: int = 60,
    out_dir: str | Path = "captures",
    bssid: str | None = None,
    name: str | None = None,
    bssids: Sequence[str] | None = None,
) -> PmkidCapture:
    """Capture PMKIDs/EAPOL with hcxdumptool and convert the result."""
    require_linux("PMKID capture")
    require_root("PMKID capture")
    require_tool("hcxdumptool")

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    stem = f"{_safe(name or bssid or 'pmkid')}-{time.strftime('%Y%m%d-%H%M%S')}"
    prefix = out / stem
    # Build filenames by concatenation: Path.with_suffix() would truncate a
    # stem that itself contains dots (common in ESSIDs).
    pcapng = Path(f"{prefix}.pcapng")

    help_text = _help_text()
    if "--disable_disassociation" in help_text:
        output_flag = "-w"
        passive_flag = "--disable_disassociation"
    elif "--disable_deauthentication" in help_text:
        output_flag = "-o"
        passive_flag = "--disable_deauthentication"
    else:
        output_flag = "-w"
        passive_flag = None

    targets: list[str] = []
    if bssid:
        targets.append(bssid)
    if bssids:
        targets.extend(item for item in bssids if item)

    args = ["hcxdumptool", "-i", interface, output_flag, str(pcapng)]
    if passive_flag:
        args.append(passive_flag)
    if targets:
        args.append(f"--bpf={_write_bpf(targets, Path(f'{prefix}.bpf'))}")

    proc = spawn(args)
    try:
        sleep_with_process(proc, max(1, duration))
    finally:
        stop(proc)

    files = _capture_files(prefix)
    if not files:
        raise ToolError(
            "hcxdumptool produced no capture. Is the adapter monitor-capable and "
            "not held by another process?"
        )
    capture_file = files[-1]

    if hashcat_mod.converter_available():
        conversion = hashcat_mod.convert(capture_file, out_dir)
        return PmkidCapture(
            pcapng_path=capture_file,
            hash_path=conversion.hash_path,
            pmkid=conversion.pmkid,
            eapol=conversion.eapol,
            output=conversion.output,
        )

    return PmkidCapture(pcapng_path=capture_file, hash_path=None, pmkid=0, eapol=0)
