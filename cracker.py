"""Offline audit: run a wordlist attack against a saved capture file."""

from __future__ import annotations

import re
from dataclasses import dataclass
from pathlib import Path

from utils import ToolError, require_tool, run

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")
_KEY_RE = re.compile(r"KEY FOUND!\s*\[\s*(.*?)\s*\]", re.IGNORECASE | re.DOTALL)


@dataclass
class CrackResult:
    found: bool
    key: str | None
    output: str


def crack(
    cap_path: str | Path,
    wordlist: str | Path,
    bssid: str | None = None,
    essid: str | None = None,
    timeout: float | None = None,
) -> CrackResult:
    """Try every passphrase in ``wordlist`` against the handshake in ``cap_path``."""
    require_tool("aircrack-ng")

    cap = Path(cap_path)
    words = Path(wordlist)
    if not cap.is_file():
        raise ToolError(f"Capture file not found: {cap}")
    if not words.is_file():
        raise ToolError(f"Wordlist not found: {words}")

    args = ["aircrack-ng", "-w", str(words)]
    if bssid:
        args += ["-b", bssid]
    if essid:
        args += ["-e", essid]
    args.append(str(cap))

    proc = run(args, check=False, timeout=timeout)
    output = _ANSI_RE.sub("", f"{proc.stdout or ''}\n{proc.stderr or ''}").strip()

    match = _KEY_RE.search(output)
    if match:
        return CrackResult(found=True, key=match.group(1).strip(), output=output)
    return CrackResult(found=False, key=None, output=output)
