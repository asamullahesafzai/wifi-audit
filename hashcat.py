"""Hashcat / hcxtools integration: convert captures and crack on the GPU.

hcxpcapngtool turns a pcap/pcapng/cap into the Hashcat 22000 format. Hashcat
then performs the actual wordlist attack, either against handshakes (WPA*02)
or clientless PMKID hashes (WPA*01). Recovered keys are parsed back out of the
potfile so the caller gets structured results instead of raw console output.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path

from utils import ToolError, require_tool, run, which


@dataclass
class Conversion:
    hash_path: Path
    total: int
    pmkid: int
    eapol: int
    output: str = ""


@dataclass
class RecoveredKey:
    bssid: str
    essid: str
    key: str
    hash_line: str = ""


@dataclass
class HashcatResult:
    found: bool
    keys: list[RecoveredKey] = field(default_factory=list)
    output: str = ""


def available() -> bool:
    return which("hashcat") is not None


def converter_available() -> bool:
    return which("hcxpcapngtool") is not None


def _read_hash_lines(path: Path) -> list[str]:
    if not path.is_file():
        return []
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return []
    return [line.strip() for line in text.splitlines() if line.strip().startswith("WPA*")]


def _format_mac(value: str) -> str:
    value = value.strip().upper()
    if len(value) == 12 and all(ch in "0123456789ABCDEF" for ch in value):
        return ":".join(value[i : i + 2] for i in range(0, 12, 2))
    return value


def _decode_hex(value: str) -> str:
    try:
        return bytes.fromhex(value).decode("utf-8", errors="replace")
    except ValueError:
        return ""


def _parse_hash_line(hash_line: str, key: str) -> RecoveredKey:
    parts = hash_line.split("*")
    bssid = ""
    essid = ""
    if len(parts) >= 6 and parts[0].upper() == "WPA":
        bssid = _format_mac(parts[3])
        essid = _decode_hex(parts[5])
    return RecoveredKey(bssid=bssid, essid=essid, key=key, hash_line=hash_line)


def convert(cap_path: str | Path, out_dir: str | Path = "captures") -> Conversion:
    """Convert a capture to a 22000 hash file and count hash types."""
    require_tool("hcxpcapngtool")

    cap = Path(cap_path)
    if not cap.is_file():
        raise ToolError(f"Capture file not found: {cap}")

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    hash_path = out / f"{cap.stem}.22000"
    if hash_path.exists():
        hash_path.unlink()

    proc = run(["hcxpcapngtool", "-o", str(hash_path), str(cap)], check=False)
    output = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()

    lines = _read_hash_lines(hash_path)
    pmkid = sum(1 for line in lines if line.startswith("WPA*01*"))
    eapol = sum(1 for line in lines if line.startswith("WPA*02*"))
    return Conversion(hash_path=hash_path, total=len(lines), pmkid=pmkid, eapol=eapol, output=output)


def crack(
    hash_path: str | Path,
    wordlist: str | Path,
    mode: str = "22000",
    rules: str | None = None,
    potfile: str | Path | None = None,
    force: bool = False,
    timeout: float | None = None,
    out_dir: str | Path = "captures",
) -> HashcatResult:
    """Run hashcat against a hash file, then read the recovered keys."""
    require_tool("hashcat")

    hashes = Path(hash_path)
    words = Path(wordlist)
    if not hashes.is_file():
        raise ToolError(f"Hash file not found: {hashes}")
    if not _read_hash_lines(hashes):
        return HashcatResult(found=False, keys=[], output="Hash file contains no WPA hashes.")
    if not words.is_file():
        raise ToolError(f"Wordlist not found: {words}")

    pot = Path(potfile) if potfile else Path(out_dir) / "hashcat.potfile"
    pot.parent.mkdir(parents=True, exist_ok=True)
    if not pot.exists():
        pot.touch()

    args = [
        "hashcat",
        "-m",
        str(mode),
        "--potfile-path",
        str(pot),
        str(hashes),
        str(words),
    ]
    if rules:
        rule_path = Path(rules)
        if not rule_path.is_file():
            raise ToolError(f"Rule file not found: {rule_path}")
        args += ["-r", str(rule_path)]
    if force:
        args.append("--force")

    proc = run(args, check=False, timeout=timeout)
    output = f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()

    keys = _show(mode, pot, hashes)
    return HashcatResult(found=bool(keys), keys=keys, output=output)


def _show(mode: str, pot: Path, hashes: Path) -> list[RecoveredKey]:
    proc = run(
        [
            "hashcat",
            "-m",
            str(mode),
            "--potfile-path",
            str(pot),
            str(hashes),
            "--show",
        ],
        check=False,
        timeout=120,
    )
    keys: list[RecoveredKey] = []
    for line in (proc.stdout or "").splitlines():
        line = line.strip()
        if not line or ":" not in line:
            continue
        hash_line, key = line.split(":", 1)
        if key:
            keys.append(_parse_hash_line(hash_line, key))
    return keys


def crack_capture(
    cap_path: str | Path,
    wordlist: str | Path,
    *,
    mode: str = "22000",
    rules: str | None = None,
    force: bool = False,
    timeout: float | None = None,
    out_dir: str | Path = "captures",
) -> tuple[Conversion, HashcatResult]:
    """Convenience wrapper: convert a capture, then crack it."""
    conversion = convert(cap_path, out_dir)
    result = crack(
        conversion.hash_path,
        wordlist,
        mode=mode,
        rules=rules,
        force=force,
        timeout=timeout,
        out_dir=out_dir,
    )
    return conversion, result
