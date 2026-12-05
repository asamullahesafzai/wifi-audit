"""Shared helpers: platform checks, external-tool wrappers and process control.

Every module in the toolkit builds on these primitives so that subprocess
handling, root checks and cleanup live in exactly one place.
"""

from __future__ import annotations

import os
import shutil
import signal
import subprocess
import sys
import time
from typing import Sequence


class ToolError(RuntimeError):
    """Raised when the environment or an external tool blocks an operation."""


def is_linux() -> bool:
    return sys.platform.startswith("linux")


def is_windows() -> bool:
    return os.name == "nt"


def is_root() -> bool:
    geteuid = getattr(os, "geteuid", None)
    return bool(geteuid and geteuid() == 0)


def require_linux(action: str) -> None:
    if not is_linux():
        raise ToolError(
            f"{action} requires Linux (monitor mode, packet capture, aircrack-ng). "
            "Run this on Kali/Parrot, or in WSL2 with a USB adapter passed through. "
            "On Windows only the read-only scan is available."
        )


def require_root(action: str) -> None:
    if is_linux() and not is_root():
        raise ToolError(f"{action} requires root. Re-run with sudo.")


def which(name: str) -> str | None:
    return shutil.which(name)


def require_tool(name: str) -> str:
    path = which(name)
    if path is None:
        raise ToolError(
            f"Required tool '{name}' was not found on PATH. Install the missing "
            "package(s) with your package manager, e.g. "
            "sudo apt install aircrack-ng iw hashcat hcxdumptool hcxtools "
            "reaver pixiewps"
        )
    return path


def run(
    args: Sequence[str],
    *,
    timeout: float | None = None,
    check: bool = True,
) -> subprocess.CompletedProcess:
    """Run a command to completion and capture its text output.

    ``stdin`` is detached so tools that prompt for input cannot hang the
    toolkit waiting on a terminal.
    """
    cmd = [str(part) for part in args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            stdin=subprocess.DEVNULL,
        )
    except FileNotFoundError as exc:
        raise ToolError(f"Command not found: {cmd[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        raise ToolError(f"Command timed out after {timeout}s: {' '.join(cmd)}") from exc

    if check and proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip()
        raise ToolError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{detail}")
    return proc


def run_partial(args: Sequence[str], *, timeout: float | None = None) -> tuple[int | None, str]:
    """Run a command and return its output even when it times out.

    Long-running tools such as reaver may print the recovered PIN/PSK just
    before the caller's timeout; discarding that output would lose the result.
    A ``None`` return code means the command exceeded ``timeout``.
    """
    cmd = [str(part) for part in args]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=timeout,
            stdin=subprocess.DEVNULL,
        )
        return proc.returncode, f"{proc.stdout or ''}\n{proc.stderr or ''}".strip()
    except FileNotFoundError as exc:
        raise ToolError(f"Command not found: {cmd[0]}") from exc
    except subprocess.TimeoutExpired as exc:
        out = exc.stdout or ""
        err = exc.stderr or ""
        if isinstance(out, bytes):
            out = out.decode("utf-8", errors="replace")
        if isinstance(err, bytes):
            err = err.decode("utf-8", errors="replace")
        text = f"{out}\n{err}".strip()
        return None, f"{text}\n[timed out after {timeout}s]"


def spawn(args: Sequence[str]) -> subprocess.Popen:
    """Start a long-running command (airodump-ng) in its own process group."""
    cmd = [str(part) for part in args]
    try:
        return subprocess.Popen(
            cmd,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            stdin=subprocess.DEVNULL,
            start_new_session=True,
        )
    except FileNotFoundError as exc:
        raise ToolError(f"Command not found: {cmd[0]}") from exc


def sleep_with_process(proc: subprocess.Popen, seconds: float) -> None:
    """Sleep up to ``seconds``, but return early if the child process exits.

    This keeps a bad interface, a busy adapter or a missing monitor mode from
    making the caller wait the full scan/capture duration before failing.
    """
    deadline = time.monotonic() + max(0.0, seconds)
    while proc.poll() is None:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return
        time.sleep(min(1.0, remaining))


def _signal_group(proc: subprocess.Popen, sig: int) -> None:
    try:
        os.killpg(os.getpgid(proc.pid), sig)
    except (AttributeError, OSError, ProcessLookupError, PermissionError):
        try:
            proc.send_signal(sig)
        except (OSError, ProcessLookupError, ValueError):
            pass


def stop(proc: subprocess.Popen, grace: float = 3.0) -> None:
    """Gracefully stop a spawned process, escalating to SIGKILL if needed."""
    if proc.poll() is not None:
        return

    _signal_group(proc, signal.SIGINT)
    try:
        proc.wait(timeout=grace)
        return
    except subprocess.TimeoutExpired:
        pass

    _signal_group(proc, signal.SIGKILL)
    try:
        proc.wait(timeout=grace)
    except subprocess.TimeoutExpired:
        proc.kill()
