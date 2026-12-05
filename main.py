"""CLI and interactive menu for the advanced Wi-Fi audit toolkit.

Capabilities: discovery, client enumeration, handshake capture, PMKID capture,
hashcat GPU cracking, WPS auditing, automated campaigns and Markdown reporting.
"""

from __future__ import annotations

import argparse
import os
import re
import sys

# The installed launcher runs this file by absolute path. Make sure the module
# directory is importable even if Python is in isolated/safe-path mode.
_HERE = os.path.dirname(os.path.abspath(__file__))
if _HERE not in sys.path:
    sys.path.insert(0, _HERE)

import capture as capture_mod
import cracker
import hashcat as hashcat_mod
import interface
import pmkid as pmkid_mod
import report as report_mod
import scanner
import stations as stations_mod
import wps as wps_mod
from campaign import CampaignConfig, run as run_campaign
from interface import MonitorSession
from utils import ToolError, is_linux, is_windows

LEGAL = (
    "Only use this tool on networks you own or have explicit written "
    "authorization to test. Capturing traffic, deauthenticating clients, "
    "PMKID requests and WPS attacks are illegal on networks you do not control."
)

_MAC_RE = re.compile(r"[0-9A-Fa-f]{2}(?::[0-9A-Fa-f]{2}){5}")

BANNER = r"""
 __        __ _  __  _    _             _ _ _
 \ \      / (_| |/ _|(_)  / \  _   _  __| (_) |_
  \ \ /\ / /| | | |_ | | / _ \| | | |/ _` | | __|
   \ V  V / | | |  _|| |/ ___ \ |_| | (_| | | |_
    \_/\_/  |_|_|_|  |_/_/   \_\__,_|\__,_|_|\__|
"""


# ---------------------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------------------

def _notice() -> None:
    print(f"[!] {LEGAL}\n")


def _ask(prompt: str) -> str:
    try:
        return input(prompt).strip().strip('"').strip("'")
    except (EOFError, KeyboardInterrupt) as exc:
        raise ToolError("Cancelled.") from exc


def _ask_int(prompt: str, default: int) -> int:
    raw = _ask(prompt)
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError as exc:
        raise ToolError(f"Expected a number, got: {raw}") from exc


def _ask_yes(prompt: str) -> bool:
    return _ask(prompt).lower() in {"y", "yes"}


def _pick_interface() -> str:
    interfaces = [item["name"] for item in interface.list_interfaces()]
    if not interfaces:
        raise ToolError("No wireless interfaces found.")
    if len(interfaces) == 1:
        print(f"[*] using interface {interfaces[0]}")
        return interfaces[0]

    print("Available wireless interfaces:")
    for index, name in enumerate(interfaces, 1):
        print(f"  {index}) {name}")

    choice = _ask("Select interface: ")
    try:
        return interfaces[int(choice) - 1]
    except (ValueError, IndexError) as exc:
        raise ToolError("No valid interface selected.") from exc


def _resolve_network(args: argparse.Namespace) -> tuple[str, int | None, str]:
    """Resolve --target from the scan cache or as a raw BSSID."""
    networks = scanner.load_networks(args.output)
    ref = (args.target or "").strip()
    target = scanner.resolve_target(networks, ref) if (ref and networks) else None
    if target:
        return target.bssid, target.channel, target.essid
    if ref and _MAC_RE.fullmatch(ref):
        return ref.upper(), args.channel, ""
    raise ToolError(
        "Target not found in the scan cache. Run --scan first, or pass a "
        "BSSID with --channel."
    )


def _ns(base: argparse.Namespace, **overrides) -> argparse.Namespace:
    namespace = argparse.Namespace(**vars(base))
    for key, value in overrides.items():
        setattr(namespace, key, value)
    return namespace


def _tail(text: str, lines: int = 8) -> str:
    rows = [row for row in (text or "").replace("\r", "\n").splitlines() if row.strip()]
    return "\n".join(rows[-lines:]).strip()


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------

def cmd_scan(args: argparse.Namespace, iface: str) -> int:
    if is_windows():
        print("[*] Windows fallback: read-only scan via netsh (English locale) ...")
        networks = scanner.scan("", args.duration, args.output)
        scanner.print_table(networks)
        path = scanner.save_networks(networks, args.output)
        report_mod.Report(args.output).set_scan(networks)
        print(f"[*] saved {len(networks)} network(s) to {path}")
        return 0

    if not iface:
        raise ToolError("No wireless interface selected (use -i/--interface).")

    with MonitorSession(iface, args.no_monitor) as monitor:
        print(f"[*] scanning on {monitor} for {args.duration}s ...")
        networks = scanner.scan(monitor, args.duration, args.output, band=args.band)

    scanner.print_table(networks)
    path = scanner.save_networks(networks, args.output)
    report_mod.Report(args.output).set_scan(networks)
    print(f"[*] saved {len(networks)} network(s) to {path}")
    return 0


def cmd_stations(args: argparse.Namespace, iface: str) -> int:
    if not is_linux():
        raise ToolError("Client discovery requires Linux (monitor mode).")

    bssid = None
    channel = args.channel
    if args.target:
        bssid, target_channel, _ = _resolve_network(args)
        channel = channel or target_channel

    if not iface:
        raise ToolError("No wireless interface selected (use -i/--interface).")

    with MonitorSession(iface, args.no_monitor) as monitor:
        if channel:
            interface.set_channel(monitor, channel)
        print(f"[*] discovering clients on {monitor} (does not transmit) ...")
        found = stations_mod.scan_stations(
            monitor,
            args.duration,
            args.output,
            bssid=bssid,
            channel=channel,
        )

    stations_mod.print_table(found)
    report_mod.Report(args.output).set_stations(found)
    print(f"[*] {len(found)} client(s) observed.")
    return 0


def cmd_capture(args: argparse.Namespace, iface: str) -> int:
    if not is_linux():
        raise ToolError(
            "Packet capture requires Linux (monitor mode + aircrack-ng). "
            "On Windows only --scan is available."
        )

    networks = scanner.load_networks(args.output)
    target_ref = args.target
    if not target_ref:
        if not networks:
            raise ToolError(
                "No scan cache found. Run --scan first, or pass "
                "--target <BSSID> --channel <N>."
            )
        scanner.print_table(networks)
        target_ref = _ask("Target (index/BSSID/ESSID): ")
        if not target_ref:
            raise ToolError("Capture cancelled.")

    target_ref = target_ref.strip()
    target = scanner.resolve_target(networks, target_ref) if networks else None
    if target:
        bssid, channel, essid = target.bssid, target.channel, target.essid
    elif _MAC_RE.fullmatch(target_ref):
        bssid, channel, essid = target_ref.upper(), args.channel, ""
    else:
        raise ToolError(
            "Target not found in the scan cache. Run --scan first, or pass a "
            "BSSID with --channel."
        )

    if args.channel:
        channel = args.channel
    if not channel:
        raise ToolError("The target's channel is unknown. Pass --channel <N>.")
    if not iface:
        raise ToolError("No wireless interface selected (use -i/--interface).")

    attempts = max(1, args.retries)
    cap = None
    with MonitorSession(iface, args.no_monitor) as monitor:
        interface.set_channel(monitor, channel)
        for attempt in range(1, attempts + 1):
            print(
                f"[*] capturing {bssid} on channel {channel} "
                f"(attempt {attempt}/{attempts}, up to {args.capture_duration}s) ..."
            )
            if args.deauth:
                print("[!] deauthentication enabled: this briefly disrupts the target.")
            try:
                cap = capture_mod.capture(
                    monitor,
                    bssid,
                    channel,
                    duration=args.capture_duration,
                    out_dir=args.output,
                    name=essid or bssid,
                    send_deauth=args.deauth,
                    client=args.clients,
                    stop_on_handshake=True,
                )
            except ToolError as err:
                print(f"[!] capture failed: {err}")
                cap = None
                continue
            if cap.has_handshake:
                break
            print("[-] no handshake yet")

    if cap is None:
        return 1

    report_mod.Report(args.output).add_capture(cap, essid)
    print(f"[*] capture saved: {cap.cap_path}")
    if cap.handshakes is None:
        print("[*] handshake check skipped (aircrack-ng not installed).")
    elif cap.has_handshake:
        print(f"[+] handshake captured ({cap.handshakes}).")
    else:
        print("[-] no handshake seen. Try a longer capture or --deauth on an authorized network.")

    if cap.has_handshake:
        print(f'[*] GPU crack: python3 main.py --crack "{cap.cap_path}" --hashcat -w <wordlist>')
        print(f'[*] CPU crack: python3 main.py --crack "{cap.cap_path}" -w <wordlist> --bssid {bssid}')
        return 0
    # Capture saved but no usable handshake: treat as "not found" for scripting.
    return 0 if cap.handshakes is None else 2


def cmd_pmkid(args: argparse.Namespace, iface: str) -> int:
    if not is_linux():
        raise ToolError("PMKID capture requires Linux + hcxdumptool.")
    if not iface:
        raise ToolError("No wireless interface selected (use -i/--interface).")

    bssid = None
    essid = ""
    if args.target:
        bssid, _, essid = _resolve_network(args)

    with MonitorSession(iface, args.no_monitor) as monitor:
        print(
            f"[*] PMKID capture on {monitor} for {args.pmkid_duration}s"
            f"{' (filtered to ' + bssid + ')' if bssid else ''} ..."
        )
        pm = pmkid_mod.capture_pmkid(
            monitor,
            args.pmkid_duration,
            args.output,
            bssid=bssid,
            name=essid or bssid,
        )

    rep = report_mod.Report(args.output)
    rep.add_pmkid(pm, essid)
    print(f"[*] capture saved: {pm.pcapng_path}")
    if pm.hash_path:
        print(f"[*] hashes: PMKID={pm.pmkid} EAPOL={pm.eapol} -> {pm.hash_path}")
    else:
        print("[!] hcxpcapngtool not installed; raw pcapng saved only.")
        return 0

    if args.wordlist and (pm.pmkid or pm.eapol):
        return _hashcat_crack(args, pm.hash_path, bssid=bssid, essid=essid)
    if pm.pmkid or pm.eapol:
        print(f'[*] next: python3 main.py --crack "{pm.hash_path}" --hashcat -w <wordlist>')
    return 0


def _pick_wps_target(found: list[wps_mod.WpsNetwork], target: str | None) -> wps_mod.WpsNetwork | None:
    if not found:
        return None
    ref = (target or "").strip()
    if not ref:
        return found[0] if len(found) == 1 else None
    if ref.isdigit():
        index = int(ref) - 1
        if 0 <= index < len(found):
            return found[index]
        return None
    lowered = ref.lower()
    for net in found:
        if net.bssid.lower() == lowered or net.essid.lower() == lowered:
            return net
    return None


def cmd_wps(args: argparse.Namespace, iface: str) -> int:
    if not is_linux():
        raise ToolError("WPS auditing requires Linux (monitor mode + wash/reaver).")
    if not iface:
        raise ToolError("No wireless interface selected (use -i/--interface).")

    with MonitorSession(iface, args.no_monitor) as monitor:
        print(f"[*] WPS scan on {monitor} for {args.wps_duration}s ...")
        found = wps_mod.scan_wps(monitor, args.wps_duration, channel=args.channel)
        wps_mod.print_table(found)

        rep = report_mod.Report(args.output)
        rep.set_wps(found)

        if not args.wps_attack:
            return 0

        target = _pick_wps_target(found, args.target)
        if target is None:
            raise ToolError(
                "Select a WPS target with --target <index|BSSID> "
                "(or run --wps to list them first)."
            )

        print(f"[*] WPS attack {target.bssid} ({target.essid or '<hidden>'}) ...")
        result = wps_mod.attack_wps(
            monitor,
            target.bssid,
            channel=target.channel,
            pin=args.wps_pin,
            pixie=args.pixie,
            timeout=args.wps_timeout,
        )

    rep.add_wps_result(result, target.essid)
    if result.pin:
        print(f"[+] WPS PIN: {result.pin}")
    if result.key:
        print(f"[+] WPA PSK: {result.key}")
        rep.add_key(target.bssid, target.essid, result.key, "wps")
        return 0
    print("[-] no key recovered from the WPS attack.")
    return 2


def _hashcat_crack(
    args: argparse.Namespace,
    hash_path,
    bssid: str | None = None,
    essid: str | None = None,
) -> int:
    if not hashcat_mod.available():
        raise ToolError("hashcat is not installed (apt install hashcat).")

    print("[*] hashcat is running; this can take a long time ...")
    result = hashcat_mod.crack(
        hash_path,
        args.wordlist,
        mode=args.hashcat_mode,
        rules=args.rules,
        force=args.hashcat_force,
        out_dir=args.output,
    )

    if not result.keys:
        detail = _tail(result.output)
        if detail:
            print(detail)
        print("[-] no match in the wordlist.")
        return 2

    rep = report_mod.Report(args.output)
    for key in result.keys:
        print(
            f"[+] KEY FOUND: {key.key}  "
            f"(ESSID={key.essid or essid or '?'} BSSID={key.bssid or bssid or '?'})"
        )
        rep.add_key(key.bssid or bssid, key.essid or essid, key.key, "hashcat")
    return 0


def cmd_crack(args: argparse.Namespace) -> int:
    if not args.wordlist:
        raise ToolError("A wordlist is required (-w/--wordlist).")

    source = str(args.crack)
    is_hash_file = source.lower().endswith((".22000", ".hc22000"))

    if args.hashcat:
        if is_hash_file:
            hash_path = source
        else:
            conversion = hashcat_mod.convert(source, args.output)
            print(
                f"[*] converted: {conversion.total} hash(es) "
                f"(PMKID={conversion.pmkid}, EAPOL={conversion.eapol})"
            )
            if not conversion.total:
                detail = _tail(conversion.output)
                if detail:
                    print(detail)
                print("[-] no WPA hashes found in the capture.")
                return 2
            hash_path = conversion.hash_path
        return _hashcat_crack(args, hash_path, bssid=args.bssid, essid=args.essid)

    if is_hash_file:
        raise ToolError(
            "A .22000 hash file needs --hashcat. aircrack-ng only reads captures."
        )

    print(f"[*] auditing {source} with aircrack-ng ...")
    result = cracker.crack(source, args.wordlist, bssid=args.bssid, essid=args.essid)
    if result.found and result.key:
        print(f"[+] KEY FOUND: {result.key}")
        report_mod.Report(args.output).add_key(args.bssid, args.essid, result.key, "aircrack-ng")
        return 0
    print("[-] passphrase not found in the wordlist.")
    return 2


def cmd_convert(args: argparse.Namespace) -> int:
    conversion = hashcat_mod.convert(args.convert, args.output)
    print(f"[*] hash file: {conversion.hash_path}")
    print(f"[*] total={conversion.total} PMKID={conversion.pmkid} EAPOL={conversion.eapol}")
    if not conversion.total:
        detail = _tail(conversion.output)
        if detail:
            print(detail)
        print("[-] no WPA hashes found (no valid handshake/PMKID).")
        return 2
    return 0


def _campaign_config(args: argparse.Namespace, iface: str) -> CampaignConfig:
    return CampaignConfig(
        interface=iface,
        out_dir=args.output,
        scan_duration=args.duration,
        capture_duration=args.capture_duration,
        deauth=args.deauth,
        band=args.band,
        max_targets=args.max_targets,
        min_signal=args.min_signal,
        security=args.security,
        retries=args.retries,
        stations=not args.no_stations,
        stations_duration=args.stations_duration,
        pmkid=args.pmkid,
        pmkid_duration=args.pmkid_duration,
        wps=args.wps,
        wps_attack=args.wps_attack,
        wps_duration=args.wps_duration,
        wps_timeout=args.wps_timeout,
        wps_pin=args.wps_pin,
        pixie=args.pixie,
        wordlist=args.wordlist,
        hashcat=not args.no_hashcat,
        hashcat_mode=args.hashcat_mode,
        rules=args.rules,
        hashcat_force=args.hashcat_force,
        no_monitor=args.no_monitor,
    )


def cmd_auto(args: argparse.Namespace, iface: str) -> int:
    if not is_linux():
        raise ToolError("The automated campaign requires Linux.")
    if not iface:
        raise ToolError("No wireless interface selected (use -i/--interface).")

    config = _campaign_config(args, iface)
    rep = report_mod.Report(args.output)
    run_campaign(config, rep, assume_yes=args.yes)
    return 0


# ---------------------------------------------------------------------------
# Interactive menu
# ---------------------------------------------------------------------------

MENU = {
    "1": "Scan for live networks",
    "2": "Discover clients (stations)",
    "3": "Capture a handshake",
    "4": "Capture a PMKID",
    "5": "Scan / attack WPS",
    "6": "Crack a capture or hash file",
    "7": "Convert a capture to hashcat 22000",
    "8": "Automated campaign (scan, capture, attack, crack)",
    "9": "Restore an interface to managed mode",
    "r": "Write the Markdown report",
    "0": "Quit",
}


def menu(base: argparse.Namespace) -> int:
    print(BANNER)
    if not is_linux():
        print("[!] Live capture, PMKID, WPS and campaigns require Linux.")
        print("[!] On Windows only the read-only network scan is available.\n")

    iface = base.interface or ""
    if not iface and is_linux():
        try:
            iface = _pick_interface()
        except ToolError as err:
            print(f"[!] {err}")

    while True:
        print()
        for key, label in MENU.items():
            print(f"  {key}) {label}")

        try:
            choice = input("\nSelect: ").strip().lower()
        except (EOFError, KeyboardInterrupt):
            print()
            return 0

        if choice in {"0", "q", "quit"}:
            return 0

        try:
            if choice == "1":
                ns = _ns(base, scan=True, duration=_ask_int("Scan seconds [30]: ", 30))
                cmd_scan(ns, iface)

            elif choice == "2":
                ns = _ns(base, stations=True, duration=_ask_int("Scan seconds [30]: ", 30))
                cmd_stations(ns, iface)

            elif choice == "3":
                ns = _ns(
                    base,
                    capture=True,
                    capture_duration=_ask_int("Capture seconds [45]: ", 45),
                    retries=_ask_int("Attempts [1]: ", 1),
                    deauth=_ask_yes("Send deauth frames to speed the handshake? [y/N]: "),
                )
                cmd_capture(ns, iface)

            elif choice == "4":
                ns = _ns(
                    base,
                    pmkid=True,
                    pmkid_duration=_ask_int("PMKID seconds [45]: ", 45),
                    target=_ask("Target BSSID or index (blank = all): ") or None,
                )
                cmd_pmkid(ns, iface)

            elif choice == "5":
                ns = _ns(base, wps=True, wps_duration=_ask_int("WPS scan seconds [20]: ", 20))
                if _ask_yes("Run an attack against a WPS target? [y/N]: "):
                    ns.wps_attack = True
                    ns.target = _ask("Target index/BSSID: ") or None
                    ns.wps_timeout = _ask_int("Attack timeout seconds [300]: ", 300)
                    if _ask("Mode: pixie or pin? [pixie]: ").lower().startswith("pin"):
                        ns.pixie = False
                        ns.wps_pin = _ask("WPS PIN: ") or None
                cmd_wps(ns, iface)

            elif choice == "6":
                ns = _ns(
                    base,
                    crack=_ask("Capture or hash file: "),
                    wordlist=_ask("Wordlist: "),
                    hashcat=_ask_yes("Use hashcat (GPU)? [y/N]: "),
                    bssid=_ask("BSSID filter (optional): ") or None,
                )
                cmd_crack(ns)

            elif choice == "7":
                ns = _ns(base, convert=_ask("Capture file: "))
                cmd_convert(ns)

            elif choice == "8":
                ns = _ns(
                    base,
                    auto=True,
                    duration=_ask_int("Scan seconds [30]: ", 30),
                    capture_duration=_ask_int("Per-target capture seconds [45]: ", 45),
                    max_targets=_ask_int("Max targets [5]: ", 5),
                    deauth=_ask_yes("Send deauth frames? [y/N]: "),
                )
                ns.wordlist = _ask("Wordlist (blank to skip cracking): ") or None
                ns.pmkid = _ask_yes("Attempt PMKID capture? [y/N]: ")
                ns.wps = _ask_yes("Run WPS scan? [y/N]: ")
                if ns.wps:
                    ns.wps_attack = _ask_yes("Attempt WPS attacks? [y/N]: ")
                cmd_auto(ns, iface)

            elif choice == "9":
                name = _ask("Interface to restore: ")
                interface.disable_monitor(name)
                print(f"[+] {name} restored to managed mode.")

            elif choice == "r":
                path = report_mod.Report(base.output).write_markdown()
                print(f"[+] report written: {path}")

            else:
                print("[!] Unknown choice.")
        except ToolError as err:
            print(f"[!] {err}")


# ---------------------------------------------------------------------------
# Argument parsing and dispatch
# ---------------------------------------------------------------------------

def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="main.py",
        description="Advanced modular Wi-Fi discovery, capture and audit toolkit.",
        epilog=LEGAL,
    )

    general = parser.add_argument_group("general")
    general.add_argument("-i", "--interface", help="wireless interface (e.g. wlan0)")
    general.add_argument("-o", "--output", default="captures", help="output directory (default: captures)")
    general.add_argument("--no-monitor", action="store_true", help="assume the interface is already in monitor mode")
    general.add_argument("--report", action="store_true", help="write report.md after the run")
    general.add_argument("--yes", action="store_true", help="skip the automated campaign confirmation")

    discovery = parser.add_argument_group("discovery")
    discovery.add_argument("--scan", action="store_true", help="scan for live networks")
    discovery.add_argument("--stations", action="store_true", help="enumerate client stations")
    discovery.add_argument("--band", help="airodump-ng band filter (a, b, g, abg)")
    discovery.add_argument("-d", "--duration", type=int, default=30, help="scan duration in seconds (default: 30)")

    target = parser.add_argument_group("target")
    target.add_argument("--target", help="target BSSID, ESSID, or scan index")
    target.add_argument("--channel", type=int, help="channel of the target")

    capture_group = parser.add_argument_group("capture")
    capture_group.add_argument("--capture", action="store_true", help="capture a handshake")
    capture_group.add_argument("--capture-duration", type=int, default=45, help="capture seconds per attempt (default: 45)")
    capture_group.add_argument("--retries", type=int, default=1, help="capture attempts (default: 1)")
    capture_group.add_argument("--deauth", action="store_true", help="send deauth frames (authorized output only)")
    capture_group.add_argument("--clients", help="restrict deauth to one client MAC")

    cracking = parser.add_argument_group("cracking")
    cracking.add_argument("--crack", metavar="FILE", help="capture (.cap) or hash file (.22000) to audit")
    cracking.add_argument("-w", "--wordlist", help="wordlist for cracking")
    cracking.add_argument("--bssid", help="BSSID filter for aircrack-ng")
    cracking.add_argument("--essid", help="ESSID filter for aircrack-ng")
    cracking.add_argument("--hashcat", action="store_true", help="use hashcat (GPU) instead of aircrack-ng")
    cracking.add_argument("--no-hashcat", action="store_true", help="campaign: disable the hashcat path")
    cracking.add_argument("--hashcat-mode", default="22000", help="hashcat hash mode (default: 22000)")
    cracking.add_argument("--rules", help="hashcat rule file")
    cracking.add_argument("--hashcat-force", action="store_true", help="pass --force to hashcat")
    cracking.add_argument("--convert", metavar="FILE", help="convert a capture to .22000 and exit")

    pmkid_group = parser.add_argument_group("pmkid")
    pmkid_group.add_argument("--pmkid", action="store_true", help="capture PMKIDs with hcxdumptool")
    pmkid_group.add_argument("--pmkid-duration", type=int, default=45, help="PMKID capture seconds (default: 45)")

    wps_group = parser.add_argument_group("wps")
    wps_group.add_argument("--wps", action="store_true", help="scan for WPS-enabled networks")
    wps_group.add_argument("--wps-attack", action="store_true", help="attack the selected WPS target")
    wps_group.add_argument("--wps-pin", help="use a known WPS PIN instead of Pixie-Dust")
    wps_group.add_argument("--no-pixie", dest="pixie", action="store_false", help="disable the Pixie-Dust attack")
    wps_group.add_argument("--wps-duration", type=int, default=20, help="WPS scan seconds (default: 20)")
    wps_group.add_argument("--wps-timeout", type=int, default=300, help="reaver timeout seconds per phase (default: 300)")

    automation = parser.add_argument_group("automation")
    automation.add_argument("--auto", action="store_true", help="run the automated campaign")
    automation.add_argument("--max-targets", type=int, default=5, help="campaign target limit (default: 5)")
    automation.add_argument("--min-signal", type=int, default=-95, help="campaign minimum signal in dBm (default: -95)")
    automation.add_argument("--security", help="campaign security filter substring (e.g. WPA2)")
    automation.add_argument("--no-stations", action="store_true", help="campaign: skip client discovery")
    automation.add_argument("--stations-duration", type=int, default=15, help="campaign client discovery seconds (default: 15)")

    misc = parser.add_argument_group("misc")
    misc.add_argument("--restore", metavar="IFACE", help="restore IFACE to managed mode and exit")
    return parser


def _dispatch(args: argparse.Namespace) -> int:
    if args.restore:
        interface.disable_monitor(args.restore)
        print(f"[+] {args.restore} restored to managed mode.")
        return 0

    if args.convert:
        return cmd_convert(args)

    if args.crack:
        return cmd_crack(args)

    if args.auto:
        iface = args.interface or (_pick_interface() if is_linux() else "")
        return cmd_auto(args, iface)

    actions = (args.scan, args.stations, args.capture, args.pmkid, args.wps, args.wps_attack)
    if not any(actions):
        return menu(args)

    iface = args.interface
    if is_linux() and not iface:
        iface = _pick_interface()

    exit_code = 0
    if args.scan:
        exit_code = cmd_scan(args, iface)
    if args.stations:
        exit_code = cmd_stations(args, iface)
    if args.capture:
        exit_code = cmd_capture(args, iface)
    if args.pmkid:
        exit_code = cmd_pmkid(args, iface)
    if args.wps or args.wps_attack:
        exit_code = cmd_wps(args, iface)
    return exit_code


def run_cli(args: argparse.Namespace) -> int:
    _notice()
    try:
        return _dispatch(args)
    finally:
        if getattr(args, "report", False):
            try:
                path = report_mod.Report(args.output).write_markdown()
                print(f"[*] report written: {path}")
            except OSError as err:
                print(f"[!] could not write report: {err}", file=sys.stderr)


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return run_cli(args)
    except ToolError as err:
        print(f"[!] {err}", file=sys.stderr)
        return 1
    except OSError as err:
        print(f"[!] file/system error: {err}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\n[!] interrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":
    sys.exit(main())
