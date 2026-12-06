# Wi-Fi Audit Toolkit

A modular Wi-Fi auditing toolkit built around the `aircrack-ng`, `hcxtools` and
`hashcat` suites. Discovery, adapter control, capture, PMKID collection, WPS
auditing, cracking and reporting are separate modules so each stage can be read,
tested and reused on its own.

> **Authorized use only.** Run this against networks you own or have explicit
> written permission to test. Capturing traffic, deauthenticating clients,
> requesting PMKIDs and attacking WPS are illegal on networks you do not control.

---

## Quick install on Kali Linux

The repository is named `wifi-audit`; the commands below clone it into a
`wifi_audit/` directory so all examples match.

### Recommended: automated installer

`install.sh` installs every apt dependency, checks the Python sources, and
installs the `wifi-audit` command:

```bash
sudo apt update && sudo apt install -y git make
git clone https://github.com/asamullahesafzai/wifi-audit.git wifi_audit
cd wifi_audit
sudo bash install.sh
sudo wifi-audit --help
```

The installer puts the launcher at `/usr/local/bin/wifi-audit` and the Python
modules at `/usr/local/share/wifi-audit/`. You can choose another prefix with
`sudo PREFIX=/usr bash install.sh`.

To remove the installed toolkit:

```bash
cd wifi_audit
sudo bash install.sh --uninstall
```

### Make-based install

Use this if you prefer to control each step:

```bash
sudo apt update && sudo apt install -y git make
git clone https://github.com/asamullahesafzai/wifi-audit.git wifi_audit
cd wifi_audit

make deps               # install aircrack-ng, hcxdumptool, hashcat, ...
make check              # verify Python 3.8+ and syntax
sudo make install       # install to /usr/local
sudo wifi-audit --help
```

`make install` supports `PREFIX` and `DESTDIR`, for example:

```bash
sudo make install PREFIX=/usr
```

To uninstall:

```bash
sudo make uninstall
```

### APT package (`.deb`)

Build a local Debian package, then let `apt` resolve its dependencies:

```bash
sudo apt update && sudo apt install -y git make
git clone https://github.com/asamullahesafzai/wifi-audit.git wifi_audit
cd wifi_audit

make deb
sudo apt install ./dist/wifi-audit_1.0.0_all.deb
sudo wifi-audit --help
```

Remove it with:

```bash
sudo apt remove wifi-audit
```

The `.deb` installs `/usr/bin/wifi-audit` and `/usr/share/wifi-audit/`.
Building it only requires `dpkg-deb`, which is part of the standard Kali
`dpkg` package.

### Run directly from source

If you do not want to install anything system-wide:

```bash
cd wifi_audit
sudo python3 main.py --help
```

---

## Requirements

- **Linux** (Kali or Parrot recommended). Monitor mode and packet injection are
  not available on Windows.
- **Python 3.8+** (standard library only, no pip packages).
- **Git and make** for the clone/install workflow.
- **aircrack-ng suite**: `airmon-ng`, `airodump-ng`, `aireplay-ng`, `aircrack-ng`
- **iw** / **ip** for interface control (from `iproute2` and `wireless-tools`)
- **hashcat** and **hcxtools** (`hcxpcapngtool`) for GPU cracking and `.22000`
- **hcxdumptool** for PMKID capture
- **reaver** (includes `wash`) and **pixiewps** for WPS auditing
- **root** for monitor mode, capture and active attacks (`sudo`)

`install.sh`, `sudo make deps`, and the generated `.deb` all install this
runtime set automatically. For a manual install:

```bash
sudo apt update
sudo apt install -y make python3 aircrack-ng iw wireless-tools hashcat \
  hcxdumptool hcxtools reaver pixiewps
```

A wireless adapter whose driver supports **monitor mode** is required (most
Atheros/Ralink/MediaTek USB adapters work; many built-in Intel cards do not).
Attacks that transmit (deauth, PMKID association requests, WPS) must only be
used on networks you are authorized to test.

### Windows note

On Windows the toolkit still runs, but only the **read-only scan** works, via
`netsh wlan show networks mode=bssid` (English locale). Windows may require
**location services** to be enabled (Settings â†’ Privacy & security â†’ Location)
and/or an elevated terminal for `netsh` to return WLAN information. Everything
else prints a clear message explaining that Linux is required. For the full
workflow use Kali, Parrot, or WSL2 with a USB adapter passed through.

---

## Layout

| File           | Responsibility                                                        |
| -------------- | --------------------------------------------------------------------- |
| `scanner.py`   | Discovery: run a scan, parse `airodump-ng` CSV / `netsh`, display and cache results |
| `stations.py`  | Client discovery: parse the station section of an `airodump-ng` CSV    |
| `interface.py` | Adapter control: monitor mode on/off, channel switching, managed restore, `MonitorSession` |
| `capture.py`   | Handshake capture on a BSSID/channel, handshake detection, optional deauth |
| `pmkid.py`     | PMKID/EAPOL capture with `hcxdumptool`, automatic 22000 conversion     |
| `hashcat.py`   | `hcxpcapngtool` conversion and GPU/CPU cracking with hashcat           |
| `wps.py`       | WPS discovery (`wash`) and auditing (`reaver`, Pixie-Dust or known PIN) |
| `cracker.py`   | Offline wordlist attack against a saved `.cap` with `aircrack-ng`      |
| `report.py`    | Persistent `report.json` plus a Markdown summary                       |
| `campaign.py`  | Automated multi-target campaign orchestrating all of the above         |
| `main.py`      | CLI flags, interactive menu, monitor-mode lifecycle, target resolution |
| `utils.py`     | Shared subprocess / root / platform helpers used by every module       |
| `Makefile`     | `check`, `deps`, `install`, `uninstall`, `deb`, `clean` targets         |
| `install.sh`   | Kali/Debian dependency bootstrap and automated installer               |
| `packaging/`   | Launcher and Debian control templates used by `make install` / `make deb` |

Results are written to `captures/` by default:

- `scan-*.csv` â€” raw scan output
- `networks.json` â€” cached scan results (used to resolve targets later)
- `stations-*.csv` â€” raw client-discovery output
- `<essid-or-bssid>-<timestamp>-01.cap` â€” captured packets
- `<essid-or-bssid>-<timestamp>-01.csv` â€” capture metadata
- `<essid-or-bssid>-<timestamp>.pcapng` â€” PMKID/EAPOL capture
- `<capture-stem>.22000` â€” hashcat hash file
- `hashcat.potfile` â€” recovered keys (hashcat potfile)
- `report.json` â€” structured engagement state
- `report.md` â€” human-readable report

---

## Usage

After installation, use the global command:

```bash
sudo wifi-audit
```

Or run from a source checkout:

```bash
cd wifi_audit
sudo python3 main.py
```

The examples below show the source form. If you installed the toolkit, replace
`python3 main.py` with `wifi-audit` and keep `sudo` for monitor mode, capture and
active attacks.

### Interactive menu

```
  1) Scan for live networks
  2) Discover clients (stations)
  3) Capture a handshake
  4) Capture a PMKID
  5) Scan / attack WPS
  6) Crack a capture or hash file
  7) Convert a capture to hashcat 22000
  8) Automated campaign (scan, capture, attack, crack)
  9) Restore an interface to managed mode
  r) Write the Markdown report
  0) Quit
```

The menu enables monitor mode automatically and restores managed mode when the
step finishes (including on errors).

### Scan

```bash
sudo python3 main.py -i wlan0 --scan -d 25
```

Output:

```
  #  BSSID              CH   SIGNAL  SECURITY          ESSID
---  ----------------------------------------------------------------
  1  AA:BB:CC:DD:EE:FF   6   -42 dBm  WPA2              MyNetwork
  2  11:22:33:44:55:66  11   -61 dBm  WPA2 WPA3         Guest
```

`--band a`, `--band g` or `--band abg` limits the scan. Results are cached in
`captures/networks.json` for later commands.

### Discover clients

```bash
sudo python3 main.py -i wlan0 --stations -d 25
# optionally focus on one AP
sudo python3 main.py -i wlan0 --stations --target 1 -d 25
```

This only listens; it does not transmit.

### Capture a handshake

Scan first so the channel is known, then capture by index, BSSID or ESSID:

```bash
sudo python3 main.py -i wlan0 --scan
sudo python3 main.py -i wlan0 --capture --target 1 --capture-duration 60
```

To target a BSSID directly without a prior scan:

```bash
sudo python3 main.py -i wlan0 --capture \
  --target AA:BB:CC:DD:EE:FF --channel 6 --capture-duration 60
```

Retry automatically and stop as soon as a handshake is seen:

```bash
sudo python3 main.py -i wlan0 --capture --target 1 \
  --capture-duration 45 --retries 3
```

Optional, **authorized testing only** â€” nudge a client to reconnect so the
4-way handshake is captured faster:

```bash
sudo python3 main.py -i wlan0 --capture --target 1 \
  --capture-duration 60 --deauth --clients AA:BB:CC:DD:EE:FF
```

`--deauth` is off by default and briefly disrupts the target.

### PMKID capture

PMKIDs can sometimes be obtained without a connected client, so this is often
faster than waiting for a handshake.

```bash
# all nearby APs
sudo python3 main.py -i wlan0 --pmkid --pmkid-duration 60
# one target (BSSID, or an index from networks.json)
sudo python3 main.py -i wlan0 --pmkid --target AA:BB:CC:DD:EE:FF --pmkid-duration 60
```

The raw `.pcapng` is always saved. If `hcxpcapngtool` is installed, a `.22000`
file is produced automatically and the PMKID/EAPOL counts are printed. When a
target is given (and during a campaign), a single-AP or multi-AP BPF filter is
compiled so only the selected network(s) are queried.

### Crack with hashcat or aircrack-ng

```bash
# GPU / hashcat: converts .cap to .22000 automatically
python3 main.py --crack "captures/MyNetwork-20260101-120000-01.cap" \
  --hashcat -w /usr/share/wordlists/rockyou.txt

# crack a hash file directly
python3 main.py --crack "captures/MyNetwork-20260101-120000-01.22000" \
  --hashcat -w rockyou.txt --rules /usr/share/hashcat/rules/best64.rule

# CPU / aircrack-ng
python3 main.py --crack "captures/MyNetwork-20260101-120000-01.cap" \
  -w /usr/share/wordlists/rockyou.txt --bssid AA:BB:CC:DD:EE:FF
```

Convert without cracking:

```bash
python3 main.py --convert "captures/MyNetwork-20260101-120000-01.cap"
```

Exit codes: `0` = key found / success, `2` = not found / no key, `1` = error.
The recovered key is printed as `[+] KEY FOUND: ...` and recorded in the report.

### WPS auditing

```bash
# discover WPS-enabled APs
sudo python3 main.py -i wlan0 --wps --wps-duration 25

# Pixie-Dust against one target (index from the WPS table or a BSSID)
sudo python3 main.py -i wlan0 --wps --wps-attack \
  --target 1 --wps-timeout 300

# known PIN
sudo python3 main.py -i wlan0 --wps --wps-attack \
  --target AA:BB:CC:DD:EE:FF --wps-pin 12345670
```

Pixie-Dust needs `pixiewps`. If it recovers only the PIN, the tool automatically
re-runs `reaver` with that PIN to recover the passphrase. WPS attacks are
active, noisy and **authorized targets only**.

### Automated campaign

Runs discovery, client discovery, optional PMKID/WPS phases, per-target
handshake capture, cracking and reporting in one pass. It always lists the
selected targets and asks for confirmation unless `--yes` is supplied.

```bash
sudo python3 main.py -i wlan0 --auto \
  --max-targets 3 --min-signal -80 --security WPA2 \
  -w /usr/share/wordlists/rockyou.txt \
  --pmkid --wps --capture-duration 45
```

Useful campaign options:

- `--max-targets N` â€” cap the number of selected APs (`0` = no cap)
- `--min-signal DBM` â€” skip weak APs (default `-95`)
- `--security TEXT` â€” keep only APs whose security matches (e.g. `WPA2`)
- `--no-stations` / `--stations-duration N` â€” control client discovery
- `--no-hashcat` â€” use `aircrack-ng` for cracking
- `--deauth` â€” opt in to deauthentication during capture
- `--yes` â€” skip the confirmation (for non-interactive runs)

### Restore an adapter

If a previous run was interrupted:

```bash
sudo python3 main.py --restore wlan0mon
```

Or from the menu, option 9.

### Reports

Scan, client, capture, PMKID, WPS, cracking and campaign commands update
`captures/report.json`. Write the Markdown summary at any time with `--report`
or menu option `r`:

```bash
sudo python3 main.py -i wlan0 --scan --report
```

The report contains discovered networks, clients, captures and handshake counts,
PMKID results, WPS findings, and recovered keys.

---

## How it works

1. **Discovery** puts the adapter in monitor mode, runs `airodump-ng` in CSV mode
   for `--duration` seconds, parses the access-point section, then restores
   managed mode and caches the results in `networks.json`.
2. **Client discovery** parses the station section of a second `airodump-ng` run
   to map clients to APs (power, packet count, probed ESSIDs).
3. **Adapter control** prefers `airmon-ng`, falling back to `iw`/`ip` (including
   creating a `<iface>mon` virtual interface when the driver cannot change the
   managed interface's type). `MonitorSession` restores managed mode on exit.
4. **Handshake capture** pins the monitor interface to the target channel,
   records `pcap,csv` output, optionally sends `aireplay-ng` deauth frames, and
   polls the growing `.cap` with `aircrack-ng` to stop as soon as a handshake
   appears.
5. **PMKID capture** runs `hcxdumptool` (with a single-AP BPF filter when a
   target is given) and converts the `.pcapng` to `.22000` with `hcxpcapngtool`.
6. **WPS auditing** discovers APs with `wash` and attacks with `reaver`
   (Pixie-Dust `-K`, or a supplied PIN).
7. **Cracking** either runs `aircrack-ng -w <wordlist>` on a capture or hashcat
   mode `22000` on a `.22000` file, then reads recovered keys from the potfile.
8. **Reports** merge all results into `report.json` and render `report.md`.

Every long-running child process is started in its own process group and stopped
with `SIGINT` (so `airodump-ng`/`hcxdumptool` flush their files), escalating to
`SIGKILL` only if needed. Commands receive `stdin=DEVNULL` so a tool prompt can
never hang the run.

---

## Limitations

- Requires adapter/driver monitor-mode support; virtual machines need USB
  passthrough. Built-in adapters often cannot do monitor mode or injection.
- Active features (deauth, PMKID, WPS) require explicit authorization and
  appropriate hardware; they are not stealthy.
- WPA3-only networks (SAE) are not attacked by wordlist mode.
- hashcat speed depends on the GPU/CPU and driver; `--hashcat-force` is only for
  ignoring GPU warnings on unsupported setups.
- `hcxdumptool`/`hcxtools` option names differ between versions; the PMKID
  wrapper probes `--help` and adapts, but very old builds may still differ.
- WPS success is highly AP-dependent; many modern APs rate-limit or disable WPS.
- 5 GHz channels require an adapter that supports them.

---

## Development and packaging

The modules use only the standard library and top-level imports, so the source
tree runs from inside `wifi_audit/` without installation. The `Makefile` wraps
the common operations:

| Command | Purpose |
| ------- | ------- |
| `make` / `make help` | list available targets |
| `make check` | verify Python 3.8+ and parse every module |
| `make deps` | install the Kali/Debian runtime dependencies |
| `sudo make install` | install to `/usr/local` (`PREFIX` can override) |
| `sudo make uninstall` | remove the installed launcher and modules |
| `make deb` | build `dist/wifi-audit_1.0.0_all.deb` |
| `make clean` | remove build artifacts and `__pycache__` |
| `make run` | run `main.py` from the source directory |

Custom package builds:

```bash
make deb VERSION=1.0.1 \
  MAINTAINER="Your Name <you@example.com>"
```

Staged installs (useful for packaging or testing):

```bash
make install DESTDIR=/tmp/wifi-audit-root PREFIX=/usr
```

A plain syntax check without make is still available:

```bash
cd wifi_audit
python3 -m py_compile *.py
```

`install.sh` is a thin wrapper around `make deps`, `make check`, and
`make install`; it validates that it is running as root on a Debian/Kali system
before making changes.

---

## Legal

This software is provided for education and authorized security testing. You are
responsible for complying with all applicable laws. The authors accept no
liability for misuse or damage.



