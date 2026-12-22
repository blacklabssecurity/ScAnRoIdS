# ScAnRoIdS

An instructor-controlled network discovery and audit workspace for Kali Linux and custom Debian training builds. Start and stop scans in the terminal; authenticated local or HTTPS viewers follow results, logs and evidence in their browsers.

![ScAnRoIdS dashboard with synthetic training data](docs/images/dashboard.png)

## Install and check dependencies

Requires Python 3.11+, Nmap, and dumpcap when capture is enabled. Optional tools are listed with their executable/package names in [Tools and installation](docs/TOOLS.md).

```bash
./setup_scanRoids.sh
.venv/bin/python main.py --doctor
```

The setup script creates `.venv` beside the source and installs Python dependencies. On Kali/Debian, setup installs the optional `dnsutils` package when run as root and `dig` is missing. Install other system tools as needed. For an exact Python dependency set, install `requirements-lock.txt` instead of the version ranges.

## Start an instructor session

```bash
sudo .venv/bin/python main.py --customer CourseLab --interface any
```

The supplied scan menu is preserved. Select an ID and provide an IP, CIDR, IPv4 last-octet range, or `-iL /path/to/hosts.txt`. Discovery, auditing and optional tool offers stay in the terminal. The viewer binds to `127.0.0.1:8888` by default. Interactive launches open its login page when a local browser is available. Use `--no-browser` to skip this step. The menu notes show the HTTP viewer URL and session directory. For shared access, see the [connection diagram and HTTPS reverse proxy guide](docs/VIEWER-ACCESS.md).

Scans 40, 47–49, and 65 can reuse nonempty host lists from the current session. Scan 47 uses Nmap OS fingerprinting. The session uses recognized OS matches to populate its Windows, Linux, and network host lists. Unrecognized systems remain in the unknown list. Choosing one applies `-Pn` for that job only. Manual targets and user-provided target files use the normal profile. Nmap can still use ARP to reach hosts on a local Ethernet segment.

During a session, use **`b` = back** at an option prompt to cancel the remaining workflow and return to the main scan-ID prompt. Use **`q` = exit** to end the session and close the dashboard, including from a nested prompt. Completed scans and saved artifacts are retained. At the main menu, `b` simply redraws the menu. These commands are recognized while awaiting input; Ctrl+C remains the way to interrupt an actively running job/session.

The viewer username is `operator`. Use the random password printed in the terminal, or set `SCANROIDS_PASSWORD` before starting. After a scan, the viewer stays available and the terminal accepts more jobs. Ctrl+C or `q` stops the session and server.

The Artifacts tab filters files by extension and links to the authenticated screenshot gallery. To view existing Gowitness screenshots, resume the session that owns them. Importing a standalone Nmap file leaves screenshots in their original session. New discovery and audit capture names include the target or target count and the invoking account. The capture report retains the complete target list.

Code may live wherever you choose, including `/tools/scripts/ScAnRoIdS`. Session data defaults to `/tools/scans/ScAnRoIdS`; override it with `--data-dir` or `SCANROIDS_DATA_DIR`.

Open **History → Run evidence** to review a job's command, status, timestamps, and linked files. New Nmap jobs record their requested targets and link directly to their raw results and available capture files. Scan 65 links any optional DNS SRV report to the run. Older jobs show their recorded output, and session-wide screenshots remain available in the authenticated gallery.

## View saved evidence

```bash
.venv/bin/python main.py --resume /path/to/session --view-only
```

Point Resume at the full session directory to reopen its inventory, history, and saved artifacts. To try the viewer with synthetic evidence, run:

```bash
.venv/bin/python main.py --customer Demo --data-dir ./sessions \
  --import tests/fixtures/discovery.xml --view-only
```

See the [command-line guide](docs/CLI-USAGE.md) for switches, discovery previews, scan imports, AWS inventory, and session comparisons.

## Zombie and Firewalk exercises

Scan 60 now offers explicit hunt scope and optional OS detection. Scan 05 provides a saved-candidate picker and fresh IPID validation with durable history. See [Zombie workflow](docs/ZOMBIES.md).

Scan 61 now provides TCP/UDP selection, bounded tuning, measured-route prerequisites, gateway report focus, router-ICMP capture and dedicated dashboard reports. See [Firewalk workflow](docs/FIREWALK.md) for interpretation and CLI examples.

## Teaching and extension

The viewer provides service and host tables, service-specific copy commands, measured route visualization, execution history, a screenshot gallery, artifact downloads and PCAP analysis recipes. Terminal session commands also support offline PCAP analysis and comparisons between saved sessions.

Read [Architecture](docs/ARCHITECTURE.md), [Release notes and limits](docs/RELEASE_NOTES.md), and [Validation](docs/VALIDATION.md) before lab acceptance testing. Each adapter has an individual entry function and uses a shared process/capture/logging layer.

## Tests

```bash
.venv/bin/python -m pip install -r requirements-dev.txt
.venv/bin/python -m pytest -q
.venv/bin/ruff check main.py config.py core modules tests
.venv/bin/ruff format --check main.py config.py core modules tests
```

Tests use synthetic scan files and local subprocesses. The optional real Nmap integration runs against a temporary loopback service only:

```bash
SCANROIDS_NMAP_INTEGRATION=1 .venv/bin/python -m pytest -q tests/test_nmap_integration.py
```

Use this resource for networks and training systems you are authorized to assess.
