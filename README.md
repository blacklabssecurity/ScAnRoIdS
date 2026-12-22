# ScAnRoIdS

An instructor-controlled network discovery and audit workspace for Kali Linux and custom Debian training builds. Start and stop scans in the terminal; authenticated local or HTTPS viewers follow results, logs and evidence in their browsers.

![ScAnRoIdS dashboard with synthetic training data](docs/images/dashboard.png)

## Install and check dependencies

Requires Python 3.11+, Nmap, and dumpcap when capture is enabled. Optional tools are listed with their executable/package names in [Tools and installation](docs/TOOLS.md).

```bash
./setup_scanRoids.sh
.venv/bin/python main.py --doctor
```

The setup script creates `.venv` beside the source and installs Python dependencies. You manage system packages. For an exact Python dependency set, install `requirements-lock.txt` instead of the version ranges.

## Start an instructor session

```bash
sudo .venv/bin/python main.py --customer CourseLab --interface any
```

The supplied scan menu is preserved. Select an ID and provide an IP, CIDR, IPv4 last-octet range, or `-iL /path/to/hosts.txt`. Discovery, auditing and optional tool offers stay in the terminal. The viewer binds to `127.0.0.1:8888` by default. Interactive launches open its login page when a local browser is available. Use `--no-browser` to skip this step. The menu notes show the HTTP viewer URL and session directory. For shared access, see the [connection diagram and HTTPS reverse proxy guide](docs/VIEWER-ACCESS.md).

Scans 40 and 47 can reuse nonempty host lists from the current session. Scan 47 uses Nmap OS fingerprinting. The session uses recognized OS matches to populate its Windows, Linux, and network host lists. Unrecognized systems remain in the unknown list. Choosing one applies `-Pn` for that job only. Manual targets and user-provided target files use the normal profile. Nmap can still use ARP to reach hosts on a local Ethernet segment.

During a session, use **`b` = back** at an option prompt to cancel the remaining workflow and return to the main scan-ID prompt. Use **`q` = exit** to end the session and close the dashboard, including from a nested prompt. Completed scans and saved artifacts are retained. At the main menu, `b` simply redraws the menu. These commands are recognized while awaiting input; Ctrl+C remains the way to interrupt an actively running job/session.

The viewer username is `operator`. Use the random password printed in the terminal, or set `SCANROIDS_PASSWORD` before starting. After a scan, the viewer stays available and the terminal accepts more jobs. Ctrl+C or `q` stops the session and server.

The Artifacts tab filters files by extension and links to the authenticated screenshot gallery. To view existing Gowitness screenshots, resume the session that owns them. Importing a standalone Nmap file leaves screenshots in their original session. New discovery and audit capture names include the target or target count and the invoking account. The capture report retains the complete target list.

Code may live wherever you choose, including `/tools/scripts/ScAnRoIdS`. Session data defaults to `/tools/scans/ScAnRoIdS`; override it with `--data-dir` or `SCANROIDS_DATA_DIR`.

Open **History → Run evidence** to review a job's command, status, timestamps, and linked files. New Nmap jobs record their requested targets and link directly to their raw results and available capture files. Scan 65 links any optional DNS SRV report to the run. Older jobs show their recorded output, and session-wide screenshots remain available in the authenticated gallery.

## Import and view a previous scan

```bash
.venv/bin/python main.py --customer PreviousLab --data-dir ./sessions \
  --import /path/to/discovery.xml --view-only
```

Repeat `--import` to combine XML/GNMAP files. Viewing and importing need no root privileges or scan tools. Original evidence is retained in the session directory. The read-only dashboard has no scan-control endpoints.

Try the bundled synthetic evidence without scanning anything:

```bash
.venv/bin/python main.py --customer Demo --data-dir ./sessions \
  --import tests/fixtures/discovery.xml --view-only
```

## Discovery follow-ups

All existing numeric scan IDs retain their meaning. Scan 48 checks the top 100 TCP ports using TCP connect, and Scan 49 checks the top 100 UDP ports. Saved profiles can also use names such as `top-1k`, `web`, `top-100-tcp`, and `top-100-udp`.

To add a missing service observation after a discovery scan, select Scan 99 and use Phase 1. Phase 2 uses the ports and transports already known to the audit planner. In the Services tab, clear filters or select the matching transport if a new observation is outside the current view.

Scan 65 checks directory and DNS service ports. It offers an additional DNS SRV lookup after a successful interactive scan. You can decline or leave the domain or resolver blank. If you opt in, provide a fully qualified domain name and the IP of an authorized resolver. The lookup requires `dig` (available through `dnsutils` on Kali/Debian). Its report is available in Artifacts. The controller automatically adds hosts observed up that match the full configured DC TCP port signature to `targets/hosts_dc.txt`. This signature indicates a likely DC. The optional SRV lookup can also add hosts observed up when an advertised hostname or its address from the resolver reply matches a host in the session. An unmatched SRV target remains in the report. Windows and per-service exports continue to use their own observations.

Scans 80–83 and 89 check TCP and UDP exposure against explicitly supplied IP addresses or a file of literal IP addresses. Use one address family per run. Setup generates `aws-services`, `azure-services`, `gcp-services`, and `k8s-services` beside `data/cloud-services`. Each provider database includes its own tag and `[ALL]`. Scan 89 uses the full source catalog directly. A cloud profile refreshes its generated database when the source entries change.

The dry-run command shows the selected `--servicedb` path and a `--top-ports` limit large enough to cover both protocols in that database. Nmap enables fast mode with `--servicedb`, which is incompatible with `-p`. Results describe observed exposure, and the profiles stop after Phase 1.

## Cloud Phase 2 evidence import

Export an AWS Config advanced query as JSON from an authorized account. Include `accountId`, `resourceId`, `resourceType`, `awsRegion`, `configurationItemCaptureTime`, and `configuration`. Provide the complete `Results` array. Use the export on an existing session or import it alongside saved Nmap evidence.

```bash
.venv/bin/python main.py --resume /path/to/session --view-only \
  --import-aws-config /path/to/aws-config.json
```

The import adds an `aws_inventory_*.json` report to **Artifacts**. It compares EC2 IPs and DNS names, load balancer DNS names, and RDS endpoint names with recorded session IPs and hostnames. The report retains unmatched resources, including resource types with no supported endpoint field. Matches describe shared endpoint evidence at import time. Account and resource identity come from the supplied export. The importer uses local files and makes no AWS or DNS requests.

## Resume, plan, and automate

```bash
# Adopt an existing session without deleting its databases or artifacts.
.venv/bin/python main.py --resume /path/to/session --view-only

# Inspect command/capture scope without launching any tools.
.venv/bin/python main.py --customer Plan --data-dir ./sessions \
  --scan 40 --targets 192.0.2.0/28 --dry-run

# Run one requested scan without prompts, then exit.
sudo .venv/bin/python main.py --customer CourseLab --interface any \
  --scan 40 --targets 192.0.2.0/28 --non-interactive --exit-after

# Audit discovered open ports in an existing session, then exit.
sudo .venv/bin/python main.py --resume /path/to/session --interface eth0 \
  --scan 50 --non-interactive --exit-after

# Use a course profile; explicit CLI arguments override saved settings.
.venv/bin/python main.py --customer Plan --data-dir ./sessions \
  --profile profiles/discovery.json --dry-run
```

Documentation ranges above are placeholders; substitute your training network. `--audit` continues discovery into an audit. `--include-industrial` explicitly includes discovered ICS ports; `--expand-all-ports` confirms scan 52's expanded scope. `--tools --greedy` runs applicable enumeration adapters automatically in batch mode. Custom phase-2 audit flags use `--scan 99 --phase 2 --flags '...'`.

`--no-capture` disables packet capture explicitly. `--no-dashboard` runs only the terminal workflow. `--host` and `--port` control the viewer listener. Routed scans capture on Linux `any` by default; `--interface any` selects it explicitly. If you select a physical capture interface, it must match the target route (`ip route get <target>`). Local ARP/multicast discovery requires a physical interface. Run `--help` for all options.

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
