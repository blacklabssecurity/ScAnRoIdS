# ScAnRoIdS command-line guide

Run commands from the checkout using `.venv/bin/python main.py`. Examples use the bundled synthetic fixture or documentation addresses. The discovery examples use `--dry-run` so you can inspect the proposed command and capture scope.

## Quick reference

| When to use it | Switches |
| --- | --- |
| Check the installed tools or scan menu | `--doctor`, `--list-scans`, `--help` |
| Create a session | `--customer NAME`, `--data-dir PATH` |
| Reopen a complete session | `--resume SESSION_ROOT`, optionally `--view-only` |
| Add saved evidence to a session | Repeatable `--import FILE` for Nmap XML/GNMAP and `--import-aws-config FILE` for AWS Config query JSON |
| Compare saved service observations | `--compare SESSION_ROOT` |
| Preview a discovery profile | `--scan ID_OR_NAME`, `--targets SCOPE`, `--dry-run`, or use `--profile FILE` |
| Use a custom plan | `--scan 99`, `--phase 1\|2`, `--flags 'NMAP_FLAGS'` |
| Control capture and job lifetime | `--interface NAME`, `--no-capture`, `--timeout SECONDS` |
| Control dashboard startup | `--host ADDRESS`, `--port PORT`, `--no-browser`, `--no-dashboard`, `--viewer-https-proxy` |
| Run without input or exit after the requested operation | `--non-interactive`, `--exit-after` |

Use `--help` for the full list and supported values. The [tools guide](TOOLS.md) covers dependencies and capture requirements. The [HTTPS viewer guide](VIEWER-ACCESS.md) covers shared dashboard deployment. Specialized profiles have their own [Zombie](ZOMBIES.md) and [Firewalk](FIREWALK.md) references.

## Reopen a complete session

Use **Resume** when you have the original session. Point it at the directory that contains `session.json`, `artifacts/`, `targets/`, `pcap/`, and `logs/`.

```bash
.venv/bin/python main.py --resume /path/to/session --view-only
```

From an open session, enter `o` (**open saved session**) and provide either the saved session root or its `artifacts/` directory. The dashboard switches to that session using its saved database. Existing browser viewers sign in again with the password shown for the newly opened session.

The saved database supplies inventory and history. **Artifacts** links to the saved files, **History → Run evidence** opens the available per-job evidence, and the authenticated gallery shows the session's saved screenshots. If you move a session, stop the original controller before copying its entire directory. Omit `--view-only` to continue the session from the terminal.

## Import individual scan files

Use import when you want to add individual XML or GNMAP files. Supply multiple `--import` options in the order the observations were collected. This reconstructs inventory from those files. The original session's job history, captures, and screenshots remain with its directory.

```bash
.venv/bin/python main.py --customer Demo --data-dir ./sessions \\
  --import tests/fixtures/discovery.xml --view-only
```

The terminal command `i` imports one Nmap file into the current session. At a nested prompt, enter `b` to return to the scan menu or `q` to exit the session.

## Preview discovery scope

```bash
.venv/bin/python main.py --customer Plan --data-dir ./sessions \\
  --scan top-1k --targets 192.0.2.0/28 --dry-run

.venv/bin/python main.py --customer Plan --data-dir ./sessions \\
  --profile profiles/discovery.json --dry-run
```

Use `--list-scans` to view numeric IDs. Stable profile names such as `top-1k`, `top-100-tcp` (48), and `top-100-udp` (49) also work with `--scan`. Explicit CLI values take precedence over saved profile values. To use a target file, pass `--targets "-iL /path/to/hosts.txt"` as one argument.

In Scan 99, Phase 1 uses the supplied target and port scope. Phase 2 uses the audit planner's confirmed open ports and transports. For a dry-run of a follow-up that checks a previously missed UDP service:

```bash
.venv/bin/python main.py --customer Plan --data-dir ./sessions \\
  --scan 99 --phase 1 --targets 192.0.2.10 --flags '-sU -p 53' --dry-run
```

## Follow up on one SSH service

From the terminal session menu, enter `f` to list confirmed-open SSH services on live hosts. Choose one entry and review the target IP, TCP port, and check names before confirming. The follow-up records the advertised SSH algorithms and host keys under **History → Run evidence**. It uses the session's capture settings. Enter `b` to return to the menu.

## Review domain and DNS evidence

Scan 65 records directory and DNS service observations. It exports observed-up hosts that match the configured DC port signature to `targets/hosts_dc.txt`. The signature indicates a likely domain controller. The optional interactive DNS SRV lookup adds a report when you provide a domain and an authorized resolver. It can corroborate an observed host and requires `dig` from the optional `dnsutils` package.

## Review cloud exposure and inventory evidence

Scans 80–83 select the AWS, Azure, GCP, or Kubernetes service catalog. Scan 89 selects the full catalog. Supply literal IP addresses or an IP list file containing one address family. The plan shows the selected `--servicedb` and calculated `--top-ports` value. These profiles report endpoint exposure.

For cloud inventory, export an authorized AWS Config advanced query as JSON with the complete `Results` array. Include `accountId`, `resourceId`, `resourceType`, `awsRegion`, `configurationItemCaptureTime`, and `configuration`.

```bash
.venv/bin/python main.py --resume /path/to/session --view-only \\
  --import-aws-config /path/to/aws-config.json
```

The `aws_inventory_*.json` report in **Artifacts** records exact endpoint matches and retains unmatched resources. The import reads local evidence and makes no AWS or DNS requests.

## Compare two saved sessions

```bash
.venv/bin/python main.py --resume /path/to/current-session --view-only \\
  --compare /path/to/previous-session --no-dashboard --exit-after
```

The saved report summarizes added, removed, and changed open-service observations. Interpret a removed observation in light of both scans' coverage.
