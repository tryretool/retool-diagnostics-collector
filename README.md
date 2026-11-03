# Retool Diagnostics Collector

Collects logs, previous-run logs, events and an instance summary from a self-hosted Retool deployment, so
Retool Support can troubleshoot faster. It is read-only: it never changes your deployment, and nothing is
sent anywhere. You review the files, then share them.

## Quick start

**1. Download the script**

```bash
curl -fsSL -o collect_logs.py \
  https://raw.githubusercontent.com/tryretool/retool-diagnostics-collector/main/collect_logs.py
```

Or in one step, download and check the version:

```bash
curl -fsSL -o collect_logs.py https://raw.githubusercontent.com/tryretool/retool-diagnostics-collector/main/collect_logs.py && python3 collect_logs.py --version
```

No `curl`? Use `wget`:

```bash
wget -O collect_logs.py https://raw.githubusercontent.com/tryretool/retool-diagnostics-collector/main/collect_logs.py
```

**2. Run it**

```bash
# Kubernetes / Helm
python3 collect_logs.py --platform kubernetes -n retool --since 6h

# Docker / Docker Compose
python3 collect_logs.py --platform docker --compose-project retool
```

Or run `python3 collect_logs.py` with no flags and it detects your setup and asks before collecting anything.

**3. Send us the `.zip`** it creates (after looking through the files, see [Privacy](#privacy)).

## Requirements

- Python 3.7 or newer (no packages to install)
- Kubernetes: `kubectl` pointed at the right cluster (`helm` is optional and adds chart details)
- Docker: `docker` with access to the daemon

## What you get

A folder `retool-diagnostics-<timestamp>/` and a `.zip` of it:

| File | Contents |
|---|---|
| `RetoolSpecs.log` | Plain-text summary. Starts with "What stands out", then services, restarts, CPU and memory against limits, events, the most repeated errors, and cluster or host details |
| `retool-instance.json` | The same facts as JSON |
| `events.log` | Kubernetes events, or Docker container events |
| `logs/<pod>__<container>.log` | Recent logs for every container, including init containers and sidecars |
| `logs/<pod>__<container>.previous.log` | Kubernetes only: the run before the last restart, for any container that restarted |

## Privacy

Logs can contain user data, hostnames and query text. The script replaces tokens, passwords, JWTs, cookies,
URL credentials and AWS keys with `<redacted>`, and node names become `node-1`, `node-2`. This is best
effort, so **look through `logs/` before you send anything.**

- Add `--redact-pii` to also hide email addresses and IPv4 addresses.
- Environment variable values are collected only for a short list of non-sensitive settings. Every other
  variable is listed by name only.
- Your license key and app contents are never collected.

## Common options

| Flag | What it does |
|---|---|
| `--platform kubernetes\|docker` | Skip auto-detection |
| `-n NAMESPACE` | Kubernetes namespace |
| `-r RELEASE` | Helm release name |
| `--compose-project NAME` | Docker Compose project |
| `--since DURATION` | How far back to read logs, like `6h` or `2d` (default `24h`) |
| `--tail N` | Maximum lines per container (default 20000) |
| `--min-level debug\|info\|warn\|error` | Leave out log lines below this level. Use `info` to shrink a debug-logging instance a lot |
| `--redact-pii` | Also redact emails and IPv4 addresses |
| `--include-hosts` | Include Ingress host names (left out by default) |
| `--skip-db` | Skip the database counts (use this with an external database) |
| `--no-zip` | Write the folder only |
| `-o DIR` | Output folder |
| `-y`, `--yes` | No confirmation prompts |
| `--version` | Print the script version |

Run `python3 collect_logs.py --help` for the full list.

## Good to know

- Docker keeps one log per container, so there is no previous-run log, and a recreated container has lost its earlier logs.
- Kubernetes keeps events for only about an hour. For older node reboots the script uses node status instead.
- Live CPU and memory come from metrics-server when it is installed. Without it the script falls back to the kubelet's stats or the
  container's own counters, which need `nodes/proxy` or exec permission. If none is available, those columns show `?` and the
  specs file lists what was tried.
- Database counts need the bundled Postgres pod or container.
- Tested on a local Helm deployment (Docker Desktop Kubernetes) and with a stand-in Docker container, not yet on a real
  Docker Compose stack or a production cluster. If something breaks, tell us.
