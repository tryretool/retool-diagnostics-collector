# Retool Diagnostics Collector

A single Python script that gathers logs, events and a health summary from a self-hosted Retool deployment
so Retool Support can troubleshoot faster.

- **Read-only.** It never changes your deployment.
- **Nothing is sent anywhere.** It writes a folder and a `.zip` on your machine. You review them, then share them.
- **No install.** Python 3.7+ and the `kubectl` or `docker` you already use.

## Quick start

**1. Download**

```bash
curl -fsSLO https://raw.githubusercontent.com/tryretool/retool-diagnostics-collector/main/collect_logs.py
```

**2. Run** on a machine where `kubectl` or `docker` can already reach your Retool deployment:

```bash
python3 collect_logs.py
```

It finds your Retool deployment, shows exactly which cluster and namespace (or Compose project) it is about
to read and what it will collect, and waits for you to confirm. It usually takes under a minute. To skip the
questions:

```bash
# Kubernetes / Helm
python3 collect_logs.py --platform kubernetes -n <namespace> --since 6h

# Docker / Docker Compose
python3 collect_logs.py --platform docker --compose-project <project-name>
```

**3. Review, then send.** When it finishes, it prints the full path of each file to check. Look through the
`retool-diagnostics-<timestamp>/` folder (see [Privacy](#privacy)), then attach
`retool-diagnostics-<timestamp>.zip` to your support ticket.

On Windows, use `python` in place of `python3` and download the file from the link above in your browser.

## Requirements

- Python 3.7 or newer. No packages to install.
- **Kubernetes:** `kubectl` pointed at the right cluster, with permission to read pods, logs and events in the
  Retool namespace. `helm` is optional and adds chart details.
- **Docker:** `docker` with access to the daemon (you may need `sudo` or the `docker` group).

## What you get

| File | Contents |
|---|---|
| `RetoolSpecs.log` | Plain-text summary. Starts with "What stands out", then services, restarts, CPU and memory against limits, events, the most repeated errors, and cluster or host details |
| `retool-instance.json` | The same facts as JSON |
| `events.log` | Kubernetes events, or Docker container events |
| `logs/<pod>__<container>.log` | Recent logs for every container, including init containers and sidecars |
| `logs/<pod>__<container>.previous.log` | Kubernetes only: the run before the last restart, for any container that restarted |

A container that logged nothing during the `--since` window gets its last 300 lines instead (usually its
startup output). `RetoolSpecs.log` marks these, and they are not counted as current problems.

## Privacy

Logs can contain user data, hostnames and query text. Before anything is written, the script replaces
passwords, tokens, API keys, JWTs, cookies, private keys, credentials in URLs and AWS keys with `<redacted>`,
and renames nodes to `node-1`, `node-2`. This is best effort, so **look through `logs/` before you send
anything.**

- Environment variable **values** are kept only for a short list of non-sensitive settings (such as
  `NODE_ENV`, `LOG_LEVEL`, `SERVICE_TYPE`). Every other variable is listed by name only. The same rule applies
  to Helm values.
- Ingress host names are left out unless you pass `--include-hosts`.
- Add `--redact-pii` to also hide email addresses and IPv4 addresses.
- Add `--min-level info` to drop debug lines, which can contain SQL query text.
- Database stats are counts only (apps, users, workflows, table sizes). Your license key and app contents are
  never collected.
- The output folder and zip are readable only by the user who ran the script.

## Options

| Flag | What it does |
|---|---|
| `--platform kubernetes\|docker` | Skip auto-detection |
| `-n NAMESPACE` | Kubernetes namespace |
| `-r RELEASE` | Helm release name |
| `--compose-project NAME` | Docker Compose project |
| `--since DURATION` | How far back to read logs, like `6h` or `2d` (default `24h`) |
| `--tail N` | Maximum lines per container (default 20000) |
| `--min-level debug\|info\|warn\|error` | Leave out log lines below this level |
| `--redact-pii` | Also redact emails and IPv4 addresses |
| `--include-hosts` | Include Ingress host names |
| `--skip-db` | Skip database counts (use with an external database) |
| `--postgres-target NAME` | Postgres pod or container to read counts from |
| `-o DIR` | Output folder (must be new or empty) |
| `--no-zip` | Write the folder only |
| `-y`, `--yes` | No confirmation prompts |
| `--version` | Print the script version |

Run `python3 collect_logs.py --help` for the full list.

## Good to know

- Auto-detection looks across every namespace. If your access is limited to one namespace, it checks the
  namespace your kubectl context points at; otherwise pass `-n`.
- Press Ctrl-C at any time to stop. Nothing is sent anywhere, so a stopped run can simply be deleted.

- Docker keeps one log per container, so there is no previous-run log, and a recreated container has lost its
  earlier logs.
- Kubernetes keeps events for only about an hour. For older node reboots the script uses node status instead.
- Live CPU and memory come from metrics-server when it is installed. Without it the script falls back to the
  kubelet's stats or the container's own counters, which need `nodes/proxy` or `pods/exec` permission. If none
  is available, those columns show `?`.
- Database counts need the bundled Postgres pod or container. With an external database, use `--skip-db`.

## Development

Tests use only the standard library:

```bash
python3 -m unittest test_collect_logs -v
```
