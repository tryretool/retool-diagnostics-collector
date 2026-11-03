# Retool Diagnostics collector

Gathers logs, previous-run logs, events and an instance summary from a self-hosted Retool deployment, for
troubleshooting. The customer reads the files, then sends them to Retool. Read-only: it never changes the
deployment, and nothing is sent anywhere.

## Run it

```bash
python3 collect_logs.py                                  # guided
python3 collect_logs.py --platform kubernetes -n retool --since 6h --yes
python3 collect_logs.py --platform docker --compose-project retool --yes
python3 collect_logs.py --version
```

**Requirements:** Python 3.7+ (standard library only), plus whichever applies:
- Kubernetes: `kubectl` pointed at the right cluster (`helm` optional, adds chart info)
- Docker / Docker Compose: `docker` with access to the daemon

## What you get

A folder `retool-diagnostics-<timestamp>/` and a `.zip` of it:

| File | Contents |
|---|---|
| `RetoolSpecs.log` | Plain-text summary: what stands out, services, container state and restarts, CPU/memory against limits, events, a log table with the most repeated errors, cluster or host details, Helm history, database counts, safe config values |
| `retool-instance.json` | The same facts as JSON, plus an index of the log files (lines, error counts, time range, redactions) |
| `events.log` | Kubernetes events, or Docker container events |
| `logs/<pod>__<container>.log` | Recent logs for every container, init containers and sidecars included |
| `logs/<pod>__<container>.previous.log` | Kubernetes only: the run before the last restart (`kubectl logs --previous`), written for any container that has restarted |

## Privacy

Logs can hold user data, hostnames and query text. Tokens, passwords, JWTs, cookies, URL credentials and AWS
keys are replaced with `<redacted>`, and node names become `node-1`, `node-2`. This is best effort, so read
`logs/` before sending. `--redact-pii` also hides email addresses and IPv4 addresses.

Environment variable values are collected only for a short allowlist of non-sensitive settings; every other
variable is listed by name. The license key and app contents are never collected.

## Flags

| Flag | Purpose |
|---|---|
| `--platform kubernetes\|docker` | skip auto-detection |
| `-n NAMESPACE` / `-r RELEASE` | Kubernetes namespace / Helm release |
| `-l SELECTOR` | Kubernetes label selector; default is every pod in the namespace |
| `--compose-project NAME` | Docker Compose project |
| `--since DURATION` | how far back to read logs, like `6h` or `2d` (default `24h`) |
| `--tail N` | max lines per container (default 20000); the specs file says when a log was cut |
| `--postgres-target POD_OR_CONTAINER` | where to run the database counts |
| `--skip-db` | no database counts |
| `--min-level debug\|info\|warn\|error` | leave out log lines below this level (default `debug`, which keeps everything). Lines with no recognisable level are always kept, and the summary still counts what was left out. `info` shrinks a debug-logging instance a lot, and leaves out debug SQL text |
| `--redact-pii` | also redact emails and IPv4 addresses |
| `--include-hosts` | include Ingress host names (left out by default) |
| `--image-pattern REGEX` | only if you mirror or rename Retool images and auto-detection fails |
| `--customer-label TEXT` | optional free-text label to help match the bundle |
| `--no-zip` | folder only |
| `-o DIR` | output folder |
| `-y` / `--yes` | no confirmation prompts |

## How findings are written

`RetoolSpecs.log` opens with "What stands out", ranked `[!!]` act on this first, `[! ]` worth a look, `[i ]` for context.

- Containers that last stopped within 90 seconds of each other are one finding, not one line each, because they
  almost always share a cause. It is `[!!]` when half or more of the containers are in the group, or when node
  evidence lines up within 10 minutes. The finding says when they came back.
- **Node evidence outlives events.** Kubernetes drops events after about an hour, so a reboot is also looked for in
  node status: the kubelet's own start time (`process_start_time_seconds`, read through the API server's node proxy,
  which needs `nodes/proxy` permission), and the node's condition change times (Ready, memory, disk and PID pressure).
  Events, when present, win; the others fill in when they have expired. A quick reboot may not change the Ready
  condition at all, which is why the kubelet start time is read separately. If no evidence is found, the finding says so.
- Node events are read cluster-wide (they live in the `default` namespace). Without that permission the specs file says so.
- Identical Warning events across many pods are shown as one line with a count.
- **Log levels come from each line's own level field**, never from words in the text. JSON lines use `level` (or
  `severity`; pino numbers are understood), Kubernetes-style `E1103 ...`, CoreDNS `[ERROR]` and `level=error` lines are
  read too. A debug line is never an error, even if its SQL or an `error` field contains the word. Plain-text lines with no
  level fall back to the word ERROR, and JSON lines with no level are counted as `unknown`, not as errors.
- Log patterns such as "ECONNREFUSED" count on info-level lines and above. "Database migration problem" counts only on error-level lines.
- Debug logging is flagged when it is 40% or more of all lines.
- Pressure: a container using 80% or more of its memory limit (`[!!]` from 95%) or 85% of its CPU limit, a node using 90% or more
  of its memory or CPU, and a node with 90% or more of its allocatable capacity requested.

## Redaction

Redaction never breaks a log line. A JSON line that parsed before still parses afterwards, the value's own quotes are kept
(`"credentialSource":"<redacted>"`), and a `Cookie:` header is replaced only up to the end of its value, never past a quote.
A secret that itself contains quotes or backslashes is redacted whole, including inside JSON that is nested in a string at any
depth. JSON escapes again at each level, so a quote closes a value only when the backslashes before it match the opening
delimiter's, which a plain regex cannot check; the script scans for it. A line cut off before the closing quote has the rest of it redacted.
Values that are not secrets are left alone: `hasToken: true`, `token_count=5`, empty strings and short numbers. A long number in
quotes is treated as a secret.

## Tests

```bash
python3 -m unittest test_collect_logs -v
```

Standard library only; no cluster needed. The main check generates 3,000 JSON lines with one to three secret-named keys each (30%
with JSON nested inside a string, and a second run with quotes inside the secrets) and requires that every line still parses, none of the secret values remain, the log level is
unchanged, and the benign fields are untouched. The same file covers the cookie rules, level detection (including lines that do
not parse), the migration false positive, restart grouping, line references and the pressure thresholds.

## Data notes for tools reading `retool-instance.json`

- Findings are objects: `{"severity": 0|1|2, "kind": "node_signal", "text": "...", "subjects": [...]}`. Kinds:
  `node_signal`, `restart_group`, `restart`, `oom`, `waiting`, `not_running`, `unhealthy`, `usage`, `replicas`,
  `warning_events`, `log_pattern`, `log_errors`, `debug_volume`, `truncated`, `log_unavailable`.
- **Events are optional and often empty.** Kubernetes drops them after about an hour. Treat `events: []` as "unknown", not
  "nothing happened", and use node status and logs. `events_scope` says what was read: `namespace`, `namespace and nodes`,
  or `containers` (Docker).
- Each node has `boot_id`, `kubelet_started_at` (null if `nodes/proxy` is not permitted), `ready_since` and `conditions`
  with change times. Comparing `boot_id` between two bundles shows a reboot in between.
- Findings carry `refs`, a list of `{"file", "line", "ts"}` that point into the log files (line numbers are in the file as written, so
  they hold when `--min-level` left lines out). `analysis.top_errors` entries are `[message, count, first_line, first_ts]`, and
  `analysis.pattern_first` maps each pattern to `[first_line, first_ts]`.
- Each log has `analysis.levels` (counts of `debug`, `info`, `warn`, `error`, `unknown`), so a viewer can hide debug by
  default. `analysis.error_lines` counts error and fatal levels only.
- `logs[].name` is always the path the log would have. `logs[].file` is `null` when nothing was written (no output in the window,
  or every line below `--min-level`), and `empty` is `true`. No zero-byte files are written.
- `null` means unknown, not zero. CPU and memory use are `null` only when none of the usage sources answered (`usage_available` is then
  `false`; see "Live CPU and memory"), and for containers that have no live usage, such as finished init containers. Limits and
  requests come from the pod spec and are unaffected.
- Ingress entries carry paths, backend services and ports, and the annotations that affect proxying (timeouts,
  body size, websockets). Other annotations appear by key only. Host names are `<redacted:host>` unless `--include-hosts`.
- **One redaction marker shape: `<redacted>` or `<redacted:type>`**, so `<redacted(:[a-z-]+)?>` finds every one in logs,
  Helm values and the JSON. Types: `jwt`, `aws-key`, `email`, `ip`, `host` (masked Ingress and Helm host names). Retool's own
  `[REDACTED]` in log lines is rewritten to `<redacted:retool>`. In the log index, `redactions` counts what this script
  redacted and `already_redacted` counts Retool's own markers.
- **Live usage:** `usage_source` says where CPU and memory came from (`metrics-server`, `kubelet stats`, `cgroup counters via exec`,
  `docker stats`), and `usage_tried` lists what was attempted. Without any of them, usage is `null` and `usage_available` is `false`.
  Memory is the working set. CPU is the rate at the moment of collection, so it is a snapshot and can differ from an average.
- Each node has `requested_cpu_m` and `requested_mem_mi` (what pods request on it, cluster-wide when permitted, else this
  namespace only, see `requests_scope`) next to its allocatable capacity. This needs no metrics and is always present.

## Live CPU and memory

Tried in order; the first that answers is used, and the specs file says which.

1. **metrics-server** (`kubectl top`), when it is installed.
2. **The kubelet's own stats** through the API server (`/api/v1/nodes/<node>/proxy/stats/summary`). This is the data metrics-server
   itself reads, so it works without metrics-server. It needs `nodes/proxy` permission.
3. **The container's own cgroup counters**, read with `kubectl exec` (two readings 3 seconds apart for CPU). This needs exec
   permission and `sh`, `cat` and `awk` in the image, and containers that lack them are skipped. Containers sharing the host's cgroup
   namespace are read through their own cgroup path, and any reading as large as the whole node is discarded. Against the kubelet's
   figures it was within about 6 MiB per container.

Docker uses `docker stats`.

## Versions

`script_version` is the script; `schema_version` is the shape of `retool-instance.json`. Both change when output changes.

| script | schema | What changed |
|---|---|---|
| 0.3.2 | 3 | Redaction reads quoted values with a scanner instead of regexes, so a secret containing `"` or `\` is redacted whole at any JSON nesting depth (a regex version cut it at the embedded quote and left the rest). Cookie values with escaped quotes are redacted whole. No output shape change. |
| 0.3.1 | 3 | Redaction keeps JSON valid: the key-value rule keeps a value's own quotes (`"password":"<redacted>"`), and cookies are two rules, a JSON value replaced between its quotes and a plain `Cookie:` header that never reaches a quote. A `{` line that does not parse still has its level read, so it is not `unknown` and `--min-level` can drop it. New findings: container memory at 80% of its limit (`[!!]` at 95%), node usage at 90%. Additive, so the schema stays 3: `top_errors` entries gain `[2]` first line and `[3]` first timestamp, `analysis.pattern_first`, and findings gain `refs`. |
| 0.3.0 | 3 | Live CPU and memory without metrics-server (kubelet stats, then cgroup counters via exec): new `usage_source`, `usage_tried`. Per-node `requested_cpu_m` / `requested_mem_mi` / `requests_scope`, and `node_capacity` / `node_usage` findings. One redaction marker shape, `<redacted>` or `<redacted:type>`: `<set>` is now `<redacted:host>`, `<jwt>` and the other typed markers gain the `redacted:` prefix, and Retool's `[REDACTED]` becomes `<redacted:retool>`, counted in the new `already_redacted`. Docker CPU is now in millicores too. |
| 0.2.0 | 2 | Findings are objects (were `[severity, text]` pairs). Log levels come from each line's level field (error counts were inflated by words in debug SQL and error fields). New: `analysis.levels`, `--min-level`, `logs[].name` / `empty`, `events_scope`, node `boot_id` / `kubelet_started_at` / `conditions` / `ready_since`, container `started_at`, ingress and services detail, `--include-hosts`. Restart groups and node evidence. Empty logs are no longer written. |
| 0.1.0 | 1 | First version. |

## Limits

- Docker keeps one log per container, so there is no previous-run log, and a container that was recreated has
  lost its earlier logs.
- Kubernetes keeps events for about an hour; see "Node evidence outlives events" above for what is used instead.
- The kubelet start time needs permission on `nodes/proxy`. Without it, `kubelet_started_at` is `null` and the other node status is used.
- Live CPU and memory need one of: metrics-server, `nodes/proxy` permission, or exec permission with a shell in the image (see
  "Live CPU and memory"). If none works, the columns show `?` and the specs file lists what was tried.
- Database counts need the bundled Postgres pod or container. For an external database, use `--skip-db`.
- Tested on a local Helm deployment (Docker Desktop Kubernetes) and with a stand-in Docker container, not on a real
  Retool Docker Compose stack or a production cluster.
