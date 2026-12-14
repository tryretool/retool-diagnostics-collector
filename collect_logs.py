#!/usr/bin/env python3
"""Retool Diagnostics collector: logs, previous-run logs, events, and an instance summary.

Read-only. Works with Kubernetes (Helm), Docker Compose, or plain Docker.
Writes a folder, and a .zip of it, that you can look through before sending to Retool:

  RetoolSpecs.log        plain-English summary: what the instance runs, what stands out, the numbers behind it
  retool-instance.json   the same facts as JSON (for tooling)
  events.log             Kubernetes events (or Docker container events)
  logs/<name>.log        recent logs, one file per container
  logs/<name>.previous.log   the run before the last restart (Kubernetes: kubectl logs --previous)

Logs can contain user data. Common secret patterns (tokens, passwords, JWTs, cookies, URL credentials)
are replaced with <redacted>, but that is best effort: read the logs before you send them.
Nothing is sent anywhere; the script only writes files.

Interactive by default (detects your setup and asks when unsure). For scripts/CI:
  collect_logs.py --platform kubernetes -n retool --yes
  collect_logs.py --platform docker --compose-project retool --since 6h --yes
"""
import argparse, collections, concurrent.futures, datetime, json, os, re, shutil, subprocess, sys, threading, time, zipfile

if sys.version_info < (3, 7):
    sys.exit("This collector needs Python 3.7+. Found %s." % sys.version.split()[0])

SCRIPT_VERSION = "0.4.0"
SCHEMA_VERSION = 3                      # of retool-instance.json
BACKEND_IMAGE = "tryretool/backend"     # default image-name match; override with --image-pattern
RETOOL_IMAGE_RE = re.compile(re.escape(BACKEND_IMAGE))
VERSION_FILES = ["/retool_backend/package.json"]
SEMVER_RE = re.compile(r"^\d+\.\d+\.\d+")
LOG_WORKERS = 8             # containers whose logs are read at the same time
FALLBACK_TAIL = 300         # lines kept from a container that logged nothing in the --since window
ZIP_WARN_MB = 25            # many ticket systems refuse attachments above this

SAFE_ENV_VALUES = {
    "DEPLOYMENT_TEMPLATE_TYPE", "DEPLOYMENT_TEMPLATE_VERSION", "NODE_ENV", "SERVICE_TYPE",
    "POSTGRES_SSL_ENABLED", "POSTGRES_PORT", "DBCONNECTOR_POSTGRES_POOL_MAX_SIZE",
    "RR_BLOB_STORAGE_PROVIDER", "RR_AGENT_PUBSUB_BACKEND", "LOG_LEVEL", "COOKIE_INSECURE",
    "RETOOLOS_SEARCH_ENABLED", "IGNORE_CODE_EXECUTOR_STARTUP_CHECK", "RETOOLOS_SLACK_INGRESS_MODE",
    "WORKFLOW_TEMPORAL_CLUSTER_NAMESPACE", "WORKFLOW_TEMPORAL_CLUSTER_FRONTEND_PORT",
    "TZ", "NODE_OPTIONS", "DISABLE_IFRAME_SANDBOX", "COOKIE_MAX_AGE", "MAX_BODY_SIZE",
}
SECRET_KEY_RE = re.compile(r"(secret|pass|token|key|license|jwt|credential|private|cert|auth|dsn|conn|webhook|signature)", re.I)
HOSTLIKE_RE = re.compile(r"(domain|host|url|endpoint|email|user$|bucket|accountid)", re.I)
ENV_NAME_RE = re.compile(r"^[A-Z][A-Z0-9_]*$")       # a key that looks like an environment variable name

warnings = []
INTERACTIVE = sys.stdin.isatty() and sys.stdout.isatty()


# ---------------------------------------------------------------- helpers
def say(msg=""):
    print(msg, file=sys.stderr)


def run(cmd, timeout=60, quiet=False):
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True,
                           errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        if not quiet:
            warnings.append("%s: %s" % (cmd[0], e))
        return None
    if p.returncode != 0:
        if not quiet:
            lines = p.stderr.strip().splitlines() or ["exit %d" % p.returncode]
            warnings.append("%s: %s" % (" ".join(cmd[:3]), lines[0][:160]))
        return None
    return p.stdout


def run_json(cmd, quiet=False):
    out = run(cmd, quiet=quiet)
    try:
        return json.loads(out) if out else None
    except ValueError:
        return None


def jsonl(out):
    rows = []
    for line in (out or "").splitlines():
        try:
            rows.append(json.loads(line))
        except ValueError:
            pass
    return rows


def run_logs(cmd, timeout=300, merge_stderr=False):
    """(text, error). Used for log commands, where the exact error text matters."""
    try:
        p = subprocess.run(cmd, stdout=subprocess.PIPE,
                           stderr=subprocess.STDOUT if merge_stderr else subprocess.PIPE,
                           universal_newlines=True, errors="replace", timeout=timeout)
    except (OSError, subprocess.TimeoutExpired) as e:
        return None, str(e)[:200]
    if p.returncode != 0:
        lines = ((p.stderr or "") or p.stdout or "").strip().splitlines() or ["exit %d" % p.returncode]
        return None, lines[0][:200]
    return p.stdout, None


def redact(obj, key=""):
    """Redacts Helm values. Environment variables follow the same rule as everywhere else: a value is kept only when
    its name is on SAFE_ENV_VALUES. That covers both {"name": X, "value": Y} lists (the chart's environmentVariables)
    and maps keyed by variable name. Any string that survives still goes through the log scrubber."""
    if isinstance(obj, dict):
        if isinstance(obj.get("name"), str) and "value" in obj:      # {"name": "SOME_TOKEN", "value": "..."}
            env_name = obj["name"]
            return {k: (v if k != "value" or env_name in SAFE_ENV_VALUES or not isinstance(v, str) or not v
                        else "<redacted>") if k in ("name", "value") else redact(v, k) for k, v in obj.items()}
        return {k: redact(v, k) for k, v in obj.items()}
    if isinstance(obj, list):
        return [redact(v, key) for v in obj]
    if obj in (None, True, False) or isinstance(obj, (int, float)):
        return obj
    if ENV_NAME_RE.match(key or ""):
        return obj if key in SAFE_ENV_VALUES or not obj else "<redacted>"
    if SECRET_KEY_RE.search(key):
        return "<redacted>"
    if HOSTLIKE_RE.search(key):
        return "<redacted:host>" if obj else ""
    return scrub_line(str(obj))[0]


def env_summary(pairs):
    """pairs: list of (name, value|None). Names always kept; values only if allowlisted."""
    return (sorted({n for n, _ in pairs}),
            {n: v for n, v in pairs if n in SAFE_ENV_VALUES and v is not None})


def shq(s):
    return "'" + s.replace("'", "'\"'\"'") + "'"


def ask_choice(prompt, options, default=0):
    if len(options) == 1 or not INTERACTIVE:
        return options[default][1]
    say("\n" + prompt)
    for i, (label, _) in enumerate(options, 1):
        say("  %d) %s%s" % (i, label, "  [default]" if i - 1 == default else ""))
    while True:
        raw = input("> ").strip()
        if not raw:
            return options[default][1]
        if raw.isdigit() and 1 <= int(raw) <= len(options):
            return options[int(raw) - 1][1]
        say("  Enter a number 1-%d." % len(options))


def confirm(prompt, assume_yes):
    if assume_yes or not INTERACTIVE:
        return True
    return input("\n%s [Y/n] " % prompt).strip().lower() in ("", "y", "yes")


def now_utc():
    return datetime.datetime.now(datetime.timezone.utc)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def short_ts(ts):
    return (ts or "")[:19] + "Z" if ts else None


def parse_since(s):
    m = re.fullmatch(r"(\d+)([smhd])", s.strip().lower())
    if not m:
        raise argparse.ArgumentTypeError("use a number plus s, m, h or d, for example 6h or 2d")
    n, unit = int(m.group(1)), m.group(2)
    if unit == "d":                      # kubectl and docker only understand s, m, h
        n, unit = n * 24, "h"
    return "%d%s" % (n, unit)


def cpu_to_m(v):
    """Kubernetes CPU quantity ('250m', '1', '2500000n') -> millicores, or None."""
    if v is None:
        return None
    m = re.fullmatch(r"([\d.]+)([num]?)", str(v).strip())
    if not m:
        return None
    n = float(m.group(1))
    return n * {"": 1000.0, "m": 1.0, "u": 0.001, "n": 0.000001}[m.group(2)]


def mem_to_mi(v):
    """Kubernetes memory quantity ('512Mi', '2Gi', '1000000') -> MiB, or None."""
    if v is None:
        return None
    m = re.fullmatch(r"([\d.]+)\s*([KMGT]i?|)B?", str(v).strip())
    if not m:
        return None
    n, unit = float(m.group(1)), m.group(2)
    if unit.endswith("i") or unit == "":
        factor = {"": 1.0 / (1024 * 1024), "Ki": 1.0 / 1024, "Mi": 1.0, "Gi": 1024.0, "Ti": 1024.0 * 1024}[unit]
    else:   # decimal units, as docker prints them (MB, GB)
        factor = {"K": 1e3, "M": 1e6, "G": 1e9, "T": 1e12}[unit] / (1024 * 1024)
    return n * factor


def fmt_cpu(m):
    return "-" if m is None else ("%dm" % round(m) if m < 1000 else "%g cores" % round(m / 1000.0, 1))


def fmt_mem(mi):
    return "-" if mi is None else ("%dMi" % round(mi) if mi < 1024 else "%.1fGi" % (mi / 1024.0))


def table(headers, rows):
    rows = [["-" if c in (None, "") else str(c) for c in r] for r in rows]
    widths = [len(h) for h in headers]
    for r in rows:
        for i, c in enumerate(r):
            widths[i] = max(widths[i], len(c))
    line = lambda cells: "  ".join(c.ljust(widths[i]) for i, c in enumerate(cells)).rstrip()
    return [line(headers), line(["-" * w for w in widths])] + [line(r) for r in rows]


def safe_name(s):
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s)


# ---------------------------------------------------------------- Retool detection
def is_retool_backend(image, env_names):
    if RETOOL_IMAGE_RE.search(image or ""):
        return True
    names = set(env_names or [])
    fingerprint = "DEPLOYMENT_TEMPLATE_TYPE" in names or {"LICENSE_KEY", "JWT_SECRET", "ENCRYPTION_KEY"} <= names
    return fingerprint and "SERVICE_TYPE" in names


def image_tag(image):
    seg = (image or "").split("@")[0].rsplit("/", 1)[-1]
    return seg.split(":", 1)[1] if ":" in seg else None


def pick_backend_workload(workloads):
    flagged = [w for w in workloads if w.get("retool_backend")]
    groups = [
        [w for w in flagged if RETOOL_IMAGE_RE.search(w["image"])],
        [w for w in flagged if "MAIN_BACKEND" in (w.get("env_values") or {}).get("SERVICE_TYPE", "")],
        flagged,
    ]
    for g in groups:
        if g:
            return next((w for w in g if image_tag(w["image"])), None) or g[0]
    return None


def parse_backend_version(text):
    try:
        d = json.loads(text)
    except (ValueError, TypeError):
        return None
    v = d.get("version") if isinstance(d, dict) else None
    return v if isinstance(v, str) and SEMVER_RE.match(v) else None


# ---------------------------------------------------------------- log scrubbing and analysis
_SECRET_WORDS = (r"(?:secret|password|passwd|pwd|token|api[_-]?key|apikey|authorization|license[_-]?key|"
                 r"private[_-]?key|credential|signature|session[_-]?id|jwt)")
_JWT_RE = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}")
_BEARER_RE = re.compile(r"(?i)\b(bearer|basic)(\s+)[A-Za-z0-9._~+/=-]{8,}")
_URLCRED_RE = re.compile(r"(?i)\b([a-z][a-z0-9+.-]*://)[^/\s:@\"']+:[^/\s@\"']+@")
# Cookies: a JSON value is replaced between its own quotes; a plain header is replaced to the end of the line but never
# reaches a quote, so a JSON line can not lose the rest of itself.
_COOKIE_JSON_KEY_RE = re.compile(r"(?i)(\\*[\"'](?:set-)?cookie\\*[\"']\s*:\s*)")
_COOKIE_START = r"(?:(?<!\w)|(?<=\\n)|(?<=\\r)|(?<=\\t))"      # not inside a word, but a JSON-escaped newline (\n) before it is fine
_COOKIE_HEADER_RE = re.compile(r"(?i)" + _COOKIE_START + r"((?:set-)?cookie)(\s*:\s*)([^\"\\\r\n]+)")
_COOKIE_PAIR_RE = re.compile(r"(?i)" + _COOKIE_START + r"((?:set-)?cookie)(=)([^\s\"\\]+)")
_AWSKEY_RE = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")
# Tokens that are recognisable on their own, with no key in front: GitHub, GitLab, Slack, OpenAI/Anthropic-style, Google API, Stripe.
_PREFIXED_TOKEN_RE = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}|"
                                r"xox[abposr]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{16,}|AIza[0-9A-Za-z_-]{35}|"
                                r"[rs]k_(?:live|test)_[A-Za-z0-9]{16,})")
_PEM_BEGIN_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
_PEM_END_RE = re.compile(r"-----END [A-Z ]*PRIVATE KEY-----")
_PEM_BODY_RE = re.compile(r"^\s*[A-Za-z0-9+/=]+\s*$")
_PEM_INLINE_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)")
# The lookbehind starts a key only at the start of a word; without it the search retries from every character.
_KV_KEY_RE = re.compile(r"(?i)(?<![\w.-])((?:\\*[\"'])?[\w.-]*" + _SECRET_WORDS + r"[\w.-]*(?:\\*[\"'])?\s*[:=]\s*)")
_SECRET_HINT_RE = re.compile(r"(?i)" + _SECRET_WORDS)     # cheap check: _KV_KEY_RE can not match without one of these
_KV_BARE_RE = re.compile(r"[^\s,;&}\"']+")
_EMAIL_RE = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")
_IPV4_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_BENIGN_VALUE_RE = re.compile(r"^[\"'\\]*(\d+|true|false|null|undefined|<redacted(?::[a-z-]+)?>)?[^\w]*$", re.I)   # numbers, flags, empty, "103]"


def _closing_quote(line, body_start, r):
    """Index of the quote that closes a string, or -1. The string opened with r backslashes and a quote. JSON inside a
    string doubles its escapes at every level, so the delimiter has r = 2**L - 1 backslashes at level L, and a quote
    inside the value has 2**L more. A quote therefore closes the string exactly when the backslashes before it,
    counted from body_start, equal r modulo 2 * (r + 1). Level 0 is ordinary JSON: an even run closes, an odd run is escaped."""
    j = line.find('"', body_start)
    while j != -1:
        k = j
        while k > body_start and line[k - 1] == "\\":
            k -= 1
        if (j - k) % (2 * (r + 1)) == r:
            return j
        j = line.find('"', j + 1)
    return -1


def _redact_values(line, key_re, tally, quoted_only=False):
    """Replaces the value after every key that key_re finds. A quoted value keeps its own quotes and escapes, so JSON stays
    JSON; a line that was cut off before the closing quote has what is left redacted. Values that are not secrets
    (flags, empty strings, short numbers) are left alone. quoted_only skips values that are not double-quoted."""
    out, i = [], 0
    while True:
        m = key_re.search(line, i)
        if not m:
            break
        out.append(line[i:m.start()] + m.group(1))
        v = m.end()
        r = 0
        while v + r < len(line) and line[v + r] == "\\":
            r += 1
        q = v + r
        if q < len(line) and line[q] == '"':
            j = _closing_quote(line, q + 1, r)
            body_end, end = (j - r, j + 1) if j != -1 else (len(line), len(line))
            opening, body, closing = line[v:q + 1], line[q + 1:body_end], line[body_end:end]
        elif q < len(line) and line[q] == "'" and not quoted_only:
            j = line.find("'", q + 1)
            body_end, end = (j, j + 1) if j != -1 else (len(line), len(line))
            opening, body, closing = "'", line[q + 1:body_end], line[body_end:end]
        elif not quoted_only and _KV_BARE_RE.match(line, v):
            end = _KV_BARE_RE.match(line, v).end()
            opening, body, closing = "", line[v:end], ""
        else:
            i = v
            continue
        if _BENIGN_VALUE_RE.match(body) and not (opening and body.isdigit() and len(body) >= 8):   # a long quoted number can be a secret
            out.append(line[v:end])
        else:
            tally[0] += 1
            out.append(opening + "<redacted>" + closing)
        i = end
    out.append(line[i:])
    return "".join(out)


def scrub_line(line, pii=False):
    """Returns (line, number_of_replacements)."""
    n = 0

    def count(repl):
        def f(m):
            nonlocal n
            n += 1
            return repl(m)
        return f

    line = _JWT_RE.sub(count(lambda m: "<redacted:jwt>"), line)
    tally = [0]
    line = _redact_values(line, _COOKIE_JSON_KEY_RE, tally, quoted_only=True)
    line = _COOKIE_HEADER_RE.sub(count(lambda m: m.group(1) + m.group(2) + "<redacted>"), line)
    line = _COOKIE_PAIR_RE.sub(count(lambda m: m.group(1) + m.group(2) + "<redacted>"), line)
    line = _BEARER_RE.sub(count(lambda m: m.group(1) + m.group(2) + "<redacted>"), line)
    line = _URLCRED_RE.sub(count(lambda m: m.group(1) + "<redacted>@"), line)
    line = _AWSKEY_RE.sub(count(lambda m: "<redacted:aws-key>"), line)
    line = _PREFIXED_TOKEN_RE.sub(count(lambda m: "<redacted:token>"), line)
    line = _PEM_INLINE_RE.sub(count(lambda m: "<redacted:private-key>"), line)

    if _SECRET_HINT_RE.search(line):
        line = _redact_values(line, _KV_KEY_RE, tally)
    n += tally[0]
    if pii:
        line = _EMAIL_RE.sub(count(lambda m: "<redacted:email>"), line)
        line = _IPV4_RE.sub(count(lambda m: "<redacted:ip>"), line)
    return line, n


_RETOOL_MARKER_RE = re.compile(r"\[REDACTED\]")   # Retool's own log redaction; rewritten so every marker has one shape


def scrub_text(text, pii=False):
    """(text, redactions made here, markers Retool had already written). Both end up as <redacted...>."""
    out, total, theirs = [], 0, 0
    in_pem = False
    for line in text.splitlines():
        # A private key printed over several lines: drop its body lines through END. Stops at the first line that is
        # not key body, so a key cut off without END does not swallow the rest of the log.
        if in_pem:
            if _PEM_END_RE.search(line):
                in_pem = False
                continue
            if _PEM_BODY_RE.match(_TS_PREFIX_RE.sub("", line)):
                continue
            in_pem = False
        if _PEM_BEGIN_RE.search(line) and not _PEM_END_RE.search(line):
            out.append(_PEM_INLINE_RE.sub("<redacted:private-key>", line))
            total += 1
            in_pem = True
            continue
        line, k = _RETOOL_MARKER_RE.subn("<redacted:retool>", line)   # first, so the rules below leave it alone
        theirs += k
        s, n = scrub_line(line, pii)
        out.append(s)
        total += n
    return "\n".join(out) + ("\n" if out else ""), total, theirs


LOG_PATTERNS = [
    ("Node.js ran out of memory", re.compile(r"heap out of memory|JavaScript heap", re.I)),
    ("Postgres: too many connections", re.compile(r"too many clients already|remaining connection slots", re.I)),
    ("Postgres pool: timed out waiting to connect", re.compile(r"timeout exceeded when trying to connect", re.I)),
    ("Postgres: password rejected", re.compile(r"password authentication failed", re.I)),
    ("Connection refused (ECONNREFUSED)", re.compile(r"ECONNREFUSED")),
    ("Connection timed out (ETIMEDOUT)", re.compile(r"ETIMEDOUT")),
    ("Host not found (DNS)", re.compile(r"ENOTFOUND|EAI_AGAIN")),
    ("Disk full", re.compile(r"ENOSPC|no space left on device", re.I)),
    ("Process killed for memory", re.compile(r"\bOOMKilled\b|Out of memory: Kill", re.I)),
    ("Certificate problem", re.compile(r"CERT_HAS_EXPIRED|UNABLE_TO_VERIFY_LEAF_SIGNATURE|DEPTH_ZERO_SELF_SIGNED_CERT|"
                                      r"self[- ]signed certificate|certificate has expired", re.I)),
    ("Database migration problem", re.compile(r"\bmigrations?\b[^{}]{0,60}\b(failed|failure|errors?)\b|"
                                              r"\b(failed|failure|errors?)\b[^{}]{0,60}\bmigrations?\b", re.I)),
]
# Patterns that match ordinary words (SQL column names, debug output) only count on error-level lines.
ERROR_LEVEL_ONLY = {"Database migration problem"}
_LEVEL_FIELD_RE = re.compile(r"\"level\"\s*:\s*\"[a-z]+\",?", re.I)   # so the word in "level":"error" is not read as message text
_DEBUG_RE = re.compile(r"\"level\"\s*:\s*\"(debug|trace|silly)\"|^\s*\[?(debug|trace|silly)\]?\b", re.I)
_ERROR_RE = re.compile(r"(?i)\b(error|fatal|panic|exception|unhandled)\b|\"level\"\s*:\s*\"(error|fatal)\"")
_TS_PREFIX_RE = re.compile(r"^(\d{4}-\d\d-\d\dT[\d:.]+Z)\s?")
_UUID_RE = re.compile(r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", re.I)


# Log levels as numbers: 0 trace, 1 debug, 2 info, 3 warn, 4 error, 5 fatal. Reported as debug / info / warn / error.
_LEVELS = {"trace": 0, "silly": 0, "debug": 1, "verbose": 1, "info": 2, "notice": 2, "warn": 3, "warning": 3,
           "error": 4, "err": 4, "fatal": 5, "critical": 5, "crit": 5, "panic": 5, "emerg": 5, "alert": 5}
LEVEL_LABEL = {0: "debug", 1: "debug", 2: "info", 3: "warn", 4: "error", 5: "error"}
MIN_LEVEL_CHOICES = {"debug": 0, "info": 2, "warn": 3, "error": 4}
_KLOG_RE = re.compile(r"^([IWEF])\d{4}\s")                                      # Kubernetes components: E1103 16:55:41 ...
_BRACKET_RE = re.compile(r"^\s*\[(ERROR|WARN(?:ING)?|INFO|DEBUG|TRACE|FATAL)\]", re.I)   # CoreDNS: [ERROR] plugin/errors
_LOGFMT_RE = re.compile(r"\b(?:level|lvl)=\"?(\w+)", re.I)


_LEVEL_FIELD_FALLBACK_RE = re.compile(r'"(?:level|severity|levelname|lvl)"\s*:\s*(?:"([A-Za-z]+)"|(\d+))')
_MSG_FIELD_FALLBACK_RE = re.compile(r'"(?:message|msg)"\s*:\s*"((?:[^"\\]|\\.)*)"')


def _level_of(lv):
    if isinstance(lv, (int, float)) and not isinstance(lv, bool):     # pino: 10 trace ... 60 fatal
        return 0 if lv <= 10 else 1 if lv <= 20 else 2 if lv <= 30 else 3 if lv <= 40 else 4 if lv <= 50 else 5
    return _LEVELS.get(lv.strip().lower()) if isinstance(lv, str) else None


def classify(body):
    """(level, message) from the line's own level field. level is None when the format has none.
    JSON lines are read by their level field only, so the word "error" inside a SQL statement or a
    message field never makes a debug line an error."""
    s = body.lstrip()
    if s.startswith("{"):
        try:
            o = json.loads(s)
        except ValueError:
            o = None
        if isinstance(o, dict):
            level = _level_of(next((o[k] for k in ("level", "severity", "levelname", "lvl") if k in o), None))
            msg = o.get("message") or o.get("msg")
            if not isinstance(msg, str):
                err = o.get("err") or o.get("error")
                msg = err.get("message") if isinstance(err, dict) else err
            return level, (msg if isinstance(msg, str) else None)
        # A "{" line that does not parse (cut off, or damaged) still has a readable level field.
        m = _LEVEL_FIELD_FALLBACK_RE.search(s)
        level = _level_of(m.group(1) if m and m.group(1) else int(m.group(2)) if m else None)
        mm = _MSG_FIELD_FALLBACK_RE.search(s)
        return level, (mm.group(1) if mm else None)
    m = _KLOG_RE.match(s)
    if m:
        return {"I": 2, "W": 3, "E": 4, "F": 5}[m.group(1)], None
    m = _BRACKET_RE.match(s)
    if m:
        return _LEVELS[m.group(1).lower()], None
    m = _LOGFMT_RE.search(s)
    if m and m.group(1).lower() in _LEVELS:
        return _LEVELS[m.group(1).lower()], None
    return None, None


# What Postgres and similar services print while they are stopped on purpose (a rollout, a node restart).
_SHUTDOWN_RE = re.compile(r"terminating connection due to administrator command|the database system is shutting down|"
                          r"received (?:fast|smart|immediate) shutdown request|database system is shut down", re.I)


def analyze_log(text, min_level=0):
    """(analysis, kept_text, dropped_lines). Lines below min_level are left out of kept_text; lines with no
    recognisable level are always kept. Counts cover the whole log, before anything is dropped."""
    patterns, errors, levels = collections.Counter(), collections.Counter(), collections.Counter()
    first_error, first_pattern = {}, {}          # first-seen [line, timestamp]; line numbers are in the file as written
    kept, error_lines, dropped = [], 0, 0
    first_ts = last_ts = None
    lines = text.splitlines()
    for line in lines:
        body = line
        m = _TS_PREFIX_RE.match(line)
        if m:
            first_ts = first_ts or m.group(1)
            last_ts = m.group(1)
            body = line[m.end():]
        level, msg = classify(body)
        if level is None:
            # No level field. Fall back to keywords for plain-text lines only; a JSON line without a level is unknown.
            plain = not body.lstrip().startswith("{")
            is_error = (plain and bool(_ERROR_RE.search(body)) and not _DEBUG_RE.search(body)
                        and not body.lstrip().startswith("Executing (") and not _SHUTDOWN_RE.search(body))
            levels["unknown"] += 1
        else:
            is_error = level >= 4
            levels[LEVEL_LABEL[level]] += 1
        quiet = level is not None and level <= 1          # debug/trace output does not count as a signal
        written = not (level is not None and level < min_level)
        if written:
            kept.append(line)
        else:
            dropped += 1
        here = [len(kept) if written else None, m.group(1) if m else None]
        if not quiet:
            scan = _LEVEL_FIELD_RE.sub("", body)
            for label, rx in LOG_PATTERNS:
                if label in ERROR_LEVEL_ONLY and not is_error:
                    continue
                if rx.search(scan):
                    patterns[label] += 1
                    first_pattern.setdefault(label, here)
        if is_error:
            error_lines += 1
            norm = _UUID_RE.sub("<id>", msg or body)
            norm = re.sub(r"\d+", "#", norm)
            key = re.sub(r"\s+", " ", norm).strip()[:140]
            errors[key] += 1
            first_error.setdefault(key, here)
    analysis = {"lines": len(lines), "error_lines": error_lines, "levels": dict(levels),
                "first_ts": short_ts(first_ts), "last_ts": short_ts(last_ts),
                "patterns": dict(patterns), "pattern_first": first_pattern,
                "top_errors": [[k, v, first_error[k][0], first_error[k][1]] for k, v in errors.most_common(5)]}
    return analysis, ("\n".join(kept) + "\n") if kept else "", dropped


class Names:
    """Node names often embed IPs or cloud account details; replace them with node-1, node-2, ..."""
    def __init__(self):
        self.nodes = {}

    def node(self, name):
        if not name:
            return None
        return self.nodes.setdefault(name, "node-%d" % (len(self.nodes) + 1))

    def scrub(self, text):
        for real in sorted(self.nodes, key=len, reverse=True):
            text = text.replace(real, self.nodes[real])
        return text


# ---------------------------------------------------------------- DB stats
DB_QUERIES = {
    "postgres_version": ("select version()", []),
    "migrations": ("select count(*)||' / latest '||max(name) from \"SequelizeMeta\"", ["SequelizeMeta"]),
    "app_count": ("select count(*) from pages where \"deletedAt\" is null", ["pages"]),
    "user_count": ("select count(*) from users", ["users"]),
    "group_count": ("select count(*) from groups", ["groups"]),
    "environment_count": ("select count(*) from environments", ["environments"]),
    "apps_new_app_builder": ("select count(*) from pages where \"deletedAt\" is null and \"isReactApp\"", ["pages.isReactApp"]),
    "apps_mobile": ("select count(*) from pages where \"deletedAt\" is null and \"isMobileApp\"", ["pages.isMobileApp"]),
    "apps_modules": ("select count(*) from pages where \"deletedAt\" is null and \"isGlobalWidget\"", ["pages.isGlobalWidget"]),
    "workflow_count": ("select count(*) from workflow", ["workflow"]),
    "workflow_triggers_by_type": ("select coalesce(json_object_agg(\"triggerType\", n), '{}') from (select \"triggerType\", count(*) n from workflow_trigger group by 1) t", ["workflow_trigger"]),
    "resource_types": ("select coalesce(json_object_agg(type, n), '{}') from "
                       "(select type, count(*) n from resources group by 1) t", ["resources"]),
    "agents": ("select count(*) from agents", ["agents"]),
    "retoolos_agents": ("select count(*) from retoolos_agents", ["retoolos_agents"]),
    "database_size": ("select pg_size_pretty(pg_database_size(current_database()))", []),
    "connections_by_state": ("select coalesce(json_object_agg(coalesce(state, 'none'), n), '{}') from "
                             "(select state, count(*) n from pg_stat_activity where datname = current_database() group by 1) t", []),
    "max_connections": ("show max_connections", []),
}
PSQL = ('export PGPASSWORD="$POSTGRES_PASSWORD"; '
        'psql -U "${POSTGRES_USER:-postgres}" -d "${POSTGRES_DB:-hammerhead_production}" '
        '-At -v ON_ERROR_STOP=1 -c "$SQL"')


def _psql(exec_prefix, sql):
    val = run(exec_prefix + ["SQL=%s; %s" % (shq(sql), PSQL)])
    if val is None:
        return None, True
    val = val.strip()
    try:
        return json.loads(val), False
    except ValueError:
        return val, False


def run_db_queries(exec_prefix):
    out = {"values": {}, "unavailable": {}, "errors": []}
    tables, err = _psql(exec_prefix, "select string_agg(table_name, ',') from information_schema.tables "
                                     "where table_schema='public'")
    if err or not tables:
        out["errors"].append("table_discovery (is this the Retool database?)")
        return out
    have = set(tables.split(","))
    col_tables = sorted({n.split(".")[0] for _, needs in DB_QUERIES.values() for n in needs if "." in n})
    cols_raw, _ = _psql(exec_prefix, "select string_agg(table_name||'.'||column_name, ',') from information_schema.columns "
                                     "where table_schema='public' and table_name in (%s)"
                        % ",".join("'%s'" % t for t in col_tables))
    have_cols = set((cols_raw or "").split(","))
    for name, (sql, needs) in DB_QUERIES.items():
        missing = [n for n in needs if (n not in have_cols if "." in n else n not in have)]
        if missing:
            out["unavailable"][name] = "missing: " + ",".join(missing)
            continue
        val, err = _psql(exec_prefix, sql)
        if err:
            out["errors"].append(name)
        else:
            out["values"][name] = val
    return out


# ---------------------------------------------------------------- Kubernetes
INCLUDE_HOSTS = False
# Ingress annotations whose values are kept: timeouts, body size, websockets and other proxy behavior.
# Every other annotation is listed by key only, because values can hold hostnames, bucket names or secret names.
INGRESS_KEEP_RE = re.compile(r"timeout|body-size|buffer|websocket|backend-protocol|ssl-redirect|force-ssl|affinity|"
                             r"keepalive|idle|proxy-|rewrite|ingress\.class|scheme|target-type|load-balancer-attributes|healthcheck", re.I)


def ingress_summary(i):
    spec, ann = i["spec"], i["metadata"].get("annotations") or {}
    kept = {k: re.sub(r"(bucket|prefix)=[^,]*", r"\1=<redacted>", str(v)) for k, v in ann.items() if INGRESS_KEEP_RE.search(k)}
    rules = []
    for r in spec.get("rules") or []:
        paths = []
        for p in (r.get("http") or {}).get("paths") or []:
            svc = (p.get("backend") or {}).get("service") or {}
            port = svc.get("port") or {}
            paths.append({"path": p.get("path"), "service": svc.get("name"), "port": port.get("number") or port.get("name")})
        rules.append({"host": r.get("host") if INCLUDE_HOSTS else ("<redacted:host>" if r.get("host") else None), "paths": paths})
    return {"name": i["metadata"]["name"], "class": spec.get("ingressClassName") or ann.get("kubernetes.io/ingress.class"),
            "tls": bool(spec.get("tls")), "rules": rules, "annotations": kept,
            "other_annotation_keys": sorted(k for k in ann if k not in kept and not k.startswith("kubectl.kubernetes.io/"))}


class Kubernetes:
    name = "kubernetes"

    def __init__(self, ns, release, selector):
        self.ns, self.release, self.selector = ns, release, selector
        self.names = Names()
        self.node_events_included = False

    def _sel(self):
        return ["-l", self.selector] if self.selector else []

    @staticmethod
    def tools():
        return [t for t in ("kubectl", "helm") if shutil.which(t)]

    @staticmethod
    def context():
        out = run(["kubectl", "config", "current-context"], quiet=True)
        return out.strip() if out else None

    @staticmethod
    def current_namespace():
        out = run(["kubectl", "config", "view", "--minify", "-o", "jsonpath={..namespace}"], quiet=True)
        return (out or "").strip() or "default"

    @staticmethod
    def find_namespaces():
        data = run_json(["kubectl", "get", "deploy", "-A", "-o", "json"], quiet=True)
        if data is None:     # no permission to list every namespace: look in the context's own namespace instead
            data = run_json(["kubectl", "get", "deploy", "-n", Kubernetes.current_namespace(), "-o", "json"], quiet=True)
        found = set()
        for it in (data or {}).get("items", []):
            for c in it["spec"]["template"]["spec"].get("containers", []):
                if is_retool_backend(c["image"], [e["name"] for e in (c.get("env") or [])]):
                    found.add(it["metadata"]["namespace"])
        return sorted(found)

    def preflight(self):
        ns = self.ns
        checks = [(run(["kubectl", "get", "pods", "-n", ns], quiet=True) is not None,
                   "kubectl can list pods in namespace '%s'" % ns)]
        for verb, extra, what in (("get", ["--subresource=log"], "read pod logs"),
                                  ("list", [], "list events (needed for events.log)")):
            res = "pods" if extra else "events"
            out = run(["kubectl", "auth", "can-i", verb, res] + extra + ["-n", ns], quiet=True)
            checks.append((bool(out and out.strip() == "yes"), "kubectl can %s" % what))
        out = run(["kubectl", "auth", "can-i", "create", "pods/exec", "-n", ns], quiet=True)
        checks.append((bool(out and out.strip() == "yes"), "kubectl can exec into pods (optional: only for database stats)"))
        checks.append((shutil.which("helm") is not None, "helm installed (optional: adds chart/values info)"))
        return checks

    def read_backend_version(self, w):
        target = ("statefulset/" if w.get("kind") == "StatefulSet" else "deploy/") + w["name"]
        for path in VERSION_FILES:
            v = parse_backend_version(run(["kubectl", "exec", "-n", self.ns, target, "--", "cat", path], quiet=True))
            if v:
                return v
        return None

    def collect(self, skip_db, postgres_target):
        ns = self.ns
        nodes = run_json(["kubectl", "get", "nodes", "-o", "json"], quiet=True) or {"items": []}
        for n in nodes["items"]:
            self.names.node(n["metadata"]["name"])
        pods = run_json(["kubectl", "get", "pods", "-n", ns, "-o", "json"] + self._sel()) or {"items": []}
        for p in pods["items"]:
            self.names.node(p["spec"].get("nodeName"))

        usage = self._usage(nodes, pods)
        containers, targets = [], []
        for p in pods["items"]:
            containers += self._pod_containers(p, usage, targets)

        workloads = self._workloads()
        data = {
            "workloads": workloads,
            "containers": containers,
            "events": self._events(),
            "events_scope": "namespace and nodes" if self.node_events_included else "namespace",
            "usage_available": usage["available"], "usage_source": usage["source"], "usage_tried": usage["tried"],
            "cluster": self._cluster(nodes, usage),
            "helm": self._helm() if shutil.which("helm") else {"skipped": "helm not installed"},
        }
        if not skip_db:
            pod = postgres_target
            if not pod:
                names = [p["metadata"]["name"] for p in pods["items"]]
                pod = next((n for n in names if "postgresql" in n), None)
            data["database"] = (run_db_queries(["kubectl", "exec", "-n", ns, pod, "--", "sh", "-c"])
                                if pod else {"skipped": "no bundled postgres pod; external DB? use --postgres-target or --skip-db"})
        return data, targets

    # -- pieces
    # Reads the container's OWN cgroup. A container that shares the host's cgroup namespace sees the node's root in
    # /sys/fs/cgroup, so the path comes from /proc/self/cgroup instead of assuming it is "/".
    CGROUP_SCRIPT = (
        'if [ -r /sys/fs/cgroup/cgroup.controllers ]; then '
        'p=$(sed -n "s/^0:://p" /proc/self/cgroup); b=/sys/fs/cgroup$p; '
        'm=$(cat $b/memory.current); f=$(awk \'/^inactive_file /{print $2; exit}\' $b/memory.stat); '
        'c=$(awk \'/^usage_usec /{print $2; exit}\' $b/cpu.stat); echo "v2|$m|${f:-0}|$c"; '
        'else '
        'pm=$(sed -n "s/^[0-9]*:[^:]*memory[^:]*:\\(.*\\)/\\1/p" /proc/self/cgroup | head -n1); bm=/sys/fs/cgroup/memory$pm; '
        'pc=$(sed -n "s/^[0-9]*:[^:]*cpuacct[^:]*:\\(.*\\)/\\1/p" /proc/self/cgroup | head -n1); '
        'm=$(cat $bm/memory.usage_in_bytes); f=$(awk \'/^total_inactive_file /{print $2; exit}\' $bm/memory.stat); '
        'c=$(cat /sys/fs/cgroup/cpuacct$pc/cpuacct.usage 2>/dev/null || cat /sys/fs/cgroup/cpu,cpuacct$pc/cpuacct.usage 2>/dev/null || cat /sys/fs/cgroup/cpuacct,cpu$pc/cpuacct.usage 2>/dev/null); '
        'echo "v1|$m|${f:-0}|$c"; fi')

    def _cgroup_sample(self, pod, container):
        """One reading of a container's own counters, or None (no shell, no cgroup files, exec denied)."""
        out = run(["kubectl", "exec", pod, "-c", container, "-n", self.ns, "--", "sh", "-c", self.CGROUP_SCRIPT], timeout=20, quiet=True)
        parts = (out or "").strip().split("|")
        if len(parts) != 4 or not parts[1].isdigit():
            return None
        ws = max(int(parts[1]) - (int(parts[2]) if parts[2].isdigit() else 0), 0)       # working set, as the kubelet counts it
        cpu_ns = (int(parts[3]) * (1000 if parts[0] == "v2" else 1)) if parts[3].isdigit() else None   # v2 reports microseconds
        return {"t": time.time(), "mem_mi": ws / (1024.0 * 1024), "cpu_ns": cpu_ns}

    def _usage(self, nodes, pods):
        """Live CPU and memory. Tried in order, first answer wins, and `source` says which:
        1. metrics-server (kubectl top);
        2. the kubelet's stats through the API server, which is what metrics-server reads (needs nodes/proxy permission);
        3. each container's own cgroup counters through kubectl exec (needs exec permission and a shell in the image)."""
        out = {"available": False, "source": None, "tried": ["metrics-server"], "pods": {}, "nodes": []}
        top = run(["kubectl", "top", "pods", "-n", self.ns, "--containers", "--no-headers"] + self._sel(), quiet=True)
        if top and top.strip():
            for line in top.splitlines():
                f = line.split()
                if len(f) >= 4:
                    out["pods"][(f[0], f[1])] = (cpu_to_m(f[2]), mem_to_mi(f[3]))
            ntop = run(["kubectl", "top", "nodes", "--no-headers"], quiet=True) or ""
            for line in ntop.splitlines():
                f = line.split()
                if len(f) >= 5:
                    out["nodes"].append({"node": self.names.node(f[0]), "cpu_m": cpu_to_m(f[1]), "cpu_pct": f[2],
                                         "mem_mi": mem_to_mi(f[3]), "mem_pct": f[4]})
            out.update(available=bool(out["pods"]), source="metrics-server")
            return out

        out["tried"].append("kubelet stats")
        pod_names = {p["metadata"]["name"] for p in pods["items"]}
        for n in nodes["items"][:20]:
            d = run_json(["kubectl", "get", "--raw", "/api/v1/nodes/%s/proxy/stats/summary" % n["metadata"]["name"]], quiet=True)
            if not d:
                continue
            cap, node = n["status"]["capacity"], d.get("node") or {}
            cpu_n, mem_b = (node.get("cpu") or {}).get("usageNanoCores"), (node.get("memory") or {}).get("workingSetBytes")
            cap_cpu, cap_mem = cpu_to_m(cap.get("cpu")), mem_to_mi(cap.get("memory"))
            if cpu_n is not None and mem_b is not None:
                cpu_m, mem_mi = cpu_n / 1e6, mem_b / (1024.0 * 1024)
                out["nodes"].append({"node": self.names.node(n["metadata"]["name"]), "cpu_m": cpu_m,
                                     "cpu_pct": "%d%%" % round(100.0 * cpu_m / cap_cpu) if cap_cpu else None,
                                     "mem_mi": mem_mi, "mem_pct": "%d%%" % round(100.0 * mem_mi / cap_mem) if cap_mem else None})
            for pd in d.get("pods") or []:
                ref = pd.get("podRef") or {}
                if ref.get("namespace") != self.ns or ref.get("name") not in pod_names:
                    continue
                for c in pd.get("containers") or []:
                    cpu, mem = (c.get("cpu") or {}).get("usageNanoCores"), (c.get("memory") or {}).get("workingSetBytes")
                    out["pods"][(ref["name"], c["name"])] = (cpu / 1e6 if cpu is not None else None,
                                                             mem / (1024.0 * 1024) if mem is not None else None)
        if out["pods"]:
            out.update(available=True, source="kubelet stats")
            return out

        targets = [(p["metadata"]["name"], c["name"]) for p in pods["items"] if p.get("status", {}).get("phase") == "Running"
                   for c in p["spec"].get("containers", [])]
        out["tried"].append("cgroup counters via exec")
        cap_mem = max((mem_to_mi(n["status"]["capacity"].get("memory")) or 0 for n in nodes["items"]), default=0)
        if targets and len(targets) <= 60:
            first = {t: self._cgroup_sample(*t) for t in targets}
            time.sleep(3)                                  # CPU is a rate, so it needs two readings
            for t in targets:
                a, b = first[t], self._cgroup_sample(*t)
                if not (a and b):
                    continue
                cpu = ((b["cpu_ns"] - a["cpu_ns"]) / ((b["t"] - a["t"]) * 1e6)
                       if a["cpu_ns"] is not None and b["cpu_ns"] is not None and b["t"] > a["t"] else None)
                if cap_mem and b["mem_mi"] > 0.9 * cap_mem:
                    continue                      # as big as the whole node: it read the host's cgroup, not the container's
                out["pods"][t] = (cpu, b["mem_mi"])
        if out["pods"]:
            out.update(available=True, source="cgroup counters via exec")
        return out

    def _requests_by_node(self):
        """CPU and memory requested by pods on each node (cluster-wide when allowed), as {node: [cpu_m, mem_mi]}."""
        text, scope = run(["kubectl", "get", "pods", "-A", "-o", "json"], timeout=120, quiet=True), "cluster"
        if text is None:
            text, scope = run(["kubectl", "get", "pods", "-n", self.ns, "-o", "json"], timeout=120, quiet=True), "namespace"
        try:
            items = json.loads(text)["items"] if text else []
        except ValueError:
            items = []
        per = {}
        for p in items:
            if p.get("status", {}).get("phase") not in ("Running", "Pending") or not p["spec"].get("nodeName"):
                continue
            for c in p["spec"].get("containers", []):
                r = (c.get("resources") or {}).get("requests") or {}
                d = per.setdefault(p["spec"]["nodeName"], [0.0, 0.0])
                d[0] += cpu_to_m(r.get("cpu")) or 0
                d[1] += mem_to_mi(r.get("memory")) or 0
        return per, scope

    def _pod_containers(self, p, usage, targets):
        spec, st = p["spec"], p.get("status", {})
        statuses = {}
        for key, init in (("initContainerStatuses", True), ("containerStatuses", False)):
            for cs in st.get(key) or []:
                statuses[cs["name"]] = (cs, init)
        out = []
        for c in (spec.get("initContainers") or []) + (spec.get("containers") or []):
            cs, init = statuses.get(c["name"], ({}, c in (spec.get("initContainers") or [])))
            state = cs.get("state") or {}
            kind = next(iter(state), None)
            detail = state.get(kind) or {}
            last = (cs.get("lastState") or {}).get("terminated") or {}
            res = c.get("resources") or {}
            lim, req = res.get("limits") or {}, res.get("requests") or {}
            used = usage["pods"].get((p["metadata"]["name"], c["name"]))
            rec = {
                "pod": p["metadata"]["name"], "container": c["name"], "init": init, "image": c["image"],
                "phase": st.get("phase"), "node": self.names.node(spec.get("nodeName")),
                "state": kind or "unknown", "state_reason": detail.get("reason"),
                "exit_code": detail.get("exitCode"),
                "ready": cs.get("ready"), "restarts": cs.get("restartCount", 0),
                "last_termination": {"reason": last.get("reason"), "exit_code": last.get("exitCode"),
                                     "finished_at": short_ts(last.get("finishedAt"))} if last else None,
                "cpu_request_m": cpu_to_m(req.get("cpu")), "cpu_limit_m": cpu_to_m(lim.get("cpu")),
                "mem_request_mi": mem_to_mi(req.get("memory")), "mem_limit_mi": mem_to_mi(lim.get("memory")),
                "cpu_used_m": used[0] if used else None, "mem_used_mi": used[1] if used else None,
                "started_at": short_ts(detail.get("startedAt")) if kind == "running" else None,
            }
            rec["oom_killed"] = (rec["state_reason"] == "OOMKilled") or bool(last and last.get("reason") == "OOMKilled")
            out.append(rec)
            targets.append({"id": "%s__%s" % (p["metadata"]["name"], c["name"]), "label": "%s/%s" % (p["metadata"]["name"], c["name"]),
                            "pod": p["metadata"]["name"], "container": c["name"], "restarts": rec["restarts"]})
        return out

    def _workloads(self):
        items = []
        for kind in ("deployments", "statefulsets", "daemonsets"):
            data = run_json(["kubectl", "get", kind, "-n", self.ns, "-o", "json"] + self._sel()) or {"items": []}
            for it in data["items"]:
                spec = it["spec"]["template"]["spec"]
                for c in spec.get("containers", []):
                    names, vals = env_summary([(e["name"], e.get("value")) for e in c.get("env", []) or []])
                    status = it.get("status", {})
                    daemon = it["kind"] == "DaemonSet"
                    items.append({
                        "kind": it["kind"], "name": it["metadata"]["name"], "container": c["name"],
                        "image": c["image"],
                        "replicas": status.get("desiredNumberScheduled") if daemon else it["spec"].get("replicas"),
                        "ready": (status.get("numberReady") if daemon else status.get("readyReplicas")) or 0,
                        "env_var_names": names, "env_values": vals,
                        "retool_backend": is_retool_backend(c["image"], names),
                    })
        return items

    def _events(self):
        data = run_json(["kubectl", "get", "events", "-n", self.ns, "-o", "json"]) or {"items": []}
        items = list(data["items"])
        # Node events (Rebooted, NodeNotReady, ...) live in the "default" namespace, so they need a cluster-wide read.
        node_data = run_json(["kubectl", "get", "events", "-A", "--field-selector", "involvedObject.kind=Node",
                              "-o", "json"], quiet=True)
        self.node_events_included = node_data is not None
        items += (node_data or {"items": []})["items"]
        out = []
        for e in items:
            ts = e.get("lastTimestamp") or e.get("eventTime") or (e.get("metadata") or {}).get("creationTimestamp")
            obj = e.get("involvedObject") or {}
            out.append({"time": short_ts(ts), "type": e.get("type"), "reason": e.get("reason"),
                        "object": self.names.scrub("%s/%s" % ((obj.get("kind") or "?").lower(), obj.get("name"))),
                        "message": self.names.scrub(scrub_line((e.get("message") or "").strip())[0]), "count": e.get("count") or 1})
        out.sort(key=lambda e: e["time"] or "")
        return out[-500:]

    @staticmethod
    def _kubelet_start(real_name):
        """When the kubelet process started (a reboot or a kubelet restart), from its own metrics through the API
        server. Needs permission on nodes/proxy, so it is best effort and quiet when denied."""
        out = run(["kubectl", "get", "--raw", "/api/v1/nodes/%s/proxy/metrics" % real_name], timeout=30, quiet=True)
        for line in (out or "").splitlines():
            if line.startswith("process_start_time_seconds "):
                try:
                    return iso(datetime.datetime.fromtimestamp(float(line.split()[1]), datetime.timezone.utc))
                except ValueError:
                    return None
        return None

    def _cluster(self, nodes, usage):
        ver = run_json(["kubectl", "version", "-o", "json"], quiet=True) or {}
        ing = run_json(["kubectl", "get", "ingress", "-n", self.ns, "-o", "json"], quiet=True) or {"items": []}
        pvc = run_json(["kubectl", "get", "pvc", "-n", self.ns, "-o", "json"], quiet=True) or {"items": []}
        svc = run_json(["kubectl", "get", "svc", "-n", self.ns, "-o", "json"], quiet=True) or {"items": []}
        requested, req_scope = self._requests_by_node()
        node_rows = []
        for n in nodes["items"]:
            req = requested.get(n["metadata"]["name"], [0.0, 0.0])
            kubelet_started = self._kubelet_start(n["metadata"]["name"]) if len(nodes["items"]) <= 20 else None
            info, cap, alloc = n["status"]["nodeInfo"], n["status"]["capacity"], n["status"].get("allocatable", {})
            bad = [c["type"] for c in n["status"].get("conditions", [])
                   if (c["type"] == "Ready" and c["status"] != "True") or (c["type"] != "Ready" and c["status"] == "True")]
            conds = [{"type": c["type"], "status": c["status"], "reason": c.get("reason"),
                      "since": short_ts(c.get("lastTransitionTime"))} for c in n["status"].get("conditions", [])]
            ready = next((c for c in conds if c["type"] == "Ready"), None)
            node_rows.append({"node": self.names.node(n["metadata"]["name"]), "kubelet": info["kubeletVersion"],
                              "boot_id": info.get("bootID"), "kubelet_started_at": kubelet_started, "conditions": conds,
                              "ready": ready["status"] if ready else None, "ready_since": ready["since"] if ready else None,
                              "os": info["osImage"], "arch": info["architecture"],
                              "cpu": cap.get("cpu"), "memory": cap.get("memory"),
                              "allocatable_cpu": alloc.get("cpu"), "allocatable_memory": alloc.get("memory"),
                              "requested_cpu_m": req[0], "requested_mem_mi": req[1], "requests_scope": req_scope,
                              "problems": bad})
        return {
            "kubernetes_server_version": (ver.get("serverVersion") or {}).get("gitVersion"),
            "nodes": node_rows, "node_usage": usage["nodes"],
            "ingress": [ingress_summary(i) for i in ing["items"]],
            "services": [{"name": x["metadata"]["name"], "type": x["spec"].get("type"),
                          "ports": ["%s%s/%s" % (p.get("port"), "->%s" % p["targetPort"] if p.get("targetPort") not in (None, p.get("port")) else "",
                                                 p.get("protocol", "TCP")) for p in x["spec"].get("ports") or []]}
                         for x in svc["items"]],
            "pvcs": [{"storage_class": p["spec"].get("storageClassName"),
                      "size": p["spec"]["resources"]["requests"].get("storage")} for p in pvc["items"]],
        }

    def _helm(self):
        out = {}
        rel = run_json(["helm", "list", "-n", self.ns, "-o", "json"]) or []
        match = [r for r in rel if not self.release or r["name"] == self.release]
        if match:
            name = match[0]["name"]
            out["release"] = match[0]
            out["user_supplied_values"] = redact(run_json(["helm", "get", "values", name, "-n", self.ns, "-o", "json"]))
            hist = run_json(["helm", "history", name, "-n", self.ns, "-o", "json"]) or []
            out["history"] = [{k: h.get(k) for k in ("revision", "updated", "status", "chart")} for h in hist][-10:]
        else:
            warnings.append("no helm release found in namespace %s" % self.ns)
        return out

    def fetch_logs(self, t, since, tail, previous):
        cmd = ["kubectl", "logs", t["pod"], "-c", t["container"], "-n", self.ns, "--timestamps", "--tail=%d" % tail]
        if since:
            cmd.append("--since=" + since)
        if previous:
            cmd.append("--previous")
        return run_logs(cmd)

    def scope(self):
        return {"namespace": self.ns, "selector": self.selector}


# ---------------------------------------------------------------- Docker / Compose
def merge_ports(ports):
    """['0.0.0.0:3000->3000/tcp', ...]. A port bound on both IPv4 and IPv6 is listed once."""
    seen = {}
    for k, bs in ports.items():
        for b in bs or []:
            seen.setdefault((b.get("HostPort"), k), set()).add(b.get("HostIp") or "0.0.0.0")
    out = []
    for (hp, k), ips in seen.items():
        specific = sorted(i for i in ips if i not in ("0.0.0.0", "::"))
        host = specific[0] if specific else ("0.0.0.0" if "0.0.0.0" in ips else "[::]")
        out.append("%s:%s->%s" % (host, hp, k))
    return sorted(out)


class Docker:
    def __init__(self, project):
        self.project = project
        self.name = "docker-compose" if project else "docker"
        self.names = Names()
        self._raw = None

    @staticmethod
    def tools():
        return ["docker"] if shutil.which("docker") else []

    @staticmethod
    def available():
        return run(["docker", "info", "--format", "{{.ServerVersion}}"], quiet=True) is not None

    @staticmethod
    def _inspect_all():
        ids = (run(["docker", "ps", "-aq"], quiet=True) or "").split()
        return (run_json(["docker", "inspect"] + ids, quiet=True) or []) if ids else []

    @staticmethod
    def find_projects():
        found = set()
        for c in Docker._inspect_all():
            env_names = [e.split("=", 1)[0] for e in (c["Config"].get("Env") or [])]
            if is_retool_backend(c["Config"]["Image"], env_names):
                found.add((c["Config"].get("Labels") or {}).get("com.docker.compose.project", ""))
        return sorted(found)

    def preflight(self):
        return [(Docker.available(), "docker daemon reachable (is it running? do you need sudo / docker group?)")]

    def read_backend_version(self, w):
        for path in VERSION_FILES:
            v = parse_backend_version(run(["docker", "exec", w["container"], "cat", path], quiet=True))
            if v:
                return v
        return None

    def _containers(self):
        out = []
        for c in Docker._inspect_all():
            labels = c["Config"].get("Labels") or {}
            if self.project:
                if labels.get("com.docker.compose.project") == self.project:
                    out.append(c)
            elif ("tryretool" in c["Config"]["Image"] or
                  is_retool_backend(c["Config"]["Image"], [e.split("=", 1)[0] for e in (c["Config"].get("Env") or [])])):
                out.append(c)
        if self.project:
            meta = "com.docker.compose.project.config_files"
            if any((c["Config"].get("Labels") or {}).get(meta) for c in out):
                out = [c for c in out if (c["Config"].get("Labels") or {}).get(meta)]
        return out

    @staticmethod
    def _retool_postgres(raw, workloads):
        """The Postgres container Retool's own backend uses. A stack can hold several (for example a second one
        for Retool Database), so go by the backend's POSTGRES_HOST instead of taking the first Postgres image."""
        pgs = [w for w in workloads if re.search(r"postgres", w["image"]) and "temporal" not in w["image"]]
        host = None
        for c in raw:
            env = dict(e.partition("=")[::2] for e in (c["Config"].get("Env") or []))
            names = list(env)
            if is_retool_backend(c["Config"]["Image"], names) and env.get("POSTGRES_HOST"):
                host = env["POSTGRES_HOST"]
                break
        if host:
            for w in pgs:
                if host in (w["name"], w["container"]):
                    return w["container"]
        pgs = [w for w in pgs if "retooldb" not in w["name"].lower() and "retooldb" not in w["container"].lower()] or pgs
        return pgs[0]["container"] if pgs else None

    def collect(self, skip_db, postgres_target):
        raw = self._containers()
        stats = {}
        for row in jsonl(run(["docker", "stats", "--no-stream", "--format", "{{json .}}"], quiet=True)):
            used = (row.get("MemUsage") or "").split("/")
            try:
                cpu_m = float(str(row.get("CPUPerc", "")).rstrip("%")) * 10     # 100% is one core
            except ValueError:
                cpu_m = None
            stats[row.get("Name")] = (cpu_m, mem_to_mi(used[0].strip()) if used and used[0].strip() else None, row.get("CPUPerc"))
        workloads, containers, targets = [], [], []
        for c in raw:
            name = c["Name"].lstrip("/")
            labels = c["Config"].get("Labels") or {}
            env = [tuple(e.partition("=")[::2]) for e in (c["Config"].get("Env") or [])]
            names, vals = env_summary(env)
            hc, state = c["HostConfig"], c["State"]
            image = c["Config"]["Image"]
            workloads.append({
                "kind": "container", "name": labels.get("com.docker.compose.service") or name, "container": name,
                "image": image, "replicas": 1, "ready": 1 if state.get("Running") else 0,
                "env_var_names": names, "env_values": vals, "retool_backend": is_retool_backend(image, names),
            })
            mem_limit = hc.get("Memory") or None
            cpu_limit = (hc.get("NanoCpus") or 0) / 1e6 or None
            used = stats.get(name)
            containers.append({
                "pod": None, "container": name, "init": False, "image": image, "phase": state.get("Status"),
                "node": None, "state": state.get("Status"), "state_reason": state.get("Error") or None,
                "exit_code": state.get("ExitCode") if not state.get("Running") else None,
                "ready": (state.get("Health") or {}).get("Status") in (None, "healthy") and bool(state.get("Running")),
                "health": (state.get("Health") or {}).get("Status"),
                "restarts": c.get("RestartCount", 0),
                "last_termination": ({"reason": "OOMKilled" if state.get("OOMKilled") else None,
                                      "exit_code": state.get("ExitCode"), "finished_at": short_ts(state.get("FinishedAt"))}
                                     if not state.get("Running") or state.get("OOMKilled") else None),
                "cpu_request_m": None, "cpu_limit_m": cpu_limit, "mem_request_mi": None,
                "mem_limit_mi": mem_limit / (1024.0 * 1024) if mem_limit else None,
                "cpu_used_m": used[0] if used else None, "cpu_used_pct": used[2] if used else None,
                "mem_used_mi": used[1] if used else None, "oom_killed": bool(state.get("OOMKilled")),
                "started_at": short_ts(state.get("StartedAt")),
                "restart_policy": (hc.get("RestartPolicy") or {}).get("Name") or "no",
                "ports": merge_ports((c.get("NetworkSettings") or {}).get("Ports") or {}),
                "networks": sorted(((c.get("NetworkSettings") or {}).get("Networks") or {}).keys()),
            })
            targets.append({"id": safe_name(name), "label": name, "pod": None, "container": name,
                            "restarts": c.get("RestartCount", 0)})
        info = run_json(["docker", "info", "--format", "{{json .}}"]) or {}
        comp = run(["docker", "compose", "version", "--short"], quiet=True)
        data = {
            "workloads": workloads, "containers": containers,
            "events": [], "events_scope": "containers", "usage_available": bool(stats),
            "usage_source": "docker stats" if stats else None, "usage_tried": ["docker stats"],
            "cluster": {"docker_server_version": info.get("ServerVersion"),
                        "compose_version": comp.strip() if comp else None,
                        "os": info.get("OperatingSystem"), "arch": info.get("Architecture"),
                        "cpus": info.get("NCPU"), "memory_mi": (info.get("MemTotal") or 0) / (1024.0 * 1024) or None},
        }
        self._names = {c["Name"].lstrip("/") for c in raw}
        if not skip_db:
            pg = postgres_target or self._retool_postgres(raw, workloads)
            data["database"] = (run_db_queries(["docker", "exec", pg, "sh", "-c"]) if pg else
                                {"skipped": "no postgres container found (external DB?). use --postgres-target or --skip-db"})
        return data, targets

    def collect_events(self, since):
        out = run(["docker", "events", "--since", since, "--until", str(int(time.time())),
                   "--filter", "type=container", "--format", "{{json .}}"], timeout=120, quiet=True)
        events = []
        for e in jsonl(out):
            attrs = (e.get("Actor") or {}).get("Attributes") or {}
            name = attrs.get("name")
            action = e.get("Action") or e.get("status") or ""
            if name not in self._names or action.startswith("exec_"):
                continue
            t = datetime.datetime.fromtimestamp(e.get("time", 0), datetime.timezone.utc)
            detail = " ".join("%s=%s" % (k, attrs[k]) for k in ("exitCode", "signal") if k in attrs)
            events.append({"time": iso(t), "type": "Warning" if (action == "oom" or (action == "die" and attrs.get("exitCode", "0") != "0")) else "Normal",
                           "reason": action.split(":")[0], "object": "container/" + name, "message": detail, "count": 1})
        return events[-500:]

    def fetch_logs(self, t, since, tail, previous):
        if previous:
            return None, "docker keeps one log per container; there is no separate previous-run log"
        return run_logs(["docker", "logs", "--timestamps"] + (["--since", since] if since else []) +
                        ["--tail", str(tail), t["container"]], merge_stderr=True)

    def scope(self):
        return {"compose_project": self.project}


# ---------------------------------------------------------------- findings (what stands out)
NODE_EVENT_REASONS = {"Rebooted", "NodeNotReady", "NodeHasInsufficientMemory", "NodeHasDiskPressure",
                      "NodeHasInsufficientPID", "SystemOOM", "EvictionThresholdMet", "FreeDiskSpaceFailed", "ImageGCFailed"}
GROUP_WINDOW_SECONDS = 90   # containers that last stopped this close together are treated as one event
NODE_EVENT_WINDOW_SECONDS = 600


def _when(ts):
    try:
        return datetime.datetime.strptime(ts, "%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError):
        return None


def is_node_event(e):
    return e["object"].startswith("node/") and e["reason"] in NODE_EVENT_REASONS


def restart_groups(containers, min_size=3):
    """Clusters of restarted containers whose last stop was within GROUP_WINDOW_SECONDS of each other."""
    stops = sorted(((t, c) for c in containers
                    for t in [_when((c.get("last_termination") or {}).get("finished_at"))]
                    if t and c["restarts"] > 0 and not c["oom_killed"] and not c["init"]),
                   key=lambda x: x[0])
    clusters = []
    for t, c in stops:
        if clusters and (t - clusters[-1][-1][0]).total_seconds() <= GROUP_WINDOW_SECONDS:
            clusters[-1].append((t, c))
        else:
            clusters.append([(t, c)])
    if len([c for c in containers if not c["init"]]) <= 5:
        min_size = min(min_size, 2)               # a small install has few containers to stop together
    return [cl for cl in clusters if len(cl) >= min_size]


def label_of(c):
    return "%s/%s" % (c["pod"], c["container"]) if c["pod"] else c["container"]


def node_signals(inst):
    """Node-level evidence, newest facts first: events, plus node status (which outlives events).
    Returns [(time, node, text, source)]. Node status is only used inside the log window."""
    sig = []
    for e in inst["events"]:
        if is_node_event(e) and _when(e["time"]):
            sig.append((_when(e["time"]), e["object"].split("/", 1)[1], "%s%s" % (e["reason"], " (x%d)" % e["count"] if e["count"] > 1 else ""), "event"))
    collected = _when(inst["collected_at"])
    m = re.fullmatch(r"(\d+)([smh])", inst["options"]["since"])
    start = collected - datetime.timedelta(seconds=int(m.group(1)) * {"s": 1, "m": 60, "h": 3600}[m.group(2)]) if collected and m else None
    nodes = (inst.get("cluster") or {}).get("nodes") or []
    covered = lambda t, node: any(abs((t - e[0]).total_seconds()) <= 120 and e[1] == node for e in sig)   # something already says this
    for n in nodes:
        t = _when(n.get("kubelet_started_at"))
        if t and (not start or t >= start) and not covered(t, n["node"]):
            sig.append((t, n["node"], "kubelet process started (a reboot or a kubelet restart)", "kubelet metrics"))
    for n in nodes:
        for c in n.get("conditions") or []:
            t = _when(c["since"])
            if not t or (start and t < start) or covered(t, n["node"]):
                continue
            if c["type"] == "Ready" and c["status"] == "True":
                sig.append((t, n["node"], "Ready condition last changed to True (fits a reboot, a kubelet restart or a new node)", "node status"))
            elif c["type"] == "Ready":
                sig.append((t, n["node"], "Ready condition is not True", "node status"))
            elif c["status"] == "True":
                sig.append((t, n["node"], "%s condition is True" % c["type"], "node status"))
    return sorted(sig, key=lambda x: x[0])


def build_findings(inst):
    """Findings as dicts: severity 0 = act on this first, 1 = worth a look, 2 = for context. `kind` names the
    rule, `subjects` lists the containers, nodes or files involved."""
    f = []

    def add(sev, kind, text, subjects=(), refs=()):
        f.append({"severity": sev, "kind": kind, "text": text, "subjects": list(subjects), "refs": list(refs)})

    cs = [c for c in inst["containers"] if not c["init"]]
    signals = node_signals(inst)
    stops = [t for t in (_when((c.get("last_termination") or {}).get("finished_at")) for c in cs if c["restarts"] > 0) if t]
    for t, node, what, source in signals:
        aligned = any(abs((t - s).total_seconds()) <= NODE_EVENT_WINDOW_SECONDS for s in stops)
        if aligned:
            sev, tail = 0, ""
        elif what.startswith("Ready condition last changed to True"):
            sev, tail = 2, " No container restarted near this time, so this is most likely when the node first joined."
        else:
            sev, tail = 1, " No container restarted near this time."
        add(sev, "node_signal", "%s, %s: %s [%s].%s" % (node, iso(t), what, source, tail), [node])
    grouped = set()
    for cl in restart_groups(cs):
        members = [c for _, c in cl]
        grouped.update(id(c) for c in members)
        start = cl[0][0]
        near = min(signals, key=lambda x: abs((x[0] - start).total_seconds()), default=None)
        if near and abs((near[0] - start).total_seconds()) > NODE_EVENT_WINDOW_SECONDS:
            near = None
        codes = sorted({str(c["last_termination"].get("exit_code")) for c in members if c["last_termination"].get("exit_code") is not None})
        names = ", ".join(label_of(c) for c in members[:4]) + (" and %d more" % (len(members) - 4) if len(members) > 4 else "")
        widespread = len(members) >= 0.5 * len(cs)
        back = sorted(t for t in (_when(c.get("started_at")) for c in members) if t)
        came_back = " They came back between %s and %s." % (iso(back[0])[11:19] + "Z", iso(back[-1])[11:19] + "Z") if back else ""
        cause = ("The closest node evidence: %s, %s: %s [%s]." % (near[1], iso(near[0]), near[2], near[3]) if near else
                 "The cause is not visible in this bundle: Kubernetes drops events after about an hour, and node status shows no change in the log window.")
        add(0 if near or widespread else 1, "restart_group",
            "%d of %d containers last stopped within %d seconds of each other (around %s%s), so they share one cause, not %d separate problems.%s %s Containers: %s."
            % (len(members), len(cs), GROUP_WINDOW_SECONDS, iso(start)[11:19] + "Z", "; exit code %s" % "/".join(codes) if codes else "",
               len(members), came_back, cause, names), [label_of(c) for c in members])
    for c in cs:
        label = label_of(c)
        lt = c.get("last_termination") or {}
        if c["oom_killed"]:
            lim = fmt_mem(c["mem_limit_mi"]) if c["mem_limit_mi"] else "no limit"
            add(0, "oom", "%s was killed for running out of memory (limit: %s, restarts: %d)." % (label, lim, c["restarts"]), [label])
        elif c["restarts"] > 0 and id(c) not in grouped:
            why = ", ".join(str(x) for x in (lt.get("reason"), ("exit code %s" % lt["exit_code"]) if lt.get("exit_code") is not None else None) if x)
            add(1, "restart", "%s restarted %d time(s)%s%s." % (label, c["restarts"], "; last stop: " + why if why else "",
                                                               " at " + lt["finished_at"] if lt.get("finished_at") else ""), [label])
        if c["state"] == "waiting" and c["state_reason"]:
            add(0, "waiting", "%s is waiting: %s." % (label, c["state_reason"]), [label])
        elif c["state"] in ("exited", "dead", "restarting", "paused", "terminated") and c["phase"] != "Succeeded":
            if c["state"] == "exited" and c["exit_code"] == 0:
                add(2, "not_running", "%s exited normally (exit code 0), which is expected for a one-time setup container." % label, [label])
            else:
                add(0, "not_running", "%s is %s%s." % (label, c["state"], " (exit code %s)" % c["exit_code"] if c["exit_code"] is not None else ""), [label])
        if c.get("health") == "unhealthy":
            add(0, "unhealthy", "%s is failing its health check." % label, [label])
        for kind, used, lim, fmt, warn_at in (("memory", c["mem_used_mi"], c["mem_limit_mi"], fmt_mem, 0.80),
                                              ("CPU", c["cpu_used_m"], c["cpu_limit_m"], fmt_cpu, 0.85)):
            if used is not None and lim and used / lim >= warn_at:
                add(0 if kind == "memory" and used / lim >= 0.95 else 1, "usage",
                    "%s is using %d%% of its %s limit (%s of %s)." % (label, round(100.0 * used / lim), kind, fmt(used), fmt(lim)), [label])
    host_mi = (inst.get("cluster") or {}).get("memory_mi")
    if inst["platform"] != "kubernetes" and host_mi:
        total = sum(c["mem_used_mi"] for c in inst["containers"] if c["mem_used_mi"] is not None)
        if total / host_mi >= 0.75:
            add(0 if total / host_mi >= 0.90 else 1, "host_usage",
                "Containers are using %d%% of the host's memory (%s of %s)." % (round(100.0 * total / host_mi), fmt_mem(total), fmt_mem(host_mi)))
        for c in inst["containers"]:
            if not c["mem_limit_mi"] and c["mem_used_mi"] and c["mem_used_mi"] / host_mi >= 0.5:
                add(1, "usage", "%s has no memory limit and is using %d%% of the host's memory (%s of %s)."
                    % (c["container"], round(100.0 * c["mem_used_mi"] / host_mi), fmt_mem(c["mem_used_mi"]), fmt_mem(host_mi)), [c["container"]])
    for w in inst["workloads"]:
        if w["kind"] != "container" and w["replicas"] is not None and (w["ready"] or 0) < w["replicas"]:
            add(0, "replicas", "%s has %d of %d replicas ready." % (w["name"], w["ready"] or 0, w["replicas"]), [w["name"]])
    cl = inst.get("cluster") or {}
    for n in cl.get("nodes") or []:
        for kind, req, alloc, fmt in (("CPU", n.get("requested_cpu_m"), cpu_to_m(n.get("allocatable_cpu")), fmt_cpu),
                                      ("memory", n.get("requested_mem_mi"), mem_to_mi(n.get("allocatable_memory")), fmt_mem)):
            if req and alloc and req / alloc >= 0.9:
                add(1, "node_capacity", "%s has %d%% of its allocatable %s requested (%s of %s)%s, so new pods may not schedule there."
                    % (n["node"], round(100.0 * req / alloc), kind, fmt(req), fmt(alloc),
                       " counting this namespace only" if n.get("requests_scope") == "namespace" else ""), [n["node"]])
    for nu in cl.get("node_usage") or []:
        for kind, pct, warn_at in (("CPU", nu.get("cpu_pct"), 90), ("memory", nu.get("mem_pct"), 75)):
            if pct and pct.rstrip("%").isdigit() and int(pct.rstrip("%")) >= warn_at:
                add(0 if kind == "memory" and int(pct.rstrip("%")) >= 90 else 1, "node_usage",
                    "%s is using %s of its %s." % (nu["node"], pct, kind), [nu["node"]])
    warn, objs = collections.Counter(), collections.defaultdict(set)
    not_ready = {c["pod"] for c in cs if c["pod"] and (not c["ready"] or c["state"] != "running")}
    for e in inst["events"]:
        if e["type"] == "Warning" and not is_node_event(e) and "skip schedule deleting pod" not in (e.get("message") or ""):
            warn[e["reason"]] += e["count"]
            objs[e["reason"]].add(e["object"])
    if warn:
        top = ", ".join("%s x%d on %s" % (r, n, next(iter(objs[r])) if len(objs[r]) == 1 else "%d objects" % len(objs[r])) for r, n in warn.most_common(5))
        live = sorted({o.split("/", 1)[1] for os_ in objs.values() for o in os_ if o.startswith("pod/") and o.split("/", 1)[1] in not_ready})
        if live:
            add(1, "warning_events", "Warning events: %s, and %s not ready now. See events.log." % (top, ", ".join(live)), live)
        else:
            add(2, "warning_events", "Earlier warning events: %s. Every pod is running and ready now, so these look like startup and rollout noise. See events.log." % top)
    # Logs from before the window (a quiet container's last lines) are context, not current problems.
    recent = [lf for lf in inst["logs"] if not lf.get("outside_window")]
    totals, where = collections.Counter(), {}
    for lf in recent:
        for label, n in lf["analysis"]["patterns"].items():
            totals[label] += n
            if n > where.get(label, (0, "", None))[0]:
                where[label] = (n, lf["name"], (lf["analysis"].get("pattern_first") or {}).get(label))
    for label, n in totals.most_common():
        first = where[label][2]
        add(1, "log_pattern", "Logs mention \"%s\" %d time(s), mostly in %s." % (label, n, where[label][1]), [where[label][1]],
            [{"file": where[label][1], "line": first[0], "ts": first[1]}] if first else [])
    noisy = sorted(((lf["analysis"]["error_lines"], lf["name"], lf["analysis"]["top_errors"]) for lf in recent if lf["analysis"]["error_lines"]),
                   key=lambda x: (-x[0], x[1]))[:3]
    if noisy:
        add(2, "log_errors", "Most error-level lines: " + ", ".join("%s (%d)" % (name, n) for n, name, _ in noisy) + ".", [name for _, name, _ in noisy],
            [{"file": name, "line": top[0][2], "ts": top[0][3]} for _, name, top in noisy if top])
    total_lines = sum(lf["analysis"]["lines"] for lf in recent)
    debug_lines = sum(lf["analysis"]["levels"].get("debug", 0) for lf in recent)
    if total_lines >= 1000 and debug_lines >= 0.4 * total_lines and inst["options"].get("min_level") == "debug":
        top = max(recent, key=lambda lf: lf["analysis"]["levels"].get("debug", 0))
        add(2, "debug_volume", "Debug lines are %d%% of all log lines (%d of %d), mostly in %s. A service is running with debug logging. "
            "Re-run with --min-level info to leave them out; debug SQL can also contain query text." % (round(100.0 * debug_lines / total_lines), debug_lines, total_lines, top["name"]), [top["name"]])
    for lf in inst["logs"]:
        if lf.get("truncated"):
            add(2, "truncated", "%s was cut at %d lines; its first line is %s. Re-run with a larger --tail to go further back."
                % (lf["name"], lf["analysis"]["lines"], lf["analysis"]["first_ts"] or "unknown"), [lf["name"]])
        if lf.get("error"):
            add(2, "log_unavailable", "%s: %s" % (lf["name"], lf["error"]), [lf["name"]])
    f.sort(key=lambda x: x["severity"])
    return f


# ---------------------------------------------------------------- RetoolSpecs.log
def render_specs(inst):
    L = []

    def head(title):
        L.extend(["", title, "-" * len(title)])

    L += ["RETOOL INSTANCE SPECS", "=" * 21]
    scope = inst["scope"]
    kv = [("Collected", inst["collected_at"]),
          ("Platform", inst["platform"] + (" (namespace %s)" % scope["namespace"] if scope.get("namespace") else
                                           " (project %s)" % scope["compose_project"] if scope.get("compose_project") else "")),
          ("Retool version", "%s%s" % (inst["current_version"] or "unknown",
                                       " (from %s)" % inst["version_source"] if inst["version_source"] else "")),
          ("Log window", "last %s, up to %d lines per container" % (inst["options"]["since"], inst["options"]["tail"])),
          ("Script", "collect_logs.py %s" % SCRIPT_VERSION)]
    helm = (inst.get("helm") or {}).get("release")
    if helm:
        kv.insert(3, ("Helm chart", "%s (revision %s, status %s)" % (helm.get("chart"), helm.get("revision"), helm.get("status"))))
    if inst.get("label"):
        kv.insert(1, ("Label", inst["label"]))
    for k, v in kv:
        L.append("%-15s %s" % (k + ":", v))

    head("WHAT STANDS OUT")
    if inst["findings"]:
        for fd in inst["findings"]:
            L.append("  %s %s" % ({0: "[!!]", 1: "[! ]", 2: "[i ]"}[fd["severity"]], fd["text"]))
        L.append("  [!!] act on this first   [! ] worth a look   [i ] for context")
    else:
        L.append("  Nothing unusual found in container state, events or logs.")

    head("SERVICES")
    L += table(["Service", "Image tag", "Ready", "Image"],
               [[w["name"] + ("" if w["container"] == w["name"] else "/" + w["container"]),
                 image_tag(w["image"]) or "(none)", "%s/%s" % (w["ready"], w["replicas"]), w["image"]]
                for w in inst["workloads"]])

    head("CONTAINERS")
    rows = []
    for c in inst["containers"]:
        lt = c.get("last_termination") or {}
        last = " ".join(str(x) for x in (lt.get("reason"), "exit %s" % lt["exit_code"] if lt.get("exit_code") is not None else None,
                                         lt.get("finished_at")) if x)
        rows.append([("%s/%s" % (c["pod"], c["container"]) if c["pod"] else c["container"]) + (" (init)" if c["init"] else ""),
                     c["state"] + (": " + c["state_reason"] if c["state_reason"] else ""), c["restarts"], last,
                     "%s / %s" % (fmt_cpu(c["cpu_used_m"]) if c["cpu_used_m"] is not None else c.get("cpu_used_pct") or "?", fmt_cpu(c["cpu_limit_m"]) if c["cpu_limit_m"] else "none"),
                     "%s / %s" % (fmt_mem(c["mem_used_mi"]) if c["mem_used_mi"] is not None else "?", fmt_mem(c["mem_limit_mi"]) if c["mem_limit_mi"] else "none")])
    L += table(["Container", "State", "Restarts", "Last stop", "CPU used / limit", "Memory used / limit"], rows)
    if inst["usage_available"]:
        L.append("Live CPU and memory from %s, read when the script ran (memory is the working set)." % inst["usage_source"])
    elif inst["platform"] == "kubernetes":
        L.append("(No live CPU or memory. Tried: %s. metrics-server is not installed, the kubelet stats need nodes/proxy permission, "
                 "and the cgroup fallback needs exec permission and a shell in the image. Limits and requests above are unaffected.)"
                 % ", ".join(inst.get("usage_tried") or []))
    else:
        L.append("(No live CPU or memory: `docker stats` returned nothing.)")

    if any("restart_policy" in c for c in inst["containers"]):
        head("DOCKER DETAILS")
        L += table(["Container", "Up since", "Restart policy", "Health", "Published ports", "Networks"],
                   [[c["container"], c.get("started_at") or "-", c.get("restart_policy") or "-", c.get("health") or "no healthcheck",
                     ", ".join(c.get("ports") or []) or "-", ", ".join(c.get("networks") or []) or "-"]
                    for c in inst["containers"]])

    head("EVENTS")
    warn_ev = [e for e in inst["events"] if e["type"] == "Warning"]
    node_ev = [e for e in warn_ev if is_node_event(e)]
    if warn_ev:
        L.append("%d Warning event(s) of %d total. Full list in events.log." % (len(warn_ev), len(inst["events"])))
        for e in node_ev:
            L.append("  %s  %-16s %-32s %s%s" % (e["time"], e["reason"], e["object"], e["message"][:100], " (x%d)" % e["count"] if e["count"] > 1 else ""))
        groups = collections.OrderedDict()   # same reason and message on many objects = one line
        for e in warn_ev:
            if is_node_event(e):
                continue
            g = groups.setdefault((e["reason"], e["message"][:90]), {"first": e["time"], "last": e["time"], "n": 0, "objs": []})
            g["n"] += e["count"]
            g["first"], g["last"] = min(g["first"], e["time"]), max(g["last"], e["time"])
            if e["object"] not in g["objs"]:
                g["objs"].append(e["object"])
        rows = sorted(groups.items(), key=lambda kv: kv[1]["last"] or "", reverse=True)
        for (reason, msg), g in rows[:20]:
            span = g["first"] if g["first"] == g["last"] else "%s to %s" % (g["first"], g["last"][11:])
            on = g["objs"][0] if len(g["objs"]) == 1 else "%d objects" % len(g["objs"])
            L.append("  %s  %-16s %-32s %s%s" % (span, reason, on, msg, " (x%d)" % g["n"] if g["n"] > 1 else ""))
        if len(rows) > 20:
            L.append("  ... and %d more kinds of Warning event in events.log." % (len(rows) - 20))
    elif inst["events"]:
        L.append("No Warning events (%d events total)." % len(inst["events"]))
    else:
        L.append("No events were returned.")
    if inst["platform"] == "kubernetes":
        L.append("Kubernetes drops events after about an hour, so an empty or short list does not mean nothing happened. "
                 "Node status below and the logs last longer.")
        if inst.get("events_scope") == "namespace":
            L.append("Node events (reboots, NotReady, disk or memory pressure) were not included: reading them needs cluster-wide access to events.")

    head("LOGS")
    rows = []
    for lf in inst["logs"]:
        lv = lf["analysis"]["levels"]
        note = lf.get("error") or ("nothing in the window; these are its last %d lines, from before it" % FALLBACK_TAIL
                                   if lf.get("outside_window") else None) or ("" if not lf.get("empty") and not lf.get("dropped_below_level") else
                                   "file not written: " + ("every line is below --min-level" if lf.get("dropped_below_level") else "no output in this window")
                                   if lf.get("empty") else "%d lines below --min-level left out" % lf["dropped_below_level"])
        rows.append([lf["name"], lf["analysis"]["lines"], lf["analysis"]["error_lines"], lv.get("warn", 0), lv.get("debug", 0),
                     lf["analysis"]["first_ts"], lf["analysis"]["last_ts"], lf["redactions"], "yes" if lf.get("truncated") else "", note])
    L += table(["Log", "Lines", "Errors", "Warn", "Debug", "From", "To", "Redacted", "Cut", "Note"], rows)
    L.append("Errors are lines whose own level is error or fatal (plain-text lines fall back to the word ERROR). Debug SQL is never an error.")
    shown = sorted((lf for lf in inst["logs"] if lf["analysis"]["top_errors"]), key=lambda lf: -lf["analysis"]["error_lines"])
    if shown:
        L += ["", "Most repeated error lines (numbers and ids replaced with #):"]
        for lf in shown[:8]:
            L.append("  %s" % lf["name"])
            for entry in lf["analysis"]["top_errors"][:3]:
                msg, n, line_no = entry[0], entry[1], entry[2] if len(entry) > 2 else None
                L.append("    %5d x  %s%s" % (n, msg, "  [first at line %d]" % line_no if line_no else ""))

    head("CLUSTER" if inst["platform"] == "kubernetes" else "HOST")
    cl = inst["cluster"]
    if inst["platform"] == "kubernetes":
        L.append("Kubernetes server: %s" % (cl.get("kubernetes_server_version") or "unknown"))
        L += table(["Node", "Kubelet", "OS", "Arch", "CPU", "Memory", "Allocatable CPU/Mem", "Requested CPU / Mem", "Kubelet up since", "Ready since", "Problems"],
                   [[n["node"], n["kubelet"], n["os"], n["arch"], fmt_cpu(cpu_to_m(n["cpu"])), fmt_mem(mem_to_mi(n["memory"])),
                     "%s / %s" % (fmt_cpu(cpu_to_m(n["allocatable_cpu"])), fmt_mem(mem_to_mi(n["allocatable_memory"]))),
                     "%s (%d%%) / %s (%d%%)" % (fmt_cpu(n.get("requested_cpu_m") or 0), round(100.0 * (n.get("requested_cpu_m") or 0) / (cpu_to_m(n["allocatable_cpu"]) or 1)),
                                                fmt_mem(n.get("requested_mem_mi") or 0), round(100.0 * (n.get("requested_mem_mi") or 0) / (mem_to_mi(n["allocatable_memory"]) or 1))),
                     n.get("kubelet_started_at"),
                     n.get("ready_since") if n.get("ready") == "True" else "NOT READY since %s" % n.get("ready_since"), ", ".join(n["problems"])]
                    for n in cl["nodes"]])
        if any(n.get("requests_scope") == "namespace" for n in cl["nodes"]):
            L.append("(Requested counts this namespace only: listing pods in every namespace was not permitted.)")
        for nu in cl.get("node_usage") or []:
            L.append("  %s: CPU %s (%s), memory %s (%s)" % (nu["node"], fmt_cpu(nu["cpu_m"]), nu["cpu_pct"], fmt_mem(nu["mem_mi"]), nu["mem_pct"]))
        for i in cl.get("ingress") or []:
            hosts = [r["host"] for r in i["rules"] if r["host"]]
            L.append("Ingress %s: class %s, TLS %s, %d host(s)%s" % (i["name"], i["class"] or "none", "yes" if i["tls"] else "no", len(hosts),
                                                                  ": " + ", ".join(hosts) if hosts and not str(hosts[0]).startswith("<redacted") else ""))
            for r in i["rules"]:
                for pth in r["paths"]:
                    L.append("    %s -> %s:%s" % (pth["path"] or "/", pth["service"], pth["port"]))
            for k, v in sorted(i["annotations"].items()):
                L.append("    %s = %s" % (k, v))
            if i["other_annotation_keys"]:
                L.append("    other annotations (values not collected): %s" % ", ".join(i["other_annotation_keys"]))
        if cl.get("services"):
            L.append("Services: %s" % "; ".join("%s (%s %s)" % (x["name"], x["type"], ",".join(x["ports"])) for x in cl["services"]))
        if cl.get("pvcs"):
            L.append("Volumes: %s" % ", ".join("%s (%s)" % (p["size"], p["storage_class"]) for p in cl["pvcs"]))
    else:
        L.append("Docker %s, compose %s, %s, %s, %s CPUs, %s memory" % (
            cl.get("docker_server_version"), cl.get("compose_version") or "n/a", cl.get("os"), cl.get("arch"), cl.get("cpus"), fmt_mem(cl.get("memory_mi"))))
        used = sum(c["mem_used_mi"] for c in inst["containers"] if c["mem_used_mi"] is not None)
        if cl.get("memory_mi") and used:
            L.append("Containers use %s of the host's memory (%d%%); %d of %d have a memory limit." % (
                fmt_mem(used), round(100.0 * used / cl["memory_mi"]), sum(1 for c in inst["containers"] if c["mem_limit_mi"]),
                len(inst["containers"])))

    hist = (inst.get("helm") or {}).get("history")
    if hist:
        head("HELM HISTORY (last %d)" % len(hist))
        L += table(["Revision", "Updated", "Status", "Chart"], [[h["revision"], (h.get("updated") or "")[:19], h["status"], h["chart"]] for h in hist])

    db = inst.get("database")
    if db:
        head("DATABASE")
        if db.get("values"):
            for k, v in db["values"].items():
                L.append("  %-26s %s" % (k, v))
            if db.get("unavailable"):
                L.append("  (not available on this version: %s)" % ", ".join(sorted(db["unavailable"])))
        else:
            L.append("  %s" % (db.get("skipped") or "Could not read the database: " + ", ".join(db.get("errors") or ["unknown error"])))

    head("CONFIGURATION (safe values only; every other variable is listed by name in retool-instance.json)")
    for w in inst["workloads"]:
        if w["retool_backend"] and w["env_values"]:
            L.append("  %s: %s" % (w["name"], ", ".join("%s=%s" % kv_ for kv_ in sorted(w["env_values"].items()))))

    if inst["warnings"]:
        head("NOTES FROM THE COLLECTOR")
        L += ["  " + w for w in inst["warnings"]]
    L.append("")
    return "\n".join(L)


def render_events(events, platform):
    if not events:
        return ("No events were returned. Kubernetes drops events after about an hour, so this does not mean nothing happened.\n"
                if platform == "kubernetes" else "No container events in the log window.\n")
    return "".join("%s  %-7s  %-16s  %s  %s%s\n" % (e["time"], e["type"], e["reason"], e["object"], e["message"],
                                                     " (x%d)" % e["count"] if e["count"] > 1 else "") for e in events)


# ---------------------------------------------------------------- main flow
def detect_platform(args):
    if args.platform:
        return args.platform
    k = bool(Kubernetes.tools()) and Kubernetes.context() and Kubernetes.find_namespaces()
    d = bool(Docker.tools()) and Docker.available() and Docker.find_projects()
    opts = []
    if k:
        opts.append(("Kubernetes (context: %s)" % Kubernetes.context(), "kubernetes"))
    if d:
        opts.append(("Docker / Docker Compose (local docker daemon)", "docker"))
    if not opts:
        sys.exit("No Retool deployment found automatically. Tell the script where to look:\n"
                 "  Kubernetes:  python3 collect_logs.py --platform kubernetes -n <namespace>\n"
                 "  Docker:      python3 collect_logs.py --platform docker --compose-project <project>\n"
                 "(Auto-detection needs permission to list deployments, or a running docker daemon.)")
    if len(opts) > 1 and not INTERACTIVE:
        sys.exit("Both Kubernetes and Docker look usable; pass --platform.")
    return ask_choice("Both Kubernetes and Docker look like they have Retool. Which should I collect from?", opts)


def build_platform(args):
    plat = detect_platform(args)
    if plat == "kubernetes":
        if not shutil.which("kubectl"):
            sys.exit("kubectl not found on PATH.")
        say("Using kubectl context: %s" % Kubernetes.context())
        ns = args.namespace
        if not ns:
            found = Kubernetes.find_namespaces()
            if not found:
                sys.exit("No Retool deployment found in the namespaces kubectl can see. Pass -n NAMESPACE.")
            ns = ask_choice("Which namespace is Retool in?", [(n, n) for n in found])
        return Kubernetes(ns, args.release, args.selector)
    if not shutil.which("docker"):
        sys.exit("docker not found on PATH.")
    proj = args.compose_project
    if proj is None:
        found = Docker.find_projects()
        if not found:
            sys.exit("No Retool containers found. Pass --compose-project NAME.")
        proj = ask_choice("Which Docker Compose project is Retool?",
                          [(p or "(containers not started by compose)", p) for p in found])
    d = Docker(proj or None)
    if not d._containers():
        projects = sorted({(c["Config"].get("Labels") or {}).get("com.docker.compose.project", "")
                           for c in Docker._inspect_all()} - {""})
        retool = Docker.find_projects()
        msg = ["No containers matched Compose project %r, so there is nothing to collect." % (proj or "")]
        if retool:
            msg.append("Compose projects with a Retool backend: %s" % ", ".join(repr(p) or "(none)" for p in retool))
        if projects:
            msg.append("All Compose projects on this host: %s" % ", ".join(projects))
        else:
            msg.append("No Compose projects were found on this host. Is Docker running the Retool containers (`docker ps`)?")
        msg.append("Re-run with --compose-project NAME, or leave it out to be asked.")
        sys.exit("\n".join(msg))
    return d


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version", version="collect_logs.py %s" % SCRIPT_VERSION)
    ap.add_argument("--platform", choices=["kubernetes", "docker"])
    ap.add_argument("-n", "--namespace", help="Kubernetes namespace")
    ap.add_argument("-r", "--release", help="Helm release name")
    ap.add_argument("-l", "--selector", help="Kubernetes label selector to limit which pods are collected (default: every pod in the namespace)")
    ap.add_argument("--compose-project", help="Docker Compose project name ('' = all non-compose Retool containers)")
    ap.add_argument("--postgres-target", help="Postgres pod/container to run read-only queries in")
    ap.add_argument("--image-pattern", metavar="REGEX", help="regex matching your Retool backend image name (default: tryretool/backend)")
    ap.add_argument("--since", type=parse_since, default="24h", metavar="DURATION", help="how far back to read logs, e.g. 6h or 2d (default: 24h)")
    ap.add_argument("--tail", type=int, default=20000, metavar="N", help="max log lines per container (default: 20000)")
    ap.add_argument("--include-hosts", action="store_true", help="include Ingress host names (left out by default)")
    ap.add_argument("--min-level", choices=sorted(MIN_LEVEL_CHOICES, key=MIN_LEVEL_CHOICES.get), default="debug",
                    help="leave out log lines below this level (default: debug, which keeps everything). Lines with no "
                         "recognisable level are always kept, and the summary still counts what was left out")
    ap.add_argument("--redact-pii", action="store_true", help="also replace email addresses and IPv4 addresses in logs")
    ap.add_argument("--skip-db", action="store_true", help="don't run any database queries")
    ap.add_argument("--customer-label", help="free-text label to help Retool match this bundle (e.g. company name)")
    ap.add_argument("--no-zip", action="store_true", help="only write the folder")
    ap.add_argument("-y", "--yes", action="store_true", help="don't ask for confirmation")
    ap.add_argument("-o", "--output", metavar="DIR", help="output folder (default: retool-diagnostics-<timestamp>)")
    a = ap.parse_args()
    if a.image_pattern:
        global RETOOL_IMAGE_RE
        RETOOL_IMAGE_RE = re.compile(a.image_pattern)
    global INCLUDE_HOSTS
    INCLUDE_HOSTS = a.include_hosts
    if a.tail < 1:
        sys.exit("--tail must be at least 1.")

    say("Retool Diagnostics collector (read-only)\n")
    platform = build_platform(a)

    say("\nPreflight:")
    failed = False
    for ok, msg in platform.preflight():
        say("  [%s] %s" % ("ok" if ok else "!!", msg))
        failed = failed or (not ok and "optional" not in msg)
    if failed:
        sys.exit("\nFix the items marked [!!] and re-run.")

    if platform.name == "kubernetes":
        where = "namespace %s on kubectl context %s" % (platform.ns, Kubernetes.context() or "?")
    else:
        where = "Compose project %s" % platform.project if platform.project else "Retool containers on this Docker host"
    say("\nReady to collect from %s:" % where)
    say("  - logs from every container: last %s, up to %d lines each%s"
        % (a.since, a.tail, "" if a.min_level == "debug" else ", %s and above" % a.min_level))
    say("  - events, versions, sizing, container health, live CPU and memory")
    if not a.skip_db:
        say("  - counts from Retool's database (apps, users, workflows), read-only")
    say("It does NOT collect your license key, app contents, or environment variable values outside a short safe list.")
    say("Passwords, tokens and keys in logs are replaced with <redacted> (best effort, so review before sending).")
    say("Nothing is sent anywhere: it only writes files here.")
    if not confirm("Proceed?", a.yes):
        sys.exit("Aborted.")

    started = now_utc()
    out_dir = a.output or "retool-diagnostics-" + started.strftime("%Y%m%d-%H%M%S")
    if os.path.isdir(out_dir) and os.listdir(out_dir):
        # The zip takes everything in this folder, so it must start empty or it could pick up unrelated files.
        sys.exit("Output folder %s already has files in it. Pick a new or empty folder with -o." % out_dir)
    os.makedirs(os.path.join(out_dir, "logs"), mode=0o700, exist_ok=True)
    os.chmod(out_dir, 0o700)            # logs can hold user data: readable by this user only

    say("\nCollecting from %s ..." % platform.name)
    data, targets = platform.collect(a.skip_db, a.postgres_target)
    if platform.name != "kubernetes":
        data["events"] = platform.collect_events(a.since)

    bw = pick_backend_workload(data["workloads"])
    if not bw:
        warnings.append("No Retool backend container was found, so the version is unknown. Check that %s points at Retool "
                        "(or use --image-pattern if you mirror the image)."
                        % ("-n %s" % platform.ns if platform.name == "kubernetes" else "--compose-project"))
    version = image_tag(bw["image"]) if bw else None
    version_source = "image_tag" if version else None
    if bw and not version:
        version = platform.read_backend_version(bw)
        version_source = "container_package_json" if version else None
        if not version:
            warnings.append("Retool version unknown: the backend image '%s' has no version tag and the version could not be read "
                            "from inside the container." % bw["image"])

    # Logs are fetched in parallel (kubectl / docker do the waiting), then scrubbed and written in a fixed order.
    jobs = [(t, previous) for t in targets
            for previous in ([False, True] if t["restarts"] and platform.name == "kubernetes" else [False])]
    done = [0]
    lock = threading.Lock()
    stop = threading.Event()

    def fetch(job):
        t, previous = job
        if stop.is_set():
            return None, "stopped", False
        text, err = platform.fetch_logs(t, a.since, a.tail, previous)
        fallback = False
        if not err and not previous and text is not None and not text.strip():
            # Nothing in the window (a quiet, long-running container). Its last lines, usually startup, still help.
            older, older_err = platform.fetch_logs(t, None, min(FALLBACK_TAIL, a.tail), False)
            if not older_err and older and older.strip():
                text, fallback = older, True
        with lock:
            done[0] += 1
            say("  logs %d/%d  %s%s" % (done[0], len(jobs), t["label"], " (previous run)" if previous else ""))
        return text, err, fallback

    pool = concurrent.futures.ThreadPoolExecutor(max_workers=LOG_WORKERS)
    try:
        fetched = list(pool.map(fetch, jobs))
    except KeyboardInterrupt:
        stop.set()                      # queued containers return at once; running kubectl/docker got the Ctrl-C too
        pool.shutdown(wait=False)
        raise
    pool.shutdown()

    logs = []
    for (t, previous), (text, err, fallback) in zip(jobs, fetched):
        fname = "%s%s.log" % (safe_name(t["id"]), ".previous" if previous else "")
        entry = {"name": "logs/" + fname, "file": None, "pod": t["pod"], "container": t["container"], "previous": previous,
                 "redactions": 0, "already_redacted": 0, "truncated": False, "empty": False, "dropped_below_level": 0, "error": None,
                 "outside_window": fallback,
                 "analysis": {"lines": 0, "error_lines": 0, "levels": {}, "first_ts": None, "last_ts": None, "patterns": {}, "top_errors": []}}
        if err:
            entry["error"] = ("no previous-run log: " if previous else "could not read logs: ") + err
        elif text is not None:
            text, entry["redactions"], entry["already_redacted"] = scrub_text(text, a.redact_pii)
            if hasattr(platform, "names"):
                text = platform.names.scrub(text)
            entry["analysis"], kept, entry["dropped_below_level"] = analyze_log(text, MIN_LEVEL_CHOICES[a.min_level])
            entry["truncated"] = entry["analysis"]["lines"] >= a.tail and not fallback
            if not kept:
                entry["empty"] = True                 # no zero-byte files: the index says there was nothing to write
            else:
                entry["file"] = entry["name"]
                with open(os.path.join(out_dir, "logs", fname), "w") as f:
                    f.write(kept)
        logs.append(entry)

    inst = {
        "schema_version": SCHEMA_VERSION, "script_version": SCRIPT_VERSION, "collected_at": iso(started),
        "label": a.customer_label, "platform": platform.name, "scope": platform.scope(),
        "current_version": version, "version_source": version_source,
        "options": {"since": a.since, "tail": a.tail, "redact_pii": a.redact_pii, "min_level": a.min_level,
                    "include_hosts": a.include_hosts},
        "logs": logs,
    }
    inst.update(data)
    inst["findings"] = build_findings(inst)
    inst["warnings"] = warnings

    with open(os.path.join(out_dir, "RetoolSpecs.log"), "w") as f:
        f.write(render_specs(inst))
    with open(os.path.join(out_dir, "events.log"), "w") as f:
        f.write(render_events(inst["events"], inst["platform"]))
    with open(os.path.join(out_dir, "retool-instance.json"), "w") as f:
        json.dump(inst, f, indent=2, sort_keys=True, default=str)

    zip_path = None
    if not a.no_zip:
        zip_path = out_dir.rstrip("/") + ".zip"
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as z:
            for root, _, files in os.walk(out_dir):
                for name in sorted(files):
                    full = os.path.join(root, name)
                    z.write(full, os.path.join(os.path.basename(out_dir.rstrip("/")), os.path.relpath(full, out_dir)))
        os.chmod(zip_path, 0o600)

    say("\nDone. Wrote %s/%s" % (out_dir, " and " + zip_path if zip_path else ""))
    say("  platform: %s | retool version: %s | containers: %d | log files: %d | redactions: %d"
        % (platform.name, version, len(data["containers"]), sum(1 for l in logs if l["file"]),
           sum(l["redactions"] for l in logs)))
    for fd in inst["findings"][:5]:
        say("  %s %s" % ({0: "[!!]", 1: "[! ]", 2: "[i ]"}[fd["severity"]], fd["text"]))
    for w in warnings:
        say("  warning: " + w)
    say("\nNext:")
    say("  1. Read %s" % os.path.abspath(os.path.join(out_dir, "RetoolSpecs.log")))
    say("  2. Look through %s for anything you do not want to share" % os.path.abspath(os.path.join(out_dir, "logs")))
    if zip_path:
        mb = os.path.getsize(zip_path) / (1024.0 * 1024)
        say("  3. Attach %s (%.1f MB) to your Retool support ticket" % (os.path.abspath(zip_path), mb))
        if mb > ZIP_WARN_MB:
            say("     That is large for an attachment. To shrink it, re-run with --min-level info, a shorter --since, or a smaller --tail.")
    else:
        say("  3. Zip %s and attach it to your Retool support ticket" % os.path.abspath(out_dir))
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        sys.exit("\nStopped. Nothing was sent anywhere. You can delete any partial retool-diagnostics-* folder.")
