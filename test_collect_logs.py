#!/usr/bin/env python3
"""Regression tests for collect_logs.py. Standard library only: python3 -m unittest test_collect_logs -v

The main check is a property test of the redaction: a log line that parsed as JSON before scrubbing must still
parse afterwards, none of its secret values may survive, and its log level must not change.
"""
import json
import random
import re
import string
import time
import unittest

import collect_logs as c

SECRET_KEYS = ["password", "token", "apiKey", "api_key", "secret", "clientSecret", "credentialSource", "access_token",
               "authorization", "privateKey", "sessionId", "licenseKey", "signature", "jwt", "credential", "refresh_token"]
LEVELS = ["debug", "info", "warn", "error"]
SECRET_CHARS = string.ascii_letters + string.digits + "-_.="


def make_lines(count=3000, seed=20261103, with_quotes=False):
    """JSON log lines with 1-3 secret-named keys each; 30% carry JSON nested inside a string. Returns [(line, secrets, level)].
    with_quotes adds a double quote inside some secret values, which JSON escapes as \\"."""
    rnd = random.Random(seed)
    chars = SECRET_CHARS + ('"' if with_quotes else "")
    out = []
    for _ in range(count):
        secrets, obj = [], {"level": rnd.choice(LEVELS), "ts": rnd.randint(1, 10 ** 9), "hasToken": True, "token_count": rnd.randint(0, 99),
                            "route": "/api/x", "message": "request done"}
        for key in rnd.sample(SECRET_KEYS, rnd.randint(1, 3)):
            value = "S" + "".join(rnd.choice(chars) for _ in range(rnd.randint(8, 24)))
            secrets.append(value)
            obj[key] = value
        if rnd.random() < 0.3:                               # JSON inside a string, so the secret sits behind escaped quotes
            inner = {"password": "N" + "".join(rnd.choice(chars) for _ in range(12)), "ok": True}
            secrets.append(inner["password"])
            obj["message"] = json.dumps(inner)
        out.append((json.dumps(obj), secrets, obj["level"]))
    return out


def check(mod, lines):
    """(unparseable_after, leaked_secrets, misclassified, benign_changed) over the lines, using module `mod`.
    A secret counts as leaked if any 6-character piece of it survives, so a value cut in half is still caught."""
    unparseable = leaked = misclassified = benign = 0
    for line, secrets, level in lines:
        before = json.loads(line)
        out, _, _ = mod.scrub_text(line)
        try:
            after = json.loads(out)
        except ValueError:
            unparseable += 1
            after = None
        for sec in secrets:
            shown = json.dumps(sec)[1:-1]                    # how the value is written inside a JSON string
            if any(shown[i:i + 6] in out for i in range(0, max(len(shown) - 5, 1), 3)):
                leaked += 1
        lv, _ = mod.classify(out)
        if lv != mod._LEVELS[level]:
            misclassified += 1
        if after is not None and (after["hasToken"], after["token_count"]) != (before["hasToken"], before["token_count"]):
            benign += 1
    return unparseable, leaked, misclassified, benign


class RedactionProperty(unittest.TestCase):
    def test_json_stays_json_and_secrets_are_gone(self):
        self.assertEqual(check(c, make_lines()), (0, 0, 0, 0))

    def test_same_with_quotes_inside_secret_values(self):
        self.assertEqual(check(c, make_lines(seed=7, with_quotes=True)), (0, 0, 0, 0))

    def test_nested_json_to_any_depth_with_quotes_and_backslashes_in_the_secret(self):
        """json.dumps escapes again at every level, so a secret with " and \\ in it is written differently at each depth."""
        rnd = random.Random(11)
        for depth in range(0, 4):
            for _ in range(200):
                secret = "S" + "".join(rnd.choice(string.ascii_letters + string.digits + '"\\-_./') for _ in range(rnd.randint(8, 20)))
                text = json.dumps({"password": secret, "ok": True, "level": "warn"})
                for _ in range(depth):
                    text = json.dumps({"message": text, "level": "info", "n": 1})
                out = c.scrub_text(text)[0].strip()
                json.loads(out)                                             # still valid JSON at the outer level
                # every level must also still parse, and the secret must be gone at every level
                inner = json.loads(out)
                for _ in range(depth):
                    inner = json.loads(inner["message"])
                self.assertEqual(inner["password"], "<redacted>", (depth, secret, out))
                self.assertTrue(inner["ok"] is True and inner["level"] == "warn", (depth, out))

    def test_scrubbing_twice_changes_nothing(self):
        for line, _, _ in make_lines(500, seed=3, with_quotes=True):
            once = c.scrub_text(line)[0]
            self.assertEqual(c.scrub_text(once)[0], once)

    def test_every_marker_has_one_shape(self):
        out, _, _ = c.scrub_text('password=hunter2hunter2 token=[REDACTED] jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.abcdefghijk '
                                 'AKIAIOSFODNN7EXAMPLE', pii=False)
        markers = re.findall(r"<[^>]*redacted[^>]*>", out)
        self.assertTrue(markers)
        self.assertTrue(all(re.fullmatch(r"<redacted(:[a-z-]+)?>", m) for m in markers), markers)
        self.assertNotIn("[REDACTED]", out)

    def test_long_lines_are_fast(self):
        line = '{"level":"info","message":"%s","password":"%s"}' % ("x\\\"" * 20000, "a" * 50000)
        started = time.time()
        c.scrub_text(line)
        self.assertLess(time.time() - started, 2.0)


class KeyValueRedaction(unittest.TestCase):
    def scrub(self, text):
        return c.scrub_text(text)[0].strip()

    def test_quotes_are_kept(self):
        self.assertEqual(self.scrub('{"credentialSource":"abcd1234efgh"}'), '{"credentialSource":"<redacted>"}')
        self.assertEqual(self.scrub("{'password': 'abcd1234efgh'}"), "{'password': '<redacted>'}")
        self.assertEqual(self.scrub('{"m":"{\\"password\\":\\"abcd1234efgh\\"}"}'), '{"m":"{\\"password\\":\\"<redacted>\\"}"}')

    def test_value_with_an_escaped_quote_is_redacted_whole(self):
        out = self.scrub('{"password":"ab\\"cdefgh1234","n":1}')
        self.assertEqual(out, '{"password":"<redacted>","n":1}')
        self.assertEqual(json.loads(out)["n"], 1)

    def test_value_with_an_escaped_backslash(self):
        out = self.scrub('{"password":"ab\\\\cdefgh1234","n":1}')
        self.assertEqual(out, '{"password":"<redacted>","n":1}')

    def test_escaped_quote_inside_nested_json(self):
        line = json.dumps({"message": json.dumps({"password": 'ab"cdefgh1234'}), "level": "warn"})
        out = self.scrub(line)
        self.assertNotIn("cdefgh1234", out)
        json.loads(out)

    def test_bare_values_and_query_strings(self):
        self.assertEqual(self.scrub("password=abcd1234efgh&x=1"), "password=<redacted>&x=1")
        self.assertEqual(self.scrub("postgres://user:pw1234567@host/db"), "postgres://<redacted>@host/db")

    def test_benign_values_are_left_alone(self):
        for text in ('{"hasToken":true}', '{"token_count":5}', 'token_count=5', '{"token":""}', 'tokencleaner.go:103] started'):
            self.assertEqual(self.scrub(text), text)

    def test_long_quoted_numbers_are_treated_as_secrets(self):
        self.assertEqual(self.scrub('{"password":"12345678901"}'), '{"password":"<redacted>"}')


class CookieRedaction(unittest.TestCase):
    def scrub(self, text):
        return c.scrub_text(text)[0].strip()

    def test_json_value_only(self):
        out = self.scrub('{"level":"error","cookie":"sid=abc123def456; a=b","n":1}')
        self.assertEqual(out, '{"level":"error","cookie":"<redacted>","n":1}')
        json.loads(out)

    def test_json_value_with_escaped_quotes(self):
        out = self.scrub('{"level":"error","cookie":"a=\\"b c\\"; d=e","n":1}')
        self.assertEqual(out, '{"level":"error","cookie":"<redacted>","n":1}')
        self.assertEqual(json.loads(out)["n"], 1)

    def test_set_cookie_in_json(self):
        out = self.scrub('{"set-cookie":"s=zzz; Path=/; HttpOnly","level":"info"}')
        self.assertEqual(out, '{"set-cookie":"<redacted>","level":"info"}')

    def test_plain_headers(self):
        self.assertEqual(self.scrub("Cookie: sid=abc123; other=1"), "Cookie: <redacted>")
        self.assertEqual(self.scrub("Set-Cookie: s=zzz; Path=/"), "Set-Cookie: <redacted>")
        self.assertEqual(self.scrub("cookie=abc123 x=1"), "cookie=<redacted> x=1")

    def test_header_inside_a_json_string_never_reaches_the_quote(self):
        for msg in ("Cookie: sid=abc123def", "GET /x\\nCookie: sid=abc123def\\nHost: h"):
            line = '{"msg":"%s","level":"info"}' % msg
            out = self.scrub(line)
            json.loads(out)
            self.assertNotIn("abc123def", out)
            self.assertIn('"level":"info"', out)

    def test_a_key_that_merely_contains_cookie_is_not_a_header(self):
        self.assertEqual(self.scrub("mycookie: value"), "mycookie: value")


class Classify(unittest.TestCase):
    def test_json_levels(self):
        self.assertEqual(c.classify('{"level":"debug","message":"x"}')[0], 1)
        self.assertEqual(c.classify('{"level":50,"msg":"x"}')[0], 4)

    def test_unparseable_json_line_still_has_a_level(self):
        self.assertEqual(c.classify('{"level":"error","message":"cut off mid-str')[0], 4)
        self.assertEqual(c.classify('{"level":30,"msg":"cut')[0], 2)
        self.assertEqual(c.classify('{"level":"error","message":"boom", "x": ')[1], "boom")
        self.assertEqual(c.classify('{"no":"level here')[0], None)

    def test_unparseable_line_is_dropped_by_min_level(self):
        text = '{"level":"debug","message":"cut off\n{"level":"error","message":"cut off\n'
        analysis, kept, dropped = c.analyze_log(text, min_level=c.MIN_LEVEL_CHOICES["info"])
        self.assertEqual((dropped, analysis["levels"].get("unknown", 0), analysis["error_lines"]), (1, 0, 1))


class LogAnalysis(unittest.TestCase):
    def test_debug_lines_are_never_errors(self):
        lines = [json.dumps({"level": "debug", "message": "Executing (default): SELECT 'error in migration failed'"}),
                 json.dumps({"level": "debug", "message": "poll failed", "error": "Cancelled"}),
                 json.dumps({"level": "error", "message": "Migration 1 failed: boom"})]
        analysis, _, _ = c.analyze_log("\n".join(lines))
        self.assertEqual(analysis["error_lines"], 1)
        self.assertEqual(analysis["patterns"], {"Database migration problem": 1})

    def test_sql_column_names_are_not_migration_problems(self):
        line = json.dumps({"level": "error", "message": 'SELECT "MigrationLastFailedAt", "MigrationRetryRequestedAt" FROM t'})
        self.assertEqual(c.analyze_log(line)[0]["patterns"], {})

    def test_first_seen_references_use_the_written_file(self):
        lines = ['2026-11-03T10:00:00Z ' + json.dumps({"level": "debug", "message": "d"}),
                 '2026-11-03T10:00:01Z ' + json.dumps({"level": "info", "message": "i"}),
                 '2026-11-03T10:00:02Z ' + json.dumps({"level": "error", "message": "boom 7"}),
                 '2026-11-03T10:00:03Z ' + json.dumps({"level": "error", "message": "boom 9"})]
        analysis, kept, _ = c.analyze_log("\n".join(lines), min_level=c.MIN_LEVEL_CHOICES["info"])
        msg, count, line_no, ts = analysis["top_errors"][0]
        self.assertEqual((count, line_no, ts), (2, 2, "2026-11-03T10:00:02Z"))
        self.assertEqual(kept.splitlines()[line_no - 1], lines[2])

    def test_pattern_first_seen(self):
        text = '2026-11-03T10:00:00Z {"level":"info","message":"ok"}\n2026-11-03T10:00:01Z {"level":"warn","message":"connect ECONNREFUSED"}\n'
        self.assertEqual(c.analyze_log(text)[0]["pattern_first"], {"Connection refused (ECONNREFUSED)": [2, "2026-11-03T10:00:01Z"]})


def container(i, finished, restarts=5, code=255, **extra):
    d = {"pod": "pod-%d" % i, "container": "main", "init": False, "image": "x", "phase": "Running", "node": "node-1", "state": "running",
         "state_reason": None, "exit_code": None, "ready": True, "restarts": restarts, "oom_killed": False,
         "last_termination": {"reason": "Unknown", "exit_code": code, "finished_at": finished},
         "cpu_request_m": None, "cpu_limit_m": None, "mem_request_mi": None, "mem_limit_mi": None, "cpu_used_m": None,
         "mem_used_mi": None, "started_at": "2026-11-03T16:55:22Z"}
    d.update(extra)
    return d


def instance(containers, events=(), nodes=None, logs=()):
    node = {"node": "node-1", "kubelet": "v1", "os": "x", "arch": "arm64", "cpu": "4", "memory": "8Gi", "allocatable_cpu": "4",
            "allocatable_memory": "8Gi", "problems": [], "boot_id": "b", "conditions": [], "ready": "True",
            "ready_since": "2026-10-01T00:00:00Z", "kubelet_started_at": None}
    return {"containers": containers, "workloads": [], "events": list(events), "logs": list(logs), "platform": "kubernetes",
            "collected_at": "2026-11-03T18:05:44Z", "options": {"since": "24h", "tail": 20000, "min_level": "debug"},
            "cluster": {"nodes": nodes if nodes is not None else [node], "node_usage": []}}


class Findings(unittest.TestCase):
    def test_restarts_that_share_a_moment_are_one_finding_named_by_the_kubelet_start(self):
        conts = [container(i, "2026-11-03T16:55:%02dZ" % (10 + i % 8)) for i in range(21)] + [container(99, "2026-11-03T12:00:00Z", 1, 1)]
        inst = instance(conts)
        inst["cluster"]["nodes"][0]["kubelet_started_at"] = "2026-11-03T16:55:17Z"
        found = c.build_findings(inst)
        self.assertEqual([f["kind"] for f in found].count("restart_group"), 1)
        self.assertEqual([f["kind"] for f in found].count("restart"), 1)
        group = next(f for f in found if f["kind"] == "restart_group")
        self.assertEqual(group["severity"], 0)
        self.assertIn("kubelet process started", group["text"])

    def test_no_evidence_says_so(self):
        conts = [container(i, "2026-11-03T16:55:%02dZ" % (10 + i % 8)) for i in range(5)]
        group = next(f for f in c.build_findings(instance(conts)) if f["kind"] == "restart_group")
        self.assertIn("not visible in this bundle", group["text"])

    def test_memory_pressure_thresholds(self):
        def sev(used, limit=1000.0):
            conts = [container(1, "2026-11-03T16:55:10Z", restarts=0, mem_used_mi=used, mem_limit_mi=limit, last_termination=None)]
            return [f["severity"] for f in c.build_findings(instance(conts)) if f["kind"] == "usage"]
        self.assertEqual(sev(790), [])
        self.assertEqual(sev(800), [1])
        self.assertEqual(sev(960), [0])

    def test_node_memory_pressure_at_75_percent(self):
        def sev(mem, cpu="10%"):
            inst = instance([])
            inst["cluster"]["node_usage"] = [{"node": "node-1", "cpu_pct": cpu, "mem_pct": mem}]
            return [f["severity"] for f in c.build_findings(inst) if f["kind"] == "node_usage"]
        self.assertEqual(sev("74%"), [])
        self.assertEqual(sev("75%"), [1])
        self.assertEqual(sev("89%"), [1])
        self.assertEqual(sev("90%"), [0])
        self.assertEqual(sev("10%", cpu="89%"), [])        # CPU still warns at 90%
        self.assertEqual(sev("10%", cpu="90%"), [1])

    def test_node_signal_is_act_first_only_when_containers_stopped_near_it(self):
        def sev(kubelet, finished):
            inst = instance([container(1, finished, 1, 255), container(2, "2026-11-03T10:00:00Z", 0, 0)])
            inst["containers"][1]["restarts"] = 0
            inst["cluster"]["nodes"][0]["kubelet_started_at"] = kubelet
            return [f["severity"] for f in c.build_findings(inst) if f["kind"] == "node_signal"]
        self.assertEqual(sev("2026-11-03T16:55:17Z", "2026-11-03T16:55:10Z"), [0])
        self.assertEqual(sev("2026-11-03T16:55:17Z", "2026-11-03T12:00:00Z"), [1])

    def test_ready_true_with_no_nearby_restart_is_context(self):
        inst = instance([container(1, "2026-11-03T12:00:00Z", 1, 1)])
        inst["cluster"]["nodes"][0]["conditions"] = [{"type": "Ready", "status": "True", "since": "2026-11-03T14:00:00Z"}]
        sigs = [f for f in c.build_findings(inst) if f["kind"] == "node_signal"]
        self.assertEqual([f["severity"] for f in sigs], [2])
        self.assertIn("first joined", sigs[0]["text"])

    def test_two_of_three_containers_stopping_together_is_a_group(self):
        conts = [container(1, "2026-11-03T16:55:10Z"), container(2, "2026-11-03T16:55:12Z"), container(3, "2026-11-03T12:00:00Z", 0, 0)]
        conts[2]["restarts"] = 0
        self.assertEqual([f["kind"] for f in c.build_findings(instance(conts))].count("restart_group"), 1)

    def test_warning_events_on_replaced_pods_are_context(self):
        ev = {"type": "Warning", "reason": "Unhealthy", "object": "pod/old-pod", "count": 5, "time": "2026-11-03T17:00:00Z",
              "message": "Readiness probe failed"}
        skip = dict(ev, reason="FailedScheduling", message="skip schedule deleting pod: default/old-pod")
        found = [f for f in c.build_findings(instance([container(1, "2026-11-03T12:00:00Z", 0, 0)], events=[ev, skip])) if f["kind"] == "warning_events"]
        self.assertEqual([f["severity"] for f in found], [2])
        self.assertNotIn("FailedScheduling", found[0]["text"])
        sick = [container(1, "2026-11-03T12:00:00Z", 0, 0, ready=False)]
        sick[0]["pod"] = "old-pod"
        found = [f for f in c.build_findings(instance(sick, events=[ev])) if f["kind"] == "warning_events"]
        self.assertEqual([f["severity"] for f in found], [1])

    def test_normal_database_shutdown_lines_are_not_errors(self):
        text = ("2026-11-05T03:40:30.397Z 2026-11-05 03:40:30.143 UTC [482] FATAL:  terminating connection due to administrator command\n"
                "2026-11-05T03:40:30.954Z 2026-11-05 03:40:30.946 UTC [674] FATAL:  the database system is shutting down\n"
                "2026-11-05T03:40:31.000Z 2026-11-05 03:40:31.000 UTC [1] FATAL:  password authentication failed for user \"x\"\n")
        a = c.analyze_log(text)[0]
        self.assertEqual(a["error_lines"], 1)

    def test_cpu_has_units(self):
        self.assertEqual((c.fmt_cpu(82), c.fmt_cpu(2000), c.fmt_cpu(4100)), ("82m", "2 cores", "4.1 cores"))

    def test_findings_link_to_log_lines(self):
        text = '2026-11-03T10:00:00Z {"level":"info","message":"ok"}\n2026-11-03T10:00:01Z {"level":"error","message":"connect ECONNREFUSED"}\n'
        analysis = c.analyze_log(text)[0]
        log = {"name": "logs/a.log", "file": "logs/a.log", "analysis": analysis, "error": None, "truncated": False}
        found = c.build_findings(instance([], logs=[log]))
        refs = {f["kind"]: f["refs"] for f in found if f["kind"] in ("log_pattern", "log_errors")}
        self.assertEqual(refs["log_pattern"], [{"file": "logs/a.log", "line": 2, "ts": "2026-11-03T10:00:01Z"}])
        self.assertEqual(refs["log_errors"], [{"file": "logs/a.log", "line": 2, "ts": "2026-11-03T10:00:01Z"}])


    def test_logs_from_before_the_window_are_not_findings(self):
        text = '2026-10-01T10:00:00Z {"level":"error","message":"connect ECONNREFUSED"}\n'
        log = {"name": "logs/a.log", "file": "logs/a.log", "analysis": c.analyze_log(text)[0], "error": None,
               "truncated": False, "outside_window": True}
        kinds = {f["kind"] for f in c.build_findings(instance([], logs=[log]))}
        self.assertFalse(kinds & {"log_pattern", "log_errors"})


class HelmValuesRedaction(unittest.TestCase):
    """Helm values go into retool-instance.json, so env var values must follow the same allowlist as everywhere else."""

    def test_env_name_value_list(self):
        vals = {"environmentVariables": [{"name": "SOME_API_TOKEN", "value": "LEAK1"},
                                         {"name": "DB_CONN", "value": "postgres://u:LEAK2@h/db"},
                                         {"name": "LOG_LEVEL", "value": "info"},
                                         {"name": "FROM_SECRET", "valueFrom": {"secretKeyRef": {"name": "s", "key": "k"}}}],
                "extraEnv": [{"name": "SENTRY_DSN", "value": "https://LEAK3@sentry.io/1"}]}
        out = json.dumps(c.redact(vals))
        for leak in ("LEAK1", "LEAK2", "LEAK3"):
            self.assertNotIn(leak, out)
        self.assertIn('"info"', out)                       # allowlisted values are kept

    def test_env_map_and_loose_keys(self):
        vals = {"env": {"CUSTOM_THING": "LEAK1", "NODE_ENV": "production"}, "dbPass": "LEAK2", "auth": "u:LEAK3",
                "connectionString": "Password=LEAK4", "notes": "AKIAABCDEFGHIJKLMNOP", "replicaCount": 2}
        out = c.redact(vals)
        self.assertNotIn("LEAK", json.dumps(out))
        self.assertNotIn("AKIA", json.dumps(out))
        self.assertEqual((out["env"]["NODE_ENV"], out["replicaCount"]), ("production", 2))


class StandaloneSecrets(unittest.TestCase):
    def test_prefixed_tokens(self):
        for tok in ("ghp_" + "a" * 36, "github_pat_" + "b" * 30, "xoxb-1234567890-abcdefghij", "sk-ant-api03-" + "c" * 20,
                    "glpat-" + "d" * 20, "sk_live_" + "e" * 24):
            self.assertNotIn(tok, c.scrub_line("used %s here" % tok)[0])

    def test_multiline_private_key(self):
        text = ("2026-11-03T10:00:00Z loading key\n2026-11-03T10:00:00Z -----BEGIN RSA PRIVATE KEY-----\n"
                "2026-11-03T10:00:00Z MIIEowIBAAKCAQEAsecretbody\n2026-11-03T10:00:00Z c2VjcmV0Ym9keTI=\n"
                "2026-11-03T10:00:00Z -----END RSA PRIVATE KEY-----\n2026-11-03T10:00:01Z next line\n")
        out = c.scrub_text(text)[0]
        self.assertNotIn("secretbody", out)
        self.assertNotIn("c2VjcmV0", out)
        self.assertIn("next line", out)

    def test_cut_off_private_key_does_not_swallow_log(self):
        text = "-----BEGIN PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n{\"level\":\"error\",\"message\":\"keep me\"}\n"
        out = c.scrub_text(text)[0]
        self.assertNotIn("MIIEow", out)
        self.assertIn("keep me", out)


if __name__ == "__main__":
    unittest.main()
