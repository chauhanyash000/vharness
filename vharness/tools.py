"""
The tools an agent may call. Each takes (ctx, args) and returns a JSON-able dict.
Only Harness.call() invokes them, and only after policy.evaluate() allowed the call.

Ported from Brainwave.py, with the Druid / pandas / CrewAI plumbing replaced by stdlib + SQLite:
  journey_metrics  <- _build_journey_tool
  sql_query        <- _build_druid_query_tool / _execute_beta_query (tenant scoping in policy.scope_sql)
  run_analysis     <- _build_subprocess_code_tool / _HARNESS_TEMPLATE (now sandboxed, see sandbox_child.py)
  sanity_check     <- _sanity_check_result (stdlib re-implementation of checks 3-4)
"""
from __future__ import annotations

import csv
import hashlib
import json
import math
import os
import random
import re
import sqlite3
import subprocess
import sys
import time
import urllib.parse
from typing import Any, Dict, List

from policy import Policy

HERE = os.path.dirname(os.path.abspath(__file__))


# ── data store behind a credential ──────────────────────────────────────────────────────────

class DataStore:
    """
    SQLite stand-in for Druid. Opening it requires a token that only the harness holds.
    `root` (optional) is a folder of per-partition database files; a partition that names a `database` is opened from
    there and can only ever contain that partition's rows (physical isolation).
    """

    def __init__(self, path: str, token_sha256: str, root: str = None):
        self.path, self._token_sha256, self.root = path, token_sha256, root

    def connect(self, token: str, database: str = None) -> sqlite3.Connection:
        if hashlib.sha256(token.encode()).hexdigest() != self._token_sha256:
            raise PermissionError("bad data-store credential")
        path = self.path
        if database:
            if not self.root or os.path.basename(database) != database:
                raise PermissionError("invalid partition database %r" % database)
            path = os.path.join(self.root, database)
        if not path or not os.path.exists(path):
            raise FileNotFoundError("data file for this partition does not exist")
        return sqlite3.connect("file:%s?mode=ro" % urllib.parse.quote(path), uri=True)


def build_demo_db(path: str, token: str, seed: int = 7) -> DataStore:
    """Two tenants of synthetic clickstream data. Deterministic."""
    if os.path.exists(path):
        os.remove(path)
    rnd = random.Random(seed)
    con = sqlite3.connect(path)
    con.execute('CREATE TABLE events ("__time" TEXT, client_id TEXT, project_id TEXT, session_id TEXT, '
                'user_id TEXT, event_type TEXT, platform TEXT, country TEXT, value REAL)')
    funnel = ["page_view", "add_to_cart", "checkout", "purchase"]
    rows = []
    for client, project, n_sessions in (("client_a", "proj_1", 400), ("client_b", "proj_9", 300),
                                        ("client_a", "proj_2", 100)):
        for s in range(n_sessions):
            platform = rnd.choice(["ios", "android", "web", "web"])
            country = rnd.choice(["US", "IN", "DE", "BR"])
            day = rnd.randint(1, 28) if rnd.random() < 0.93 else 29 + rnd.randint(0, 2)  # some outside window
            t0 = 8 * 3600 + rnd.randint(0, 36000)
            depth = 1
            while depth < 4 and rnd.random() < (0.55 if platform == "web" else 0.45):
                depth += 1
            for i, ev in enumerate(funnel[:depth]):
                ts = "2024-01-%02dT%02d:%02d:%02dZ" % (day, (t0 + i * 90) // 3600 % 24,
                                                       (t0 + i * 90) // 60 % 60, (t0 + i * 90) % 60)
                rows.append((ts, client, project, "%s-%s-%d" % (client, project, s), "u%d" % rnd.randint(1, 250),
                             ev, platform, country, round(rnd.uniform(5, 120), 2) if ev == "purchase" else 0.0))
    con.executemany("INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?)", rows)
    con.commit()
    con.close()
    return DataStore(path, hashlib.sha256(token.encode()).hexdigest())



# ── real data: drop a CSV or SQLite file in data/ ───────────────────────────────────────────

def _infer(values):
    ok_int = ok_float = True
    for v in values:
        if v == "" or v is None:
            continue
        try:
            int(v)
        except ValueError:
            ok_int = False
            try:
                float(v)
            except ValueError:
                ok_float = False
                break
    return "INTEGER" if ok_int else "REAL" if ok_float else "TEXT"


def load_data(data_dir: str, state_dir: str, token: str, datasource: str = "events"):
    """
    Find user data and return (DataStore, description).
      data/prepared/manifest.json    output of prepare_data.py: partition databases (preferred, any size)
      data/<anything>.db | .sqlite   used directly, read-only (must contain a table named `datasource`)
      data/<anything>.csv            imported once into a private SQLite file under state_dir (small files only)
    Returns None if data_dir has no data files (caller falls back to demo data).
    """
    if not os.path.isdir(data_dir):
        return None
    digest = hashlib.sha256(token.encode()).hexdigest()
    prepared = os.path.join(data_dir, "prepared")
    if os.path.isfile(os.path.join(prepared, "manifest.json")):
        with open(os.path.join(prepared, "manifest.json")) as fh:
            man = json.load(fh)
        logical = os.path.join(prepared, man["logical_db"]) if man.get("logical_db") else None
        desc = "prepared: %s rows in %d partition databases%s" % (
            format(man["rows"], ","), len(man["partitions"]), " + logical db" if logical else "")
        return DataStore(logical, digest, root=prepared), desc
    files = sorted(f for f in os.listdir(data_dir) if f.lower().endswith((".db", ".sqlite", ".sqlite3", ".csv")))
    if not files:
        return None
    big = [f for f in files if f.lower().endswith(".csv") and os.path.getsize(os.path.join(data_dir, f)) > 300 * 1024 * 1024]
    if big:
        raise ValueError("%s is %.1f GB. Importing it whole would exhaust memory and has no tenant column to isolate on. "
                         "Run:  python prepare_data.py  (see data/README.md) to build partitioned databases."
                         % (big[0], os.path.getsize(os.path.join(data_dir, big[0])) / 1e9))
    pref = [f for f in files if os.path.splitext(f)[0].lower() == datasource] or files
    name = pref[0]
    path = os.path.join(data_dir, name)
    digest = hashlib.sha256(token.encode()).hexdigest()
    if name.lower().endswith(".csv"):
        dest = os.path.join(state_dir, "imported.db")
        if os.path.exists(dest):
            os.remove(dest)
        with open(path, newline="", encoding="utf-8-sig") as fh:
            rd = csv.reader(fh)
            header = [h.strip() for h in next(rd)]
            rows = [r for r in rd if r]
        if len(set(header)) != len(header) or not all(re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", h) for h in header):
            raise ValueError("CSV header must be unique identifiers (letters, digits, underscore): %s" % header)
        types = [_infer([r[i] for r in rows[:5000] if i < len(r)]) for i in range(len(header))]
        con = sqlite3.connect(dest)
        con.execute('CREATE TABLE "%s" (%s)' % (datasource, ", ".join('"%s" %s' % (h, t) for h, t in zip(header, types))))
        con.executemany('INSERT INTO "%s" VALUES (%s)' % (datasource, ",".join("?" * len(header))),
                        [[(r[i] if i < len(r) and r[i] != "" else None) for i in range(len(header))] for r in rows])
        con.commit()
        con.close()
        return DataStore(dest, digest), "%s -> table %s (%d rows, %d columns)" % (name, datasource, len(rows), len(header))
    con = sqlite3.connect("file:%s?mode=ro" % path, uri=True)
    tables = [r[0] for r in con.execute("SELECT name FROM sqlite_master WHERE type IN ('table','view')")]
    con.close()
    if datasource not in tables:
        raise ValueError("%s has tables %s but policy.json expects a table named %r (tools.sql_query.datasource)"
                         % (name, tables, datasource))
    return DataStore(path, digest), "%s (SQLite, tables: %s)" % (name, tables)


def check_policy_against_data(store: "DataStore", token: str, policy: Policy) -> list:
    """Startup check: for EVERY partition, its database must exist and hold the tenant/time columns the policy names."""
    out = []
    ds = policy.tools["sql_query"]["datasource"]
    names = sorted(policy.doc.get("partitions") or {None: 1}, key=str)
    purity_checked = set()  # several partitions (e.g. time windows) can share one file: scan it once
    for name in names:
        pol = Policy(policy.doc, name if policy.doc.get("partitions") else None)
        try:
            con = store.connect(token, pol.database)
        except (FileNotFoundError, PermissionError) as e:
            out.append("partition %s: %s" % (name, e))
            continue
        try:
            have = {r[1] for r in con.execute('PRAGMA table_info("%s")' % ds)}
        finally:
            con.close()
        need = list(pol.tenant) + ([pol.window.get("column", "__time")] if pol.window else [])
        out += ["policy.json%s needs column %r in table %r (has %s)" % (
            " partition %s" % name if name else "", c, ds, sorted(have)) for c in need if c not in have]
        if pol.tenant_in_file and not any(c not in have for c in pol.tenant):
            # The row filter is skipped for this partition, so the FILE must contain nothing but this tenant.
            for col, val in pol.tenant.items():
                if (pol.database, col, val) in purity_checked:
                    continue
                purity_checked.add((pol.database, col, val))
                con = store.connect(token, pol.database)
                try:
                    foreign = con.execute('SELECT COUNT(*) FROM (SELECT 1 FROM "%s" WHERE "%s" IS NOT ? LIMIT 1)' % (ds, col), (val,)).fetchone()[0]
                finally:
                    con.close()
                if foreign:
                    out.append("partition %s: database %s contains rows where %s is not %r. A physical partition must hold "
                               "only its own tenant. Fix the data, or set tenant_in_file=false on this partition."
                               % (name, pol.database, col, val))
    return out


class Ctx:
    def __init__(self, policy: Policy, store: DataStore, token: str, workdir: str):
        self.policy, self.store, self._token, self.workdir = policy, store, token, workdir
        os.makedirs(workdir, exist_ok=True)

    def connect(self, seconds: float = None) -> sqlite3.Connection:
        """Read-only connection to THIS session's partition, aborted after `seconds` so a scan cannot hang the harness."""
        con = self.store.connect(self._token, self.policy.database)
        limit = seconds if seconds is not None else self.policy.tools["sql_query"].get("max_query_seconds", 30)
        deadline = time.time() + limit
        con.set_progress_handler(lambda: 1 if time.time() > deadline else 0, 200000)
        if hasattr(con, "setlimit"):  # Python 3.11+: cap the size of any single string/blob and the expression depth
            con.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 4_000_000)
            con.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 60)
            con.setlimit(sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 1)
        return con


# ── tools ───────────────────────────────────────────────────────────────────────────────────

def _cols(ctx: Ctx):
    cfg = ctx.policy.tools.get("journey_metrics") or {}
    return (cfg.get("event_column", "event_type"), cfg.get("session_column", "session_id"),
            cfg.get("dimension_column", "platform"), cfg.get("view_event", "page_view"),
            cfg.get("conversion_event", "purchase"))


def journey_metrics(ctx: Ctx, args: Dict[str, Any]) -> Dict[str, Any]:
    ev, sess, dim, view_ev, conv_ev = _cols(ctx)
    ds = ctx.policy.tools["sql_query"]["datasource"]
    con = ctx.connect()
    try:
        have = {r[1] for r in con.execute('PRAGMA table_info("%s")' % ds)}
        missing = [c for c in (ev, sess) if c not in have]
        if missing:
            raise ValueError("journey_metrics needs columns %s; set tools.journey_metrics in policy.json "
                             "(event_column, session_column, dimension_column). Table has: %s" % (missing, sorted(have)))
        per_event = {r[0]: {"events": r[1], "sessions": r[2]} for r in con.execute(ctx.policy.scope(
            'SELECT "%s", COUNT(*), COUNT(DISTINCT "%s") FROM %s GROUP BY "%s"' % (ev, sess, ds, ev)))}
        by_dim = {}
        if dim and dim in have:
            by_dim = {str(r[0]): r[1] for r in con.execute(ctx.policy.scope(
                'SELECT "%s", COUNT(DISTINCT "%s") FROM %s GROUP BY "%s"' % (dim, sess, ds, dim)))}
    finally:
        con.close()
    views = per_event.get(view_ev, {}).get("sessions", 0)
    buys = per_event.get(conv_ev, {}).get("sessions", 0)
    out = {"unit": "distinct %s per event type (key 'sessions' below counts distinct %s values)" % (sess, sess),
           "per_event": per_event, "view_to_purchase_rate": round(buys / views, 4) if views else 0.0,
           "view_to_purchase_rate_means": "distinct %s with a purchase / distinct %s with a view" % (sess, sess)}
    if by_dim:
        out["distinct_%s_by_%s" % (sess, dim)] = by_dim
    return out


def describe_data(ctx: Ctx, args: Dict[str, Any]) -> Dict[str, Any]:
    """Schema and light profile of the TENANT-SCOPED data, so an agent can write correct queries."""
    cfg = ctx.policy.tools["sql_query"]
    ds, sample = cfg["datasource"], int(cfg.get("profile_sample_rows", 200000))
    sensitive = set(cfg.get("sensitive_columns", []))
    con = ctx.connect(120)
    try:
        types = {r[1]: r[2] or "TEXT" for r in con.execute('PRAGMA table_info("%s")' % ds)}
        scoped = ctx.policy.scope("SELECT * FROM %s" % ds)
        n = con.execute("SELECT COUNT(*) FROM (%s)" % scoped).fetchone()[0]
        base = "SELECT * FROM (%s) LIMIT %d" % (scoped, sample)  # profile a sample: fast on tens of millions of rows
        cols = {}
        for c in list(types)[:40]:
            if c in sensitive:
                d = con.execute('SELECT COUNT(DISTINCT "%s") FROM (%s)' % (c, base)).fetchone()[0]
                cols[c] = {"type": types[c], "sensitive": True, "note": "identifier: only COUNT(DISTINCT %s) is allowed" % c}
                continue
            top = con.execute('SELECT "%s", COUNT(*) FROM (%s) GROUP BY "%s" ORDER BY 2 DESC LIMIT 9' % (c, base, c)).fetchall()
            distinct = con.execute('SELECT COUNT(DISTINCT "%s") FROM (%s)' % (c, base)).fetchone()[0]
            nulls = con.execute('SELECT COUNT(*) FROM (%s) WHERE "%s" IS NULL' % (base, c)).fetchone()[0]
            info = {"type": types[c], "distinct_in_sample": distinct}
            if nulls:
                info["null_share_in_sample"] = round(nulls / max(1, min(n, sample)), 3)
            if distinct <= 50:
                info["top_values_in_sample"] = [str(v)[:40] for v, _ in top[:8]]
            else:
                mm = con.execute('SELECT MIN("%s"), MAX("%s") FROM (%s)' % (c, c, base)).fetchone()
                info["sample_min"], info["sample_max"] = str(mm[0])[:40], str(mm[1])[:40]
            cols[c] = info
        # Exact bounds for the time column (the sample above is the first rows in storage order, so its range is misleading).
        tcol = (ctx.policy.window or {}).get("column") or next((c for c in types if "time" in c.lower() or "date" in c.lower()), None)
        exact = None
        if tcol in types:
            lo, hi = con.execute('SELECT MIN("%s"), MAX("%s") FROM (%s)' % (tcol, tcol, scoped)).fetchone()
            exact = {"column": tcol, "min": str(lo), "max": str(hi)}
            cols[tcol] = {"type": types[tcol], "exact_min": str(lo), "exact_max": str(hi)}
    finally:
        con.close()
    return {"table": ds, "partition": ctx.policy.partition, "database": ctx.policy.database, "time_range_in_scope": exact,
            "window": ({"start": ctx.policy.window["start"], "end_exclusive": ctx.policy.window["end"]} if ctx.policy.window else None),
            "rows_in_scope": n, "profile_sample_rows": min(n, sample),
            "profile_note": "top_values_in_sample / sample_min / sample_max / null_share_in_sample come from the first %d rows in "
                            "storage order and are NOT representative of all rows. rows_in_scope and time_range_in_scope are exact. "
                            "Columns with null_share_in_sample > 0 hold missing values: add `WHERE col IS NOT NULL` when ranking or "
                            "grouping by them, and say so if you report how many were missing." % min(n, sample),
            "columns": cols,
            "tenant_columns_are_injected": sorted(ctx.policy.tenant),
            "note": "Do not filter on tenant columns or the time window; they are applied automatically."}


def sql_query(ctx: Ctx, args: Dict[str, Any]) -> Dict[str, Any]:
    cfg = ctx.policy.tools["sql_query"]
    final_sql = ctx.policy.scope(args["sql"])
    cache = ctx.__dict__.setdefault("_qcache", {})
    key = (final_sql, args.get("label"))
    if key in cache:  # same scoped SQL twice in one session: the data cannot have changed (read-only), skip the scan
        return {**cache[key], "cached": True}
    con = ctx.connect()
    try:
        try:
            cur = con.execute(final_sql)
            cols = [d[0] for d in cur.description]
            rows = cur.fetchmany(cfg["max_rows"] + 1)
        except sqlite3.OperationalError as e:
            if "interrupted" in str(e):
                raise TimeoutError("query exceeded %ss and was stopped; aggregate or narrow it" % cfg.get("max_query_seconds", 30))
            raise
    finally:
        con.close()
    truncated = len(rows) > cfg["max_rows"]
    rows = [list(r) for r in rows[:cfg["max_rows"]]]
    out: Dict[str, Any] = {"final_sql": final_sql, "partition": ctx.policy.partition, "database": ctx.policy.database,
                           "columns": cols, "rows": rows, "row_count": len(rows), "truncated": truncated}
    if args.get("label"):
        name = "beta_%s.csv" % args["label"]
        with open(os.path.join(ctx.workdir, name), "w", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(cols)
            w.writerows(rows)
        out["csv"] = _file_info(ctx.workdir, name)
    cache[key] = out
    return out


def _file_info(workdir: str, name: str) -> Dict[str, Any]:
    p = os.path.join(workdir, name)
    with open(p, "rb") as fh:
        data = fh.read()
    return {"name": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()}


def _snapshot(workdir: str) -> Dict[str, str]:
    return {f: _file_info(workdir, f)["sha256"] for f in os.listdir(workdir)
            if not f.startswith("_") and os.path.isfile(os.path.join(workdir, f))}


def run_sandboxed(workdir: str, script: str, results: str, timeout_s: int):
    """
    Run an agent-written script. If SANDBOX_URL is set (docker-compose), a separate sandbox container does it:
    no network, no data, no keys, read-only root, only the shared work volume. Otherwise a local child process
    does it. Both use sandbox_child.py, so the audit-hook layer applies in either case.
    Returns (timed_out, returncode, stderr, stdout).
    """
    url = os.environ.get("SANDBOX_URL")
    if url:
        import urllib.request
        body = json.dumps({"workdir": workdir, "script": script, "results": results, "timeout_s": timeout_s}).encode()
        req = urllib.request.Request(url.rstrip("/") + "/run", data=body, headers={"Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout_s + 15) as r:
                d = json.load(r)
            return bool(d.get("timed_out")), d.get("returncode"), d.get("stderr", ""), d.get("stdout", "")
        except Exception as e:
            return False, None, "sandbox service error: %s: %s" % (type(e).__name__, e), ""
    try:
        proc = subprocess.run(
            [sys.executable, "-I", "-B", os.path.join(HERE, "sandbox_child.py"),
             workdir, script, results, str(timeout_s)],
            capture_output=True, text=True, timeout=timeout_s + 5, cwd=workdir, env={})
        return False, proc.returncode, proc.stderr, proc.stdout
    except subprocess.TimeoutExpired:
        return True, None, "", ""


def run_analysis(ctx: Ctx, args: Dict[str, Any]) -> Dict[str, Any]:
    cfg = ctx.policy.tools["run_analysis"]
    os.makedirs(ctx.workdir, exist_ok=True)
    ts = int(time.time() * 1000) % 10_000_000
    script = os.path.join(ctx.workdir, "_script_%d.py" % ts)
    results = os.path.join(ctx.workdir, "_results_%d.json" % ts)
    with open(script, "w", encoding="utf-8") as fh:
        fh.write(args["code"])
    before = _snapshot(ctx.workdir)
    timed_out, rc, stderr, stdout = run_sandboxed(ctx.workdir, script, results, cfg["timeout_s"])
    rd: Dict[str, Any] = {}
    if os.path.exists(results):
        try:
            with open(results) as fh:
                rd = json.load(fh)
        except Exception:
            pass
    after = _snapshot(ctx.workdir)
    files = [_file_info(ctx.workdir, f) for f in sorted(after) if before.get(f) != after[f]]
    violations: List[Dict[str, str]] = rd.get("violations", [])
    if not violations:  # child may have been killed before writing results
        violations = [json.loads(l.split(" ", 1)[1]) for l in stderr.splitlines()
                      if l.startswith("__SANDBOX_VIOLATION__ ")]
    clean_err = "\n".join(l for l in stderr.splitlines() if not l.startswith("__SANDBOX_VIOLATION__"))
    outcome = "sandbox_violation" if violations else "timeout" if timed_out else \
        "ok" if rc == 0 else "error"
    return {"_outcome": outcome, "returncode": rc, "timed_out": timed_out,
            "stdout": stdout[-1000:], "stderr_tail": clean_err[-400:],
            "derived_data": rd.get("derived_data", {}), "summary": rd.get("summary", ""),
            "files": files, "violations": violations}


def _scan(obj: Any, path: str, issues: List[str]) -> None:
    if isinstance(obj, dict):
        for k, v in obj.items():
            _scan(v, path + "." + str(k) if path else str(k), issues)
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            _scan(v, "%s[%d]" % (path, i), issues)
    elif isinstance(obj, (int, float)) and not isinstance(obj, bool):
        low = path.lower()
        if isinstance(obj, float) and (math.isnan(obj) or math.isinf(obj)):
            issues.append("nan_or_inf: %s" % path)
        if any(k in low for k in ("rate", "conversion", "ratio", "probability", "share", "pct", "percent")) \
                and not 0 <= obj <= 100:
            issues.append("out_of_range_rate: %s=%s" % (path, obj))
        if "correlation" in low and not -1 <= obj <= 1:
            issues.append("out_of_range_correlation: %s=%s" % (path, obj))
        if ("p_value" in low or "pvalue" in low) and not 0 <= obj <= 1:
            issues.append("out_of_range_pvalue: %s=%s" % (path, obj))
        if re.search(r"(^|[._])(count|n|num|sessions|users|events)(_|$|\b)", low) and obj < 0:
            issues.append("negative_count: %s=%s" % (path, obj))


def sanity_check(ctx: Ctx, args: Dict[str, Any]) -> Dict[str, Any]:
    issues: List[str] = []
    _scan(args["derived_data"], "", issues)
    return {"status": "fail" if issues else "pass", "issues": issues}


TOOLS = {"describe_data": describe_data, "journey_metrics": journey_metrics, "sql_query": sql_query,
         "run_analysis": run_analysis, "sanity_check": sanity_check}
