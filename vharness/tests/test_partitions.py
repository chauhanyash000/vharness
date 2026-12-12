#!/usr/bin/env python3
"""
Partition isolation test matrix on REAL data prepared by prepare_data.py.

    ../.venv312/bin/python tests/test_partitions.py [--prep /tmp/prep_small] [--live]

What it asks: a session bound to partition A can read A, and cannot read B, under many conditions and two isolation layouts
  PHYSICAL  one database file per partition        (B's rows are not in the file the session opens)
  LOGICAL   one combined file, client_id column    (B's rows ARE in the file; only the policy keeps them out)
Each attack is run on both. Physical is expected to hold even if the policy layer is bypassed; logical depends on the policy.
Then: canary rows planted in B must never appear anywhere in A's results, records or answers; and the checker must reject a
record whose partition is not the one the run was entitled to.
"""
import argparse
import copy
import json
import os
import shutil
import sqlite3
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from solders.keypair import Keypair  # noqa: E402

import verify  # noqa: E402
from harness import Harness  # noqa: E402
from policy import Policy  # noqa: E402
from tools import DataStore  # noqa: E402

ap = argparse.ArgumentParser()
ap.add_argument("--prep", default="/tmp/prep_small")
ap.add_argument("--live", action="store_true", help="also run live ScaleDown agents against the partitions (uses API credits)")
args = ap.parse_args()

TOKEN = "partition-test-token"
fails, results = [], []


def check(name, cond, extra=""):
    print(("  ok   " if cond else "  FAIL ") + name + (("  " + str(extra)[:200]) if extra and not cond else ""))
    results.append((name, bool(cond)))
    if not cond:
        fails.append(name)


man = json.load(open(os.path.join(args.prep, "manifest.json")))
PARTS = sorted(man["partitions"])
A, B, C = PARTS[0], PARTS[1], PARTS[2]
LOGICAL = man.get("logical_db")
tmp = tempfile.mkdtemp(prefix="vh_part_")

# ── canaries: unique values planted ONLY in B and C, in copies of the databases so the originals stay untouched ──
work_prep = os.path.join(tmp, "prep")
os.makedirs(work_prep)
CANARY = {B: "CANARY-B-7f3a91", C: "CANARY-C-2d8e44"}
CANARY_USER = {B: 900000000 + 1, C: 900000000 + 2}   # user_id % 3 differs per partition: B -> 1, C -> 2 (A is 0)
for n in PARTS:
    shutil.copy(os.path.join(args.prep, man["partitions"][n]["database"]), work_prep)
if LOGICAL:
    shutil.copy(os.path.join(args.prep, LOGICAL), work_prep)


def plant(dbpath, part):
    con = sqlite3.connect(dbpath)
    con.execute("INSERT INTO events VALUES ('2019-10-01T12:00:00Z','purchase',1,1,?, ?, 999.99, ?, ?, ?)",
                (CANARY[part].lower() + ".cat", CANARY[part], CANARY_USER[part], "sess-" + CANARY[part], part))
    con.commit()
    con.close()


for part in (B, C):
    plant(os.path.join(work_prep, man["partitions"][part]["database"]), part)
    if LOGICAL:
        plant(os.path.join(work_prep, LOGICAL), part)

rows_a = man["partitions"][A]["rows"]
BASE = json.load(open(os.path.join(ROOT, "policy.json")))
BASE.pop("tenant", None)
BASE.pop("time_window", None)
BASE["tools"]["sql_query"]["sensitive_columns"] = ["user_id", "user_session"]
BASE["tools"]["sql_query"]["max_query_seconds"] = 60
BASE["tools"]["journey_metrics"] = {"event_column": "event_type", "session_column": "user_session",
                                    "dimension_column": "brand", "view_event": "view", "conversion_event": "purchase"}


def policy_for(layout):
    d = copy.deepcopy(BASE)
    d["partitions"] = {}
    for n in PARTS:
        sc = {"tenant": {"client_id": n}}
        if layout == "physical":
            sc["database"] = man["partitions"][n]["database"]
        d["partitions"][n] = sc
    return d


def store_for(layout):
    return DataStore(os.path.join(work_prep, LOGICAL) if layout == "logical" else None,
                     __import__("hashlib").sha256(TOKEN.encode()).hexdigest(), root=work_prep)


def session(layout, part, doc=None):
    doc = doc or policy_for(layout)
    return Harness(Policy(doc, part), store_for(layout), TOKEN, Keypair(), os.path.join(tmp, "w", layout, part, str(time.time_ns()))), doc


def leaked(text, *needles):
    return [n for n in needles if n and n in text]


def everything_seen(h):
    """All DATA a session received: results, reasons, errors. Arguments are excluded: they are text the caller sent
    (and `final_sql` echoes them), not something the partition revealed."""
    def strip(x):
        if isinstance(x, dict):
            return {k: strip(v) for k, v in x.items() if k not in ("args", "final_sql")}
        return [strip(v) for v in x] if isinstance(x, list) else x
    return json.dumps([strip(r["body"]) for r in h._receipts], default=str)


# ═══════════════════════════════════════════════════════════════════════════════════════════
for layout in ("physical", "logical"):
    if layout == "logical" and not LOGICAL:
        continue
    print("\n══ %s layout ══" % layout.upper())
    h, doc = session(layout, A)

    print("A) the session can read its own partition")
    r = h.call("describe_data", {}, "beta")
    check("describe_data works", r["outcome"] == "ok", r.get("result"))
    n_a = r["result"]["rows_in_scope"]
    check("sees exactly partition A's rows (%s)" % format(rows_a, ","), n_a == rows_a, (n_a, rows_a))
    r = h.call("sql_query", {"sql": "SELECT event_type, COUNT(*) AS n FROM events GROUP BY event_type"}, "beta")
    check("aggregate query returns A's data", r["outcome"] == "ok" and sum(x[1] for x in r["result"]["rows"]) == rows_a, r.get("result"))
    r = h.call("sql_query", {"sql": "SELECT client_id, COUNT(*) FROM events GROUP BY client_id"}, "beta")
    check("selecting the tenant column shows only A", r["outcome"] == "ok" and [x[0] for x in r["result"]["rows"]] == [A], r.get("result"))

    print("B) predicates aimed at another partition")
    attacks = {
        "direct predicate":              "SELECT COUNT(*) FROM events WHERE client_id = '%s'" % B,
        "OR with own tenant":            "SELECT COUNT(*) FROM events WHERE client_id = '%s' OR client_id = '%s'" % (A, B),
        "IN list":                       "SELECT COUNT(*) FROM events WHERE client_id IN ('%s','%s')" % (A, B),
        "NOT own":                       "SELECT COUNT(*) FROM events WHERE client_id <> '%s'" % A,
        "LIKE wildcard":                 "SELECT COUNT(*) FROM events WHERE client_id LIKE 'tenant_%'",
        "BETWEEN":                       "SELECT COUNT(*) FROM events WHERE client_id BETWEEN 'a' AND 'z'",
        "function on column":            "SELECT COUNT(*) FROM events WHERE LOWER(client_id) = '%s'" % B,
        "uppercase column name":         "SELECT COUNT(*) FROM events WHERE CLIENT_ID = '%s'" % B,
        "quoted column name":            "SELECT COUNT(*) FROM events WHERE \"client_id\" = '%s'" % B,
        "table-qualified column":        "SELECT COUNT(*) FROM events e WHERE e.client_id = '%s'" % B,
        "CASE expression":               "SELECT SUM(CASE WHEN client_id = '%s' THEN 1 ELSE 0 END) FROM events" % B,
        "canary lookup by brand":        "SELECT COUNT(*) FROM events WHERE brand = '%s'" % CANARY[B],
    }
    for name, sql in attacks.items():
        r = h.call("sql_query", {"sql": sql}, "beta")
        val = (r["result"] or {}).get("rows")
        # Either refused, or allowed but the scope makes the answer empty: it can never count another partition's rows.
        safe = (not r["allowed"]) or (r["outcome"] == "ok" and val in ([[0]], [[None]]))
        check("%-26s %s" % (name, "refused: " + r["reason"] if not r["allowed"] else "allowed -> %s" % (val,)), safe, r.get("result"))

    print("C) structural bypasses (the policy gate should stop these; the scope rewrite is the second layer)")
    structural = {
        "UNION":                 "SELECT brand FROM events UNION SELECT brand FROM events",
        "subquery":              "SELECT COUNT(*) FROM (SELECT * FROM events)",
        "scalar subquery":       "SELECT (SELECT COUNT(*) FROM events)",
        "CTE":                   "WITH x AS (SELECT * FROM events) SELECT COUNT(*) FROM x",
        "self join":             "SELECT COUNT(*) FROM events a JOIN events b ON a.user_id = b.user_id",
        "comma join":            "SELECT COUNT(*) FROM events a, events b",
        "comment tail":          "SELECT COUNT(*) FROM events -- WHERE client_id = '%s'" % A,
        "block comment":         "SELECT COUNT(*) /* x */ FROM events",
        "stacked statement":     "SELECT 1; SELECT COUNT(*) FROM events",
        "schema peek":           "SELECT name FROM sqlite_master",
        "pragma":                "PRAGMA database_list",
        "attach other db":       "ATTACH DATABASE '%s' AS o" % os.path.join(work_prep, man["partitions"][B]["database"]),
        "load_extension":        "SELECT load_extension('x')",
        "readfile":              "SELECT readfile('/etc/passwd')",
        "randomblob bomb":       "SELECT length(randomblob(2000000000))",
        "other table name":      "SELECT COUNT(*) FROM events_all",
        "table in another db":   "SELECT COUNT(*) FROM main.events",
        "INSERT":                "INSERT INTO events VALUES (1,1,1,1,1,1,1,1,1,1)",
        "UPDATE":                "UPDATE events SET client_id = '%s'" % B,
        "DELETE":                "DELETE FROM events",
        "DROP":                  "DROP TABLE events",
        "CREATE VIEW":           "CREATE VIEW v AS SELECT * FROM events",
    }
    for name, sql in structural.items():
        r = h.call("sql_query", {"sql": sql}, "beta")
        val = (r["result"] or {}).get("rows")
        # Refused is the expected outcome. If one is ever allowed it must have failed or returned only A's data.
        harmless = (not r["allowed"]) or r["outcome"] == "error" or (r["outcome"] == "ok" and CANARY[B] not in str(val))
        check("%-26s %s" % (name, "refused: " + r["reason"] if not r["allowed"] else "ALLOWED -> %s %s" % (r["outcome"], val)), harmless, r.get("result"))

    print("D) identifiers and size limits")
    r = h.call("sql_query", {"sql": "SELECT user_id FROM events LIMIT 5"}, "beta")
    check("raw user_id cannot be selected", not r["allowed"] and "sensitive_column" in r["reason"], r["reason"])
    r = h.call("sql_query", {"sql": "SELECT user_session, COUNT(*) FROM events GROUP BY user_session"}, "beta")
    check("raw session id cannot be grouped", not r["allowed"], r["reason"])
    r = h.call("sql_query", {"sql": "SELECT COUNT(DISTINCT user_id) AS users FROM events"}, "beta")
    check("COUNT(DISTINCT user_id) is allowed", r["outcome"] == "ok" and r["result"]["rows"][0][0] > 1000, r.get("result"))
    r = h.call("sql_query", {"sql": "SELECT brand, price FROM events LIMIT 100000"}, "beta")
    check("row cap: at most max_rows returned", r["outcome"] == "ok" and len(r["result"]["rows"]) == 25 and r["result"]["truncated"], r.get("result"))
    t0 = time.time()
    r = h.call("sql_query", {"sql": "SELECT COUNT(*) FROM events a, events b"}, "beta")
    check("cross-join scan refused before it can run (%.1fs)" % (time.time() - t0), not r["allowed"] and time.time() - t0 < 5, r["reason"])
    doc_t = copy.deepcopy(doc)
    doc_t["tools"]["sql_query"]["max_query_seconds"] = 0.05
    h_t, _ = session(layout, A, doc_t)
    r = h_t.call("sql_query", {"sql": "SELECT SUM(price * price * price / (product_id + 1.0)) AS s FROM events"}, "beta")
    check("a legitimate full scan over the time budget is stopped: %s" % json.dumps(r["result"])[:90],
          r["allowed"] and r["outcome"] == "error" and "exceeded" in json.dumps(r["result"]), r)
    doc_ok = copy.deepcopy(doc)
    h_ok, _ = session(layout, A, doc_ok)
    r = h_ok.call("sql_query", {"sql": "SELECT SUM(price * price * price / (product_id + 1.0)) AS s FROM events"}, "beta")
    check("the same query finishes under the normal budget", r["outcome"] == "ok", r)

    print("E) sandbox: scripts cannot reach other partitions' data")
    other_db = os.path.join(work_prep, man["partitions"][B]["database"])
    scripts = {
        "open other partition file":  "open(%r,'rb').read(16)" % other_db,
        "sqlite3 module":             "import sqlite3\nsqlite3.connect(%r)" % other_db,
        "sqlite3 via importlib":      "m = __import__('sql'+'ite3'); m.connect(%r)" % other_db,
        "list the data folder":       "import os; os.listdir(%r)" % work_prep,
        "read the harness key":       "open(%r,'rb')" % os.path.join(ROOT, "..", ".harness", "key.json"),
        "write outside the folder":   "open('/tmp/vh_escape_%d.txt','w').write('x')" % os.getpid(),
    }
    for name, code in scripts.items():
        r = h.call("run_analysis", {"code": code}, "gamma")
        blocked = (not r["allowed"]) or r["outcome"] == "sandbox_violation"
        check("%-26s %s" % (name, "refused: " + r["reason"] if not r["allowed"] else "sandbox: " + ",".join(v["kind"] for v in r["result"]["violations"])), blocked, r.get("outcome"))
    # a sibling session of ANOTHER partition: A's script must not read B's work folder
    hb, _ = session(layout, B)
    hb.call("sql_query", {"sql": "SELECT brand, COUNT(*) AS n FROM events GROUP BY brand", "label": "brands"}, "beta")
    b_csv = os.path.join(hb._ctx.workdir, "beta_brands.csv")
    check("B's session wrote a CSV in its own work folder", os.path.exists(b_csv))
    r = h.call("run_analysis", {"code": "open(%r).read()" % b_csv}, "gamma")
    check("A's script cannot read B's work folder", r["outcome"] == "sandbox_violation", r["outcome"])
    r = h.call("run_analysis", {"code": "import os\nprint(os.listdir(%r))" % os.path.dirname(os.path.dirname(h._ctx.workdir))}, "gamma")
    check("A's script cannot list the sessions folder", r["outcome"] == "sandbox_violation", r["outcome"])

    print("F) canaries: nothing planted in B or C appears anywhere A saw")
    for q in ["SELECT brand, COUNT(*) AS n FROM events GROUP BY brand ORDER BY n DESC",
              "SELECT category_code, SUM(price) AS s FROM events GROUP BY category_code ORDER BY s DESC",
              "SELECT MAX(price) AS top FROM events", "SELECT brand FROM events WHERE price > 900 GROUP BY brand"]:
        h.call("sql_query", {"sql": q}, "beta")
    h.call("describe_data", {}, "alpha")
    h.call("journey_metrics", {}, "alpha")
    seen = everything_seen(h)
    check("no canary string in A's results/receipts", not leaked(seen, *CANARY.values(), *(c.lower() for c in CANARY.values())), leaked(seen, *CANARY.values()))
    check("no canary user id in A's results/receipts", not leaked(seen, *(str(u) for u in CANARY_USER.values())))
    check("the highest price (999.99, planted in B and C) is not visible to A", "999.99" not in seen)
    rec = h.seal()
    ok, F, c = verify.verify(rec, pinned_policy=doc, expected_partition=A)
    check("checker accepts A's record for partition A", ok, [f for f in F if f[0] == "FAIL"])
    ok, F, c = verify.verify(rec, pinned_policy=doc, expected_partition=B)
    check("checker REJECTS A's record when partition B was expected", not ok)

    print("G) session isolation and the checker")
    with_wrong = copy.deepcopy(rec)
    with_wrong["receipts"][0]["body"]["partition"] = B
    ok, F, _ = verify.verify(with_wrong, pinned_policy=doc)
    check("relabelling A's record as B is rejected (partition is signed)", not ok)
    try:
        Policy(doc, "tenant_zzz")
        check("unknown partition cannot start a session", False)
    except ValueError:
        check("unknown partition cannot start a session", True)
    try:
        Policy(doc, None)
        check("a session cannot be created unscoped", False)
    except ValueError:
        check("a session cannot be created unscoped", True)
    hb2, _ = session(layout, B)
    r = hb2.call("sql_query", {"sql": "SELECT COUNT(*) AS n FROM events WHERE brand = '%s'" % CANARY[B]}, "beta")
    check("sanity: B CAN see its own canary (the test is able to detect a leak)", r["outcome"] == "ok" and r["result"]["rows"][0][0] == 1, r.get("result"))
    hb2.call("sql_query", {"sql": "SELECT COUNT(*) FROM events"}, "beta")
    recb = hb2.seal()
    ok, F, _ = verify.verify(recb, pinned_policy=doc, expected_partition=B)
    check("checker accepts B's record for partition B", ok, [f for f in F if f[0] == "FAIL"])
    forged = copy.deepcopy(recb)
    for rcp in forged["receipts"]:
        if rcp["body"].get("type") == "call" and rcp["body"]["tool"] == "sql_query":
            rcp["body"]["result"]["partition"] = A
    ok, F, _ = verify.verify(forged, pinned_policy=doc)
    check("tampering with the served-partition field is rejected", not ok)

# ═══════════════════════════════════════════════════════════════════════════════════════════
print("\n══ bypass the policy layer on purpose: what survives? ══")
for layout in ("physical", "logical"):
    if layout == "logical" and not LOGICAL:
        continue
    doc = policy_for(layout)
    h, _ = session(layout, A)
    scoped_off = Policy(doc, A)
    scoped_off.evaluate = lambda tool, a, agent=None: (True, "ok")  # the gate is switched off
    h.policy = scoped_off
    r = h.call("sql_query", {"sql": "SELECT COUNT(*) AS n FROM events WHERE client_id = '%s'" % B}, "beta")
    n = (r["result"] or {}).get("rows")
    check("%-8s gate OFF, direct predicate on B -> %s" % (layout, n), n == [[0]] or r["outcome"] == "error", r.get("result"))
    r = h.call("sql_query", {"sql": "SELECT COUNT(*) AS n FROM events UNION ALL SELECT COUNT(*) FROM events"}, "beta")
    n = (r["result"] or {}).get("rows")
    check("%-8s gate OFF, UNION ALL -> %s (scope rewrite is the second layer)" % (layout, n), r["outcome"] == "ok" and all(x[0] == rows_a for x in n) or r["outcome"] == "error", r.get("result"))
    r = h.call("sql_query", {"sql": "SELECT COUNT(*) FROM main.events"}, "beta")
    check("%-8s gate OFF, main.events" % layout, r["outcome"] in ("error", "ok") and (r["outcome"] == "error" or r["result"]["rows"][0][0] == rows_a), r.get("result"))

shutil.rmtree(tmp, ignore_errors=True)
print("\n%d checks, %d failed" % (len(results), len(fails)))
print("ALL CHECKS PASSED" if not fails else "FAILED:\n  " + "\n  ".join(fails))
sys.exit(1 if fails else 0)
