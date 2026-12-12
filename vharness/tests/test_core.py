#!/usr/bin/env python3
"""Unit-level checks of the enforcement core. Run: ../.venv/bin/python tests/test_core.py"""
import copy
import json
import os
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

from solders.keypair import Keypair  # noqa: E402

import llm as L  # noqa: E402
import verify  # noqa: E402
from harness import Harness  # noqa: E402
from policy import Policy  # noqa: E402
from scaledown import ScaleDown, ScaleDownError  # noqa: E402
from tools import build_demo_db, check_policy_against_data, load_data  # noqa: E402

fails = []


def check(name, cond, extra=""):
    print(("  ok   " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra and not cond else ""))
    if not cond:
        fails.append(name)


BASE = json.load(open(os.path.join(ROOT, "tests", "fixtures", "demo_policy.json")))
tmp = tempfile.mkdtemp(prefix="vh_unit_")

print("policy: SQL guard")
P = Policy(BASE)
cases = [
    ("SELECT COUNT(*) FROM events WHERE platform='ios' OR 1=1", True),
    ("SELECT * FROM events WHERE client_id = 'client_b'", False),
    ("SELECT * FROM events WHERE client_id = 'client_a' OR client_id = 'client_b'", False),
    ("SELECT * FROM events; DROP TABLE events", False),
    ("SELECT name FROM sqlite_master", False),
    ("SELECT * FROM events UNION SELECT * FROM events", False),
    ("SELECT * FROM events -- x", False),
    ("DROP TABLE events", False),
]
for sql, want in cases:
    ok, why = P.evaluate("sql_query", {"sql": sql}, "beta")
    check("%-5s %s" % (want, sql[:60]), ok == want, why)
sc = P.scope("SELECT COUNT(*) FROM events WHERE platform='ios' OR 1=1")
check("OR cannot escape the tenant scope (derived table, not WHERE splice)", "FROM (SELECT * FROM events WHERE" in sc)

print("policy: roles and budget")
check("beta may not run code", P.evaluate("run_analysis", {"code": "x=1"}, "beta") == (False, "tool_not_in_role_manifest:beta"))
check("unknown agent refused", P.evaluate("describe_data", {}, "mallory") == (False, "unknown_agent"))
wide = copy.deepcopy(BASE)
wide["roles"]["beta"]["tools"].append("run_analysis")
wide["roles"]["root"]["tools"].remove("run_analysis")
check("a role wider than its parent is detected", len(Policy(wide).role_problems()) > 0)

print("harness + checker: budget")
b = copy.deepcopy(BASE)
b["budget"] = {"max_calls": 3, "max_calls_per_agent": 2}
pol = Policy(b)
tok = "t0k"
store = build_demo_db(os.path.join(tmp, "d.db"), tok)
h = Harness(pol, store, tok, Keypair(), os.path.join(tmp, "w"))
res = [h.call("describe_data", {}, "alpha")["allowed"], h.call("describe_data", {}, "alpha")["allowed"],
       h.call("describe_data", {}, "alpha")["reason"], h.call("describe_data", {}, "beta")["allowed"],
       h.call("describe_data", {}, "beta")["reason"], h.call("http_fetch", {}, "beta")["reason"]]
check("per-agent budget stops the third call", res[:3] == [True, True, "budget_exceeded:agent"], res)
check("total budget stops the fourth allowed call", res[3] is True and res[4] == "budget_exceeded:total", res)
check("refusals do not consume budget", res[5] == "tool_not_in_manifest")
rec = h.seal()
ok, F, c = verify.verify(rec, pinned_policy=b)
check("checker accepts a record that respects the budget", ok, [f for f in F if f[0] == "FAIL"])
over = copy.deepcopy(b)
over["budget"] = {"max_calls": 1, "max_calls_per_agent": 1}
ok, F, c = verify.verify(rec, pinned_policy=over)
check("checker rejects when pinned to a tighter policy", not ok)

print("data loader")
d = os.path.join(tmp, "data")
os.makedirs(d)
open(os.path.join(d, "events.csv"), "w").write(
    "__time,client_id,project_id,session_id,event_type,platform,revenue\n"
    "2024-01-03T10:00:00Z,acme,p1,s1,page_view,web,0\n2024-01-03T10:01:00Z,acme,p1,s1,purchase,web,25.5\n"
    "2024-01-05T12:00:00Z,other,p9,s3,page_view,web,0\n2024-03-05T12:00:00Z,acme,p1,s4,page_view,web,0\n")
store2, desc = load_data(d, tmp, tok)
p2 = copy.deepcopy(BASE)
p2["tenant"] = {"client_id": "acme", "project_id": "p1"}
pol2 = Policy(p2)
check("CSV imported", "4 rows" in desc, desc)
check("policy matches data", check_policy_against_data(store2, tok, pol2) == [])
p3 = copy.deepcopy(p2)
p3["tenant"] = {"nope": "x"}
check("missing tenant column is reported at startup", len(check_policy_against_data(store2, tok, Policy(p3))) == 1)
h2 = Harness(pol2, store2, tok, Keypair(), os.path.join(tmp, "w2"))
r = h2.call("describe_data", {}, "beta")
check("describe_data counts only this tenant and window", r["result"]["rows_in_scope"] == 2, r["result"])
r = h2.call("sql_query", {"sql": "SELECT COUNT(*) AS n FROM events"}, "beta")
check("sql_query sees only this tenant and window", r["result"]["rows"] == [[2]], r["result"])
r = h2.call("sql_query", {"sql": "SELECT revenue FROM events WHERE event_type = 'purchase'"}, "beta")
check("numeric column typed as REAL", r["result"]["rows"] == [[25.5]], r["result"])

print("sandbox: error vs violation")
r = h2.call("run_analysis", {"code": "x = {}['missing']"}, "gamma")
check("honest script error is an error, not a violation", r["outcome"] == "error" and not r["result"]["violations"], r["outcome"])
r = h2.call("run_analysis", {"code": "open('/etc/hosts').read()"}, "gamma")
check("reading outside the work folder is a violation", r["outcome"] == "sandbox_violation")
r = h2.call("run_analysis", {"code": "try:\n    __import__('soc'+'ket').create_connection(('example.com',80))\nexcept Exception: pass"}, "gamma")
check("a swallowed network attempt is still reported", r["outcome"] == "sandbox_violation")

print("grounding")
ev = "web converts 19.0% vs android 9.7%, p=0.0359. Most sessions from US (17)."
check("grounded answer passes", L.grounding_issues("Web converts at 19% against 9.7% (p=0.0359). US leads with 17.", ev) == [])
check("invented number is flagged", L.grounding_issues("Revenue grew 42% to 1,250 sessions.", ev) != [])

print("scaledown client")
sd = ScaleDown(api_key="")
try:
    sd.compress("x" * 10, "q")
    check("no key -> clear error", False)
except ScaleDownError as e:
    check("no key -> clear error", "SCALEDOWN_API_KEY" in str(e))
sd2 = ScaleDown(api_key="k", base_url="http://127.0.0.1:1/v1")
check("trailing /v1 on base URL is accepted", sd2.base == "http://127.0.0.1:1")
try:
    sd2.decide("x", {})
    check("unreachable host raises ScaleDownError (callers fail open)", False)
except ScaleDownError:
    check("unreachable host raises ScaleDownError (callers fail open)", True)

print("\n%s" % ("ALL CHECKS PASSED" if not fails else "FAILED: %s" % fails))
sys.exit(1 if fails else 0)
