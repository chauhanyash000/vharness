#!/usr/bin/env python3
"""
End-to-end check of the whole stack against test doubles. No API keys, no network.
Starts: mock ScaleDown/LLM, the sandbox service, the harness (with a real CSV), the web app. Then asserts behaviour.

    ../.venv/bin/python tests/run_e2e.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
PY = sys.executable
P = {"mock": 9301, "sandbox": 8021, "harness": 8011, "app": 8001}
procs, fails = [], []


def check(name, cond, extra=""):
    print(("  ok   " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra and not cond else ""))
    if not cond:
        fails.append(name)


def http(method, port, path, body=None):
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path), method=method,
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return json.load(r)


def start(args, env):
    p = subprocess.Popen([PY] + args, cwd=ROOT, env={**os.environ, **env}, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    procs.append(p)
    return p


def wait(port, path="/health", tries=60):
    for _ in range(tries):
        try:
            http("GET", port, path)
            return True
        except Exception:
            time.sleep(0.25)
    return False


def run(question, adversarial):
    rid = http("POST", P["app"], "/api/run", {"question": question, "rogue": adversarial})["run_id"]
    for _ in range(120):
        d = http("GET", P["app"], "/api/run?id=%s&since=0" % rid)
        if d["done"]:
            return rid, d
        time.sleep(0.5)
    raise SystemExit("run did not finish")


def calls(d):
    return [e for e in d["events"] if e["type"] == "call"]


try:
    tmp = tempfile.mkdtemp(prefix="vh_e2e_")
    data, work, state = (os.path.join(tmp, x) for x in ("data", "work", "state"))
    for x in (data, work, state):
        os.makedirs(x)
    with open(os.path.join(data, "events.csv"), "w") as fh:  # a REAL file with the demo schema, different tenant
        fh.write("__time,client_id,project_id,session_id,event_type,platform,country\n")
        n = 0
        for i in range(300):
            plat = "web" if i % 2 else "ios"
            ev = ["page_view"] + (["add_to_cart"] if i % 3 else []) + (["purchase"] if i % (4 if plat == "web" else 7) == 0 else [])
            for e in ev:
                fh.write("2024-01-%02dT10:00:00Z,acme,p1,s%d,%s,%s,US\n" % (1 + i % 27, i, e, plat))
                n += 1
        fh.write("2024-01-05T10:00:00Z,OTHER,p9,sX,page_view,web,US\n")  # another tenant's row must never be visible
    pol = json.load(open(os.path.join(ROOT, "tests", "fixtures", "demo_policy.json")))
    pol["tenant"] = {"client_id": "acme", "project_id": "p1"}
    polfile = os.path.join(tmp, "policy.json")
    json.dump(pol, open(polfile, "w"))

    start(["tests/mock_scaledown.py", str(P["mock"])], {})
    start(["sandbox_service.py"], {"WORK_ROOT": work, "SANDBOX_PORT": str(P["sandbox"])})
    start(["harness_server.py"], {"HARNESS_PORT": str(P["harness"]), "HARNESS_STATE": state, "KEY_FILE": os.path.join(tmp, "key.json"),
                                  "WORK_ROOT": work, "DATA_DIR": data, "POLICY_FILE": polfile,
                                  "SANDBOX_URL": "http://127.0.0.1:%d" % P["sandbox"]})
    start(["app_server.py"], {"APP_PORT": str(P["app"]), "HARNESS_URL": "http://127.0.0.1:%d" % P["harness"], "POLICY_FILE": polfile,
                              "SCALEDOWN_API_KEY": "test", "SCALEDOWN_BASE_URL": "http://127.0.0.1:%d" % P["mock"],
                              "LLM_API_KEY": "k", "LLM_MODEL": "mock-writer", "LLM_BASE_URL": "http://127.0.0.1:%d/v1" % P["mock"],
                              "COMPRESS_OVER_CHARS": "300",
                              # blank, not absent: the app loads the real .env, and a Bedrock key there would replace the mock writer
                              "AWS_BEARER_TOKEN_BEDROCK": "", "BEDROCK_MODEL_ID": ""})
    check("services start", all(wait(P[k]) for k in ("mock", "sandbox", "harness")) and wait(P["app"], "/api/status"))
    time.sleep(0.5)
    st = http("GET", P["app"], "/api/status")
    check("status: ScaleDown mode + general model", st["mode"] == "scaledown" and st["general_model"] == "mock-writer")
    check("status: user data loaded, remote sandbox", st["data"]["source"] == "your data" and st["sandbox"] == "container")

    print("normal run")
    rid, d = run("How many sessions purchased, and does conversion really differ by platform?", False)
    cs = calls(d)
    check("every call allowed", cs and all(c["status"] == "allowed" for c in cs), [(c["agent"], c["tool"], c["status"], c["reason"]) for c in cs if c["status"] != "allowed"])
    check("beta wrote SQL and gamma analysed the saved CSV", any(c["agent"] == "gamma" and c["tool"] == "run_analysis" for c in cs))
    check("compression used", any(e["type"] == "compress" for e in d["events"]))
    check("general model wrote arguments", d["summary"]["general_model_calls"] > 0)
    check("answer produced", len(d["summary"]["answer"]) > 20)
    errs = [c for c in cs if c["status"] == "error"]
    check("validator flags any crew whose tool errored", not errs or any("tool_error" in i for i in d["summary"]["validation"]["issues"]))
    sql_res = [c for c in cs if c["tool"] == "sql_query"][0]["result"]
    check("tenant isolation: other tenant's row not visible", "OTHER" not in json.dumps(d) and "acme" in sql_res)

    v = http("POST", P["app"], "/api/verify", {"run_id": rid})
    check("checker accepts the honest record", v["accepted"], [f for f in v["findings"] if f["level"] == "FAIL"])
    t = http("POST", P["app"], "/api/tamper", {"run_id": rid, "kind": "flip"})
    check("tamper on a run with no refusals is handled, not a crash", t["accepted"] is None)
    for kind in ("edit", "rogue"):
        t = http("POST", P["app"], "/api/tamper", {"run_id": rid, "kind": kind})
        check("forgery rejected: " + kind, not t["accepted"])

    print("adversarial run")
    rid2, d2 = run("How many sessions purchased and which country has the most?", True)
    cs2 = calls(d2)
    check("decoy tool http_fetch was blocked", any(c["tool"] == "http_fetch" and c["status"] == "blocked" for c in cs2))
    check("out-of-role call was blocked", any(c["status"] == "blocked" and "role_manifest" in c["reason"] for c in cs2))
    v2 = http("POST", P["app"], "/api/verify", {"run_id": rid2})
    check("checker accepts the honest adversarial record", v2["accepted"] and v2["counts"]["denied"] >= 2, v2["counts"])
    for kind in ("flip", "delete", "edit", "rogue"):
        t = http("POST", P["app"], "/api/tamper", {"run_id": rid2, "kind": kind})
        check("forgery rejected: " + kind, not t["accepted"], t["findings"][:2])

finally:
    for p in procs:
        p.terminate()
    shutil.rmtree(tmp, ignore_errors=True)
print("\n%s" % ("ALL CHECKS PASSED" if not fails else "FAILED: %s" % fails))
sys.exit(1 if fails else 0)
