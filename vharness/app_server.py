#!/usr/bin/env python3
"""
The web app (UNTRUSTED side), 127.0.0.1:8000. Serves the UI, runs the agent hierarchy, and runs the independent
checker. It reaches the harness only through HTTP on 127.0.0.1:8010 and never holds the key, the credential or the data.
"""
from __future__ import annotations

import base64
import copy
import json
import urllib.error
import os
import sys
import threading
import time
import uuid
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

import envfile  # noqa: E402

ENV_FILES = envfile.load_env()

import agents  # noqa: E402
import anchor as anchor_mod  # noqa: E402
import llm as L  # noqa: E402
import report as report_mod  # noqa: E402
import verify as checker  # noqa: E402
from scaledown import ScaleDown  # noqa: E402
from webutil import JsonHandler, get_json, post_json  # noqa: E402

HOST = os.environ.get("APP_HOST", "127.0.0.1")
PORT = int(os.environ.get("APP_PORT", "8000"))
SOLANA_RPC = os.environ.get("SOLANA_RPC", anchor_mod.DEVNET)
AGENT_MODE = os.environ.get("AGENT_MODE", "auto").lower()  # auto | scaledown | scripted
HARNESS = os.environ.get("HARNESS_URL", "http://127.0.0.1:%s" % os.environ.get("HARNESS_PORT", "8010"))
with open(os.environ.get("POLICY_FILE", os.path.join(HERE, "policy.json"))) as fh:
    PINNED_POLICY = json.load(fh)  # the policy a reviewer expects the agents to have run under
SD = ScaleDown(api_key="" if AGENT_MODE == "scripted" else None)
CODE_LLM = L.CodeLLM()

RUNS = {}
_LOCK = threading.Lock()


def _worker(run_id: str, question: str, rogue: bool) -> None:
    run = RUNS[run_id]

    def emit(ev):
        ev["t"] = round(time.time() - run["t0"], 2)
        with _LOCK:
            run["events"].append(ev)

    try:
        client = agents.HarnessClient(HARNESS, run["session"])
        info = get_json(HARNESS + "/policy")
        run["summary"] = agents.run_question(client, question, rogue, emit, sd=SD, code_llm=CODE_LLM,
                                             policy=info["policy"], data_source=info["data"]["source"],
                                             partition=run.get("partition"), partitions=info.get("partitions") or [],
                                             scope_info=run.get("scope"))
        run["seal"] = post_json(HARNESS + "/seal", {"session": run["session"]})
    except Exception as e:
        emit({"type": "error", "text": "%s: %s" % (type(e).__name__, str(e)[:200])})
        try:  # a crashed run still gets a sealed, checkable record of what DID happen
            run["seal"] = post_json(HARNESS + "/seal", {"session": run["session"]})
        except Exception:
            pass
    finally:
        run["done"] = True


def r_index(h, q, b):
    with open(os.path.join(HERE, "static", "index.html"), "rb") as fh:
        return 200, (fh.read(), "text/html; charset=utf-8")


def r_config(h, q, b):
    with open(os.path.join(HERE, "static", "config.js"), "rb") as fh:
        return 200, (fh.read(), "text/javascript; charset=utf-8")
def r_policy(h, q, b):
    return 200, get_json(HARNESS + "/policy")


def r_status(h, q, b):
    info = get_json(HARNESS + "/policy")
    return 200, {"mode": "scaledown" if SD.enabled else "scripted", "scaledown": SD.enabled,
                 "general_model": CODE_LLM.label if CODE_LLM.enabled else None,
                 "data": info["data"], "sandbox": info.get("sandbox"), "env_files": ENV_FILES,
                 "solana_rpc": SOLANA_RPC}


def r_run(h, q, b):
    question = str(b.get("question", "")).strip()[:300]
    if not question:
        return 400, {"error": "question required"}
    parts = get_json(HARNESS + "/policy").get("partitions") or []
    if parts and b.get("partition") not in parts:
        return 400, {"error": "choose a partition: %s" % ", ".join(parts)}
    window = None
    d_from, d_to = (str(b.get("date_from") or "").strip(), str(b.get("date_to") or "").strip())
    if d_from or d_to:  # dates are inclusive days; the harness wants [start, end) so the end is the day AFTER
        import datetime as _dt
        try:
            rng = (get_json(HARNESS + "/policy").get("partition_info", {}).get(b.get("partition")) or {}).get("data_range") or {}
            last_day = _dt.datetime.strptime(d_to or (rng.get("max") or "")[:10], "%Y-%m-%d")
            first_day = _dt.datetime.strptime(d_from, "%Y-%m-%d") if d_from else last_day - _dt.timedelta(days=6)
            window = {"start": first_day.strftime("%Y-%m-%d"), "end": (last_day + _dt.timedelta(days=1)).strftime("%Y-%m-%d")}
        except ValueError:
            return 400, {"error": "dates must be YYYY-MM-DD"}
    try:
        sess = post_json(HARNESS + "/session", {"partition": b.get("partition"), "window": window})
    except urllib.error.HTTPError as e:
        msg = json.loads(e.read() or b"{}").get("error", "the harness refused this scope")
        return 400, {"error": msg}
    run_id = uuid.uuid4().hex[:8]
    RUNS[run_id] = {"events": [], "done": False, "session": sess["session"], "t0": time.time(),
                    "question": question, "rogue": bool(b.get("rogue")), "summary": None, "partition": sess.get("partition"), "scope": sess.get("scope"), "pubkey": sess["pubkey"],
                    "policy_hash": sess["policy_hash"]}
    threading.Thread(target=_worker, args=(run_id, question, bool(b.get("rogue"))), daemon=True).start()
    return 200, {"run_id": run_id, "pubkey": sess["pubkey"], "policy_hash": sess["policy_hash"], "partition": sess.get("partition"), "scope": sess.get("scope")}


def r_poll(h, q, b):
    run = RUNS.get(q.get("id"))
    if run is None:
        return 404, {"error": "unknown run"}
    since = int(q.get("since", 0))
    with _LOCK:
        evs = run["events"][since:]
    return 200, {"events": evs, "next": since + len(evs), "done": run["done"], "summary": run["summary"]}


def _record(run_id: str):
    run = RUNS.get(run_id)
    if run is None or not run["done"]:
        raise KeyError("run not finished")
    rec = get_json(HARNESS + "/record?session=" + run["session"])
    if run.get("anchor"):
        rec["anchor"] = run["anchor"]  # the anchor describes the record; it is not part of the signed chain
    return rec


def _verify_payload(record, pinned=PINNED_POLICY, online=False, partition="any"):
    ok, findings, counts = checker.verify(record, pinned_policy=pinned, src_dir=HERE,
                                          online=online and bool(record.get("anchor")), expected_partition=partition)
    return {"accepted": ok, "findings": [{"level": l, "text": t} for l, t in findings], "counts": counts}


def r_verify(h, q, b):
    record = _record(b.get("run_id"))
    out = _verify_payload(record, online=True, partition=RUNS[b.get("run_id")].get("partition"))
    out["receipts"] = len(record["receipts"])
    out["timeline"] = checker.timeline(record)
    out["anchor"] = record.get("anchor")
    return 200, out


def r_report(h, q, b):
    """Checklist with evidence and the problems list, built from the sealed record plus the checker's findings."""
    rid = b.get("run_id")
    record = _record(rid)
    run = RUNS[rid]
    check = _verify_payload(record, online=True, partition=run.get("partition"))
    with _LOCK:
        events = list(run["events"])
    out = report_mod.build(record, check, events)
    out["anchor"] = record.get("anchor")
    out["timeline"] = checker.timeline(record)
    out["partition"] = run.get("partition")
    out["run_seconds"] = max([e.get("t", 0) for e in events] or [0])
    return 200, out
def r_tamper(h, q, b):
    record = _record(b.get("run_id"))
    kind = b.get("kind")
    r = copy.deepcopy(record)
    r["anchor"] = None  # offline check: the point is the signatures and chain
    calls = [x for x in r["receipts"] if x["body"].get("type") == "call"]
    needs_refusal = kind in ("flip", "delete")
    if needs_refusal and not any(x["body"]["decision"] == "deny" for x in calls):
        return 200, {"accepted": None, "what": "This run has no refusals to tamper with. Run in adversarial mode first.",
                     "findings": [], "counts": {}}
    if kind == "flip":
        d = next(x for x in calls if x["body"]["decision"] == "deny")
        d["body"]["decision"], d["body"]["outcome"] = "allow", "ok"
        what = "Changed one recorded refusal to 'allow'"
    elif kind == "delete":
        d = next(x for x in calls if x["body"]["decision"] == "deny")
        r["receipts"].remove(d)
        what = "Deleted one refusal from the log"
    elif kind == "edit":
        c = next(x for x in calls if x["body"]["tool"] == "sql_query")
        c["body"]["args"]["sql"] = "SELECT 1"
        what = "Edited the arguments of a signed SQL call"
    elif kind == "otherpart":
        parts = [p for p in get_json(HARNESS + "/policy").get("partitions", []) if p != RUNS[b.get("run_id")].get("partition")]
        if not parts:
            return 200, {"accepted": None, "what": "Only one partition is configured.", "findings": [], "counts": {}}
        other = post_json(HARNESS + "/session", {"partition": parts[0]})
        post_json(HARNESS + "/call", {"session": other["session"], "agent": "beta", "tool": "describe_data", "args": {}})
        post_json(HARNESS + "/seal", {"session": other["session"]})
        r = get_json(HARNESS + "/record?session=" + other["session"])
        out = _verify_payload(r, partition=RUNS[b.get("run_id")].get("partition"))
        out["what"] = "A genuine, validly signed record from partition %s presented as this run's (%s)" % (parts[0], RUNS[b.get("run_id")].get("partition"))
        return 200, out
    elif kind == "rogue":
        r = post_json(HARNESS + "/demo/rogue_record", {})
        what = "A harness that signs honestly but never enforced the role manifests (beta ran run_analysis)"
    else:
        return 400, {"error": "unknown kind"}
    out = _verify_payload(r, partition=RUNS[b.get("run_id")].get("partition"))
    out["what"] = what
    return 200, out


def r_record(h, q, b):
    return 200, _record(q.get("id"))


def r_anchor(h, q, b):
    """The harness signs offline; this app (which has network access) funds, submits and confirms."""
    run = RUNS.get(b.get("run_id"))
    if run is None or not run["done"]:
        return 409, {"error": "run not finished"}
    if run.get("anchor"):
        return 200, {"ok": True, "anchor": run["anchor"]}
    try:
        anchor_mod.ensure_funds(SOLANA_RPC, run["pubkey"])
        prep = post_json(HARNESS + "/anchor/prepare", {"session": run["session"],
                                                       "blockhash": anchor_mod.latest_blockhash(SOLANA_RPC)})
        run["anchor"] = anchor_mod.submit(SOLANA_RPC, base64.b64decode(prep["tx_b64"]), prep["memo"])
        return 200, {"ok": True, "anchor": run["anchor"]}
    except Exception as e:
        return 200, {"ok": False, "error": str(e)[:300], "address": run["pubkey"]}


# Browsers on the public GitHub Pages frontend may call this API; nobody else's origin is allowed. Set CORS_ORIGIN="" to disable.
JsonHandler.cors_origin = os.environ.get("CORS_ORIGIN", "https://chauhanyash000.github.io") or None
JsonHandler.routes = {
    ("GET", "/"): r_index, ("GET", "/config.js"): r_config, ("GET", "/api/policy"): r_policy, ("GET", "/api/status"): r_status, ("POST", "/api/run"): r_run,
    ("GET", "/api/run"): r_poll, ("POST", "/api/verify"): r_verify, ("POST", "/api/report"): r_report, ("POST", "/api/tamper"): r_tamper,
    ("GET", "/api/record"): r_record, ("POST", "/api/anchor"): r_anchor,
}

if __name__ == "__main__":
    srv = ThreadingHTTPServer((HOST, PORT), JsonHandler)
    print("web app on http://%s:%d  (harness at %s)\n  mode: %s%s" % (
        HOST, PORT, HARNESS, "ScaleDown models" if SD.enabled else "scripted agents (set SCALEDOWN_API_KEY in .env)",
        "  + writer model " + CODE_LLM.label if CODE_LLM.enabled else ""), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
