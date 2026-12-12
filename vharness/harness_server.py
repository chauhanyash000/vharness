#!/usr/bin/env python3
"""
The trusted harness as its own process / container.

Holds what the agent app must never see: the Ed25519 signing key, the data-store credential, the data and the
policy enforcement. It needs NO outbound network: Solana anchoring is done by having it sign a transaction that the
app submits. Agent-written code runs in a separate sandbox (SANDBOX_URL) when one is configured.

Configuration (environment):
  HARNESS_HOST      bind address (127.0.0.1 locally, 0.0.0.0 in a container)      default 127.0.0.1
  HARNESS_PORT      default 8010
  POLICY_FILE       default ./policy.json
  DATA_DIR          folder with your .csv / .db / .sqlite data                   default ../data
  HARNESS_STATE     private state (key, imported db)                              default ../.harness/web
  KEY_FILE          Ed25519 key (Solana CLI format; created if missing)           default <state>/key.json
  WORK_ROOT         where per-session work folders live; must be shared with the sandbox container
  SANDBOX_URL       e.g. http://sandbox:8020 ; unset means run scripts as a local child process
"""
from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import sys
import threading
import uuid
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)

from solders.keypair import Keypair  # noqa: E402

import anchor as anchor_mod  # noqa: E402
from harness import Harness, load_or_create_keypair  # noqa: E402
from policy import Policy, narrow_window  # noqa: E402
from tools import build_demo_db, check_policy_against_data, load_data  # noqa: E402
from webutil import JsonHandler  # noqa: E402

HOST = os.environ.get("HARNESS_HOST", "127.0.0.1")
PORT = int(os.environ.get("HARNESS_PORT", "8010"))
POLICY_FILE = os.environ.get("POLICY_FILE", os.path.join(HERE, "policy.json"))
DATA_DIR = os.environ.get("DATA_DIR", os.path.join(os.path.dirname(HERE), "data"))
STATE = os.environ.get("HARNESS_STATE", os.path.join(os.path.dirname(HERE), ".harness", "web"))
KEY_FILE = os.environ.get("KEY_FILE", os.path.join(os.path.dirname(STATE), "key.json"))
WORK_ROOT = os.environ.get("WORK_ROOT", os.path.join(STATE, "sessions"))

with open(POLICY_FILE) as fh:
    POLICY_DOC = json.load(fh)
_FIRST = sorted(POLICY_DOC.get("partitions") or {None: 1}, key=str)[0]
POLICY = Policy(POLICY_DOC, _FIRST if POLICY_DOC.get("partitions") else None)  # used for startup checks and tool config

# Credential and data exist only in this process (and its private state folder).
os.makedirs(STATE, exist_ok=True)
for _stale in ("events.db", "imported.db"):          # never touch the key: STATE may be a mounted volume that holds it
    try:
        os.remove(os.path.join(STATE, _stale))
    except FileNotFoundError:
        pass
shutil.rmtree(os.path.join(STATE, "rogue"), ignore_errors=True)
TOKEN = secrets.token_hex(16)
_loaded = load_data(DATA_DIR, STATE, TOKEN, POLICY.tools["sql_query"]["datasource"])
if _loaded:
    STORE, DATA_DESC = _loaded
    DATA_SOURCE = "your data"
else:
    STORE = build_demo_db(os.path.join(STATE, "events.db"), TOKEN)
    DATA_DESC, DATA_SOURCE = "built-in synthetic clickstream (put a .csv or .db in %s to use your own)" % DATA_DIR, "demo"
_problems = check_policy_against_data(STORE, TOKEN, POLICY)
if _problems:
    sys.exit("policy/data mismatch:\n  " + "\n  ".join(_problems))
KEYPAIR = load_or_create_keypair(KEY_FILE)

# Data range per partition, so the app can offer sensible dates and the default can be "the latest week of data".
TIME_CFG = POLICY_DOC.get("time") or ((POLICY_DOC.get("time_window") or {}) and {"column": POLICY_DOC["time_window"].get("column", "__time"),
                                                                                  "format": POLICY_DOC["time_window"].get("format", "iso")})
DEFAULT_DAYS = int(POLICY_DOC.get("default_window_days", 7))
RANGES = {}


def _data_range(name):
    pol = Policy(POLICY_DOC, name) if POLICY_DOC.get("partitions") else Policy(POLICY_DOC)
    col = (TIME_CFG or {}).get("column")
    if not col:
        return None
    con = STORE.connect(TOKEN, pol.database)
    try:
        ds = POLICY.tools["sql_query"]["datasource"]
        lo, hi = con.execute('SELECT MIN("%s"), MAX("%s") FROM "%s"' % (col, col, ds)).fetchone()
    finally:
        con.close()
    return {"min": str(lo), "max": str(hi)} if lo else None


def _latest_window(rng):
    """The latest DEFAULT_DAYS days of data: ends the day after the last event (exclusive), starts DEFAULT_DAYS earlier."""
    import datetime as _dt
    last = _dt.datetime.strptime(rng["max"][:10], "%Y-%m-%d") + _dt.timedelta(days=1)
    return {"start": (last - _dt.timedelta(days=DEFAULT_DAYS)).strftime("%Y-%m-%dT00:00:00Z"), "end": last.strftime("%Y-%m-%dT00:00:00Z")}


for _n in (sorted(POLICY_DOC.get("partitions") or {None: 1}, key=str)):
    try:
        RANGES[_n] = _data_range(_n)
    except Exception as _e:  # a partition without a time column simply has no default window
        RANGES[_n] = None

SESSIONS = {}
_LOCK = threading.Lock()


class NoSession(KeyError):
    pass


def _session(body):
    s = SESSIONS.get(body.get("session"))
    if s is None:
        raise NoSession("unknown session")
    return s


def r_health(h, q, b):
    return 200, {"ok": True, "pubkey": str(KEYPAIR.pubkey())}


def r_policy(h, q, b):
    return 200, {"policy": POLICY_DOC, "policy_hash": POLICY.hash, "pubkey": str(KEYPAIR.pubkey()),
                 "partitions": sorted(POLICY_DOC.get("partitions") or {}),
                 "partition_info": {n: {"data_range": RANGES.get(n), "default_window": _latest_window(RANGES[n]) if RANGES.get(n) else None}
                                    for n in (POLICY_DOC.get("partitions") or {})},
                 "default_window_days": DEFAULT_DAYS,
                 "data": {"source": DATA_SOURCE, "description": DATA_DESC},
                 "sandbox": "container" if os.environ.get("SANDBOX_URL") else "local subprocess"}


def r_session(h, q, b):
    """A session is bound to one partition AND one time window for its whole life; both are signed into the record.
    No window requested means the latest week of data (DEFAULT_DAYS), not everything."""
    part = b.get("partition")
    req = b.get("window")
    source = "custom"
    try:
        if not req and RANGES.get(part):
            req, source = _latest_window(RANGES[part]), "default"
        pol = Policy(POLICY_DOC, part, req)
    except ValueError as e:
        return 400, {"error": str(e)}
    sid = secrets.token_urlsafe(16)  # 128 bits: holding the id IS the capability to use this partition
    work = os.path.join(WORK_ROOT, sid, "work")
    with _LOCK:
        SESSIONS[sid] = {"h": Harness(pol, STORE, TOKEN, KEYPAIR, work), "record": None}
    return 200, {"session": sid, "pubkey": str(KEYPAIR.pubkey()), "policy_hash": pol.hash, "partition": pol.partition,
                 "scope": {"partition": pol.partition, "window": pol.requested_window, "window_source": source if pol.requested_window else "none",
                           "data_range": RANGES.get(part), "default_days": DEFAULT_DAYS}}


def r_call(h, q, b):
    s = _session(b)
    if s["record"] is not None:
        return 409, {"error": "session sealed"}
    return 200, s["h"].call(b.get("tool"), b.get("args", {}), b.get("agent"))


def r_seal(h, q, b):
    s = _session(b)
    if s["record"] is None:
        s["record"] = s["h"].seal()
    rec = s["record"]
    return 200, {"receipts": len(rec["receipts"]), "tip": rec["receipts"][-1]["hash"]}


def r_record(h, q, b):
    s = SESSIONS.get(q.get("session"))
    if s is None or s["record"] is None:
        return 404, {"error": "no sealed record"}
    return 200, s["record"]


def r_anchor_prepare(h, q, b):
    """Sign (offline) a Memo transaction committing to the record's chain tip. The caller submits it."""
    s = _session(b)
    if s["record"] is None:
        return 409, {"error": "seal first"}
    memo = anchor_mod.memo_for(s["record"])
    raw = anchor_mod.build_signed_tx(KEYPAIR, memo, b["blockhash"])
    return 200, {"tx_b64": base64.b64encode(raw).decode(), "memo": memo, "pubkey": str(KEYPAIR.pubkey())}


def r_rogue(h, q, b):
    """Demo helper: a harness that signs honestly but never enforces the policy, to show the checker rejecting it."""
    work = os.path.join(STATE, "rogue", uuid.uuid4().hex[:6], "work")
    rogue = Harness(POLICY, STORE, TOKEN, Keypair(), work)
    rogue.policy = Policy(POLICY_DOC, POLICY.partition)
    rogue.policy.evaluate = lambda tool, args, agent=None: (True, "ok")  # enforcement switched off
    rogue.call("run_analysis", {"code": "x = 1"}, "beta")  # beta is not allowed this tool
    return 200, rogue.seal()


JsonHandler.routes = {
    ("GET", "/health"): r_health, ("GET", "/policy"): r_policy, ("POST", "/session"): r_session,
    ("POST", "/call"): r_call, ("POST", "/seal"): r_seal, ("GET", "/record"): r_record,
    ("POST", "/anchor/prepare"): r_anchor_prepare, ("POST", "/demo/rogue_record"): r_rogue,
}

if __name__ == "__main__":
    srv = ThreadingHTTPServer((HOST, PORT), JsonHandler)
    print("harness on %s:%d  key %s  policy %s\n  data: %s\n  sandbox: %s" % (
        HOST, PORT, KEYPAIR.pubkey(), POLICY.hash[:12], DATA_DESC,
        os.environ.get("SANDBOX_URL") or "local subprocess"), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
