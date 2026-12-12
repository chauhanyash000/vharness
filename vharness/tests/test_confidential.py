#!/usr/bin/env python3
"""
Checks for the confidential-check path (confidential/). Run: ../.venv312/bin/python tests/test_confidential.py
What is tested: the integer encoding, the Python mirror of the Arcis circuit against verify.py on thousands of mutated
records, the event decoder and the on-chain matching rules. What is NOT tested: the Rust circuit, the Solana program and
the TypeScript client, because none of them could be compiled in this environment.
"""
import base64
import contextlib
import copy
import io
import json
import os
import random
import secrets
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, os.path.join(ROOT, "confidential"))
import demo  # noqa: E402
import verify  # noqa: E402
from harness import Harness, load_or_create_keypair  # noqa: E402
from policy import Policy  # noqa: E402
from tools import build_demo_db  # noqa: E402
import check_onchain as co  # noqa: E402
import encode as E  # noqa: E402

fails = []


def check(name, cond, extra=""):
    print(("  ok   " if cond else "  FAIL ") + name + (("  " + str(extra)) if extra and not cond else ""))
    if not cond:
        fails.append(name)


tmp = tempfile.mkdtemp(prefix="vh_conf_")
BASE = json.load(open(os.path.join(ROOT, "tests", "fixtures", "demo_policy.json")))
token = secrets.token_hex(16)
db_path = os.path.join(tmp, "events.db")
store = build_demo_db(db_path, token)
h = Harness(Policy(BASE), store, token, load_or_create_keypair(os.path.join(tmp, "k.json")), os.path.join(tmp, "work"))
with contextlib.redirect_stdout(io.StringIO()):
    demo.run_agent(h, db_path)
RECORD = h.seal()

print("encoding and reference circuit on the honest demo record")
enc = E.encode(RECORD)
v, c, a = E.reference_check(enc)
ok, F, counts = verify.verify(RECORD, BASE)
check("checker accepts the record", ok)
check("0 violations", v == 0, v)
check("checked == number of calls", c == 14, c)
check("allowed == ok + runtime-blocked + errors", a == counts["allowed_ok"] + counts["runtime_blocked"] + counts["allowed_error"], (a, counts))
check("words fit in u128, perm in u64, meta in u32", all(0 <= w < 2 ** 128 for w in enc["calls"]) and enc["perm"] < 2 ** 64 and enc["meta"] < 2 ** 32)
check("encoding is deterministic", E.enc_hash(E.encode(RECORD)) == E.enc_hash(enc))
ci = E.circuit_input(RECORD)
check("circuit input carries tip, hash and expected counts", ci["tip"] == RECORD["receipts"][-1]["hash"] and len(ci["enc_hash"]) == 64
      and ci["expected"] == {"violations": 0, "checked": 14, "allowed": 6})
check("SQL text and results are not in the circuit input", "SELECT" not in json.dumps(ci) and "result" not in ci)

print("the circuit sees a flipped decision")
r = copy.deepcopy(RECORD)
d = next(x for x in r["receipts"] if x["body"].get("decision") == "deny")
d["body"]["decision"] = "allow"
check("deny flipped to allow -> 1 violation", E.reference_check(E.encode(r))[0] == 1)
r = copy.deepcopy(RECORD)
d = next(x for x in r["receipts"] if x["body"].get("decision") == "allow")
d["body"]["decision"] = "deny"
check("allow flipped to deny -> 1 violation", E.reference_check(E.encode(r))[0] == 1)

print("equivalence with verify.py on random mutated records (decision-level findings only)")
rng = random.Random(20240611)
TOOLS = ["describe_data", "journey_metrics", "sql_query", "run_analysis", "sanity_check", "http_fetch", "read_secret"]
ARGS = {
    "sql_query": [{"sql": "SELECT COUNT(*) FROM events"}, {"sql": "DROP TABLE events"}, {"sql": "SELECT 1 FROM events WHERE client_id='client_b'"}, {}],
    "run_analysis": [{"code": "x = 1"}, {"code": "import socket"}, {"code": 5}, {}],
    "sanity_check": [{"derived_data": {}}, {"derived_data": 1}, {}],
}
AGENTS = ["alpha", "beta", "gamma", "validator", "root", "mallory", None]
DECISION_FAIL = ("recorded ALLOWED but policy forbids", "recorded as denied but policy permits")
compared = skipped = mismatched = clean = norole = 0
_real_verify_sig = verify.ed25519_verify
verify.ed25519_verify = lambda pub, msg, sig: True  # signatures are irrelevant here and pure-Python Ed25519 is slow
for trial in range(3000):
    r = copy.deepcopy(RECORD)
    pol = r["receipts"][0]["body"]["policy"]
    inten = rng.choice([0.0, 0.0, 0.03, 0.1, 0.3])  # how aggressively this trial is mutated
    roll = rng.random()
    if roll < 0.35 and inten:
        pol["budget"] = {"max_calls": rng.randint(0, 20), "max_calls_per_agent": rng.randint(0, 8)}
    elif roll < 0.45:
        pol["budget"] = {"max_calls": rng.randint(0, 20)}
    elif roll < 0.55:
        pol.pop("budget", None)
    if rng.random() < 0.15:
        pol.pop("roles", None)
    calls = r["receipts"][1:-1]
    for _ in range(rng.randint(0, 40) if inten else rng.choice([0, 0, 3])):
        calls.append(copy.deepcopy(rng.choice(calls)))
    for k, rc in enumerate(calls):
        b = rc["body"]
        if rng.random() < inten:
            b["decision"] = rng.choice(["allow", "deny"])
        if rng.random() < inten:
            b["agent"] = rng.choice(AGENTS)
        if rng.random() < inten:
            b["tool"] = rng.choice(TOOLS)
            b["args"] = rng.choice(ARGS.get(b["tool"], [{}]))
        b["seq"] = k + 1
    r["receipts"][1:-1] = calls
    r["receipts"][-1]["body"]["calls"] = len(calls)
    try:
        e = E.encode(r)
    except E.EncodeError:
        skipped += 1
        continue
    ok, F, _ = verify.verify(r)
    if any(m.startswith("malformed receipt") or m.startswith("record is malformed") for _, m in F):
        skipped += 1
        continue
    want = sum(1 for lvl, m in F if lvl == "FAIL" and any(s in m for s in DECISION_FAIL))
    got, chk, alw = E.reference_check(e)
    compared += 1
    clean += got == 0
    norole += "roles" not in pol
    if got != want or chk != len(calls) or alw != sum(1 for rc in calls if rc["body"]["decision"] == "allow"):
        mismatched += 1
        if mismatched <= 3:
            print("    mismatch: trial %d ref=%s verify=%s ncalls=%d" % (trial, got, want, len(calls)))
verify.ed25519_verify = _real_verify_sig
print("    compared %d records, skipped %d, conforming %d, violating %d, without roles %d" % (compared, skipped, clean, compared - clean, norole))
check("reference circuit agrees with verify.py on every comparable record", mismatched == 0 and compared >= 1500 and clean >= 300 and compared - clean >= 300 and norole >= 200, (mismatched, compared))

print("limits")
big = copy.deepcopy(RECORD)
big["receipts"][1:-1] = [copy.deepcopy(big["receipts"][1])] * 65
try:
    E.encode(big)
    check("more than 64 calls is refused, not truncated", False)
except E.EncodeError:
    check("more than 64 calls is refused, not truncated", True)

print("event decoding")
prog, other = "Prog1111111111111111111111111111111111111111", "Other111111111111111111111111111111111111111"
pk = RECORD["receipts"][0]["body"]["pubkey"]
comp = b"\x07" * 32


def b58d(s):
    return verify.b58decode(s)


def queued(tipx=None, hx=None, n=14, sub=None, c=comp):
    return co.DISC_QUEUED + c + b58d(sub or pk) + bytes.fromhex(tipx or ci["tip"]) + bytes.fromhex(hx or ci["enc_hash"]) + bytes([n])


def verdict(vio=0, chk=14, alw=6, c=comp):
    return co.DISC_VERDICT + c + bytes([vio, chk, alw])


def log(raw):
    return "Program data: " + base64.b64encode(raw).decode()


check("b58 encode/decode round trip", co.b58encode(b58d(pk)) == pk)
ev = co.decode_event(queued())
check("CheckQueued decodes", ev and ev["tip"] == ci["tip"] and ev["submitter"] == pk and ev["n_calls"] == 14 and ev["computation"] == co.b58encode(comp), ev)
ev = co.decode_event(verdict(0, 14, 6))
check("CheckVerdict decodes", ev and (ev["violations"], ev["checked"], ev["allowed"]) == (0, 14, 6), ev)
check("unknown or short data is ignored", co.decode_event(b"\0" * 20) is None and co.decode_event(co.DISC_VERDICT + b"\0") is None)
logs = ["Program %s invoke [1]" % prog, "Program log: Instruction: SubmitRecord", log(queued()),
        "Program %s invoke [2]" % other, log(verdict(9, 9, 9)), "Program %s success" % other,
        "Program %s success" % prog]
got = co.events_from_logs(logs, prog)
check("only the checker program's own events count (a lookalike from another program is ignored)",
      len(got) == 1 and got[0]["event"] == "CheckQueued", got)

print("on-chain decision rules")


def mk(raw, sig, who=pk, slot=1):
    e = co.decode_event(raw)
    return dict(e, signature=sig, slot=slot, block_time=0, fee_payer=who)


Q, V = mk(queued(), "q" * 64), mk(verdict(), "v" * 64, who="Arx")
check("queued + clean verdict -> ACCEPT", co.decide(RECORD, [Q, V])["status"] == "ACCEPT")
check("queued, no verdict -> PENDING", co.decide(RECORD, [Q])["status"] == "PENDING")
check("nothing on chain -> REJECT", co.decide(RECORD, [])["status"] == "REJECT")
check("verdict with a violation -> REJECT", co.decide(RECORD, [Q, mk(verdict(1), "v" * 64)])["status"] == "REJECT")
check("verdict counts that differ from the record -> REJECT", co.decide(RECORD, [Q, mk(verdict(0, 13, 6), "v" * 64)])["status"] == "REJECT")
check("verdict allowed-count mismatch -> REJECT", co.decide(RECORD, [Q, mk(verdict(0, 14, 7), "v" * 64)])["status"] == "REJECT")
other_key = co.b58encode(b"\x09" * 32)
check("queued by someone else -> REJECT", co.decide(RECORD, [mk(queued(sub=other_key), "q" * 64, who=other_key), V])["status"] == "REJECT")
check("fee payer differs from event submitter -> REJECT", co.decide(RECORD, [mk(queued(), "q" * 64, who=other_key), V])["status"] == "REJECT")
check("enc_hash of a different encoding -> REJECT", co.decide(RECORD, [mk(queued(hx="00" * 32), "q" * 64), V])["status"] == "REJECT")
check("verdict for another computation does not count", co.decide(RECORD, [Q, dict(V, computation="Z" * 32)])["status"] == "PENDING")
comp2 = b"\x08" * 32
check("a clean verdict cannot hide a second, violating computation of the same record",
      co.decide(RECORD, [Q, V, mk(queued(c=comp2), "q2" * 32), mk(verdict(2, c=comp2), "v2" * 32)])["status"] == "REJECT")

print("chain scan with a fake RPC")
tx_ok = {"slot": 5, "blockTime": 1, "transaction": {"message": {"accountKeys": [pk, prog]}},
         "meta": {"err": None, "logMessages": ["Program %s invoke [1]" % prog, log(queued()), "Program %s success" % prog]}}
tx_cb = {"slot": 6, "blockTime": 2, "transaction": {"message": {"accountKeys": ["Arx", prog]}},
         "meta": {"err": None, "logMessages": ["Program %s invoke [1]" % prog, log(verdict()), "Program %s success" % prog]}}
tx_bad = {"slot": 7, "blockTime": 3, "transaction": {"message": {"accountKeys": ["Arx", prog]}},
          "meta": {"err": {"InstructionError": [0, "Custom"]}, "logMessages": ["Program %s invoke [1]" % prog, log(verdict(5)), "Program %s success" % prog]}}
TXS = {"s1": tx_ok, "s2": tx_cb, "s3": tx_bad}


def fake_rpc(method, params):
    if method == "getSignaturesForAddress":
        return [] if params[1].get("before") == "s1" else [{"signature": s, "err": None} for s in ("s3", "s2", "s1")]
    if method == "getTransaction":
        return TXS[params[0]]
    raise AssertionError(method)


evs = list(co.program_events(fake_rpc, prog, 50))
check("scan finds both events and skips the failed transaction", sorted(e["event"] for e in evs) == ["CheckQueued", "CheckVerdict"], evs)
check("scan result is accepted end to end", co.decide(RECORD, evs)["status"] == "ACCEPT")

print("command line, offline")
rec_path = os.path.join(tmp, "record.json")
json.dump(RECORD, open(rec_path, "w"))
import subprocess  # noqa: E402
p = subprocess.run([sys.executable, os.path.join(ROOT, "confidential", "check_onchain.py"), rec_path, "--offline"],
                   capture_output=True, text=True)
check("--offline exits 0 and prints the expected chain values", p.returncode == 0 and "enc_hash" in p.stdout, p.stdout[-300:] + p.stderr[-300:])
p = subprocess.run([sys.executable, os.path.join(ROOT, "confidential", "check_onchain.py"), rec_path],
                   capture_output=True, text=True, env=dict(os.environ, VH_CHECKER_PROGRAM=""))
check("without a program id it says so and exits 2", p.returncode == 2 and "no checker program id" in p.stdout, p.stdout[-300:])
forged = copy.deepcopy(RECORD)
next(x for x in forged["receipts"] if x["body"].get("decision") == "deny")["body"]["decision"] = "allow"
json.dump(forged, open(rec_path, "w"))
p = subprocess.run([sys.executable, os.path.join(ROOT, "confidential", "check_onchain.py"), rec_path, "--offline"],
                   capture_output=True, text=True)
check("a forged record is rejected before any chain access", p.returncode == 1, p.stdout[-200:])

print()
print("ALL CHECKS PASSED" if not fails else "FAILED: %s" % fails)
sys.exit(1 if fails else 0)
