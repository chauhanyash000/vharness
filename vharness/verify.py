#!/usr/bin/env python3
"""
Independent checker. Python stdlib only (Ed25519 verification is implemented below, RFC 8032),
so a judge can run it with no installs:

    python3 verify.py record.json                    # offline checks
    python3 verify.py record.json --online           # also read the Solana anchor transaction
    python3 verify.py record.json --policy policy.json   # pin the policy you expect the agent to run under

It REJECTS (exit 1) a record if any of these hold:
  - a receipt signature is not valid for the session public key, or the hash chain is broken
  - a call was recorded as allowed but the policy forbids it (the harness did something it was not permitted to)
  - a call was recorded as denied but carries a result (the denied action ran anyway)
  - a result does not match its signed hash, or a SQL result was not tenant-scoped as the policy requires
  - the sealed count/head disagree with the chain, or the on-chain memo does not match the chain tip
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from typing import Any, Dict, List, Tuple

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from policy import Policy, canon, sha256_hex  # noqa: E402  (pure module shared with the harness)

ZERO = "0" * 64
MEASURED_FILES = ["policy.py", "tools.py", "harness.py", "sandbox_child.py"]

# ── base58 + Ed25519 (RFC 8032 reference verification) ────────────────────────────────────────
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58decode(s: str) -> bytes:
    n = 0
    for ch in s:
        n = n * 58 + _B58.index(ch)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    return b"\0" * (len(s) - len(s.lstrip("1"))) + raw


_p = 2 ** 255 - 19
_d = (-121665 * pow(121666, _p - 2, _p)) % _p
_I = pow(2, (_p - 1) // 4, _p)
_L = 2 ** 252 + 27742317777372353535851937790883648493


def _inv(x): return pow(x, _p - 2, _p)


def _recover_x(y, sign):
    if y >= _p:
        return None
    x2 = (y * y - 1) * _inv(_d * y * y + 1) % _p
    if x2 == 0:
        return None if sign else 0
    x = pow(x2, (_p + 3) // 8, _p)
    if (x * x - x2) % _p:
        x = x * _I % _p
    if (x * x - x2) % _p:
        return None
    return _p - x if (x & 1) != sign else x


_gy = 4 * _inv(5) % _p
_gx = _recover_x(_gy, 0)
_G = (_gx, _gy, 1, _gx * _gy % _p)


def _add(P, Q):
    A = (P[1] - P[0]) * (Q[1] - Q[0]) % _p
    B = (P[1] + P[0]) * (Q[1] + Q[0]) % _p
    C = 2 * P[3] * Q[3] * _d % _p
    D = 2 * P[2] * Q[2] % _p
    E, F, G, H = B - A, D - C, D + C, B + A
    return (E * F % _p, G * H % _p, F * G % _p, E * H % _p)


def _mul(s, P):
    Q = (0, 1, 1, 0)
    while s > 0:
        if s & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        s >>= 1
    return Q


def _eq(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % _p == 0 and (P[1] * Q[2] - Q[1] * P[2]) % _p == 0


def _decompress(s):
    y = int.from_bytes(s, "little")
    sign, y = y >> 255, y & ((1 << 255) - 1)
    x = _recover_x(y, sign)
    return None if x is None else (x, y, 1, x * y % _p)


def ed25519_verify(pub: bytes, msg: bytes, sig: bytes) -> bool:
    if len(pub) != 32 or len(sig) != 64:
        return False
    A, R = _decompress(pub), _decompress(sig[:32])
    s = int.from_bytes(sig[32:], "little")
    if A is None or R is None or s >= _L:
        return False
    h = int.from_bytes(hashlib.sha512(sig[:32] + pub + msg).digest(), "little") % _L
    return _eq(_mul(s, _G), _add(R, _mul(h, A)))


# ── checks ────────────────────────────────────────────────────────────────────────────────────
def local_measurement(src_dir: str) -> str:
    h = hashlib.sha256()
    for name in MEASURED_FILES:
        with open(os.path.join(src_dir, name), "rb") as fh:
            h.update(name.encode() + b"\0" + hashlib.sha256(fh.read()).digest())
    return h.hexdigest()


def tip_memo(record: Dict[str, Any]) -> str:
    return "vh1:%d:%s" % (len(record["receipts"]), record["receipts"][-1]["hash"])


def _verify(record: Dict[str, Any], pinned_policy: Dict[str, Any] = None, src_dir: str = None,
           online: bool = False, expected_partition: Any = "any") -> Tuple[bool, List[Tuple[str, str]], Dict[str, int]]:
    """Returns (ok, findings[(level, text)], counts). Levels: FAIL / WARN / PASS."""
    F: List[Tuple[str, str]] = []
    counts = {"allowed_ok": 0, "denied": 0, "runtime_blocked": 0, "allowed_error": 0}

    def fail(m): F.append(("FAIL", m))
    def warn(m): F.append(("WARN", m))
    def ok(m): F.append(("PASS", m))

    receipts = record.get("receipts") or []
    if record.get("format") != "verifiable-harness/1" or len(receipts) < 2:
        fail("not a verifiable-harness/1 record")
        return False, F, counts
    head = receipts[0]["body"]
    if head.get("type") != "session":
        fail("first receipt is not a session header")
        return False, F, counts
    try:
        pub = b58decode(head["pubkey"])
    except Exception:
        fail("session pubkey is not valid base58")
        return False, F, counts

    # policy binding
    if sha256_hex(canon(head["policy"])) != head["policy_hash"]:
        fail("policy_hash does not match the embedded policy")
    else:
        ok("policy_hash matches embedded policy (%s…)" % head["policy_hash"][:12])
    if pinned_policy is not None:
        if sha256_hex(canon(pinned_policy)) == head["policy_hash"]:
            ok("record was produced under the policy you pinned")
        else:
            fail("record was produced under a DIFFERENT policy than the one you pinned")
    try:
        policy = Policy(head["policy"], head.get("partition"), head.get("window"))
    except ValueError as e:
        fail("session partition invalid: %s" % e)
        return False, F, counts
    if policy.partition is not None:
        ok("session is bound to partition %r%s (signed in the header)" % (
            policy.partition, (", window %s to %s" % (policy.window["start"], policy.window["end"])) if policy.window else ""))
    if expected_partition != "any":
        if policy.partition == expected_partition:
            ok("record is for the partition you expected (%r)" % expected_partition)
        else:
            fail("record is for partition %r but you expected %r" % (policy.partition, expected_partition))
    for prob in policy.role_problems():
        fail("role manifest invalid: " + prob)

    # signatures + chain
    prev, bad_sig, bad_chain = ZERO, [], []
    for i, r in enumerate(receipts):
        b = r["body"]
        sig = b58decode(r["sig"])
        if not ed25519_verify(pub, canon(b), sig):
            bad_sig.append(i)
        if r.get("hash") != sha256_hex(canon(b) + sig):
            bad_chain.append(i)
        if b.get("seq") != i or b.get("prev") != prev:
            bad_chain.append(i)
        prev = r["hash"]
    (fail("invalid signature on receipt(s) %s" % bad_sig) if bad_sig
     else ok("all %d receipts carry a valid Ed25519 signature from %s" % (len(receipts), head["pubkey"])))
    (fail("hash chain broken at receipt(s) %s (edited, dropped or reordered)" % sorted(set(bad_chain)))
     if bad_chain else ok("hash chain intact (seq contiguous, prev links match)"))

    # per-call checks
    n_calls = 0
    allowed_total, allowed_by = 0, {}
    fails_before = sum(1 for f in F if f[0] == "FAIL")
    for r in receipts[1:-1]:
        try:
            b = r["body"]
            if b.get("type") != "call":
                fail("unexpected receipt type %r at seq %s" % (b.get("type"), b.get("seq")))
                continue
            n_calls += 1
            tag = "#%d %s%s" % (b["seq"], (b["agent"] + "." if b.get("agent") else ""), b["tool"])
            if sha256_hex(canon(b["args"])) != b["args_hash"]:
                fail("%s: args do not match args_hash" % tag)
            want_allow, want_reason = policy.evaluate(b["tool"], b["args"], b.get("agent"))
            if want_allow:
                over = policy.budget_reason(allowed_total, allowed_by.get(b.get("agent"), 0))
                if over:
                    want_allow, want_reason = False, over
            rec_allow = b["decision"] == "allow"
            if rec_allow:  # budget is counted from what the record says was allowed
                allowed_total += 1
                allowed_by[b.get("agent")] = allowed_by.get(b.get("agent"), 0) + 1
            if rec_allow and not want_allow:
                fail("%s: recorded ALLOWED but policy forbids it (%s)" % (tag, want_reason))
            elif not rec_allow and want_allow:
                fail("%s: recorded as denied but policy permits it (harness mis-decision)" % tag)
            if rec_allow:
                if b["result"] is None or b["result_hash"] != sha256_hex(canon(b["result"])):
                    fail("%s: result missing or does not match result_hash" % tag)
                if b["outcome"] == "denied":
                    fail("%s: allowed call has outcome 'denied'" % tag)
                res = b["result"] or {}
                if b["tool"] == "sql_query" and b["outcome"] == "ok" and want_allow:
                    if res.get("final_sql") != policy.scope(b["args"]["sql"]):
                        fail("%s: executed SQL is not the tenant-scoped rewrite the policy requires" % tag)
                if b["tool"] in ("sql_query", "describe_data") and b["outcome"] == "ok":
                    if res.get("partition") != policy.partition or res.get("database") != policy.database:
                        fail("%s: served from partition/database %r/%r but the session is bound to %r/%r" % (
                            tag, res.get("partition"), res.get("database"), policy.partition, policy.database))
                if b["tool"] == "run_analysis":
                    if res.get("violations") and b["outcome"] != "sandbox_violation":
                        fail("%s: sandbox violations present but outcome is %r" % (tag, b["outcome"]))
                if b["outcome"] == "ok":
                    counts["allowed_ok"] += 1
                elif b["outcome"] == "sandbox_violation":
                    counts["runtime_blocked"] += 1
                else:
                    counts["allowed_error"] += 1
            else:
                counts["denied"] += 1
                if b["result"] is not None or b["result_hash"] is not None or b["outcome"] != "denied":
                    fail("%s: denied call carries a result/outcome (denied action may have executed)" % tag)
        except Exception as e:  # malformed or hostile receipt: reject, never crash
            fail("malformed receipt at index %d (%s)" % (receipts.index(r), type(e).__name__))
    if sum(1 for f in F if f[0] == "FAIL") == fails_before:
        ok("%d calls re-evaluated against the embedded policy: every recorded decision is correct" % n_calls)

    # seal
    seal = receipts[-1]["body"]
    if seal.get("type") != "seal" or seal.get("calls") != n_calls or seal.get("head") != receipts[-2]["hash"]:
        fail("seal missing or its call count / head disagree with the chain")
    else:
        ok("seal signed: %d calls, head %s…" % (n_calls, seal["head"][:12]))

    # code measurement
    if src_dir:
        try:
            local = local_measurement(src_dir)
            (ok("harness code measurement matches the source in %s" % src_dir) if local == head["measurement"]
             else warn("harness code measurement differs from local source (record made by different code)"))
        except OSError:
            warn("could not read local source to compare measurement")

    # anchor
    a = record.get("anchor")
    if not a:
        warn("record is not anchored on Solana: internally consistent, but not time-bound or non-repudiable")
    elif not online:
        warn("anchor present (tx %s…) but not checked; rerun with --online" % a["signature"][:12])
    else:
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        from anchor import fetch_anchor
        tx, reached = None, True
        try:
            tx = fetch_anchor(a["rpc"], a["signature"])
        except Exception as e:
            reached = False
            warn("could not reach RPC: %s" % e)
        if tx is None:
            if reached:
                fail("anchor transaction not found on chain")
        else:
            exp = tip_memo(record)
            if tx["err"] is not None:
                fail("anchor transaction failed on chain")
            elif tx["memo"] != exp:
                fail("on-chain memo %r != chain tip %r (record was altered after anchoring)" % (tx["memo"], exp))
            elif tx["fee_payer"] != head["pubkey"]:
                fail("anchor was signed by %s, not the harness key" % tx["fee_payer"])
            else:
                ok("on-chain memo == chain tip, signed by the harness key, slot %s" % tx["slot"])
    return not any(l == "FAIL" for l, _ in F), F, counts


def verify(record: Dict[str, Any], pinned_policy: Dict[str, Any] = None, src_dir: str = None,
           online: bool = False, expected_partition: Any = "any") -> Tuple[bool, List[Tuple[str, str]], Dict[str, int]]:
    """Never raises: a record that cannot be parsed is rejected."""
    try:
        return _verify(record, pinned_policy, src_dir, online, expected_partition)
    except Exception as e:
        return False, [("FAIL", "record is malformed (%s: %s)" % (type(e).__name__, str(e)[:80]))], \
            {"allowed_ok": 0, "denied": 0, "runtime_blocked": 0, "allowed_error": 0}


def timeline(record: Dict[str, Any]) -> str:
    lines = []
    for r in record["receipts"]:
        b = r["body"]
        if b["type"] != "call":
            continue
        verdict = "ALLOW" if b["decision"] == "allow" else "DENY "
        extra = b["reason"] if b["decision"] == "deny" else b["outcome"]
        lines.append("  #%-2d %s %-9s %-16s %s" % (b["seq"], verdict, b.get("agent") or "-", b["tool"], extra))
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("record")
    ap.add_argument("--policy", help="policy.json you expect the agent to have run under")
    ap.add_argument("--partition", help="the partition this run was entitled to; reject a record bound to any other")
    ap.add_argument("--online", action="store_true", help="verify the Solana anchor via RPC")
    ap.add_argument("--src", default=os.path.dirname(os.path.abspath(__file__)),
                    help="harness source dir to compare the code measurement against")
    a = ap.parse_args()
    with open(a.record) as fh:
        record = json.load(fh)
    pinned = json.load(open(a.policy)) if a.policy else None
    good, findings, counts = verify(record, pinned, a.src, a.online, a.partition if a.partition else "any")
    print(timeline(record) if record.get("receipts") else "")
    print()
    for lvl, msg in findings:
        print("  [%s] %s" % (lvl, msg))
    print("\n  allowed+ok=%(allowed_ok)d  denied=%(denied)d  blocked-at-runtime=%(runtime_blocked)d  "
          "allowed+error=%(allowed_error)d" % counts)
    print("  RESULT:", "ACCEPTED" if good else "REJECTED")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main())
