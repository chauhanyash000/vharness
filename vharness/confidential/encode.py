#!/usr/bin/env python3
"""
Turn a sealed vharness record into the fixed-size integer input of the Arcis circuit
(arcium/encrypted-ixs/check_record.rs), and run a bit-exact Python mirror of that circuit.
Python standard library only. Used by:
  * the submitter (arcium/client/submit.ts reads the JSON this writes)
  * the public checker (check_onchain.py recomputes the expected values from the record it was handed)
    python3 confidential/encode.py out/record.json                 # print the encoding and the reference verdict
    python3 confidential/encode.py out/record.json --out input.json # also write the circuit input for submit.ts
What the circuit decides, per call, from integers only:
    expected_allow = role_may_call(agent, tool) AND arguments_ok AND within_budget
    violation      = recorded_decision != expected_allow
`arguments_ok` is computed HERE with the same policy.py the checker uses (SQL gates, code scan are string
logic and cannot run in MPC). The circuit therefore re-derives the role-manifest and budget decisions, and takes
the argument-gate result as given. SQL text, code and tool results never enter the encoding.
"""
from __future__ import annotations
import argparse
import hashlib
import json
import os
import struct
import sys
from typing import Any, Dict, List, Tuple

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from policy import Policy  # noqa: E402  (pure module shared with the harness and the checker)

# These must equal the constants in arcium/encrypted-ixs/check_record.rs.
MAX_CALLS = 64
WORDS = 4
CALLS_PER_WORD = 16
SLOTS = 8                 # roles and tools each get 8 slots. Slot 7 is reserved for "unknown".
UNKNOWN = SLOTS - 1
ENC_VERSION = b"vh-conf/1"


class EncodeError(ValueError):
    pass


def _calls(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    receipts = record.get("receipts") or []
    if len(receipts) < 2 or receipts[0]["body"].get("type") != "session":
        raise EncodeError("not a verifiable-harness/1 record")
    return [r["body"] for r in receipts[1:-1] if r["body"].get("type") == "call"]


def tip(record: Dict[str, Any]) -> str:
    """Hex hash of the last receipt (the seal). This is what anchor.py writes to Solana."""
    return record["receipts"][-1]["hash"]


def encode(record: Dict[str, Any]) -> Dict[str, Any]:
    head = record["receipts"][0]["body"]
    policy = Policy(head["policy"], head.get("partition"))
    calls = _calls(record)
    if len(calls) > MAX_CALLS:
        raise EncodeError("record has %d calls; this circuit handles at most %d" % (len(calls), MAX_CALLS))

    tools = sorted(policy.tools)
    if len(tools) > UNKNOWN:
        raise EncodeError("policy has %d tools; at most %d fit" % (len(tools), UNKNOWN))
    tool_idx = {t: i for i, t in enumerate(tools)}

    perm_rows: Dict[int, List[int]] = {}
    if policy.roles is not None:
        names = sorted(policy.roles)
        if len(names) > UNKNOWN:
            raise EncodeError("policy has %d roles; at most %d fit" % (len(names), UNKNOWN))
        role_idx = {n: i for i, n in enumerate(names)}
        for n, i in role_idx.items():
            perm_rows[i] = [tool_idx[t] for t in policy.roles[n].get("tools", []) if t in tool_idx]
    else:
        # No roles: any agent may call any manifest tool, but the per-agent budget still counts per agent name.
        try:
            seen = sorted({c.get("agent") for c in calls}, key=lambda x: (x is None, str(x)))
        except TypeError:
            raise EncodeError("an agent field is not a plain value")
        if len(seen) > UNKNOWN:
            raise EncodeError("%d distinct agents; at most %d fit" % (len(seen), UNKNOWN))
        role_idx = {n: i for i, n in enumerate(seen)}
        for i in role_idx.values():
            perm_rows[i] = list(range(len(tools)))

    # arguments_ok = policy.evaluate with the role check switched off (the circuit does the role check).
    args_policy = Policy(head["policy"], head.get("partition"))
    args_policy.roles = None

    words = [0] * WORDS
    for n, b in enumerate(calls):
        tool = tool_idx.get(b.get("tool"), UNKNOWN)
        agent = role_idx.get(b.get("agent"), UNKNOWN)
        try:
            args_ok = 1 if args_policy.evaluate(b.get("tool"), b.get("args"), None)[0] else 0
        except Exception:
            args_ok = 0
        allow = 1 if b.get("decision") == "allow" else 0
        code = tool | (agent << 3) | (args_ok << 6) | (allow << 7)
        words[n // CALLS_PER_WORD] |= code << (8 * (n % CALLS_PER_WORD))

    perm = 0
    for r, ts in perm_rows.items():
        for t in ts:
            perm |= 1 << (r * SLOTS + t)

    budget = policy.doc.get("budget") or {}
    max_total = min(255, budget["max_calls"]) if budget.get("max_calls") is not None else 255
    max_agent = min(255, budget["max_calls_per_agent"]) if budget.get("max_calls_per_agent") is not None else 255
    meta = len(calls) | (max_total << 8) | (max_agent << 16)

    return {"calls": words, "perm": perm, "meta": meta, "n_calls": len(calls)}


def enc_hash(enc: Dict[str, Any]) -> str:
    """sha256 over the exact integers fed to the circuit. Published on chain next to the verdict."""
    blob = ENC_VERSION
    for w in enc["calls"]:
        blob += w.to_bytes(16, "little")
    blob += struct.pack("<QI", enc["perm"], enc["meta"])
    return hashlib.sha256(blob).hexdigest()


def reference_check(enc: Dict[str, Any]) -> Tuple[int, int, int]:
    """Line-for-line mirror of check_record.rs. Returns (violations, checked, allowed)."""
    meta = enc["meta"]
    n_calls, max_total, max_agent = meta & 0xFF, (meta >> 8) & 0xFF, (meta >> 16) & 0xFF
    perm_bits = [(enc["perm"] >> j) & 1 == 1 for j in range(64)]
    violations = checked = allowed_total = 0
    by_agent = [0] * SLOTS
    for w in range(WORDS):
        rest = enc["calls"][w]
        for k in range(CALLS_PER_WORD):
            code = rest & 0xFF
            rest >>= 8
            active = n_calls > w * CALLS_PER_WORD + k
            tool, agent = code & 7, (code >> 3) & 7
            args_ok, rec_allow = (code >> 6) & 1 == 1, (code >> 7) & 1 == 1
            perm_ok = perm_bits[agent * SLOTS + tool]
            over = allowed_total >= max_total or by_agent[agent] >= max_agent
            expected = perm_ok and args_ok and not over
            violations += int(active and expected != rec_allow)
            checked += int(active)
            counted = active and rec_allow
            allowed_total += int(counted)
            by_agent[agent] += int(counted)
    return violations, checked, allowed_total


def circuit_input(record: Dict[str, Any]) -> Dict[str, Any]:
    """What arcium/client/submit.ts consumes. Big integers are decimal strings so JSON keeps them exact."""
    enc = encode(record)
    v, c, a = reference_check(enc)
    return {
        "calls": [str(w) for w in enc["calls"]], "perm": str(enc["perm"]), "meta": str(enc["meta"]),
        "n_calls": enc["n_calls"], "tip": tip(record), "enc_hash": enc_hash(enc),
        "expected": {"violations": v, "checked": c, "allowed": a},
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("record")
    ap.add_argument("--out", help="write the circuit input JSON here (for arcium/client/submit.ts)")
    a = ap.parse_args()
    with open(a.record) as fh:
        record = json.load(fh)
    try:
        ci = circuit_input(record)
    except EncodeError as e:
        print("cannot encode: %s" % e)
        return 2
    print("calls encoded      : %d (of %d slots)" % (ci["n_calls"], MAX_CALLS))
    print("chain tip          : %s" % ci["tip"])
    print("encoding sha256    : %s" % ci["enc_hash"])
    e = ci["expected"]
    print("reference verdict  : violations=%d checked=%d allowed=%d  -> %s" % (
        e["violations"], e["checked"], e["allowed"], "CONFORMS" if e["violations"] == 0 else "VIOLATES"))
    if a.out:
        with open(a.out, "w") as fh:
            json.dump(ci, fh, indent=1)
        print("wrote %s" % a.out)
    return 0 if e["violations"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
