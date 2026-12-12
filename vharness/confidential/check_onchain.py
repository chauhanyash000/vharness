#!/usr/bin/env python3
"""
Anyone can run this. Python standard library only, no wallet, no SOL, no keys.
    python3 confidential/check_onchain.py out/record.json --program <CHECKER_PROGRAM_ID>
    python3 confidential/check_onchain.py out/record.json --offline        # no network: show what the chain must say
It accepts a record only if ALL of these hold:
  1. verify.py accepts it (signatures, hash chain, every decision re-derived from the embedded policy, seal).
  2. A CheckQueued event from the checker program on Solana names this record's chain tip and the sha256 of the
     exact integers this script derives from the record, and was submitted by the harness key that signed the record.
  3. The Arcium MPC cluster's callback for that computation reported violations == 0, and its revealed counts
     (calls checked, calls allowed) equal the counts in the record.
If the MPC verdict is missing the script says PENDING. If any matching computation reported a violation it REJECTS.
Exit code: 0 accepted, 1 rejected, 2 could not decide (no program id, RPC error, verdict pending).
What this does NOT establish: that the ciphertext the harness submitted equals the encoding hashed in CheckQueued. The
circuit reveals only counts, so that link is checked only through those counts. See confidential/README.md.
"""
from __future__ import annotations
import argparse
import base64
import hashlib
import json
import os
import sys
from typing import Any, Callable, Dict, Iterator, List, Optional

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
sys.path.insert(0, HERE)
import verify  # noqa: E402
from anchor import DEVNET, rpc as _rpc  # noqa: E402
import encode as enc_mod  # noqa: E402

_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def b58encode(raw: bytes) -> str:
    n = int.from_bytes(raw, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def event_disc(name: str) -> bytes:
    """Anchor event discriminator."""
    return hashlib.sha256(b"event:" + name.encode()).digest()[:8]


DISC_QUEUED, DISC_VERDICT = event_disc("CheckQueued"), event_disc("CheckVerdict")


def decode_event(raw: bytes) -> Optional[Dict[str, Any]]:
    """Borsh layouts, identical to the #[event] structs in arcium/programs/record_checker/src/lib.rs."""
    if raw[:8] == DISC_QUEUED and len(raw) == 8 + 32 * 4 + 1:
        b = raw[8:]
        return {"event": "CheckQueued", "computation": b58encode(b[0:32]), "submitter": b58encode(b[32:64]),
                "tip": b[64:96].hex(), "enc_hash": b[96:128].hex(), "n_calls": b[128]}
    if raw[:8] == DISC_VERDICT and len(raw) == 8 + 32 + 3:
        b = raw[8:]
        return {"event": "CheckVerdict", "computation": b58encode(b[0:32]),
                "violations": b[32], "checked": b[33], "allowed": b[34]}
    return None


def events_from_logs(logs: List[str], program: str) -> List[Dict[str, Any]]:
    """Only 'Program data:' lines written while `program` is the innermost running program count."""
    stack: List[str] = []
    out = []
    for line in logs:
        parts = line.split()
        if len(parts) >= 3 and parts[0] == "Program" and parts[2] == "invoke":
            stack.append(parts[1])
        elif len(parts) >= 3 and parts[0] == "Program" and (parts[2] == "success" or parts[2] == "failed:"):
            if stack:
                stack.pop()
        elif line.startswith("Program data: ") and stack and stack[-1] == program:
            try:
                ev = decode_event(base64.b64decode(line[len("Program data: "):]))
            except Exception:
                ev = None
            if ev:
                out.append(ev)
    return out


def program_events(call: Callable[[str, list], Any], program: str, max_tx: int = 300) -> Iterator[Dict[str, Any]]:
    before, seen = None, 0
    while seen < max_tx:
        opts: Dict[str, Any] = {"limit": min(100, max_tx - seen), "commitment": "confirmed"}
        if before:
            opts["before"] = before
        sigs = call("getSignaturesForAddress", [program, opts])
        if not sigs:
            return
        for s in sigs:
            seen += 1
            before = s["signature"]
            if s.get("err"):
                continue
            tx = call("getTransaction", [s["signature"], {"encoding": "json", "commitment": "confirmed",
                                                          "maxSupportedTransactionVersion": 0}])
            if not tx or (tx.get("meta") or {}).get("err") is not None:
                continue
            payer = tx["transaction"]["message"]["accountKeys"][0]
            for ev in events_from_logs(tx["meta"].get("logMessages") or [], program):
                yield dict(ev, signature=s["signature"], slot=tx.get("slot"), block_time=tx.get("blockTime"),
                           fee_payer=payer)


def decide(record: Dict[str, Any], events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """Pure: match chain events to the record. Returns {status, lines} with status ACCEPT / REJECT / PENDING."""
    head = record["receipts"][0]["body"]
    ci = enc_mod.circuit_input(record)
    want = ci["expected"]
    lines: List[str] = []
    queued = [e for e in events if e["event"] == "CheckQueued" and e["tip"] == ci["tip"]]
    if not queued:
        return {"status": "REJECT", "lines": ["no CheckQueued event on chain names this chain tip (%s…)" % ci["tip"][:12]]}
    good = [e for e in queued if e["enc_hash"] == ci["enc_hash"] and e["n_calls"] == ci["n_calls"]
            and e["submitter"] == head["pubkey"] and e["fee_payer"] == head["pubkey"]]
    if not good:
        for e in queued:
            lines.append("CheckQueued in tx %s… does not match: enc_hash %s, n_calls %s, submitter %s (record key %s)" % (
                e["signature"][:12], "ok" if e["enc_hash"] == ci["enc_hash"] else "DIFFERS",
                e["n_calls"], e["submitter"][:8], head["pubkey"][:8]))
        return {"status": "REJECT", "lines": lines}
    verdicts = {e["computation"]: e for e in events if e["event"] == "CheckVerdict"}
    accepted, pending = [], []
    for q in good:
        v = verdicts.get(q["computation"])
        if v is None:
            pending.append(q)
            continue
        tag = "computation %s…, queued in %s…, verdict in %s… (slot %s)" % (
            q["computation"][:8], q["signature"][:12], v["signature"][:12], v["slot"])
        if v["violations"] != 0:
            return {"status": "REJECT", "lines": ["MPC cluster reported %d violation(s): %s" % (v["violations"], tag)]}
        if v["checked"] != want["checked"] or v["allowed"] != want["allowed"]:
            return {"status": "REJECT", "lines": [
                "verdict counts differ from the record (checked %d vs %d, allowed %d vs %d): %s" % (
                    v["checked"], want["checked"], v["allowed"], want["allowed"], tag)]}
        accepted.append(tag)
    if accepted:
        return {"status": "ACCEPT", "lines": ["MPC verdict 0 violations over %d calls, %d allowed: %s" % (
            want["checked"], want["allowed"], accepted[0])]}
    return {"status": "PENDING", "lines": ["computation queued in %s… has no verdict yet" % pending[0]["signature"][:12]]}


def resolve_program(arg: Optional[str]) -> Optional[str]:
    if arg:
        return arg
    if os.environ.get("VH_CHECKER_PROGRAM"):
        return os.environ["VH_CHECKER_PROGRAM"]
    path = os.path.join(HERE, "deployment.json")
    if os.path.exists(path):
        with open(path) as fh:
            return json.load(fh).get("program_id")
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("record")
    ap.add_argument("--program", help="checker program id (or env VH_CHECKER_PROGRAM, or confidential/deployment.json)")
    ap.add_argument("--rpc", default=os.environ.get("SOLANA_RPC", DEVNET))
    ap.add_argument("--policy", help="policy.json you expect the agent to have run under")
    ap.add_argument("--max-tx", type=int, default=300, help="how many recent program transactions to scan")
    ap.add_argument("--offline", action="store_true", help="run local checks only and print what the chain must show")
    a = ap.parse_args()
    with open(a.record) as fh:
        record = json.load(fh)

    pinned = json.load(open(a.policy)) if a.policy else None
    ok, findings, _ = verify.verify(record, pinned, ROOT, False)
    print("1. local checker (verify.py)")
    for lvl, msg in findings:
        print("   [%s] %s" % (lvl, msg))
    if not ok:
        print("   RESULT: REJECTED")
        return 1

    try:
        ci = enc_mod.circuit_input(record)
    except enc_mod.EncodeError as e:
        print("\ncannot encode this record for the circuit: %s" % e)
        return 2
    w = ci["expected"]
    print("\n2. what the chain must show for this record")
    print("   chain tip     %s" % ci["tip"])
    print("   enc_hash      %s" % ci["enc_hash"])
    print("   submitter     %s" % record["receipts"][0]["body"]["pubkey"])
    print("   MPC verdict   violations=0 checked=%d allowed=%d" % (w["checked"], w["allowed"]))
    if w["violations"]:
        print("   the reference circuit already finds %d violation(s) in this record" % w["violations"])
        return 1
    if a.offline:
        print("\n   --offline: chain not read. RESULT: LOCAL CHECKS ONLY")
        return 0

    program = resolve_program(a.program)
    if not program:
        print("\nno checker program id. Pass --program, or set VH_CHECKER_PROGRAM, or fill confidential/deployment.json.")
        return 2
    print("\n3. Solana (%s), program %s" % (a.rpc, program))
    try:
        events = list(program_events(lambda m, p: _rpc(a.rpc, m, p), program, a.max_tx))
    except Exception as e:
        print("   could not read the chain: %s" % e)
        return 2
    res = decide(record, events)
    for line in res["lines"]:
        print("   " + line)
    print("   RESULT: %s" % {"ACCEPT": "ACCEPTED", "REJECT": "REJECTED", "PENDING": "PENDING"}[res["status"]])
    return {"ACCEPT": 0, "REJECT": 1, "PENDING": 2}[res["status"]]


if __name__ == "__main__":
    sys.exit(main())
