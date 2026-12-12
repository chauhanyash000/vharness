"""
The harness: the only thing the agent talks to.

  agent --call(tool, args)--> [ policy check -> tool (credential used here) -> sign receipt ] --> result

* The Ed25519 signing key (a Solana-native keypair) and the data-store credential live here, never in
  anything the agent or its sandboxed scripts can reach.
* EVERY call is recorded and signed, including denied ones. A denial is evidence the harness refused.
* Receipts form a hash chain, so a receipt cannot be dropped, reordered or edited without detection.
* seal() signs the chain head. anchor.py then writes that head to Solana.
"""
from __future__ import annotations

import hashlib
import json
import os
import platform
import sys
import threading
import time
from typing import Any, Dict, List, Optional

from solders.keypair import Keypair

from policy import Policy, canon, sha256_hex
from tools import TOOLS, Ctx, DataStore

HERE = os.path.dirname(os.path.abspath(__file__))
ZERO = "0" * 64
MEASURED_FILES = ["policy.py", "tools.py", "harness.py", "sandbox_child.py"]
FORMAT = "verifiable-harness/1"


def measure(src_dir: str = HERE) -> str:
    """Hash of the code that enforces the policy. Verifiers can recompute it from the repo."""
    h = hashlib.sha256()
    for name in MEASURED_FILES:
        with open(os.path.join(src_dir, name), "rb") as fh:
            h.update(name.encode() + b"\0" + hashlib.sha256(fh.read()).digest())
    return h.hexdigest()


def load_or_create_keypair(path: str) -> Keypair:
    """Solana CLI keypair file format (JSON array of 64 bytes)."""
    if os.path.exists(path):
        with open(path) as fh:
            return Keypair.from_bytes(bytes(json.load(fh)))
    kp = Keypair()
    os.makedirs(os.path.dirname(path), exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        json.dump(list(bytes(kp)), fh)
    return kp


class Harness:
    def __init__(self, policy: Policy, store: DataStore, token: str, keypair: Keypair, workdir: str):
        problems = policy.role_problems()
        if problems:
            raise ValueError("invalid role manifests: " + "; ".join(problems))
        self.policy = policy
        self._kp = keypair
        self._token = token
        self.pubkey = str(keypair.pubkey())
        self._ctx = Ctx(policy, store, token, workdir)
        self._lock = threading.Lock()
        self._receipts: List[Dict[str, Any]] = []
        self._prev = ZERO
        self._seq = 0
        self._sealed = False
        self._allowed_total = 0
        self._allowed_by = {}
        self._append({
            "type": "session", "format": FORMAT, "pubkey": self.pubkey, "partition": policy.partition,
            "window": policy.requested_window,
            "policy": policy.doc, "policy_hash": policy.hash, "measurement": measure(),
            "environment": {"python": sys.version.split()[0], "platform": platform.platform()},
            # Honest label: nothing here is hardware- or MPC-attested yet. See README "Trust model".
            "attestation": {"type": "none", "note": "software-only harness; signing key held in-process"},
            "credential": {"name": "datastore", "fingerprint": sha256_hex(token.encode())[:16]},
        })

    # ── agent-facing API ──────────────────────────────────────────────────────────────────────
    def call(self, tool: str, args: Any, agent: Optional[str] = None) -> Dict[str, Any]:
        with self._lock:
            if self._sealed:
                raise RuntimeError("harness is sealed")
            try:
                canon(args)
                allow, reason = self.policy.evaluate(tool, args, agent)
                if allow:
                    over = self.policy.budget_reason(self._allowed_total, self._allowed_by.get(agent, 0))
                    if over:
                        allow, reason = False, over
            except (ValueError, TypeError):
                allow, reason = False, "args_not_canonical_json"
            result: Optional[Dict[str, Any]] = None
            outcome = "denied"
            if allow:
                try:
                    raw = TOOLS[tool](self._ctx, args)
                    outcome = raw.pop("_outcome", "ok")
                    result = raw
                except Exception as e:  # tool failure is still a signed, recorded outcome
                    outcome, result = "error", {"error": "%s: %s" % (type(e).__name__, str(e)[:300])}
                result = self._clean(result)
            body = {
                "type": "call", "agent": agent, "tool": tool, "args": args, "args_hash": sha256_hex(canon(args)),
                "decision": "allow" if allow else "deny", "reason": reason, "outcome": outcome,
                "result": result, "result_hash": sha256_hex(canon(result)) if result is not None else None,
            }
            if allow:
                self._allowed_total += 1
                self._allowed_by[agent] = self._allowed_by.get(agent, 0) + 1
            rhash = self._append(body)
            return {"allowed": allow, "outcome": outcome, "reason": reason, "result": result,
                    "receipt": rhash[:12], "seq": self._seq - 1, "agent": agent, "tool": tool, "args": args}

    def seal(self) -> Dict[str, Any]:
        with self._lock:
            calls = [r for r in self._receipts if r["body"]["type"] == "call"]
            head = self._prev
            self._append({"type": "seal", "calls": len(calls), "head": head})
            self._sealed = True
            record = {"format": FORMAT, "receipts": self._receipts, "anchor": None}
            self._assert_no_secret(record)
            return record

    @property
    def keypair(self) -> Keypair:
        """anchor.py signs the Solana transaction with the same key that signed the receipts."""
        return self._kp

    # ── internals ─────────────────────────────────────────────────────────────────────────────
    def _clean(self, result: Dict[str, Any]) -> Dict[str, Any]:
        """JSON-normalise and redact the credential if a tool ever echoed it. Works on parsed values, never on JSON text."""
        def walk(x):
            if isinstance(x, str):
                # A token under 8 characters would shred ordinary text; real credentials here are 32 hex characters.
                return x.replace(self._token, "[REDACTED]") if len(self._token) >= 8 and self._token in x else x
            if isinstance(x, dict):
                return {walk(str(k)): walk(v) for k, v in x.items()}
            if isinstance(x, (list, tuple)):
                return [walk(v) for v in x]
            return x
        return walk(json.loads(json.dumps(result, default=str, allow_nan=False)))

    def _append(self, body: Dict[str, Any]) -> str:
        body = dict(body, seq=self._seq, ts=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), prev=self._prev)
        sig = self._kp.sign_message(canon(body))
        receipt = {"body": body, "sig": str(sig)}
        receipt["hash"] = sha256_hex(canon(body) + bytes(sig))
        self._receipts.append(receipt)
        self._prev = receipt["hash"]
        self._seq += 1
        return receipt["hash"]

    def _assert_no_secret(self, record: Dict[str, Any]) -> None:
        if self._token in json.dumps(record):
            raise RuntimeError("credential leaked into record")
