"""
Anchor the sealed record on Solana: one Memo-program transaction, fee-paid and signed by the harness key,
whose memo is the chain tip. Anyone can then check that the record they were handed is the one the
harness committed to, at a time the harness could not backdate.
"""
from __future__ import annotations

import base64
import json
import time
import urllib.request
from typing import Any, Dict, Optional

MEMO_PROGRAM = "MemoSq4gqABAXKb96qnH8TysNcWxMyWCqXgDLGmfcHr"
DEVNET = "https://api.devnet.solana.com"


def memo_for(record: Dict[str, Any]) -> str:
    last = record["receipts"][-1]
    return "vh1:%d:%s" % (len(record["receipts"]), last["hash"])


def rpc(url: str, method: str, params: list) -> Any:
    req = urllib.request.Request(
        url, data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode(),
        headers={"content-type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        out = json.load(resp)
    if "error" in out:
        raise RuntimeError("%s: %s" % (method, out["error"]))
    return out["result"]


def _balance(url: str, pubkey: str) -> int:
    return rpc(url, "getBalance", [pubkey, {"commitment": "confirmed"}])["value"]


def _wait(url: str, sig: str, timeout: int = 60) -> None:
    end = time.time() + timeout
    while time.time() < end:
        st = rpc(url, "getSignatureStatuses", [[sig]])["value"][0]
        if st and st.get("err"):
            raise RuntimeError("transaction failed: %s" % st["err"])
        if st and st.get("confirmationStatus") in ("confirmed", "finalized"):
            return
        time.sleep(1.5)
    raise TimeoutError("transaction not confirmed in %ss" % timeout)


def build_signed_tx(keypair, memo: str, blockhash: str) -> bytes:
    """Runs where the key lives (the harness). Needs no network: the caller supplies a recent blockhash."""
    from solders.hash import Hash
    from solders.instruction import AccountMeta, Instruction
    from solders.message import Message
    from solders.pubkey import Pubkey
    from solders.transaction import Transaction

    ix = Instruction(Pubkey.from_string(MEMO_PROGRAM), memo.encode(), [AccountMeta(keypair.pubkey(), True, True)])
    msg = Message.new_with_blockhash([ix], keypair.pubkey(), Hash.from_string(blockhash))
    return bytes(Transaction([keypair], msg, Hash.from_string(blockhash)))


def latest_blockhash(url: str) -> str:
    return rpc(url, "getLatestBlockhash", [{"commitment": "confirmed"}])["value"]["blockhash"]


def ensure_funds(url: str, pubkey: str, airdrop: bool = True) -> None:
    """Stdlib only; runs where the network is (the app)."""
    if _balance(url, pubkey) >= 20_000:
        return
    if not (airdrop and "devnet" in url):
        raise RuntimeError("harness key %s has no SOL for the anchor fee" % pubkey)
    try:
        _wait(url, rpc(url, "requestAirdrop", [pubkey, 1_000_000_000]))
    except Exception as e:
        raise RuntimeError("devnet airdrop failed (%s). Fund %s at https://faucet.solana.com and retry." % (e, pubkey))


def submit(url: str, raw_tx: bytes, memo: str) -> Dict[str, Any]:
    """Send a transaction that was signed elsewhere, wait for confirmation, return the anchor description."""
    sig = rpc(url, "sendTransaction", [base64.b64encode(raw_tx).decode(), {"encoding": "base64"}])
    _wait(url, sig)
    info = rpc(url, "getTransaction", [sig, {"encoding": "json", "commitment": "confirmed",
                                               "maxSupportedTransactionVersion": 0}])
    return {"network": "devnet" if "devnet" in url else url, "rpc": url, "signature": sig, "memo": memo,
            "slot": info.get("slot"), "block_time": info.get("blockTime")}


def anchor(record: Dict[str, Any], keypair, url: str = DEVNET, airdrop: bool = True) -> Dict[str, Any]:
    from solders.hash import Hash
    from solders.instruction import AccountMeta, Instruction
    from solders.message import Message
    from solders.pubkey import Pubkey
    from solders.transaction import Transaction

    pub = str(keypair.pubkey())
    if _balance(url, pub) < 20_000:
        if not (airdrop and "devnet" in url):
            raise RuntimeError("harness key %s has no SOL for the anchor fee" % pub)
        try:
            _wait(url, rpc(url, "requestAirdrop", [pub, 1_000_000_000]))
        except Exception as e:
            raise RuntimeError("devnet airdrop failed (%s). Fund %s at https://faucet.solana.com and retry." % (e, pub))
    memo = memo_for(record)
    ix = Instruction(Pubkey.from_string(MEMO_PROGRAM), memo.encode(), [AccountMeta(keypair.pubkey(), True, True)])
    bh = rpc(url, "getLatestBlockhash", [{"commitment": "confirmed"}])["value"]["blockhash"]
    msg = Message.new_with_blockhash([ix], keypair.pubkey(), Hash.from_string(bh))
    tx = Transaction([keypair], msg, Hash.from_string(bh))
    sig = rpc(url, "sendTransaction", [base64.b64encode(bytes(tx)).decode(), {"encoding": "base64"}])
    _wait(url, sig)
    info = rpc(url, "getTransaction", [sig, {"encoding": "json", "commitment": "confirmed",
                                               "maxSupportedTransactionVersion": 0}])
    out = {"network": "devnet" if "devnet" in url else url, "rpc": url, "signature": sig, "memo": memo,
           "slot": info.get("slot"), "block_time": info.get("blockTime")}
    record["anchor"] = out
    return out


def fetch_anchor(url: str, signature: str) -> Optional[Dict[str, Any]]:
    """Read back (fee payer, memo text, error, slot) for a signature. No signing library needed."""
    tx = rpc(url, "getTransaction", [signature, {"encoding": "jsonParsed", "commitment": "confirmed",
                                                  "maxSupportedTransactionVersion": 0}])
    if tx is None:
        return None
    msg = tx["transaction"]["message"]
    memo = next((i.get("parsed") for i in msg["instructions"] if i.get("program") == "spl-memo"), None)
    payer = next((k["pubkey"] for k in msg["accountKeys"] if k.get("signer")), None)
    return {"memo": memo, "fee_payer": payer, "err": tx["meta"]["err"], "slot": tx["slot"]}
