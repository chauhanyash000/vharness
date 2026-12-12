# Checking a record with Solana confidential compute (Arcium)

Arcium is the confidential-compute network for Solana. A Solana program queues an encrypted computation, a cluster of
MPC nodes runs it without seeing the inputs, and a callback writes the result back to Solana.

Here the computation re-derives, from integers only, whether every recorded allow/deny decision was correct. The verdict
is published as a Solana event that anyone can read with no wallet and no SOL.

| Piece | File | Status |
|---|---|---|
| Record to circuit input, plus a Python mirror of the circuit | `encode.py` | Built. Tested against `verify.py` on 3,000 mutated records. |
| Public checker anyone can run | `check_onchain.py` | Built. Tested against a fake RPC. Never run against a live chain. |
| Arcis circuit | `arcium/encrypted-ixs/check_record.rs` | Compiled with Arcium CLI 0.16.0 (`arcium build`). |
| Solana (MXE) program | `arcium/programs/record_checker/src/lib.rs` | Compiled with Anchor 1.0.2 (487 KB .so, IDL generated). Deploy is the next step. |
| Submitter | `arcium/client/submit.ts` | Type-checks with `tsc`. Runs once the program is deployed. |

The three Arcium files build with Arcium CLI 0.16.0, Anchor 1.0.2, Solana CLI 3.1.10 and Node 22, on x86_64 Linux. The
program id is `6jPxY8fXrUxXDFuQFpB7otG7HNUwmJgoASfkq6ctg8Y5`. The next step is deploying to devnet, which needs a devnet
wallet with about 6 SOL. `deployment.json` gets the program id once the deploy completes.

## Check a record (anyone)

```bash
cd vharness
python3 confidential/check_onchain.py out/record.json --program <CHECKER_PROGRAM_ID>
```

Python standard library only. It runs three stages:

1. `verify.py`: signatures, hash chain, every decision re-derived from the embedded policy.
2. It derives the exact integers the circuit sees and prints what the chain must show.
3. It reads the checker program's transactions on Solana and requires a matching `CheckQueued` event and a clean
   `CheckVerdict` event.

Exit code: `0` accepted, `1` rejected, `2` could not decide (no program id, RPC error, verdict still pending).

Without a program id you can still see the first two stages:

```bash
python3 confidential/check_onchain.py out/record.json --offline
```

## What the chain must show

```mermaid
sequenceDiagram
    autonumber
    participant H as Harness key
    participant P as record_checker program
    participant A as Arcium MPC cluster
    participant V as Anyone (check_onchain.py)
    H->>P: submit_record(ciphertexts, tip, enc_hash, n_calls)
    P-->>V: event CheckQueued(computation, submitter, tip, enc_hash, n_calls)
    P->>A: queue_computation(check_record)
    A->>A: run circuit on encrypted input
    A->>P: callback(signed output)
    P-->>V: event CheckVerdict(computation, violations, checked, allowed)
    V->>V: recompute enc_hash and counts from the record, compare
```

`check_onchain.py` accepts only when all of these hold:

- A `CheckQueued` event names the record's chain tip (the same value `anchor.py` writes in its Memo).
- Its `enc_hash` equals the sha256 of the integers derived from the record you hold, and `n_calls` matches.
- `submitter` and the transaction fee payer both equal the harness public key that signed the record.
- A `CheckVerdict` for the same computation reports `violations == 0`, `checked == n_calls`, and `allowed` equal to the
  number of calls the record says were allowed.
- Both events were emitted by the pinned program (the script tracks the CPI call stack in the logs, so a look-alike event
  from another program is ignored) in transactions that succeeded.

If any matching computation reports a violation the record is rejected, even if another one is clean.

## What the circuit decides

For each call, from integers only:

```
expected_allow = role_may_call(role, tool)  AND  arguments_ok  AND  within_budget
violation      = recorded_decision != expected_allow
```

```mermaid
flowchart LR
    R[record.json] --> E[encode.py]
    E -->|tool slot, role slot, arguments_ok, decision| W["4 x u128 words<br/>16 calls each"]
    E -->|role x tool bits| M["u64 permission matrix"]
    E -->|n_calls, budgets| T["u32 meta"]
    W --> C
    M --> C
    T --> C
    C{{"check_record circuit<br/>(Arcium MPC, inputs encrypted)"}} --> O["revealed: violations,<br/>checked, allowed"]
```

- Role manifest and budget are re-derived inside the circuit, including the per-role budget counters.
- `arguments_ok` is computed by `encode.py` with `policy.py`, because SQL and code scanning is string logic that does not
  fit in a fixed circuit. The circuit takes it as given.
- Limits: 64 calls, 7 tools, 7 roles per record. A larger record is refused, not truncated. Raise `WORDS` in the circuit and
  `MAX_CALLS` in `encode.py` together, and re-test the transaction size (Solana caps a transaction at 1,232 bytes).
- Signatures, the hash chain and the seal are **not** checked in the circuit. `verify.py` does those, locally.

`encode.py::reference_check` mirrors the circuit line for line. `tests/test_confidential.py` runs it against `verify.py` on
3,000 randomly mutated records (about 1,000 conforming, 2,000 violating, 400 without roles, many with tight budgets) and
requires the violation counts to be identical. Breaking the per-role budget term in the mirror makes that test fail.

## What this gives you, and what it does not

What it gives you:

- The verdict comes from an MPC cluster, not from the harness being audited.
- The call pattern, the permission matrix and the budgets stay encrypted. Only three counts become public.
- SQL text, code, and tool results never enter the circuit, so they are never on chain.
- The result is a public, timestamped Solana event that anyone can read and compare against a record.

What it does not give you:

- **No proof that the submitted ciphertext equals the encoding hashed in `CheckQueued`.** The circuit reveals only counts,
  so the check ties the two together only through `checked` and `allowed`. A harness that submitted different ciphertext
  with the same two counts would not be caught. Closing this needs the circuit to hash its own input and reveal the digest
  (Arcis provides `SHA3_256`), and `enc_hash` to become that SHA3 digest. Not built.
- **The submitter is the harness key.** The check shows "an MPC cluster confirmed the encoding the harness submitted
  conforms", not "an independent party built the encoding". The extra assurance over `verify.py` alone is that the
  decision logic runs outside the audited process.
- **Program identity is your input.** `--program` is trusted. Pin the program id and the circuit hash
  (`build/check_record.hash`) from a source you trust.
- **Privacy is narrow.** The record you hand to `check_onchain.py` is plaintext. This does not hide the record from the
  checker. It keeps the decision data off public chain state and out of any single party's hands during the check.
- **Argument gates are not in the circuit.** See above.

## Build, deploy and submit (Arcium toolchain required)

Prerequisites: Rust, Solana CLI, Anchor, Docker and the Arcium CLI (`arcup`). See
<https://docs.arcium.com/developers/installation>.

```bash
# Run from the repository root (the folder that holds vharness/ and .harness/).
# 1. Scaffold a project, then drop in the three files
arcium init record-checker && cd record-checker
cp ../vharness/confidential/arcium/encrypted-ixs/check_record.rs encrypted-ixs/src/lib.rs    # check the generated layout
cp ../vharness/confidential/arcium/programs/record_checker/src/lib.rs programs/record_checker/src/lib.rs
cp ../vharness/confidential/arcium/client/submit.ts tests/submit.ts

# 2. Build, then fix any compiler errors (expect a few: this code has not been compiled)
arcium build

# 3. Deploy to devnet (cluster offset 456). Use a dedicated RPC; public RPCs drop deployment transactions.
arcium deploy --cluster-offset 456 --recovery-set-size 4 \
  --keypair-path ~/.config/solana/id.json --rpc-url <devnet-rpc>

# 4. Initialise the computation definition once. Copy the generated tests/ helper for add_together and rename it
#    to init_check_record_comp_def.

# 5. Submit a record, signing as the harness key (it must pay and sign, or check_onchain.py will reject)
python3 ../vharness/confidential/encode.py ../vharness/out/record.json --out circuit_input.json
ANCHOR_PROVIDER_URL=<devnet-rpc> ANCHOR_WALLET=../.harness/key.json CLUSTER_OFFSET=456 \
  npx ts-node tests/submit.ts circuit_input.json

# 6. Publish the program id so others can check
#    edit vharness/confidential/deployment.json, or tell people to pass --program
```

The harness key needs devnet SOL, and funding it is the open blocker for this project. The repo's own notes say the RPC
`requestAirdrop` call returned HTTP 410 and the web faucet (<https://faucet.solana.com>) did not fund the key, so the
existing Memo anchor has not been confirmed on chain either. Fund the key (or use a different payer for deployment and
a funded harness key for `submit.ts`) before step 5.

## Tests

```bash
cd vharness
../.venv312/bin/python tests/test_confidential.py   # about 40 s, mostly the 3,000-record comparison
```

It covers the encoding, circuit-versus-checker equivalence, event decoding (including look-alike events from other
programs), every accept/reject/pending rule, a scan against a fake RPC, and the command line. It does not cover the Rust
circuit, the Solana program or the TypeScript client.
