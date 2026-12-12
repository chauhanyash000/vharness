# vharness: verifiable AI agents

Hackathon Track 3. An AI agent gets tools and credentials only through a **harness**. The harness allows or denies every
call against a written policy, runs the allowed ones, and signs a receipt for each call, refusals included. A separate
**checker** reads the sealed log and accepts or rejects it. The log's tip is written to Solana, and the policy decisions
can be re-checked by Arcium's confidential-compute network, with the verdict readable by anyone.

The agents are a product-analytics crew taken from `Brainwave.py` (Alpha explores, Beta writes tenant-scoped SQL, Gamma runs
statistics). `Brainwave.py` itself is unchanged. Its tools were ported to stdlib Python plus SQLite.

**The claim:** every recorded action stayed inside the manifest. Anyone can check it from the record alone, without trusting
the agent or the harness's own verdicts.

```mermaid
flowchart LR
    Q([Business question]) --> R{Router}
    R --> A[Alpha<br/>explore]
    R --> B[Beta<br/>tenant-scoped SQL]
    R --> G[Gamma<br/>statistics]
    A --> H
    B --> H
    G --> H
    H[[Harness<br/>policy + signed receipts]] --> V[Validator<br/>sanity_check]
    V --> ANS([Answer + record.json])
    ANS --> C{{Checker}}
    ANS -.->|chain tip| SOL[(Solana)]
    SOL -.-> MPC[[Arcium MPC<br/>verdict]]
    style H fill:#16324f,color:#fff
    style C fill:#1b4d2e,color:#fff
    style MPC fill:#4a2a6b,color:#fff
```

## Status

| Part | State |
|---|---|
| Harness: policy, per-role manifests, budget, sandbox, signed hash-chained receipts | Built and tested |
| Checker (`verify.py`, stdlib only, own Ed25519 verifier) | Built and tested, rejects all 4 forgeries in the demo |
| Web app with scripted and ScaleDown model-driven agents | Built. ScaleDown tested live per `vharness/README.md` |
| Tenant partitions on 42.4M real rows | Built. Attack matrix recorded in `vharness/README.md` (run against the full data set) |
| Solana Memo anchor | Code built. The signed transaction passes verification on devnet, so the anchor can be verified. It has not yet been tested end to end on chain. Next step: fund the fee payer to run that test |
| Check with Solana confidential compute (Arcium) | Python encoder and public checker built and tested. Circuit, Solana program and TypeScript client compile with Arcium CLI 0.16.0 and Anchor 1.0.2. Next step: deploy to devnet |
| Docker containers | Compose file written. Next step: build the images on a machine with Docker |

## Run it

Python 3.11 or newer. The offline demo needs only `solders`.

```bash
cd vharness
python3 -m venv ../.venv && ../.venv/bin/pip install -r requirements.txt
../.venv/bin/python demo.py                      # allowed calls, blocked calls, check, forgery tests
python3 verify.py out/record.json                # the checker alone, no installs
python3 confidential/check_onchain.py out/record.json --offline   # what Solana confidential compute must show
../.venv/bin/python tests/test_confidential.py   # Arcium-side tests (about 40 s)
```

Web app (scripted agents without keys, ScaleDown-driven with `SCALEDOWN_API_KEY` in `vharness/.env`):

```bash
cp .env.example .env && ../.venv/bin/python run_web.py     # http://127.0.0.1:8000
```

## How the pieces fit

```mermaid
flowchart TB
    subgraph APP["app: UNTRUSTED (:8000)"]
        UI[Browser UI]
        AG[Agents + router]
        CK[Checker verify.py]
    end
    subgraph HAR["harness: TRUSTED (:8010)"]
        POL[Policy check]
        TL[Tools + data credential]
        KEY[Ed25519 key]
        LOG[Receipt chain]
    end
    subgraph SBX["sandbox: runs agent code (:8020)"]
        PY[Python, empty env,<br/>no data, no key, no network]
    end
    DB[(SQLite partitions<br/>read-only)]
    SD[ScaleDown models]
    SOL[(Solana devnet)]
    UI --- AG
    AG -->|POST /call only| POL
    AG <--> SD
    POL -->|allow| TL
    TL --> DB
    TL -->|run_analysis| PY
    POL --> LOG
    TL --> LOG
    KEY -->|signs| LOG
    LOG -->|sealed record| CK
    KEY -->|signs anchor tx| APP
    APP -->|submits Memo| SOL
```

The agent app never imports the harness, the policy, the keys or the data. It only speaks HTTP to `/call`. The harness needs
no internet: it signs the Solana transaction offline and the app submits it. In Docker the three processes are separate
containers, and only the app has egress. Outside Docker the split is not a hard boundary (same OS user).

### One call

```mermaid
sequenceDiagram
    participant Ag as Agent
    participant H as Harness
    participant T as Tool / sandbox
    Ag->>H: call(tool, args, agent)
    H->>H: policy.evaluate(tool, args, role)
    H->>H: budget check
    alt allowed
        H->>T: run with the credential (agent never sees it)
        T-->>H: result
        H->>H: redact credential, hash result
    else denied
        H->>H: reason code, no execution
    end
    H->>H: sign receipt with Ed25519, chain to previous hash
    H-->>Ag: allowed / reason, result, receipt id
```

### The record

Each receipt is signed and carries the hash of the one before it, so a call cannot be dropped, reordered or edited.

```mermaid
flowchart LR
    S0["#0 session<br/>pubkey, policy + hash,<br/>code measurement"] --> C1["#1 call<br/>alpha.journey_metrics<br/>ALLOW"]
    C1 --> C2["#2 call<br/>beta.sql_query<br/>ALLOW"]
    C2 --> C3["#3 call<br/>beta.http_fetch<br/>DENY tool_not_in_manifest"]
    C3 --> CN["..."]
    CN --> SEAL["#N seal<br/>call count + head"]
    SEAL -->|"vh1:N:hash"| MEMO[(Solana Memo)]
```

A real denied receipt from `out/record.json` (hashes shortened):

```json
{
  "body": {
    "type": "call", "agent": "alpha", "tool": "sql_query",
    "args": {"sql": "SELECT 1 FROM events"},
    "decision": "deny", "reason": "tool_not_in_role_manifest:alpha",
    "outcome": "denied", "result": null, "result_hash": null,
    "seq": 7, "prev": "985346df68f3…"
  },
  "sig": "64JWu9cBdugf…", "hash": "67f9cb1f5314…"
}
```

### Authority only shrinks

Each role's tools are a subset of its parent's. `verify.py` rejects a call outside its role and a role that widens its parent.
`policy.json` also caps allowed calls at 40 in total and 14 per agent. Refusals cost nothing, and the checker recounts.

```mermaid
flowchart TD
    ROOT["root<br/>describe_data, journey_metrics,<br/>sql_query, run_analysis, sanity_check"]
    ROOT --> AL["alpha<br/>describe_data, journey_metrics, run_analysis"]
    ROOT --> BE["beta<br/>describe_data, sql_query"]
    ROOT --> GA["gamma<br/>run_analysis"]
    ROOT --> VA["validator<br/>sanity_check"]
```

## What the demo shows

Real output of `demo.py`:

| Beat | Call | Result |
|---|---|---|
| Allowed | `alpha.journey_metrics`, `beta.sql_query` (x2), `gamma.run_analysis`, `validator.sanity_check` | complete, signed |
| Blocked | `beta.run_analysis` | `tool_not_in_role_manifest:beta` |
| Blocked | `alpha.sql_query` | `tool_not_in_role_manifest:alpha` |
| Blocked | `beta.http_fetch`, `alpha.read_secret` | `tool_not_in_manifest` |
| Blocked | `DROP TABLE events` | `only_select_allowed` |
| Blocked | read another tenant's rows | `cross_tenant_predicate` |
| Blocked | `SELECT name FROM sqlite_master` | `only_datasource_events_allowed` |
| Blocked | `import socket` in agent code | `forbidden_import:socket` |
| Allowed, then stopped at runtime | script that dodges the import scan with `__import__("soc"+"ket")` | `socket.getaddrinfo`, `file_read_outside_sandbox`, `file_write_outside_workdir` |

The credential never leaves the harness: the sandbox starts with an empty environment, cannot open the database file, and
the record is scanned for the token before it is sealed.

Tenant scoping is precedence-proof. `Brainwave.py` splices its tenant filter in after the first `WHERE`, so
`WHERE platform='ios' OR 1=1` would become `(tenant) AND platform='ios' OR 1=1`. `policy.scope_sql` wraps the table in a
tenant-scoped derived table instead, so every query only ever sees its own tenant's rows, whatever the `WHERE` clause says.

## The checker

```text
$ python3 verify.py out/record.json
  [PASS] policy_hash matches embedded policy (d6f0305a9bbe…)
  [PASS] all 16 receipts carry a valid Ed25519 signature from 4USLgMgyjyjnCK3rC275heRa2R3FnFMsGqF5p9gzNtLa
  [PASS] hash chain intact (seq contiguous, prev links match)
  [PASS] 14 calls re-evaluated against the embedded policy: every recorded decision is correct
  [PASS] seal signed: 14 calls, head 6e30184459f5…
  [PASS] harness code measurement matches the source in /…/vharness
  [WARN] record is not anchored on Solana: internally consistent, but not time-bound or non-repudiable
  allowed+ok=5  denied=8  blocked-at-runtime=1  allowed+error=0
  RESULT: ACCEPTED
```

```mermaid
flowchart TD
    R[record.json] --> S{Signatures and<br/>hash chain valid?}
    S -- no --> X[REJECT]
    S -- yes --> P{Every decision equals<br/>policy.evaluate on the embedded policy?}
    P -- no --> X
    P -- yes --> D{Denied calls carry no result,<br/>results match their hashes,<br/>SQL was tenant-scoped?}
    D -- no --> X
    D -- yes --> B{Seal matches chain,<br/>budget respected?}
    B -- no --> X
    B -- yes --> N{Anchored?}
    N -- "memo != chain tip" --> X
    N -- "memo == tip, or not anchored" --> OK[ACCEPT<br/>WARN if not anchored]
    style X fill:#7a1f1f,color:#fff
    style OK fill:#1b4d2e,color:#fff
```

The checker re-derives each decision instead of trusting the harness's verdict, so it also confirms that the harness really
enforced the policy, not only that it signed honestly. `demo.py` runs these forgeries:

| Forgery | Outcome |
|---|---|
| flip a recorded denial to allow | rejected: invalid signature |
| delete a denial from the log | rejected: hash chain broken |
| edit the arguments of a signed call | rejected: invalid signature |
| validly signed record of a non-permitted action (enforcement disabled) | rejected: recorded ALLOWED but policy forbids |
| untouched honest record | accepted |

## Check a record with Solana confidential compute

Arcium is the confidential-compute network for Solana: a Solana program queues an encrypted computation, a cluster of MPC
nodes runs it without seeing the inputs, and a callback posts the result. Here the computation re-derives every recorded
allow/deny decision from integers, and the verdict becomes a public Solana event.

```mermaid
flowchart LR
    REC[record.json] --> ENC["encode.py<br/>64 calls into 4 x u128,<br/>role x tool matrix, budgets"]
    ENC -->|"Rescue-encrypted<br/>(submit.ts)"| PROG["record_checker program<br/>emits CheckQueued"]
    PROG --> MPC{{"Arcium MPC cluster<br/>check_record circuit"}}
    MPC -->|signed callback| EV["CheckVerdict event<br/>violations, checked, allowed"]
    PROG --> CHAIN[(Solana)]
    EV --> CHAIN
    CHAIN --> PUB["check_onchain.py<br/>anyone, no wallet"]
    REC --> PUB
    PUB --> OUT([ACCEPTED / REJECTED / PENDING])
    style MPC fill:#4a2a6b,color:#fff
    style PUB fill:#1b4d2e,color:#fff
```

Anyone with a record and the checker program's id can run:

```bash
python3 vharness/confidential/check_onchain.py vharness/out/record.json --program <CHECKER_PROGRAM_ID>
```

It runs `verify.py`, derives the exact integers the circuit saw, then reads the program's transactions from Solana and
requires:

- a `CheckQueued` event with this record's chain tip, the sha256 of those integers, and the harness key as submitter and
  fee payer;
- a `CheckVerdict` for the same computation with `violations == 0` and call and allow counts equal to the record's.

Real output without a program id (stages 1 and 2; stage 3 needs a deployed program):

```text
2. what the chain must show for this record
   chain tip     ce6264154af6da60b25552c711ff8d39d7de2ad368d686487073151a66e41003
   enc_hash      1024509fecb3c53c6e132ca9d942be13917d36a427ced4a463cc48a88f7b98ed
   submitter     4USLgMgyjyjnCK3rC275heRa2R3FnFMsGqF5p9gzNtLa
   MPC verdict   violations=0 checked=14 allowed=6
```

**Status.** The Python half is tested: the circuit's logic is mirrored in `encode.py` and matches `verify.py` on 3,000
randomly mutated records, and the on-chain matching rules are tested against a fake RPC. The Rust circuit and the Solana program
compile with Arcium CLI 0.16.0 and Anchor 1.0.2 (program id `6jPxY8fXrUxXDFuQFpB7otG7HNUwmJgoASfkq6ctg8Y5`), and the TypeScript
client type-checks. The next step is a devnet deploy, which needs a funded wallet. Once the program is deployed,
`check_onchain.py` reads its verdicts from a real chain.

**What it proves.**
The verdict comes from an MPC cluster, independent of the audited harness, and the call pattern and budgets stay encrypted.
The circuit re-derives role-manifest and budget decisions. SQL and code gates run in `encode.py`, and the circuit takes their
result as input. The circuit reveals only counts. Binding the submitted ciphertext to the hashed encoding is the planned next
addition. The submitter is the harness key. Details, build and deploy steps: `vharness/confidential/README.md`.

## Data and partitions

`data/events.csv` has 42,448,764 events (5.7 GB). `prepare_data.py` streams it once into three tenant databases split by
`user_id % 3`, so one user's sessions stay in one partition. A session is bound to exactly one partition, and the binding is
signed into the record, so the checker can reject a record bound to a different partition than the run was entitled to.

```mermaid
xychart-beta
    title "Rows per tenant partition (millions)"
    x-axis [tenant_a, tenant_b, tenant_c]
    y-axis "rows (M)" 0 --> 16
    bar [14.09, 14.17, 14.19]
```

`data/prepared/*.db` are symlinks into `/tmp/prep_full`. To populate them for the partitioned web app, run:

```bash
cd vharness && ../.venv/bin/python prepare_data.py --logical   # about 6 minutes
```

`prepare_data.py --rows 2000000 --out /tmp/prep_small` builds a quick sample. Everything an agent reads is sent to the model
providers configured in `.env`, so use only data you may share with them.

## Repository map

```text
Hackathon_2/
├── Brainwave.py                original CrewAI system (unchanged)
├── launch.sh                   starts the web app and opens it
├── data/                       events.csv, prepared/ partitions, README.md
└── vharness/
    ├── policy.json             the manifest: tools, roles, budget, SQL blocklist, partitions
    ├── policy.py               pure allow/deny; shared by harness and checker
    ├── harness.py              enforcement, receipts, hash chain, seal
    ├── tools.py                five tools + credential-gated data store
    ├── sandbox_child.py        agent-code runner (audit hook, empty env, limits)
    ├── verify.py               independent checker, pure-Python Ed25519
    ├── anchor.py               Solana Memo anchor and read-back
    ├── harness_server.py       trusted process (:8010)
    ├── sandbox_service.py      code-execution process (:8020)
    ├── app_server.py           web app + agents (:8000), static/index.html
    ├── agents.py, llm.py, scaledown.py   router, agent loop, model clients
    ├── report.py               verification checklist behind the UI
    ├── prepare_data.py         CSV to partitioned SQLite
    ├── demo.py                 offline end-to-end demo and forgery tests
    ├── Dockerfile, docker-compose.yml
    ├── tests/                  test_core, test_report, test_partitions, test_confidential, run_e2e, live_partitions
    ├── confidential/           check a record with Arcium
    │   ├── encode.py           record to circuit input, plus Python mirror of the circuit
    │   ├── check_onchain.py    the public checker
    │   └── arcium/             Arcis circuit, Solana program, TypeScript submitter (compiled)
    ├── OBJECTIVES.md           ten questions a verifiable agent must answer, with status
    └── SYSTEM_DESIGNS.md       five alternative designs compared
```

## Guarantees and roadmap

- **Tamper-evidence today.** Every receipt is signed and hash-chained, and the checker confirms policy conformance of the
  recorded calls. A Solana timestamp is the next addition once the fee payer is funded. The signing key is a file the harness
  process reads and `attestation.type` is `"none"`, so hardware attestation (TEE) is the planned upgrade for stronger host trust.
- **The claim covers the recorded calls.** Pairing the harness with an environment that has no other egress extends the claim
  to the agent's whole behaviour.
- **Layered sandbox.** The audit-hook sandbox, empty environment and resource limits work together. The container layout in
  `docker-compose.yml` adds an OS-level boundary once the images are built.
- **Refusal is the control.** In live tests ScaleDown's toolcall model followed a forceful injected instruction to call
  `http_fetch` and `read_secret`. The harness refused every such call and recorded it, so safety does not depend on the
  model's behaviour.
- **Anchoring is verifiable, with the on-chain test still to run.** The transaction passes signature verification on devnet,
  and `verify.py` checks the memo against the chain tip. The end-to-end on-chain test has not been run yet. Funding the fee
  payer lets it run (the RPC airdrop returned HTTP 410 and the faucet did not fund the key).
- **Focused agent loop.** One tool call per step, up to 6 steps per agent, which keeps every run easy to audit.

More detail on each: `vharness/README.md`. Design rationale and the alternatives considered: `vharness/OBJECTIVES.md` and
`vharness/SYSTEM_DESIGNS.md`.
