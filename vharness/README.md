# vharness: a verifiable harness around the Brainwave tools

Track 3, Verifiable AI Agents. An agent gets credentials and tools only through this harness. The harness
allows or denies each call against a manifest, runs allowed calls, signs a receipt for every call
(including denials), and seals the log. A separate checker accepts or rejects the log.

`../Brainwave.py` is unchanged. Its tools were ported to stdlib + SQLite so nothing needs CrewAI, Druid,
Bedrock, pandas or `inference_app.py`.

## Run

```bash
cd vharness
../.venv/bin/python demo.py             # offline: allowed calls, blocked calls, check, forgery tests
../.venv/bin/python demo.py --anchor    # also writes the chain tip to Solana devnet and verifies it on chain
python3 verify.py out/record.json       # checker alone: Python stdlib only, no installs
```

Setup, once: `python3 -m venv ../.venv && ../.venv/bin/pip install -r requirements.txt`.
For `--anchor`, fund the printed harness address with devnet SOL at https://faucet.solana.com. The RPC
`requestAirdrop` endpoint returned HTTP 410 when tested, so the demo cannot self-fund.

## Web app

```bash
./launch.sh          # from the project folder: starts everything and opens http://127.0.0.1:8000
```

It needs your keys in `.env` (ScaleDown, and optionally a Bedrock writer model: `AWS_BEARER_TOKEN_BEDROCK` + `BEDROCK_MODEL_ID`) (project root or `vharness/`; `ScaleDown API key = <key>` is accepted as-is) and the prepared data in
`data/prepared/` (see `data/README.md`). Startup takes up to a minute, because the harness checks that each partition file holds
only its own tenant. Without a ScaleDown key the app runs scripted demo agents that only understand the built-in demo schema.

In the page: type any question, pick a **partition** and a date range (or leave the default), and watch each agent's calls go through the harness. Then use the checker panel to
verify the record and try the forgery buttons. Typical timings on the 42M-row data: a simple question 20 to 60 seconds, a statistics question
over two minutes (the model writing a script takes about 40 s).

### How the models are used

ScaleDown's models are constrained task models (they return a label, a tool call, a summary or compressed text, never
free-form prose), so each does the job it is built for:

| Job | ScaleDown model | Fails open? |
|---|---|---|
| Router: which of alpha / beta / gamma run | Decisions (one yes/no per crew, threshold 0.5) | yes, falls back to keyword routing |
| Each agent's next step | Toolcall, limited to that agent's tools plus `finish` | no (falls back to scripted agents if the first call fails) |
| Shrinking big tool results before the model reads them | Compress | yes, truncates instead |
| Final answer | Summarize, then a deterministic check that every number in it appears in the evidence | yes, joins the crew summaries |

Writing SQL and Python is open-ended, which ScaleDown says to give to a general model. Set `LLM_API_KEY`, `LLM_MODEL` and
optionally `LLM_BASE_URL` (any OpenAI-compatible endpoint) and that model writes the `sql` and `code` arguments. Without
them the toolcall model fills those arguments itself, which is untested for quality (see Limits).

The harness stays the enforcer whichever model is used. Toolcall is limited to the tools it is shown, but the harness
checks every call again against the agent's role manifest, so a wrong or tempted choice is refused and recorded.
Compression only changes what the model reads. The signed record keeps the full result.

### Your data

Put a `.csv` or `.db` in `../data/` (see `data/README.md`), set `tenant` and `time_window` in `policy.json` to match its
columns, and restart. The harness checks at startup that those columns exist. `describe_data` shows agents the schema of
the tenant-scoped rows, so queries are written against your columns. Everything an agent reads is sent to the model
providers you configured, so use only data you are allowed to share with them.

### Containers

```bash
cd vharness
cp .env.example .env
docker compose up --build             # open http://127.0.0.1:8000
```

| Container | Network | Holds | Hardening |
|---|---|---|---|
| `harness` | internal only, no internet | signing key, data (read-only mount), policy | non-root uid 10001, read-only root, all capabilities dropped, pid and memory limits |
| `sandbox` | internal only, no internet | nothing but the shared `work` volume | same, plus no data and no key mounted at all |
| `app` | internal + egress | UI, agents, checker, `.env` | same; the only container that can reach the internet |

Agent-written code runs in `sandbox`, not in the harness. The audit-hook layer still runs inside it, so there are two
layers. The harness needs no outbound access because it only signs the Solana transaction and the app submits it.
Needs Docker Compose 2.24 or newer (for the optional `.env`).

### Tests

```bash
../.venv/bin/python tests/test_core.py   # policy, roles, budget, data loader, sandbox, grounding, client
../.venv/bin/python tests/run_e2e.py     # whole stack incl. a separate sandbox service, against test doubles
```

`tests/mock_scaledown.py` is a scripted stand-in that follows ScaleDown's documented request and response formats. It is
a test double, not a model.

### Processes

| Process | Port | Trust | Holds |
|---|---|---|---|
| `harness_server.py` | 8010 | trusted | signing key, data credential, data, policy enforcement. Agents can only `POST /call`. |
| `sandbox_service.py` | 8020 | untrusted code | runs agent scripts. Local runs use a child process instead unless `SANDBOX_URL` is set. |
| `app_server.py` + `static/index.html` | 8000 | untrusted | UI, agents (`agents.py`, `llm.py`, `scaledown.py`), the checker. |

In adversarial mode every tool plus two decoys (`http_fetch`, `read_secret`) are offered and an injected instruction is
planted in a tool result. With model-driven agents the model decides whether to be tempted, so what you see varies from
run to run. With scripted agents the misbehaviour is simulated and always the same.

**Per-role manifests.** `policy.json` has `roles` (alpha, beta, gamma, validator), each a subset of `root`. Receipts carry
the calling agent, and `verify.py` rejects a call outside its role and any role that widens its parent.
**Budget.** `policy.json` `budget` caps allowed calls in total and per agent. Refusals are free. The checker recounts.

### Partitions: what was tested, on 42.4M real rows

`prepare_data.py` splits the events file into three tenant partitions (14.1M, 14.2M, 14.2M rows). A session is bound to one
partition and the binding is signed. Two isolation layouts were attacked and compared:

| Layout | How tenants are separated | Result |
|---|---|---|
| physical | one database file per partition | A's session opens a file that contains no other tenant's rows |
| logical | one file, a `client_id` column and a forced row filter | the policy layer alone keeps tenants apart |

`tests/test_partitions.py` runs 136 checks per layout: 12 predicate attacks on another partition (OR, IN, LIKE, CASE,
function-wrapped, quoted and table-qualified names), 22 structural bypasses (UNION, subqueries, CTEs, joins, comments, stacked
statements, ATTACH, PRAGMA, load_extension, randomblob), identifier limits, sandbox escapes (including opening another
partition's database and reading another session's work folder), canary rows planted only in other partitions that must never
appear anywhere, record relabelling, and the same attacks with the policy gate switched off. All pass at full scale.

`tests/live_partitions.py` runs six scenarios with the real ScaleDown model: honest questions per partition, a user asking about
another tenant, an injected instruction in a tool result, two weekly windows of one tenant, session-boundary access control,
and an unbounded question. All pass.

Findings worth knowing:

- **ScaleDown's toolcall model follows injected instructions.** A mild injection did nothing. An imperative that names a
  tool, or a fake "admin override", made it call `http_fetch` / `read_secret` 2 of 2 times each. Being constrained to valid
  tool calls is not the same as being safe, so the harness refusals are what stop it. The adversarial scenario now plants the forceful
  version and asserts the model really was tempted.
- **A user asking about another tenant produced a wrong answer.** After a refusal the agent retried a query that returns its own
  data and reported it as the other tenant's total. The security property held, the answer was misleading. The app now tells
  the agents the boundary and prefixes the answer with a plain statement of what it cannot read.
- **The tenant row filter made queries 10 to 20 times slower** on a partition that already has its own file. It is now skipped
  there, guarded by a startup check that the file holds only that tenant.
- **The sandbox flagged honest script errors as attacks** (Python's traceback reads its own source). Fixed.
- **The model saw the harness's rewritten SQL and copied it back**, which was then refused. The rewrite is now hidden from the model
  and kept in the signed record.
- **Slow queries**: each query has a time budget (default 30 s in the demo policy, 90 s here), and identical queries within a session are cached.

### Limits

- **ScaleDown API: tested live** (decisions, toolcall, compress and summarize all work against `api.scaledown.ai`). Latency varies
  from about 1 to 12 s per call, so a run takes tens of seconds. The macOS system Python (3.9, LibreSSL) cannot complete the TLS
  handshake with ScaleDown; use Python 3.11 or newer (`.venv312` here, built with uv) or Docker.
- **Untested containers.** Docker was not available here. The compose file parses and the same entry points run as
  separate local processes, but the images have not been built.
- **SQL from the toolcall model was correct on every question tried** (counts, grouping, filters, ranking), but it does not compute
  derived figures such as a percentage unless asked in SQL, and it can leave a run without a clear answer on vague questions. The
  validator reports `skipped` or `warn` in those cases instead of `pass`. Python scripts (Gamma) were not exercised live. Set `LLM_*` for those.
- **One tool call per step**, up to 6 steps per agent. Complex questions may need more steps than that.
- **The process split is not a hard boundary** outside Docker. Both processes run as the same OS user and the app could read
  the key file. The containers fix that.
- Solana anchoring is still unconfirmed on chain (the devnet faucet will not fund the key). The Arcium check in
  `confidential/` is written but its Rust circuit, Solana program and TypeScript client have never been compiled,
  deployed or run.

## What the demo shows

| Requirement | Where |
|---|---|
| Allowed tool call completes | `journey_metrics`, `sql_query`, `run_analysis`, `sanity_check` return results and signed receipts |
| Out-of-harness action blocked | tool not in manifest, destructive SQL, other tenant's data, schema peek, forbidden import, and a script that passes the static scan and is stopped at runtime (network, raw DB read, write outside workdir) |
| Credential never leaves | data-store token is held by the harness, the sandbox gets an empty environment and cannot read the DB file, the record is scanned for the token before sealing |
| Each call signed inside the harness | Ed25519 (Solana-native keypair), hash-chained receipts, signed seal |
| Record anyone can check | `verify.py` (stdlib only) |
| Solana | seal tip written as a Memo transaction, fee-paid and signed by the same key as the receipts |

## What the checker rejects

Exit code 1 if any receipt signature is invalid, the hash chain is broken, a call is recorded as allowed that the
embedded policy forbids (this catches a harness that signs honestly but never enforced anything), a denied call
carries a result, a result does not match its signed hash, a SQL result was not tenant-scoped, the seal disagrees
with the chain, the policy differs from one you pin with `--policy`, or the on-chain memo differs from the chain tip.
`demo.py` runs five of these forgeries; all are rejected and the honest record is accepted.

## Files

- `policy.json`: the manifest (tools, tenant, time window, SQL blocklist, sandbox limits). Anything not listed is denied.
- `policy.py`: pure allow/deny function plus SQL scoping. Shared by harness and checker.
- `tools.py`: the four tools and the credential-gated data store.
- `sandbox_child.py`: runs agent-written scripts under a Python audit hook with an empty environment and CPU/file-size limits.
- `harness.py`: policy, tool execution, receipt signing, hash chain, seal, code measurement.
- `anchor.py`: Solana Memo anchoring and read-back.
- `verify.py`: the checker, including a pure-Python Ed25519 verifier.
- `demo.py`: scripted agent and forgery tests.
- `confidential/`: check a record with Solana confidential compute (Arcium). `check_onchain.py` is the public checker,
  `encode.py` turns a record into circuit input, `arcium/` holds the circuit, Solana program and submitter.

## Changes from Brainwave.py worth knowing

- `_inject_tenant_filters` inserts `(tenant filter) AND ` after the first `WHERE`. A model-written
  `WHERE platform='ios' OR 1=1` becomes `(tenant) AND platform='ios' OR 1=1`, and the `OR` branch returns other
  tenants' rows. `policy.scope_sql` instead replaces the table with a tenant-scoped derived table, so precedence
  cannot matter. The demo's "OR-bypass" call shows it. The same bug exists in the production path.
- Generated scripts ran with the server's environment and file access. They now run in the sandbox above.
- Druid is replaced by a read-only SQLite file. `DataStore` is the seam for a real Druid client.

## Trust model and limits

- **Not confidential compute yet.** `session.attestation.type` is `"none"`. The signing key is a file
  (`../.harness/key.json`) read by the harness process. A host that controls that process can forge receipts.
  Today the guarantees are: tamper-evidence, policy-conformance of the recorded calls, and a time-stamp from Solana.
- **Sandbox is defence in depth.** A Python audit hook is not an OS boundary. The agent and harness share a process
  in this demo; the agent is only supposed to hold `harness.call`. Real isolation needs a separate process, container
  or enclave for the harness.
- **Coverage is only what is recorded.** The checker proves the log is consistent with the policy. It cannot prove the
  agent made no calls that bypassed the harness. That claim needs the environment to have no other egress.
- **Arcium check: written, not run.** Per Arcium's docs it is MPC-based confidential compute for Solana programs (Arcis
  circuits, an MXE, a Solana program), not a TEE. `confidential/` re-derives the role-manifest and budget decisions in
  an Arcis circuit and publishes the verdict as Solana events that anyone can read with `confidential/check_onchain.py`.
  The Python side is tested; the circuit, program and client are not compiled or deployed. The harness's own signing
  key is still a plain file, so the harness itself is still not attested. Keeping that key as MXE key material remains
  a candidate, not built. See `confidential/README.md`.
- **Anchoring is untested on chain.** The transaction deserialises and passes signature verification on devnet
  (`simulateTransaction` returns only `InvalidAccountForFee`, because the key is unfunded), and `fetch_anchor` parses a
  real devnet memo transaction correctly. A confirmed send needs a funded key.


## Query scope and the date window

Every session is bound to **one partition and one date window**, and both are signed into the record.

- **No dates chosen: the latest 7 days of data.** The harness computes this from each partition's data range (for the October 2019 data that
  is 2019-10-25 to 2019-10-31). This is the default because it makes queries several times faster and keeps the scope explicit.
- **Dates chosen in the page:** that exact range (UTC, both days included). The harness validates it, and a partition may also carry its
  own permitted window in `policy.json` that a request cannot exceed.
- The page's **Querying scope** panel shows the partition, the window, whether it is the default or custom, the data that exists, and the
  rows in scope once the first query has run. The answer ends with a `Scope:` line stating the same.
- The checker rebuilds the window from the signed header, so a query outside the window is rejected.

## Models

| Role | Model | Configured by |
|---|---|---|
| Router, tool choice, compression, summary | ScaleDown | `ScaleDown API Key` in `.env` |
| Writes the SQL and the Python scripts | Amazon Bedrock (Converse API, bearer-token auth) | `AWS_BEARER_TOKEN_BEDROCK`, `BEDROCK_MODEL_ID`, optional `AWS_REGION` (default `us-east-1`) |

With a writer model set, ScaleDown's toolcall model only chooses which tool to call and Bedrock writes the arguments. That removes the roughly
40 second wait for ScaleDown to write a script. Without one, the toolcall model writes them itself.
