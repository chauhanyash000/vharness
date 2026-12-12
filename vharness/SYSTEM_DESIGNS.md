# Alternative system designs for the Track 3 product-analytics harness

Source: *AI Agents: The Definitive Guide*, whole book. References are to the book's own chapter, example (Ex.), table
and figure numbers.

Starting point: Brainwave is a hierarchy. A classifier routes a business question to Alpha (exploration), Beta
(tenant-scoped SQL) and Gamma (statistics). Each crew ends with a validator, and a global validator merges the results.
All five designs below keep that hierarchy as the central idea and differ in how the authority, evidence and
verification are built around it.

## 1. The problems every design must solve

These are the ten points from `OBJECTIVES.md`, restated with a "done when" test.

| # | Problem | Done when |
|---|---|---|
| P1 | State the claim and the threat model | The proof claim is one sentence and says what it does not cover. |
| P2 | Decide which tools each agent may call | A default-deny manifest exists per role and is published. |
| P3 | Decide under what conditions an allowed tool may run | Arguments, budget, order and approval are checked per call. |
| P4 | Contain agent-written code | Code runs where it cannot reach host files, network or processes. |
| P5 | Keep credentials out of agent reach | No agent, prompt or sandbox ever holds a secret. |
| P6 | Record what happened, signed from inside the boundary | Every call and every refusal has a signed, chained record. |
| P7 | Let someone else decide the record is valid | A separate checker rejects out-of-policy actions without trusting the harness. |
| P8 | Publish the record and use Solana confidential compute | The record's commitment is on Solana and a confidential verifier is named. |
| P9 | Demonstrate it | An allowed call completes, an out-of-harness call is blocked, the record verifies. |
| P10 | State the limits | Residual risks are listed, not hidden. |

## 2. What the book offers for each problem

| # | Techniques in the book | Where |
|---|---|---|
| P1 | Rogue agent defined as one that stays inside its permissions but drifts. Layered threat model (organization, model, orchestration, tool, memory, infrastructure) with CIA mapping. OWASP ASI Top 10 as a checklist (ASI02 tool misuse, ASI03 privilege abuse, ASI05 code execution, ASI07 inter-agent messages, ASI08 cascades, ASI10 rogue agents). | Ch. 6 intro; Ch. 12, Tables 12-1 to 12-4; Ch. 8, Table 8-3 |
| P2 | Default-deny `ToolPolicy` list. MCP servers as the governance boundary, with typed input and output. Tool availability separated from tool policy. Superstate guards inherited by substates in a hierarchical state machine. Supervisor routing constrained to a `Literal` of allowed workers. | Ch. 6, Ex. 6-1; Ch. 5, Ex. 5-11, deep agents; Ch. 1, Fig. 1-3; Ch. 2, Ex. 2-22 |
| P3 | `governed_call` gauntlet (policy, discovered-tool allowlist, budget, argument validator). Phase separation of discovery and execution. Human approval by interrupt. Budget fuse and turn fuse. Pydantic gates and Instructor retries. Trust-aware scanning of tool output. | Ch. 6, Ex. 6-1 to 6-4; Ch. 7, Ex. 7-3; Ch. 5, Table 5-3; Ch. 12, Ex. 12-1 to 12-9 |
| P4 | Isolation layers: capability-scoped interpreter, container, cloud sandbox, microVM. Non-root Docker with one writable root. Ephemeral per-run sandboxes. Governed execution as an external service. | Ch. 6, Table 6-4, Ex. 6-5 to 6-13 |
| P5 | Secrets resolved on the host, never inside the interpreter. API keys kept behind the API boundary. Synthetic canary secret to test for leaks. Encrypted checkpoint serializer. Redaction rules defined before tracing. | Ch. 6, Ex. 6-13, Fig. 6-3; Ch. 12, Ex. 12-10; Ch. 10, Ex. 10-11; Ch. 7 |
| P6 | Governance decisions as first-class artifacts (`policy_decision`, `tool_call_log`, `approval_log`, `budget_stats`). Policy and schema hashed and pinned at run start, carried on every record. Checkpoint after every turn and time-travel inspection. Traces including blocked attempts. | Ch. 6, Table 6-1; Ch. 5, Ex. 5-5, 5-8; Ch. 7, Ex. 7-4; Ch. 8, Ex. 8-10 |
| P7 | Deterministic trace checks (retry budget respected, correct handoff, required step completed) preferred over LLM judges. Trace inspection that catches attempts hidden behind a clean final answer. Validation gates raise chain reliability. | Ch. 9, Table 9-4; Ch. 8, Ex. 8-10; Ch. 5, Table 5-2 |
| P8 | Not covered by the book. Closest ideas: hashing for audit (Ch. 5) and encrypted persistence (Ch. 10). | Extension |
| P9 | Scenario harness with an adversarial-intent stress dimension. Automated red teaming against OWASP ASI categories. Contained-versus-unsafe `exec()` comparison. Outcome matrix across trust contexts. | Ch. 8, Table 8-2, Ex. 8-11; Ch. 6, Ex. 6-10; Ch. 12, Table 12-6 |
| P10 | Docker is not a hard boundary. Monty is experimental and runs in-process. Public benchmarks give false confidence. Guardrails do not make a system perfectly safe. | Ch. 6; Ch. 8; Ch. 12 conclusion |

Two findings from the book shape every design below.

1. **An allowlist alone does not stop a hijacked plan.** In the Chapter 12 travel-agent scenario (Fig. 12-4) an injected
   instruction in tool output makes the agent send the user's data to an attacker. Every per-tool contract passes,
   because the call is within the agent's permission set. Defences that work: give agents no egress tool at all, scan and
   label tool output by trust origin, gate arguments, and limit authority per role so a low-level agent cannot do it.
2. **Chains of agents decay.** With 98% per-agent accuracy a ten-agent chain falls below 82%, and validation gates lift
   it to about 98% (Table 5-2, simplified model with independent failures). Brainwave has roughly 12 LLM stages when all
   three crews run (classifier, 7 crew agents, 3 crew validators, global validator), which is about 78% without
   validation and about 98% with it under the same assumptions. This is the argument for a validator at every level.

## 3. Five designs

### Design A. Governor tree with inherited, shrinking authority

**Idea:** every node in the hierarchy has its own governor and manifest, and a child's manifest must be a subset of its
parent's.

```
Router ── root governor (manifest M0)
            ├─ Alpha governor (M_alpha ⊆ M0): Journey Analyst, Pattern Explorer, Reporter
            ├─ Beta governor  (M_beta  ⊆ M0): SQL Analyst, Result Reporter
            ├─ Gamma governor (M_gamma ⊆ M0): Statistical Analyst, Reporter
            └─ Global validator (M_val = sanity_check only)
```

- Basis: the hierarchical state machine, where guards and circuit breakers on a superstate are inherited by substates
  (Ch. 1, Fig. 1-3), plus `governed_call` at every node (Ex. 6-3).
- Receipts carry the agent path and a parent link. The checker rejects any manifest wider than its parent's and any call
  outside its role's manifest.
- Budgets are split from the parent's budget (Ex. 6-2). A circuit breaker sits at the root (Ex. 7-3).
- Builds directly on the current `vharness`. Costs: one trust root, and the book notes hierarchies are harder to debug
  (Table 2-4).
- Effort: small to medium.

### Design B. Code-mode hierarchy with a signed plan

**Idea:** the orchestrator writes a short program that calls Alpha, Beta and Gamma as functions. The program is hashed and
signed before it runs, and every call it makes crosses a host checkpoint.

- Basis: programmatic tool calling in a capability-scoped interpreter (Ch. 6, Monty), the host loop that pauses at each
  external call (Ex. 6-13), and plan-before-act (Ch. 5, deep agents).
- Each role gets a narrower set of exposed functions. Undeclared names do not resolve (Ex. 6-10).
- Verification can replay: given the program and the recorded return values, the interpreter reproduces the output, so the
  checker compares answers instead of only checking log consistency.
- Sixteen tool calls ran with zero model round trips in the book (Ex. 6-12), which also shrinks the prompt-injection
  surface because intermediate results never re-enter the model's context.
- Costs: Monty is experimental and in-process, the book says to nest it in a stronger layer, and pandas or matplotlib
  analysis has to live in host tools. Effort: medium to high, with dependency risk.

### Design C. Protocol mesh with enforcement at the server

**Idea:** agents hold no tools or credentials. They send requests to a governor over A2A, and the governor calls MCP
servers that enforce policy again on their side.

- Basis: A2A artifacts and task states (Ch. 6, Table 6-1, Fig. 6-1), MCP servers as the governance boundary with typed
  input and output (Ch. 5), and the notebook where departments own their systems behind MCP servers.
- Product analytics fit: the Druid query tool becomes an MCP server that injects the tenant filter itself. The code
  sandbox becomes another server using an ephemeral cloud sandbox (Ch. 6, E2B pattern).
- Two-sided receipts: the governor signs what it sent and each server signs what it served. The checker cross-matches both
  logs, which catches a governor that failed to log a call.
- Tool discovery is pinned to a fixed list because discovered tools are a supply-chain risk (Ch. 5, Ex. 5-18; ASI04).
- Costs: most infrastructure, extra latency, and trust in the governor and each server. Effort: high, but two servers is
  feasible.

### Design D. Trace verification first

**Idea:** a light call-time gate, and the weight goes into deterministic checks that every level's validator runs and that
anyone can rerun.

- Basis: hard trace checks preferred over LLM judges (Ch. 9, Table 9-4), trace inspection for passive failures (Ch. 8,
  Ex. 8-10), and automated red teaming against OWASP ASI (Ex. 8-11).
- Brainwave's per-crew and global validators become deterministic checkers (tool in manifest, tenant scoped, no egress,
  budget respected, correct handoff). LLM judges stay advisory and are excluded from the proof.
- Typed claims at every handoff (Ch. 5 contracts). A red-team scoreboard, policy hash and code measurement are published
  with each run.
- Best fit for confidential compute: the checker is a pure function, so it is the natural thing to run over an encrypted
  trace and post only a verdict and commitments.
- Costs: some violation classes are caught after the fact, not prevented. Confidential verification needs the Arcium
  toolchain. Effort: medium for the checks, high for the confidential part.

### Design E. Swarm with capability-passing handoffs

**Idea:** no standing supervisor. Agents hand work to each other, and each handoff carries a signed capability that can
only be a subset of the sender's remaining authority and budget.

- Basis: swarm architecture and handoff tools (Ch. 2, Ex. 2-31 to 2-34), turn fuse for loops (Ex. 7-3).
- The receipt chain passes through each holder in turn, so the checker verifies chain of custody and that authority never
  grew.
- Removes the central bottleneck (Table 2-4 lists the supervisor as a single point of failure).
- Costs: less predictable control flow, handoff ping-pong needs a breaker, and it departs from the hierarchical idea. It is
  here as a contrast, not a recommendation. Effort: medium.

## 4. How each design addresses each problem

| # | A. Governor tree | B. Signed-plan code mode | C. Protocol mesh | D. Trace verification first | E. Swarm handoffs |
|---|---|---|---|---|---|
| P1 | Every agent stayed within the manifest delegated to it. | The executed program is the committed one and every call stayed in the manifest. | No agent held a tool or credential, and every effect passed the governor and a server. | The trace satisfies a published set of hard checks. | Authority moved only by signed handoffs and never grew. |
| P2 | Manifest per node, default deny, child is a subset. | Exposed functions are the whole surface per role. | Governor allowlist plus each server exposes only its own tools. | Flat allowlist at the gate, rechecked by a trace check. | Capability inside the handoff token. |
| P3 | Per-node `governed_call`, argument validator, budget share, phase separation, approval for restricted tools, breaker at root. | Host loop checks allowlist and budget at each pause. A denial is raised into the program. | Governor and server both validate typed input. Task state pauses for approval. | Gate checks allowlist, arguments and budget. Tool output is scanned and labelled by trust. | Arguments and budget travel in the token. Handoff loop breaker. |
| P4 | Audit-hook sandbox now, then non-root container and one writable root, then microVM for the code tool. | Interpreter for orchestration, nested in a container. Heavy analysis in a cloud sandbox tool. | Code runs only in an ephemeral sandbox server. | Same layers as A, kept minimal. | Each peer in its own container. |
| P5 | Held by the harness. Sandbox environment empty. Redaction before signing. | Resolved on the host side of each exposed function. | Only the servers hold credentials. Identity comes from a verified token. | As A, plus a canary-secret test run and published. | Per-peer vault. Handoff payloads scanned for secrets. |
| P6 | Receipt tree with agent path, parent link, pinned policy hash, budget stats and per-call checkpoints. | Plan hash, per-call receipts and serialized snapshots for replay. | Governor artifacts plus server counter-receipts. | Receipts, typed claims, validator verdicts and red-team results. | Multi-signer chain of custody. |
| P7 | Checker replays each node's policy and rejects manifest widening. | Checker reruns the program on recorded returns and compares outputs. | Checker cross-matches governor and server logs. | The hard-check suite is the checker. | Checker verifies each token is a subset of the last. |
| P8 | Anchor the tree root on Solana. Conformance check as a candidate confidential circuit. | Anchor the program hash before the run and the result hash after, which orders plan before action. | Anchor the governor's artifact root and each server's root. | Run the verifier as a confidential computation and post only the verdict and commitments. | Anchor the chain head and each handoff checkpoint. |
| P9 | Beta calls Gamma's tool and is blocked. A child tries to widen its manifest. Hostile script. Forged records. | Same hostile program under `exec()` leaks and under the interpreter does not. | Disable governor logging and show the counter-receipts expose it. Direct database access fails. | Red-team scoreboard plus a trace check failing on an injected violation. | A widened capability is rejected. A ping-pong loop trips the breaker. |
| P10 | One trust root. Audit hook is not an OS boundary. | Interpreter is experimental and in-process. | Trust the governor and the servers. Heavy to run. | Part of the protection is detection, not prevention. Confidential verifier unbuilt. | Unpredictable flow. Weak fit to the hierarchical idea. |

P8 is an extension in every design, because the book does not cover blockchains or confidential compute. Arcium is
described in its own docs as MPC-based and needs Arcis circuits and a Solana program, none of which exist here yet.

## 5. Comparison

| Criterion | A | B | C | D | E |
|---|---|---|---|---|---|
| Strength of the proof | Medium | High (replay) | High (two-sided) | High (hard checks) | Medium |
| Effort for the hackathon | Low | High | High | Medium | Medium |
| Fit with the hierarchical idea | High | Medium | High | High | Low |
| Demo clarity | High | Medium | Medium | High | Medium |
| Ready for confidential compute | Medium | Medium | Medium | High | Low |
| Reuse of current `vharness` | High | Low | Low | High | Medium |

**Recommendation:** build A as the spine, because it extends what already runs and states the hierarchical idea directly.
Add D's deterministic checks to the existing checker, since the checker is already the strongest part and these checks are
cheap. Treat B's signed plan and C's counter-receipts as stretch goals, and E as a comparison in the write-up only.

The next code changes for A plus D are: per-role manifests in `policy.json`, an `agent_path` and parent link on each
receipt, a checker rule that rejects widening, and a call and runtime budget with a breaker.
