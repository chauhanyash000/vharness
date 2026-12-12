# Track 3 objectives mapped to Chapters 6 and 7

**One-liner:** a product-analytics harness in which a router splits a business question across a hierarchy of agents (Alpha for exploration, Beta for tenant-scoped SQL, Gamma for statistics), where each agent's tool authority can only shrink as it moves down the tree, and a deterministic checker replays the signed, Solana-anchored receipts to prove that no agent exceeded the authority delegated to it.

Sources: *AI Agents: The Definitive Guide*, Chapter 6, "Secure Execution and Tool Governance" (PDF pages 183–211), and Chapter 7, "Deploying Agents in Real Products" (PDF pages 212–251, see the last section).

Problem statement: let an agent use credentials and tools, and publish a proof that it never left the harness. Build an
agent that calls only the tools its harness allows and signs each call from inside that sandbox, or a checker that
rejects any action the harness did not permit. Show an allowed call completing, an out-of-harness action blocked, and a
record anyone can check, using Solana confidential compute.

The problem is split into ten questions about one agent action. Each point answers one question.

| # | Question each point answers | Point | Chapter 6 basis | Status in `vharness` |
|---|---|---|---|---|
| 1 | What are we claiming? | Treat the agent as a rogue-by-helpfulness actor, not an outside attacker. The proof claims "every action stayed inside the manifest", not "the agent was correct". | Chapter intro on rogue agents and containment | README states it. |
| 2 | Which tools may be called? | Default-deny allowlist in one machine-readable manifest. Its hash is published in the record. | `GovernancePolicy` and `ToolPolicy`, with a block-all-others rule (Ex. 6-1) | Built. The manifest uses exact tool names with no access levels. |
| 3 | Under what conditions may an allowed tool be called? | Per-call gates: argument validation, call and runtime budgets, discovery and execution kept in separate runs, and a human approval step for restricted tools. | `BudgetTracker`, `governed_call`, argument validator, LangGraph interrupt (Ex. 6-2 to 6-4) | Argument gates are built (SQL, tenant, code scan, row cap). Call budgets, phase separation and approval are not built. |
| 4 | Where does agent-written code run? | Layered containment: a capability-scoped interpreter for orchestration, a container for baseline isolation, and a microVM or cloud sandbox for untrusted code. Use one writable root and a fresh environment per run. | Docker, `work_path`, Firecracker/gVisor, E2B, Monty (Ex. 6-5 to 6-13, Table 6-4) | Partly built. An audit hook, empty environment and per-run directory exist. There is no container or microVM. |
| 5 | Where do credentials live? | Only the host side holds them. The sandbox starts empty and reaches secrets only through exposed functions. | Monty's host-side resolution of calls (Ex. 6-13) | Built. The token stays in the harness, is redacted from the record, and the sandbox environment is empty. It is not yet in a separate process. |
| 6 | What is recorded, and who signs it? | One signed, hash-chained receipt per decision, including denials. The signing key stays inside the boundary. | A2A artifacts as "defensible evidence" (Table 6-1), `policy_decision` and `tool_call_log` | Built. Budget statistics are not recorded because there are no budgets yet. |
| 7 | Who decides the record is valid? | A separate checker that re-derives every decision from the embedded policy. It rejects forged signatures, broken chains, allowed-but-forbidden calls and denied calls that ran. | Extension. The chapter calls for machine-readable audit logs but has no checker. | Built. It uses only the Python standard library and rejects all five forgeries in the demo. |
| 8 | How is the record published and kept tamper-proof over time? | Write the chain tip to Solana as a Memo transaction signed by the harness key. Use Arcium confidential compute for a verdict that keeps policy and arguments private. | Extension. Not in the chapter. | Anchor code is built but no send has been confirmed on chain. The Arcium check (`confidential/`) has a tested Python encoder and public checker, and an uncompiled circuit, program and client. |
| 9 | What does the demo have to prove? | Three beats: an allowed call completes, an out-of-harness call is blocked, and the record verifies. Add a control run of the same hostile script through plain `exec()` to show it leaks. | The Monty vs `exec()` comparison (Ex. 6-10) | The three beats are built. The `exec()` control run is not built. |
| 10 | What does it not guarantee? | The layers are cumulative. Docker and in-process interpreters are not hard boundaries. The checker cannot prove the agent had no path around the harness. | "Isolation beyond Docker" and the Monty experimental warning | README lists the limits. |

## Coverage

Chapter 6 covers points 1–5 and 9–10. Points 6 and 7 build on its audit-artifact idea. Points 7 and 8 go beyond the chapter.

## Priority gaps

- **Point 3:** call budgets and phase separation are small and fit the existing policy evaluator.
- **Point 8:** anchoring is blocked only by funding the devnet address. Arcium needs its own toolchain and a Solana program.
- **Point 9:** the `exec()` control run is cheap and makes the demo clearer to judges.
- **Point 4:** moving the harness into a separate process or container matters most if you claim "never left the harness", because the agent and harness currently share a process.

## Chapter 7 additions

Chapter 7 is about operating agents in production, so only part of it applies. It changes three of the ten points and
adds no new ones. Point numbers refer to the table above.

| Chapter 7 idea | What it says | Use for Track 3 | Point |
|---|---|---|---|
| Circuit breaker (Ex. 7-3) | A budget fuse and a turn fuse halt the agent and raise `CircuitBreakerTripped`. | Add a maximum call count and runtime to `policy.json`. When exceeded, deny the call and record the reason in a signed receipt. This closes the budget gap in point 3. | 3 |
| Checkpointing (Ex. 7-4) | Save the full session state after every turn so a crash resumes instead of restarting. | Persist the signed hash chain after each call and resume with the same session key. Today a crash loses the record. | 6 |
| Redaction before tracing | Define what may be captured before logging, so credentials and PII never enter logs. | State which fields may enter a receipt. The harness already redacts the data-store token from results. | 5, 6 |
| Log raw output and all errors | Log 100% of errors and keep raw model output as evidence. | Denials and sandbox violations are already always recorded. Say so in the demo. | 6 |
| Valid output is not a stable decision (Tables 7-6, 7-7) | Models returned valid JSON but flipped priority between runs. | Supports the checker re-deriving every decision from the policy instead of trusting the harness's own verdict. | 7 |
| Fallback when something fails | Route to a safe path instead of crashing. | A denial returns a structured result the agent can handle. The harness already does this. | 3 |
| Typed contracts at boundaries (Ex. 7-7) | Pydantic models validate and normalise at system boundaries. | Replace the hand-written argument checks in `policy.py` with a typed schema per tool. | 3 |
| Streaming with SSE | Stream progress for long agent tasks. | Optional. Stream receipts live in the demo so judges see each call being signed. | 9 |
| Maturity model (Table 7-1) | Build, observe, harden, integrate, optimise. | Describe the project as alpha moving to hardening: policy and evidence layers are done, isolation and operations are not. | 10 |

Not applicable: self-hosted inference (cold starts, vLLM/TGI/SGLang, prefix caching, quantization) and context pruning.
The harness calls tools and does not host a model. Keep the agent's model endpoint a config value, as Example 7-16 does
with `base_url`.

### Build list from Chapter 7

1. Call and runtime budget with a breaker in `policy.json` and `policy.py`. Small.
2. Persist and resume the signed chain. Medium.
3. Typed argument schemas per tool. Medium, and adds a dependency (for example Pydantic).
