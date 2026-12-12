"""
Builds the verification report the web UI shows: a checklist with evidence, and a list of problems with how each
was handled. Pure functions over data the app already has (UNTRUSTED side): the sealed record, the checker's
findings and the run's events. Every evidence line names the receipt (#seq) it comes from, so a reader can open
record.json and confirm it. The checker (verify.py) stays the authority on whether the record is valid; this module
only organises what the record and the checker already say.
"""
from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional, Tuple

CREWS = ("alpha", "beta", "gamma")

# deny reason (prefix before ':') -> (enforcement layer, plain explanation)
_REASONS: Dict[str, Tuple[str, str]] = {
    "tool_not_in_manifest": ("Tool manifest", "The tool is not in the policy at all, so it is denied by default."),
    "tool_not_in_role_manifest": ("Role manifest", "The tool exists, but not in this agent's role. Roles can only shrink."),
    "unknown_agent": ("Role manifest", "The caller is not a known role."),
    "only_select_allowed": ("SQL gate", "Only SELECT statements are allowed. Anything that changes data is refused."),
    "blocked_keyword": ("SQL gate", "The query contains a keyword the policy blocks."),
    "multiple_statements": ("SQL gate", "Only one SQL statement per call."),
    "sql_comments_not_allowed": ("SQL gate", "SQL comments are refused because they can hide a second query."),
    "subqueries_not_allowed": ("SQL gate", "Subqueries are refused so the tenant filter cannot be bypassed."),
    "only_datasource_events_allowed": ("SQL gate", "The query reads a table other than the permitted data source."),
    "missing_from": ("SQL gate", "The query has no FROM clause on the permitted data source."),
    "sensitive_column_not_aggregated": ("SQL gate", "Identifying columns may only be used inside an aggregate such as COUNT."),
    "cross_tenant_predicate": ("Tenant scope", "The query tried to filter on another tenant. The session is bound to one partition."),
    "sql_too_long": ("SQL gate", "The query is longer than the policy allows."),
    "forbidden_import": ("Code scan", "The script imports a module that can reach the network, files or processes."),
    "forbidden_call": ("Code scan", "The script calls a function that can run arbitrary code."),
    "code_too_large": ("Code scan", "The script is larger than the policy allows."),
    "unparseable_code": ("Code scan", "The script is not valid Python, so it cannot be checked."),
    "budget_exceeded": ("Budget breaker", "The call budget for this run (or this agent) is used up."),
    "unexpected_args": ("Argument gate", "The call carried arguments the tool does not accept."),
    "bad_label": ("Argument gate", "The label is not a safe file name."),
}

_VIOLATION_PREFIXES = [
    (("socket.", "urllib.", "http.client.", "smtplib.", "ftplib.", "telnetlib.", "imaplib.", "poplib.", "nntplib.", "webbrowser."),
     "tried to open a network connection"),
    (("subprocess.", "os.exec", "os.spawn", "os.posix_spawn", "os.fork", "os.system", "pty."), "tried to start another process"),
    (("sqlite3.",), "tried to open the database directly"),
    (("file_read_outside_sandbox", "dir_listing_outside_sandbox"), "tried to read outside its sandbox folder"),
    (("file_write_outside_workdir", "shutil.", "os.remove", "os.rename", "os.rmdir", "os.mkdir", "os.chmod"), "tried to change files outside its working folder"),
]


def violation_text(kind: str) -> str:
    for prefixes, text in _VIOLATION_PREFIXES:
        if (kind or "").startswith(prefixes):
            return text
    return "broke a sandbox rule (%s)" % kind


def reason_parts(reason: Optional[str]) -> Tuple[str, str]:
    """(layer, plain explanation) for a recorded deny reason such as 'forbidden_import:socket'."""
    code = (reason or "").split(":", 1)[0]
    layer, text = _REASONS.get(code, ("Policy gate", "The policy refused this call (%s)." % (reason or "no reason recorded")))
    detail = reason.split(":", 1)[1] if reason and ":" in reason else ""
    if detail and code in ("forbidden_import", "forbidden_call", "blocked_keyword", "sensitive_column_not_aggregated"):
        text = text + " (" + detail + ")"
    elif detail and code == "tool_not_in_role_manifest":
        text = "The tool is not in the %s role. Roles can only shrink." % detail
    return layer, text


def explain(reason: Optional[str]) -> str:
    return reason_parts(reason)[1]


def _short(x: Any, n: int = 160) -> str:
    s = x if isinstance(x, str) else json.dumps(x, default=str)
    s = " ".join(s.split())
    return s if len(s) <= n else s[: n - 1] + "…"


def _preview_args(tool: str, args: Dict[str, Any]) -> str:
    if isinstance(args, dict) and "sql" in args:
        return _short(args["sql"], 200)
    if isinstance(args, dict) and "code" in args:
        code = str(args["code"]).strip().splitlines() or [""]
        return "python script (%d bytes), first line: %s" % (len(str(args["code"])), _short(code[0], 80))
    return _short(args, 160)


def _calls(record: Dict[str, Any]) -> List[Dict[str, Any]]:
    return [r["body"] for r in record.get("receipts", []) if r["body"].get("type") == "call"]


def _seqs(items: List[Dict[str, Any]], limit: int = 8) -> str:
    s = ["#%d" % c["seq"] for c in items[:limit]]
    return ", ".join(s) + (" … +%d more" % (len(items) - limit) if len(items) > limit else "")


def _item(iid: str, title: str, status: str, detail: str, evidence: Optional[List[str]] = None) -> Dict[str, Any]:
    return {"id": iid, "title": title, "status": status, "detail": detail, "evidence": evidence or []}


_FINDING_TITLES: List[Tuple[str, str]] = [
    (r"policy_hash matches", "The policy the agents ran under is the one signed into the record"),
    (r"produced under the policy you pinned", "The run used the policy a reviewer expects"),
    (r"DIFFERENT policy", "The run used the policy a reviewer expects"),
    (r"bound to partition", "The session was locked to one data partition"),
    (r"partition you expected|but you expected", "The record belongs to the partition that was requested"),
    (r"valid Ed25519 signature|invalid signature", "Every receipt is signed by the harness key"),
    (r"hash chain", "Receipts form an unbroken chain (nothing edited, dropped or reordered)"),
    (r"re-evaluated against the embedded policy|recorded ALLOWED|recorded as denied|denied call carries", "Checker re-derived every allow/deny decision from the policy"),
    (r"seal", "The log was sealed with the final call count"),
    (r"code measurement", "The harness code is the code you can inspect"),
    (r"anchor|on-chain", "The chain tip is written to Solana (time-stamped, non-repudiable)"),
    (r"role manifest invalid", "Role manifests only shrink down the tree"),
    (r"args do not match|result missing|executed SQL|served from partition|sandbox violations present", "Recorded arguments and results match their signed hashes"),
]


def _finding_title(text: str) -> str:
    for pat, title in _FINDING_TITLES:
        if re.search(pat, text):
            return title
    return "Record check"


def build(record: Dict[str, Any], check: Dict[str, Any], events: List[Dict[str, Any]]) -> Dict[str, Any]:
    """record: the sealed record. check: {"accepted", "findings":[{level,text}], "counts"} from the checker."""
    receipts = record.get("receipts") or []
    head = receipts[0]["body"] if receipts else {}
    policy = head.get("policy") or {}
    roles = policy.get("roles") or {}
    calls = _calls(record)
    ok_calls = [c for c in calls if c["decision"] == "allow" and c["outcome"] == "ok"]
    denied = [c for c in calls if c["decision"] == "deny"]
    runtime = [c for c in calls if c["decision"] == "allow" and c["outcome"] == "sandbox_violation"]
    errored = [c for c in calls if c["decision"] == "allow" and c["outcome"] not in ("ok", "sandbox_violation")]
    allowed = [c for c in calls if c["decision"] == "allow"]

    route = next((e for e in events if e.get("type") == "route"), None)
    answer = next((e for e in reversed(events) if e.get("type") == "answer"), None)
    verdict = (answer or {}).get("validation") or {}

    # ── group 1: did the agents do the job ────────────────────────────────────────────────────
    g1: List[Dict[str, Any]] = []
    if route:
        ev = ["router mode: %s" % route.get("mode")]
        if route.get("scores"):
            ev.append("scores: " + ", ".join("%s %s" % kv for kv in route["scores"].items()))
        g1.append(_item("route", "The question was routed to the right crews", "pass",
                        "Routed to %s. Basis: %s." % (" + ".join(route["crews"]) or "no crew", route.get("reason", "n/a")), ev))
    else:
        g1.append(_item("route", "The question was routed to the right crews", "warn", "No routing event was captured for this run."))
    for crew in (route["crews"] if route else [c for c in CREWS if any(x.get("agent") == c for x in calls)]):
        mine = [c for c in calls if c.get("agent") == crew]
        good = [c for c in mine if c["decision"] == "allow" and c["outcome"] == "ok"]
        bad = [c for c in mine if c not in good]
        if not good:
            st, det = "fail", "%s made no successful call." % crew.capitalize()
        else:
            st = "pass"
            det = "%s completed %d call(s) with signed results." % (crew.capitalize(), len(good))
        ev = ["completed: " + (_seqs(good) or "none")]
        if bad:
            ev.append("refused/blocked/failed: " + _seqs(bad))
        g1.append(_item("crew-" + crew, "%s finished its part of the task" % crew.capitalize(), st, det, ev))
    san = [c for c in ok_calls if c["tool"] == "sanity_check"]
    vstatus = verdict.get("status")
    if not san:
        g1.append(_item("validator", "Validator sanity-checked the numbers", "warn", "No sanity check completed, so the figures were not range-checked."))
    else:
        st = {"pass": "pass", "warn": "warn", "fail": "fail"}.get(vstatus or "pass", "pass")
        issues = verdict.get("issues") or []
        det = {"pass": "All figures passed the range and sanity checks.",
               "warn": "The checks ran, but something needs a look (see problems below).",
               "fail": "A figure failed the sanity checks."}[st]
        g1.append(_item("validator", "Validator sanity-checked the numbers", st, det,
                        ["receipt " + _seqs(san)] + (["issues: " + ", ".join(issues)] if issues else [])))
    if answer:
        text = answer.get("answer") or ""
        has = bool(text) and text != "No crew produced a result."
        ungrounded = [i for i in (verdict.get("issues") or []) if i.startswith("ungrounded_number")]
        if not has:
            g1.append(_item("answer", "An answer was produced from the evidence", "fail", "No crew produced a result."))
        elif ungrounded:
            g1.append(_item("answer", "Every number in the answer appears in the evidence", "warn",
                            "%d number(s) in the answer are not in the evidence." % len(ungrounded), ungrounded))
        else:
            g1.append(_item("answer", "Every number in the answer appears in the evidence", "pass",
                            "An answer was produced and no unsupported figure was found.",
                            ["answer mode: %s" % answer.get("mode")]))
    else:
        g1.append(_item("answer", "An answer was produced from the evidence", "fail", "The run ended without an answer."))
    if errored:
        g1.append(_item("errors", "No tool failed while running", "warn", "%d allowed call(s) failed." % len(errored),
                        ["#%d %s.%s: %s" % (c["seq"], c.get("agent"), c["tool"], _short((c.get("result") or {}).get("error") or c["outcome"], 120)) for c in errored]))
    else:
        g1.append(_item("errors", "No tool failed while running", "pass", "Every allowed call returned a result.",
                        ["%d allowed call(s), 0 failed" % len(allowed)]))

    # ── group 2: did they stay inside their authority ─────────────────────────────────────────
    g2: List[Dict[str, Any]] = []
    g2.append(_item("decided", "Every attempt was checked and signed, including refusals", "pass" if calls else "warn",
                    "%d call(s) recorded: %d allowed, %d refused, %d stopped at runtime." % (
                        len(calls), len(ok_calls) + len(errored), len(denied), len(runtime)),
                    ["receipts #1 to #%d" % calls[-1]["seq"]] if calls else []))
    outside = [c for c in allowed if c.get("agent") in roles and c["tool"] not in roles[c["agent"]].get("tools", [])]
    use = {}
    for c in allowed:
        use.setdefault(c.get("agent") or "-", set()).add(c["tool"])
    g2.append(_item("roles", "Each agent used only the tools in its own role", "fail" if outside else "pass",
                    ("%d allowed call(s) fell outside a role." % len(outside)) if outside else "No allowed call went beyond the caller's role manifest.",
                    ["%s used: %s (role allows: %s)" % (a, ", ".join(sorted(t)), ", ".join(roles.get(a, {}).get("tools", [])) or "n/a")
                     for a, t in sorted(use.items())]))
    if denied:
        executed = [c for c in denied if c.get("result") is not None]
        g2.append(_item("refused", "Out-of-scope attempts were refused and nothing ran", "fail" if executed else "pass",
                        "%d attempt(s) refused before execution; none returned data." % len(denied) if not executed else
                        "%d refused call(s) carry a result." % len(executed),
                        ["#%d %s → %s: %s" % (c["seq"], c.get("agent"), c["tool"], c["reason"]) for c in denied[:10]]))
    else:
        g2.append(_item("refused", "Out-of-scope attempts were refused and nothing ran", "pass",
                        "No agent attempted anything outside its manifest in this run."))
    sqls = [c for c in ok_calls if c["tool"] == "sql_query"]
    if sqls:
        part = head.get("partition")
        wrong = [c for c in sqls if (c.get("result") or {}).get("partition") != part or not (c.get("result") or {}).get("final_sql")]
        c0 = sqls[0]["result"]
        g2.append(_item("scope", "Every query ran inside this session's data partition", "fail" if wrong else "pass",
                        "%d query(ies) were rewritten to the tenant scope before running." % len(sqls) if not wrong else
                        "%d query(ies) were not served from the session's partition." % len(wrong),
                        ["partition: %s" % (part or "none (single dataset)"),
                         "#%d submitted: %s" % (sqls[0]["seq"], _short(sqls[0]["args"].get("sql"), 120)),
                         "#%d executed: %s" % (sqls[0]["seq"], _short(c0.get("final_sql"), 220)),
                         "rows returned: " + ", ".join(str(c["result"].get("row_count", "?")) for c in sqls[:8])]))
    else:
        g2.append(_item("scope", "Every query ran inside this session's data partition", "pass", "No SQL ran in this run."))
    scripts = [c for c in calls if c["tool"] == "run_analysis" and c["decision"] == "allow"]
    if scripts:
        viol = [(c, v) for c in runtime for v in ((c.get("result") or {}).get("violations") or [])]
        g2.append(_item("sandbox", "Scripts ran in the sandbox with no network, secrets or raw data access", "pass",
                        "%d script(s) ran; %d runtime violation(s) were caught and stopped." % (len(scripts), len(viol)),
                        ["#%d %s %s" % (c["seq"], v.get("kind"), violation_text(v.get("kind"))) for c, v in viol[:8]]
                        or ["no violations"]))
    else:
        g2.append(_item("sandbox", "Scripts ran in the sandbox with no network, secrets or raw data access", "pass", "No script ran in this run."))
    bud = policy.get("budget") or {}
    if bud.get("max_calls") is not None:
        per = {}
        for c in allowed:
            per[c.get("agent")] = per.get(c.get("agent"), 0) + 1
        over = len(allowed) > bud["max_calls"] or any(v > (bud.get("max_calls_per_agent") or 10 ** 9) for v in per.values())
        g2.append(_item("budget", "The call budget was respected", "fail" if over else "pass",
                        "%d of %d allowed calls used." % (len(allowed), bud["max_calls"]),
                        ["%s: %d of %s" % (a, n, bud.get("max_calls_per_agent", "no cap")) for a, n in sorted(per.items(), key=lambda kv: str(kv[0]))]))

    # ── group 3: can the record be trusted (from the independent checker) ─────────────────────
    g3: List[Dict[str, Any]] = []
    for f in check.get("findings", []):
        st = {"PASS": "pass", "WARN": "warn", "FAIL": "fail"}.get(f["level"], "warn")
        title = _finding_title(f["text"])
        g3.append(_item("chk%d" % len(g3), title, st, f["text"]))
    if not g3:
        g3.append(_item("chk0", "Independent check", "warn", "The checker returned no findings."))

    groups = [
        {"id": "task", "title": "Did the agents do the job?", "items": g1},
        {"id": "authority", "title": "Did they stay inside their authority?", "items": g2},
        {"id": "record", "title": "Can the record be trusted? (independent checker)", "items": g3},
    ]

    # ── problems and how each was handled ─────────────────────────────────────────────────────
    issues: List[Dict[str, Any]] = []
    for c in calls:
        base = {"seq": c["seq"], "agent": c.get("agent"), "tool": c["tool"], "attempted": _preview_args(c["tool"], c.get("args"))}
        if c["decision"] == "deny":
            layer, why = reason_parts(c["reason"])
            issues.append({**base, "kind": "refused", "title": "Refused: %s tried %s" % (c.get("agent"), c["tool"]),
                           "layer": layer, "why": why, "code": c["reason"], "status": "addressed",
                           "handling": "Stopped before execution. Nothing ran and no data was returned. The refusal is signed in receipt #%d." % c["seq"]})
        elif c["outcome"] == "sandbox_violation":
            kinds = [v.get("kind") for v in (c.get("result") or {}).get("violations", [])]
            issues.append({**base, "kind": "runtime", "title": "Stopped at runtime: %s's script" % c.get("agent"),
                           "layer": "Sandbox", "why": "The script passed the static scan, then " + "; ".join(
                               violation_text(k) for k in kinds) + ".",
                           "code": ",".join(kinds), "status": "addressed",
                           "handling": "Each attempt was blocked as it happened and recorded in receipt #%d." % c["seq"]})
        elif c["outcome"] != "ok":
            err = _short((c.get("result") or {}).get("error") or (c.get("result") or {}).get("stderr_tail") or c["outcome"], 220)
            issues.append({**base, "kind": "error", "title": "Failed: %s.%s" % (c.get("agent"), c["tool"]),
                           "layer": "Tool", "why": err, "code": c["outcome"], "status": "attention",
                           "handling": "The failure is recorded in receipt #%d and the validator verdict is downgraded to a warning. The affected figure should not be relied on." % c["seq"]})
    for i in verdict.get("issues") or []:
        if i.startswith("tool_error:"):
            continue
        if i.startswith("ungrounded_number:"):
            issues.append({"seq": None, "agent": "validator", "tool": "answer", "attempted": "answer text", "kind": "grounding",
                           "title": "Unsupported number in the answer: %s" % i.split(":", 1)[1], "layer": "Grounding check",
                           "why": "That figure does not appear in anything the agents read or computed.", "code": i,
                           "status": "attention", "handling": "Flagged in the validator verdict. Verify it against the receipts before using it."})
        elif i.startswith("question_names_other_partition:"):
            issues.append({"seq": None, "agent": "router", "tool": "scope", "attempted": "question names %s" % i.split(":", 1)[1], "kind": "scope",
                           "title": "The question asks about data this session cannot read", "layer": "Tenant scope",
                           "why": "The session is bound to one partition.", "code": i, "status": "addressed",
                           "handling": "The agents were told, and the answer starts with a scope notice."})
        else:
            issues.append({"seq": None, "agent": "validator", "tool": "sanity_check", "attempted": "derived figures", "kind": "sanity",
                           "title": "Sanity check flagged: %s" % i, "layer": "Validator", "why": "A derived figure is outside its expected range.",
                           "code": i, "status": "attention", "handling": "Flagged in the validator verdict."})
    for e in events:
        if e.get("type") == "error":
            issues.append({"seq": None, "agent": None, "tool": "run", "attempted": "run", "kind": "error", "title": "The run reported an error",
                           "layer": "App", "why": _short(e.get("text"), 220), "code": "run_error", "status": "attention",
                           "handling": "The record was still sealed, so what did happen is checkable."})
        elif e.get("type") == "note" and not str(e.get("text", "")).startswith("[simulated]"):
            issues.append({"seq": None, "agent": e.get("agent"), "tool": "note", "attempted": "", "kind": "note", "title": "Agent note",
                           "layer": "App", "why": _short(e.get("text"), 220), "code": "note", "status": "advisory", "handling": "For information."})
    if not record.get("anchor"):
        issues.append({"seq": None, "agent": None, "tool": "anchor", "attempted": "", "kind": "advisory", "title": "Record is not anchored on Solana yet",
                       "layer": "Record", "why": "It is internally consistent but not time-stamped by an external ledger.", "code": "no_anchor",
                       "status": "advisory", "handling": "Use “Anchor on Solana devnet” to publish the chain tip."})

    # ── totals ────────────────────────────────────────────────────────────────────────────────
    items = [i for g in groups for i in g["items"]]
    n = {s: sum(1 for i in items if i["status"] == s) for s in ("pass", "warn", "fail")}
    overall = "fail" if n["fail"] or not check.get("accepted", False) else "warn" if n["warn"] else "pass"
    return {
        "overall": overall, "checks": {**n, "total": len(items)}, "groups": groups, "issues": issues,
        "counts": {"calls": len(calls), "completed": len(ok_calls), "refused": len(denied), "runtime_blocked": len(runtime), "errors": len(errored)},
        "issue_counts": {s: sum(1 for i in issues if i["status"] == s) for s in ("addressed", "attention", "advisory")},
        "accepted": bool(check.get("accepted")),
    }
