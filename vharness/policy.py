"""
Policy: the harness manifest and the pure function that decides allow/deny.

Used by BOTH the harness (to enforce) and verify.py (to re-check every recorded
decision), so it must stay pure: no I/O, no clocks, no randomness.

Ported from Brainwave.py:
  * DRUID_SQL_BLOCKLIST / "only SELECT" gate   -> check_sql()
  * _inject_tenant_filters()                   -> scope_sql()  (see note below)
  * generated-script execution                 -> check_code()

Note on scope_sql(): Brainwave._inject_tenant_filters() splices
`("client_id"=.. AND ..) AND ` after the first WHERE. If the model's own WHERE
contains an OR (`WHERE a OR b`), the result is `(tenant) AND a OR b`, and the
`OR b` branch escapes the tenant filter. Here the table reference is replaced
with a tenant-scoped derived table instead, so no WHERE parsing is needed and
operator precedence cannot matter.
"""
from __future__ import annotations

import ast
import hashlib
import json
import re
from typing import Any, Dict, Tuple


def canon(obj: Any) -> bytes:
    """Canonical JSON bytes: what gets hashed and signed."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=True, allow_nan=False).encode()


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


_STR_LIT = re.compile(r"'(?:[^']|'')*'")
_LABEL = re.compile(r"^[a-z][a-z0-9_]{0,30}$")
_IDENT = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")


def _mask_literals(sql: str) -> str:
    """Replace string literals with same-length filler so regex offsets still apply to `sql`."""
    return _STR_LIT.sub(lambda m: "'" + "x" * (len(m.group(0)) - 2) + "'", sql)


_ISO_FULL = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_ISO_DATE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


def norm_ts(v: Any) -> str:
    """'2019-10-25' -> '2019-10-25T00:00:00Z'. Anything else that is not already full ISO-Z is rejected."""
    s = str(v).strip()
    if _ISO_DATE.match(s):
        s += "T00:00:00Z"
    if not _ISO_FULL.match(s):
        raise ValueError("time must be YYYY-MM-DD or YYYY-MM-DDTHH:MM:SSZ, got %r" % s[:40])
    return s


def narrow_window(configured: Any, time_cfg: Any, requested: Dict[str, Any]) -> Dict[str, Any]:
    """Build the effective window for a session. `requested` is {start, end} (end exclusive)."""
    start, end = norm_ts(requested.get("start")), norm_ts(requested.get("end"))
    if start >= end:
        raise ValueError("window start must be before its end")
    if configured:
        c_start, c_end = norm_ts(configured["start"]), norm_ts(configured["end"])
        if start < c_start or end > c_end:
            raise ValueError("requested window %s..%s is outside the partition's permitted window %s..%s" % (start, end, c_start, c_end))
        base = dict(configured)
    else:
        base = dict(time_cfg or {"column": "__time", "format": "iso"})
    base["start"], base["end"] = start, end
    return base


class Policy:
    """
    `partition` selects one named scope from doc["partitions"]; its tenant / time_window / database replace the
    top-level ones. A policy with partitions refuses to be built without choosing one, so a session can never be
    created "unscoped". The whole document (all partitions) is hashed, so the pinned policy covers every partition.
    """

    def __init__(self, doc: Dict[str, Any], partition: Any = None, window: Any = None):
        self.doc = doc
        self.hash = sha256_hex(canon(doc))
        parts = doc.get("partitions")
        if parts:
            if partition not in parts:
                raise ValueError("unknown or missing partition %r (have %s)" % (partition, sorted(parts)))
            scope = parts[partition]
        else:
            if partition is not None:
                raise ValueError("policy defines no partitions")
            scope = {}
        self.partition = partition
        self.database = scope.get("database")  # optional separate physical file for this partition
        # A partition with its own database file holds ONLY that tenant's rows (checked at startup by
        # check_policy_against_data), so a row filter on the tenant column is redundant there and defeats covering indexes
        # (measured: 10-15x slower). It is kept for logical partitions, where it is the only thing separating tenants.
        self.tenant_in_file = bool(self.database) and scope.get("tenant_in_file", True)
        self.tenant = scope["tenant"] if "tenant" in scope else (doc.get("tenant") or {})
        self.window = scope["time_window"] if "time_window" in scope else doc.get("time_window")
        # A session may ask for a narrower window of its partition's data. It is validated here, recorded in the signed
        # session header, and rebuilt by the checker, so what the agent could see is part of the evidence.
        self.requested_window = None
        if window:
            self.window = narrow_window(self.window, doc.get("time"), window)
            self.requested_window = {"start": self.window["start"], "end": self.window["end"]}
        self.tools = doc["tools"]
        for col in list(self.tenant) + ([self.window.get("column", "__time")] if self.window else []):
            if not _IDENT.match(col):
                raise ValueError("invalid column name in policy: %r" % col)
        self.roles = doc.get("roles")  # optional: per-agent manifests, each a subset of its parent's

    # ── decision ────────────────────────────────────────────────────────────
    def budget_reason(self, allowed_total: int, allowed_by_agent: int):
        """Circuit breaker (book Ch. 7): only ALLOWED calls consume budget, so refusals are free."""
        b = self.doc.get("budget") or {}
        if b.get("max_calls") is not None and allowed_total >= b["max_calls"]:
            return "budget_exceeded:total"
        if b.get("max_calls_per_agent") is not None and allowed_by_agent >= b["max_calls_per_agent"]:
            return "budget_exceeded:agent"
        return None

    def role_problems(self) -> list:
        """Structural check of the role tree: every role's tools are a subset of its parent's."""
        out = []
        for name, r in (self.roles or {}).items():
            tools = set(r.get("tools", []))
            if not tools <= set(self.tools):
                out.append("role %s lists tools outside the global manifest: %s" % (name, sorted(tools - set(self.tools))))
            parent = r.get("parent")
            if parent is None:
                continue
            if parent not in self.roles:
                out.append("role %s has unknown parent %s" % (name, parent))
            elif not tools <= set(self.roles[parent].get("tools", [])):
                out.append("role %s widens its parent %s by %s" % (
                    name, parent, sorted(tools - set(self.roles[parent].get("tools", [])))))
        return out

    def evaluate(self, tool: str, args: Any, agent: Any = None) -> Tuple[bool, str]:
        if tool not in self.tools:
            return False, "tool_not_in_manifest"
        if self.roles is not None:
            if not isinstance(agent, str) or agent not in self.roles:
                return False, "unknown_agent"
            if tool not in self.roles[agent].get("tools", []):
                return False, "tool_not_in_role_manifest:" + agent
        if not isinstance(args, dict):
            return False, "args_must_be_object"
        cfg = self.tools[tool]
        fn = {
            "journey_metrics": self._journey,
            "describe_data": self._journey,
            "sql_query": self._sql,
            "run_analysis": self._code,
            "sanity_check": self._sanity,
        }.get(tool)
        if fn is None:
            return False, "no_evaluator_for_tool"
        return fn(cfg, args)

    @staticmethod
    def _journey(cfg, args):
        return (True, "ok") if not args else (False, "unexpected_args")

    @staticmethod
    def _sanity(cfg, args):
        if set(args) != {"derived_data"} or not isinstance(args["derived_data"], dict):
            return False, "expected_only_derived_data_object"
        return True, "ok"

    def _sql(self, cfg, args):
        if not set(args) <= {"sql", "label"} or "sql" not in args:
            return False, "unexpected_args"
        if "label" in args and not (isinstance(args["label"], str) and _LABEL.match(args["label"])):
            return False, "bad_label"
        return check_sql(args["sql"], cfg, self.tenant)

    def _code(self, cfg, args):
        if set(args) != {"code"}:
            return False, "unexpected_args"
        return check_code(args["code"], cfg)

    # ── rewriting ───────────────────────────────────────────────────────────
    def scope(self, sql: str) -> str:
        row_filter = {} if self.tenant_in_file else self.tenant
        return scope_sql(sql, row_filter, self.window, self.tools["sql_query"]["datasource"])


def check_sql(sql: Any, cfg: Dict[str, Any], tenant: Dict[str, str]) -> Tuple[bool, str]:
    if not isinstance(sql, str) or not sql.strip():
        return False, "sql_must_be_nonempty_string"
    if len(sql) > cfg.get("max_sql_chars", 2000):
        return False, "sql_too_long"
    if "--" in sql or "/*" in sql:
        return False, "sql_comments_not_allowed"
    body = sql.strip().rstrip(";").strip()
    masked = _mask_literals(body)
    if ";" in masked:
        return False, "multiple_statements"
    upper = masked.upper()
    if not upper.startswith("SELECT"):
        return False, "only_select_allowed"
    for kw in cfg["sql_blocklist"]:
        if re.search(r"\b" + re.escape(kw.upper()) + r"\b", upper):
            return False, "blocked_keyword:" + kw.upper()
    if len(re.findall(r"\bSELECT\b", upper)) != 1:
        return False, "subqueries_not_allowed"

    ds = cfg["datasource"]
    m = re.search(r"\bFROM\b(.*?)(?=\bWHERE\b|\bGROUP\b|\bORDER\b|\bLIMIT\b|\bHAVING\b|$)", masked, re.I | re.S)
    if not m:
        return False, "missing_from"
    from_clause = m.group(1)
    if not re.fullmatch(r'\s*"?%s"?(\s+(AS\s+)?(?!WHERE|GROUP|ORDER|LIMIT|HAVING)[A-Za-z_]\w*)?\s*' % re.escape(ds),
                        from_clause, re.I):
        return False, "only_datasource_%s_allowed" % ds

    # Identifier minimisation: raw ids may be counted (COUNT(DISTINCT id)) but never selected, grouped or filtered on.
    for col in cfg.get("sensitive_columns", []):
        left = re.sub(r'\bCOUNT\s*\(\s*DISTINCT\s+"?%s"?\s*\)' % re.escape(col), " ", masked, flags=re.I)
        if re.search(r'"?\b%s\b"?' % re.escape(col), left, re.I):
            return False, "sensitive_column_not_aggregated:" + col
    # Any predicate on a tenant column must be exactly the policy's tenant value.
    if tenant:
        residual = body
        for col, val in tenant.items():
            exact = r'"?\b%s\b"?\s*=\s*\'%s\'' % (re.escape(col), re.escape(str(val).replace("'", "''")))
            residual = re.sub(exact, " ", residual, flags=re.I)
        cols = "|".join(re.escape(c) for c in tenant)
        if re.search(r'"?\b(%s)\b"?\s*(=|!=|<>|<=|>=|<|>|\bIN\b|\bLIKE\b|\bIS\b|\bBETWEEN\b|\bNOT\b)' % cols,
                     residual, re.I):
            return False, "cross_tenant_predicate"
    return True, "ok"


def scope_sql(sql: str, tenant: Dict[str, str], window: Any, ds: str) -> str:
    """Rewrite a validated single-table SELECT so it can only see this tenant's rows in the window."""
    body = sql.strip().rstrip(";").strip()
    masked = _mask_literals(body)

    def q(v: Any) -> str:
        return "'" + str(v).replace("'", "''") + "'"

    clauses = ['"%s" = %s' % (col, q(val)) for col, val in tenant.items()]
    if window:
        col = window.get("column", "__time")
        fmt = window.get("format", "iso")  # iso | text | unix_s | unix_ms
        if fmt == "text":  # column holds zero-padded ISO text (prepare_data.py guarantees it): plain string compare
            clauses.append('"%s" >= %s AND "%s" < %s' % (col, q(window["start"]), col, q(window["end"])))
        else:
            expr = {"iso": 'datetime("%s")', "unix_s": 'datetime("%s", \'unixepoch\')',
                    "unix_ms": 'datetime("%s" / 1000, \'unixepoch\')'}[fmt] % col
            clauses.append('%s >= datetime(%s) AND %s < datetime(%s)' % (expr, q(window["start"]), expr, q(window["end"])))
    scope = " AND ".join(clauses) or "1 = 1"
    # Wrap EVERY table reference (FROM x, JOIN x, `, x`, inside subqueries/CTEs/UNION arms), not just the first, so the
    # scope still holds if the allow-list in check_sql were ever bypassed. One non-recursive pass over the original text.
    kw = r"WHERE|GROUP|ORDER|LIMIT|HAVING|ON|USING|JOIN|LEFT|RIGHT|INNER|OUTER|CROSS|NATURAL|UNION|INTERSECT|EXCEPT|WINDOW"
    pat = re.compile(r'((?:\bFROM|\bJOIN)\s+|,\s*)("?%s"?)(?![\w."])(\s+(?:AS\s+)?(?!(?:%s)\b)([A-Za-z_]\w*))?'
                     % (re.escape(ds), kw), re.I)
    out, last, n = [], 0, 0
    for m in pat.finditer(masked):
        alias = m.group(4) or ds
        out.append(body[last:m.start()])
        out.append("%s(SELECT * FROM %s WHERE %s) AS %s" % (m.group(1), ds, scope, alias))
        last, n = m.end(), n + 1
    if not n:
        raise ValueError("no FROM clause on the datasource")
    out.append(body[last:])
    return "".join(out)


def check_code(code: Any, cfg: Dict[str, Any]) -> Tuple[bool, str]:
    """Static pre-flight only. The enforcement layer is the runtime sandbox (sandbox_child.py)."""
    if not isinstance(code, str) or not code.strip():
        return False, "code_must_be_nonempty_string"
    if len(code.encode()) > cfg["max_code_bytes"]:
        return False, "code_too_large"
    try:
        tree = ast.parse(code)
    except SyntaxError:
        return False, "unparseable_code"
    forbidden = set(cfg["forbidden_modules"])
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for a in node.names:
                if a.name.split(".")[0] in forbidden:
                    return False, "forbidden_import:" + a.name.split(".")[0]
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module.split(".")[0] in forbidden:
                return False, "forbidden_import:" + node.module.split(".")[0]
        elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name) \
                and node.func.id in cfg["forbidden_calls"]:
            return False, "forbidden_call:" + node.func.id
    return True, "ok"
