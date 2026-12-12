"""
Brainwave — Alpha / Beta / Gamma agentic system.

Replaces the previous 3-way classifier (derived_data / generic_insight /
specific_insight) with a multi-label classifier that can activate any
combination of three specialised CrewAI sub-systems.

Each sub-system is a proper CrewAI crew (Agent + Task + Crew(Process.sequential))
mirroring the structure of the original 5-agent _run_crewai pipeline in
inference_app.py.  Each crew ends with a Validator agent + task that performs
sanity + common-sense checks — this is the anti-hallucination guard.

Sub-systems (all CrewAI; LLM is any Bedrock model via Lambda or directly — see llm_provider.py):
    Alpha  — exploration and insights (patterns, cohorts, funnels)
    Beta   — active/intelligent Druid SQL querying with tenant isolation
    Gamma  — advanced statistics (distributions, correlations, hypothesis tests)

Pipeline (called from /brainwave endpoint on inference_app.py):
    1. Classify — Claude picks any subset of {alpha, beta, gamma}
    2. Run selected crews sequentially (each with its own in-crew Validator)
    3. Global validator merges + cross-checks results, writes summary.md
    4. Return artifacts + summary_md_content

Output contract (matches /crewai for backend compatibility):
    {
        "status": "success" | "error",
        "summary_md_content": str,
        "derived_data": {
            "alpha": {...} | None,
            "beta":  {...} | None,
            "gamma": {...} | None,
            "brainwave": {"selected": [...], "reasoning": str},
        },
        "output_files": [<abs paths in output_dir>],
        "validation": {
            "per_crew": {"alpha": "pass|warn|fail", ...},
            "global":   "pass|warn|fail",
            "issues":   [...],
            "confidence": "high|medium|low",
        },
    }
"""

from __future__ import annotations

import os
import re
import sys
import json
import time
import logging
import subprocess
import functools
import threading
from typing import Any, Dict, List, Optional, Tuple, Callable

import pandas as pd
import numpy as np

logger = logging.getLogger("brainwave")


# ═════════════════════════════════════════════════════════════════════════════
# Progress events
#
# run_brainwave() is a long synchronous call. While it runs, it appends small
# structured events to an in-memory store keyed by "<session_id>/<chat_id>".
# The /brainwave/progress endpoint serves them so the backend can show live,
# meaningful status. Events carry only structure (type / system / counts);
# user-facing wording is decided by the backend.
# ═════════════════════════════════════════════════════════════════════════════

# Max seconds a single LLM-generated analysis script may run (charts, stats on the slice).
CODE_EXEC_TIMEOUT = int(os.getenv("CODE_EXEC_TIMEOUT", "600"))
# Hard cap per CrewAI agent (stops endless 'Action and Final Answer' parse-retry loops), and a
# whole-run budget: crews that have not started when it is exceeded are skipped.
AGENT_MAX_SECONDS = int(os.getenv("BRAINWAVE_AGENT_MAX_SECONDS", "120"))
SCRIPT_MAX_SECONDS = int(os.getenv("BRAINWAVE_SCRIPT_MAX_SECONDS", "100"))  # per generated script
# CREW_VERBOSE=true prints each agent's thoughts / tool calls / final answers into the server log.
CREW_VERBOSE = os.getenv("CREW_VERBOSE", "false").lower() == "true"
BRAINWAVE_BUDGET_SEC = int(os.getenv("BRAINWAVE_BUDGET_SEC", "540"))

_PROGRESS_LOCK = threading.Lock()
_PROGRESS_STORE: Dict[str, Dict[str, Any]] = {}
_PROGRESS_TTL_SECONDS = 3600
_PROGRESS_MAX_EVENTS = 200


def _purge_stale_progress(now: float) -> None:
    """Drop runs not touched for an hour. Caller must hold _PROGRESS_LOCK."""
    stale = [k for k, v in _PROGRESS_STORE.items() if now - v["updated"] > _PROGRESS_TTL_SECONDS]
    for k in stale:
        _PROGRESS_STORE.pop(k, None)


def progress_start(key: str) -> None:
    """Reset the event log for a run."""
    now = time.time()
    with _PROGRESS_LOCK:
        _purge_stale_progress(now)
        _PROGRESS_STORE[key] = {"events": [], "next_seq": 0, "updated": now, "finished": False}


def progress_emit(key: Optional[str], event_type: str, **fields: Any) -> None:
    """Append an event. Never raises — progress reporting must not break a run."""
    if not key:
        return
    try:
        now = time.time()
        with _PROGRESS_LOCK:
            run = _PROGRESS_STORE.get(key)
            if run is None:
                return
            event = {"seq": run["next_seq"], "ts": now, "type": event_type, **fields}
            run["next_seq"] += 1
            run["events"].append(event)
            if len(run["events"]) > _PROGRESS_MAX_EVENTS:
                run["events"] = run["events"][-_PROGRESS_MAX_EVENTS:]
            run["updated"] = now
            if event_type in ("done", "failed"):
                run["finished"] = True
    except Exception as e:  # pragma: no cover - defensive
        logger.debug(f"[Brainwave] progress_emit failed: {e}")


def progress_get(key: str, since: int = -1) -> Dict[str, Any]:
    """Return events with seq > since, plus whether the run has finished."""
    with _PROGRESS_LOCK:
        run = _PROGRESS_STORE.get(key)
        if run is None:
            return {"found": False, "events": [], "finished": False}
        events = [e for e in run["events"] if e["seq"] > since]
        return {"found": True, "events": events, "finished": run["finished"]}


def _crew_progress_callback(key: Optional[str], system: str, total_tasks: int) -> Optional[Callable]:
    """Build a CrewAI task_callback that emits one event per finished task."""
    if not key:
        return None
    counter = {"done": 0}

    def _on_task_done(_output: Any = None) -> None:
        index = counter["done"]
        counter["done"] += 1
        progress_emit(key, "task_done", system=system, task_index=index, task_total=total_tasks)

    return _on_task_done


# ═════════════════════════════════════════════════════════════════════════════
# Shared helpers (mirror the ones in inference_app.py so this module is
# self-contained; the inference app passes its own copies in via `deps`).
# ═════════════════════════════════════════════════════════════════════════════

class BrainwaveDeps:
    """
    Bundle of dependencies passed in from inference_app.py so this module
    doesn't have to re-import them.

    Callables:
        druid_run_sql(sql: str) -> {"rows": [...], "error": str|None}
        druid_validate_where(where_clause: str) -> str
        druid_format_timestamp(ts: str) -> str
        build_journey_csv(df, output_dir) -> (journey_df, metrics, journey_csv_path)
        sanitize_code(code: str) -> str

    Constants:
        DRUID_DATASOURCE, DRUID_DEFAULT_TIME_START, DRUID_DEFAULT_TIME_END,
        DATA_SLICE_SIZE, DRUID_SQL_BLOCKLIST,
        ANTHROPIC_API_KEY, CLAUDE_MODEL
    """
    def __init__(
        self,
        druid_run_sql,
        druid_validate_where,
        druid_format_timestamp,
        build_journey_csv,
        sanitize_code,
        DRUID_DATASOURCE: str,
        DRUID_DEFAULT_TIME_START: str,
        DRUID_DEFAULT_TIME_END: str,
        DATA_SLICE_SIZE: int,
        DRUID_SQL_BLOCKLIST: List[str],
        ANTHROPIC_API_KEY: str,
        CLAUDE_MODEL: str,
    ):
        self.druid_run_sql = druid_run_sql
        self.druid_validate_where = druid_validate_where
        self.druid_format_timestamp = druid_format_timestamp
        self.build_journey_csv = build_journey_csv
        self.sanitize_code = sanitize_code
        self.DRUID_DATASOURCE = DRUID_DATASOURCE
        self.DRUID_DEFAULT_TIME_START = DRUID_DEFAULT_TIME_START
        self.DRUID_DEFAULT_TIME_END = DRUID_DEFAULT_TIME_END
        self.DATA_SLICE_SIZE = DATA_SLICE_SIZE
        self.DRUID_SQL_BLOCKLIST = list(DRUID_SQL_BLOCKLIST)
        self.ANTHROPIC_API_KEY = ANTHROPIC_API_KEY
        self.CLAUDE_MODEL = CLAUDE_MODEL


# ═════════════════════════════════════════════════════════════════════════════
# LLM setup — mirrors _run_crewai in inference_app.py
# ═════════════════════════════════════════════════════════════════════════════

def _configure_litellm(deps: BrainwaveDeps) -> None:
    """One-time LiteLLM configuration — safe to call multiple times."""
    import litellm
    litellm.drop_params = True
    litellm.set_verbose = False
    os.environ.setdefault("LITELLM_LOG", "ERROR")
    for _n in ("LiteLLM", "litellm"):  # litellm resets its log level on import
        logging.getLogger(_n).setLevel(getattr(logging, os.getenv("LITELLM_LOG_LEVEL", "WARNING").upper(), logging.WARNING))
    litellm.num_retries = 5
    litellm.retry_after = 6

    # The LLM (any Bedrock model, via Lambda or directly) is chosen by LLM_PROVIDER — see llm_provider.py.
    # `deps.ANTHROPIC_API_KEY` / `deps.CLAUDE_MODEL` are legacy fields kept for API compatibility only.
    import llm_provider
    llm_provider.configure_litellm_env(litellm)

    def _safe_gsp(orig):
        @functools.wraps(orig)
        def _s(*a, model="", custom_llm_provider="", **kw):
            try:
                r = orig(*a, model=model, custom_llm_provider=custom_llm_provider, **kw)
                return r if r is not None else []
            except Exception:
                return []
        return _s

    try:
        import litellm.litellm_core_utils.get_supported_openai_params as _gm
        _gm.get_supported_openai_params = _safe_gsp(_gm.get_supported_openai_params)
    except Exception:
        pass
    try:
        if hasattr(litellm, "get_supported_openai_params"):
            litellm.get_supported_openai_params = _safe_gsp(litellm.get_supported_openai_params)
    except Exception:
        pass


def _build_llm(deps: BrainwaveDeps, temperature: float = 0.2, max_tokens: int = 2048):
    """Return a CrewAI-native LLM for the configured provider, else a LangChain chat model."""
    import llm_provider
    try:
        from crewai import LLM as CrewLLM
        return CrewLLM(**llm_provider.crewai_llm_kwargs(temperature=temperature, max_tokens=max_tokens))
    except Exception as e:
        logger.warning(f"[Brainwave] CrewAI LLM unavailable ({e}); using LangChain chat model")
        return llm_provider.langchain_fallback_llm(temperature=temperature, max_tokens=max_tokens)


def _llm_call(llm_ref, messages, max_retries: int = 5):
    """
    Call LLM with backoff — mirrors _llm_call_with_backoff in _run_crewai.
    Works for both CrewAI native LLM and LangChain chat models. Returns an object
    with `.content` attribute, with any inline <think>…</think> reasoning removed.
    """
    from llm_provider import strip_reasoning
    is_crewai_llm = not hasattr(llm_ref, "invoke")

    for attempt in range(max_retries):
        try:
            if is_crewai_llm:
                oai_msgs = []
                for m in messages:
                    role = getattr(m, "type", "user")
                    if role == "human":
                        role = "user"
                    oai_msgs.append({"role": role, "content": m.content})
                raw = llm_ref.call(oai_msgs)

                class _Resp:
                    def __init__(self, text):
                        self.content = text
                return _Resp(strip_reasoning(raw if isinstance(raw, str) else str(raw)))
            resp = llm_ref.invoke(messages)
            if isinstance(getattr(resp, "content", None), str):
                resp.content = strip_reasoning(resp.content)
            return resp
        except Exception as e:
            err = str(e).lower()
            if "rate_limit" in err or "429" in err or "too many requests" in err:
                wait = 3 * (2 ** attempt)
                logger.warning(f"[Brainwave] Rate limit — sleeping {wait}s (attempt {attempt+1})")
                time.sleep(wait)
            else:
                raise
    raise RuntimeError(f"LLM call failed after {max_retries} retries")


# ═════════════════════════════════════════════════════════════════════════════
# Classifier — multi-label {alpha, beta, gamma}
# ═════════════════════════════════════════════════════════════════════════════

_CLASSIFIER_PROMPT = """You are the routing brain for a data analytics platform.
Given a user query, decide which of three specialised agentic sub-systems should run.
You may pick ONE, TWO, or ALL THREE — but at least one must be selected.

Sub-systems:
- ALPHA: Exploration and Insights.
    Best when the query asks for behaviour patterns, cohorts, funnels, journey
    interpretation, "why do X users do Y", overviews, or narrative discovery.

- BETA: Active/Intelligent SQL Querying.
    Best when the query asks for specific aggregates, counts, tops, exact
    numeric answers, "how many X did Y", filtered lookups, or anything that
    can be answered by writing SQL against the raw event data.

- GAMMA: Data Analysis & Advanced Statistics.
    Best when the query asks about distributions, correlations, significance,
    trends over time, comparisons between groups, or requires statistical
    rigor (tests, confidence, effect size).

Return ONLY valid JSON — no markdown, no explanation:
{{
    "alpha":     true|false,
    "beta":      true|false,
    "gamma":     true|false,
    "primary":   "alpha"|"beta"|"gamma",
    "reasoning": "one short sentence"
}}

Rules:
- If the query needs numbers AND context, pick BOTH beta and alpha.
- If the query needs numbers AND rigor, pick BOTH beta and gamma.
- If the query is purely exploratory, pick alpha only.
- If unclear, pick alpha + beta.

User query: {query}
Data columns available: {columns}
"""


def classify_brainwave(query: str, df: pd.DataFrame, deps: BrainwaveDeps) -> Dict[str, Any]:
    """
    Single Claude call — returns which sub-systems to run.
    Always returns at least one system flagged True (fallback: alpha).
    """
    columns = list(df.columns)[:20] if df is not None and not df.empty else []

    try:
        from langchain.schema import HumanMessage
        llm = _build_llm(deps, temperature=0.0, max_tokens=256)
        prompt = _CLASSIFIER_PROMPT.format(query=query, columns=columns)
        resp = _llm_call(llm, [HumanMessage(content=prompt)])
        raw = resp.content.strip()

        start = raw.find("{")
        end = raw.rfind("}") + 1
        parsed = json.loads(raw[start:end]) if start >= 0 else {}

        alpha = bool(parsed.get("alpha", False))
        beta  = bool(parsed.get("beta",  False))
        gamma = bool(parsed.get("gamma", False))

        if not (alpha or beta or gamma):
            alpha = True

        primary = parsed.get("primary") or (
            "alpha" if alpha else ("beta" if beta else "gamma")
        )
        return {
            "alpha": alpha, "beta": beta, "gamma": gamma,
            "primary": primary,
            "reasoning": parsed.get("reasoning", ""),
        }
    except Exception as e:
        logger.warning(f"[Brainwave] Classifier failed ({e}) — falling back to alpha+beta")
        return {
            "alpha": True, "beta": True, "gamma": False,
            "primary": "alpha",
            "reasoning": f"Classifier fallback due to error: {e}",
        }


# ═════════════════════════════════════════════════════════════════════════════
# Utility: _flatten_dict + _sanity_check_result
# _sanity_check_result is a pure-Python deterministic check that the in-crew
# Validator agent wraps via _SanityCheckTool (see below).
# ═════════════════════════════════════════════════════════════════════════════

def _flatten_dict(d: Any, prefix: str = "") -> List[Tuple[str, Any]]:
    """Flatten a nested dict into (dotted_key, value) tuples."""
    out: List[Tuple[str, Any]] = []
    if isinstance(d, dict):
        for k, v in d.items():
            key = f"{prefix}.{k}" if prefix else str(k)
            out.extend(_flatten_dict(v, key))
    else:
        out.append((prefix, d))
    return out


def _sanity_check_result(
    system_name: str,
    result: Dict[str, Any],
    df: pd.DataFrame,
    output_dir: str,
) -> Dict[str, Any]:
    """
    Deterministic sanity checks on a crew's output.

    Checks:
      1. output_files list exists, files exist on disk, each file > 500 bytes
      2. summary_file exists and is non-empty markdown
      3. derived_data JSON-serialisable, no NaN/Inf, keys are strings
      4. Numeric ranges: rates in [0,1], correlations in [-1,1], p-values in [0,1]
      5. Any column referenced in derived_data exists in df
      6. Statistical tests have adequate sample size where applicable

    Returns:
        {"status": "pass|warn|fail", "issues": [...], "checks_passed": int, "checks_total": int}
    """
    issues: List[str] = []
    checks_total = 0
    checks_passed = 0

    output_files: List[str] = result.get("output_files", []) or []
    derived_data: Dict[str, Any] = result.get("derived_data", {}) or {}
    summary_file: Optional[str] = result.get("summary_file")

    # 1) Files exist and are non-trivial
    for fpath in output_files:
        checks_total += 1
        if not os.path.exists(fpath):
            issues.append(f"missing_file: {os.path.basename(fpath)}")
            continue
        if os.path.getsize(fpath) < 500:
            issues.append(f"tiny_file: {os.path.basename(fpath)} ({os.path.getsize(fpath)}B)")
            continue
        checks_passed += 1

    # 2) Summary file
    checks_total += 1
    if summary_file and os.path.exists(summary_file) and os.path.getsize(summary_file) > 50:
        checks_passed += 1
    else:
        issues.append(f"missing_or_empty_summary: {system_name}")

    # 3) derived_data JSON-safety
    checks_total += 1
    try:
        json.dumps(derived_data, default=str)
        def _scan(obj):
            if isinstance(obj, dict):
                for v in obj.values():
                    _scan(v)
            elif isinstance(obj, list):
                for v in obj:
                    _scan(v)
            elif isinstance(obj, float):
                if np.isnan(obj) or np.isinf(obj):
                    raise ValueError("NaN or Inf in derived_data")
        _scan(derived_data)
        checks_passed += 1
    except Exception as e:
        issues.append(f"derived_data_invalid: {e}")

    # 4) Numeric range checks — best-effort key-name heuristics
    for key, val in _flatten_dict(derived_data):
        low = key.lower()
        if not isinstance(val, (int, float)) or isinstance(val, bool):
            continue
        matched_rate = any(k in low for k in ["rate", "conversion", "ratio", "probability", "share"])
        matched_corr = "correlation" in low or low.endswith("_corr") or low == "r"
        matched_pval = low.startswith("p_") or "p_value" in low or "pvalue" in low

        if matched_rate:
            checks_total += 1
            if 0 <= val <= 1 or 0 <= val <= 100:
                checks_passed += 1
            else:
                issues.append(f"out_of_range_rate: {key}={val}")
        if matched_corr:
            checks_total += 1
            if -1.0 <= val <= 1.0:
                checks_passed += 1
            else:
                issues.append(f"out_of_range_correlation: {key}={val}")
        if matched_pval:
            checks_total += 1
            if 0.0 <= val <= 1.0:
                checks_passed += 1
            else:
                issues.append(f"out_of_range_pvalue: {key}={val}")

        # Strict count-key match — must be an obvious count token, not a
        # stray substring like "n_" inside "correlation_a_b".
        _tokens = re.split(r"[.\s]", low)
        _last = _tokens[-1] if _tokens else low
        _is_count_key = (
            _last == "count"
            or _last.endswith("_count") or _last.startswith("count_")
            or _last.startswith("num_") or _last.startswith("n_")
            or _last in ("sessions", "users", "events")
            or _last.endswith("_sessions") or _last.endswith("_users") or _last.endswith("_events")
        )
        if _is_count_key and not (matched_rate or matched_corr or matched_pval):
            checks_total += 1
            if val >= 0:
                checks_passed += 1
            else:
                issues.append(f"negative_count: {key}={val}")

    # 5) Sample-size flag
    for key, val in _flatten_dict(derived_data):
        if isinstance(val, (int, float)) and any(
            k in key.lower() for k in ["sample_size", "_n", "num_samples"]
        ):
            if val < 5:
                issues.append(f"small_sample: {key}={val} (<5)")

    status = "pass"
    if issues:
        hard = ["missing_file", "derived_data_invalid", "out_of_range",
                "negative_count", "missing_or_empty_summary"]
        if any(any(h in i for h in hard) for i in issues):
            status = "fail"
        else:
            status = "warn"

    return {
        "status": status,
        "issues": issues,
        "checks_passed": checks_passed,
        "checks_total": checks_total,
    }


# ═════════════════════════════════════════════════════════════════════════════
# CrewAI TOOLS — mirror _SubprocessCodeTool / _JourneyAnalysisTool in _run_crewai
# ═════════════════════════════════════════════════════════════════════════════

# Runs a generated analysis script, then ALWAYS writes the results JSON the pipeline reads.
# Outputs are verified on disk; derived_data/summary come from the script's own variables when present.
_HARNESS_TEMPLATE = """import json, os, sys, traceback
_script, _results, _out, _prefix, _started = {script!r}, {results!r}, {out_dir!r}, {prefix!r}, {started!r}
_ns = {{"__name__": "__main__", "__file__": _script}}
_err = None
try:
    with open(_script, encoding="utf-8") as _fh:
        exec(compile(_fh.read(), _script, "exec"), _ns)
except SystemExit as _e:
    if _e.code not in (None, 0):
        _err = "SystemExit: " + str(_e.code)
except BaseException:
    _err = traceback.format_exc()
finally:
    try:
        _files = [f for f in (_ns.get("output_files") or []) if isinstance(f, str) and os.path.exists(f)]
        for _fn in sorted(os.listdir(_out)):
            _fp = os.path.join(_out, _fn)
            if (_fn.startswith(_prefix + "_") and not _fn.endswith(".py") and os.path.isfile(_fp)
                    and os.path.getsize(_fp) > 0 and os.path.getmtime(_fp) >= _started - 1 and _fp not in _files):
                _files.append(_fp)
        _dd = _ns.get("derived_data")
        _safe = {{}}
        for _k, _v in (_dd.items() if isinstance(_dd, dict) else []):
            try:
                json.dumps(_v)
                _safe[str(_k)] = _v
            except Exception:
                _safe[str(_k)] = str(_v)
        with open(_results, "w") as _rf:
            json.dump({{"derived_data": _safe, "output_files": _files,
                       "summary": str(_ns.get("summary", "")), "error": _err}}, _rf)
    except Exception:
        traceback.print_exc()
if _err:
    sys.stderr.write(_err)
    sys.exit(1)
"""


def _build_subprocess_code_tool(
    system_name: str,
    df: pd.DataFrame,
    journey_df: Optional[pd.DataFrame],
    csv_path: str,
    journey_csv: str,
    output_dir: str,
    llm_ref,
    deps: BrainwaveDeps,
    file_prefix: str,
):
    """
    CrewAI code-execution tool. Mirrors _SubprocessCodeTool from _run_crewai
    with a per-system filename prefix so Alpha/Beta/Gamma outputs don't collide.
    """
    from crewai.tools import BaseTool
    from pydantic import ConfigDict

    class _SubprocCode(BaseTool):
        name: str = f"{system_name.title()} Python Code Executor"
        description: str = (
            f"Generate and execute Python analysis/visualization scripts for the "
            f"{system_name} sub-system. Provide a clear task description. "
            f"The tool writes a .py script, runs it as a subprocess in {output_dir}, "
            f"and returns saved file names + a data summary. All outputs are prefixed "
            f"with '{file_prefix}_' so they don't collide with other sub-systems."
        )
        model_config = ConfigDict(arbitrary_types_allowed=True)
        _df: object = None
        _jdf: object = None
        _csv: str = ""
        _jcsv: str = ""
        _out: str = ""
        _llm: object = None
        _prefix: str = ""
        _call_idx: int = 0

        def __init__(self, **data):
            super().__init__(**data)
            self._df = df
            self._jdf = journey_df
            self._csv = csv_path
            self._jcsv = journey_csv
            self._out = output_dir
            self._llm = llm_ref
            self._prefix = file_prefix

        def _run(self, task_description: str) -> str:
            if isinstance(task_description, dict):
                task_description = task_description.get(
                    "description", task_description.get("task", str(task_description))
                )

            self._call_idx = getattr(self, "_call_idx", 0) + 1

            os.makedirs(self._out, exist_ok=True)
            ts = int(time.time() * 1000) % 10_000_000
            results_json = os.path.join(self._out, f"_{self._prefix}_results_{ts}.json")
            py_file = os.path.join(self._out, f"_{self._prefix}_script_{ts}.py")

            j_info = ""
            if self._jdf is not None and len(self._jdf) > 0:
                j_info = (
                    f"\nJourney CSV: {self._jcsv}\n"
                    f"Journey columns (name: dtype) - ONLY these exist: "
                    f"{', '.join(f'{c}: {t}' for c, t in self._jdf.dtypes.astype(str).items())}\n"
                    f"Journey shape: {self._jdf.shape}\n"
                    f"Journey sample:\n{self._jdf.head(2).to_string()[:300]}\n"
                )

            raw_info = (
                f"Raw CSV: {self._csv}\n"
                f"Raw columns (name: dtype) - ONLY these exist: "
                f"{', '.join(f'{c}: {t}' for c, t in self._df.dtypes.astype(str).items())}\n"
                f"Raw shape: {self._df.shape}\n"
                f"Raw sample (2 rows):\n{self._df.head(2).to_string()[:400]}"
            )

            results_json_repr = repr(results_json)
            prefix = self._prefix
            prompt = f"""IMPORTANT: Output ONLY raw executable Python code. No markdown, no prose.
First line must be `import` or `#`.

Task: {task_description[:600]}

Data:
{raw_info}{j_info}
Output directory: {repr(self._out)}
Results JSON: {results_json_repr}
File prefix (use in ALL output filenames): {prefix!r}

Requirements:
1. Import pandas, numpy; use matplotlib.use('Agg') BEFORE importing pyplot; import seaborn.
2. Load data with pd.read_csv() using the exact paths above.
3. Perform the analysis described.
4. Save every chart with plt.savefig(path, dpi=150, bbox_inches='tight') then plt.close().
5. ALL output filenames MUST start with '{prefix}_' (e.g. '{prefix}_distribution.png').
6. Collect all saved file paths in list `output_files`.
7. Store key metrics in dict `derived_data` — JSON-serialisable, no NaN.
8. Write a 2-3 sentence `summary` string.
9. End the script with EXACTLY this block:
import json as _json_mod
_safe = {{}}
for _k, _v in derived_data.items():
    try:
        _json_mod.dumps(_v)
        _safe[_k] = _v
    except Exception:
        _safe[_k] = str(_v)
with open({results_json_repr}, 'w') as _rf:
    _json_mod.dump({{'derived_data': _safe, 'output_files': [f for f in output_files if __import__('os').path.exists(f)], 'summary': str(summary)}}, _rf)
10. Handle NaN. No plt.show(). Use seaborn whitegrid style.
11. Use ONLY the column names listed above; check a column exists before using it and skip that
    step gracefully if not. Convert time columns with pd.to_datetime(col, errors='coerce', utc=True)
    then .dt.tz_localize(None) BEFORE any .dt.to_period(...) / resampling, and drop NaT rows.
    Suppress warnings (import warnings; warnings.filterwarnings('ignore')).
    The script must ALWAYS reach the final results-JSON block, even if some steps are skipped.
"""
            try:
                from langchain.schema import HumanMessage as _HM
                messages = [_HM(content=prompt)]
                run_started = time.time()
                proc = None
                harness_file = os.path.join(self._out, f"_{prefix}_run_{ts}.py")

                def _recent_outputs() -> list:
                    """Files this tool's prefix produced since the run started (disk is the source of truth)."""
                    found = []
                    for fn in sorted(os.listdir(self._out)):
                        fp = os.path.join(self._out, fn)
                        if (fn.startswith(prefix + "_") and not fn.endswith(".py")
                                and os.path.isfile(fp) and os.path.getsize(fp) > 0
                                and os.path.getmtime(fp) >= run_started - 1):
                            found.append(fp)
                    return found

                for attempt in (1, 2):
                    resp = _llm_call(self._llm, messages)
                    code = resp.content.replace("```python", "").replace("```", "").strip()
                    code = deps.sanitize_code(code)

                    if len(code) < 50:
                        return "FAILED: code generation returned insufficient code. Do not claim any output files."

                    with open(py_file, "w", encoding="utf-8") as fh:
                        fh.write(code)
                    # The harness runs the generated script and ALWAYS writes the results JSON afterwards
                    # (even if the script crashes midway or forgets the results block), so a missing JSON
                    # is never the reason a step is reported as failed.
                    with open(harness_file, "w", encoding="utf-8") as fh:
                        fh.write(_HARNESS_TEMPLATE.format(
                            script=py_file, results=results_json, out_dir=self._out,
                            prefix=prefix, started=run_started,
                        ))
                    logger.info(
                        f"[Brainwave/{prefix}] Running script: {os.path.basename(py_file)} (attempt {attempt})"
                    )

                    script_timeout = min(CODE_EXEC_TIMEOUT, SCRIPT_MAX_SECONDS)
                    try:
                        proc = subprocess.run(
                            [sys.executable, harness_file],
                            capture_output=True, text=True, timeout=script_timeout,
                            cwd=self._out,
                        )
                    except subprocess.TimeoutExpired:
                        logger.warning(f"[Brainwave/{prefix}] Script timed out after {script_timeout}s")
                        names = [os.path.basename(f) for f in _recent_outputs()]
                        return (
                            f"FAILED: script timed out after {script_timeout}s. "
                            f"Files that exist on disk: {names}. Do not claim any other files."
                        )
                    if proc.returncode == 0:
                        logger.info(f"[Brainwave/{prefix}] Script completed")
                        break
                    logger.warning(
                        f"[Brainwave/{prefix}] Script exit {proc.returncode}: {proc.stderr[-400:]}"
                    )
                    messages = [_HM(content=(
                        prompt + "\n\nYour previous script failed with this error:\n"
                        f"{proc.stderr[-800:]}\n\nPrevious script:\n{code[:3000]}\n\n"
                        "Return the corrected complete script only."
                    ))]

                # Verify against the disk, not against what the model says it produced.
                rd = {}
                if os.path.exists(results_json):
                    try:
                        with open(results_json) as fh:
                            rd = json.load(fh)
                    except Exception as e:
                        logger.warning(f"[Brainwave/{prefix}] results JSON unreadable: {e}")
                verified = [f for f in rd.get("output_files", []) if os.path.exists(f)]
                for f in _recent_outputs():
                    if f not in verified:
                        verified.append(f)
                fnames = [os.path.basename(f) for f in verified]
                ok = proc is not None and proc.returncode == 0
                err_tail = "" if ok or proc is None else (proc.stderr.strip().splitlines() or [""])[-1][:200]
                head = "SUCCESS" if ok else f"PARTIAL (script failed: {err_tail})" if fnames else f"FAILED ({err_tail})"
                return (
                    f"{head}\n"
                    f"Files that exist on disk: {fnames}\n"
                    f"Summary: {str(rd.get('summary', ''))[:300]}\n"
                    f"Metrics: {str(rd.get('derived_data', {}))[:200]}\n"
                    "Only reference the files listed above."
                )
            except Exception as e:
                logger.error(f"[Brainwave/{prefix}] Code tool error: {e}")
                return f"Code execution failed: {e}"

    return _SubprocCode()


def _build_journey_tool(
    system_name: str,
    df: pd.DataFrame,
    journey_metrics: Dict[str, Any],
    journey_csv: str,
    journey_available: bool,
):
    """Read-only journey metrics tool — no LLM tokens consumed."""
    from crewai.tools import BaseTool
    from pydantic import ConfigDict

    class _JourneyTool(BaseTool):
        name: str = f"{system_name.title()} Journey Metrics"
        description: str = (
            "Returns pre-computed user journey metrics: sessions, conversion "
            "rates, cohort data, top events. No parameters needed."
        )
        model_config = ConfigDict(arbitrary_types_allowed=True)

        def _run(self, q: str) -> str:
            lines = ["=== USER JOURNEY METRICS ==="]
            for k, v in journey_metrics.items():
                if isinstance(v, dict):
                    lines.append(f"{k}:")
                    for kk, vv in list(v.items())[:8]:
                        lines.append(f"  {kk}: {vv}")
                else:
                    lines.append(f"{k}: {v}")
            if journey_available and df is not None:
                lines.append(f"\n=== RAW DATA === {df.shape[0]} rows x {df.shape[1]} cols")
                lines.append(f"Columns: {list(df.columns)[:15]}")
                event_col = next(
                    (c for c in ["event_type", "eventType", "event_name"] if c in df.columns),
                    None,
                )
                if event_col:
                    lines.append(f"Top events:\n{df[event_col].value_counts().head(8).to_string()}")
            lines.append(f"Journey CSV: {journey_csv}")
            return "\n".join(lines)

    return _JourneyTool()


def _build_sanity_check_tool(
    system_name: str,
    df: pd.DataFrame,
    output_dir: str,
    file_prefix: str,
    summary_filename: str,
):
    """
    CrewAI tool wrapping _sanity_check_result. The Validator agent uses this
    to get a deterministic report on all the files/metrics its sibling agents
    have produced so far, then reasons over the findings.

    Returns a JSON string containing the report and a list of files that
    were inspected.
    """
    from crewai.tools import BaseTool
    from pydantic import ConfigDict

    class _SanityTool(BaseTool):
        name: str = f"{system_name.title()} Sanity Check"
        description: str = (
            f"Run deterministic sanity + common-sense checks on all files "
            f"produced so far by the {system_name} crew (files prefixed with "
            f"'{file_prefix}_' in {output_dir}). Returns a JSON report with "
            f"'status', 'issues', 'checks_passed', 'checks_total', and the list "
            f"of files inspected. Call this BEFORE writing the final summary."
        )
        model_config = ConfigDict(arbitrary_types_allowed=True)

        def _run(self, q: str) -> str:
            # Collect files matching this system's prefix
            output_files: List[str] = []
            derived_data: Dict[str, Any] = {}

            if os.path.isdir(output_dir):
                for entry in sorted(os.listdir(output_dir)):
                    if entry.startswith("_"):
                        continue
                    if not entry.startswith(f"{file_prefix}_"):
                        continue
                    fpath = os.path.join(output_dir, entry)
                    if os.path.isfile(fpath):
                        output_files.append(fpath)

                # Merge derived_data from any _<prefix>_results_*.json files
                for entry in os.listdir(output_dir):
                    if entry.startswith(f"_{file_prefix}_results_") and entry.endswith(".json"):
                        try:
                            with open(os.path.join(output_dir, entry)) as fh:
                                d = json.load(fh)
                            derived_data.update(d.get("derived_data", {}) or {})
                        except Exception:
                            pass

            summary_file = os.path.join(output_dir, summary_filename)
            result_snapshot = {
                "status": "success",
                "output_files": output_files,
                "derived_data": derived_data,
                "summary_file": summary_file if os.path.exists(summary_file) else None,
            }
            report = _sanity_check_result(system_name, result_snapshot, df, output_dir)
            report["files_inspected"] = [os.path.basename(f) for f in output_files]
            report["derived_keys"] = list(derived_data.keys())[:20]
            return json.dumps(report, default=str)

    return _SanityTool()


def _build_druid_query_tool(
    df: pd.DataFrame,
    output_dir: str,
    client_id: Optional[str],
    project_id: Optional[str],
    time_start: Optional[str],
    time_end: Optional[str],
    llm_ref,
    deps: BrainwaveDeps,
    max_retries: int = 3,
):
    """
    Beta's Druid execution tool. The SQL Executor agent calls this with a
    task description. The tool internally:
      1. Asks the LLM to plan 1-3 Druid SQL queries
      2. Injects tenant filters (client_id, project_id, __time)
      3. Blocks DDL/DML
      4. Executes each; on failure retries with error-feedback re-planning
      5. Falls back to pandas on the slice if all Druid attempts fail
      6. Writes results to beta_<label>.csv files in output_dir
    """
    from crewai.tools import BaseTool
    from pydantic import ConfigDict

    class _DruidQueryTool(BaseTool):
        name: str = "Beta Druid Query Executor"
        description: str = (
            "Plan and execute Druid SQL queries to answer the analytical task. "
            "Automatically injects tenant filters, blocks unsafe SQL, retries "
            "with error feedback on failure, and writes result CSVs to the output "
            "directory prefixed 'beta_'. Provide a clear task description as input."
        )
        model_config = ConfigDict(arbitrary_types_allowed=True)

        def _run(self, task_description: str) -> str:
            if isinstance(task_description, dict):
                task_description = task_description.get(
                    "description", task_description.get("task", str(task_description))
                )

            all_queries: List[Dict[str, Any]] = []
            output_files: List[str] = []
            derived: Dict[str, Any] = {}
            query_errors: List[str] = []

            planned = _plan_beta_queries(
                task_description, df,
                client_id, project_id, time_start, time_end,
                llm_ref, deps,
            )
            if not planned:
                query_errors.append("planner_no_queries")

            for pq in planned:
                attempt_result = None
                for attempt in range(max_retries):
                    attempt_result = _execute_beta_query(
                        pq, client_id, project_id, time_start, time_end, deps,
                    )
                    if attempt_result["status"] == "success":
                        break
                    prev_err = attempt_result.get("error", "unknown")
                    logger.warning(
                        f"[Brainwave/beta] {pq['label']} attempt {attempt+1}/{max_retries} "
                        f"failed: {prev_err[:200]}"
                    )
                    reflowed = _plan_beta_queries(
                        f"Fix this specific sub-query — original task: {task_description}\n"
                        f"Failed query purpose: {pq.get('purpose', '')}\n"
                        f"Failed SQL: {pq['sql']}",
                        df, client_id, project_id, time_start, time_end,
                        llm_ref, deps, prev_error=prev_err,
                    )
                    if reflowed:
                        pq = reflowed[0]
                    time.sleep(1)

                entry = {
                    "label": pq.get("label", "unlabelled"),
                    "purpose": pq.get("purpose", ""),
                    "final_sql": attempt_result["final_sql"] if attempt_result else pq["sql"],
                    "status": attempt_result["status"] if attempt_result else "error",
                    "row_count": attempt_result["row_count"] if attempt_result else 0,
                    "error": attempt_result.get("error") if attempt_result else "no_attempt",
                }
                all_queries.append(entry)

                if attempt_result and attempt_result["status"] == "success" and attempt_result["rows"]:
                    label = re.sub(r"[^a-z0-9_]", "_", entry["label"].lower())[:40] or "result"
                    csv_out = os.path.join(output_dir, f"beta_{label}.csv")
                    try:
                        pd.DataFrame(attempt_result["rows"]).to_csv(csv_out, index=False)
                        output_files.append(csv_out)
                        derived[f"{entry['label']}_row_count"] = entry["row_count"]
                        derived[f"{entry['label']}_preview"] = attempt_result["rows"][:5]
                    except Exception as e:
                        logger.warning(f"[Brainwave/beta] CSV write failed for {label}: {e}")
                elif attempt_result and attempt_result["status"] == "error":
                    query_errors.append(f"{entry['label']}: {entry['error']}")

            # Fallback to pandas on the slice if ALL queries failed
            fallback_used = False
            if all_queries and not any(q["status"] == "success" for q in all_queries):
                logger.warning("[Brainwave/beta] All Druid queries failed — pandas fallback")
                fallback_used = True
                try:
                    fb = _pandas_fallback(task_description, df, output_dir, "beta", llm_ref, deps)
                    output_files.extend(fb.get("output_files", []))
                    derived.update(fb.get("derived_data", {}))
                except Exception as e:
                    query_errors.append(f"pandas_fallback: {e}")

            # Write a scratch results JSON so the SanityCheckTool + downstream
            # collection can pick up the derived_data
            ts = int(time.time() * 1000) % 10_000_000
            scratch = os.path.join(output_dir, f"_beta_results_{ts}.json")
            try:
                summary_stub = (
                    f"Beta ran {len(all_queries)} queries — "
                    f"{sum(1 for q in all_queries if q['status'] == 'success')} succeeded."
                )
                with open(scratch, "w") as fh:
                    json.dump({
                        "derived_data": {
                            **derived,
                            "queries": all_queries,
                            "fallback_used": fallback_used,
                            "errors": query_errors,
                        },
                        "output_files": output_files,
                        "summary": summary_stub,
                    }, fh, default=str)
            except Exception as e:
                logger.warning(f"[Brainwave/beta] scratch write failed: {e}")

            # Return a compact string so the Executor agent can reason on results
            summary_str = (
                f"Ran {len(all_queries)} Druid queries "
                f"({sum(1 for q in all_queries if q['status'] == 'success')} success, "
                f"{sum(1 for q in all_queries if q['status'] != 'success')} failed"
                f"{', pandas fallback used' if fallback_used else ''}). "
                f"CSV files: {[os.path.basename(f) for f in output_files]}. "
                f"Errors: {query_errors[:3]}"
            )
            return summary_str

    return _DruidQueryTool()


# ═════════════════════════════════════════════════════════════════════════════
# Beta helpers — extracted so the DruidQueryTool can reuse them
# ═════════════════════════════════════════════════════════════════════════════

_BETA_SQL_PROMPT = """You are a Druid SQL specialist for a clickstream analytics database.
Generate 1-3 Druid SQL queries to answer the analytical task.

## Datasource
Table: "{datasource}"
Time column: __time (TIMESTAMP)
Tenant columns (already injected — do NOT include in your WHERE): client_id, project_id
Time range available: {time_start} to {time_end}

## Available columns
{columns}

## Rules
1. Return ONLY valid JSON — no markdown, no prose.
2. Each SQL must be a SELECT (or WITH ... SELECT). No DDL/DML.
3. Do NOT include client_id or project_id in WHERE — they are injected.
4. Do NOT include __time filters — a default time range is injected.
5. Use standard Druid SQL. Use TIME_FLOOR/DATE_TRUNC for time buckets.
6. For each query, provide a short label and what it computes.
7. Include a LIMIT (max 1000) on any raw SELECT to protect the broker.

## Analytical task
{query}

## Previous attempt (may be empty)
{prev_error_context}

## Output format
{{
    "queries": [
        {{
            "label":  "short_snake_case_label",
            "purpose": "what this computes",
            "sql":     "SELECT ... FROM \\"user_journeys\\" WHERE ... LIMIT ..."
        }}
    ]
}}
"""


def _inject_tenant_filters(
    sql: str,
    client_id: Optional[str],
    project_id: Optional[str],
    time_start: Optional[str],
    time_end: Optional[str],
    deps: BrainwaveDeps,
) -> str:
    """
    Inject client_id / project_id / __time filters into the SELECT statement.
    Blocks DDL/DML keywords. Escapes single quotes in tenant IDs.
    """
    if not sql or not sql.strip():
        return sql

    upper = sql.upper().lstrip()
    if not (upper.startswith("SELECT") or upper.startswith("WITH")):
        raise ValueError("Only SELECT/WITH queries are allowed")

    for kw in deps.DRUID_SQL_BLOCKLIST:
        if re.search(r"\b" + re.escape(kw) + r"\b", upper):
            raise ValueError(f"Blocked keyword: {kw}")

    injected: List[str] = []
    if client_id:
        cid = client_id.replace("'", "''")
        injected.append(f'"client_id" = \'{cid}\'')
    if project_id:
        pid = project_id.replace("'", "''")
        injected.append(f'"project_id" = \'{pid}\'')
    if time_start and time_end:
        fs = deps.druid_format_timestamp(time_start)
        fe = deps.druid_format_timestamp(time_end)
        injected.append(
            f'"__time" >= TIMESTAMP \'{fs}\' AND "__time" < TIMESTAMP \'{fe}\''
        )

    if not injected:
        return sql

    clause = " AND ".join(injected)
    where_match = re.search(r"\bWHERE\b", sql, re.IGNORECASE)
    if where_match:
        idx = where_match.end()
        return sql[:idx] + f" ({clause}) AND " + sql[idx:]

    marker = re.search(r"\b(GROUP\s+BY|ORDER\s+BY|LIMIT|HAVING)\b", sql, re.IGNORECASE)
    if marker:
        return sql[:marker.start()] + f"WHERE {clause} " + sql[marker.start():]
    return sql.rstrip().rstrip(";") + f" WHERE {clause}"


def _plan_beta_queries(
    query: str,
    df: pd.DataFrame,
    client_id: Optional[str],
    project_id: Optional[str],
    time_start: Optional[str],
    time_end: Optional[str],
    llm_ref,
    deps: BrainwaveDeps,
    prev_error: str = "",
) -> List[Dict[str, str]]:
    """Ask Claude to plan 1-3 SQL queries. Returns list of {label, purpose, sql}."""
    from langchain.schema import HumanMessage

    columns = list(df.columns)[:30] if df is not None and not df.empty else []
    prev_context = (
        f"Previous attempt failed with: {prev_error[:400]}\nRewrite the SQL to fix."
        if prev_error else ""
    )

    prompt = _BETA_SQL_PROMPT.format(
        datasource=deps.DRUID_DATASOURCE,
        columns=columns,
        query=query,
        time_start=time_start or "unknown",
        time_end=time_end or "unknown",
        prev_error_context=prev_context,
    )
    try:
        resp = _llm_call(llm_ref, [HumanMessage(content=prompt)])
        raw = resp.content.strip()
        start = raw.find("{")
        end = raw.rfind("}") + 1
        parsed = json.loads(raw[start:end]) if start >= 0 else {}
        queries = parsed.get("queries", [])
        cleaned = []
        for q in queries[:3]:
            if not isinstance(q, dict):
                continue
            sql = (q.get("sql") or "").strip()
            if not sql:
                continue
            cleaned.append({
                "label": q.get("label", f"q{len(cleaned)+1}"),
                "purpose": q.get("purpose", ""),
                "sql": sql,
            })
        return cleaned
    except Exception as e:
        logger.warning(f"[Brainwave/beta] Query planning failed: {e}")
        return []


def _execute_beta_query(
    q: Dict[str, str],
    client_id: Optional[str],
    project_id: Optional[str],
    time_start: Optional[str],
    time_end: Optional[str],
    deps: BrainwaveDeps,
) -> Dict[str, Any]:
    """Execute a single Beta query with tenant filter injection."""
    try:
        final_sql = _inject_tenant_filters(
            q["sql"], client_id, project_id, time_start, time_end, deps
        )
    except ValueError as e:
        return {"status": "error", "rows": [], "error": str(e),
                "final_sql": q["sql"], "row_count": 0}

    _ = deps.druid_validate_where(final_sql)

    logger.info(f"[Brainwave/beta] Executing {q.get('label')}: {final_sql[:200]}")
    result = deps.druid_run_sql(final_sql)
    if result.get("error"):
        return {"status": "error", "rows": [], "error": result["error"],
                "final_sql": final_sql, "row_count": 0}
    return {"status": "success", "rows": result.get("rows", []),
            "error": None, "final_sql": final_sql,
            "row_count": len(result.get("rows", []))}


def _pandas_fallback(
    query: str, df: pd.DataFrame, output_dir: str,
    prefix: str, llm_ref, deps: BrainwaveDeps,
) -> Dict[str, Any]:
    """Last-resort: use pandas on the sliced DataFrame when Druid fails entirely."""
    from langchain.schema import HumanMessage
    out_files: List[str] = []
    derived: Dict[str, Any] = {}

    prompt = (
        f"Generate a short Python snippet using pandas on the DataFrame `df` "
        f"(pre-loaded, columns: {list(df.columns)[:20]}) to answer: {query!r}. "
        f"Write output CSVs to {output_dir!r} with names starting '{prefix}_pandas_'. "
        f"Store the CSV paths in list `output_files` and metrics in dict `derived_data`. "
        f"Return only Python code — no markdown."
    )
    try:
        resp = _llm_call(llm_ref, [HumanMessage(content=prompt)])
        code = deps.sanitize_code(resp.content.replace("```python", "").replace("```", "").strip())
        ns = {"df": df.copy(), "pd": pd, "np": np, "os": os,
              "output_files": [], "derived_data": {}}
        exec(code, ns)  # noqa: S102 — deliberate fallback path
        for f in ns.get("output_files", []):
            if isinstance(f, str) and os.path.exists(f):
                out_files.append(f)
        derived.update({k: v for k, v in ns.get("derived_data", {}).items()
                        if isinstance(k, str)})
    except Exception as e:
        logger.warning(f"[Brainwave/beta] pandas fallback exec failed: {e}")
    return {"output_files": out_files, "derived_data": derived}


# ═════════════════════════════════════════════════════════════════════════════
# File collection helpers
# ═════════════════════════════════════════════════════════════════════════════

def _collect_results_json(output_dir: str, file_prefix: str) -> Dict[str, Any]:
    """Merge all `_<prefix>_results_*.json` files into one aggregate."""
    merged: Dict[str, Any] = {"output_files": [], "derived_data": {}, "summary": ""}
    seen = set()
    if not os.path.isdir(output_dir):
        return merged
    for entry in sorted(os.listdir(output_dir)):
        if not (entry.startswith(f"_{file_prefix}_results_") and entry.endswith(".json")):
            continue
        try:
            with open(os.path.join(output_dir, entry)) as fh:
                data = json.load(fh)
            for f in data.get("output_files", []):
                if os.path.exists(f) and f not in seen:
                    merged["output_files"].append(f)
                    seen.add(f)
            merged["derived_data"].update(data.get("derived_data", {}))
            if data.get("summary"):
                merged["summary"] += ("\n" + data["summary"]) if merged["summary"] else data["summary"]
        except Exception as e:
            logger.warning(f"[Brainwave] Could not merge {entry}: {e}")
    return merged


def _collect_output_files(output_dir: str, file_prefix: str) -> List[str]:
    """Scan output_dir for files starting with <prefix>_ and return their absolute paths."""
    files: List[str] = []
    valid_exts = {".png", ".csv", ".md", ".json"}
    if not os.path.isdir(output_dir):
        return files
    for entry in sorted(os.listdir(output_dir)):
        if entry.startswith("_"):
            continue
        if not entry.startswith(f"{file_prefix}_"):
            continue
        fpath = os.path.join(output_dir, entry)
        if not os.path.isfile(fpath):
            continue
        ext = os.path.splitext(entry)[1].lower()
        if ext not in valid_exts:
            continue
        if os.path.getsize(fpath) < 200:
            continue
        files.append(fpath)
    return files


# ─── Display-name rewriting ──────────────────────────────────────────────────
# Files written by the alpha/beta/gamma crews carry an internal prefix so
# concurrent crews don't overwrite each other. Those prefixes are meaningless
# to end-users, so before returning results we rename each file on disk to a
# descriptive, human-readable name. The rename happens AFTER per-crew
# validation and AFTER the global validator has read the per-crew summaries,
# so all internal path lookups still work.

# Per-crew summary files get a full descriptive name; other files just have
# the crew prefix stripped (the descriptor after the prefix is already
# meaningful, e.g. alpha_pattern_overview.png → pattern_overview.png).
_CREW_SUMMARY_DISPLAY_NAME = {
    "alpha": "insights_summary",
    "beta":  "query_results_summary",
    "gamma": "statistics_summary",
}

# Fallback descriptor used only if stripping the prefix would cause a
# collision with a file already produced by another crew.
_CREW_DISAMBIGUATOR = {
    "alpha": "insight",
    "beta":  "query",
    "gamma": "stats",
}


def _rename_outputs_for_display(
    output_files: List[str],
    output_dir: str,
) -> List[str]:
    """
    Rename crew output files on disk so the frontend sees descriptive names
    instead of alpha_/beta_/gamma_ prefixes.

    Rules:
      - <crew>_summary.md   → insights_summary.md / query_results_summary.md /
                              statistics_summary.md
      - other <crew>_X.ext  → X.ext (crew prefix stripped)
      - global summary.md   → unchanged
      - collisions          → prepend a descriptive crew keyword
                              (insight_/query_/stats_)

    Returns the new list of absolute paths in the same order.
    """
    renamed: List[str] = []
    # Track destination filenames we've already used so two crews producing
    # the same descriptor don't clobber each other.
    used_names: set = set()

    for old_path in output_files:
        if not old_path:
            continue
        # File may have been renamed already (e.g. duplicate entry) or moved
        if not os.path.exists(old_path):
            renamed.append(old_path)
            continue

        old_name = os.path.basename(old_path)
        directory = os.path.dirname(old_path)

        crew = None
        for c in ("alpha", "beta", "gamma"):
            if old_name.startswith(f"{c}_"):
                crew = c
                break

        if crew is None:
            # Global summary.md or any file that didn't originate from a crew
            used_names.add(old_name)
            renamed.append(old_path)
            continue

        stem, ext = os.path.splitext(old_name)
        if stem == f"{crew}_summary" and ext == ".md":
            new_stem = _CREW_SUMMARY_DISPLAY_NAME[crew]
        else:
            new_stem = stem[len(crew) + 1:] or _CREW_DISAMBIGUATOR[crew]

        new_name = f"{new_stem}{ext}"
        new_path = os.path.join(directory, new_name)

        # Resolve collisions against files that already exist on disk from
        # earlier crews AND against names claimed earlier in this pass.
        if new_name in used_names or (
            os.path.exists(new_path)
            and os.path.abspath(new_path) != os.path.abspath(old_path)
        ):
            disambig = _CREW_DISAMBIGUATOR[crew]
            candidate = f"{disambig}_{new_stem}{ext}"
            counter = 2
            while candidate in used_names or (
                os.path.exists(os.path.join(directory, candidate))
                and os.path.abspath(os.path.join(directory, candidate))
                != os.path.abspath(old_path)
            ):
                candidate = f"{disambig}_{new_stem}_{counter}{ext}"
                counter += 1
            new_name = candidate
            new_path = os.path.join(directory, new_name)

        try:
            if os.path.abspath(new_path) != os.path.abspath(old_path):
                os.rename(old_path, new_path)
            used_names.add(new_name)
            renamed.append(new_path)
        except OSError as e:
            logger.warning(
                f"[Brainwave] Could not rename {old_name} → {new_name}: {e}"
            )
            used_names.add(old_name)
            renamed.append(old_path)

    return renamed


def _apply_rename_map(text: str, name_map: Dict[str, str]) -> str:
    """Replace whole file names in `text` (longest first, not inside other names)."""
    for old in sorted(name_map, key=len, reverse=True):
        text = re.sub(rf"(?<![\w.-]){re.escape(old)}(?![\w-])", name_map[old], text)
    return text


# ═════════════════════════════════════════════════════════════════════════════
# Validator agent factory — used by all three crews
# ═════════════════════════════════════════════════════════════════════════════

def _build_validator_agent_task(
    system_name: str,
    query: str,
    output_dir: str,
    file_prefix: str,
    summary_filename: str,
    llm_ref,
    df: pd.DataFrame,
    context_tasks: list,
):
    """
    Build a Validator Agent + Task pair that runs as the LAST step of a crew.

    Mirrors the "Report Writer" agent from the original _run_crewai pipeline
    (a final agent that consumes all prior context and produces the polished
    output), but here the agent's job is validation + summary correction.

    Uses:
      - SanityCheckTool (deterministic Python checks)
      - Python Code Executor (to rewrite the summary if issues found)
    """
    from crewai import Agent, Task

    sanity_tool = _build_sanity_check_tool(
        system_name, df, output_dir, file_prefix, summary_filename
    )
    # A code tool restricted to this system's prefix — the validator uses it
    # only if it needs to rewrite the summary file with corrections.
    code_tool = _build_subprocess_code_tool(
        system_name, df, None, "", "", output_dir, llm_ref,
        # Deps unused for pure file-rewrite tasks; pass a minimal stub
        _MinimalDeps(), file_prefix,
    )

    validator = Agent(
        role=f"{system_name.title()} Validator",
        goal=(
            f"Sanity- and common-sense-check the {system_name} crew's outputs. "
            f"Rewrite {summary_filename} if unsupported claims are found."
        ),
        backstory=(
            "Rigorous QA reviewer. Runs deterministic sanity checks first, then "
            "verifies every specific number in the summary is traceable to the "
            "produced metrics or files. Strips unsupported claims. Adds caveats "
            "where sample sizes are small or assumptions might not hold. Never "
            "invents new numbers — only removes or hedges bad ones."
        ),
        tools=[sanity_tool, code_tool],
        llm=llm_ref, verbose=CREW_VERBOSE, allow_delegation=False, max_iter=3,
        max_execution_time=AGENT_MAX_SECONDS, max_retry_limit=1,
    )

    validation_task = Task(
        description=(
            f"Validate the {system_name} crew's outputs for query: {query[:200]}\n\n"
            "Steps:\n"
            f"1. Call the '{system_name.title()} Sanity Check' tool with any input. "
            "It returns a JSON report of file existence, numeric range violations, "
            "small samples, NaN/Inf leaks, etc.\n"
            f"2. Read {summary_filename} and check every specific number against "
            "the sanity report's 'derived_keys' and 'files_inspected'. Any claim "
            "not traceable to those is UNSUPPORTED.\n"
            "3. Check common-sense violations: percentages outside 0-100, "
            "correlations outside [-1,1], p-values outside [0,1], causal claims "
            "on correlational data, statements about entities (brands/products) "
            "not in the data.\n"
            f"4. If any UNSUPPORTED claims or common-sense violations exist, "
            f"call the Python Analysis Code Executor to REWRITE {summary_filename} "
            "with the offending claims removed or hedged, and add a new "
            "'### Validation Notes' section listing what was corrected. "
            f"If no issues, leave {summary_filename} unchanged.\n"
            "Return a one-paragraph statement: (a) which checks passed, "
            "(b) what was corrected, (c) overall confidence (high/medium/low)."
        ),
        expected_output=(
            "One paragraph: check results, corrections made (if any), "
            "confidence level."
        ),
        agent=validator,
        context=context_tasks,
    )
    return validator, validation_task


class _MinimalDeps:
    """Bare-minimum deps for tools that don't need Druid/LLM plumbing."""
    def __init__(self):
        self.sanitize_code = lambda code: code


# ═════════════════════════════════════════════════════════════════════════════
# ALPHA CREW — Exploration & Insights (matches original CrewAI patterns)
# Agents: Journey Analyst → Pattern Explorer → Insight Reporter → Validator
# ═════════════════════════════════════════════════════════════════════════════

def run_alpha(
    query: str,
    df: pd.DataFrame,
    csv_path: str,
    output_dir: str,
    journey_df: Optional[pd.DataFrame],
    journey_metrics: Dict[str, Any],
    journey_csv: str,
    llm_ref,
    deps: BrainwaveDeps,
    progress_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Alpha crew — 4 agents, sequential process, ends with in-crew Validator.
    Structure mirrors _run_crewai's 5-agent pipeline.
    """
    from crewai import Agent, Task, Crew, Process

    logger.info("[Brainwave/alpha] Starting exploration crew")
    prefix = "alpha"
    summary_filename = f"{prefix}_summary.md"
    journey_available = journey_df is not None and len(journey_df) > 0

    journey_tool = _build_journey_tool(
        "alpha", df, journey_metrics, journey_csv, journey_available,
    )
    code_tool = _build_subprocess_code_tool(
        "alpha", df, journey_df if journey_available else None,
        csv_path, journey_csv, output_dir, llm_ref, deps, prefix,
    )

    save_note = f"Save ALL files to {output_dir} with prefix '{prefix}_'"
    data_note = (
        f"Raw CSV: {csv_path}"
        + (f" | Journey CSV: {journey_csv}" if journey_available else "")
    )

    # ── Agents ────────────────────────────────────────────────────────────
    journey_analyst = Agent(
        role="Journey Analyst",
        goal="Interpret pre-computed journey metrics and identify behavioural patterns",
        backstory=(
            "Expert clickstream analyst. Uses the Journey Metrics tool to read "
            "conversion rates, cohort trends, and event sequences. Reports "
            "specific numbers only from the tool output."
        ),
        tools=[journey_tool],
        llm=llm_ref, verbose=CREW_VERBOSE, allow_delegation=False, max_iter=3,
        max_execution_time=AGENT_MAX_SECONDS, max_retry_limit=1,
    )
    pattern_explorer = Agent(
        role="Pattern Explorer",
        goal="Produce exploratory charts of behaviour patterns and cohort splits",
        backstory=(
            "Data visualisation specialist. Uses the code executor to save 2-3 "
            "PNGs showing patterns, cohorts, and funnels. Never describes charts "
            "without producing them."
        ),
        tools=[code_tool],
        llm=llm_ref, verbose=CREW_VERBOSE, allow_delegation=False, max_iter=3,
        max_execution_time=AGENT_MAX_SECONDS, max_retry_limit=1,
    )
    insight_reporter = Agent(
        role="Insight Reporter",
        goal=f"Write the insights narrative to {summary_filename}",
        backstory=(
            "Writes concise analytical narratives grounded in data. Under 400 "
            "words. Every specific number must appear in the Journey Analyst's "
            "output or the Pattern Explorer's derived metrics."
        ),
        tools=[code_tool],
        llm=llm_ref, verbose=CREW_VERBOSE, allow_delegation=False, max_iter=2,
        max_execution_time=AGENT_MAX_SECONDS, max_retry_limit=1,
    )

    # ── Tasks ─────────────────────────────────────────────────────────────
    journey_task = Task(
        description=(
            f"Analyse pre-computed journey data for: {query}\n"
            f"{data_note}\n\n"
            "Use the Journey Metrics tool. Identify: conversion paths, "
            "drop-off points, platform/cohort trends, common event sequences. "
            "Report 5 concrete findings with numbers."
        ),
        expected_output="5 journey findings with numbers",
        agent=journey_analyst,
    )
    explore_task = Task(
        description=(
            f"Create 2-3 exploratory charts for: {query}\n"
            f"{save_note}\n\n"
            "Use the Python Code Executor with this task:\n"
            f"'Create 3 exploratory charts for \"{query[:100]}\" using "
            + (f"journey data from {journey_csv} and raw data from {csv_path}"
               if journey_available else f"data from {csv_path}") +
            f". Save to {output_dir}: "
            f"1) {prefix}_pattern_overview.png (trend or top events), "
            f"2) {prefix}_cohort_breakdown.png (platform/country/cohort split), "
            f"3) {prefix}_funnel_or_segment.png (funnel or segment comparison). "
            "Use seaborn whitegrid. Add titles and axis labels.'"
        ),
        expected_output=f"3 PNGs: {prefix}_pattern_overview.png, {prefix}_cohort_breakdown.png, {prefix}_funnel_or_segment.png",
        agent=pattern_explorer,
        context=[journey_task],
    )
    report_task = Task(
        description=(
            f"Write the Alpha insights summary for: {query}\n\n"
            f"Use the Python Code Executor to WRITE '{summary_filename}' in "
            f"{output_dir} with:\n"
            "  - Header (## Alpha — Exploration & Insights)\n"
            "  - Top 3 findings with specific numbers from Journey Analyst\n"
            "  - Cohort/funnel observation from the charts\n"
            "  - 2-3 actionable recommendations\n"
            "The code should ONLY write the markdown file — no charts. "
            "Under 400 words. Every number must be traceable to prior agents' output."
        ),
        expected_output=f"{summary_filename} written to output dir",
        agent=insight_reporter,
        context=[journey_task, explore_task],
    )

    validator_agent, validator_task = _build_validator_agent_task(
        "alpha", query, output_dir, prefix, summary_filename,
        llm_ref, df, context_tasks=[journey_task, explore_task, report_task],
    )

    try:
        crew_kwargs: Dict[str, Any] = {}
        cb = _crew_progress_callback(progress_key, "alpha", 4)
        if cb:
            crew_kwargs["task_callback"] = cb
        crew = Crew(
            agents=[journey_analyst, pattern_explorer, insight_reporter, validator_agent],
            tasks=[journey_task, explore_task, report_task, validator_task],
            process=Process.sequential,
            verbose=CREW_VERBOSE,
            **crew_kwargs,
        )
        crew_result = crew.kickoff()
        validator_output = str(crew_result)
    except Exception as e:
        logger.error(f"[Brainwave/alpha] Crew failed: {e}", exc_info=True)
        return {
            "status": "error", "error": str(e),
            "output_files": [], "derived_data": {}, "summary_file": None,
        }

    return _finalize_crew_output(
        prefix, output_dir, summary_filename, journey_metrics,
        validator_output,
    )


# ═════════════════════════════════════════════════════════════════════════════
# BETA CREW — Intelligent Druid SQL (proper CrewAI now)
# Agents: SQL Executor → Result Reporter → Validator
# ═════════════════════════════════════════════════════════════════════════════

def run_beta(
    query: str,
    df: pd.DataFrame,
    csv_path: str,
    output_dir: str,
    client_id: Optional[str],
    project_id: Optional[str],
    time_start: Optional[str],
    time_end: Optional[str],
    llm_ref,
    deps: BrainwaveDeps,
    max_retries: int = 3,
    progress_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Beta crew — 3 agents, sequential process, ends with in-crew Validator.
    Live Druid queries with tenant isolation + retry-on-failure.
    """
    from crewai import Agent, Task, Crew, Process

    logger.info("[Brainwave/beta] Starting Druid query crew")
    prefix = "beta"
    summary_filename = f"{prefix}_summary.md"

    druid_tool = _build_druid_query_tool(
        df, output_dir, client_id, project_id, time_start, time_end,
        llm_ref, deps, max_retries=max_retries,
    )
    code_tool = _build_subprocess_code_tool(
        "beta", df, None, csv_path, "", output_dir, llm_ref, deps, prefix,
    )

    # ── Agents ────────────────────────────────────────────────────────────
    sql_executor = Agent(
        role="SQL Analyst",
        goal="Execute live Druid SQL queries with tenant isolation to answer the query",
        backstory=(
            "Druid SQL specialist. Uses the Druid Query Executor tool — the tool "
            "handles planning, tenant filter injection, DDL/DML blocking, and "
            "retry-on-failure. Reports the queries that succeeded and their key "
            "row counts. Never invents numbers — only cites what the tool returned."
        ),
        tools=[druid_tool],
        llm=llm_ref, verbose=CREW_VERBOSE, allow_delegation=False, max_iter=3,
        max_execution_time=AGENT_MAX_SECONDS, max_retry_limit=1,
    )
    result_reporter = Agent(
        role="Result Reporter",
        goal=f"Write a factual summary of Beta's query results to {summary_filename}",
        backstory=(
            "Writes precise, data-grounded reports from SQL results. Includes "
            "exact numbers from the query CSVs. If some queries failed, notes "
            "that transparently. Never speculates beyond the data."
        ),
        tools=[code_tool],
        llm=llm_ref, verbose=CREW_VERBOSE, allow_delegation=False, max_iter=2,
        max_execution_time=AGENT_MAX_SECONDS, max_retry_limit=1,
    )

    # ── Tasks ─────────────────────────────────────────────────────────────
    execute_task = Task(
        description=(
            f"Answer this analytical question using live Druid SQL queries:\n"
            f"'{query}'\n\n"
            "Use the Druid Query Executor tool. Pass a clear task description "
            "(the analytical intent). The tool will plan 1-3 queries, inject "
            f"tenant filters (client={client_id}, project={project_id}), "
            "execute against Druid, retry on failure, and write beta_*.csv result "
            "files. Report which queries succeeded and any that failed."
        ),
        expected_output="Report of executed queries: labels, row counts, and errors (if any)",
        agent=sql_executor,
    )
    report_task = Task(
        description=(
            f"Write the Beta results summary for: {query}\n\n"
            f"Use the Python Code Executor to WRITE '{summary_filename}' in "
            f"{output_dir} with:\n"
            "  - Header (## Beta — SQL Query Results)\n"
            "  - One section per successful query with row count + key finding\n"
            "  - Preview of top 3-5 rows from each result CSV\n"
            "  - Errors section listing any queries that failed after retries\n"
            "The code should just write the markdown file. Under 400 words. "
            "Every number must appear in the beta_*.csv files."
        ),
        expected_output=f"{summary_filename} written to output dir",
        agent=result_reporter,
        context=[execute_task],
    )

    validator_agent, validator_task = _build_validator_agent_task(
        "beta", query, output_dir, prefix, summary_filename,
        llm_ref, df, context_tasks=[execute_task, report_task],
    )

    try:
        crew_kwargs: Dict[str, Any] = {}
        cb = _crew_progress_callback(progress_key, "beta", 3)
        if cb:
            crew_kwargs["task_callback"] = cb
        crew = Crew(
            agents=[sql_executor, result_reporter, validator_agent],
            tasks=[execute_task, report_task, validator_task],
            process=Process.sequential,
            verbose=CREW_VERBOSE,
            **crew_kwargs,
        )
        crew_result = crew.kickoff()
        validator_output = str(crew_result)
    except Exception as e:
        logger.error(f"[Brainwave/beta] Crew failed: {e}", exc_info=True)
        return {
            "status": "error", "error": str(e),
            "output_files": [], "derived_data": {}, "summary_file": None,
        }

    return _finalize_crew_output(
        prefix, output_dir, summary_filename, {}, validator_output,
    )


# ═════════════════════════════════════════════════════════════════════════════
# GAMMA CREW — Advanced Statistics
# Agents: Statistical Analyst → Statistical Reporter → Validator
# ═════════════════════════════════════════════════════════════════════════════

def run_gamma(
    query: str,
    df: pd.DataFrame,
    csv_path: str,
    output_dir: str,
    journey_df: Optional[pd.DataFrame],
    journey_csv: str,
    llm_ref,
    deps: BrainwaveDeps,
    progress_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Gamma crew — 3 agents, sequential process, ends with in-crew Validator.
    Distributions, correlations, hypothesis tests with proper hedging.
    """
    from crewai import Agent, Task, Crew, Process

    logger.info("[Brainwave/gamma] Starting statistics crew")
    prefix = "gamma"
    summary_filename = f"{prefix}_summary.md"

    code_tool = _build_subprocess_code_tool(
        "gamma", df,
        journey_df if journey_df is not None and len(journey_df) > 0 else None,
        csv_path, journey_csv, output_dir, llm_ref, deps, prefix,
    )
    save_note = f"Save ALL files to {output_dir} with prefix '{prefix}_'"

    # ── Agents ────────────────────────────────────────────────────────────
    stat_analyst = Agent(
        role="Statistical Analyst",
        goal="Run distribution + correlation + hypothesis analyses; produce charts",
        backstory=(
            "Senior data scientist. Uses scipy for statistical tests. Always "
            "reports effect sizes and sample sizes alongside p-values. Never "
            "claims causation from correlation. Skips tests when n < 5."
        ),
        tools=[code_tool],
        llm=llm_ref, verbose=CREW_VERBOSE, allow_delegation=False, max_iter=3,
        max_execution_time=AGENT_MAX_SECONDS, max_retry_limit=1,
    )
    stat_reporter = Agent(
        role="Statistical Reporter",
        goal=f"Write a rigorous statistical report to {summary_filename}",
        backstory=(
            "Writes clear statistical summaries with correct hedging. Reports "
            "p-values with sample sizes and effect sizes. Distinguishes "
            "correlation from causation. Under 500 words."
        ),
        tools=[code_tool],
        llm=llm_ref, verbose=CREW_VERBOSE, allow_delegation=False, max_iter=2,
        max_execution_time=AGENT_MAX_SECONDS, max_retry_limit=1,
    )

    # ── Tasks ─────────────────────────────────────────────────────────────
    stat_task = Task(
        description=(
            f"Statistical analysis for: {query}\n"
            f"Raw CSV: {csv_path} | {save_note}\n\n"
            "Use the Python Code Executor with this task:\n"
            f"'Run statistics on {csv_path}. Produce these files (all prefixed '{prefix}_'):\n"
            f"  - {prefix}_distributions.png — histograms + KDE for key numeric cols\n"
            f"  - {prefix}_correlations.png — correlation heatmap for numeric cols\n"
            f"  - {prefix}_tests.csv — table of statistical tests with p-values + sample sizes\n"
            "In derived_data include: sample_size (int), key correlations "
            "(as floats in [-1,1]), any p_value_* results (as floats in [0,1]). "
            "Use scipy.stats. Only run tests where sample size >= 5. Report "
            "effect sizes alongside p-values. Set summary to a 3-sentence overview.'"
        ),
        expected_output=f"{prefix}_distributions.png, {prefix}_correlations.png, {prefix}_tests.csv",
        agent=stat_analyst,
    )
    report_task = Task(
        description=(
            f"Write the Gamma statistical report for: {query}\n\n"
            f"Use the Python Code Executor to WRITE '{summary_filename}' in "
            f"{output_dir} with:\n"
            "  - Header (## Gamma — Statistical Analysis)\n"
            "  - Distribution findings\n"
            "  - Correlation findings (with r values in [-1,1])\n"
            "  - Hypothesis test results (p-value AND sample size for each)\n"
            "  - Caveats: never claim causation, note assumption checks\n"
            "The code just writes the markdown file. Under 500 words. Every "
            "number must be traceable to the statistical outputs above."
        ),
        expected_output=f"{summary_filename}",
        agent=stat_reporter,
        context=[stat_task],
    )

    validator_agent, validator_task = _build_validator_agent_task(
        "gamma", query, output_dir, prefix, summary_filename,
        llm_ref, df, context_tasks=[stat_task, report_task],
    )

    try:
        crew_kwargs: Dict[str, Any] = {}
        cb = _crew_progress_callback(progress_key, "gamma", 3)
        if cb:
            crew_kwargs["task_callback"] = cb
        crew = Crew(
            agents=[stat_analyst, stat_reporter, validator_agent],
            tasks=[stat_task, report_task, validator_task],
            process=Process.sequential,
            verbose=CREW_VERBOSE,
            **crew_kwargs,
        )
        crew_result = crew.kickoff()
        validator_output = str(crew_result)
    except Exception as e:
        logger.error(f"[Brainwave/gamma] Crew failed: {e}", exc_info=True)
        return {
            "status": "error", "error": str(e),
            "output_files": [], "derived_data": {}, "summary_file": None,
        }

    return _finalize_crew_output(
        prefix, output_dir, summary_filename, {}, validator_output,
    )


# ═════════════════════════════════════════════════════════════════════════════
# Post-crew finalisation — shared by all three crews
# ═════════════════════════════════════════════════════════════════════════════

def _finalize_crew_output(
    prefix: str,
    output_dir: str,
    summary_filename: str,
    extra_derived: Dict[str, Any],
    validator_narrative: str,
) -> Dict[str, Any]:
    """
    Collect files + derived_data + summary_file into a single crew result dict.
    Called after CrewAI's kickoff returns (validator has already run inside the crew).
    """
    merged = _collect_results_json(output_dir, prefix)
    output_files = _collect_output_files(output_dir, prefix)
    for f in merged["output_files"]:
        if f not in output_files:
            output_files.append(f)

    summary_file = os.path.join(output_dir, summary_filename)
    if not os.path.exists(summary_file):
        # Fallback stub if the reporter failed to write one
        try:
            with open(summary_file, "w") as fh:
                fh.write(
                    f"## {prefix.title()}\n\n"
                    + (merged["summary"] or "No summary produced.")
                    + f"\n\n### Validator Notes\n{validator_narrative[:500]}"
                )
            if summary_file not in output_files:
                output_files.append(summary_file)
        except Exception:
            summary_file = None

    if summary_file and summary_file not in output_files and os.path.exists(summary_file):
        output_files.append(summary_file)

    derived = dict(merged["derived_data"])
    if extra_derived:
        derived.update(extra_derived)
    if validator_narrative:
        derived["_validator_narrative"] = validator_narrative[:1000]

    return {
        "status": "success",
        "output_files": output_files,
        "derived_data": derived,
        "summary_file": summary_file,
    }


# ═════════════════════════════════════════════════════════════════════════════
# validate_crew — POST-crew deterministic safety net
#
# The heavy validation (LLM common-sense checks + summary correction) now
# happens INSIDE each crew via the Validator agent's task. This function is
# a final deterministic gate that runs AFTER the crew, confirming files exist
# and metrics are in sane ranges. It never edits the summary — that's the
# in-crew Validator's job.
# ═════════════════════════════════════════════════════════════════════════════

def validate_crew(
    system_name: str,
    query: str,
    result: Dict[str, Any],
    df: pd.DataFrame,
    output_dir: str,
    llm_ref,
    deps: BrainwaveDeps,
) -> Dict[str, Any]:
    """Post-crew deterministic sanity check. Returns validation report."""
    if result.get("status") == "error":
        return {
            "status": "fail",
            "issues": [f"crew_errored: {result.get('error', '')}"],
            "checks_passed": 0, "checks_total": 1,
        }
    return _sanity_check_result(system_name, result, df, output_dir)


# ═════════════════════════════════════════════════════════════════════════════
# GLOBAL VALIDATOR — cross-system consistency + final executive summary
# ═════════════════════════════════════════════════════════════════════════════

_GLOBAL_VALIDATOR_PROMPT = """You are the head of QA. Given the outputs of 1-3
analytical sub-systems (Alpha=exploration, Beta=SQL queries, Gamma=statistics),
produce a single executive summary AND flag any cross-system contradictions.

User query: {query}

Sub-system summaries:
{system_summaries}

Sub-system metrics:
{system_metrics}

Rules:
1. When Alpha and Beta disagree on a number, PREFER Beta (SQL is authoritative).
2. When Alpha or Beta claim a "significant" pattern, verify Gamma's p-value
   supports it (if Gamma ran).
3. Only report numbers that appear in at least one system's metrics.
4. Note the confidence: high (numbers cross-verified), medium (single source),
   low (contradictions or hedged).
5. Under 500 words. Markdown format.

Return ONLY valid JSON:
{{
    "executive_summary": "markdown text — the final answer, header '## Executive Summary'",
    "contradictions":    ["short description 1", ...],
    "confidence":        "high|medium|low",
    "reasoning":         "one sentence on why this confidence level"
}}
"""


def validate_global(
    query: str,
    system_results: Dict[str, Dict[str, Any]],
    output_dir: str,
    llm_ref,
    deps: BrainwaveDeps,
) -> Dict[str, Any]:
    """Cross-system consistency check. Writes summary.md."""
    system_summaries_txt: List[str] = []
    system_metrics_txt: Dict[str, str] = {}

    for name, res in system_results.items():
        if not res or res.get("status") == "error":
            continue
        summary_file = res.get("summary_file")
        if summary_file and os.path.exists(summary_file):
            try:
                with open(summary_file) as fh:
                    system_summaries_txt.append(f"### {name.upper()}\n{fh.read()[:2500]}")
            except Exception:
                pass
        derived = res.get("derived_data", {})
        try:
            system_metrics_txt[name] = json.dumps(derived, default=str)[:1500]
        except Exception:
            system_metrics_txt[name] = str(derived)[:1500]

    if not system_summaries_txt:
        summary_file = os.path.join(output_dir, "summary.md")
        content = "## Executive Summary\n\nNo sub-system produced a usable output."
        try:
            with open(summary_file, "w") as fh:
                fh.write(content)
        except Exception:
            summary_file = None
        return {
            "status": "fail", "summary_file": summary_file, "summary_content": content,
            "contradictions": ["all_systems_failed"], "confidence": "low",
        }

    executive = ""
    contradictions: List[str] = []
    confidence = "medium"
    try:
        from langchain.schema import HumanMessage
        prompt = _GLOBAL_VALIDATOR_PROMPT.format(
            query=query[:400],
            system_summaries="\n\n".join(system_summaries_txt),
            system_metrics=json.dumps(system_metrics_txt)[:3000],
        )
        resp = _llm_call(llm_ref, [HumanMessage(content=prompt)])
        raw = resp.content.strip()
        start = raw.find("{")
        end = raw.rfind("}") + 1
        parsed = json.loads(raw[start:end]) if start >= 0 else {}
        executive = parsed.get("executive_summary", "").strip()
        contradictions = parsed.get("contradictions", []) or []
        confidence = parsed.get("confidence", "medium")
    except Exception as e:
        logger.warning(f"[Brainwave/global] Validator LLM failed: {e}")

    if not executive:
        executive = "## Executive Summary\n\n" + "\n\n".join(system_summaries_txt)
        confidence = "low"
        contradictions.append("global_validator_llm_failed")

    summary_file = os.path.join(output_dir, "summary.md")
    try:
        with open(summary_file, "w") as fh:
            fh.write(executive)
    except Exception as e:
        logger.error(f"[Brainwave/global] Could not write summary.md: {e}")
        summary_file = None

    status = "pass"
    if contradictions:
        status = "warn"
    if confidence == "low":
        status = "warn"

    return {
        "status": status,
        "summary_file": summary_file,
        "summary_content": executive,
        "contradictions": contradictions,
        "confidence": confidence,
    }


# ═════════════════════════════════════════════════════════════════════════════
# TOP-LEVEL ENTRY POINT — run_brainwave
# ═════════════════════════════════════════════════════════════════════════════

def run_brainwave(
    query: str,
    df: pd.DataFrame,
    csv_path: str,
    output_dir: str,
    deps: BrainwaveDeps,
    client_id: Optional[str] = None,
    project_id: Optional[str] = None,
    time_start: Optional[str] = None,
    time_end: Optional[str] = None,
    forced_systems: Optional[Dict[str, bool]] = None,
    progress_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Orchestrates the full brainwave pipeline:
      1. LiteLLM + LLM setup (mirrors _run_crewai)
      2. Build shared journey CSV
      3. Classify → pick alpha/beta/gamma
      4. Run selected CrewAI crews sequentially — each ends with in-crew Validator
      5. Post-crew deterministic sanity gate
      6. Global validator merges + writes summary.md
      7. Return unified payload
    """
    pipeline_start = time.time()
    os.makedirs(output_dir, exist_ok=True)

    # progress_start/emit are no-ops when progress_key is None
    if progress_key:
        progress_start(progress_key)
    progress_emit(progress_key, "stage", stage="prepare", rows=int(len(df)) if df is not None else 0)

    # 1. LLM setup
    _configure_litellm(deps)
    llm_ref = _build_llm(deps, temperature=0.2, max_tokens=2048)

    # 2. Journey CSV (shared context for Alpha)
    try:
        journey_df, journey_metrics, journey_csv = deps.build_journey_csv(df, output_dir)
    except Exception as e:
        logger.warning(f"[Brainwave] Journey CSV build failed: {e}")
        journey_df = pd.DataFrame()
        journey_metrics = {}
        journey_csv = ""

    # 3. Classify
    progress_emit(progress_key, "stage", stage="plan")
    if forced_systems:
        selection = {
            "alpha": bool(forced_systems.get("alpha", False)),
            "beta":  bool(forced_systems.get("beta",  False)),
            "gamma": bool(forced_systems.get("gamma", False)),
            "primary": forced_systems.get("primary", "alpha"),
            "reasoning": "forced by caller",
        }
        if not (selection["alpha"] or selection["beta"] or selection["gamma"]):
            selection["alpha"] = True
    else:
        selection = classify_brainwave(query, df, deps)

    logger.info(
        f"[Brainwave] Classifier: alpha={selection['alpha']}, "
        f"beta={selection['beta']}, gamma={selection['gamma']} "
        f"(primary={selection.get('primary')})"
    )

    system_results: Dict[str, Dict[str, Any]] = {}
    validation_per_crew: Dict[str, Dict[str, Any]] = {}

    selected_systems = [k for k in ("alpha", "beta", "gamma") if selection.get(k)]
    progress_emit(progress_key, "plan", systems=selected_systems)

    # 4. Run selected crews sequentially (Claude rate-limit friendly)
    if selection["alpha"]:
        progress_emit(progress_key, "crew_start", system="alpha")
        try:
            res = run_alpha(
                query, df, csv_path, output_dir,
                journey_df if len(journey_df) > 0 else None,
                journey_metrics, journey_csv, llm_ref, deps,
                progress_key=progress_key,
            )
        except Exception as e:
            logger.error(f"[Brainwave] Alpha crashed: {e}", exc_info=True)
            res = {"status": "error", "error": str(e), "output_files": [], "derived_data": {}, "summary_file": None}
        system_results["alpha"] = res
        validation_per_crew["alpha"] = validate_crew(
            "alpha", query, res, df, output_dir, llm_ref, deps
        )
        progress_emit(progress_key, "crew_done", system="alpha", ok=res.get("status") != "error")

    if selection["beta"] and (time.time() - pipeline_start) > BRAINWAVE_BUDGET_SEC:
        logger.warning("[Brainwave] Time budget exhausted - skipping beta")
        selection["beta"] = False
    if selection["beta"]:
        progress_emit(progress_key, "crew_start", system="beta")
        try:
            res = run_beta(
                query, df, csv_path, output_dir,
                client_id, project_id, time_start, time_end, llm_ref, deps,
                progress_key=progress_key,
            )
        except Exception as e:
            logger.error(f"[Brainwave] Beta crashed: {e}", exc_info=True)
            res = {"status": "error", "error": str(e), "output_files": [], "derived_data": {}, "summary_file": None}
        system_results["beta"] = res
        validation_per_crew["beta"] = validate_crew(
            "beta", query, res, df, output_dir, llm_ref, deps
        )
        progress_emit(progress_key, "crew_done", system="beta", ok=res.get("status") != "error")

    if selection["gamma"] and (time.time() - pipeline_start) > BRAINWAVE_BUDGET_SEC:
        logger.warning("[Brainwave] Time budget exhausted - skipping gamma")
        selection["gamma"] = False
    if selection["gamma"]:
        progress_emit(progress_key, "crew_start", system="gamma")
        try:
            res = run_gamma(
                query, df, csv_path, output_dir,
                journey_df if len(journey_df) > 0 else None,
                journey_csv, llm_ref, deps,
                progress_key=progress_key,
            )
        except Exception as e:
            logger.error(f"[Brainwave] Gamma crashed: {e}", exc_info=True)
            res = {"status": "error", "error": str(e), "output_files": [], "derived_data": {}, "summary_file": None}
        system_results["gamma"] = res
        validation_per_crew["gamma"] = validate_crew(
            "gamma", query, res, df, output_dir, llm_ref, deps
        )
        progress_emit(progress_key, "crew_done", system="gamma", ok=res.get("status") != "error")

    # 5. Global validation + executive summary
    # Runs BEFORE renaming so it can still resolve <crew>_summary.md paths.
    progress_emit(progress_key, "stage", stage="synthesize")
    global_validation = validate_global(query, system_results, output_dir, llm_ref, deps)

    # 6. Merge outputs
    all_output_files: List[str] = []
    for name, res in system_results.items():
        for f in res.get("output_files", []):
            if f not in all_output_files:
                all_output_files.append(f)

    global_summary_file = global_validation.get("summary_file")
    if global_summary_file and os.path.exists(global_summary_file) and global_summary_file not in all_output_files:
        all_output_files.append(global_summary_file)

    # 6a. Rename crew files on disk to descriptive names for the frontend.
    # Every reader that needed the alpha_/beta_/gamma_ prefixes has already
    # run at this point (per-crew collection, in-crew validators, global
    # validator), so the rename is safe.
    pre_rename_files = list(all_output_files)
    all_output_files = _rename_outputs_for_display(all_output_files, output_dir)

    # The summary text was written before the rename and may mention files by
    # their old names (e.g. ![x](alpha_pattern_overview.png)). Point those at
    # the new names so images referenced in the answer still resolve.
    if len(pre_rename_files) == len(all_output_files):
        name_map = {
            os.path.basename(o): os.path.basename(n)
            for o, n in zip(pre_rename_files, all_output_files)
            if o and n and os.path.basename(o) != os.path.basename(n)
        }
        if name_map:
            global_validation["summary_content"] = _apply_rename_map(
                global_validation.get("summary_content", ""), name_map,
            )
            summary_path = global_validation.get("summary_file")
            if summary_path and os.path.exists(summary_path):
                try:
                    with open(summary_path, "w") as fh:
                        fh.write(global_validation["summary_content"])
                except OSError as e:
                    logger.warning(f"[Brainwave] Could not rewrite summary after rename: {e}")

    all_issues: List[str] = []
    for name, v in validation_per_crew.items():
        for issue in v.get("issues", []):
            all_issues.append(f"{name}: {issue}")
    for c in global_validation.get("contradictions", []):
        all_issues.append(f"global: {c}")

    merged_derived: Dict[str, Any] = {}
    for name, res in system_results.items():
        merged_derived[name] = res.get("derived_data", {}) if res.get("status") != "error" else None
    merged_derived["brainwave"] = {
        "selected":  [k for k in ("alpha", "beta", "gamma") if selection.get(k)],
        "primary":   selection.get("primary"),
        "reasoning": selection.get("reasoning", ""),
    }

    per_crew_status = {
        name: v.get("status", "fail") for name, v in validation_per_crew.items()
    }

    elapsed = round(time.time() - pipeline_start, 2)
    logger.info(
        f"[Brainwave] Complete in {elapsed}s: systems={list(system_results.keys())}, "
        f"files={len(all_output_files)}, global={global_validation.get('status')}, "
        f"confidence={global_validation.get('confidence')}"
    )

    final_status = "success" if global_validation.get("status") != "fail" else "error"
    progress_emit(
        progress_key, "done" if final_status == "success" else "failed",
        charts=sum(1 for f in all_output_files if f.lower().endswith((".png", ".jpg", ".jpeg", ".svg"))),
    )

    return {
        "status": final_status,
        "summary_md_content": global_validation.get("summary_content", ""),
        "derived_data": merged_derived,
        "output_files": all_output_files,
        "validation": {
            "per_crew":   per_crew_status,
            "global":     global_validation.get("status", "warn"),
            "issues":     all_issues,
            "confidence": global_validation.get("confidence", "medium"),
        },
        "elapsed": elapsed,
    }
