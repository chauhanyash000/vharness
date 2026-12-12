"""
ScaleDown client (stdlib only). ScaleDown is a set of constrained task models, not a chat model:

  decide()    POST /v1/scaledown        calibrated yes/no (noul), choice and score answers  -> the router
  toolcall()  POST /v1/chat/completions model "toolcall": exactly one schema-valid tool call -> an agent's next step
  compress()  POST /compress/raw/       query-aware context compression                      -> big tool results
  summarize() POST /v1/chat/completions model "summarize"                                    -> the final answer

Docs: https://docs.scaledown.ai (shapes below follow the API reference pages for each endpoint).
Every method raises ScaleDownError; callers decide whether to fail open (compress, decide) or not.
Auth is the `x-api-key` header. The key is read from SCALEDOWN_API_KEY and is never logged or returned.
"""
from __future__ import annotations

import json
import os
import socket
import time
import urllib.error
import urllib.request
from typing import Any, Dict, List, Optional, Tuple

DEFAULT_BASE = "https://api.scaledown.ai"


class ScaleDownError(RuntimeError):
    pass


class ScaleDown:
    def __init__(self, api_key: Optional[str] = None, base_url: Optional[str] = None, timeout: int = 30):
        self.api_key = api_key if api_key is not None else os.environ.get("SCALEDOWN_API_KEY", "")
        base = base_url or os.environ.get("SCALEDOWN_BASE_URL") or DEFAULT_BASE
        base = base.rstrip("/")
        self.base = base[:-3] if base.endswith("/v1") else base
        self.timeout = timeout
        self.stats = {"calls": 0, "errors": 0, "tokens_before": 0, "tokens_after": 0}

    @property
    def enabled(self) -> bool:
        return bool(self.api_key)

    # ── transport ─────────────────────────────────────────────────────────────────────────────
    def _post(self, path: str, payload: Dict[str, Any], retries: int = 2) -> Dict[str, Any]:
        if not self.enabled:
            raise ScaleDownError("SCALEDOWN_API_KEY is not set")
        body = json.dumps(payload).encode()
        last = "unknown error"
        for attempt in range(retries + 1):
            req = urllib.request.Request(self.base + path, data=body, headers={
                "Content-Type": "application/json", "x-api-key": self.api_key})
            try:
                self.stats["calls"] += 1
                with urllib.request.urlopen(req, timeout=self.timeout) as r:
                    return json.load(r)
            except urllib.error.HTTPError as e:
                detail = e.read()[:300].decode("utf-8", "replace")
                last = "HTTP %d on %s: %s" % (e.code, path, detail)
                if e.code in (429, 502, 503, 504) and attempt < retries:
                    time.sleep(0.8 * (2 ** attempt))
                    continue
                break
            except (urllib.error.URLError, TimeoutError, socket.timeout, ConnectionError, OSError, ValueError) as e:
                last = "%s on %s: %s" % (type(e).__name__, path, e)
                if attempt < retries:
                    time.sleep(0.8 * (2 ** attempt))
                    continue
        self.stats["errors"] += 1
        raise ScaleDownError(last)

    # ── models ────────────────────────────────────────────────────────────────────────────────
    def decide(self, text: str, questions: Dict[str, Any]) -> Dict[str, Any]:
        """Returns the `answers` map, e.g. {"alpha": {"type": "noul", "noul": 0.82}}."""
        out = self._post("/v1/scaledown", {"model": "classify-1", "state": {"text": text}, "questions": questions})
        return out.get("answers", {})

    def toolcall(self, messages: List[Dict[str, Any]], tools: List[Dict[str, Any]],
                 tool_choice: Any = "auto", timeout: Optional[int] = None) -> Tuple[str, Dict[str, Any], str]:
        """Returns (tool name, arguments dict, call id). The model always returns exactly one call.
        Measured: choosing a tool ~1 s, writing a long string argument ~10 s, writing a whole Python script ~40 s."""
        saved = self.timeout
        if timeout:
            self.timeout = timeout
        try:
            out = self._post("/v1/chat/completions", {
                "model": "toolcall", "messages": messages, "tools": tools, "tool_choice": tool_choice})
        finally:
            self.timeout = saved
        calls = (out.get("choices") or [{}])[0].get("message", {}).get("tool_calls") or []
        if not calls:
            raise ScaleDownError("toolcall returned no tool call")
        fn = calls[0]["function"]
        try:
            args = json.loads(fn.get("arguments") or "{}")
        except ValueError:
            raise ScaleDownError("toolcall returned non-JSON arguments")
        return fn["name"], args, calls[0].get("id", "call_0")

    def compress(self, context: str, prompt: str, rate: Any = "auto") -> Dict[str, Any]:
        """Query-aware compression of `context`. Returns {"text", "before", "after"} (token counts)."""
        out = self._post("/compress/raw/", {"context": context, "prompt": prompt, "scaledown": {"rate": rate}})
        res = out.get("results", {})
        text = res.get("compressed_prompt")
        if not res.get("success", True) or not isinstance(text, str) or not text:
            raise ScaleDownError("compress returned no text")
        before = int(res.get("original_prompt_tokens") or out.get("total_original_tokens") or 0)
        after = int(res.get("compressed_prompt_tokens") or out.get("total_compressed_tokens") or 0)
        self.stats["tokens_before"] += before
        self.stats["tokens_after"] += after
        return {"text": text, "before": before, "after": after}

    def summarize(self, text: str, instructions: Optional[str] = None, max_tokens: int = 400) -> str:
        msgs: List[Dict[str, Any]] = []
        if instructions:
            msgs.append({"role": "system", "content": instructions})
        msgs.append({"role": "user", "content": text})
        out = self._post("/v1/chat/completions", {"model": "summarize", "messages": msgs, "max_tokens": max_tokens})
        content = (out.get("choices") or [{}])[0].get("message", {}).get("content") or ""
        try:
            summary = json.loads(content).get("summary")
        except ValueError:
            summary = content or None
        if not summary:
            raise ScaleDownError("summarize returned no summary")
        return str(summary)
