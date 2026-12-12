#!/usr/bin/env python3
"""
Sandbox service: runs agent-written scripts. Deployed as its own container (see docker-compose.yml) that has
  - no network (internal-only network), no data files, no signing key, no credentials
  - a read-only root filesystem, no capabilities, CPU / memory / pid limits
  - exactly one writable mount: the shared work volume
The harness is the only caller. Inside, sandbox_child.py adds the audit-hook layer (no sockets, no processes,
no file access outside the work folder), so container isolation and the hook stack rather than replace each other.

POST /run {"workdir", "script", "results", "timeout_s"} -> {"returncode", "stdout", "stderr", "timed_out"}
"""
from __future__ import annotations

import os
import subprocess
import sys
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from webutil import JsonHandler  # noqa: E402

WORK_ROOT = os.path.realpath(os.environ.get("WORK_ROOT", "/work"))
PORT = int(os.environ.get("SANDBOX_PORT", "8020"))
HOST = os.environ.get("SANDBOX_HOST", "127.0.0.1")
MAX_TIMEOUT = 120


def _inside(path: str) -> bool:
    rp = os.path.realpath(path)
    return rp == WORK_ROOT or rp.startswith(WORK_ROOT + os.sep)


def r_health(h, q, b):
    return 200, {"ok": True, "work_root": WORK_ROOT}


def r_run(h, q, b):
    workdir, script, results = b.get("workdir", ""), b.get("script", ""), b.get("results", "")
    timeout_s = max(1, min(int(b.get("timeout_s", 15)), MAX_TIMEOUT))
    if not all(isinstance(x, str) and x for x in (workdir, script, results)):
        return 400, {"error": "workdir, script and results are required"}
    if not (_inside(workdir) and _inside(script) and _inside(results)):
        return 403, {"error": "paths must be inside %s" % WORK_ROOT}
    try:
        p = subprocess.run(
            [sys.executable, "-I", "-B", os.path.join(HERE, "sandbox_child.py"),
             os.path.realpath(workdir), script, results, str(timeout_s)],
            capture_output=True, text=True, timeout=timeout_s + 5, cwd=workdir, env={})
        return 200, {"returncode": p.returncode, "stdout": p.stdout[-4000:], "stderr": p.stderr[-4000:], "timed_out": False}
    except subprocess.TimeoutExpired:
        return 200, {"returncode": None, "stdout": "", "stderr": "", "timed_out": True}


JsonHandler.routes = {("GET", "/health"): r_health, ("POST", "/run"): r_run}

if __name__ == "__main__":
    srv = ThreadingHTTPServer((HOST, PORT), JsonHandler)
    print("sandbox service on %s:%d, work root %s" % (HOST, PORT, WORK_ROOT), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
