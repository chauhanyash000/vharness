"""Minimal .env loader (stdlib). Existing environment variables win over the file."""
from __future__ import annotations

import os
import re
from typing import Iterable, Optional

HERE = os.path.dirname(os.path.abspath(__file__))


def load_env(paths: Optional[Iterable[str]] = None) -> list:
    """Load KEY=VALUE lines from the first-found .env files. Returns the list of files read."""
    candidates = list(paths) if paths else [os.path.join(HERE, ".env"), os.path.join(os.path.dirname(HERE), ".env")]
    used = []
    for p in candidates:
        if not os.path.isfile(p):
            continue
        used.append(p)
        with open(p, encoding="utf-8") as fh:
            for raw in fh:
                line = raw.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                if line.startswith("export "):
                    line = line[7:]
                k, _, v = line.partition("=")
                k, v = k.strip(), v.strip()
                if " " in k:  # free-form "ScaleDown API key = ..." -> SCALEDOWN_API_KEY
                    k = re.sub(r"[^A-Za-z0-9]+", "_", k).strip("_").upper()
                if v[:1] in "\"'" and v[:1]:
                    end = v.find(v[0], 1)           # quoted: value ends at the closing quote, anything after is a comment
                    v = v[1:end] if end > 0 else v[1:]
                elif " #" in v:
                    v = v.split(" #", 1)[0].rstrip()
                if k and k not in os.environ:
                    os.environ[k] = v
    # Accept a bare `ScaleDown=<key>` line (any case) as SCALEDOWN_API_KEY, so the key can be pasted as-is.
    if not os.environ.get("SCALEDOWN_API_KEY"):
        for k, v in list(os.environ.items()):
            if k.upper() in ("SCALEDOWN", "SCALEDOWN_KEY", "SCALEDOWN_API") and v:
                os.environ["SCALEDOWN_API_KEY"] = v
                break
    return used
