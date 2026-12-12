#!/usr/bin/env python3
"""
Launch everything: the trusted harness (port 8010) and the web app (port 8000), as two separate processes.

    python run_web.py            # or ./launch.sh from the project folder

It picks a Python that can talk to ScaleDown (the macOS system Python 3.9 cannot: its LibreSSL fails the TLS handshake),
waits for the harness to finish checking your data, then opens the page.
"""
import os
import shutil
import ssl
import subprocess
import sys
import time
import urllib.request
import webbrowser

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
HARNESS_PORT, APP_PORT = os.environ.get("HARNESS_PORT", "8010"), os.environ.get("APP_PORT", "8000")


def python_ok(py):
    try:
        out = subprocess.run([py, "-c", "import ssl,sys;print(sys.version_info[:2]>=(3,10) and 'LibreSSL' not in ssl.OPENSSL_VERSION);import solders"],
                             capture_output=True, text=True, timeout=20).stdout.split()
        return out[:1] == ["True"]
    except Exception:
        return False


def pick_python():
    cands = [sys.executable, os.path.join(ROOT, ".venv312", "bin", "python"), os.path.join(ROOT, ".venv", "bin", "python")]
    cands += [shutil.which(n) for n in ("python3.13", "python3.12", "python3.11", "python3.10")]
    for c in cands:
        if c and os.path.exists(c) and python_ok(c):
            return c
    return None


def wait(url, seconds, label):
    t0, shown = time.time(), 0
    while time.time() - t0 < seconds:
        try:
            urllib.request.urlopen(url, timeout=2)
            return True
        except Exception:
            if int(time.time() - t0) // 10 > shown:
                shown = int(time.time() - t0) // 10
                print("  %s ... %ds" % (label, time.time() - t0), flush=True)
            time.sleep(0.5)
    return False


def main():
    py = pick_python()
    if not py:
        sys.exit("No suitable Python found. Need Python 3.10+ with OpenSSL 3 and the 'solders' package.\n"
                 "  uv venv --python 3.12 .venv312 && uv pip install --python .venv312/bin/python solders")
    print("python:", py)
    env = dict(os.environ)
    harness = subprocess.Popen([py, os.path.join(HERE, "harness_server.py")], env=env)
    print("starting the harness (it checks that every data partition holds only its own rows; allow up to a minute) ...", flush=True)
    if not wait("http://127.0.0.1:%s/health" % HARNESS_PORT, 300, "checking data"):
        harness.terminate()
        sys.exit("The harness did not start. Its message is above.")
    app = subprocess.Popen([py, os.path.join(HERE, "app_server.py")], env=env)
    if not wait("http://127.0.0.1:%s/api/status" % APP_PORT, 30, "starting app"):
        harness.terminate()
        app.terminate()
        sys.exit("The web app did not start. Its message is above.")
    url = "http://127.0.0.1:%s" % APP_PORT
    print("\n  Ready: %s     (Ctrl+C to stop)\n" % url, flush=True)
    try:
        webbrowser.open(url)
    except Exception:
        pass
    try:
        while app.poll() is None and harness.poll() is None:
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        for p in (app, harness):
            if p.poll() is None:
                p.terminate()


if __name__ == "__main__":
    main()
