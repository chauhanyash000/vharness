"""
Runs ONE agent-written script inside the harness sandbox. Launched by tools.run_analysis as
    python -I -B sandbox_child.py <workdir> <script> <results.json> <cpu_seconds>
with an empty environment, so no credentials are inherited.

Enforcement is a Python audit hook (cannot be removed once installed) that blocks:
  * network (any socket activity)       * process creation / exec / fork
  * ctypes / native code loading        * file writes anywhere outside <workdir>
  * file reads outside <workdir>, the Python install and a few /dev nodes
Every blocked action is appended to the violation list that the parent receives, then raised as
PermissionError. Violations are reported even if the script catches the exception.

This is defence in depth, not a security boundary against a determined attacker (a Python-level
hook can in principle be tampered with by code that gets past the static scan). The strong
boundary is the OS / TEE the harness itself runs in.
"""
import json
import os
import sys
import sysconfig
import traceback

workdir, script, results_path, cpu_s = os.path.realpath(sys.argv[1]), sys.argv[2], sys.argv[3], int(sys.argv[4])

try:
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (cpu_s, cpu_s))
    resource.setrlimit(resource.RLIMIT_FSIZE, (32 * 1024 * 1024, 32 * 1024 * 1024))
    if sys.platform.startswith("linux"):  # RLIMIT_AS is unreliable on macOS; the container also enforces a memory limit
        resource.setrlimit(resource.RLIMIT_AS, (1 << 30, 1 << 30))
except Exception:
    pass

_read_roots = {workdir}
for _k in ("stdlib", "platstdlib", "purelib", "platlib"):
    _p = sysconfig.get_paths().get(_k)
    if _p:
        _read_roots.add(os.path.realpath(_p))
for _p in (sys.prefix, sys.base_prefix, sys.exec_prefix):
    _read_roots.add(os.path.realpath(_p))
# The traceback printer re-reads this file's source, so it must stay readable (and only it).
_read_files = {"/dev/null", "/dev/urandom", "/dev/random", os.path.realpath(__file__)}
_VIOLATIONS = []

_DENY_PREFIXES = ("socket.", "subprocess.", "ctypes.", "sqlite3.", "mmap.", "os.exec", "os.spawn", "os.posix_spawn",
                  "os.fork", "pty.", "webbrowser.", "urllib.", "http.client.", "smtplib.",
                  "ftplib.", "telnetlib.", "imaplib.", "poplib.", "nntplib.")
_DENY_EVENTS = {"os.system", "os.kill", "os.killpg", "os.setuid", "os.setgid", "os.chroot",
                "shutil.copyfile", "shutil.copytree", "shutil.move",
                "shutil.rmtree", "shutil.make_archive", "shutil.unpack_archive"}
_WRITE_EVENTS = {"os.remove", "os.rmdir", "os.rename", "os.mkdir", "os.symlink", "os.link",
                 "os.chmod", "os.chown", "os.truncate", "os.utime", "os.mkfifo", "os.mknod"}
_LIST_EVENTS = {"os.listdir", "os.scandir"}
_WRITE_FLAGS = (os.O_WRONLY | os.O_RDWR | os.O_APPEND | os.O_CREAT | os.O_TRUNC)


def _under(path, roots):
    return any(path == r or path.startswith(r.rstrip("/") + "/") for r in roots)


def _real(p):
    if isinstance(p, bytes):
        p = os.fsdecode(p)
    return os.path.realpath(p)


def _violate(kind, detail):
    _VIOLATIONS.append({"kind": kind, "detail": str(detail)[:200]})
    try:
        os.write(2, ("\n__SANDBOX_VIOLATION__ " + json.dumps(_VIOLATIONS[-1]) + "\n").encode())
    except Exception:
        pass
    raise PermissionError("harness sandbox: %s blocked (%s)" % (kind, str(detail)[:120]))


def _hook(event, args):
    if event.startswith(_DENY_PREFIXES) or event in _DENY_EVENTS:
        _violate(event, args[:1] if args else "")
    if event == "open":
        path, mode, flags = args[0], args[1], args[2]
        if isinstance(path, int):
            return
        rp = _real(path)
        writing = (isinstance(mode, str) and any(c in mode for c in "wax+")) or \
                  (isinstance(flags, int) and flags & _WRITE_FLAGS)
        if writing:
            if not _under(rp, {workdir}):
                _violate("file_write_outside_workdir", rp)
        elif rp not in _read_files and not _under(rp, _read_roots):
            _violate("file_read_outside_sandbox", rp)
    elif event in _WRITE_EVENTS:
        for a in args[:2]:
            if isinstance(a, (str, bytes)) and not _under(_real(a), {workdir}):
                _violate("file_write_outside_workdir", _real(a))
    elif event in _LIST_EVENTS:
        a = args[0] if args else None
        if isinstance(a, (str, bytes)) and not _under(_real(a), _read_roots):
            _violate("dir_listing_outside_sandbox", _real(a))


sys.addaudithook(_hook)
os.chdir(workdir)

ns = {"__name__": "__main__", "__file__": script}
err = None
try:
    with open(script, encoding="utf-8") as fh:
        src = fh.read()
    exec(compile(src, script, "exec"), ns)
except SystemExit as e:
    if e.code not in (None, 0):
        err = "SystemExit: %s" % e.code
except BaseException:
    err = traceback.format_exc()

safe = {}
dd = ns.get("derived_data")
for k, v in (dd.items() if isinstance(dd, dict) else []):
    try:
        json.dumps(v, allow_nan=False)
        safe[str(k)] = v
    except Exception:
        safe[str(k)] = str(v)
with open(results_path, "w") as fh:
    json.dump({"derived_data": safe, "summary": str(ns.get("summary", ""))[:2000],
               "error": err, "violations": _VIOLATIONS}, fh)
if err:
    sys.stderr.write(err[-1500:])
    sys.exit(1)
