#!/usr/bin/env python3
"""report.py: checklist + problems built from a sealed record. Uses the sample record in out/record.json."""
import json, os, sys
HERE = os.path.dirname(os.path.abspath(__file__)); ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)
import report, verify
fails = []
def check(name, cond, extra=""):
    print(("  ok   " if cond else "  FAIL ") + name + ("" if cond else "  " + str(extra)))
    if not cond: fails.append(name)
rec = json.load(open(os.path.join(ROOT, "out", "record.json")))
ok, findings, counts = verify.verify(rec, src_dir=ROOT)
chk = {"accepted": ok, "findings": [{"level": l, "text": t} for l, t in findings], "counts": counts}
rep = report.build(rec, chk, [])
ids = {i["id"] for g in rep["groups"] for i in g["items"]}
check("three groups", [g["id"] for g in rep["groups"]] == ["task", "authority", "record"])
check("authority items present", {"roles", "refused", "scope", "sandbox", "budget"} <= ids, ids)
check("every refusal becomes an 'addressed' problem", rep["issue_counts"]["addressed"] >= counts["denied"] + counts["runtime_blocked"])
check("problems carry the receipt number", all(i["seq"] is not None for i in rep["issues"] if i["kind"] in ("refused", "runtime")))
check("explain() gives plain text", "denied by default" in report.explain("tool_not_in_manifest"))
# a forged record must surface as a failed check, not a pass
bad = json.loads(json.dumps(rec)); bad["receipts"][3]["body"]["decision"] = "deny"
ok2, f2, c2 = verify.verify(bad, src_dir=ROOT)
rep2 = report.build(bad, {"accepted": ok2, "findings": [{"level": l, "text": t} for l, t in f2], "counts": c2}, [])
check("forged record -> overall fail", rep2["overall"] == "fail" and not rep2["accepted"])
print("\n%s" % ("ALL CHECKS PASSED" if not fails else "FAILED: %s" % fails)); sys.exit(1 if fails else 0)
