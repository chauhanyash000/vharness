#!/usr/bin/env python3
"""
Turn a large events CSV into partitioned SQLite databases the harness can serve.

    python prepare_data.py                         # ../data/events.csv  ->  ../data/prepared/
    python prepare_data.py --rows 2000000 --logical --out /tmp/prep_small      # quick sample, with the combined db

Why this exists: the CSV has no tenant column, is far too big to import in memory, and its timestamps are not ISO.
One streaming pass:
  * each user_id is assigned to a partition (user_id % N) so a user's sessions never straddle two partitions
  * event_time is normalised to ISO text (2019-10-01T00:00:00Z) so a time window is a plain indexed string compare
  * a client_id column is added (the tenant value)
  * every partition gets its own database file (PHYSICAL isolation); --logical also builds one combined file
    where partitions are separated only by the client_id column (LOGICAL isolation) so the two can be compared
Output: <out>/events_<partition>.db, [events_all.db], manifest.json, policy_partitions.json
"""
from __future__ import annotations

import argparse
import csv
import json
import os
import sqlite3
import sys
import time

HERE = os.path.dirname(os.path.abspath(__file__))
COLUMNS = ["event_time", "event_type", "product_id", "category_id", "category_code", "brand", "price", "user_id", "user_session"]
DDL = ('CREATE TABLE events (event_time TEXT, event_type TEXT, product_id INTEGER, category_id INTEGER, category_code TEXT, '
       'brand TEXT, price REAL, user_id INTEGER, user_session TEXT, client_id TEXT)')


def iso(ts: str) -> str:
    # "2019-10-01 00:00:00 UTC" -> "2019-10-01T00:00:00Z"
    return ts[:10] + "T" + ts[11:19] + "Z"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--src", default=os.path.join(os.path.dirname(HERE), "data", "events.csv"))
    ap.add_argument("--out", default=os.path.join(os.path.dirname(HERE), "data", "prepared"))
    ap.add_argument("--partitions", type=int, default=3)
    ap.add_argument("--rows", type=int, default=0, help="only the first N rows (0 = all)")
    ap.add_argument("--logical", action="store_true", help="also build one combined database (separated by client_id only)")
    ap.add_argument("--no-index", action="store_true")
    a = ap.parse_args()

    names = ["tenant_%s" % chr(ord("a") + i) for i in range(a.partitions)]
    os.makedirs(a.out, exist_ok=True)
    cons, batches, counts = {}, {}, {n: 0 for n in names}
    for n in names:
        path = os.path.join(a.out, "events_%s.db" % n)
        if os.path.exists(path):
            os.remove(path)
        con = sqlite3.connect(path)
        con.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-200000;")
        con.execute(DDL)
        cons[n], batches[n] = con, []
    ins = "INSERT INTO events VALUES (?,?,?,?,?,?,?,?,?,?)"

    t0, total, bad = time.time(), 0, 0
    first_ts = last_ts = None
    with open(a.src, newline="", encoding="utf-8", buffering=1 << 20) as fh:
        rd = csv.reader(fh)
        header = next(rd)
        if header != COLUMNS:
            sys.exit("unexpected header: %s" % header)
        for r in rd:
            if len(r) != 9:
                bad += 1
                continue
            try:
                uid = int(r[7])
                n = names[uid % a.partitions]
                ts = iso(r[0])
                row = (ts, r[1], int(r[2]) if r[2] else None, int(r[3]) if r[3] else None, r[4] or None, r[5] or None,
                       float(r[6]) if r[6] else None, uid, r[8] or None, n)
            except ValueError:
                bad += 1
                continue
            if first_ts is None:
                first_ts = ts
            last_ts = ts if last_ts is None or ts > last_ts else last_ts
            b = batches[n]
            b.append(row)
            counts[n] += 1
            total += 1
            if len(b) >= 50000:
                cons[n].executemany(ins, b)
                b.clear()
            if total % 2_000_000 == 0:
                print("  %6.1fM rows  %5.0fs" % (total / 1e6, time.time() - t0), flush=True)
            if a.rows and total >= a.rows:
                break
    for n in names:
        if batches[n]:
            cons[n].executemany(ins, batches[n])
        cons[n].commit()
    print("loaded %s rows (%d skipped) in %.0fs" % (format(total, ","), bad, time.time() - t0), flush=True)

    stats = {}
    for n in names:
        if not a.no_index:
            print("indexing %s ..." % n, flush=True)
            cons[n].execute("CREATE INDEX ix_time ON events(event_time)")
            cons[n].execute("CREATE INDEX ix_type_time ON events(event_type, event_time)")
            cons[n].execute("CREATE INDEX ix_brand_type ON events(brand, event_type)")
            cons[n].execute("CREATE INDEX ix_cat_type ON events(category_code, event_type)")
        mn, mx = cons[n].execute("SELECT MIN(event_time), MAX(event_time) FROM events").fetchone()
        users = cons[n].execute("SELECT COUNT(DISTINCT user_id) FROM events").fetchone()[0] if total < 5_000_000 else None
        stats[n] = {"database": "events_%s.db" % n, "rows": counts[n], "min_time": mn, "max_time": mx, "users": users}
        cons[n].commit()
        cons[n].close()

    logical = None
    if a.logical:
        logical = "events_all.db"
        path = os.path.join(a.out, logical)
        if os.path.exists(path):
            os.remove(path)
        con = sqlite3.connect(path)
        con.executescript("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF;")
        con.execute(DDL)
        for n in names:
            con.execute("ATTACH DATABASE ? AS src", (os.path.join(a.out, "events_%s.db" % n),))
            con.execute("INSERT INTO events SELECT * FROM src.events")
            con.commit()
            con.execute("DETACH DATABASE src")
        con.execute("CREATE INDEX ix_client_time ON events(client_id, event_time)")
        con.commit()
        con.close()
        print("built combined database %s" % logical)

    months = sorted({s["min_time"][:7] for s in stats.values() if s["min_time"]} | {s["max_time"][:7] for s in stats.values() if s["max_time"]})
    man = {"source": os.path.basename(a.src), "source_bytes": os.path.getsize(a.src), "rows": total, "skipped": bad,
           "columns": COLUMNS + ["client_id"], "partition_rule": "user_id %% %d" % a.partitions,
           "partitions": stats, "logical_db": logical, "months": months, "built_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    with open(os.path.join(a.out, "manifest.json"), "w") as fh:
        json.dump(man, fh, indent=1)

    parts = {}
    for n in names:
        parts[n] = {"database": stats[n]["database"], "tenant": {"client_id": n}}
        for m in months:  # a time-bounded view of the same tenant
            y, mo = int(m[:4]), int(m[5:7])
            end = "%04d-%02d-01T00:00:00Z" % (y + (mo == 12), mo % 12 + 1)
            parts["%s@%s" % (n, m)] = {"database": stats[n]["database"], "tenant": {"client_id": n},
                                       "time_window": {"column": "event_time", "format": "text", "start": m + "-01T00:00:00Z", "end": end}}
    with open(os.path.join(a.out, "policy_partitions.json"), "w") as fh:
        json.dump(parts, fh, indent=1)
    print("partitions:", ", ".join("%s=%s rows" % (n, format(counts[n], ",")) for n in names), "| months:", months)
    print("wrote manifest.json and policy_partitions.json to", a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
