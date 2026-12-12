# Your data goes here

Only the harness reads this folder. It is mounted read-only in Docker. It is git-ignored except for this file.

## Large files (like the 5.7 GB e-commerce clickstream)

The CSV has no tenant column and is far too big to import in one go. Run once:

```bash
cd vharness
../.venv312/bin/python prepare_data.py --logical            # ~6 minutes for 42M rows
```

This streams `data/events.csv` once and writes `data/prepared/`:

- `events_tenant_a.db`, `_b`, `_c`: one database per partition (users are split by `user_id % 3`, so a user and their
  sessions never straddle two partitions). Timestamps are normalised to ISO text, indexes are added.
- `events_all.db` (with `--logical`): all partitions in one file, separated only by a `client_id` column. Only needed to
  compare the two isolation layouts; delete it if you do not need that.
- `manifest.json` and `policy_partitions.json`: row counts, time ranges, and ready-made partition scopes.

`prepare_data.py --rows 2000000 --out /tmp/prep_small` builds a quick sample for development.

Then `vharness/policy.json` `partitions` lists the scopes a session may choose, for example:

```json
"partitions": {
  "tenant_a":    {"database": "events_tenant_a.db", "tenant": {"client_id": "tenant_a"}},
  "tenant_a@w1": {"database": "events_tenant_a.db", "tenant": {"client_id": "tenant_a"},
                  "time_window": {"column": "event_time", "format": "text",
                                  "start": "2019-10-01T00:00:00Z", "end": "2019-10-08T00:00:00Z"}}
}
```

A session is bound to exactly one partition when it starts, and that choice is signed into its record.
A partition with its own `database` file must contain only its own tenant. The harness checks this at startup and refuses to
start otherwise. Because of that guarantee it skips the per-row tenant filter for that partition, which makes queries 10 to 20 times faster
(set `"tenant_in_file": false` on a partition to keep the filter).

## Small files

| File | What happens |
|---|---|
| `events.csv` under 300 MB | Imported once into a private SQLite table named `events`. The header must be plain identifiers. |
| `events.db` / `.sqlite` | Opened read-only. It must contain a table named `events`. |

For these, set a top-level `tenant` and `time_window` in `policy.json` instead of `partitions`.

Restart the harness after changing data or policy. If this folder has no data file, built-in synthetic data is used.

Anything the agents read is sent to the model providers you configured in `.env` (ScaleDown, and the optional general model),
so do not use data you are not allowed to share with them.
