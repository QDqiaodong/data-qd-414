# Online measurement reduction rollout

A scientific capture store persists raw integer measurement blocks in SQLite WAL. Admission freezes the computation version: sum initially, then sum of squares after an explicit cutover. Independent calculation services read raw samples and finish their assigned blocks. The store validates the exact result against the immutable version and samples. Replay preserves the original version and result. `/summary` reports separate totals and completion counts for the two measurement units from one read transaction. This baseline supports a one-way transition with both workers available, trusted internal endpoints, and manual calculation requests.

Python 3.11 with SQLite. The synthetic demonstration switches as four clients submit blocks, rejects the new worker for an older block, and checks all 34 results against their frozen versions. Four Compose containers use isolated local networking and temporary state; `REDUCTION_IMAGE` selects a compatible preexisting cached image.

```sh
python3 -B -m unittest -v
python3 -B demo.py
sh check.sh
```

## Old-version evidence audit and retirement

After `/switch` moves the station to version 1 (sum of squares), version-0 blocks admitted before the cutover keep their frozen reduction and may still be finished by the sum worker. The store exposes a resumable, pageable review of that cohort:

- `POST /audit` with body `{}` — before the cutover replies `409 {"error":"cutover_pending"}`. After the cutover it freezes **all version-0 blocks at one consistent point**, copying each block's original samples and its result (pending blocks have `result: null`) into durable audit tables, and returns `{"id":"aud-<32 hex>"}` where the id matches `[A-Za-z0-9_-]{1,64}`. At most one credential exists per station; issuing a new credential replaces the old one (the old id then returns 404). The snapshot lives in the same SQLite data directory, so `kill -9` of the store followed by a restart on the same path serves the identical bytes from the same id.
- `GET /audit/<id>?after=<name>&limit=<n>` — NDJSON records in ascending `name`, strictly after `after`, at most `n` rows (`limit` defaults to 128 and is accepted in `1..128`). Every line is `{"name","samples","version","result"}` followed by `\n`. When another page exists, `X-Next-After` is the last `name` of the current page. Omitting `after` starts at the beginning. The concatenation of all page bodies is the same byte stream for every page size. Unknown or replaced credentials return 404 JSON errors; bad paging parameters return 400.
- `POST /retire` with `{"id","sha256"}` — `sha256` is the lowercase hex SHA-256 of the ordered concatenation of **all** page response bodies. Validation order: unknown credential → `404`; any frozen record still `result: null` → `409 {"error":"audit_incomplete"}`; digest mismatch → `409 {"error":"digest_mismatch"}`; otherwise `{"retired":true}`. The same credential and digest retry returns the same result. A credential only ever reflects its freeze point: finish a held block live, then issue a fresh `/audit` to capture the completed cohort before retiring.

Each HTTP request opens and closes its own SQLite connection and no read snapshot is held across pages, so a reviewer may pause indefinitely between pages while collectors write; a normal `PRAGMA wal_checkpoint(PASSIVE)` drains every committed WAL frame during that pause. `service.py` accepts an optional `--port` (default 8080); the Compose wiring is unchanged.
