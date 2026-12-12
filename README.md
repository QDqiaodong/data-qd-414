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

## Online station migration (prepare / seal / activate)

A measurement station can be moved onto a second machine with an independent data directory while collection and settlement keep running on the original. A migration is identified by a migration `id` that follows the block-name value rule (`[A-Za-z0-9_-]{1,40}`); the same `id` names the migration at both ends. All control requests and receipts are JSON. Success receipts are `{"id": <id>}` and are safely retryable: the same id with the same parameters always returns the same receipt, while any different id while a migration already exists returns `409 {"error":"move_conflict"}`. Failure reasons are carried in `error`.

Each station's role is persisted in its own SQLite directory, so restarting on the same path keeps the role:

- `active` — normal production station (the role of every pre-existing data directory, and of a directory opened without `--standby`).
- `standby` — set only by starting an empty directory with `--standby`. A standby serves reads but answers every production write (`/block`, `/finish`, `/switch`, `/audit`, `/retire`) with `409 {"error":"standby"}`. Restarting it the ordinary way (with or without the flag) keeps it a standby.
- `sealed` — the source's terminal role after sealing. All mutations, including replays, settlement, cutover, review issuance and retirement, return `409 {"error":"sealed"}`, including after a restart; reads remain available.

The three control calls, in order:

1. On the **new (standby)** station, `POST /move/prepare` with `{"id","source"}`, where `source` is the original station's trusted internal `host:port` HTTP address. This durably saves a consistent point-in-time copy of the source's blocks (samples, frozen first-received version and exact result, including still-pending blocks), the cutover state and every review credential with its frozen records. The same id retried with a different `source` returns `move_conflict`. During preparation the source keeps accepting new blocks and settlements, and even once the standby holds a complete copy it still refuses production writes. The standby may be stopped after a successful prepare while the source continues to confirm requests.
2. On the **original** station, `POST /move/seal` with `{"id"}`. The station becomes `sealed` forever; the receipt is idempotent. A request whose admission or settlement was already confirmed concurrently with the seal is guaranteed to be visible on the new station after takeover.
3. On the **new** station, `POST /move/activate` with `{"id"}`. Before the source is sealed this returns `409 {"error":"source_open"}`; after sealing it streams only the changes made since the prepare snapshot and then promotes the standby to an independent `active` station. If the activation receipt is lost or the standby is force-killed before takeover completes, reopen the same directory and retry the same id — catch-up resumes from durable per-table cursors and the migration completes. A successful activation receipt remains retryable after a restart. With the source offline, the new station independently admits blocks, settles them through the versioned workers and serves summaries.

### Copy volume and crash safety

The prepare snapshot is the only bulk transfer and happens while both stations are up and the source is open. The source records every later block/policy/audit change in a durable change log, so post-seal catch-up transfers only rows that actually changed after the snapshot rather than re-reading the station. This keeps the response body volume from a successful seal through the first successful activation — across one interrupted takeover and its normal retry, including probes and retransmissions — to a small constant number of small JSON bodies (a few KiB for the supported scale of at most 32 first-admission/first-completion events between prepare and seal), well under the 96 KiB limit. The original station remains directly startable from its old directory after migration, permanently in the `sealed` role and therefore unable to confirm another write.

Internal endpoints used between the two stations (`/move/probe`, `/move/snapshot`, `/move/seal_status`, `/move/catchup/blocks`, `/move/catchup/audit`) are part of the same trusted internal network as the workers and are not part of the operator-facing contract.

