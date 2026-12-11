# Online measurement reduction rollout

A scientific capture store persists raw integer measurement blocks in SQLite WAL. Admission freezes the computation version: sum initially, then sum of squares after an explicit cutover. Independent calculation services read raw samples and finish their assigned blocks. The store validates the exact result against the immutable version and samples. Replay preserves the original version and result. `/summary` reports separate totals and completion counts for the two measurement units from one read transaction. This baseline supports a one-way transition with both workers available, trusted internal endpoints, and manual calculation requests.

Python 3.11 with SQLite. The synthetic demonstration switches as four clients submit blocks, rejects the new worker for an older block, and checks all 34 results against their frozen versions. Four Compose containers use isolated local networking and temporary state; `REDUCTION_IMAGE` selects a compatible preexisting cached image.

```sh
python3 -B -m unittest -v
python3 -B demo.py
sh check.sh
```
