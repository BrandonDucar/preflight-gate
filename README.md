# Thread C Preflight Gate (Self-Improvement Reflex Engine)

Preflight hygiene gate R-01..R-08: leak scanning with deep normalization
(16-round URL decoding + residual flagging, NFKD diacritic stripping,
case-insensitive Bearer/base64 detection) and a stateful CommonMark fence
parser for markdown round-trip verification (the R-03 fix).

**Status: PROPOSED — staging only.** Evidence level: v2.1 (Cycle 2.2 note)
checker-executed **12/12 OK** in the Cycle 23 check, closing Thread D's
G1/G2/G3/G6 findings from the gate's earlier cycle. Hashes match the records.

## Files

| File | What | Graded SHA-256 |
|---|---|---|
| `thread_c_preflight_gate_v2_1.py` | Gate v2.1 (head) | `336d6c82…` ✓ matches record |
| `test_thread_c_preflight_gate_v2_1.py` | Unit suite | `0de6aebc…` ✓ matches record |
| `history/thread_c_preflight_gate_v2.py` + tests | Gate v2 (Cycle 2.1 note) | `ca728d68…` / `62271b0a…` ✓ match record |
| `history/thread_c_preflight_gate.py` + tests | Gate v1 (Gug Cycle 2 note) | no hash was recorded at grade time |

## Run the tests

```bash
python3 -m unittest test_thread_c_preflight_gate_v2_1 -v
```

> **License: PROPOSED.** The `LICENSE` file in this repo is MIT, staged
> 2026-12-29. It is **not decided** — Brandon ratifies the license at publish
> time. Do not treat this staging copy as a published grant.

## Provenance

Staged locally 2026-12-29 from the graded DreamNet thread artifacts of
2026-12-30 (Cycles 20–26). Code was extracted from the markdown drops exactly
as graded; every file whose graded SHA-256 was on record reproduces that hash
byte-for-byte (see the staging packet). The source drops in
`~/workspace/dreamnet/dropbox-check-20261229/` remain the graded record.
This repo is a local staging extraction — **not published, no remote**.
