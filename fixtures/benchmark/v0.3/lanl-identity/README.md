# LANL Cyber1 cross-host network logon

This draft case asks whether LANL records a successful network logon by `U748@DOM1` from `C17693` to `C728` at dataset second `151648`. Authentication source line `29776465` records a successful NTLM network logon. Red-team source line `3` matches the time, account, and host pair. See [case.json](case.json) for the verdict, evidence reference, and review status.

## Reproduce the evidence slice

Obtain `auth.txt.gz` and `redteam.txt.gz` from [LANL Cyber1](https://csr.lanl.gov/data/cyber1/) or a public mirror. LANL documents the source fields and its copyright waiver. The hashes identify the compressed copies used here. Mirrors can use different gzip headers.

| File | SHA-256 |
| --- | --- |
| `auth.txt.gz` | `9c6b0cc261b0edd19324f6fd1839743224938a7f644ed202ca70bd70a89bf672` |
| `redteam.txt.gz` | `606635837c684ad11e464075ecf97bc5df325ff7d7f64614d2d8c8af18051669` |
| `auth.jsonl` | `ec0d21d7dd6cb69a78309cea4e7046251670892b60b0cd77da7958f29681c553` |

Run from the repository root and compare the resulting file to the checked-in slice.

```shell
python scripts/slice_lanl_auth.py /path/to/auth.txt.gz lanl-auth.jsonl --start 151648 --end 151648 --last-source-line 29776473
```

The output contains 240 authentication rows at that second from the reviewed chronological prefix. Decompressed line `29776474` is the first row after the selected second in that prefix. `source_line` is one-based. The red-team label is kept in the case metadata for evaluation. The evidence slice contains authentication observations only.

## Contract and review

The v1 canonical envelope already provides the `authentication` category and an event outcome. A LANL adapter would need to preserve both host roles, the account, and the dataset-relative second. The absolute occurrence time is unavailable and can use the contract's `unknown` time quality. The v0.2 runner has an OTRF-specific path for real slices. A LANL adapter and runner integration remain open for the core engine owner.

For independent review, reproduce the slice, compare the cited authentication row with red-team line `3`, and check that the verdict addresses the observed logon. Record the reviewer and sign-off before counting the case toward the formal benchmark.
