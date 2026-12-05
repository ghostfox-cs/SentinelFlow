# Task 03 G1 verification

G1 passed with Python 3.12, a fresh PostgreSQL 16.2 database and the FastAPI service running via Uvicorn on loopback. Alembic applied both lab migrations and reported that the schema matched the models.

The HTTP run created activity `4e606d86-8a49-423c-9690-f0b6a6e60090`, started its synthetic inbox and posted two replays. Each replay produced the same export bytes and counts. The PSL export contains two lifecycle events and three scenario events. The terminal export contains two simulated Sysmon observations. The hashes cover the original LF-delimited HTTP downloads. If Windows Git applies the patch with CRLF line endings, refer to the Git blobs or the download files when comparing digests.

| Captured export | Rows | SHA-256 from both replay runs |
|---|---:|---|
| [PSL JSONL](../../fixtures/psl/task03-g1/psl.jsonl) | 5 | `27a4bec82c9340a54cf35e9f257053b13c5eb013bccf72988db5a08b09a8f1c2` |
| [Terminal JSONL](../../fixtures/psl/task03-g1/terminal.jsonl) | 2 | `2ea2f8ad47b5dca8834ec898caf0cf38751bc6b8827a228076103d4b77862258` |

| Measure | Task 02 reference | First replay | Second replay |
|---|---:|---:|---:|
| Inbox submissions | 1 | 1 | 1 |
| Training views | 1 | 1 | 1 |
| Reports | 1 | 1 | 1 |
| Simulated terminal records | 2 | 2 | 2 |

Four automated tests passed. They cover the manual inbox actions, persistence across an app restart, concurrent replay, rejection of requests from another origin, and local-only page controls. The contract validator passed the 20 original fixtures and the linked Task 02 reference case. All five exported PSL events passed the frozen PSL schema.

To reproduce, start the lab, create and start an activity, click **回放演练** twice and save both JSONL downloads after each replay. Compare the files with SHA-256 and read the activity counts on its page or through `/lab/<activity-id>/summary.json`. Each new activity receives its own event identities and timestamps.

Windows Docker Compose startup remains to be verified on the target machine.
