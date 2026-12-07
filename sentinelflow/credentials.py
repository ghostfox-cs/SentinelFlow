"""Generate an investigation bearer token and its independent verifier entry."""

import argparse
import json
import os
from pathlib import Path
from secrets import token_bytes, token_urlsafe

from sentinelflow.investigation_security import ROLE_ACTIONS, _account, secret_digest


def _write_new(path, data):
    with os.fdopen(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as stream:
        stream.write(data)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("account")
    parser.add_argument("--verifiers", required=True, type=Path)
    parser.add_argument("--token-file", required=True, type=Path)
    parser.add_argument("--case-id", action="append", default=[])
    parser.add_argument("--snapshot-id", action="append", default=[])
    parser.add_argument("--all-cases", action="store_true")
    parser.add_argument("--raw", action="store_true")
    parser.add_argument("--role", choices=ROLE_ACTIONS, default="viewer")
    args = parser.parse_args()
    salt, secret = token_bytes(16), token_urlsafe(32)
    actions = ["investigation:read"]
    if args.raw:
        actions.append("evidence:raw")
    entry = {
        "role": args.role, "actions": actions, "case_ids": args.case_id, "snapshot_ids": args.snapshot_id,
        "all_cases": args.all_cases, "verifiers": [{"salt": salt.hex(), "sha256": secret_digest(salt, secret)}],
    }
    try:
        _account(args.account, entry)
        _write_new(args.verifiers, json.dumps({"schema_version": "1.0.0", "accounts": {args.account: entry}},
                                            indent=2) + "\n")
        _write_new(args.token_file, f"{args.account}.{secret}\n")
    except (ValueError, OSError) as error:
        parser.exit(2, f"Could not generate investigation credentials ({type(error).__name__}).\n")


if __name__ == "__main__":
    main()
