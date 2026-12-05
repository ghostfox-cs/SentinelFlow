"""Local operator commands for offline event ingestion."""

import argparse
import json
from pathlib import Path
from uuid import UUID

from sqlalchemy.exc import SQLAlchemyError

from sentinelflow.database import database_url, make_engine, make_session_factory
from sentinelflow.ingestion import CONNECTORS, import_report, stage_import


def main() -> int:
    parser = argparse.ArgumentParser(prog="sentinelflow")
    commands = parser.add_subparsers(dest="command", required=True)
    for name in CONNECTORS:
        ingest = commands.add_parser(f"ingest-{name}", help=f"Import local {name.upper()} JSONL")
        ingest.add_argument("file", type=Path)
        ingest.set_defaults(connector=name)
    report = commands.add_parser("import-report", help="Read a saved batch manifest")
    report.add_argument("batch_id", type=UUID)
    args = parser.parse_args()

    try:
        engine = make_engine(database_url())
        try:
            with make_session_factory(engine).begin() as session:
                if args.command == "import-report":
                    result = import_report(session, args.batch_id)
                else:
                    with args.file.open("rb") as stream:
                        result = stage_import(session, args.connector, stream, args.file.name)
        finally:
            engine.dispose()
    except OSError as error:
        parser.exit(2, f"{error}\n")
    except SQLAlchemyError as error:
        parser.exit(2, f"PostgreSQL import error ({type(error).__name__}). Check the database and run migrations.\n")

    if result is None:
        parser.exit(2, "Import batch not found\n")
    print(json.dumps(result, indent=2))
    return int(args.command != "import-report" and result["rejected"] > 0)


if __name__ == "__main__":
    raise SystemExit(main())
