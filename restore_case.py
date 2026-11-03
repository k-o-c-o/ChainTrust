"""Operator CLI: verify and restore a case to new local files."""
import argparse
import os
from pathlib import Path
from case_store import retrieve_case

def main():
    parser = argparse.ArgumentParser(description="Verify and restore an encrypted case")
    parser.add_argument("case_id", help="32-character case ID from the audit record")
    parser.add_argument("output_dir", help="Existing private output directory")
    args = parser.parse_args()
    evidence, features, filename, _ = retrieve_case(args.case_id)
    out = Path(args.output_dir)
    if not out.is_dir():
        parser.error("Output directory must already exist")
    paths = (out / f"{args.case_id}.evidence", out / f"{args.case_id}.features.json")
    if any(p.exists() for p in paths):
        parser.error("Output files already exist")
    created = []
    try:
        for path, data in zip(paths, (evidence, features)):
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            created.append(path)
            with os.fdopen(fd, "wb") as file:
                file.write(data)
    except Exception:
        for path in created:
            path.unlink(missing_ok=True)
        raise
    print(f"Restored {filename!r} to {paths[0]} and features to {paths[1]}")

if __name__ == "__main__":
    main()
