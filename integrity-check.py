#!/usr/bin/env python3
import argparse
import hashlib
import json
import os
from pathlib import Path
from typing import Dict, Tuple, List

# Location to securely store hashes
HASH_STORE_DIR = Path.home() / ".integrity-check"
HASH_STORE_FILE = HASH_STORE_DIR / "hashes.json"


def load_hash_store() -> Dict[str, str]:
    if not HASH_STORE_FILE.exists():
        return {}
    with HASH_STORE_FILE.open("r", encoding="utf-8") as f:
        return json.load(f)


def save_hash_store(store: Dict[str, str]) -> None:
    HASH_STORE_DIR.mkdir(parents=True, exist_ok=True)
    with HASH_STORE_FILE.open("w", encoding="utf-8") as f:
        json.dump(store, f, indent=2, sort_keys=True)
    # Restrict permissions: owner read/write only
    os.chmod(HASH_STORE_FILE, 0o600)


def compute_file_hash(path: Path, algo: str = "sha256") -> str:
    h = hashlib.new(algo)
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            h.update(chunk)
    return h.hexdigest()


def collect_files(target: Path) -> List[Path]:
    if target.is_file():
        return [target]
    elif target.is_dir():
        # All regular files under this directory (recursively)
        return [p for p in target.rglob("*") if p.is_file()]
    else:
        raise FileNotFoundError(f"Path does not exist: {target}")


def cmd_init(target: Path, force: bool) -> None:
    store = load_hash_store()
    files = collect_files(target)

    if not files:
        print("No files found to initialize.")
        return

    for f in files:
        key = str(f.resolve())
        if key in store and not force:
            # Skip existing entry unless forcing
            continue
        store[key] = compute_file_hash(f)

    save_hash_store(store)
    print("Hashes stored successfully.")


def cmd_check(target: Path) -> None:
    store = load_hash_store()
    if not store:
        print("No hash store found. Please run `integrity-check init <path>` first.")
        return

    files = collect_files(target)
    if not files:
        print("No files found to check.")
        return

    mismatched = []
    missing = []
    unmodified = []

    for f in files:
        key = str(f.resolve())
        if key not in store:
            missing.append(key)
            continue

        current_hash = compute_file_hash(f)
        if current_hash != store[key]:
            mismatched.append(key)
        else:
            unmodified.append(key)

    # Simple status summary (single-file style)
    if len(files) == 1:
        key = str(files[0].resolve())
        if key in mismatched:
            print("Status: Modified (Hash mismatch)")
        elif key in unmodified:
            print("Status: Unmodified")
        else:
            print("Status: Not initialized (No stored hash for this file)")
    else:
        # Multi-file detailed report
        print("Integrity check report:")
        if unmodified:
            print("\nUnmodified files:")
            for k in unmodified:
                print(f"  - {k}")
        if mismatched:
            print("\nModified files (hash mismatch):")
            for k in mismatched:
                print(f"  - {k}")
        if missing:
            print("\nNot initialized (no stored hash):")
            for k in missing:
                print(f"  - {k}")

        if not mismatched and not missing:
            print("\nAll files are unmodified.")


def cmd_update(target: Path) -> None:
    store = load_hash_store()
    files = collect_files(target)

    if not files:
        print("No files found to update.")
        return

    for f in files:
        key = str(f.resolve())
        store[key] = compute_file_hash(f)

    save_hash_store(store)
    print("Hash updated successfully." if len(files) == 1 else "Hashes updated successfully.")


def main():
    parser = argparse.ArgumentParser(
        description="File Integrity Checker using SHA-256 hashes."
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = subparsers.add_parser(
        "init", help="Initialize and store hashes for files in a path"
    )
    p_init.add_argument(
        "path",
        help="File or directory to initialize",
    )
    p_init.add_argument(
        "--force",
        action="store_true",
        help="Re-initialize hashes even if entries already exist",
    )

    # check
    p_check = subparsers.add_parser(
        "check", help="Check integrity of a file or directory"
    )
    p_check.add_argument(
        "path",
        help="File or directory to check",
    )

    # update
    p_update = subparsers.add_parser(
        "update", help="Update stored hashes for a file or directory"
    )
    p_update.add_argument(
        "path",
        help="File or directory to update in the hash store",
    )

    args = parser.parse_args()
    target = Path(args.path)

    if args.command == "init":
        cmd_init(target, force=args.force)
    elif args.command == "check":
        cmd_check(target)
    elif args.command == "update":
        cmd_update(target)


if __name__ == "__main__":
    main()
