#!/usr/bin/env python3
"""Inventory the local cyber-security corpus without loading it into memory."""
import hashlib
import json
import os
import sys
import time
from pathlib import Path

ROOT = Path(sys.argv[1] if len(sys.argv) > 1 else "../cyber-security").resolve()
OUT = Path(sys.argv[2] if len(sys.argv) > 2 else "docs/xss/corpus/inventory.jsonl")
HASH_LIMIT = 25 * 1024 * 1024

def magic_type(path: Path, size: int) -> str:
    try:
        with path.open("rb") as f:
            head = f.read(4096)
    except OSError:
        return "unreadable"
    if head.startswith(b"\x1f\x8b"):
        return "gzip"
    if head.startswith(b"PK\x03\x04") or head.startswith(b"PK\x05\x06"):
        return "zip"
    if head.startswith(b"\xfd7zXZ\x00"):
        return "xz"
    if head.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if len(head) > 265 and head[257:262] == b"ustar":
        return "tar"
    stripped = head.lstrip()
    if stripped.startswith((b"{", b"[")):
        return "json-or-jsonl"
    if head.startswith(b"%PDF"):
        return "pdf"
    if b"\0" in head[:512]:
        return "binary"
    try:
        head.decode("utf-8")
        return "text"
    except UnicodeDecodeError:
        return "binary-or-nonutf8"

def suffix_kind(path: Path) -> str:
    name = path.name.lower()
    for suffix, kind in [
        (".tar.gz", "tar.gz"), (".tgz", "tar.gz"), (".tar.bz2", "tar.bz2"),
        (".tbz2", "tar.bz2"), (".tar.xz", "tar.xz"), (".txz", "tar.xz"),
        (".jsonl", "jsonl"), (".json", "json"), (".zip", "zip"),
        (".gz", "gzip"), (".xz", "xz"), (".7z", "7z"), (".tar", "tar"),
        (".md", "markdown"), (".txt", "text"), (".pdf", "pdf"),
    ]:
        if name.endswith(suffix):
            return kind
    return path.suffix.lower().lstrip(".") or "none"

def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()

def main() -> int:
    root = ROOT
    if not root.is_dir():
        print(f"not a directory: {root}", file=sys.stderr)
        return 2
    rows = []
    inode_groups = {}
    errors = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames.sort()
        filenames.sort()
        for filename in filenames:
            path = Path(dirpath) / filename
            rel = path.relative_to(root).as_posix()
            try:
                st = path.stat()
                is_file = path.is_file()
            except OSError as e:
                rows.append({
                    "path": rel, "status": "error", "error": str(e),
                    "size_bytes": None, "sha256": None, "record_count": None,
                    "read_state": "error", "format": "unknown", "container": "unknown",
                })
                errors += 1
                continue
            if not is_file:
                continue
            key = (st.st_dev, st.st_ino)
            inode_groups.setdefault(key, []).append(rel)
            rows.append({
                "path": rel,
                "status": "pending",
                "read_state": "pending",
                "size_bytes": st.st_size,
                "mtime_ns": st.st_mtime_ns,
                "inode": st.st_ino,
                "device": st.st_dev,
                "hardlink_count": st.st_nlink,
                "format": suffix_kind(path),
                "magic": magic_type(path, st.st_size),
                "container": suffix_kind(path) in {"tar.gz", "tar.bz2", "tar.xz", "zip", "tar"},
                "sha256": None,
                "hash_state": "pending",
                "record_count": None,
                "error": None,
            })
    canonical = {}
    for key, paths in inode_groups.items():
        # Prefer a path inside a category directory over root hardlink aliases;
        # then prefer shorter lexical paths for stability.
        chosen = sorted(paths, key=lambda p: (0 if "/" in p else 1, len(p), p))[0]
        for p in paths:
            canonical[p] = chosen
    hashed = {}
    hash_errors = {}
    unique_hashed = 0
    for row in rows:
        if row.get("size_bytes") is None:
            continue
        key = (row["device"], row["inode"])
        canon = canonical[row["path"]]
        row["canonical_path"] = canon
        row["duplicate_of"] = canon if canon != row["path"] else None
        if canon != row["path"]:
            row["hash_state"] = "hardlink-duplicate"
            continue
        if key in hashed:
            row["sha256"] = hashed[key]
            row["hash_state"] = "sha256"
            continue
        if key in hash_errors:
            row["hash_state"] = "error"
            row["error"] = hash_errors[key]
            continue
        if row["size_bytes"] <= HASH_LIMIT:
            try:
                digest = sha256_file(root / row["path"])
                hashed[key] = digest
                row["sha256"] = digest
                row["hash_state"] = "sha256"
                unique_hashed += 1
            except OSError as e:
                hash_errors[key] = str(e)
                row["hash_state"] = "error"
                row["error"] = str(e)
                errors += 1
        else:
            row["hash_state"] = f"skipped-large-over-{HASH_LIMIT}-bytes"
    OUT.parent.mkdir(parents=True, exist_ok=True)
    tmp = OUT.with_suffix(OUT.suffix + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        for row in sorted(rows, key=lambda r: r["path"]):
            f.write(json.dumps(row, ensure_ascii=False, sort_keys=True) + "\n")
    tmp.replace(OUT)
    total_size = sum(r.get("size_bytes") or 0 for r in rows)
    unique_keys = {(r.get("device"), r.get("inode")) for r in rows if r.get("size_bytes") is not None}
    unique_size = 0
    seen = set()
    for r in rows:
        key = (r.get("device"), r.get("inode"))
        if key not in seen and r.get("size_bytes") is not None:
            unique_size += r["size_bytes"]
            seen.add(key)
    summary = {
        "root": str(root),
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "file_entries": len(rows),
        "unique_inodes": len(unique_keys),
        "logical_size_bytes": total_size,
        "unique_inode_size_bytes": unique_size,
        "hardlink_duplicate_entries": len(rows) - len(unique_keys),
        "sha256_unique_files": unique_hashed,
        "hash_limit_bytes": HASH_LIMIT,
        "errors": errors,
        "inventory": str(OUT),
    }
    with (OUT.parent / "inventory-summary.json").open("w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, ensure_ascii=False, sort_keys=True)
        f.write("\n")
    print(json.dumps(summary, indent=2, ensure_ascii=False, sort_keys=True))
    return 0 if errors == 0 else 1

if __name__ == "__main__":
    raise SystemExit(main())
