from __future__ import annotations

import csv
import fnmatch
import hashlib
import json
import os
import re
import stat
import tempfile
import threading
import time
import zipfile
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path, PurePosixPath
from typing import Callable, Iterable

CHUNK_SIZE = 1024 * 1024
MAX_FILES = 200_000
RESERVED_PREFIX = ".packproof/"

OS_JUNK_NAMES = {".ds_store", "thumbs.db", "desktop.ini", "ehthumbs.db", "._.ds_store"}
TEMP_SUFFIXES = {".tmp", ".temp", ".bak", ".old", ".orig", ".swp", ".swo", ".part", ".crdownload", ".download"}
DEV_DIRS = {".git", ".svn", ".hg", "node_modules", ".venv", "venv", "__pycache__", ".pytest_cache", ".mypy_cache", ".ruff_cache"}
SENSITIVE_NAMES = {".env", ".env.local", ".env.production", ".npmrc", ".pypirc", ".netrc", "id_rsa", "id_ed25519", "id_ecdsa", "credentials.json", "service-account.json", "secrets.json"}
SENSITIVE_SUFFIXES = {".pem", ".key", ".p12", ".pfx", ".kdbx"}


def _is_reparse_or_link(st: os.stat_result) -> bool:
    attrs = getattr(st, "st_file_attributes", 0)
    return stat.S_ISLNK(st.st_mode) or bool(attrs & 0x400)


def _safe_root(value: str | os.PathLike[str]) -> Path:
    raw = Path(os.path.abspath(os.path.expanduser(os.fspath(value))))
    try:
        info = raw.lstat()
    except OSError as exc:
        raise ValueError(f"Cannot access folder: {exc}") from exc
    if _is_reparse_or_link(info):
        raise ValueError("The selected folder is a symbolic link or Windows reparse point. Select its real folder instead.")
    if not stat.S_ISDIR(info.st_mode):
        raise ValueError("The selected path is not a folder.")
    return raw


def _relative(path: Path, root: Path) -> str:
    rel = path.relative_to(root).as_posix()
    pure = PurePosixPath(rel)
    if pure.is_absolute() or ".." in pure.parts:
        raise ValueError("Unsafe relative path")
    return rel


def _sensitivity(rel: str) -> str | None:
    p = PurePosixPath(rel)
    name = p.name.lower()
    parts = {part.lower() for part in p.parts}
    if name.endswith(".example") or name.endswith(".sample"):
        return None
    if name in SENSITIVE_NAMES or Path(name).suffix in SENSITIVE_SUFFIXES:
        return "Possible credential or private key"
    if name.startswith(".env.") and name not in {".env.example", ".env.sample", ".env.template"}:
        return "Environment file may contain secrets"
    if name.endswith(".secret") or "secrets" in parts or ".ssh" in parts or ".aws" in parts:
        return "Path or filename suggests private data"
    return None


def _flags(rel: str, size: int) -> list[dict[str, str]]:
    name = PurePosixPath(rel).name.lower()
    flags: list[dict[str, str]] = []
    sensitive = _sensitivity(rel)
    if sensitive:
        flags.append({"kind": "sensitive", "label": "Check for private data", "detail": sensitive})
    if name in OS_JUNK_NAMES:
        flags.append({"kind": "os_junk", "label": "Operating-system metadata", "detail": "Usually unnecessary in a client delivery."})
    if Path(name).suffix in TEMP_SUFFIXES or name.startswith("~$"):
        flags.append({"kind": "temporary", "label": "Temporary or backup file", "detail": "Review whether this file belongs in the delivery."})
    if size == 0:
        flags.append({"kind": "empty", "label": "Empty file", "detail": "This file contains zero bytes; confirm that it is intentional."})
    if re.search(r"(^|[ _.-])(draft|wip|backup|old|copy|untitled)([ _.-]|$)", name) or re.search(r"final[ _.-]*final", name):
        flags.append({"kind": "name_review", "label": "Filename needs review", "detail": "The filename may indicate a draft, backup or duplicate version."})
    return flags


def _hash_file(path: Path, expected: dict | None = None) -> str:
    before = path.lstat()
    if _is_reparse_or_link(before) or not stat.S_ISREG(before.st_mode):
        raise OSError("File changed or is no longer a regular file")
    if expected and (before.st_size != expected["size"] or before.st_mtime_ns != expected["modified_ns"]):
        raise OSError("File changed during inspection")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        opened = os.fstat(handle.fileno())
        if not stat.S_ISREG(opened.st_mode) or opened.st_size != before.st_size or (opened.st_ino and before.st_ino and opened.st_ino != before.st_ino) or opened.st_dev != before.st_dev:
            raise OSError("File changed while opening")
        while True:
            chunk = handle.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
    after = path.lstat()
    if _is_reparse_or_link(after) or after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns or after.st_dev != before.st_dev or (after.st_ino and before.st_ino and after.st_ino != before.st_ino):
        raise OSError("File changed while hashing")
    return digest.hexdigest()


def _check_required(root: Path, required: Iterable[str], file_paths: set[str], dir_paths: set[str]) -> list[dict[str, str]]:
    results = []
    for raw in required:
        item = raw.strip().replace("\\", "/")
        if not item:
            continue
        p = PurePosixPath(item)
        if p.is_absolute() or ".." in p.parts or ":" in item:
            results.append({"path": item, "status": "invalid", "message": "Use a relative path inside the selected folder."})
            continue
        normalized = p.as_posix()
        while normalized.startswith("./"):
            normalized = normalized[2:]
        if normalized in file_paths or normalized in dir_paths:
            results.append({"path": normalized, "status": "found", "message": "Present"})
        else:
            results.append({"path": normalized, "status": "missing", "message": "Not found"})
    return results


def scan_folder(
    folder: str | os.PathLike[str],
    required_files: Iterable[str] = (),
    cancel: threading.Event | None = None,
    progress: Callable[[dict], None] | None = None,
) -> dict:
    """Inspect file metadata and hash same-size candidates for exact duplicate detection."""
    root = _safe_root(folder)
    cancel = cancel or threading.Event()
    started = time.monotonic()
    entries: list[dict] = []
    errors: list[dict[str, str]] = []
    directories: set[str] = {"."}
    size_groups: dict[int, list[int]] = defaultdict(list)
    counts = {"files": 0, "directories": 0, "bytes": 0, "skipped_links": 0, "skipped_special": 0}
    stack = [root]
    while stack and not cancel.is_set():
        current = stack.pop()
        try:
            with os.scandir(current) as iterator:
                children = sorted(iterator, key=lambda e: e.name.casefold(), reverse=True)
        except OSError as exc:
            errors.append({"path": _relative(current, root) if current != root else ".", "message": str(exc)})
            continue
        for child in children:
            if cancel.is_set():
                break
            path = Path(child.path)
            try:
                info = child.stat(follow_symlinks=False)
                if _is_reparse_or_link(info):
                    counts["skipped_links"] += 1
                    continue
                if stat.S_ISDIR(info.st_mode):
                    rel_dir = _relative(path, root)
                    directories.add(rel_dir)
                    counts["directories"] += 1
                    stack.append(path)
                    continue
                if not stat.S_ISREG(info.st_mode):
                    counts["skipped_special"] += 1
                    continue
                rel = _relative(path, root)
                flags = _flags(rel, info.st_size)
                record = {
                    "path": rel,
                    "size": info.st_size,
                    "modified": info.st_mtime,
                    "modified_ns": info.st_mtime_ns,
                    "extension": path.suffix.lower(),
                    "flags": flags,
                    "sha256": None,
                    "duplicate_group": None,
                }
                index = len(entries)
                entries.append(record)
                size_groups[info.st_size].append(index)
                counts["files"] += 1
                counts["bytes"] += info.st_size
                if counts["files"] >= MAX_FILES:
                    errors.append({"path": ".", "message": f"Scan stopped at the safety limit of {MAX_FILES:,} files."})
                    stack.clear()
                    break
            except OSError as exc:
                errors.append({"path": str(child.name), "message": str(exc)})
        if progress:
            progress({"phase": "inventory", "files": counts["files"], "bytes": counts["bytes"], "path": _relative(current, root) if current != root else "."})

    # Hash only same-size candidates; unique-sized files do not need to be read.
    candidates = [i for indexes in size_groups.values() if len(indexes) > 1 for i in indexes]
    digest_groups: dict[str, list[int]] = defaultdict(list)
    for number, index in enumerate(candidates, 1):
        if cancel.is_set():
            break
        record = entries[index]
        try:
            record["sha256"] = _hash_file(root / Path(record["path"]), record)
            digest_groups[record["sha256"]].append(index)
        except OSError as exc:
            errors.append({"path": record["path"], "message": f"Could not hash file: {exc}"})
        if progress and (number % 10 == 0 or number == len(candidates)):
            progress({"phase": "duplicates", "files": counts["files"], "hashed": number, "hash_candidates": len(candidates), "path": record["path"]})

    duplicate_groups = []
    duplicate_number = 0
    for digest, indexes in digest_groups.items():
        if len(indexes) < 2:
            continue
        duplicate_number += 1
        group_id = f"D{duplicate_number:04d}"
        group = {"id": group_id, "sha256": digest, "size": entries[indexes[0]]["size"], "paths": [entries[i]["path"] for i in indexes]}
        duplicate_groups.append(group)
        for i in indexes:
            entries[i]["duplicate_group"] = group_id
            entries[i]["flags"].append({"kind": "duplicate", "label": "Exact duplicate", "detail": f"Same content as {len(indexes)-1} other file(s)."})

    file_paths = {entry["path"] for entry in entries}
    required = _check_required(root, required_files, file_paths, directories)
    flagged = sum(bool(entry["flags"]) for entry in entries)
    sensitive_count = sum(any(f["kind"] == "sensitive" for f in e["flags"]) for e in entries)
    empty_count = sum(any(f["kind"] == "empty" for f in e["flags"]) for e in entries)
    duplicate_files = sum(len(g["paths"]) for g in duplicate_groups)
    entries.sort(key=lambda e: (-e["size"], e["path"].casefold()))
    return {
        "version": 1,
        "root": str(root),
        "scanned_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "seconds": round(time.monotonic() - started, 2),
        "cancelled": cancel.is_set(),
        "counts": {
            **counts,
            "flagged": flagged,
            "sensitive": sensitive_count,
            "empty": empty_count,
            "duplicate_groups": len(duplicate_groups),
            "duplicate_files": duplicate_files,
            "duplicate_bytes": sum(g["size"] * (len(g["paths"]) - 1) for g in duplicate_groups),
            "errors": len(errors),
        },
        "required": required,
        "duplicate_groups": duplicate_groups,
        "files": entries,
        "errors": errors[:200],
        "note": "Filename and path checks are heuristics. File contents are not scanned for secrets. Duplicate detection hashes only files sharing the same size.",
    }


def _matches_exclusion(rel: str, patterns: list[str]) -> bool:
    path = PurePosixPath(rel)
    for pattern in patterns:
        if not pattern:
            continue
        if pattern == ".env.*" and any((part.endswith(".example") or part.endswith(".sample") or part.endswith(".template")) for part in path.parts):
            continue
        if any(fnmatch.fnmatchcase(part, pattern) for part in path.parts):
            return True
        if fnmatch.fnmatchcase(rel, pattern):
            return True
    return False


def _default_exclusions(options: dict) -> tuple[list[str], list[str]]:
    patterns: list[str] = []
    reasons: list[str] = []
    if options.get("exclude_sensitive", True):
        patterns.extend([".env", ".env.*", ".npmrc", ".pypirc", ".netrc", "id_rsa", "id_ed25519", "id_ecdsa", "*.pem", "*.key", "*.p12", "*.pfx", "*.kdbx", "credentials.json", "service-account.json", "secrets.json", "*.secret", ".ssh", ".aws", "secrets"])
        reasons.append("Potentially sensitive files")
    if options.get("exclude_os_junk", True):
        patterns.extend([".DS_Store", "Thumbs.db", "desktop.ini", "ehthumbs.db"])
        reasons.append("Operating-system metadata")
    if options.get("exclude_temporary", True):
        patterns.extend(["*.tmp", "*.temp", "*.bak", "*.old", "*.orig", "*.swp", "*.swo", "*.part", "*.crdownload", "*.download", "~$*"])
        reasons.append("Temporary and backup files")
    if options.get("exclude_version_control", True):
        patterns.extend([".git", ".svn", ".hg"])
        reasons.append("Version-control metadata")
    if options.get("exclude_dev_folders", False):
        patterns.extend(sorted(DEV_DIRS))
        reasons.append("Development dependency/cache folders")
    if options.get("exclude_duplicates", False):
        # Duplicates are handled separately by the package planner to retain one copy.
        reasons.append("Extra copies of exact duplicates")
    return patterns, reasons


def package_plan(report: dict, options: dict | None = None, extra_patterns: Iterable[str] = ()) -> dict:
    options = options or {}
    patterns, reasons = _default_exclusions(options)
    patterns.extend(p.strip().replace("\\", "/") for p in extra_patterns if p.strip())
    duplicate_skip: set[str] = set()
    rule_excluded = {
        entry["path"] for entry in report.get("files", [])
        if entry["path"] in {"DELIVERY-README.md", RESERVED_PREFIX + "manifest.json"}
        or _matches_exclusion(entry["path"], patterns)
    }
    if options.get("exclude_duplicates", False):
        for group in report.get("duplicate_groups", []):
            eligible = sorted((path for path in group["paths"] if path not in rule_excluded), key=str.casefold)
            duplicate_skip.update(eligible[1:])
    included, excluded = [], []
    for entry in report.get("files", []):
        rel = entry["path"]
        reason = None
        if rel in {"DELIVERY-README.md", RESERVED_PREFIX + "manifest.json"}:
            reason = "Reserved for PackProof package metadata"
        elif _matches_exclusion(rel, patterns):
            reason = "Matched an enabled exclusion rule"
        elif rel in duplicate_skip:
            reason = "Additional copy of an exact duplicate"
        if reason:
            excluded.append({"path": rel, "size": entry["size"], "reason": reason})
        else:
            included.append(entry)
    return {
        "included": included,
        "excluded": excluded,
        "included_bytes": sum(x["size"] for x in included),
        "excluded_bytes": sum(x["size"] for x in excluded),
        "patterns": patterns,
        "rules": reasons,
    }


def _safe_package_source(root: Path, rel: str) -> tuple[Path, os.stat_result]:
    pure = PurePosixPath(rel)
    if pure.is_absolute() or ".." in pure.parts or not pure.parts:
        raise ValueError(f"Unsafe package path: {rel}")
    path = root
    for part in pure.parts:
        path = path / part
        component = path.lstat()
        if _is_reparse_or_link(component):
            raise OSError(f"Linked or reparse-point path: {rel}")
    info = path.lstat()
    if _is_reparse_or_link(info) or not stat.S_ISREG(info.st_mode):
        raise OSError(f"Not a regular file: {rel}")
    return path, info


def build_package(
    report: dict,
    destination: str | os.PathLike[str],
    project_name: str = "Delivery",
    notes: str = "",
    options: dict | None = None,
    extra_patterns: Iterable[str] = (),
    progress: Callable[[dict], None] | None = None,
) -> dict:
    root = _safe_root(report["root"])
    plan = package_plan(report, options, extra_patterns)
    target = Path(destination)
    target.parent.mkdir(parents=True, exist_ok=True)
    manifest_files = []
    included = plan["included"]
    with zipfile.ZipFile(target, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=6, allowZip64=True) as archive:
        for number, entry in enumerate(included, 1):
            source, before = _safe_package_source(root, entry["path"])
            if before.st_size != entry["size"] or before.st_mtime_ns != entry["modified_ns"]:
                raise OSError(f"File changed since inspection; run a new inspection: {entry['path']}")
            digest = hashlib.sha256()
            size = 0
            info = zipfile.ZipInfo(entry["path"])
            info.date_time = time.localtime(max(315532800, min(before.st_mtime, 4354819198)))[:6]
            info.compress_type = zipfile.ZIP_DEFLATED
            info.external_attr = (stat.S_IFREG | 0o644) << 16
            with source.open("rb") as src, archive.open(info, "w") as dst:
                opened = os.fstat(src.fileno())
                if not stat.S_ISREG(opened.st_mode) or opened.st_size != before.st_size or opened.st_dev != before.st_dev or (opened.st_ino and before.st_ino and opened.st_ino != before.st_ino):
                    raise OSError(f"File changed before packaging: {entry['path']}")
                while True:
                    chunk = src.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    dst.write(chunk)
                    digest.update(chunk)
                    size += len(chunk)
            after = source.lstat()
            if _is_reparse_or_link(after) or size != before.st_size or after.st_size != before.st_size or after.st_mtime_ns != before.st_mtime_ns or after.st_dev != before.st_dev or (after.st_ino and before.st_ino and after.st_ino != before.st_ino):
                raise OSError(f"File changed during packaging: {entry['path']}")
            manifest_files.append({"path": entry["path"], "size": size, "sha256": digest.hexdigest()})
            if progress and (number % 5 == 0 or number == len(included)):
                progress({"phase": "packaging", "files": number, "total": len(included), "path": entry["path"]})
        manifest = {
            "format": "packproof-manifest-v1",
            "project": project_name.strip() or "Delivery",
            "created_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
            "files": manifest_files,
            "excluded": plan["excluded"],
        }
        archive.writestr(RESERVED_PREFIX + "manifest.json", json.dumps(manifest, indent=2, ensure_ascii=False), compress_type=zipfile.ZIP_DEFLATED)
        readme = _delivery_readme(project_name, notes, manifest_files, plan["excluded"])
        archive.writestr("DELIVERY-README.md", readme, compress_type=zipfile.ZIP_DEFLATED)
    verification = verify_package(target)
    if not verification["valid"]:
        raise OSError("Package verification failed: " + "; ".join(verification["errors"]))
    return {
        "path": str(target),
        "filename": target.name,
        "files": len(manifest_files),
        "included_bytes": sum(x["size"] for x in manifest_files),
        "excluded": len(plan["excluded"]),
        "excluded_bytes": plan["excluded_bytes"],
        "verification": verification,
    }


def _delivery_readme(project_name: str, notes: str, files: list[dict], excluded: list[dict]) -> str:
    lines = [f"# {project_name.strip() or 'Delivery'}", "", "Prepared with PackProof.", "", f"Files included: {len(files)}", "", "## Included files", ""]
    lines.extend(f"- `{item['path']}` ({item['size']:,} bytes)" for item in files)
    if notes.strip():
        lines.extend(["", "## Notes", "", notes.strip()])
    lines.extend(["", "## Package contents", "", "The `.packproof/manifest.json` file contains SHA-256 checksums for the included files."])
    if excluded:
        lines.extend(["", "## Exclusions", "", f"{len(excluded)} file(s) were excluded by the selected PackProof rules. The full list is available in the manifest."])
    lines.append("")
    return "\n".join(lines)


def verify_package(path: str | os.PathLike[str]) -> dict:
    errors: list[str] = []
    checked = 0
    try:
        with zipfile.ZipFile(path, "r") as archive:
            bad = archive.testzip()
            if bad:
                errors.append(f"ZIP CRC check failed for {bad}")
            names = set(archive.namelist())
            if len(names) != len(archive.namelist()):
                errors.append("Archive contains duplicate member names")
            if RESERVED_PREFIX + "manifest.json" not in names:
                errors.append("PackProof manifest is missing")
            else:
                manifest = json.loads(archive.read(RESERVED_PREFIX + "manifest.json"))
                if manifest.get("format") != "packproof-manifest-v1":
                    errors.append("Unsupported manifest format")
                for item in manifest.get("files", []):
                    rel = item.get("path", "")
                    pure = PurePosixPath(rel)
                    if pure.is_absolute() or ".." in pure.parts or rel not in names:
                        errors.append(f"Unsafe or missing manifest entry: {rel}")
                        continue
                    digest = hashlib.sha256()
                    size = 0
                    with archive.open(rel, "r") as handle:
                        while True:
                            chunk = handle.read(CHUNK_SIZE)
                            if not chunk:
                                break
                            digest.update(chunk)
                            size += len(chunk)
                    checked += 1
                    if size != item.get("size") or digest.hexdigest() != item.get("sha256"):
                        errors.append(f"Checksum mismatch: {rel}")
    except (OSError, zipfile.BadZipFile, json.JSONDecodeError, KeyError, TypeError) as exc:
        errors.append(str(exc))
    return {"valid": not errors, "files_checked": checked, "errors": errors}


def export_inventory(report: dict, format_name: str) -> bytes:
    if format_name == "json":
        return json.dumps(report, indent=2, ensure_ascii=False).encode("utf-8")
    if format_name == "csv":
        import io
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["path", "size_bytes", "modified_unix", "extension", "sha256", "duplicate_group", "flags"])
        def safe_cell(value):
            if isinstance(value, str) and (re.match(r"^\s*[=+@-]", value) or value.startswith(("\t", "\r", "\n"))):
                return "'" + value
            return value
        for entry in report.get("files", []):
            writer.writerow([safe_cell(entry["path"]), entry["size"], entry["modified"], safe_cell(entry["extension"]), entry.get("sha256") or "", entry.get("duplicate_group") or "", safe_cell("; ".join(flag["label"] for flag in entry["flags"]))])
        return output.getvalue().encode("utf-8-sig")
    if format_name == "markdown":
        counts = report["counts"]
        lines = ["# PackProof inspection report", "", f"- Folder: `{report['root']}`", f"- Scanned: {report['scanned_at']}", f"- Files: {counts['files']:,}", f"- Total size: {counts['bytes']:,} bytes", f"- Flagged files: {counts['flagged']:,}", f"- Exact duplicate groups: {counts['duplicate_groups']:,}", "", "## Required files", ""]
        lines.extend(f"- [{item['status']}] `{item['path']}` — {item['message']}" for item in report.get("required", []))
        lines.extend(["", "## Files requiring review", ""])
        flagged = [f for f in report.get("files", []) if f["flags"]]
        if flagged:
            lines.extend(f"- `{item['path']}` — {', '.join(flag['label'] for flag in item['flags'])}" for item in flagged)
        else:
            lines.append("No heuristic flags were found.")
        lines.extend(["", "## Limitations", "", report.get("note", ""), ""])
        return "\n".join(lines).encode("utf-8")
    raise ValueError("Unsupported export format")
