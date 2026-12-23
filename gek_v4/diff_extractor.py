"""Plane L0 Diff Extractor: three-dot merge-base diff & base-only origin/main loaders."""

from __future__ import annotations

import posixpath
import subprocess
from dataclasses import dataclass
from pathlib import Path, PurePosixPath
from typing import Any

from gek_v4 import GekError, SCHEMAS
from gek_v4.strict_reader import DEFAULT_MAX_BYTES, parse_strict_json

MAX_DIFF_BYTES = 8 * 1024 * 1024
DEFAULT_POLICY_PATH = ".gek/macro-policy.json"
DEFAULT_INVARIANTS_PATH = ".gek/sealed-invariants.json"


@dataclass(frozen=True)
class FileChange:
    """Single changed file entry from git diff --name-status -z."""

    status: str  # A, M, D, R, C, T, U
    path: str
    old_path: str | None = None


@dataclass(frozen=True)
class SymlinkFinding:
    """Escaping or absolute symlink entry detected via git ls-tree."""

    path: str
    target: str
    reason: str


@dataclass(frozen=True)
class DiffBundle:
    """Complete tamper-proof three-dot diff bundle anchored at merge-base."""

    base_ref: str
    base_commit: str
    head_ref: str
    head_commit: str
    merge_base: str
    range_spec: str
    changed_files: tuple[FileChange, ...]
    unified_diff: str
    diff_truncated: bool
    escaping_symlinks: tuple[SymlinkFinding, ...]


def _run_git(repo_root: Path, args: list[str], *, check_token: str = "GEK_OPSEC_DIFF_FINDING") -> bytes:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        raise GekError(
            check_token,
            f"git {' '.join(args[:3])} failed (rc={proc.returncode}): {err[:160]}",
            "Fetch full history (fetch-depth: 0) and ensure base ref exists.",
            file="<git>",
            line=1,
        )
    return proc.stdout


def _validate_ref(ref: str) -> str:
    clean = (ref or "").strip()
    if not clean or clean.startswith("-") or "\x00" in clean or ".." in clean:
        raise GekError(
            "GEK_OPSEC_DIFF_FINDING",
            f"Invalid git ref rejected: {ref!r}",
            "Pass a valid commit SHA or branch ref (e.g. origin/main).",
            file="<git>",
            line=1,
        )
    return clean


def _validate_rel_path(rel_path: str) -> str:
    raw = (rel_path or "").replace("\\", "/")
    if not raw or raw.startswith("/") or "\x00" in raw:
        raise GekError(
            "GEK_OPSEC_DIFF_FINDING",
            f"Invalid repo-relative path: {rel_path!r}",
            "Use a clean repo-relative POSIX path without leading '/'.",
            file=rel_path or "<path>",
            line=1,
        )
    parts = PurePosixPath(raw).parts
    if ".." in parts:
        raise GekError(
            "GEK_OPSEC_DIFF_FINDING",
            f"Parent traversal rejected in path: {rel_path!r}",
            "Remove '..' segments from repo-relative path.",
            file=rel_path,
            line=1,
        )
    return posixpath.normpath(raw)


def _is_hex_sha(value: str) -> bool:
    return len(value) in {40, 64} and all(ch in "0123456789abcdef" for ch in value)


def resolve_commit(repo_root: Path, ref: str) -> str:
    """Resolve ref strictly to a full lowercase commit SHA."""
    safe_ref = _validate_ref(ref)
    out = _run_git(repo_root, ["rev-parse", "--verify", f"{safe_ref}^{{commit}}"]).decode("ascii", errors="strict").strip().lower()
    if not _is_hex_sha(out):
        raise GekError(
            "GEK_OPSEC_DIFF_FINDING",
            f"Resolved commit SHA is malformed: {out!r}",
            "Verify repository integrity and base ref.",
            file="<git>",
            line=1,
        )
    return out


def resolve_merge_base(repo_root: Path, base_ref: str = "origin/main", head_ref: str = "HEAD") -> str:
    """Compute exact merge-base commit between base_ref and head_ref."""
    base_commit = resolve_commit(repo_root, base_ref)
    head_commit = resolve_commit(repo_root, head_ref)
    out = _run_git(repo_root, ["merge-base", base_commit, head_commit]).decode("ascii", errors="strict").strip().lower()
    if not _is_hex_sha(out):
        raise GekError(
            "GEK_OPSEC_DIFF_FINDING",
            f"Unable to resolve merge-base for {base_ref}...{head_ref}",
            "Ensure full git history (fetch-depth: 0) is fetched.",
            file="<git>",
            line=1,
        )
    return out


def commit_file_exists(repo_root: Path, commit_sha: str, rel_path: str) -> bool:
    safe_sha = _validate_ref(commit_sha)
    safe_path = _validate_rel_path(rel_path)
    proc = subprocess.run(
        ["git", "cat-file", "-e", f"{safe_sha}:{safe_path}"],
        cwd=str(repo_root),
        capture_output=True,
        check=False,
    )
    return proc.returncode == 0


def read_commit_file_bytes(
    repo_root: Path,
    commit_sha: str,
    rel_path: str,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> bytes:
    """Read file strictly from a git commit object (never from untrusted working tree)."""
    safe_sha = _validate_ref(commit_sha)
    safe_path = _validate_rel_path(rel_path)
    size_raw = _run_git(repo_root, ["cat-file", "-s", f"{safe_sha}:{safe_path}"]).decode("ascii", errors="strict").strip()
    size = int(size_raw)
    if size > max_bytes:
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"{safe_sha[:12]}:{safe_path} size {size} exceeds cap {max_bytes}",
            f"Keep file under {max_bytes} bytes.",
            file=safe_path,
            line=1,
        )
    return _run_git(repo_root, ["show", f"{safe_sha}:{safe_path}"])


def load_base_bytes(
    repo_root: Path,
    base_ref: str,
    rel_path: str,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> bytes:
    """Load policy/authority bytes strictly from base_ref (e.g. origin/main), never PR HEAD."""
    base_commit = resolve_commit(repo_root, base_ref)
    return read_commit_file_bytes(repo_root, base_commit, rel_path, max_bytes=max_bytes)


def load_base_json(
    repo_root: Path,
    base_ref: str,
    rel_path: str,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
) -> Any:
    """Load and strict-parse JSON strictly from base_ref (origin/main)."""
    raw = load_base_bytes(repo_root, base_ref, rel_path, max_bytes=max_bytes)
    return parse_strict_json(raw, source=f"{base_ref}:{rel_path}", max_bytes=max_bytes, check_yaml=True)


def list_commit_files(repo_root: Path, commit_sha: str) -> list[tuple[str, str, str]]:
    """Return list of (mode, object_sha, path) from git ls-tree -r -z <commit_sha>."""
    safe_sha = _validate_ref(commit_sha)
    raw = _run_git(repo_root, ["ls-tree", "-r", "-z", safe_sha])
    entries: list[tuple[str, str, str]] = []
    for item in raw.split(b"\x00"):
        if not item:
            continue
        meta_b, path_b = item.split(b"\t", 1)
        mode, _obj_type, obj_sha = meta_b.decode("ascii").split(" ", 2)
        entries.append((mode, obj_sha, path_b.decode("utf-8", errors="surrogateescape")))
    return entries


def detect_escaping_symlinks(repo_root: Path, commit_sha: str) -> tuple[SymlinkFinding, ...]:
    """Flag any git mode 120000 symlink that is absolute or escapes repo root."""
    findings: list[SymlinkFinding] = []
    for mode, obj_sha, path in list_commit_files(repo_root, commit_sha):
        if mode != "120000":
            continue
        target_bytes = _run_git(repo_root, ["cat-file", "-p", obj_sha])
        target = target_bytes.decode("utf-8", errors="replace").strip()
        if target.startswith("/") or target.startswith("\\"):
            findings.append(SymlinkFinding(path=path, target=target, reason="absolute symlink target forbidden"))
            continue
        parent = posixpath.dirname(path)
        joined = posixpath.normpath(posixpath.join(parent, target))
        if joined == ".." or joined.startswith("../"):
            findings.append(SymlinkFinding(path=path, target=target, reason="symlink escapes repository root"))
    return tuple(findings)


def _parse_name_status_z(raw: bytes) -> tuple[FileChange, ...]:
    if not raw:
        return ()
    tokens = raw.decode("utf-8", errors="surrogateescape").split("\x00")
    changes: list[FileChange] = []
    idx = 0
    while idx < len(tokens):
        status_tok = tokens[idx]
        idx += 1
        if not status_tok:
            continue
        kind = status_tok[0]
        if kind in {"R", "C"} and idx + 1 < len(tokens):
            old_p = tokens[idx]
            new_p = tokens[idx + 1]
            idx += 2
            changes.append(FileChange(status=kind, path=new_p, old_path=old_p))
        elif idx < len(tokens):
            changes.append(FileChange(status=kind, path=tokens[idx]))
            idx += 1
    return tuple(changes)


def extract_three_dot_diff(
    repo_root: Path,
    base_ref: str = "origin/main",
    head_ref: str = "HEAD",
    *,
    max_diff_bytes: int = MAX_DIFF_BYTES,
) -> DiffBundle:
    """Compute tamper-proof three-dot diff (merge-base...head) and inspect head symlinks."""
    base_commit = resolve_commit(repo_root, base_ref)
    head_commit = resolve_commit(repo_root, head_ref)
    merge_base = resolve_merge_base(repo_root, base_commit, head_commit)
    range_spec = f"{merge_base}...{head_commit}"
    ns_raw = _run_git(repo_root, ["diff", "--no-ext-diff", "--no-renames", "--name-status", "-z", range_spec])
    changed = _parse_name_status_z(ns_raw)
    diff_raw = _run_git(repo_root, ["diff", "--no-ext-diff", "--no-color", "--unified=3", range_spec])
    truncated = len(diff_raw) > max_diff_bytes
    diff_text = diff_raw[:max_diff_bytes].decode("utf-8", errors="replace")
    symlinks = detect_escaping_symlinks(repo_root, head_commit)
    return DiffBundle(
        base_ref=base_ref,
        base_commit=base_commit,
        head_ref=head_ref,
        head_commit=head_commit,
        merge_base=merge_base,
        range_spec=range_spec,
        changed_files=changed,
        unified_diff=diff_text,
        diff_truncated=truncated,
        escaping_symlinks=symlinks,
    )


def load_base_policy_and_invariants(
    repo_root: Path,
    base_ref: str = "origin/main",
    *,
    policy_path: str = DEFAULT_POLICY_PATH,
    invariants_path: str = DEFAULT_INVARIANTS_PATH,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Load macro policy and sealed invariants strictly from origin/main base commit."""
    policy = load_base_json(repo_root, base_ref, policy_path)
    if not isinstance(policy, dict) or policy.get("$schema") != SCHEMAS["gek_macro_policy"]:
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"Base policy schema must equal {SCHEMAS['gek_macro_policy']!r}",
            "Stamp a valid .gek/macro-policy.json on origin/main.",
            file=f"{base_ref}:{policy_path}",
            line=1,
        )
    base_commit = resolve_commit(repo_root, base_ref)
    if commit_file_exists(repo_root, base_commit, invariants_path):
        invariants = load_base_json(repo_root, base_ref, invariants_path)
        if not isinstance(invariants, dict):
            raise GekError(
                "GEK_JSON_STRICT_REJECT",
                "Base sealed invariants must be a JSON object",
                "Fix .gek/sealed-invariants.json on origin/main.",
                file=f"{base_ref}:{invariants_path}",
                line=1,
            )
    else:
        invariants = {"invariants": []}
    return policy, invariants
