"""Plane L0 StrictReader: RFC 8259 duplicate-key JSON reject, bounded fstat reads, YAML_FORBIDDEN scan."""

from __future__ import annotations

import errno
import json
import os
import stat
from pathlib import Path, PurePosixPath
from typing import Any

from gek_v4 import GekError

DEFAULT_MAX_BYTES = 16 * 1024 * 1024


def _normalize_posix(path: str) -> str:
    norm = (path or "").replace("\\", "/")
    while norm.startswith("./"):
        norm = norm[2:]
    return norm.lstrip("/")


def is_yaml_forbidden_path(path: str) -> bool:
    """Return True for .jesl.json, .gek/**, .gek, and MPSE card paths where YAML is banned."""
    norm = _normalize_posix(path).lower()
    if not norm:
        return False
    p = PurePosixPath(norm)
    parts = p.parts
    name = p.name
    if name.endswith((".jesl.json", ".gek.json", ".mpse.json", ".mpse.md", ".gek")):
        return True
    if ".gek" in parts:
        return True
    if any(seg in {"mpse", "mpse-cards", "mpse_cards"} for seg in parts[:-1]) and name.endswith((".md", ".json")):
        return True
    return False


def _has_yaml_frontmatter(text: str) -> tuple[bool, int, str]:
    stripped = text.lstrip("\ufeff")
    lines = stripped.splitlines()
    for idx, line in enumerate(lines, start=1):
        if not line.strip():
            continue
        if line.strip() == "---":
            return True, idx, "YAML frontmatter delimiter '---' found"
        if line.strip() == "...":
            return True, idx, "YAML document end marker '...' found"
        break
    return False, 0, ""


def scan_yaml_forbidden(path: str, content: str | bytes) -> tuple[bool, int, str]:
    """Deterministically detect YAML frontmatter or YAML markers on YAML-forbidden paths."""
    if not is_yaml_forbidden_path(path):
        return False, 0, ""
    if isinstance(content, bytes):
        try:
            text = content.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise GekError(
                "GEK_JSON_STRICT_REJECT",
                f"Non-UTF-8 byte sequence at offset {exc.start}",
                "Re-encode file as strict UTF-8.",
                file=path,
                line=1,
            ) from exc
    else:
        text = content

    found, line_no, reason = _has_yaml_frontmatter(text)
    if found:
        return True, line_no, reason
    return False, 0, ""


def assert_no_yaml_forbidden(path: str, content: str | bytes) -> None:
    """Raise GekError(GEK_YAML_FORBIDDEN) if YAML frontmatter appears on a forbidden path."""
    found, line_no, reason = scan_yaml_forbidden(path, content)
    if found:
        raise GekError(
            "GEK_YAML_FORBIDDEN",
            f"{reason} in YAML-forbidden path",
            "Rewrite as pure RFC 8259 JSON or YAML-free markdown.",
            file=path,
            line=line_no,
        )


def _reject_constant(token: str) -> Any:
    raise ValueError(f"Non-RFC-8259 constant forbidden: {token}")


def _no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for key, value in pairs:
        if key in obj:
            raise ValueError(f"Duplicate JSON key forbidden: {key!r}")
        obj[key] = value
    return obj


def _line_from_error(exc: Exception) -> int:
    lineno = getattr(exc, "lineno", None)
    if isinstance(lineno, int) and lineno >= 1:
        return lineno
    return 1


def parse_strict_json(
    raw: str | bytes,
    *,
    source: str = "<input>",
    max_bytes: int = DEFAULT_MAX_BYTES,
    check_yaml: bool = True,
) -> Any:
    """Parse strict RFC 8259 JSON: bounded size, UTF-8, no NUL, no YAML, no dup keys, no NaN/Inf."""
    if isinstance(raw, bytes):
        if len(raw) > max_bytes:
            raise GekError(
                "GEK_JSON_STRICT_REJECT",
                f"JSON input {len(raw)} bytes exceeds cap {max_bytes}",
                f"Reduce JSON payload under {max_bytes} bytes.",
                file=source,
                line=1,
            )
        if b"\x00" in raw:
            raise GekError(
                "GEK_JSON_STRICT_REJECT",
                "Embedded NUL byte forbidden in JSON",
                "Remove NUL bytes and emit valid UTF-8 JSON.",
                file=source,
                line=1,
            )
        try:
            text = raw.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise GekError(
                "GEK_JSON_STRICT_REJECT",
                f"Invalid UTF-8 sequence at offset {exc.start}",
                "Encode payload as strict UTF-8.",
                file=source,
                line=1,
            ) from exc
    else:
        encoded = raw.encode("utf-8", errors="surrogatepass")
        if len(encoded) > max_bytes:
            raise GekError(
                "GEK_JSON_STRICT_REJECT",
                f"JSON input {len(encoded)} bytes exceeds cap {max_bytes}",
                f"Reduce JSON payload under {max_bytes} bytes.",
                file=source,
                line=1,
            )
        if "\x00" in raw:
            raise GekError(
                "GEK_JSON_STRICT_REJECT",
                "Embedded NUL byte forbidden in JSON",
                "Remove NUL bytes and emit valid UTF-8 JSON.",
                file=source,
                line=1,
            )
        try:
            encoded.decode("utf-8", errors="strict")
        except UnicodeDecodeError as exc:
            raise GekError(
                "GEK_JSON_STRICT_REJECT",
                f"Invalid UTF-8 surrogate at offset {exc.start}",
                "Encode payload as strict UTF-8.",
                file=source,
                line=1,
            ) from exc
        text = raw

    if check_yaml and is_yaml_forbidden_path(source):
        assert_no_yaml_forbidden(source, text)

    stripped = text.lstrip("\ufeff")
    if not stripped.strip():
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            "Empty JSON input",
            "Provide a valid RFC 8259 JSON value.",
            file=source,
            line=1,
        )

    try:
        return json.loads(
            stripped,
            object_pairs_hook=_no_duplicate_keys_hook,
            parse_constant=_reject_constant,
        )
    except (json.JSONDecodeError, ValueError) as exc:
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            str(exc),
            "Fix JSON syntax; remove duplicate keys and NaN/Infinity.",
            file=source,
            line=_line_from_error(exc),
        ) from exc


def read_bytes_bounded(
    path: str | Path,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    follow_symlinks: bool = False,
) -> bytes:
    """Open file, fstat byte cap BEFORE reading, and guard against concurrent growth."""
    p = Path(path)
    flags = os.O_RDONLY
    if not follow_symlinks and hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    try:
        fd = os.open(str(p), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise GekError(
                "GEK_OPSEC_SYMLINK_ESCAPE",
                "Symlink refused during strict bounded read",
                "Replace symlink with a regular file inside the repo.",
                file=str(p),
                line=1,
            ) from exc
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"Unable to open file: {exc.strerror or exc}",
            "Ensure file exists and is readable.",
            file=str(p),
            line=1,
        ) from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise GekError(
                "GEK_JSON_STRICT_REJECT",
                "Non-regular file refused",
                "Provide a regular file path.",
                file=str(p),
                line=1,
            )
        if st.st_size > max_bytes:
            raise GekError(
                "GEK_JSON_STRICT_REJECT",
                f"File size {st.st_size} bytes exceeds cap {max_bytes}",
                f"Keep file under {max_bytes} bytes.",
                file=str(p),
                line=1,
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            chunk = os.read(fd, min(65536, max_bytes - total + 1))
            if not chunk:
                break
            total += len(chunk)
            if total > max_bytes:
                raise GekError(
                    "GEK_JSON_STRICT_REJECT",
                    f"File grew beyond byte cap {max_bytes} during read",
                    f"Keep file under {max_bytes} bytes.",
                    file=str(p),
                    line=1,
                )
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(fd)


def read_strict_json_file(path: str | Path, *, max_bytes: int = DEFAULT_MAX_BYTES) -> Any:
    """Read a JSON file with bounded fstat check and strict RFC 8259 + YAML_FORBIDDEN checks."""
    raw = read_bytes_bounded(path, max_bytes=max_bytes)
    return parse_strict_json(raw, source=str(path), max_bytes=max_bytes, check_yaml=True)


def dump_strict_json(obj: Any, *, indent: int | None = None, sort_keys: bool = True) -> str:
    """Serialize pure RFC 8259 JSON with allow_nan=False."""
    return json.dumps(obj, ensure_ascii=False, allow_nan=False, indent=indent, sort_keys=sort_keys)
