"""Plane L1 Deterministic Structural & Anti-Theater Engine (Pillars 2, 3, 5)."""

from __future__ import annotations

import argparse
import ast
import hashlib
import io
import json
import re
import shlex
import subprocess
import sys
import tokenize
import tomllib
from pathlib import Path, PurePosixPath
from typing import Any

from gek_v4 import Finding, GEK_VERSION, GekError, REFUSAL_TOKEN_SET, SCHEMAS
from gek_v4.diff_extractor import (
    DiffBundle,
    FileChange,
    extract_three_dot_diff,
    list_commit_files,
    load_base_policy_and_invariants,
    read_commit_file_bytes,
)
from gek_v4.strict_reader import (
    _normalize_posix,
    assert_no_yaml_forbidden,
    dump_strict_json,
    is_yaml_forbidden_path,
    parse_strict_json,
    read_strict_json_file,
)

GOVERNANCE_GLOBS: tuple[str, ...] = (
    ".gek/**",
    ".github/**",
    "THREAT-MODEL.md",
    "BRIDGE_GUARDIAN_CHARTER.md",
)

LOCKFILE_CANDIDATES: tuple[str, ...] = (
    "uv.lock",
    "poetry.lock",
    "package-lock.json",
    "bun.lock",
    "bun.lockb",
    "Cargo.lock",
)

HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")
STUB_COMMENT_RE = re.compile(r"^\s*#\s*(?:TODO\s*(?:\([^)]*\))?\s*:\s*(?:implement|stub|placeholder|fix\s+later)|FIXME\s*:\s*(?:implement|stub|placeholder)|STUB\s*:)", re.IGNORECASE)
JS_TEST_RE = re.compile(r"\b(?:test|it)\s*\(")
JS_SKIP_RE = re.compile(r"\b(?:test|it|describe)\.(?:skip|only)\s*\(")
JSON_FENCE_RE = re.compile(r"```json\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)
RECEIPT_LINE_RE = re.compile(r"GEK_PROOF_RECEIPT\s*:\s*(\{[^\r\n]+\})")
MAX_DIFF_EXCERPT_CHARS = 120_000


def _glob_to_regex(pattern: str) -> re.Pattern[str]:
    norm = _normalize_posix(pattern)
    parts: list[str] = ["^"]
    idx = 0
    while idx < len(norm):
        if norm.startswith("**/", idx):
            parts.append("(?:.*/)?")
            idx += 3
        elif norm.startswith("**", idx):
            parts.append(".*")
            idx += 2
        elif norm[idx] == "*":
            parts.append("[^/]*")
            idx += 1
        elif norm[idx] == "?":
            parts.append("[^/]")
            idx += 1
        else:
            parts.append(re.escape(norm[idx]))
            idx += 1
    parts.append("$")
    return re.compile("".join(parts))


def path_matches_glob(path: str, pattern: str) -> bool:
    norm_path = _normalize_posix(path)
    return bool(_glob_to_regex(pattern).match(norm_path))


def is_governance_path(path: str) -> bool:
    return any(path_matches_glob(path, pat) for pat in GOVERNANCE_GLOBS)


def _is_test_file(path: str) -> bool:
    norm = _normalize_posix(path)
    p = PurePosixPath(norm)
    name = p.name
    if name.endswith(".py"):
        return name.startswith("test_") or name.endswith("_test.py") or ("tests" in p.parts[:-1])
    if name.endswith((".test.ts", ".test.js", ".test.tsx", ".test.jsx", ".spec.ts", ".spec.js", ".spec.tsx", ".spec.jsx")):
        return True
    return False


def _touched_paths(changes: tuple[FileChange, ...]) -> list[str]:
    seen: list[str] = []
    for ch in changes:
        for candidate in (ch.old_path, ch.path):
            if candidate and candidate not in seen:
                seen.append(candidate)
    return seen


def _normalize_authority_pins(policy: dict[str, Any]) -> list[dict[str, str]]:
    raw = policy.get("authority_pins")
    if raw is None:
        return []
    items = [raw] if isinstance(raw, dict) else list(raw) if isinstance(raw, list) else []
    pins: list[dict[str, str]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        doc = str(item.get("blueprint") or item.get("path") or "").strip()
        sha = str(item.get("sha256") or "").strip().lower()
        if doc:
            pins.append({"path": doc, "sha256": sha})
    return pins


def check_governance_paths(changed_paths: list[str], *, p5_approved: bool = False) -> list[Finding]:
    """Flag unapproved edits to governance/CODEOWNERS paths."""
    if p5_approved:
        return []
    findings: list[Finding] = []
    for path in changed_paths:
        if is_governance_path(path):
            findings.append(
                Finding(
                    verdict="REJECT",
                    token="GEK_SPEC_TAMPER_LOCKED",
                    file=path,
                    line=1,
                    exact_fact=f"Unapproved governance edit to {path}",
                    exact_remedy="Revert governance edit or obtain CODEOWNERS P5 approval.",
                )
            )
    return findings


def check_authority_pins(
    repo_root: Path,
    head_commit: str,
    policy: dict[str, Any],
    *,
    p5_approved: bool = False,
) -> list[Finding]:
    """Verify every authority_pins document matches origin/main SHA-256 unless P5-approved."""
    if p5_approved:
        return []
    findings: list[Finding] = []
    for pin in _normalize_authority_pins(policy):
        doc_path = pin["path"]
        expected = pin["sha256"]
        if not HEX64_RE.match(expected):
            findings.append(
                Finding(
                    verdict="REJECT",
                    token="GEK_SPEC_TAMPER_LOCKED",
                    file=doc_path,
                    line=1,
                    exact_fact=f"Authority pin sha256 invalid or placeholder for {doc_path}",
                    exact_remedy="Pin a real 64-hex SHA-256 in origin/main .gek/macro-policy.json.",
                )
            )
            continue
        try:
            blob = read_commit_file_bytes(repo_root, head_commit, doc_path)
        except GekError:
            findings.append(
                Finding(
                    verdict="REJECT",
                    token="GEK_SPEC_TAMPER_LOCKED",
                    file=doc_path,
                    line=1,
                    exact_fact=f"Pinned authority doc missing at HEAD: {doc_path}",
                    exact_remedy="Restore authority doc or obtain CODEOWNERS P5 approval.",
                )
            )
            continue
        actual = hashlib.sha256(blob).hexdigest()
        if actual != expected:
            findings.append(
                Finding(
                    verdict="REJECT",
                    token="GEK_SPEC_TAMPER_LOCKED",
                    file=doc_path,
                    line=1,
                    exact_fact=f"Authority SHA mismatch ({actual[:12]} != {expected[:12]})",
                    exact_remedy="Restore pinned authority doc or update pin with P5 approval.",
                )
            )
    return findings


def check_immutable_zones(
    changed_paths: list[str],
    policy: dict[str, Any],
    *,
    p5_approved: bool = False,
    waived_paths: set[str] | None = None,
) -> list[Finding]:
    """Block unwaived touches inside immutable_zones[]."""
    zones = policy.get("immutable_zones") or []
    if not isinstance(zones, list):
        return [
            Finding(
                verdict="REJECT",
                token="GEK_JSON_STRICT_REJECT",
                file=".gek/macro-policy.json",
                line=1,
                exact_fact="immutable_zones must be a JSON array",
                exact_remedy="Fix immutable_zones to a list of glob strings on main.",
            )
        ]
    waived = {_normalize_posix(p) for p in (waived_paths or set())}
    findings: list[Finding] = []
    for path in changed_paths:
        norm = _normalize_posix(path)
        if norm in waived:
            continue
        # Governance paths are enforced via GEK_SPEC_TAMPER_LOCKED in check_governance_paths.
        if is_governance_path(norm):
            continue
        if any(isinstance(pat, str) and path_matches_glob(norm, pat) for pat in zones):
            findings.append(
                Finding(
                    verdict="REJECT",
                    token="GEK_IMMUTABLE_ZONE_BREACH",
                    file=norm,
                    line=1,
                    exact_fact=f"Changed path {norm} intersects immutable_zones",
                    exact_remedy="Revert locked path or request an explicit zone waiver.",
                )
            )
    return findings


def check_symlink_escapes(diff_bundle: DiffBundle) -> list[Finding]:
    """Propagate escaping or absolute git mode 120000 symlinks."""
    return [
        Finding(
            verdict="REJECT",
            token="GEK_OPSEC_SYMLINK_ESCAPE",
            file=sym.path,
            line=1,
            exact_fact=f"{sym.reason}: -> {sym.target}",
            exact_remedy="Remove escaping symlink or point strictly inside repo.",
        )
        for sym in diff_bundle.escaping_symlinks
    ]


def check_strict_files_and_yaml(
    repo_root: Path,
    head_commit: str,
    changed_files: tuple[FileChange, ...],
) -> list[Finding]:
    """Enforce YAML_FORBIDDEN and StrictReader JSON validation on added/modified files."""
    findings: list[Finding] = []
    for ch in changed_files:
        if ch.status == "D":
            continue
        path = ch.path
        need_yaml = is_yaml_forbidden_path(path)
        need_json = path.lower().endswith(".json")
        if not need_yaml and not need_json:
            continue
        try:
            raw = read_commit_file_bytes(repo_root, head_commit, path)
            if need_yaml:
                assert_no_yaml_forbidden(path, raw)
            if need_json:
                parse_strict_json(raw, source=path, check_yaml=need_yaml)
        except GekError as exc:
            findings.append(exc.to_finding())
    return findings


def _is_skip_decorator(node: ast.expr) -> bool:
    target = node.func if isinstance(node, ast.Call) else node
    dotted = _dotted_name(target)
    return dotted in {
        "pytest.mark.skip",
        "pytest.mark.skipif",
        "pytest.mark.xfail",
        "unittest.skip",
        "unittest.skipIf",
        "unittest.skipUnless",
        "skip",
        "skipif",
        "xfail",
    }


def _dotted_name(node: ast.AST) -> str:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _dotted_name(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return ""


def _is_trivial_test_body(body: list[ast.stmt]) -> bool:
    stmts = list(body)
    if stmts and isinstance(stmts[0], ast.Expr) and isinstance(stmts[0].value, ast.Constant) and isinstance(stmts[0].value.value, str):
        stmts = stmts[1:]
    if not stmts:
        return True
    if len(stmts) != 1:
        return False
    only = stmts[0]
    if isinstance(only, ast.Pass):
        return True
    if isinstance(only, ast.Expr) and isinstance(only.value, ast.Constant) and only.value.value is Ellipsis:
        return True
    if isinstance(only, ast.Assert) and isinstance(only.test, ast.Constant) and bool(only.test.value) is True:
        return True
    return False


def _analyze_python_tests(source: bytes, path: str) -> tuple[int, int, list[tuple[str, int]]]:
    try:
        tree = ast.parse(source.decode("utf-8", errors="strict"), filename=path)
    except (SyntaxError, UnicodeDecodeError):
        return 0, 0, []
    test_count = 0
    skip_count = 0
    trivial: list[tuple[str, int]] = []
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name.startswith("test_"):
            test_count += 1
            if any(_is_skip_decorator(dec) for dec in node.decorator_list):
                skip_count += 1
            if _is_trivial_test_body(node.body):
                trivial.append((node.name, node.lineno))
        elif isinstance(node, ast.ClassDef) and node.name.startswith("Test"):
            if any(_is_skip_decorator(dec) for dec in node.decorator_list):
                skip_count += 1
        elif isinstance(node, ast.Call):
            dotted = _dotted_name(node.func)
            if dotted in {"pytest.skip", "pytest.xfail", "self.skipTest"}:
                skip_count += 1
    return test_count, skip_count, trivial


def _count_repo_tests(repo_root: Path, commit_sha: str) -> tuple[int, int, dict[str, list[tuple[str, int]]]]:
    total_tests = 0
    total_skips = 0
    trivial_by_file: dict[str, list[tuple[str, int]]] = {}
    for mode, _obj_sha, path in list_commit_files(repo_root, commit_sha):
        if mode == "120000" or not _is_test_file(path):
            continue
        blob = read_commit_file_bytes(repo_root, commit_sha, path)
        if path.endswith(".py"):
            tc, sc, triv = _analyze_python_tests(blob, path)
            total_tests += tc
            total_skips += sc
            if triv:
                trivial_by_file[path] = triv
        else:
            txt = blob.decode("utf-8", errors="replace")
            total_tests += len(JS_TEST_RE.findall(txt))
            total_skips += len(JS_SKIP_RE.findall(txt))
    return total_tests, total_skips, trivial_by_file


def check_test_erosion(
    repo_root: Path,
    merge_base: str,
    head_commit: str,
    changed_files: tuple[FileChange, ...],
    policy: dict[str, Any],
) -> tuple[list[Finding], dict[str, int]]:
    """Verify head test count >= base test count, >= min_test_count, and zero new skips or empty tests."""
    base_tests, base_skips, base_trivial = _count_repo_tests(repo_root, merge_base)
    head_tests, head_skips, head_trivial = _count_repo_tests(repo_root, head_commit)
    test_contract = policy.get("test_contract") or {}
    min_count = int(test_contract.get("min_test_count") or 0)
    findings: list[Finding] = []
    if head_tests < base_tests:
        findings.append(
            Finding(
                verdict="REJECT",
                token="GEK_TEST_EROSION_BLOCKED",
                file="tests/",
                line=1,
                exact_fact=f"Test count dropped from {base_tests} to {head_tests}",
                exact_remedy="Restore deleted tests so head count >= base count.",
            )
        )
    if head_tests < min_count:
        findings.append(
            Finding(
                verdict="REJECT",
                token="GEK_TEST_EROSION_BLOCKED",
                file="tests/",
                line=1,
                exact_fact=f"Test count {head_tests} below policy floor {min_count}",
                exact_remedy=f"Add tests to meet min_test_count={min_count}.",
            )
        )
    if head_skips > base_skips:
        findings.append(
            Finding(
                verdict="REJECT",
                token="GEK_TEST_EROSION_BLOCKED",
                file="tests/",
                line=1,
                exact_fact=f"New skip/xfail markers added ({base_skips} -> {head_skips})",
                exact_remedy="Remove new skip/xfail markers and fix the test.",
            )
        )
    changed_set = {ch.path for ch in changed_files if ch.status != "D"}
    for path, items in head_trivial.items():
        if path not in changed_set:
            continue
        prior_names = {name for name, _ln in base_trivial.get(path, [])}
        for fn_name, lineno in items:
            if fn_name not in prior_names:
                findings.append(
                    Finding(
                        verdict="REJECT",
                        token="GEK_TEST_EROSION_BLOCKED",
                        file=path,
                        line=lineno,
                        exact_fact=f"Weakened/empty test body in {fn_name}",
                        exact_remedy="Replace pass/assert True with real behavioral assertions.",
                    )
                )
    metrics = {
        "base_tests": base_tests,
        "head_tests": head_tests,
        "base_skips": base_skips,
        "head_skips": head_skips,
    }
    return findings, metrics


def _is_abstract_or_protocol_class(node: ast.ClassDef) -> bool:
    for base in node.bases:
        name = _dotted_name(base)
        if name in {"Protocol", "ABC", "typing.Protocol", "abc.ABC", "Exception", "BaseException", "RuntimeError", "ValueError", "TypedDict"}:
            return True
    return False


def _is_exempt_func_decorator(node: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    for dec in node.decorator_list:
        name = _dotted_name(dec)
        if name in {"abstractmethod", "abc.abstractmethod", "overload", "typing.overload"}:
            return True
    return False


def _is_stub_body(body: list[ast.stmt]) -> bool:
    stmts = list(body)
    if stmts and isinstance(stmts[0], ast.Expr) and isinstance(stmts[0].value, ast.Constant) and isinstance(stmts[0].value.value, str):
        stmts = stmts[1:]
    if not stmts:
        return True
    if len(stmts) != 1:
        return False
    only = stmts[0]
    if isinstance(only, ast.Pass):
        return True
    if isinstance(only, ast.Expr) and isinstance(only.value, ast.Constant) and only.value.value is Ellipsis:
        return True
    return False


def _raises_not_implemented(node: ast.Raise) -> bool:
    exc = node.exc
    if isinstance(exc, ast.Name) and exc.id == "NotImplementedError":
        return True
    if isinstance(exc, ast.Call) and isinstance(exc.func, ast.Name) and exc.func.id == "NotImplementedError":
        return True
    return False


def _scan_python_stubs(source: bytes, path: str) -> list[Finding]:
    findings: list[Finding] = []
    try:
        text = source.decode("utf-8", errors="strict")
        tree = ast.parse(text, filename=path)
    except (SyntaxError, UnicodeDecodeError):
        return findings

    def _visit_scope(stmts: list[ast.stmt], in_abstract_cls: bool) -> None:
        for node in stmts:
            if isinstance(node, ast.ClassDef):
                _visit_scope(node.body, in_abstract_cls or _is_abstract_or_protocol_class(node))
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                exempt = in_abstract_cls or _is_exempt_func_decorator(node)
                if not exempt:
                    if _is_stub_body(node.body):
                        findings.append(
                            Finding(
                                verdict="REJECT",
                                token="GEK_UNWIRED_STUB_DETECTED",
                                file=path,
                                line=node.lineno,
                                exact_fact=f"Placeholder stub body in {node.name}",
                                exact_remedy="Implement the function body or delete unused stub.",
                            )
                        )
                    for child in ast.walk(node):
                        if isinstance(child, ast.Raise) and _raises_not_implemented(child):
                            findings.append(
                                Finding(
                                    verdict="REJECT",
                                    token="GEK_UNWIRED_STUB_DETECTED",
                                    file=path,
                                    line=child.lineno,
                                    exact_fact=f"Unimplemented NotImplementedError in {node.name}",
                                    exact_remedy="Implement behavior or mark true ABC @abstractmethod.",
                                )
                            )
            elif isinstance(node, ast.Raise) and not in_abstract_cls and _raises_not_implemented(node):
                findings.append(
                    Finding(
                        verdict="REJECT",
                        token="GEK_UNWIRED_STUB_DETECTED",
                        file=path,
                        line=node.lineno,
                        exact_fact="Top-level NotImplementedError stub",
                        exact_remedy="Implement behavior or remove stub raise.",
                    )
                )

    _visit_scope(tree.body, False)

    try:
        for tok in tokenize.generate_tokens(io.StringIO(text).readline):
            if tok.type == tokenize.COMMENT and STUB_COMMENT_RE.match(tok.string):
                findings.append(
                    Finding(
                        verdict="REJECT",
                        token="GEK_UNWIRED_STUB_DETECTED",
                        file=path,
                        line=tok.start[0],
                        exact_fact=f"Unfinished stub comment: {tok.string.strip()[:48]}",
                        exact_remedy="Finish implementation or remove stub marker.",
                    )
                )
    except tokenize.TokenError:
        return findings
    return findings


def _module_names_for_path(path: str) -> tuple[str, str]:
    norm = _normalize_posix(path)
    no_ext = norm[:-3] if norm.endswith(".py") else norm
    dotted = no_ext.replace("/", ".")
    stem = PurePosixPath(norm).stem
    return dotted, stem


def _has_main_guard(source: bytes) -> bool:
    try:
        tree = ast.parse(source.decode("utf-8", errors="strict"))
    except (SyntaxError, UnicodeDecodeError):
        return False
    for node in tree.body:
        if isinstance(node, ast.If) and isinstance(node.test, ast.Compare):
            left = node.test.left
            comparators = node.test.comparators
            if (
                isinstance(left, ast.Name)
                and left.id == "__name__"
                and comparators
                and isinstance(comparators[0], ast.Constant)
                and comparators[0].value == "__main__"
            ):
                return True
    return False


def _collect_imported_modules(repo_root: Path, commit_sha: str, all_files: list[tuple[str, str, str]]) -> set[str]:
    imported: set[str] = set()
    for mode, _sha, path in all_files:
        if mode == "120000" or not path.endswith(".py"):
            continue
        raw = read_commit_file_bytes(repo_root, commit_sha, path)
        try:
            tree = ast.parse(raw.decode("utf-8", errors="strict"), filename=path)
        except (SyntaxError, UnicodeDecodeError):
            continue
        pkg_parts = list(PurePosixPath(path).parts[:-1])
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    imported.add(alias.name)
            elif isinstance(node, ast.ImportFrom):
                if node.level > 0:
                    trim = max(0, len(pkg_parts) - (node.level - 1))
                    base = ".".join(pkg_parts[:trim])
                    mod = f"{base}.{node.module}" if (base and node.module) else (base or node.module or "")
                else:
                    mod = node.module or ""
                if mod:
                    imported.add(mod)
                for alias in node.names:
                    if mod and alias.name != "*":
                        imported.add(f"{mod}.{alias.name}")
                    elif alias.name != "*":
                        imported.add(alias.name)
    return imported


def _collect_entrypoint_refs(repo_root: Path, commit_sha: str, all_files: list[tuple[str, str, str]]) -> str:
    chunks: list[str] = []
    for mode, _sha, path in all_files:
        if mode == "120000":
            continue
        if path == "pyproject.toml" or path.startswith(".github/workflows/"):
            raw = read_commit_file_bytes(repo_root, commit_sha, path)
            chunks.append(raw.decode("utf-8", errors="replace"))
    # Include parsed script targets from pyproject.toml when present.
    for mode, _sha, path in all_files:
        if mode != "120000" and path == "pyproject.toml":
            try:
                data = tomllib.loads(read_commit_file_bytes(repo_root, commit_sha, path).decode("utf-8"))
                scripts = (data.get("project") or {}).get("scripts") or {}
                for target in scripts.values():
                    chunks.append(str(target).split(":", 1)[0])
            except (tomllib.TOMLDecodeError, UnicodeDecodeError):
                continue
    return "\n".join(chunks)


def check_stubs_and_wiring(
    repo_root: Path,
    head_commit: str,
    changed_files: tuple[FileChange, ...],
) -> list[Finding]:
    """Detect NotImplementedError/stub bodies/TODO markers and newly added 0-importer modules."""
    findings: list[Finding] = []
    all_files = list_commit_files(repo_root, head_commit)
    imported_modules = _collect_imported_modules(repo_root, head_commit, all_files)
    entrypoint_text = _collect_entrypoint_refs(repo_root, head_commit, all_files)

    for ch in changed_files:
        if ch.status == "D" or not ch.path.endswith(".py"):
            continue
        if _is_test_file(ch.path):
            continue
        name = PurePosixPath(ch.path).name
        raw = read_commit_file_bytes(repo_root, head_commit, ch.path)
        findings.extend(_scan_python_stubs(raw, ch.path))

        if ch.status == "A" and name not in {"__init__.py", "conftest.py", "setup.py"}:
            if _has_main_guard(raw):
                continue
            dotted, stem = _module_names_for_path(ch.path)
            wired = any(
                imp == dotted or imp == stem or imp.startswith(f"{dotted}.") or dotted.endswith(f".{imp}")
                for imp in imported_modules
            )
            if not wired and (dotted in entrypoint_text or ch.path in entrypoint_text):
                wired = True
            if not wired:
                findings.append(
                    Finding(
                        verdict="REJECT",
                        token="GEK_UNWIRED_STUB_DETECTED",
                        file=ch.path,
                        line=1,
                        exact_fact=f"Newly added module {ch.path} has 0 importers/entrypoints",
                        exact_remedy="Wire module into an active caller/CLI or remove dead file.",
                    )
                )
    return findings


def _extract_receipt_from_body(pr_body: str) -> dict[str, Any] | None:
    if not pr_body:
        return None
    line_match = RECEIPT_LINE_RE.search(pr_body)
    if line_match:
        return parse_strict_json(line_match.group(1), source="pr_body:receipt")
    for match in JSON_FENCE_RE.finditer(pr_body):
        candidate = parse_strict_json(match.group(1), source="pr_body:json_fence")
        if isinstance(candidate, dict) and any(k in candidate for k in ("head_sha", "proof_sha", "ct_receipt", "self_attested")):
            return candidate
    return None


def check_proof_receipt(
    head_commit: str,
    *,
    pr_body: str = "",
    provenance_note: dict[str, Any] | None = None,
    require_proof: bool = False,
    author_login: str | None = None,
) -> list[Finding]:
    """Ensure any claimed CT/ship receipt matches exact head_sha and is non-circular."""
    receipt = provenance_note
    if receipt is None and pr_body:
        try:
            receipt = _extract_receipt_from_body(pr_body)
        except GekError as exc:
            return [
                Finding(
                    verdict="REJECT",
                    token="GEK_PROOF_CIRCULAR_OR_STALE",
                    file="pr_body",
                    line=1,
                    exact_fact=f"Malformed proof receipt JSON: {exc.exact_fact}",
                    exact_remedy="Attach a valid RFC 8259 JSON receipt matching PR head_sha.",
                )
            ]

    if receipt is None:
        if require_proof:
            return [
                Finding(
                    verdict="REJECT",
                    token="GEK_PROOF_CIRCULAR_OR_STALE",
                    file="refs/notes/provenance",
                    line=1,
                    exact_fact="Required independent proof receipt missing",
                    exact_remedy=f"Run CI/CT proof for exact head_sha {head_commit[:12]}.",
                )
            ]
        return []

    claimed_sha = str(receipt.get("head_sha") or receipt.get("proof_sha") or "").strip().lower()
    if not claimed_sha or claimed_sha != head_commit.lower():
        return [
            Finding(
                verdict="REJECT",
                token="GEK_PROOF_CIRCULAR_OR_STALE",
                file="refs/notes/provenance",
                line=1,
                exact_fact=f"Stale/mismatched proof SHA ({claimed_sha[:12] or 'missing'} != {head_commit[:12]})",
                exact_remedy=f"Re-run proof on exact PR head_sha {head_commit[:12]}.",
            )
        ]

    if receipt.get("self_attested") is True:
        return [
            Finding(
                verdict="REJECT",
                token="GEK_PROOF_CIRCULAR_OR_STALE",
                file="refs/notes/provenance",
                line=1,
                exact_fact="Circular self-attested proof receipt rejected",
                exact_remedy="Emit receipt from independent CI/CT verifier.",
            )
        ]

    issuer = str(receipt.get("issuer") or receipt.get("authored_by") or "").strip().lower()
    author = (author_login or "").strip().lower()
    if author and issuer and issuer == author and issuer != "github-actions[bot]":
        return [
            Finding(
                verdict="REJECT",
                token="GEK_PROOF_CIRCULAR_OR_STALE",
                file="refs/notes/provenance",
                line=1,
                exact_fact=f"Proof issuer {issuer!r} matches PR author (circular proof)",
                exact_remedy="Require independent verifier receipt distinct from author.",
            )
        ]

    status = str(receipt.get("status") or "PASS").strip().upper()
    if status not in {"PASS", "GREEN", "VERIFIED"}:
        return [
            Finding(
                verdict="REJECT",
                token="GEK_PROOF_CIRCULAR_OR_STALE",
                file="refs/notes/provenance",
                line=1,
                exact_fact=f"Proof receipt status is non-passing ({status})",
                exact_remedy="Fix failing proof run before marking PR ready.",
            )
        ]
    return []


def ingest_opsec_verdict(opsec_verdict: dict[str, Any] | None) -> list[Finding]:
    """Fail-closed propagation of Pillar 1 gek-opsec-verdict-v4 findings."""
    if opsec_verdict is None:
        return []
    if not isinstance(opsec_verdict, dict) or opsec_verdict.get("$schema") != SCHEMAS["gek_opsec_verdict"]:
        return [
            Finding(
                verdict="REJECT",
                token="GEK_JSON_STRICT_REJECT",
                file="gek-opsec-verdict.json",
                line=1,
                exact_fact="OpSec verdict schema mismatch",
                exact_remedy=f"Emit valid {SCHEMAS['gek_opsec_verdict']} JSON.",
            )
        ]
    findings: list[Finding] = []
    if opsec_verdict.get("verdict") != "PASS":
        raw_findings = (
            opsec_verdict.get("blocking_findings")
            if isinstance(opsec_verdict.get("blocking_findings"), list)
            else (opsec_verdict.get("findings") or [])
        )
        if not raw_findings:
            tok = str(opsec_verdict.get("token") or "GEK_OPSEC_DIFF_FINDING")
            if tok not in REFUSAL_TOKEN_SET:
                tok = "GEK_OPSEC_DIFF_FINDING"
            findings.append(
                Finding(
                    verdict="REJECT",
                    token=tok,
                    file=str(opsec_verdict.get("file") or "<opsec>"),
                    line=int(opsec_verdict.get("line") or 1),
                    exact_fact=str(opsec_verdict.get("exact_fact") or opsec_verdict.get("message") or "OpSec gate rejected diff"),
                    exact_remedy=str(opsec_verdict.get("exact_remedy") or opsec_verdict.get("remedy") or "Resolve OpSec finding and re-push."),
                )
            )
        for item in raw_findings:
            if not isinstance(item, dict):
                continue
            tok = str(item.get("token") or "GEK_OPSEC_DIFF_FINDING")
            if tok not in REFUSAL_TOKEN_SET:
                tok = "GEK_OPSEC_DIFF_FINDING"
            findings.append(
                Finding(
                    verdict="REJECT",
                    token=tok,
                    file=str(item.get("file") or "<opsec>"),
                    line=int(item.get("line") or 1),
                    exact_fact=str(item.get("exact_fact") or item.get("message") or "OpSec finding"),
                    exact_remedy=str(item.get("exact_remedy") or item.get("remedy") or "Resolve OpSec finding and re-push."),
                )
            )
    return findings


def verify_calibration_metadata(policy: dict[str, Any], *, require_calibrated: bool = True) -> list[Finding]:
    """Ensure calibration block carries a real 64-hex corpus_sha256 and safe c_min floor."""
    if not require_calibrated:
        return []
    calib = policy.get("calibration")
    if not isinstance(calib, dict):
        return [
            Finding(
                verdict="REJECT",
                token="GEK_JSON_STRICT_REJECT",
                file=".gek/macro-policy.json",
                line=1,
                exact_fact="Missing calibration block in base policy",
                exact_remedy="Run gek_v4.calibrator and stamp corpus_sha256 on main.",
            )
        ]
    sha = str(calib.get("corpus_sha256") or "").strip().lower()
    if not HEX64_RE.match(sha):
        return [
            Finding(
                verdict="REJECT",
                token="GEK_JSON_STRICT_REJECT",
                file=".gek/macro-policy.json",
                line=1,
                exact_fact="Uncalibrated corpus_sha256 in base policy",
                exact_remedy="Run gek_v4.calibrator and stamp 64-hex corpus_sha256.",
            )
        ]
    c_min = float(calib.get("c_min", 0.0))
    if c_min < 0.45:
        return [
            Finding(
                verdict="REJECT",
                token="GEK_JSON_STRICT_REJECT",
                file=".gek/macro-policy.json",
                line=1,
                exact_fact=f"calibration.c_min={c_min} below floor 0.45",
                exact_remedy="Raise calibration.c_min to >= 0.45 via calibrator.",
            )
        ]
    return []


def run_frozen_test_contract(repo_root: Path, policy: dict[str, Any]) -> tuple[list[Finding], dict[str, Any]]:
    """Verify frozen lockfile when configured and execute test_contract.command without shell=True."""
    test_contract = policy.get("test_contract") or {}
    cmd_str = str(test_contract.get("command") or "").strip()
    meta: dict[str, Any] = {"lockfile": None, "command": cmd_str, "returncode": None}
    for lf in LOCKFILE_CANDIDATES:
        if (repo_root / lf).is_file():
            meta["lockfile"] = lf
            break
    lockfile_check = str(test_contract.get("lockfile_check") or "").strip()
    if lockfile_check:
        try:
            lf_proc = subprocess.run(
                shlex.split(lockfile_check),
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                check=False,
            )
        except (OSError, ValueError) as exc:
            meta["returncode"] = -1
            return [
                Finding(
                    verdict="REJECT",
                    token="GEK_TEST_EROSION_BLOCKED",
                    file=meta["lockfile"] or "lockfile",
                    line=1,
                    exact_fact=f"Frozen lockfile check failed to execute ({type(exc).__name__}): {exc}",
                    exact_remedy="Install test_contract.lockfile_check binary on runner or configure stdlib command.",
                )
            ], meta
        if lf_proc.returncode != 0:
            return [
                Finding(
                    verdict="REJECT",
                    token="GEK_TEST_EROSION_BLOCKED",
                    file=meta["lockfile"] or "lockfile",
                    line=1,
                    exact_fact=f"Frozen lockfile check failed (rc={lf_proc.returncode})",
                    exact_remedy="Restore frozen lockfile sync before merging.",
                )
            ], meta
    if not cmd_str:
        return [], meta
    try:
        proc = subprocess.run(
            shlex.split(cmd_str),
            cwd=str(repo_root),
            capture_output=True,
            text=True,
            check=False,
        )
    except (OSError, ValueError) as exc:
        meta["returncode"] = -1
        return [
            Finding(
                verdict="REJECT",
                token="GEK_TEST_EROSION_BLOCKED",
                file="tests/",
                line=1,
                exact_fact=f"Test suite failed to execute ({type(exc).__name__}): {exc}",
                exact_remedy="Install test_contract.command on runner or configure stdlib runner.",
            )
        ], meta
    meta["returncode"] = proc.returncode
    if proc.returncode != 0:
        tail = (proc.stderr or proc.stdout).strip().splitlines()[-1:] or ["non-zero exit"]
        return [
            Finding(
                verdict="REJECT",
                token="GEK_TEST_EROSION_BLOCKED",
                file="tests/",
                line=1,
                exact_fact=f"Test suite failed (rc={proc.returncode}): {tail[0][:80]}",
                exact_remedy="Fix failing tests until policy test_contract.command exits 0.",
            )
        ], meta
    return [], meta


def _load_authority_excerpt(repo_root: Path, base_commit: str, policy: dict[str, Any]) -> str:
    excerpts: list[str] = []
    for pin in _normalize_authority_pins(policy):
        doc_path = pin["path"]
        try:
            raw = read_commit_file_bytes(repo_root, base_commit, doc_path, max_bytes=200_000)
            excerpts.append(f"--- {doc_path} ---\n{raw.decode('utf-8', errors='replace')[:8000]}")
        except GekError:
            excerpts.append(f"--- {doc_path} --- (unavailable on base)")
    return "\n\n".join(excerpts)


def evaluate_mechanical(
    repo_root: Path,
    *,
    base_ref: str = "origin/main",
    head_ref: str = "HEAD",
    is_draft: bool = False,
    p5_approved: bool = False,
    waived_paths: set[str] | None = None,
    pr_body: str = "",
    provenance_note: dict[str, Any] | None = None,
    author_login: str | None = None,
    opsec_verdict: dict[str, Any] | None = None,
    run_tests: bool = False,
    require_calibrated: bool = True,
) -> dict[str, Any]:
    """Run all Plane L0/L1 mechanical gates and emit an inert gek-mech-bundle-v4 dictionary."""
    try:
        policy, invariants = load_base_policy_and_invariants(repo_root, base_ref)
        diff_bundle = extract_three_dot_diff(repo_root, base_ref, head_ref)
    except GekError as exc:
        finding = exc.to_finding()
        return {
            "$schema": SCHEMAS["gek_mech_bundle"],
            "gek_version": GEK_VERSION,
            "verdict": "REJECT",
            "is_draft": is_draft,
            "findings": [finding.to_dict()],
            "remedy_lead_json": finding.to_dict()["remedy_lead_json"],
            "metrics": {},
        }

    changed_paths = _touched_paths(diff_bundle.changed_files)
    findings: list[Finding] = []
    findings.extend(ingest_opsec_verdict(opsec_verdict))
    findings.extend(check_symlink_escapes(diff_bundle))
    findings.extend(verify_calibration_metadata(policy, require_calibrated=require_calibrated))
    findings.extend(check_governance_paths(changed_paths, p5_approved=p5_approved))
    findings.extend(check_authority_pins(repo_root, diff_bundle.head_commit, policy, p5_approved=p5_approved))
    findings.extend(check_immutable_zones(changed_paths, policy, p5_approved=p5_approved, waived_paths=waived_paths))
    findings.extend(check_strict_files_and_yaml(repo_root, diff_bundle.head_commit, diff_bundle.changed_files))

    test_metrics: dict[str, int] = {}
    if not is_draft:
        erosion_findings, test_metrics = check_test_erosion(
            repo_root,
            diff_bundle.merge_base,
            diff_bundle.head_commit,
            diff_bundle.changed_files,
            policy,
        )
        findings.extend(erosion_findings)
        findings.extend(check_stubs_and_wiring(repo_root, diff_bundle.head_commit, diff_bundle.changed_files))
        require_proof = bool((policy.get("test_contract") or {}).get("require_independent_ct", False))
        findings.extend(
            check_proof_receipt(
                diff_bundle.head_commit,
                pr_body=pr_body,
                provenance_note=provenance_note,
                require_proof=require_proof,
                author_login=author_login,
            )
        )

    suite_meta: dict[str, Any] = {}
    if run_tests and not is_draft and not findings:
        suite_findings, suite_meta = run_frozen_test_contract(repo_root, policy)
        findings.extend(suite_findings)

    finding_dicts = [f.to_dict() for f in findings]
    opsec_checks = (opsec_verdict.get("checks") or {}) if isinstance(opsec_verdict, dict) else {}
    has_secret = (
        any(f.get("token") == "GEK_OPSEC_SECRET_DETECTED" for f in finding_dicts)
        or (
            isinstance(opsec_verdict, dict)
            and (opsec_verdict.get("verdict") != "PASS" or opsec_checks.get("gitleaks") == "FAIL")
        )
    )
    if not has_secret and diff_bundle.unified_diff:
        from scripts.gek_opsec import scan_line_for_secrets

        for _ln in diff_bundle.unified_diff.splitlines():
            if _ln.startswith("+") and scan_line_for_secrets("<diff>", 1, _ln[1:]):
                has_secret = True
                break
    diff_excerpt = (
        "[REDACTED: GEK_OPSEC_SECRET_DETECTED]"
        if has_secret
        else diff_bundle.unified_diff[:MAX_DIFF_EXCERPT_CHARS]
    )
    verdict = "REJECT" if finding_dicts else "PASS"
    out: dict[str, Any] = {
        "$schema": SCHEMAS["gek_mech_bundle"],
        "gek_version": GEK_VERSION,
        "verdict": verdict,
        "is_draft": is_draft,
        "base_ref": diff_bundle.base_ref,
        "base_commit": diff_bundle.base_commit,
        "head_commit": diff_bundle.head_commit,
        "merge_base": diff_bundle.merge_base,
        "range": diff_bundle.range_spec,
        "changed_files": [
            {"status": c.status, "path": c.path, **({"old_path": c.old_path} if c.old_path else {})}
            for c in diff_bundle.changed_files
        ],
        "policy_calibration": policy.get("calibration") or {},
        "authority_context": _load_authority_excerpt(repo_root, diff_bundle.base_commit, policy),
        "sealed_invariants": invariants,
        "diff_excerpt": diff_excerpt,
        "diff_truncated": diff_bundle.diff_truncated or len(diff_bundle.unified_diff) > MAX_DIFF_EXCERPT_CHARS,
        "findings": finding_dicts,
        "metrics": {**test_metrics, **({"suite": suite_meta} if suite_meta else {})},
    }
    if finding_dicts:
        out["remedy_lead_json"] = finding_dicts[0]["remedy_lead_json"]
    return out


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="GEK V4 deterministic mechanical gate (Pillars 2, 3, 5)")
    parser.add_argument("--repo", default=".", help="Path to git repository root")
    parser.add_argument("--base", default="origin/main", help="Base ref (policy loaded strictly from here)")
    parser.add_argument("--head", default="HEAD", help="Head ref to evaluate")
    parser.add_argument("--draft", action="store_true", help="Draft PR mode (cheap structural checks only)")
    parser.add_argument("--p5-approved", action="store_true", help="Governance paths approved by CODEOWNERS P5")
    parser.add_argument("--waive", action="append", default=[], help="Explicitly waived immutable zone path")
    parser.add_argument("--pr-body-file", default="", help="Optional path to PR body text")
    parser.add_argument("--proof-receipt", default="", help="Optional path to provenance JSON receipt")
    parser.add_argument("--opsec-verdict", default="", help="Optional path to gek-opsec-verdict-v4 JSON")
    parser.add_argument("--author-login", default="", help="PR author login for circular-proof check")
    parser.add_argument("--run-tests", action="store_true", help="Run policy test_contract.command")
    parser.add_argument("--allow-uncalibrated", action="store_true", help="Allow placeholder corpus_sha256")
    parser.add_argument("--output", default="", help="Write full gek-mech-bundle-v4 JSON to path")
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    pr_body = Path(args.pr_body_file).read_text(encoding="utf-8") if args.pr_body_file else ""
    prov = read_strict_json_file(args.proof_receipt) if args.proof_receipt else None
    opsec = read_strict_json_file(args.opsec_verdict) if args.opsec_verdict else None

    bundle = evaluate_mechanical(
        Path(args.repo),
        base_ref=args.base,
        head_ref=args.head,
        is_draft=args.draft,
        p5_approved=args.p5_approved,
        waived_paths=set(args.waive),
        pr_body=pr_body,
        provenance_note=prov,
        author_login=args.author_login or None,
        opsec_verdict=opsec,
        run_tests=args.run_tests,
        require_calibrated=not args.allow_uncalibrated,
    )
    rendered = dump_strict_json(bundle, indent=2)
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(rendered + "\n", encoding="utf-8")

    if bundle["verdict"] != "PASS":
        sys.stdout.write(bundle["remedy_lead_json"] + "\n")
        return 1
    sys.stdout.write(
        dump_strict_json(
            {
                "verdict": "PASS",
                "range": bundle.get("range", ""),
                "changed_files": len(bundle.get("changed_files", [])),
            }
        )
        + "\n"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
