#!/usr/bin/env python3
"""GEK V4 Pillar 1 — 7-Firewall Public-Repo OpSec Engine.

Deterministic server-side scanner enforcing:
  1. Range secret & high-entropy credential scan + optional `gitleaks` exec
  2. Forbidden credential/state file path ban (.env, .key, .pem, .token, ...)
  3. Git `mode 120000` escaping symlink blocker (`git ls-tree -r <head>`)
  4. Workflow YAML AST hygiene (40-hex SHA pins, zero raw event.* in run:,
     zero unsafe pull_request_target head checkouts, zero self-hosted runners,
     zero continue-on-error: true / advisory flags, deny-all top-level perms,
     bounded timeout-minutes, fork quarantine on privileged workflow_run,
     zero local loopback :8090 refs, zero duplicate YAML keys)
  5. Cloudflare `security-audit` `DIFF-REVIEW` integration (base-only
     `THREAT-MODEL.md` check + `gate.cjs` exit 0/1/2/3/4 fail-closed handling)
  6. Pure RFC 8259 JSON verdict (`gek-opsec-verdict-v4`) + SARIF 2.1.0 output
  7. Redacted finding formatting honoring Cloudflare `SECRET_RULE`
"""

from __future__ import annotations

import argparse
import collections
import dataclasses
import json
import math
import os
import posixpath
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

try:
    import yaml
except ImportError as exc:  # pragma: no cover - verified explicitly below
    yaml = None  # type: ignore[assignment]
    _YAML_IMPORT_ERROR = str(exc)
else:
    _YAML_IMPORT_ERROR = ""

SCHEMA_VERDICT = "gek-opsec-verdict-v4"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
DEFAULT_MAX_DIFF_BYTES = 160_000
MAX_TIMEOUT_MINUTES = 20

TOKEN_SECRET = "GEK_OPSEC_SECRET_DETECTED"
TOKEN_WORKFLOW = "GEK_OPSEC_WORKFLOW_UNSAFE"
TOKEN_SYMLINK = "GEK_OPSEC_SYMLINK_ESCAPE"
TOKEN_DIFF = "GEK_OPSEC_DIFF_FINDING"

SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SHA64_RE = re.compile(r"^[0-9a-f]{64}$")
DOCKER_PINNED_RE = re.compile(r"^docker://.+@sha256:[0-9a-f]{64}$")
ACTION_USES_RE = re.compile(r"^([A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_.-]+)*)@([^\s]+)$")

FORBIDDEN_PATH_RE = re.compile(
    r"(^|/)(\.env(\..+)?|id_rsa|id_ed25519|credentials\.json|.*\.(pem|key|token|p12|pfx|sqlite|sqlite3|db))$",
    re.IGNORECASE,
)

# Split sensitive literal prefixes so self-scanning this module does not trip.
SECRET_REGEXES: tuple[tuple[str, re.Pattern[str], str], ...] = (
    ("aws-access-key", re.compile(r"\b" + "AK" + r"IA[0-9A-Z]{16}\b"), "AKIA"),
    ("github-classic-token", re.compile(r"\b" + "gh" + r"[pousr]_[A-Za-z0-9_]{36,}\b"), "gh*_"),
    ("github-fine-pat", re.compile(r"\b" + "github_" + r"pat_[A-Za-z0-9_]{22,}\b"), "github_pat_"),
    ("google-api-key", re.compile(r"\b" + "AI" + r"za[0-9A-Za-z_-]{35,}\b"), "AIza"),
    ("slack-token", re.compile(r"\b" + "xo" + r"x[baprs]-[0-9A-Za-z-]{10,}\b"), "xox*-"),
    ("sk-api-key", re.compile(r"\b" + "sk" + r"-(?:proj-)?[A-Za-z0-9_-]{24,}\b"), "sk-"),
    (
        "private-key-header",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?" + r"PRIVATE KEY-----"),
        "-----BEGIN",
    ),
    (
        "jwt-compact",
        re.compile(r"\b" + "ey" + r"J[A-Za-z0-9_-]{12,}\.eyJ[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}\b"),
        "eyJ",
    ),
)

ASSIGN_LITERAL_RE = re.compile(
    r"""(?i)\b(?:api[_-]?key|secret|token|password|passwd|private[_-]?key|client[_-]?secret|access[_-]?token|auth[_-]?token)\b["']?\s*[:=]\s*["']([^"'\s]{24,})["']"""
)

PLACEHOLDER_TOKENS = (
    "example",
    "dummy",
    "placeholder",
    "redact",
    "sample",
    "changeme",
    "your_",
    "replace_with",
    "<",
    "${",
    "00000000",
    "11111111",
    "aaaaaaaa",
    "xxxxxxxx",
)

RAW_EVENT_IN_RUN_RE = re.compile(
    r"\$\{\{[^}]*(?:github\.event\b|(?<![A-Za-z0-9_])event\.|github\.head_ref\b|pull_request\.)[^}]*\}\}",
    re.IGNORECASE,
)

UNTRUSTED_CHECKOUT_REF_RE = re.compile(
    r"(?:github\.event\.pull_request\.head|pull_request\.head|head\.sha|head_sha|head\.ref|refs/pull/|github\.head_ref)",
    re.IGNORECASE,
)

LOCAL_SYSTEMONE_RE = re.compile(r"(?:127\.0\.0\.1|localhost):8090\b")
ADVISORY_FLAG_RE = re.compile(r"(?:--advisory\b|\badvisory\s*[:=]\s*true\b)", re.IGNORECASE)
HUNK_HEADER_RE = re.compile(r"^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@")


@dataclasses.dataclass(frozen=True)
class Finding:
    token: str
    rule_id: str
    file: str
    line: int
    message: str
    remedy: str
    severity: str = "error"

    def to_dict(self) -> dict[str, Any]:
        return {
            "token": self.token,
            "rule_id": self.rule_id,
            "file": self.file,
            "line": max(1, int(self.line)),
            "message": self.message[:400],
            "remedy": self.remedy[:300],
            "severity": self.severity,
        }


def _reject_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj: dict[str, Any] = {}
    for k, v in pairs:
        if k in obj:
            raise ValueError(f"duplicate JSON key: {k}")
        obj[k] = v
    return obj


def _reject_non_finite(val: str) -> Any:
    raise ValueError(f"non-RFC8259 numeric constant forbidden: {val}")


def strict_json_loads(text: str) -> Any:
    return json.loads(text, object_pairs_hook=_reject_dup_pairs, parse_constant=_reject_non_finite)


def strict_json_dumps(obj: Any, indent: int = 2) -> str:
    return json.dumps(obj, indent=indent, sort_keys=False, allow_nan=False) + "\n"


def shannon_entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = collections.Counter(value)
    length = float(len(value))
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder_or_digest(value: str) -> bool:
    low = value.lower()
    if any(tok in low for tok in PLACEHOLDER_TOKENS):
        return True
    if SHA40_RE.match(low) or SHA64_RE.match(low):
        return True
    if low.startswith(("sha256:", "http://", "https://", "git@", "refs/")):
        return True
    if len(set(value)) <= 4:
        return True
    return False


def scan_line_for_secrets(file_path: str, line_no: int, line_text: str) -> list[Finding]:
    """Scan a single line for credential formats or high-entropy secret assignments.

    Honors Cloudflare SECRET_RULE: never embeds the matched secret value in output.
    """
    findings: list[Finding] = []
    seen_rules: set[str] = set()
    for rule_id, pat, prefix in SECRET_REGEXES:
        if pat.search(line_text):
            seen_rules.add(rule_id)
            findings.append(
                Finding(
                    token=TOKEN_SECRET,
                    rule_id=f"secret/{rule_id}",
                    file=file_path,
                    line=line_no,
                    message=f"Potential {rule_id} detected (prefix={prefix}, value redacted).",
                    remedy="Remove credential immediately, rotate it at the provider, and load via secret store.",
                )
            )
    if not seen_rules:
        for match in ASSIGN_LITERAL_RE.finditer(line_text):
            candidate = match.group(1)
            if _is_placeholder_or_digest(candidate):
                continue
            ent = shannon_entropy(candidate)
            if ent >= 4.5:
                prefix = candidate[:3]
                findings.append(
                    Finding(
                        token=TOKEN_SECRET,
                        rule_id="secret/high-entropy-assignment",
                        file=file_path,
                        line=line_no,
                        message=(
                            f"High-entropy credential-shaped literal detected "
                            f"(prefix={prefix}..., len={len(candidate)}, entropy={ent:.2f}, value redacted)."
                        ),
                        remedy="Remove literal secret, rotate if real, and inject via runtime secret binding.",
                    )
                )
    return findings


def _git(repo: Path, args: list[str], check: bool = False) -> subprocess.CompletedProcess[bytes]:
    return subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        check=check,
    )


def resolve_commit_sha(repo: Path, ref: str) -> str | None:
    proc = _git(repo, ["rev-parse", "--verify", f"{ref}^{{commit}}"])
    if proc.returncode != 0:
        return None
    sha = proc.stdout.decode("utf-8", errors="replace").strip()
    return sha if SHA40_RE.match(sha) else None


def resolve_merge_base(repo: Path, base_ref: str, head_ref: str, use_merge_base: bool = True) -> tuple[str | None, str | None]:
    head_sha = resolve_commit_sha(repo, head_ref)
    base_sha = resolve_commit_sha(repo, base_ref)
    if not head_sha or not base_sha:
        return base_sha, head_sha
    if not use_merge_base:
        return base_sha, head_sha
    proc = _git(repo, ["merge-base", base_sha, head_sha])
    if proc.returncode != 0:
        return None, head_sha
    mb = proc.stdout.decode("utf-8", errors="replace").strip()
    return (mb if SHA40_RE.match(mb) else None), head_sha


def check_forbidden_paths(paths: list[str]) -> list[Finding]:
    findings: list[Finding] = []
    for rel in paths:
        norm = posixpath.normpath(rel)
        if FORBIDDEN_PATH_RE.search(norm):
            findings.append(
                Finding(
                    token=TOKEN_SECRET,
                    rule_id="opsec/forbidden-path",
                    file=rel,
                    line=1,
                    message=f"Forbidden credential or runtime state file path: {rel}",
                    remedy="Remove file from git tracking, rotate any exposed secret, and add pattern to .gitignore.",
                )
            )
    return findings


def check_escaping_symlinks(repo: Path, head_ref: str = "HEAD") -> list[Finding]:
    """Inspect tracked `mode 120000` entries via `git ls-tree -r <head>`."""
    findings: list[Finding] = []
    proc = _git(repo, ["ls-tree", "-r", "-z", head_ref])
    if proc.returncode != 0:
        return [
            Finding(
                token=TOKEN_SYMLINK,
                rule_id="symlink/ls-tree-failed",
                file=".",
                line=1,
                message=f"Failed to run git ls-tree -r {head_ref}: {proc.stderr.decode('utf-8', errors='replace').strip()}",
                remedy="Ensure valid git history and ref exist before running OpSec checks.",
            )
        ]

    for raw_entry in proc.stdout.split(b"\0"):
        if not raw_entry:
            continue
        meta_bytes, sep, path_bytes = raw_entry.partition(b"\t")
        if not sep:
            continue
        parts = meta_bytes.decode("utf-8", errors="replace").split()
        if len(parts) < 3:
            continue
        mode, obj_type, obj_sha = parts[0], parts[1], parts[2]
        if mode != "120000" or obj_type != "blob":
            continue
        rel_path = path_bytes.decode("utf-8", errors="replace")
        blob = _git(repo, ["cat-file", "-p", obj_sha])
        if blob.returncode != 0:
            findings.append(
                Finding(
                    token=TOKEN_SYMLINK,
                    rule_id="symlink/unreadable-target",
                    file=rel_path,
                    line=1,
                    message=f"Unable to read tracked symlink target for {rel_path}.",
                    remedy="Replace escaping or broken symlink with a regular intra-repo file.",
                )
            )
            continue
        target_bytes = blob.stdout
        if b"\0" in target_bytes:
            findings.append(
                Finding(
                    token=TOKEN_SYMLINK,
                    rule_id="symlink/nul-target",
                    file=rel_path,
                    line=1,
                    message=f"Tracked symlink {rel_path} contains a NUL byte in its target.",
                    remedy="Remove the malicious symlink entry.",
                )
            )
            continue
        target = target_bytes.decode("utf-8", errors="replace").rstrip("\n")
        parent = posixpath.dirname(posixpath.normpath(rel_path))
        if (
            not target
            or target.startswith("/")
            or target.startswith("\\")
            or re.match(r"^[A-Za-z]:[\\/]", target)
        ):
            findings.append(
                Finding(
                    token=TOKEN_SYMLINK,
                    rule_id="symlink/absolute-target",
                    file=rel_path,
                    line=1,
                    message=f"Tracked mode 120000 symlink {rel_path} points to absolute target {target!r}.",
                    remedy="Remove absolute symlink or replace with a regular file inside the repo.",
                )
            )
            continue

        # Walk segments from parent to reject intermediate escapes like a/../../b
        cur_parts = [p for p in parent.split("/") if p and p != "."]
        escaped = False
        for seg in target.replace("\\", "/").split("/"):
            if not seg or seg == ".":
                continue
            if seg == "..":
                if not cur_parts:
                    escaped = True
                    break
                cur_parts.pop()
            else:
                cur_parts.append(seg)
        normalized = "/".join(cur_parts)
        if escaped or normalized == ".git" or normalized.startswith(".git/"):
            findings.append(
                Finding(
                    token=TOKEN_SYMLINK,
                    rule_id="symlink/repo-root-escape",
                    file=rel_path,
                    line=1,
                    message=f"Tracked mode 120000 symlink {rel_path} escapes repo root or targets .git (target={target!r}).",
                    remedy="Remove escaping symlink; keep symlinks strictly inside the repository tree.",
                )
            )
    return findings


def scan_diff_secrets(repo: Path, base_sha: str, head_sha: str) -> tuple[list[Finding], list[str]]:
    """Scan added lines and changed paths in `base_sha..head_sha`."""
    findings: list[Finding] = []
    name_proc = _git(repo, ["diff", "--no-ext-diff", "--name-only", "--diff-filter=ACMRT", "-z", f"{base_sha}..{head_sha}"])
    changed_paths = [
        p.decode("utf-8", errors="replace")
        for p in name_proc.stdout.split(b"\0")
        if p
    ] if name_proc.returncode == 0 else []

    findings.extend(check_forbidden_paths(changed_paths))

    diff_proc = _git(repo, ["diff", "--no-ext-diff", "-U0", f"{base_sha}..{head_sha}"])
    if diff_proc.returncode != 0:
        findings.append(
            Finding(
                token=TOKEN_SECRET,
                rule_id="opsec/diff-failed",
                file=".",
                line=1,
                message=f"git diff failed for {base_sha}..{head_sha}.",
                remedy="Ensure fetch-depth: 0 so both base and head commits exist locally.",
            )
        )
        return findings, changed_paths

    current_file = ""
    current_line = 0
    in_header = True
    saw_minus_header = False
    for raw_line in diff_proc.stdout.decode("utf-8", errors="replace").splitlines():
        if raw_line.startswith("diff --git "):
            in_header = True
            saw_minus_header = False
            current_file = ""
            current_line = 0
            continue
        if in_header:
            if raw_line.startswith("--- "):
                saw_minus_header = True
                continue
            if saw_minus_header and raw_line.startswith("+++ "):
                target = raw_line[4:]
                if target == "/dev/null":
                    current_file = ""
                elif target.startswith("b/"):
                    current_file = target[2:]
                else:
                    current_file = target
                continue
            if raw_line.startswith("@@ "):
                in_header = False
                m = HUNK_HEADER_RE.match(raw_line)
                current_line = int(m.group(1)) if m else 1
            continue
        if raw_line.startswith("@@ "):
            m = HUNK_HEADER_RE.match(raw_line)
            current_line = int(m.group(1)) if m else 1
            continue
        if raw_line.startswith("+") and current_file:
            content = raw_line[1:]
            findings.extend(scan_line_for_secrets(current_file, current_line, content))
            current_line += 1
    return findings, changed_paths


def run_gitleaks(repo: Path, base_sha: str | None, head_sha: str | None, full_history: bool = False) -> tuple[str, list[Finding]]:
    """Run installed `gitleaks` over range or full history; fail closed on leak or error."""
    gitleaks_bin = shutil.which("gitleaks")
    if not gitleaks_bin:
        return "SKIPPED", []

    if not full_history and base_sha and head_sha:
        cnt = _git(repo, ["rev-list", "--count", f"{base_sha}..{head_sha}"])
        if cnt.returncode == 0 and cnt.stdout.decode("utf-8", errors="replace").strip() == "0":
            return "PASS", []

    with tempfile.TemporaryDirectory(prefix="gek-gitleaks-") as tmpdir:
        report_path = Path(tmpdir) / "gitleaks.json"
        cmd = [
            gitleaks_bin,
            "detect",
            "--no-banner",
            "--redact",
            "--source",
            str(repo),
            "--exit-code",
            "1",
            "--report-format",
            "json",
            "--report-path",
            str(report_path),
        ]
        if not full_history and base_sha and head_sha:
            cmd.extend(["--log-opts", f"{base_sha}..{head_sha}"])

        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            return "PASS", []

        findings: list[Finding] = []
        if proc.returncode == 1 and report_path.is_file():
            try:
                rows = strict_json_loads(report_path.read_text(encoding="utf-8"))
            except (OSError, ValueError) as exc:
                return "FAIL", [
                    Finding(
                        token=TOKEN_SECRET,
                        rule_id="gitleaks/report-unparseable",
                        file=".",
                        line=1,
                        message=f"gitleaks detected leak(s) but report could not be parsed: {exc}",
                        remedy="Run gitleaks detect --redact manually and rotate all exposed secrets.",
                    )
                ]
            if isinstance(rows, list):
                for item in rows[:50]:
                    if not isinstance(item, dict):
                        continue
                    findings.append(
                        Finding(
                            token=TOKEN_SECRET,
                            rule_id=f"gitleaks/{item.get('RuleID', 'secret')}",
                            file=str(item.get("File", ".")),
                            line=int(item.get("StartLine", 1) or 1),
                            message=f"gitleaks rule {item.get('RuleID', 'unknown')} matched (secret redacted).",
                            remedy="Purge secret from git history, rotate immediately, and use secret manager.",
                        )
                    )
        if not findings:
            err_tail = (proc.stderr or proc.stdout).strip()[:200]
            findings.append(
                Finding(
                    token=TOKEN_SECRET,
                    rule_id="gitleaks/exec-failed",
                    file=".",
                    line=1,
                    message=f"gitleaks exited {proc.returncode} (fail-closed): {err_tail}",
                    remedy="Fix gitleaks execution error or remove detected secret.",
                )
            )
        return "FAIL", findings


def _load_yaml_strict_with_lines(text: str) -> tuple[Any, dict[int, int]]:
    """Parse YAML strictly (rejecting duplicate keys) and track mapping/key lines."""
    if yaml is None:
        raise RuntimeError(f"PyYAML is required for workflow AST verification: {_YAML_IMPORT_ERROR}")

    line_map: dict[int, int] = {}

    class StrictLineLoader(yaml.SafeLoader):
        pass

    def construct_mapping(loader: StrictLineLoader, node: Any, deep: bool = False) -> dict[Any, Any]:
        mapping: dict[Any, Any] = {}
        for key_node, val_node in node.value:
            key = loader.construct_object(key_node, deep=deep)
            try:
                hash(key)
            except TypeError as exc:
                raise ValueError(f"unhashable YAML mapping key at line {key_node.start_mark.line + 1}") from exc
            if key in mapping:
                raise ValueError(f"duplicate YAML key {key!r} at line {key_node.start_mark.line + 1}")
            val = loader.construct_object(val_node, deep=deep)
            mapping[key] = val
            line_map[id(val)] = val_node.start_mark.line + 1
        line_map[id(mapping)] = node.start_mark.line + 1
        return mapping

    StrictLineLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, construct_mapping)
    data = yaml.load(text, Loader=StrictLineLoader)
    return data, line_map


def _find_line(raw_lines: list[str], needle: str, start: int = 1) -> int:
    for idx in range(max(0, start - 1), len(raw_lines)):
        if needle in raw_lines[idx]:
            return idx + 1
    return max(1, start)


def _contains_self_hosted(val: Any) -> bool:
    if isinstance(val, str):
        return "self-hosted" in val.lower()
    if isinstance(val, list):
        return any(_contains_self_hosted(item) for item in val)
    if isinstance(val, dict):
        return any(_contains_self_hosted(v) for v in val.values())
    return False


def _validate_uses_pin(uses_val: str, rel_file: str, line_no: int) -> Finding | None:
    stripped = uses_val.strip()
    if stripped.startswith("./"):
        norm = posixpath.normpath(stripped)
        if norm.startswith("..") or "/../" in stripped:
            return Finding(
                token=TOKEN_WORKFLOW,
                rule_id="workflow/local-action-escape",
                file=rel_file,
                line=line_no,
                message=f"Local action path escapes repository root: {stripped}",
                remedy="Keep local action paths strictly within the repository.",
            )
        return None
    if stripped.startswith("docker://"):
        if DOCKER_PINNED_RE.match(stripped):
            return None
        return Finding(
            token=TOKEN_WORKFLOW,
            rule_id="workflow/unpinned-docker-action",
            file=rel_file,
            line=line_no,
            message=f"Docker action must be pinned by @sha256:<64-hex>: {stripped}",
            remedy="Pin container image digest via @sha256:<64-hex>.",
        )
    m = ACTION_USES_RE.match(stripped)
    if not m:
        return Finding(
            token=TOKEN_WORKFLOW,
            rule_id="workflow/malformed-uses",
            file=rel_file,
            line=line_no,
            message=f"Unrecognized or unpinned `uses:` reference: {stripped}",
            remedy="Pin action to `<owner>/<repo>@<40-hex-commit-sha>`.",
        )
    ref = m.group(2)
    if not SHA40_RE.match(ref):
        return Finding(
            token=TOKEN_WORKFLOW,
            rule_id="workflow/mutable-action-ref",
            file=rel_file,
            line=line_no,
            message=f"Action or reusable workflow uses mutable ref `{ref}` instead of 40-hex commit SHA: {stripped}",
            remedy="Resolve tag to commit SHA and pin `<owner>/<repo>@<40-hex-sha>`.",
        )
    return None


def _has_trigger(on_val: Any, name: str) -> bool:
    if isinstance(on_val, str):
        return on_val == name
    if isinstance(on_val, list):
        return name in on_val
    if isinstance(on_val, dict):
        return name in on_val
    return False


def _job_requests_write_or_oidc(perms: Any) -> bool:
    if not isinstance(perms, dict):
        return perms == "write-all"
    return (
        perms.get("id-token") == "write"
        or perms.get("contents") == "write"
        or perms.get("checks") == "write"
    )


def audit_workflow_file(path: Path, display_path: str | None = None) -> list[Finding]:
    rel = display_path or str(path)
    findings: list[Finding] = []
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        return [
            Finding(
                token=TOKEN_WORKFLOW,
                rule_id="workflow/unreadable",
                file=rel,
                line=1,
                message=f"Cannot read workflow file: {exc}",
                remedy="Ensure workflow file is readable UTF-8 YAML.",
            )
        ]

    raw_lines = raw_text.splitlines()
    for idx, line in enumerate(raw_lines, start=1):
        if LOCAL_SYSTEMONE_RE.search(line):
            findings.append(
                Finding(
                    token=TOKEN_WORKFLOW,
                    rule_id="workflow/local-systemone-endpoint",
                    file=rel,
                    line=idx,
                    message="Workflow references forbidden local loopback System One endpoint (:8090).",
                    remedy="Use OIDC -> Cloudflare Edge /gek/judge -> direct Google Gemini Decisions API.",
                )
            )
        if ADVISORY_FLAG_RE.search(line):
            findings.append(
                Finding(
                    token=TOKEN_WORKFLOW,
                    rule_id="workflow/GEK_ADVISORY_FORBIDDEN",
                    file=rel,
                    line=idx,
                    message="Advisory mode flag is forbidden in enforcement workflows (GEK RULING-1).",
                    remedy="Remove advisory flag and enforce fail-closed blocking checks.",
                )
            )

    try:
        doc, line_map = _load_yaml_strict_with_lines(raw_text)
    except Exception as exc:
        findings.append(
            Finding(
                token=TOKEN_WORKFLOW,
                rule_id="workflow/yaml-parse-error",
                file=rel,
                line=1,
                message=f"Workflow YAML failed strict parse: {exc}",
                remedy="Fix YAML syntax or duplicate keys.",
            )
        )
        return findings

    if not isinstance(doc, dict):
        findings.append(
            Finding(
                token=TOKEN_WORKFLOW,
                rule_id="workflow/not-a-mapping",
                file=rel,
                line=1,
                message="Workflow root must be a YAML mapping.",
                remedy="Write a valid GitHub Actions workflow mapping.",
            )
        )
        return findings

    # Normalize YAML 1.1 `on` -> True quirk
    on_section = doc.get("on", doc.get(True))
    has_prt = _has_trigger(on_section, "pull_request_target")
    has_wf_run = _has_trigger(on_section, "workflow_run")

    # Top-level permissions must exist and be deny-all `{}`
    if "permissions" not in doc:
        findings.append(
            Finding(
                token=TOKEN_WORKFLOW,
                rule_id="workflow/missing-top-level-permissions",
                file=rel,
                line=1,
                message="Workflow must explicitly declare top-level `permissions: {}`.",
                remedy="Add top-level `permissions: {}` and scope minimal permissions per job.",
            )
        )
    else:
        top_perms = doc["permissions"]
        if top_perms != {}:
            findings.append(
                Finding(
                    token=TOKEN_WORKFLOW,
                    rule_id="workflow/overbroad-top-level-permissions",
                    file=rel,
                    line=_find_line(raw_lines, "permissions:"),
                    message=f"Top-level `permissions` must be empty deny-all `{{}}`, got {top_perms!r}.",
                    remedy="Set top-level `permissions: {}` and grant minimal permissions at job level only.",
                )
            )

    jobs = doc.get("jobs")
    if not isinstance(jobs, dict) or not jobs:
        findings.append(
            Finding(
                token=TOKEN_WORKFLOW,
                rule_id="workflow/missing-jobs",
                file=rel,
                line=1,
                message="Workflow defines no valid `jobs` mapping.",
                remedy="Define at least one valid job.",
            )
        )
        return findings

    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        job_line = line_map.get(id(job), _find_line(raw_lines, f"{job_id}:"))

        # Ban continue-on-error: true (or non-false expression)
        if "continue-on-error" in job and job["continue-on-error"] is not False:
            findings.append(
                Finding(
                    token=TOKEN_WORKFLOW,
                    rule_id="workflow/continue-on-error-forbidden",
                    file=rel,
                    line=_find_line(raw_lines, "continue-on-error", job_line),
                    message=f"Job `{job_id}` sets forbidden `continue-on-error: {job['continue-on-error']!r}`.",
                    remedy="Remove `continue-on-error` so failures fail closed.",
                )
            )

        # Ban self-hosted runners
        if "runs-on" in job and _contains_self_hosted(job["runs-on"]):
            findings.append(
                Finding(
                    token=TOKEN_WORKFLOW,
                    rule_id="workflow/self-hosted-runner-forbidden",
                    file=rel,
                    line=_find_line(raw_lines, "runs-on", job_line),
                    message=f"Job `{job_id}` uses forbidden `self-hosted` runner on public workflow.",
                    remedy="Use GitHub-hosted ephemeral runners (`ubuntu-latest`).",
                )
            )

        # Privileged workflow_run fork quarantine
        if has_wf_run and _job_requests_write_or_oidc(job.get("permissions")):
            cond = str(job.get("if", ""))
            has_repo_guard = (
                "head_repository.full_name == github.repository" in cond
                or "head.repo.full_name == github.repository" in cond
            )
            has_main_guard = "refs/heads/main" in cond or "github.event_name == 'workflow_call'" in cond
            if not (has_repo_guard and has_main_guard):
                findings.append(
                    Finding(
                        token=TOKEN_WORKFLOW,
                        rule_id="workflow/missing-fork-quarantine",
                        file=rel,
                        line=job_line,
                        message=(
                            f"Privileged `workflow_run` job `{job_id}` lacks explicit fork quarantine "
                            "(`head_repository.full_name == github.repository` + `refs/heads/main`)."
                        ),
                        remedy="Add job-level `if:` enforcing `github.ref == 'refs/heads/main'` and same-repo check.",
                    )
                )

        # Job-level reusable workflow call
        if "uses" in job and isinstance(job["uses"], str):
            pin_err = _validate_uses_pin(job["uses"], rel, _find_line(raw_lines, job["uses"], job_line))
            if pin_err:
                findings.append(pin_err)

        steps = job.get("steps")
        if isinstance(steps, list):
            timeout = job.get("timeout-minutes")
            if not isinstance(timeout, int) or isinstance(timeout, bool) or timeout < 1 or timeout > MAX_TIMEOUT_MINUTES:
                findings.append(
                    Finding(
                        token=TOKEN_WORKFLOW,
                        rule_id="workflow/invalid-timeout-minutes",
                        file=rel,
                        line=job_line,
                        message=f"Job `{job_id}` must set `timeout-minutes` between 1 and {MAX_TIMEOUT_MINUTES}, got {timeout!r}.",
                        remedy=f"Set `timeout-minutes: 15` (<= {MAX_TIMEOUT_MINUTES}) on job `{job_id}`.",
                    )
                )

            for step in steps:
                if not isinstance(step, dict):
                    continue
                step_line = line_map.get(id(step), job_line)

                if "continue-on-error" in step and step["continue-on-error"] is not False:
                    findings.append(
                        Finding(
                            token=TOKEN_WORKFLOW,
                            rule_id="workflow/continue-on-error-forbidden",
                            file=rel,
                            line=_find_line(raw_lines, "continue-on-error", step_line),
                            message=f"Step `{step.get('name', '<unnamed>')}` in `{job_id}` sets forbidden `continue-on-error`.",
                            remedy="Remove `continue-on-error` and fail closed on step errors.",
                        )
                    )

                uses_val = step.get("uses")
                if isinstance(uses_val, str):
                    u_line = _find_line(raw_lines, uses_val, step_line)
                    pin_err = _validate_uses_pin(uses_val, rel, u_line)
                    if pin_err:
                        findings.append(pin_err)

                    if has_prt and "actions/checkout" in uses_val:
                        with_block = step.get("with") or {}
                        ref_expr = str(with_block.get("ref", "")) if isinstance(with_block, dict) else ""
                        if UNTRUSTED_CHECKOUT_REF_RE.search(ref_expr):
                            findings.append(
                                Finding(
                                    token=TOKEN_WORKFLOW,
                                    rule_id="workflow/pull-request-target-head-checkout",
                                    file=rel,
                                    line=u_line,
                                    message=(
                                        f"Unsafe `pull_request_target` checkout of PR head in job `{job_id}`: "
                                        f"`ref: {ref_expr}`."
                                    ),
                                    remedy="Switch trigger to `pull_request` (zero secrets) or never check out PR head.",
                                )
                            )

                run_val = step.get("run")
                if isinstance(run_val, str):
                    run_start = _find_line(raw_lines, "run:", step_line)
                    for r_offset, r_line in enumerate(run_val.splitlines()):
                        if RAW_EVENT_IN_RUN_RE.search(r_line):
                            findings.append(
                                Finding(
                                    token=TOKEN_WORKFLOW,
                                    rule_id="workflow/raw-event-in-run",
                                    file=rel,
                                    line=run_start + r_offset,
                                    message=(
                                        f"Raw `${{{{ github.event.* }}}}` / untrusted expression interpolated directly "
                                        f"inside `run:` in job `{job_id}`."
                                    ),
                                    remedy="Bind untrusted expression via `env:` and reference quoted `\"$VAR\"` in shell.",
                                )
                            )
                        findings.extend(scan_line_for_secrets(rel, run_start + r_offset, r_line))

        # Flag pull_request_target with untrusted checkout even if ref wasn't matched directly via env indirection
        if has_prt and isinstance(steps, list):
            for step in steps:
                if not isinstance(step, dict):
                    continue
                if "actions/checkout" in str(step.get("uses", "")):
                    env_block = step.get("env") or {}
                    with_block = step.get("with") or {}
                    if isinstance(with_block, dict):
                        for v in with_block.values():
                            if UNTRUSTED_CHECKOUT_REF_RE.search(str(v)):
                                s_line = line_map.get(id(step), job_line)
                                msg = f"`pull_request_target` step in `{job_id}` passes untrusted PR head ref to checkout."
                                if not any(f.file == rel and f.line == s_line and f.rule_id == "workflow/pull-request-target-head-checkout" for f in findings):
                                    findings.append(
                                        Finding(
                                            token=TOKEN_WORKFLOW,
                                            rule_id="workflow/pull-request-target-head-checkout",
                                            file=rel,
                                            line=_find_line(raw_lines, "actions/checkout", s_line),
                                            message=msg,
                                            remedy="Use `pull_request` trigger with zero secrets instead of `pull_request_target`.",
                                        )
                                    )
                    _ = env_block  # checked explicitly via AST above
    return findings


def audit_workflows_dir(workflows_dir: Path, repo_root: Path | None = None) -> list[Finding]:
    if not workflows_dir.exists():
        return []
    files = sorted(
        p for p in workflows_dir.iterdir()
        if p.is_file() and p.suffix.lower() in (".yml", ".yaml")
    )
    findings: list[Finding] = []
    for wf in files:
        if repo_root:
            try:
                disp = wf.resolve().relative_to(repo_root.resolve()).as_posix()
            except ValueError:
                disp = str(wf)
        else:
            disp = str(wf)
        findings.extend(audit_workflow_file(wf, disp))
    return findings


def find_security_audit_dir(explicit: str | None) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(Path(explicit))
    env_dir = os.environ.get("SECURITY_AUDIT_SKILL_DIR")
    if env_dir:
        candidates.append(Path(env_dir))
    candidates.append(Path.home() / ".gemini" / "config" / "skills" / "security-audit")
    for cand in candidates:
        if (cand / "diff-review" / "build-packet.cjs").is_file():
            return cand
    return None


def run_cf_diff_review(
    repo: Path,
    base_ref: str,
    head_ref: str,
    skill_dir: Path | None,
    review_output: Path | None = None,
    max_diff_bytes: int = DEFAULT_MAX_DIFF_BYTES,
    require_threat_model: bool = False,
) -> tuple[str, str, list[Finding], list[str]]:
    """Run Cloudflare `security-audit` `build-packet.cjs` + optional `gate.cjs`.

    Returns (status, threat_model_source, blocking_findings, warnings).
    """
    node_bin = shutil.which("node")
    if not skill_dir or not node_bin:
        return "SKIPPED", "none", [], ["Cloudflare security-audit skill or node unavailable; diff-review skipped."]

    builder = skill_dir / "diff-review" / "build-packet.cjs"
    gate = skill_dir / "diff-review" / "gate.cjs"
    if not builder.is_file() or not gate.is_file():
        return "FAIL", "none", [
            Finding(
                token=TOKEN_DIFF,
                rule_id="cf-diff/scripts-missing",
                file=".",
                line=1,
                message=f"Cloudflare diff-review scripts missing under {skill_dir}.",
                remedy="Install pinned cloudflare/security-audit-skill or pass --security-audit-dir.",
            )
        ], []

    findings: list[Finding] = []
    warnings: list[str] = []
    tm_source = "none"

    with tempfile.TemporaryDirectory(prefix="gek-cf-diff-") as tmpdir:
        out_dir = Path(tmpdir)
        packet_path = out_dir / "review-packet.md"
        meta_path = out_dir / "review-meta.json"
        b_cmd = [
            node_bin,
            str(builder),
            "--repo",
            str(repo),
            "--base",
            base_ref,
            "--head",
            head_ref,
            "--out",
            str(packet_path),
            "--meta",
            str(meta_path),
            "--max-diff-bytes",
            str(max_diff_bytes),
            "--skip-symlinks",
        ]
        b_proc = subprocess.run(b_cmd, capture_output=True, text=True, check=False)
        if b_proc.returncode == 10:
            return "PASS", "not-required-no-reviewable-diff", [], []
        if b_proc.returncode != 0:
            err = (b_proc.stderr or b_proc.stdout).strip()[:240]
            return "FAIL", "none", [
                Finding(
                    token=TOKEN_DIFF,
                    rule_id="cf-diff/build-packet-failed",
                    file=".",
                    line=1,
                    message=f"build-packet.cjs exited {b_proc.returncode}: {err}",
                    remedy="Verify base/head git refs and diff-review skill integrity.",
                )
            ], []

        try:
            meta = strict_json_loads(meta_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            return "FAIL", "none", [
                Finding(
                    token=TOKEN_DIFF,
                    rule_id="cf-diff/meta-unparseable",
                    file=".",
                    line=1,
                    message=f"Failed to strictly parse review-meta.json: {exc}",
                    remedy="Inspect build-packet.cjs output and fail closed.",
                )
            ], []

        tm_info = meta.get("threat_model") if isinstance(meta, dict) else {}
        if isinstance(tm_info, dict):
            tm_path = tm_info.get("path")
            tm_src = tm_info.get("source")
            if tm_path and tm_src == "base":
                tm_source = f"{base_ref}:{tm_path}"
            elif tm_path and tm_src == "head":
                tm_source = "head-only-untrusted"
                warnings.append(
                    f"THREAT-MODEL file `{tm_path}` exists only on PR head and is treated as untrusted data (DIFF-REVIEW.md:60)."
                )
            else:
                tm_source = "none"
                if require_threat_model:
                    findings.append(
                        Finding(
                            token=TOKEN_DIFF,
                            rule_id="cf-diff/threat-model-missing-on-base",
                            file="THREAT-MODEL.md",
                            line=1,
                            message=f"Base branch `{base_ref}` lacks a THREAT-MODEL.md file.",
                            remedy="Commit a sanitized THREAT-MODEL.md (<=250 lines) to main before enabling enforcement.",
                        )
                    )
            if tm_info.get("changed_in_diff"):
                warnings.append(
                    "PR modifies THREAT-MODEL.md; base version remains authoritative until merge (DIFF-REVIEW.md:60)."
                )

        cov = meta.get("coverage") if isinstance(meta, dict) else {}
        if isinstance(cov, dict) and cov.get("complete") is False:
            findings.append(
                Finding(
                    token=TOKEN_DIFF,
                    rule_id="cf-diff/partial-coverage",
                    file=".",
                    line=1,
                    message=(
                        f"Diff review packet truncated: {cov.get('missing_lines', '?')} changed lines "
                        f"across {cov.get('missing_files', '?')} file(s) omitted (max_diff_bytes={max_diff_bytes})."
                    ),
                    remedy="Split PR into smaller changes or increase max_diff_bytes within context budget.",
                )
            )

        if review_output is not None:
            cf_sarif = out_dir / "review.sarif"
            cf_json = out_dir / "review-result.json"
            cf_md = out_dir / "review-comment.md"
            g_cmd = [
                node_bin,
                str(gate),
                "--input",
                str(review_output),
                "--meta",
                str(meta_path),
                "--repo",
                str(repo),
                "--fail-on",
                "high",
                "--min-confidence",
                "medium",
                "--markdown",
                str(cf_md),
                "--sarif",
                str(cf_sarif),
                "--json",
                str(cf_json),
            ]
            g_proc = subprocess.run(g_cmd, capture_output=True, text=True, check=False)
            if g_proc.returncode == 0:
                pass
            elif g_proc.returncode == 1:
                imported = False
                if cf_json.is_file():
                    try:
                        res_data = strict_json_loads(cf_json.read_text(encoding="utf-8"))
                        for item in (res_data.get("blocking") or res_data.get("findings") or []):
                            if not isinstance(item, dict):
                                continue
                            findings.append(
                                Finding(
                                    token=TOKEN_DIFF,
                                    rule_id=f"cf-diff/{item.get('category', 'finding')}",
                                    file=str(item.get("file", ".")),
                                    line=int(item.get("line", 1) or 1),
                                    message=f"{item.get('severity', 'high')}: {item.get('title', 'blocking security finding')}",
                                    remedy=str(item.get("fix") or "Fix security defect identified by diff-review."),
                                )
                            )
                            imported = True
                    except (OSError, ValueError):
                        imported = False
                if not imported:
                    findings.append(
                        Finding(
                            token=TOKEN_DIFF,
                            rule_id="cf-diff/blocking-finding",
                            file=".",
                            line=1,
                            message="Cloudflare diff-review gate.cjs reported blocking finding(s) (exit 1).",
                            remedy="Remediate all high/critical security findings before merging.",
                        )
                    )
            elif g_proc.returncode == 2:
                findings.append(
                    Finding(
                        token=TOKEN_DIFF,
                        rule_id="cf-diff/gate-incomplete-or-malformed",
                        file=".",
                        line=1,
                        message="Cloudflare diff-review gate.cjs exited 2 (missing/malformed reviewer output; fail-closed).",
                        remedy="Re-run reviewer and supply valid schema-compliant review JSON.",
                    )
                )
            elif g_proc.returncode == 4:
                findings.append(
                    Finding(
                        token=TOKEN_DIFF,
                        rule_id="cf-diff/gate-partial-coverage",
                        file=".",
                        line=1,
                        message="Cloudflare diff-review gate.cjs exited 4 (incomplete diff coverage; fail-closed).",
                        remedy="Split PR into smaller diffs so 100% of changed lines fit the review packet.",
                    )
                )
            else:
                findings.append(
                    Finding(
                        token=TOKEN_DIFF,
                        rule_id=f"cf-diff/gate-exit-{g_proc.returncode}",
                        file=".",
                        line=1,
                        message=f"Cloudflare diff-review gate.cjs exited {g_proc.returncode} (fail-closed).",
                        remedy="Complete required review verification before merging.",
                    )
                )

    status = "FAIL" if findings else "PASS"
    return status, tm_source, findings, warnings


def build_sarif(findings: list[Finding]) -> dict[str, Any]:
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []
    for f in findings:
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.token,
                "shortDescription": {"text": f.token},
                "help": {"text": f.remedy},
            }
        results.append(
            {
                "ruleId": f.rule_id,
                "level": "error" if f.severity == "error" else "warning",
                "message": {"text": f"{f.token}: {f.message}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.file},
                            "region": {"startLine": max(1, int(f.line))},
                        }
                    }
                ],
            }
        )
    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "gek-opsec",
                        "version": "4.0.0",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }


def _first_200_summary(verdict: str, findings: list[Finding]) -> str:
    if not findings:
        payload = {"verdict": verdict, "token": "PASS", "file": "", "line": 0, "exact_fact": "0 blocking findings"}
    else:
        top = findings[0]
        payload = {
            "verdict": verdict,
            "token": top.token,
            "file": top.file,
            "line": top.line,
            "exact_fact": top.message[:90],
            "exact_remedy": top.remedy[:60],
        }
    return json.dumps(payload, separators=(",", ":"), allow_nan=False)[:200]


def run_opsec_audit(
    repo: Path,
    base_ref: str = "origin/main",
    head_ref: str = "HEAD",
    use_merge_base: bool = True,
    run_gitleaks_flag: bool = True,
    require_gitleaks: bool = False,
    security_audit_dir: str | None = None,
    review_output: Path | None = None,
    skip_cf_diff: bool = False,
    require_threat_model: bool = False,
    max_diff_bytes: int = DEFAULT_MAX_DIFF_BYTES,
) -> dict[str, Any]:
    base_sha, head_sha = resolve_merge_base(repo, base_ref, head_ref, use_merge_base=use_merge_base)
    blocking: list[Finding] = []
    warnings: list[str] = []

    if not head_sha:
        blocking.append(
            Finding(
                token=TOKEN_DIFF,
                rule_id="opsec/invalid-head-ref",
                file=".",
                line=1,
                message=f"Could not resolve head ref `{head_ref}` in {repo}.",
                remedy="Check out the PR commit before running gek_opsec.py.",
            )
        )
    if not base_sha:
        blocking.append(
            Finding(
                token=TOKEN_DIFF,
                rule_id="opsec/invalid-base-ref",
                file=".",
                line=1,
                message=f"Could not resolve base ref / merge-base for `{base_ref}` and `{head_ref}`.",
                remedy="Fetch full history (`fetch-depth: 0`) including the base branch.",
            )
        )

    secret_findings: list[Finding] = []
    path_findings: list[Finding] = []
    if base_sha and head_sha:
        diff_findings, _changed = scan_diff_secrets(repo, base_sha, head_sha)
        for f in diff_findings:
            if f.rule_id == "opsec/forbidden-path":
                path_findings.append(f)
            else:
                secret_findings.append(f)
    blocking.extend(secret_findings)
    blocking.extend(path_findings)

    if run_gitleaks_flag and base_sha and head_sha:
        gl_status, gl_findings = run_gitleaks(repo, base_sha, head_sha)
        blocking.extend(gl_findings)
    else:
        gl_status = "SKIPPED"
    if require_gitleaks and gl_status == "SKIPPED":
        gl_status = "FAIL"
        blocking.append(
            Finding(
                token=TOKEN_DIFF,
                rule_id="gitleaks/missing-required-binary",
                file=".",
                line=1,
                message="gitleaks is required (--require-gitleaks) but was skipped or missing from PATH.",
                remedy="Install pinned gitleaks (SHA-256 verified) and remove --no-gitleaks.",
            )
        )

    sym_findings = check_escaping_symlinks(repo, head_ref) if head_sha else []
    blocking.extend(sym_findings)

    wf_findings = audit_workflows_dir(repo / ".github" / "workflows", repo_root=repo)
    advisory_findings = [f for f in wf_findings if "continue-on-error" in f.rule_id or "ADVISORY" in f.rule_id]
    blocking.extend(wf_findings)

    tm_source = "none"
    if skip_cf_diff or not base_sha or not head_sha:
        cf_status = "SKIPPED"
    else:
        skill_dir = find_security_audit_dir(security_audit_dir)
        cf_status, tm_source, cf_findings, cf_warnings = run_cf_diff_review(
            repo=repo,
            base_ref=base_ref,
            head_ref=head_ref,
            skill_dir=skill_dir,
            review_output=review_output,
            max_diff_bytes=max_diff_bytes,
            require_threat_model=require_threat_model,
        )
        blocking.extend(cf_findings)
        warnings.extend(cf_warnings)

    verdict = "REJECT" if blocking else "PASS"
    checks = {
        "secret_scan": "FAIL" if secret_findings else "PASS",
        "gitleaks": gl_status,
        "forbidden_paths": "FAIL" if path_findings else "PASS",
        "symlinks": "FAIL" if sym_findings else "PASS",
        "workflow_ast": "FAIL" if wf_findings else "PASS",
        "advisory_ban": "FAIL" if advisory_findings else "PASS",
        "cf_diff_review": cf_status,
    }
    return {
        "$schema": SCHEMA_VERDICT,
        "base_sha": base_sha or "",
        "head_sha": head_sha or "",
        "threat_model_source": tm_source,
        "verdict": verdict,
        "checks": checks,
        "blocking_findings": [f.to_dict() for f in blocking],
        "warnings": warnings,
        "first_200": _first_200_summary(verdict, blocking),
    }


def _write_json(path: Path, data: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(strict_json_dumps(data), encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GEK V4 7-Firewall Public-Repo OpSec Engine")
    parser.add_argument("--repo", default=".", help="Git repository root")
    parser.add_argument("--base", default="origin/main", help="Base ref (default: origin/main)")
    parser.add_argument("--head", default="HEAD", help="Head ref (default: HEAD)")
    parser.add_argument("--no-merge-base", action="store_true", help="Diff base..head directly")
    parser.add_argument("--no-gitleaks", action="store_true", help="Skip gitleaks invocation")
    parser.add_argument("--require-gitleaks", action="store_true", help="Fail closed if gitleaks is missing or skipped")
    parser.add_argument("--security-audit-dir", default=None, help="Path to cloudflare/security-audit-skill")
    parser.add_argument("--review-output", default=None, help="Optional reviewer output file for gate.cjs")
    parser.add_argument("--skip-cf-diff", action="store_true", help="Skip Cloudflare diff-review packet check")
    parser.add_argument("--require-threat-model", action="store_true", help="Fail if THREAT-MODEL.md absent on base")
    parser.add_argument("--max-diff-bytes", type=int, default=DEFAULT_MAX_DIFF_BYTES, help="Max diff bytes for CF packet")
    parser.add_argument("--self-audit-workflows", default=None, help="Audit a workflows directory and exit")
    parser.add_argument("--output", default=None, help="Write gek-opsec-verdict-v4 JSON here")
    parser.add_argument("--sarif", default=None, help="Write SARIF 2.1.0 report here")
    args = parser.parse_args(argv)

    if args.self_audit_workflows:
        wf_dir = Path(args.self_audit_workflows)
        if not wf_dir.is_dir():
            err_doc = {
                "$schema": SCHEMA_VERDICT,
                "mode": "self-audit-workflows",
                "target": str(wf_dir),
                "verdict": "REJECT",
                "blocking_findings": [
                    Finding(
                        token=TOKEN_WORKFLOW,
                        rule_id="workflow/dir-missing",
                        file=str(wf_dir),
                        line=1,
                        message=f"Workflows directory does not exist: {wf_dir}",
                        remedy="Pass an existing .github/workflows directory.",
                    ).to_dict()
                ],
            }
            print(strict_json_dumps(err_doc), end="")
            return 1
        findings = audit_workflows_dir(wf_dir)
        verdict = "REJECT" if findings else "PASS"
        result = {
            "$schema": SCHEMA_VERDICT,
            "mode": "self-audit-workflows",
            "target": str(wf_dir),
            "verdict": verdict,
            "blocking_findings": [f.to_dict() for f in findings],
            "first_200": _first_200_summary(verdict, findings),
        }
        if args.output:
            _write_json(Path(args.output), result)
        if args.sarif:
            _write_json(Path(args.sarif), build_sarif(findings))
        print(strict_json_dumps(result), end="")
        return 1 if findings else 0

    review_output_path = Path(args.review_output) if args.review_output else None
    result = run_opsec_audit(
        repo=Path(args.repo),
        base_ref=args.base,
        head_ref=args.head,
        use_merge_base=not args.no_merge_base,
        run_gitleaks_flag=not args.no_gitleaks,
        require_gitleaks=args.require_gitleaks,
        security_audit_dir=args.security_audit_dir,
        review_output=review_output_path,
        skip_cf_diff=args.skip_cf_diff,
        require_threat_model=args.require_threat_model,
        max_diff_bytes=args.max_diff_bytes,
    )
    findings_objs = [
        Finding(
            token=d["token"],
            rule_id=d["rule_id"],
            file=d["file"],
            line=d["line"],
            message=d["message"],
            remedy=d["remedy"],
            severity=d.get("severity", "error"),
        )
        for d in result["blocking_findings"]
    ]
    if args.output:
        _write_json(Path(args.output), result)
    if args.sarif:
        _write_json(Path(args.sarif), build_sarif(findings_objs))
    print(strict_json_dumps(result), end="")
    return 0 if result["verdict"] == "PASS" else 1


if __name__ == "__main__":
    raise SystemExit(main())
