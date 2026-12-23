"""Plane L4 Pure-JSON Git Notes Event Bus (refs/notes/jesl-verdict) & Plateau Guard."""

from __future__ import annotations

import argparse
import hashlib
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from gek_v4 import GEK_VERSION, GekError, REFUSAL_TOKEN_SET, SCHEMAS
from gek_v4.strict_reader import assert_no_yaml_forbidden, dump_strict_json, parse_strict_json, read_strict_json_file

NOTES_REF = "refs/notes/jesl-verdict"
TEMP_REMOTE_NOTES_REF = "refs/notes/jesl-verdict-remote"
MAX_KICKBACK_ROUNDS = 3
PLATEAU_IDENTICAL_GAP_LIMIT = 2
GAP_FP_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
COMMIT_SHA_RE = re.compile(r"^[0-9a-f]{40}(?:[0-9a-f]{24})?$")
VALID_VERDICTS = frozenset({"PASS", "FLAG", "REJECT"})
VALID_ROUTE_TARGETS = frozenset({"none", "worker-kickback", "thanatos-fasb", "bridge-guardian", "senior-escalate"})


def compute_gap_fingerprint(token: str, file: str, line: int, exact_fact: str = "") -> str:
    """Deterministic SHA-256 fingerprint identifying an identical recurring gap."""
    norm = f"{token.strip()}|{file.replace(chr(92), '/').strip()}|{max(0, int(line))}|{' '.join((exact_fact or '').split())}"
    return f"sha256:{hashlib.sha256(norm.encode('utf-8')).hexdigest()}"


def validate_jesl_note(note: dict[str, Any]) -> dict[str, Any]:
    """Validate pure RFC 8259 jesl-git-note-v1 payload schema."""
    if not isinstance(note, dict):
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            "JESL_NOTE_SCHEMA_REJECTED: note must be a JSON object",
            "Emit a valid jesl-git-note-v1 JSON object.",
            file=NOTES_REF,
            line=1,
        )
    if note.get("$schema") != SCHEMAS["jesl_git_note"]:
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"JESL_NOTE_SCHEMA_REJECTED: $schema must be {SCHEMAS['jesl_git_note']!r}",
            "Set $schema to jesl-git-note-v1.",
            file=NOTES_REF,
            line=1,
        )
    verdict = note.get("verdict")
    if verdict not in VALID_VERDICTS:
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"JESL_NOTE_SCHEMA_REJECTED: invalid verdict {verdict!r}",
            "Use PASS, FLAG, or REJECT.",
            file=NOTES_REF,
            line=1,
        )
    token = str(note.get("token") or "")
    if verdict == "REJECT" and token not in REFUSAL_TOKEN_SET:
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"JESL_NOTE_SCHEMA_REJECTED: unknown refusal token {token!r}",
            "Use one of the 15 canonical GEK_* refusal tokens.",
            file=NOTES_REF,
            line=1,
        )
    rnd = note.get("round")
    if isinstance(rnd, bool) or not isinstance(rnd, int) or rnd < 1:
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"JESL_NOTE_SCHEMA_REJECTED: round must be integer >= 1 (got {rnd!r})",
            "Provide positive integer round.",
            file=NOTES_REF,
            line=1,
        )
    gap_fp = str(note.get("gap_fingerprint") or "")
    if verdict == "REJECT" and not GAP_FP_RE.match(gap_fp):
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"JESL_NOTE_SCHEMA_REJECTED: invalid gap_fingerprint {gap_fp!r}",
            "Use sha256:<64-hex> gap_fingerprint.",
            file=NOTES_REF,
            line=1,
        )
    route = str(note.get("route_target") or "none")
    if route not in VALID_ROUTE_TARGETS:
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"JESL_NOTE_SCHEMA_REJECTED: invalid route_target {route!r}",
            f"Use one of {sorted(VALID_ROUTE_TARGETS)}.",
            file=NOTES_REF,
            line=1,
        )
    rendered = dump_strict_json(note, sort_keys=True)
    assert_no_yaml_forbidden("verdict.jesl.json", rendered)
    return parse_strict_json(rendered, source="verdict.jesl.json")


def evaluate_kickback_plateau(
    prior_notes: list[dict[str, Any]],
    *,
    verdict: str,
    token: str,
    file: str,
    line: int,
    exact_fact: str = "",
    remedy: str = "",
    decision_id: str | None = None,
    gap_fingerprint: str | None = None,
) -> dict[str, Any]:
    """Compute next round, detect 3-round / 2x identical gap plateau, and build jesl-git-note-v1."""
    prior_rejects = [n for n in prior_notes if isinstance(n, dict) and n.get("verdict") == "REJECT"]
    if verdict == "PASS":
        return validate_jesl_note(
            {
                "$schema": SCHEMAS["jesl_git_note"],
                "gek_version": GEK_VERSION,
                "verdict": "PASS",
                "token": "NONE",
                "decision_id": decision_id,
                "round": max(1, len(prior_rejects) + 1),
                "gap_fingerprint": "",
                "file": file or "",
                "line": max(0, int(line)),
                "remedy": "",
                "route_target": "none",
            }
        )
    if verdict == "FLAG":
        fp = gap_fingerprint or compute_gap_fingerprint(token, file, line, exact_fact)
        return validate_jesl_note(
            {
                "$schema": SCHEMAS["jesl_git_note"],
                "gek_version": GEK_VERSION,
                "verdict": "FLAG",
                "token": token,
                "decision_id": decision_id,
                "round": max(1, len(prior_rejects) + 1),
                "gap_fingerprint": fp,
                "file": file or "",
                "line": max(0, int(line)),
                "remedy": remedy,
                "route_target": "bridge-guardian",
            }
        )

    prior_max_round = max((int(n.get("round", 0)) for n in prior_rejects), default=0)
    next_round = max(len(prior_rejects), prior_max_round) + 1
    fp = gap_fingerprint or compute_gap_fingerprint(token, file, line, exact_fact)
    prior_same = sum(1 for n in prior_rejects if str(n.get("gap_fingerprint") or "") == fp)
    gap_hits = prior_same + 1

    if next_round > MAX_KICKBACK_ROUNDS or gap_hits >= PLATEAU_IDENTICAL_GAP_LIMIT:
        reason = (
            f"Identical gap_fingerprint hit {gap_hits}x"
            if gap_hits >= PLATEAU_IDENTICAL_GAP_LIMIT
            else f"Kickback round {next_round} exceeded cap {MAX_KICKBACK_ROUNDS}"
        )
        return validate_jesl_note(
            {
                "$schema": SCHEMAS["jesl_git_note"],
                "gek_version": GEK_VERSION,
                "verdict": "REJECT",
                "token": "GEK_PLATEAU_STOP_ESCALATE",
                "decision_id": decision_id,
                "round": next_round,
                "gap_fingerprint": fp,
                "file": file or "<plateau>",
                "line": max(0, int(line)),
                "remedy": f"{reason}; halt auto-loop and escalate 1-card issue to P5 senior. Original: {token} - {remedy}",
                "route_target": "senior-escalate",
            }
        )

    route = "worker-kickback" if next_round == 1 else "thanatos-fasb"
    return validate_jesl_note(
        {
            "$schema": SCHEMAS["jesl_git_note"],
            "gek_version": GEK_VERSION,
            "verdict": "REJECT",
            "token": token,
            "decision_id": decision_id,
            "round": next_round,
            "gap_fingerprint": fp,
            "file": file or "<unknown>",
            "line": max(0, int(line)),
            "remedy": remedy,
            "route_target": route,
        }
    )


def _git(repo_root: Path, args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["git", *args],
        cwd=str(repo_root),
        capture_output=True,
        text=True,
        check=False,
    )


def _validate_commit_sha(sha: str) -> str:
    clean = (sha or "").strip().lower()
    if not COMMIT_SHA_RE.match(clean):
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"Expected full commit SHA, got {sha!r}",
            "Pass full 40-hex (or 64-hex) commit SHA.",
            file=NOTES_REF,
            line=1,
        )
    return clean


def read_verdict_note(repo_root: Path, commit_sha: str, *, notes_ref: str = NOTES_REF) -> dict[str, Any] | None:
    """Read and strict-parse a jesl-git-note-v1 attached to commit_sha."""
    sha = _validate_commit_sha(commit_sha)
    proc = _git(repo_root, ["notes", f"--ref={notes_ref}", "show", sha])
    if proc.returncode != 0:
        return None
    raw = proc.stdout.strip()
    if not raw:
        return None
    note = parse_strict_json(raw, source=f"{notes_ref}:{sha[:12]}")
    return validate_jesl_note(note)


def list_pr_verdict_notes(
    repo_root: Path,
    base_commit: str,
    head_commit: str,
    *,
    notes_ref: str = NOTES_REF,
) -> list[dict[str, Any]]:
    """Return ordered jesl-git-note-v1 entries across base_commit..head_commit."""
    base_sha = _validate_commit_sha(base_commit)
    head_sha = _validate_commit_sha(head_commit)
    proc = _git(repo_root, ["rev-list", "--reverse", f"{base_sha}..{head_sha}"])
    if proc.returncode != 0:
        raise GekError(
            "GEK_OPSEC_DIFF_FINDING",
            f"Unable to walk commit range {base_sha[:12]}..{head_sha[:12]}",
            "Fetch full history before evaluating plateau state.",
            file=NOTES_REF,
            line=1,
        )
    notes: list[dict[str, Any]] = []
    for line in proc.stdout.splitlines():
        csha = line.strip().lower()
        if not csha:
            continue
        item = read_verdict_note(repo_root, csha, notes_ref=notes_ref)
        if item is not None:
            notes.append(item)
    return notes


def _reconcile_same_sha_note(repo_root: Path, sha: str, desired_json: str, notes_ref: str) -> None:
    shown = _git(repo_root, ["notes", f"--ref={notes_ref}", "show", sha])
    if shown.returncode != 0:
        _git(repo_root, ["notes", f"--ref={notes_ref}", "add", "-f", "-m", desired_json, sha])
        return
    try:
        parse_strict_json(shown.stdout.strip(), source=f"{notes_ref}:{sha[:12]}")
    except GekError:
        # cat_sort_uniq concatenated two JSON lines on the exact same SHA; keep latest valid JSON note.
        add_proc = _git(repo_root, ["notes", f"--ref={notes_ref}", "add", "-f", "-m", desired_json, sha])
        if add_proc.returncode != 0:
            raise GekError(
                "GEK_JSON_STRICT_REJECT",
                f"Failed to reconcile colliding note on {sha[:12]}: {add_proc.stderr.strip()}",
                "Inspect refs/notes/jesl-verdict and retry.",
                file=notes_ref,
                line=1,
            )


def write_verdict_note(
    repo_root: Path,
    head_sha: str,
    note: dict[str, Any],
    *,
    notes_ref: str = NOTES_REF,
    remote: str | None = None,
    max_retries: int = 6,
) -> dict[str, Any]:
    """Write pure RFC 8259 JSON note to refs/notes/jesl-verdict with 6x atomic cat_sort_uniq push retry."""
    sha = _validate_commit_sha(head_sha)
    validated = validate_jesl_note(note)
    payload = dump_strict_json(validated, sort_keys=True)

    add_proc = _git(repo_root, ["notes", f"--ref={notes_ref}", "add", "-f", "-m", payload, sha])
    if add_proc.returncode != 0:
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"git notes add failed (rc={add_proc.returncode}): {add_proc.stderr.strip()}",
            "Verify repository write permissions and commit SHA.",
            file=notes_ref,
            line=1,
        )

    if not remote:
        return validated

    # Best-effort pre-fetch & merge existing remote notes to avoid attempt-1 collisions on fresh clones.
    pref_proc = _git(repo_root, ["fetch", "--no-tags", remote, f"{notes_ref}:{TEMP_REMOTE_NOTES_REF}"])
    if pref_proc.returncode == 0:
        pm_proc = _git(repo_root, ["notes", f"--ref={notes_ref}", "merge", "-s", "cat_sort_uniq", TEMP_REMOTE_NOTES_REF])
        _git(repo_root, ["update-ref", "-d", TEMP_REMOTE_NOTES_REF])
        if pm_proc.returncode == 0:
            _reconcile_same_sha_note(repo_root, sha, payload, notes_ref)

    last_err = ""
    retries = max(1, max_retries)
    for _attempt in range(1, retries + 1):
        push_proc = _git(repo_root, ["push", remote, f"{notes_ref}:{notes_ref}"])
        if push_proc.returncode == 0:
            return validated
        last_err = push_proc.stderr.strip()

        if _attempt < retries:
            time.sleep(0.25 * _attempt)

        fetch_proc = _git(repo_root, ["fetch", "--no-tags", remote, f"{notes_ref}:{TEMP_REMOTE_NOTES_REF}"])
        if fetch_proc.returncode != 0:
            last_err = fetch_proc.stderr.strip()
            continue

        merge_proc = _git(repo_root, ["notes", f"--ref={notes_ref}", "merge", "-s", "cat_sort_uniq", TEMP_REMOTE_NOTES_REF])
        _git(repo_root, ["update-ref", "-d", TEMP_REMOTE_NOTES_REF])
        if merge_proc.returncode != 0:
            last_err = merge_proc.stderr.strip()
            continue
        _reconcile_same_sha_note(repo_root, sha, payload, notes_ref)

    raise GekError(
        "GEK_JUDGE_UNAVAILABLE",
        f"JESL_NOTE_PUSH_CONFLICT after {retries} cat_sort_uniq retries: {last_err[:120]}",
        "Retry verdict bus push under serialized concurrency group.",
        file=notes_ref,
        line=1,
    )


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="GEK V4 pure-JSON refs/notes/jesl-verdict event bus")
    parser.add_argument("--repo", default=".", help="Path to git repository root")
    parser.add_argument("--sha", required=True, help="Target full 40-hex commit SHA")
    parser.add_argument("--verdict-json", default="", help="Input verdict/note JSON path to write")
    parser.add_argument("--prior-range", default="", help="Optional base..head range for plateau calculation")
    parser.add_argument("--remote", default="", help="Optional git remote for 3x atomic cat_sort_uniq push")
    parser.add_argument("--read", action="store_true", help="Read existing note for --sha")
    args = parser.parse_args(argv)

    repo_root = Path(args.repo)
    try:
        if args.read:
            note = read_verdict_note(repo_root, args.sha)
            if note is None:
                return 1
            sys.stdout.write(dump_strict_json(note, indent=2) + "\n")
            return 0

        if not args.verdict_json:
            raise GekError(
                "GEK_JSON_STRICT_REJECT",
                "Pass --verdict-json <path> or --read",
                "Provide verdict JSON file to record on refs/notes/jesl-verdict.",
                file=NOTES_REF,
                line=1,
            )
        raw = read_strict_json_file(args.verdict_json)
        if raw.get("$schema") == SCHEMAS["jesl_git_note"]:
            note_obj = validate_jesl_note(raw)
        else:
            prior_notes: list[dict[str, Any]] = []
            if args.prior_range and ".." in args.prior_range:
                base_s, head_s = args.prior_range.split("..", 1)
                prior_notes = list_pr_verdict_notes(repo_root, base_s, head_s)
            findings = raw.get("findings") or []
            lead = findings[0] if findings and isinstance(findings[0], dict) else {}
            note_obj = evaluate_kickback_plateau(
                prior_notes,
                verdict=str(raw.get("verdict") or "REJECT"),
                token=str(lead.get("token") or raw.get("token") or "GEK_JUDGE_UNAVAILABLE"),
                file=str(lead.get("file") or ""),
                line=int(lead.get("line") or 0),
                exact_fact=str(lead.get("exact_fact") or ""),
                remedy=str(lead.get("exact_remedy") or ""),
                decision_id=lead.get("decision_id"),
                gap_fingerprint=raw.get("gap_fingerprint") or None,
            )
        written = write_verdict_note(repo_root, args.sha, note_obj, remote=args.remote or None)
    except GekError as exc:
        sys.stdout.write(exc.to_lead_json() + "\n")
        return 1

    sys.stdout.write(dump_strict_json(written, indent=2) + "\n")
    return 0 if written["token"] != "GEK_PLATEAU_STOP_ESCALATE" else 2


if __name__ == "__main__":
    raise SystemExit(main())
