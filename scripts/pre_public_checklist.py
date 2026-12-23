#!/usr/bin/env python3
"""20-Point Fail-Closed Pre-Public-Repo OpSec Launch Checklist.

Returns structured pure RFC 8259 JSON and exits 0 IFF all 20/20 controls PASS.
Reuses `gek_opsec` scanners directly (single source of truth).
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

SCRIPT_DIR = Path(__file__).resolve().parent
if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

import gek_opsec  # noqa: E402

SCHEMA = "pre-public-checklist-v1"

# Split private needles so scanning this file never triggers item #2.
PRIVATE_ID_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("local-bridge-port", re.compile(r"127\.0\.0\.1:" + r"87\d\d")),
    ("local-systemone-port", re.compile(r"(?:127\.0\.0\.1|localhost):" + r"8090\b")),
    ("workers-dev-url", re.compile(r"workers" + r"\.dev\b", re.IGNORECASE)),
    ("cf-account-prefix", re.compile("973c" + "234c", re.IGNORECASE)),
    ("private-handle", re.compile("crypto" + "forex", re.IGNORECASE)),
    ("private-hostname", re.compile("Leviathan" + "Local", re.IGNORECASE)),
)

REQUIRED_GITIGNORE_TOKENS = (".env", ".key", ".pem", ".token", ".sqlite", ".db")
LOCKED_CODEOWNERS_TOKENS = (".github", ".gek", "THREAT-MODEL.md", "@leviathan-devops")
UNSAFE_INSTALL_RE = re.compile(
    r"(?:\bnpm\s+install\b(?!.*--ignore-scripts)|\bbun\s+install\b(?!.*--frozen-lockfile)|\buv\s+sync\b(?!.*--frozen)|\bpip\s+install\b(?!.*(?:--require-hashes|--only-binary)))",
    re.IGNORECASE,
)


def _item(idx: int, name: str, passed: bool, evidence: str, remedy: str = "") -> dict[str, Any]:
    return {
        "id": idx,
        "name": name,
        "status": "PASS" if passed else "FAIL",
        "evidence": evidence[:300],
        "remedy": "" if passed else remedy[:240],
    }


def _git_tracked_files(repo: Path) -> list[str]:
    proc = subprocess.run(["git", "-C", str(repo), "ls-files", "-z"], capture_output=True, check=False)
    if proc.returncode != 0:
        return []
    return [p.decode("utf-8", errors="replace") for p in proc.stdout.split(b"\0") if p]


def _gh_api_json(endpoint: str) -> tuple[bool, Any]:
    gh_bin = shutil.which("gh")
    if not gh_bin:
        return False, "gh CLI not installed"
    proc = subprocess.run([gh_bin, "api", endpoint], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        return False, (proc.stderr or proc.stdout).strip()[:200]
    try:
        return True, gek_opsec.strict_json_loads(proc.stdout)
    except ValueError as exc:
        return False, f"invalid JSON from gh api: {exc}"


def evaluate_checklist(
    repo: Path,
    gh_repo: str | None = None,
    receipt: dict[str, Any] | None = None,
    security_audit_dir: str | None = None,
) -> dict[str, Any]:
    receipt = receipt or {}
    items: list[dict[str, Any]] = []
    tracked = _git_tracked_files(repo)

    # 1. Full-history secret sweep (gitleaks)
    gl_status, gl_findings = gek_opsec.run_gitleaks(repo, None, None, full_history=True)
    if gl_status == "PASS":
        items.append(_item(1, "Full-History Secret Sweep", True, "gitleaks detect full history: 0 leaks"))
    else:
        items.append(
            _item(
                1,
                "Full-History Secret Sweep",
                False,
                f"gitleaks status={gl_status}, findings={len(gl_findings)}",
                "Install gitleaks and purge/rotate all secrets across full git history.",
            )
        )

    # 2. Zero private hostnames / IPs / account IDs in tracked files
    private_hits: list[str] = []
    for rel in tracked:
        if rel == "scripts/pre_public_checklist.py":
            continue
        fp = repo / rel
        if not fp.is_file():
            continue
        raw = fp.read_bytes()
        if b"\0" in raw[:4096]:
            continue
        txt = raw.decode("utf-8", errors="replace")
        for label, pat in PRIVATE_ID_PATTERNS:
            if pat.search(txt):
                private_hits.append(f"{rel}:{label}")
    items.append(
        _item(
            2,
            "Zero Private Hostnames / IPs / Account IDs",
            not private_hits,
            "0 matches across tracked files" if not private_hits else f"hits={private_hits[:8]}",
            "Replace private hostnames, worker URLs, local ports, and account IDs with env/vars.",
        )
    )

    # 3. Zero secret files tracked & .gitignore covers mandatory patterns
    bad_tracked = gek_opsec.check_forbidden_paths(tracked)
    gi_path = repo / ".gitignore"
    gi_text = gi_path.read_text(encoding="utf-8") if gi_path.is_file() else ""
    missing_gi = [tok for tok in REQUIRED_GITIGNORE_TOKENS if tok not in gi_text]
    ok_3 = not bad_tracked and gi_path.is_file() and not missing_gi
    items.append(
        _item(
            3,
            "Zero Secret Files Tracked & .gitignore Coverage",
            ok_3,
            "all patterns in .gitignore, 0 forbidden tracked files"
            if ok_3
            else f"bad_tracked={len(bad_tracked)} missing_gitignore={missing_gi}",
            "Untrack forbidden files and add .env*, *.key, *.pem, *.token, *.sqlite, *.db to .gitignore.",
        )
    )

    # 4. GitHub Secret Scanning + Push Protection ON
    if gh_repo:
        ok_api, data = _gh_api_json(f"repos/{gh_repo}")
        sa = data.get("security_and_analysis", {}) if ok_api and isinstance(data, dict) else {}
        ss = (sa.get("secret_scanning") or {}).get("status")
        pp = (sa.get("secret_scanning_push_protection") or {}).get("status")
        ok_4 = ok_api and ss == "enabled" and pp == "enabled"
        ev_4 = f"secret_scanning={ss}, push_protection={pp}" if ok_api else str(data)
    elif isinstance(receipt.get("github_secret_scanning"), dict):
        rs = receipt["github_secret_scanning"]
        ok_4 = rs.get("secret_scanning") == "enabled" and rs.get("push_protection") == "enabled"
        ev_4 = f"receipt: secret_scanning={rs.get('secret_scanning')}, push_protection={rs.get('push_protection')}"
    else:
        ok_4 = False
        ev_4 = "needs_live_gh: pass --gh-repo owner/name or verified --receipt"
    items.append(
        _item(
            4,
            "GitHub Secret Scanning + Push Protection ON",
            ok_4,
            ev_4,
            "Enable Secret Scanning and Push Protection in repo Code Security settings.",
        )
    )

    # Workflow findings reused for items 5..11
    wf_dir = repo / ".github" / "workflows"
    wf_files = sorted(p for p in wf_dir.iterdir() if p.is_file() and p.suffix.lower() in (".yml", ".yaml")) if wf_dir.is_dir() else []
    wf_findings = gek_opsec.audit_workflows_dir(wf_dir, repo_root=repo) if wf_dir.is_dir() else []
    has_wfs = bool(wf_files)

    def _wf_check(idx: int, title: str, rule_substrings: tuple[str, ...], remedy: str) -> None:
        if not has_wfs:
            items.append(_item(idx, title, False, "no .github/workflows/*.yml found", "Add SHA-pinned workflows."))
            return
        hits = [f for f in wf_findings if any(s in f.rule_id for s in rule_substrings)]
        items.append(
            _item(
                idx,
                title,
                not hits,
                f"0 violations across {len(wf_files)} workflow(s)" if not hits else f"{hits[0].file}:{hits[0].line} {hits[0].rule_id}",
                remedy,
            )
        )

    # 5..11 workflow checks
    _wf_check(5, "Zero Self-Hosted Runners on Public PRs", ("self-hosted",), "Use `ubuntu-latest` hosted runners.")
    _wf_check(6, "Zero Unsafe pull_request_target Head Checkouts", ("pull-request-target",), "Use `pull_request` trigger with 0 secrets.")
    _wf_check(7, "All Third-Party Actions Pinned to 40-Hex SHA", ("mutable-action-ref", "unpinned-docker-action", "malformed-uses", "local-action-escape"), "Pin every `uses:` to a 40-hex commit SHA.")
    _wf_check(8, "Zero Raw github.event.* in run:", ("raw-event-in-run",), "Pass event fields through `env:` and quote `\"$VAR\"`.")
    _wf_check(9, "Minimal Top-Level permissions: {}", ("missing-top-level-permissions", "overbroad-top-level-permissions"), "Declare top-level `permissions: {}` in every workflow.")
    _wf_check(10, "Explicit timeout-minutes <= 20 on Every Job", ("invalid-timeout-minutes",), "Set `timeout-minutes: <=20` on every runnable job.")
    _wf_check(11, "Fork Quarantine on Privileged Jobs", ("missing-fork-quarantine",), "Guard privileged `workflow_run` jobs with `head_repository.full_name == github.repository` and `refs/heads/main`.")

    # 12. CODEOWNERS locks governance paths
    co_path = repo / ".github" / "CODEOWNERS"
    co_text = co_path.read_text(encoding="utf-8") if co_path.is_file() else ""
    missing_co = [tok for tok in LOCKED_CODEOWNERS_TOKENS if tok not in co_text]
    ok_12 = co_path.is_file() and not missing_co
    items.append(
        _item(
            12,
            "CODEOWNERS Locks Governance Paths",
            ok_12,
            "CODEOWNERS locks .github, .gek, THREAT-MODEL.md to @leviathan-devops" if ok_12 else f"missing={missing_co}",
            "Add .github/CODEOWNERS locking .github/**, .gek/**, THREAT-MODEL.md to @leviathan-devops.",
        )
    )

    # 13. THREAT-MODEL.md sanitized & reviewed
    tm_path = repo / "THREAT-MODEL.md"
    if not tm_path.is_file():
        items.append(_item(13, "THREAT-MODEL.md Sanitized & Reviewed", False, "THREAT-MODEL.md missing", "Add THREAT-MODEL.md (<=250 lines, threat-model-format: 1)."))
    else:
        tm_text = tm_path.read_text(encoding="utf-8")
        tm_lines = tm_text.splitlines()
        tm_priv = [lbl for lbl, pat in PRIVATE_ID_PATTERNS if pat.search(tm_text)]
        has_assumed = "(assumed)" in tm_text.lower()
        has_fmt = "threat-model-format: 1" in tm_text
        ok_13 = len(tm_lines) <= 250 and has_fmt and not has_assumed and not tm_priv
        items.append(
            _item(
                13,
                "THREAT-MODEL.md Sanitized & Reviewed",
                ok_13,
                f"lines={len(tm_lines)}, format_v1={has_fmt}, assumed={has_assumed}, private_hits={tm_priv}",
                "Keep THREAT-MODEL.md <=250 lines with threat-model-format: 1, zero (assumed), zero private IDs.",
            )
        )

    # 14 & 15. Rulesets sealed-main (+Merge Queue) and opsec-push-rules
    def _check_ruleset(idx: int, name: str, required_name: str, need_mq: bool) -> None:
        if gh_repo:
            ok_api, rulesets = _gh_api_json(f"repos/{gh_repo}/rulesets")
            if ok_api and isinstance(rulesets, list):
                match = next((r for r in rulesets if isinstance(r, dict) and r.get("name") == required_name and r.get("enforcement") == "active"), None)
                if match and need_mq:
                    ok_d, detail = _gh_api_json(f"repos/{gh_repo}/rulesets/{match.get('id')}")
                    rules = detail.get("rules", []) if ok_d and isinstance(detail, dict) else []
                    has_mq = any(isinstance(r, dict) and r.get("type") == "merge_queue" for r in rules)
                    items.append(_item(idx, name, ok_d and has_mq, f"active id={match.get('id')} merge_queue={has_mq}", "Enable merge_queue rule in sealed-main ruleset."))
                    return
                items.append(_item(idx, name, bool(match), f"active={bool(match)}", f"Provision active `{required_name}` ruleset via gh api."))
                return
            items.append(_item(idx, name, False, f"gh api error: {rulesets}", f"Provision `{required_name}` ruleset via gh api."))
            return
        rs_receipt = receipt.get("rulesets") if isinstance(receipt.get("rulesets"), dict) else {}
        if rs_receipt.get(required_name) == "active":
            items.append(_item(idx, name, True, f"receipt confirms `{required_name}` active"))
        else:
            local_manifest = repo / "rulesets" / f"{required_name}.json"
            items.append(
                _item(
                    idx,
                    name,
                    False,
                    f"needs_live_gh (local_manifest={local_manifest.is_file()})",
                    f"Apply rulesets/{required_name}.json via gh api and pass --gh-repo or --receipt.",
                )
            )

    _check_ruleset(14, "Ruleset sealed-main Active + Merge Queue ON", "sealed-main", True)
    _check_ruleset(15, "Ruleset opsec-push-rules Active Repo-Wide", "opsec-push-rules", False)

    # 16. Zero escaping tracked symlinks
    sym_findings = gek_opsec.check_escaping_symlinks(repo, "HEAD")
    items.append(
        _item(
            16,
            "Zero Escaping Tracked Symlinks (mode 120000)",
            not sym_findings,
            "0 escaping symlinks" if not sym_findings else f"{sym_findings[0].file}: {sym_findings[0].message}",
            "Remove tracked mode 120000 symlinks escaping the repository root.",
        )
    )

    # 17. Frozen lockfile / --ignore-scripts / pinned CI installs
    bad_installs: list[str] = []
    for wf in wf_files:
        for lno, line in enumerate(wf.read_text(encoding="utf-8").splitlines(), start=1):
            stripped = line.strip()
            if stripped.startswith("#"):
                continue
            if UNSAFE_INSTALL_RE.search(stripped):
                bad_installs.append(f"{wf.name}:{lno}")
    items.append(
        _item(
            17,
            "Frozen Lockfile + --ignore-scripts CI Installs",
            not bad_installs,
            "0 unpinned/unsafe install commands in workflows" if not bad_installs else f"unsafe={bad_installs}",
            "Use npm ci --ignore-scripts, bun install --frozen-lockfile, uv sync --frozen, or pip --require-hashes/--only-binary.",
        )
    )

    # 18. OIDC exact non-wildcard claims verified
    oidc_r = receipt.get("oidc_claims_verified") is True
    items.append(
        _item(
            18,
            "OIDC Exact Non-Wildcard Claims Verified",
            oidc_r,
            "receipt verified fork JWT 403 & main JWT 200" if oidc_r else "needs_live_receipt: oidc_claims_verified != true",
            "Run Edge OIDC negative test (fork JWT -> 403, main JWT -> 200) and attach receipt.",
        )
    )

    # 19. HMAC-SHA256 webhook secret configured & verified
    hmac_r = receipt.get("webhook_hmac_verified") is True
    items.append(
        _item(
            19,
            "HMAC-SHA256 Webhook Secret Configured & Verified",
            hmac_r,
            "receipt verified bogus HMAC -> 401" if hmac_r else "needs_live_receipt: webhook_hmac_verified != true",
            "Configure webhook secret and record live bogus-signature HTTP 401 probe receipt.",
        )
    )

    # 20. Cloudflare security-audit baseline dry-run completed
    skill_dir = gek_opsec.find_security_audit_dir(security_audit_dir)
    if skill_dir and gek_opsec.resolve_commit_sha(repo, "HEAD") and gek_opsec.resolve_commit_sha(repo, "main"):
        status_20, tm_20, f_20, _w_20 = gek_opsec.run_cf_diff_review(
            repo=repo,
            base_ref="main",
            head_ref="HEAD",
            skill_dir=skill_dir,
            review_output=None,
        )
        ok_20 = status_20 == "PASS" and not f_20
        ev_20 = f"cf_diff_review={status_20} threat_model={tm_20}"
    elif receipt.get("cf_security_audit_baseline") == "PASS":
        ok_20 = True
        ev_20 = "receipt confirms Cloudflare security-audit baseline PASS"
    else:
        ok_20 = False
        ev_20 = "needs Cloudflare security-audit dry-run (skill dir or base ref missing)"
    items.append(
        _item(
            20,
            "Cloudflare security-audit Baseline Run Completed",
            ok_20,
            ev_20,
            "Run cloudflare/security-audit-skill diff-review baseline and resolve High/Critical findings.",
        )
    )

    score = sum(1 for it in items if it["status"] == "PASS")
    return {
        "$schema": SCHEMA,
        "repo": str(repo),
        "score": score,
        "total": 20,
        "passed": score == 20 and len(items) == 20,
        "items": items,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="20-point pre-public-repo OpSec launch checklist")
    parser.add_argument("--repo", default=".", help="Path to target git repository")
    parser.add_argument("--gh-repo", default=None, help="Optional GitHub repo owner/name for live gh api checks")
    parser.add_argument("--receipt", default=None, help="Optional strict JSON receipt for live remote checks")
    parser.add_argument("--security-audit-dir", default=None, help="Path to cloudflare/security-audit-skill")
    parser.add_argument("--output", default=None, help="Write JSON checklist report to path")
    args = parser.parse_args(argv)

    receipt_data: dict[str, Any] = {}
    if args.receipt:
        receipt_path = Path(args.receipt)
        try:
            loaded = gek_opsec.strict_json_loads(receipt_path.read_text(encoding="utf-8"))
        except (OSError, ValueError) as exc:
            err = {"$schema": SCHEMA, "score": 0, "total": 20, "passed": False, "error": f"invalid receipt: {exc}", "items": []}
            print(gek_opsec.strict_json_dumps(err), end="")
            return 1
        if not isinstance(loaded, dict):
            err = {"$schema": SCHEMA, "score": 0, "total": 20, "passed": False, "error": "receipt must be JSON object", "items": []}
            print(gek_opsec.strict_json_dumps(err), end="")
            return 1
        receipt_data = loaded

    report = evaluate_checklist(
        repo=Path(args.repo),
        gh_repo=args.gh_repo,
        receipt=receipt_data,
        security_audit_dir=args.security_audit_dir,
    )
    if args.output:
        out_path = Path(args.output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(gek_opsec.strict_json_dumps(report), encoding="utf-8")
    print(gek_opsec.strict_json_dumps(report), end="")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
