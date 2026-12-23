"""Plane L4 Universal 6-File Repo Seed Stamper for every factory repository."""

from __future__ import annotations

import argparse
import hashlib
import re
import sys
from pathlib import Path
from typing import Any

from gek_v4 import GekError, SCHEMAS
from gek_v4.strict_reader import dump_strict_json

HEX40_RE = re.compile(r"^[0-9a-f]{40}\Z")
HEX64_RE = re.compile(r"^[0-9a-f]{64}\Z")
REPO_SLUG_RE = re.compile(r"^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+\Z")
OWNER_HANDLE_RE = re.compile(r"^@?[A-Za-z0-9][A-Za-z0-9-]{0,38}\Z")
EDGE_URL_RE = re.compile(
    r"^https://[A-Za-z0-9.-]+(?::[0-9]{1,5})?(?:/[A-Za-z0-9._~:/?#\[\]@!$&()*+,;=-]*)?\Z"
)
DEFAULT_EDGE_URL = "${{ vars.GEK_EDGE_URL }}"
DEFAULT_FIRMWARE_REPO = "leviathan-devops/factory-firmware"
SEED_PATHS: tuple[str, ...] = (
    "THREAT-MODEL.md",
    ".github/CODEOWNERS",
    ".github/workflows/gek-v4-pr-gate.yml",
    ".github/workflows/gek-v4-verdict-bus.yml",
    ".gek/macro-policy.json",
    ".gek/sealed-invariants.json",
)


def _render_threat_model(repo: str) -> str:
    return (
        f"# THREAT-MODEL — {repo}\n\n"
        "threat-model-format: 1\n\n"
        "## Trust Boundaries\n"
        "- Untrusted PR head commits and diffs are evaluated strictly as DATA.\n"
        "- Base policy (`.gek/macro-policy.json`) and sealed invariants (`.gek/sealed-invariants.json`) load strictly from `origin/main`.\n"
        "- Server macro judgment calls Google Gemini Decisions API directly via OIDC-gated Edge relay; zero laptop hop.\n\n"
        "## Protected Assets\n"
        "- `.github/**`, `.gek/**`, and `THREAT-MODEL.md` (CODEOWNERS locked).\n"
        "- `main` branch integrity and `refs/notes/jesl-verdict` provenance bus.\n\n"
        "## Failure Posture\n"
        "- Fail-closed (`RULING-1`): missing OIDC, malformed JSON, duplicate keys, abstentions, or unavailable judge keep PR RED.\n"
    )


def _render_codeowners(owner: str) -> str:
    handle = owner if owner.startswith("@") else f"@{owner}"
    return (
        "# GEK V4 governance lock — changes require P5 CODEOWNERS approval\n"
        f"/.gek/ {handle}\n"
        f"/.github/ {handle}\n"
        f"/THREAT-MODEL.md {handle}\n"
        f"/BRIDGE_GUARDIAN_CHARTER.md {handle}\n"
    )


def _render_pr_gate_workflow(firmware_repo: str, firmware_sha: str) -> str:
    return (
        "name: GEK V4 PR Gate\n"
        "on:\n"
        "  pull_request:\n"
        "    types: [opened, synchronize, reopened, ready_for_review]\n"
        "  merge_group:\n"
        "    types: [checks_requested]\n"
        "permissions: {}\n"
        "jobs:\n"
        "  gek-v4:\n"
        f"    uses: {firmware_repo}/.github/workflows/gek-v4-reusable.yml@{firmware_sha}\n"
        "    permissions:\n"
        "      contents: read\n"
        "    with:\n"
        "      base_ref: main\n"
        f"      firmware_repo: {firmware_repo}\n"
        f"      firmware_ref: {firmware_sha}\n"
    )


def _render_verdict_bus_workflow(firmware_repo: str, firmware_sha: str, edge_url: str) -> str:
    cleaned_edge = (edge_url or "").strip()
    if not cleaned_edge or cleaned_edge == DEFAULT_EDGE_URL:
        edge_line = f"      edge_url: {DEFAULT_EDGE_URL}\n"
    else:
        edge_line = f'      edge_url: "{cleaned_edge}"\n'
    return (
        "name: GEK V4 Verdict Bus\n"
        "on:\n"
        "  workflow_run:\n"
        '    workflows: ["GEK V4 PR Gate"]\n'
        "    types: [completed]\n"
        "permissions: {}\n"
        "jobs:\n"
        "  verdict-bus:\n"
        "    if: >-\n"
        "      github.ref == 'refs/heads/main' &&\n"
        "      github.event.workflow_run.head_repository.full_name == github.repository &&\n"
        "      github.event.workflow_run.event == 'pull_request'\n"
        f"    uses: {firmware_repo}/.github/workflows/gek-v4-verdict-bus.yml@{firmware_sha}\n"
        "    permissions:\n"
        "      contents: write\n"
        "      checks: write\n"
        "      actions: read\n"
        "      id-token: write\n"
        "    with:\n"
        f"{edge_line}"
        f"      firmware_repo: {firmware_repo}\n"
        f"      firmware_ref: {firmware_sha}\n"
        '      pr_workflow_name: "GEK V4 PR Gate"\n'
    )


def stamp_repo_seed(
    target_dir: Path,
    *,
    repo: str,
    firmware_sha: str,
    corpus_sha256: str,
    firmware_repo: str = DEFAULT_FIRMWARE_REPO,
    owner: str = "@leviathan-devops",
    edge_url: str = DEFAULT_EDGE_URL,
    blueprint_relpath: str = "THREAT-MODEL.md",
    test_command: str = "pytest -q",
    lockfile_check: str = "",
    min_test_count: int = 0,
    immutable_zones: list[str] | None = None,
    t_act: float = 0.75,
    t_flag: float = 0.55,
    c_min: float = 0.45,
    force: bool = False,
) -> dict[str, Any]:
    """Stamp the 6-file GEK V4 universal seed into target_dir with exact 40-hex SHA pins."""
    fw_sha = (firmware_sha or "").strip().lower()
    if not HEX40_RE.match(fw_sha):
        raise GekError(
            "GEK_SPEC_TAMPER_LOCKED",
            f"firmware_sha must be an exact 40-hex commit SHA (got {firmware_sha!r})",
            "Resolve full 40-hex commit SHA of factory-firmware before stamping.",
            file="stamp_repo_seed.py",
            line=1,
        )
    c_sha = (corpus_sha256 or "").strip().lower()
    if not HEX64_RE.match(c_sha):
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"corpus_sha256 must be an exact 64-hex SHA-256 (got {corpus_sha256!r})",
            "Run calibrator or pass exact 64-hex SHA-256 of labeled corpus.",
            file=".gek/macro-policy.json",
            line=1,
        )
    if c_min < 0.45:
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"c_min={c_min} below floor 0.45",
            "Pass c_min >= 0.45.",
            file=".gek/macro-policy.json",
            line=1,
        )
    if not REPO_SLUG_RE.match(repo or ""):
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"repo must match owner/name without whitespace or quotes (got {repo!r})",
            "Pass --repo owner/name.",
            file=".gek/macro-policy.json",
            line=1,
        )
    if not REPO_SLUG_RE.match(firmware_repo or ""):
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"firmware_repo must match owner/name without whitespace or quotes (got {firmware_repo!r})",
            "Pass --firmware-repo owner/name.",
            file="stamp_repo_seed.py",
            line=1,
        )
    if not OWNER_HANDLE_RE.match(owner or ""):
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"owner handle is invalid (got {owner!r})",
            "Pass a valid GitHub handle like @leviathan-devops.",
            file=".github/CODEOWNERS",
            line=1,
        )
    if edge_url and edge_url != DEFAULT_EDGE_URL and not EDGE_URL_RE.match(edge_url):
        raise GekError(
            "GEK_JSON_STRICT_REJECT",
            f"edge_url rejected to prevent workflow YAML injection (got {edge_url!r})",
            "Use empty string, '${{ vars.GEK_EDGE_URL }}', or a strict https:// URL.",
            file=".github/workflows/gek-v4-verdict-bus.yml",
            line=1,
        )

    threat_md = _render_threat_model(repo)
    bp_path = target_dir / blueprint_relpath
    if blueprint_relpath != "THREAT-MODEL.md" and bp_path.is_file():
        authority_sha = hashlib.sha256(bp_path.read_bytes()).hexdigest()
    elif (target_dir / "THREAT-MODEL.md").is_file() and not force:
        authority_sha = hashlib.sha256((target_dir / "THREAT-MODEL.md").read_bytes()).hexdigest()
        blueprint_relpath = "THREAT-MODEL.md"
    else:
        authority_sha = hashlib.sha256(threat_md.encode("utf-8")).hexdigest()
        blueprint_relpath = "THREAT-MODEL.md"

    zones = list(immutable_zones) if immutable_zones is not None else [
        "autoresearch.sh",
        "benchmarks/eval_oracle.py",
        ".gek/**",
        ".github/**",
    ]
    policy = {
        "$schema": SCHEMAS["gek_macro_policy"],
        "repo": repo,
        "authority_pins": {"blueprint": blueprint_relpath, "sha256": authority_sha},
        "immutable_zones": zones,
        "test_contract": {
            "command": test_command,
            "lockfile_check": lockfile_check,
            "min_test_count": int(min_test_count),
            "require_independent_ct": False,
        },
        "calibration": {
            "corpus_sha256": c_sha,
            "t_act": float(t_act),
            "t_flag": float(t_flag),
            "c_min": float(c_min),
        },
    }
    invariants = {
        "$schema": "gek-sealed-invariants-v4",
        "repo": repo,
        "invariants": [
            {
                "id": "GEK-RULING-1",
                "summary": "Zero log-and-allow or continue-on-error fallback; server gates fail closed.",
            },
            {
                "id": "GEK-RULING-9",
                "summary": "Policy and invariants load strictly from origin/main base commit.",
            },
        ],
    }

    rendered_files: dict[str, str] = {
        "THREAT-MODEL.md": threat_md,
        ".github/CODEOWNERS": _render_codeowners(owner),
        ".github/workflows/gek-v4-pr-gate.yml": _render_pr_gate_workflow(firmware_repo, fw_sha),
        ".github/workflows/gek-v4-verdict-bus.yml": _render_verdict_bus_workflow(firmware_repo, fw_sha, edge_url),
        ".gek/macro-policy.json": dump_strict_json(policy, indent=2) + "\n",
        ".gek/sealed-invariants.json": dump_strict_json(invariants, indent=2) + "\n",
    }

    results: dict[str, str] = {}
    target_dir.mkdir(parents=True, exist_ok=True)
    for rel, content in rendered_files.items():
        dest = target_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            existing = dest.read_text(encoding="utf-8", errors="replace")
            if existing == content:
                results[rel] = "unchanged"
                continue
            if not force:
                results[rel] = "skipped-existing"
                continue
            dest.write_text(content, encoding="utf-8")
            results[rel] = "overwritten"
        else:
            dest.write_text(content, encoding="utf-8")
            results[rel] = "created"

    return {
        "repo": repo,
        "firmware_sha": fw_sha,
        "authority_sha256": authority_sha,
        "corpus_sha256": c_sha,
        "files": results,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Stamp universal 6-file GEK V4 seed into target repo")
    parser.add_argument("--target", required=True, help="Target repository directory")
    parser.add_argument("--repo", required=True, help="Target repo identifier owner/name")
    parser.add_argument("--firmware-sha", required=True, help="Exact 40-hex commit SHA of factory-firmware")
    parser.add_argument("--corpus-sha256", default="", help="Exact 64-hex SHA-256 of labeled calibration corpus")
    parser.add_argument("--corpus", default="", help="Optional corpus JSONL path to compute corpus_sha256")
    parser.add_argument("--firmware-repo", default=DEFAULT_FIRMWARE_REPO, help="Central firmware repository")
    parser.add_argument("--owner", default="@leviathan-devops", help="CODEOWNERS handle")
    parser.add_argument("--edge-url", default=DEFAULT_EDGE_URL, help="Cloudflare Edge OIDC relay URL")
    parser.add_argument("--blueprint", default="THREAT-MODEL.md", help="Repo-relative authority doc path")
    parser.add_argument("--test-command", default="pytest -q", help="Frozen test command")
    parser.add_argument("--lockfile-check", default="", help="Optional frozen lockfile verification command")
    parser.add_argument("--min-test-count", type=int, default=0, help="Minimum test count floor")
    parser.add_argument("--force", action="store_true", help="Overwrite existing seed files")
    args = parser.parse_args(argv)

    corpus_sha = args.corpus_sha256.strip()
    if not corpus_sha and args.corpus:
        corpus_sha = hashlib.sha256(Path(args.corpus).read_bytes()).hexdigest()

    try:
        report = stamp_repo_seed(
            Path(args.target),
            repo=args.repo,
            firmware_sha=args.firmware_sha,
            corpus_sha256=corpus_sha,
            firmware_repo=args.firmware_repo,
            owner=args.owner,
            edge_url=args.edge_url,
            blueprint_relpath=args.blueprint,
            test_command=args.test_command,
            lockfile_check=args.lockfile_check,
            min_test_count=args.min_test_count,
            force=args.force,
        )
    except GekError as exc:
        sys.stdout.write(exc.to_lead_json() + "\n")
        return 1

    sys.stdout.write(dump_strict_json(report, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
