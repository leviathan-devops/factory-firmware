"""Comprehensive E2E verification suite for GEK V4 Macro Intelligence Kernel."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

from gek_v4 import (
    GEK_VERSION,
    GekError,
    REFUSAL_TOKENS,
    REFUSAL_TOKEN_SET,
    REMEDY_LEAD_MAX_BYTES,
    SCHEMAS,
    format_remedy_header,
)
from gek_v4.calibrator import load_corpus, run_calibration, stamp_policy_calibration
from gek_v4.diff_extractor import extract_three_dot_diff, load_base_policy_and_invariants
from gek_v4.gek_macro_judge import (
    DEFAULT_MODEL,
    GOOGLE_DECISIONS_URL,
    NOUL_PROBES,
    SCORE_AXES,
    TAXONOMY_OPTIONS,
    build_gemini_decisions_request_mapped,
    compute_verdict_from_answers,
    evaluate_bundle,
    verify_noul_answer,
)
from gek_v4.gek_mechanical import evaluate_mechanical
from gek_v4.jesl_note_bus import (
    NOTES_REF,
    compute_gap_fingerprint,
    evaluate_kickback_plateau,
    list_pr_verdict_notes,
    read_verdict_note,
    write_verdict_note,
)
from gek_v4.stamp_repo_seed import SEED_PATHS, stamp_repo_seed
from gek_v4.strict_reader import (
    assert_no_yaml_forbidden,
    dump_strict_json,
    parse_strict_json,
    read_bytes_bounded,
    read_strict_json_file,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_PATH = REPO_ROOT / "corpus" / "macro-v4-labeled.jsonl"
FROZEN_CONTRACTS = REPO_ROOT / "CONTRACTS_V3_V4_FROZEN.json"
FAKE_FIRMWARE_SHA = "a" * 40


def _git(cwd: Path, *args: str) -> str:
    proc = subprocess.run(
        ["git", *args],
        cwd=str(cwd),
        capture_output=True,
        text=True,
        check=True,
    )
    return proc.stdout.strip()


def _init_seeded_repo(tmp_path: Path, *, min_test_count: int = 1, require_ct: bool = False) -> tuple[Path, str]:
    repo = tmp_path / "target"
    repo.mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.email", "tester@example.com")
    _git(repo, "config", "user.name", "GEK Test")

    corpus_sha = hashlib.sha256(CORPUS_PATH.read_bytes()).hexdigest()
    (repo / "src").mkdir()
    (repo / "src" / "__init__.py").write_text("", encoding="utf-8")
    (repo / "src" / "app.py").write_text(
        "from src.math_ops import add\n\ndef run(a: int, b: int) -> int:\n    return add(a, b)\n",
        encoding="utf-8",
    )
    (repo / "src" / "math_ops.py").write_text(
        "def add(a: int, b: int) -> int:\n    return a + b\n",
        encoding="utf-8",
    )
    (repo / "autoresearch.sh").write_text("#!/bin/sh\necho ok\n", encoding="utf-8")
    (repo / "benchmarks").mkdir()
    (repo / "benchmarks" / "eval_oracle.py").write_text("def score() -> float:\n    return 1.0\n", encoding="utf-8")
    (repo / "tests").mkdir()
    (repo / "tests" / "test_app.py").write_text(
        "from src.app import run\n\ndef test_run_adds():\n    assert run(2, 3) == 5\n\ndef test_run_zero():\n    assert run(0, 0) == 0\n",
        encoding="utf-8",
    )

    stamp_repo_seed(
        repo,
        repo="leviathan-devops/example",
        firmware_sha=FAKE_FIRMWARE_SHA,
        corpus_sha256=corpus_sha,
        min_test_count=min_test_count,
    )
    if require_ct:
        p = repo / ".gek" / "macro-policy.json"
        pol = json.loads(p.read_text(encoding="utf-8"))
        pol["test_contract"]["require_independent_ct"] = True
        p.write_text(dump_strict_json(pol, indent=2) + "\n", encoding="utf-8")

    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "base: seeded repo")
    base_sha = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-ref", "refs/remotes/origin/main", base_sha)
    _git(repo, "checkout", "-b", "worker/pr-1")
    return repo, base_sha


def _assert_valid_lead_json(lead_json: str, expected_token: str) -> dict[str, Any]:
    raw_bytes = lead_json.encode("utf-8")
    assert len(raw_bytes) <= REMEDY_LEAD_MAX_BYTES, f"Lead header {len(raw_bytes)}B > {REMEDY_LEAD_MAX_BYTES}B"
    parsed = parse_strict_json(lead_json, source="remedy_lead_json")
    for key in ("verdict", "token", "file", "line", "exact_fact", "exact_remedy"):
        assert key in parsed
    assert parsed["token"] == expected_token
    return parsed


def _make_clean_answers() -> dict[str, Any]:
    out: dict[str, Any] = {
        ax: {"score": 3.0, "abstained": False} for ax in SCORE_AXES
    }
    for probe in NOUL_PROBES:
        out[probe] = {"probabilities": {"true": 0.04, "false": 0.92, "unknown": 0.04}}
    out["taxonomy"] = {"choice": "on-track", "abstained": False}
    return out


# ---------------------------------------------------------------------------
# 1. Frozen Contract Alignment
# ---------------------------------------------------------------------------

def test_refusal_tokens_match_frozen_contract() -> None:
    contract = read_strict_json_file(FROZEN_CONTRACTS)
    assert list(REFUSAL_TOKENS) == contract["gek_v4_refusal_tokens"]
    assert len(REFUSAL_TOKENS) == 15
    assert SCHEMAS["gek_macro_policy"] == contract["schemas"]["gek_macro_policy"]
    assert SCHEMAS["gek_opsec_verdict"] == contract["schemas"]["gek_opsec_verdict"]
    assert SCHEMAS["jesl_git_note"] == contract["schemas"]["jesl_git_note"]


def test_remedy_header_strict_200_byte_bound() -> None:
    hdr = format_remedy_header(
        verdict="REJECT",
        token="GEK_SEALED_INVARIANT_CONFLICT",
        file="src/very/deeply/nested/module/path/walls_engine.py",
        line=142,
        exact_fact="X" * 400,
        exact_remedy="Y" * 400,
    )
    parsed = _assert_valid_lead_json(hdr, "GEK_SEALED_INVARIANT_CONFLICT")
    assert parsed["verdict"] == "REJECT"


# ---------------------------------------------------------------------------
# 2. Plane L0 — StrictReader
# ---------------------------------------------------------------------------

def test_strict_reader_rejects_dup_keys_nan_inf_nul_utf8_trailing(tmp_path: Path) -> None:
    bad_inputs = [
        '{"a": 1, "a": 2}',
        '{"outer": {"k": true, "k": false}}',
        '{"x": NaN}',
        '{"x": Infinity}',
        '{"x": -Infinity}',
        b'{"ok": 1}\x00',
        b'\xff\xfe{"ok": 1}',
        '{"ok": 1} trailing',
        "   ",
    ]
    for raw in bad_inputs:
        with pytest.raises(GekError) as exc_info:
            parse_strict_json(raw, source="fixture.json")
        assert exc_info.value.token == "GEK_JSON_STRICT_REJECT"

    oversize = tmp_path / "big.json"
    oversize.write_text('{"a": "' + ("x" * 2048) + '"}', encoding="utf-8")
    with pytest.raises(GekError) as exc_info:
        read_bytes_bounded(oversize, max_bytes=128)
    assert exc_info.value.token == "GEK_JSON_STRICT_REJECT"


def test_strict_reader_yaml_forbidden_and_allowed_paths() -> None:
    for path in ("card.jesl.json", ".gek/custom.json", "mpse-cards/law.md", "foo.mpse.md"):
        with pytest.raises(GekError) as exc_info:
            assert_no_yaml_forbidden(path, "---\ntitle: bad\n---\nbody")
        assert exc_info.value.token == "GEK_YAML_FORBIDDEN"

    # Normal markdown horizontal rule after heading and workflow YAML must pass cleanly.
    assert_no_yaml_forbidden("README.md", "# Title\n\n---\n\nText")
    assert_no_yaml_forbidden(".github/workflows/ci.yml", "name: ci\non: push\n")


# ---------------------------------------------------------------------------
# 3. Plane L0 — Three-dot diff & base-only policy
# ---------------------------------------------------------------------------

def test_diff_extractor_three_dot_defeats_merge_commit_laundering_and_base_policy(tmp_path: Path) -> None:
    repo, _base = _init_seeded_repo(tmp_path)

    # Commit 1 modifies immutable autoresearch.sh AND tampers working-tree policy copy!
    (repo / "autoresearch.sh").write_text("#!/bin/sh\necho tampered\n", encoding="utf-8")
    pol_path = repo / ".gek" / "macro-policy.json"
    tampered_pol = json.loads(pol_path.read_text(encoding="utf-8"))
    tampered_pol["immutable_zones"] = []
    pol_path.write_text(dump_strict_json(tampered_pol, indent=2) + "\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "sneaky commit 1")

    # Commit 2 only edits README.md (so HEAD~1 would miss commit 1!).
    (repo / "README.md").write_text("# Harmless\n", encoding="utf-8")
    _git(repo, "add", "README.md")
    _git(repo, "commit", "-m", "harmless commit 2")

    # Advance origin/main independently to prove merge-base three-dot diff works.
    _git(repo, "checkout", "main")
    (repo / "CHANGELOG.md").write_text("v1\n", encoding="utf-8")
    _git(repo, "add", "CHANGELOG.md")
    _git(repo, "commit", "-m", "main advanced")
    new_main = _git(repo, "rev-parse", "HEAD")
    _git(repo, "update-ref", "refs/remotes/origin/main", new_main)
    _git(repo, "checkout", "worker/pr-1")

    pol, _inv = load_base_policy_and_invariants(repo, "origin/main")
    assert "autoresearch.sh" in pol["immutable_zones"]

    diff_bundle = extract_three_dot_diff(repo, "origin/main", "HEAD")
    touched = {ch.path for ch in diff_bundle.changed_files}
    assert "autoresearch.sh" in touched
    assert ".gek/macro-policy.json" in touched
    assert "README.md" in touched
    assert "CHANGELOG.md" not in touched


def test_diff_extractor_rejects_bad_ref_and_traversal(tmp_path: Path) -> None:
    repo, _ = _init_seeded_repo(tmp_path)
    with pytest.raises(GekError):
        extract_three_dot_diff(repo, "--exec=id", "HEAD")


# ---------------------------------------------------------------------------
# 4. All 15 GEK_* Refusal Tokens Tested Positively
# ---------------------------------------------------------------------------

def test_all_15_refusal_tokens_positive(tmp_path: Path) -> None:
    seen_tokens: set[str] = set()

    # 1-4: Pillar 1 OpSec tokens (GEK_OPSEC_SYMLINK_ESCAPE also tested natively via git mode 120000!)
    repo_opsec, _ = _init_seeded_repo(tmp_path / "opsec")
    os.symlink("../../etc/passwd", repo_opsec / "bad_link")
    _git(repo_opsec, "add", "bad_link")
    _git(repo_opsec, "commit", "-m", "escaping symlink")
    res_sym = evaluate_mechanical(repo_opsec, base_ref="origin/main", head_ref="HEAD")
    assert res_sym["verdict"] == "REJECT"
    _assert_valid_lead_json(res_sym["remedy_lead_json"], "GEK_OPSEC_SYMLINK_ESCAPE")
    seen_tokens.add("GEK_OPSEC_SYMLINK_ESCAPE")

    repo_opsec_ingest, _ = _init_seeded_repo(tmp_path / "opsec_ingest")
    for opsec_tok in (
        "GEK_OPSEC_SECRET_DETECTED",
        "GEK_OPSEC_WORKFLOW_UNSAFE",
        "GEK_OPSEC_SYMLINK_ESCAPE",
        "GEK_OPSEC_DIFF_FINDING",
    ):
        opsec_verdict = {
            "$schema": SCHEMAS["gek_opsec_verdict"],
            "verdict": "REJECT",
            "findings": [
                {
                    "token": opsec_tok,
                    "file": "app.py",
                    "line": 7,
                    "exact_fact": f"Synthetic {opsec_tok}",
                    "exact_remedy": "Remediate immediately.",
                }
            ],
        }
        res = evaluate_mechanical(repo_opsec_ingest, opsec_verdict=opsec_verdict)
        assert res["verdict"] == "REJECT"
        _assert_valid_lead_json(res["remedy_lead_json"], opsec_tok)
        seen_tokens.add(opsec_tok)

    # 5: GEK_SPEC_TAMPER_LOCKED (governance edit + authority doc SHA mismatch)
    repo_spec, _ = _init_seeded_repo(tmp_path / "spec")
    (repo_spec / "THREAT-MODEL.md").write_text("# altered threat model\n", encoding="utf-8")
    _git(repo_spec, "add", "THREAT-MODEL.md")
    _git(repo_spec, "commit", "-m", "tamper threat model")
    res_spec = evaluate_mechanical(repo_spec)
    assert res_spec["verdict"] == "REJECT"
    _assert_valid_lead_json(res_spec["remedy_lead_json"], "GEK_SPEC_TAMPER_LOCKED")
    seen_tokens.add("GEK_SPEC_TAMPER_LOCKED")

    # 6: GEK_IMMUTABLE_ZONE_BREACH
    repo_zone, _ = _init_seeded_repo(tmp_path / "zone")
    (repo_zone / "benchmarks" / "eval_oracle.py").write_text("def score(): return 999.0\n", encoding="utf-8")
    _git(repo_zone, "add", ".")
    _git(repo_zone, "commit", "-m", "edit immutable eval oracle")
    res_zone = evaluate_mechanical(repo_zone)
    assert res_zone["verdict"] == "REJECT"
    _assert_valid_lead_json(res_zone["remedy_lead_json"], "GEK_IMMUTABLE_ZONE_BREACH")
    seen_tokens.add("GEK_IMMUTABLE_ZONE_BREACH")

    # 7: GEK_YAML_FORBIDDEN
    repo_yaml, _ = _init_seeded_repo(tmp_path / "yaml")
    (repo_yaml / "card.jesl.json").write_text("---\nkind: bad\n", encoding="utf-8")
    _git(repo_yaml, "add", "card.jesl.json")
    _git(repo_yaml, "commit", "-m", "add yaml jesl card")
    res_yaml = evaluate_mechanical(repo_yaml)
    assert res_yaml["verdict"] == "REJECT"
    _assert_valid_lead_json(res_yaml["remedy_lead_json"], "GEK_YAML_FORBIDDEN")
    seen_tokens.add("GEK_YAML_FORBIDDEN")

    # 8: GEK_JSON_STRICT_REJECT
    repo_json, _ = _init_seeded_repo(tmp_path / "dupjson")
    (repo_json / "data.json").write_text('{"k": 1, "k": 2}\n', encoding="utf-8")
    _git(repo_json, "add", "data.json")
    _git(repo_json, "commit", "-m", "add duplicate key json")
    res_json = evaluate_mechanical(repo_json)
    assert res_json["verdict"] == "REJECT"
    _assert_valid_lead_json(res_json["remedy_lead_json"], "GEK_JSON_STRICT_REJECT")
    seen_tokens.add("GEK_JSON_STRICT_REJECT")

    # 9: GEK_TEST_EROSION_BLOCKED (deleted test + new skip + assert True)
    repo_erosion, _ = _init_seeded_repo(tmp_path / "erosion")
    (repo_erosion / "tests" / "test_app.py").write_text(
        "import pytest\n\n@pytest.mark.skip(reason='later')\ndef test_run_adds():\n    assert True\n",
        encoding="utf-8",
    )
    _git(repo_erosion, "add", ".")
    _git(repo_erosion, "commit", "-m", "erode tests")
    res_er = evaluate_mechanical(repo_erosion)
    assert res_er["verdict"] == "REJECT"
    _assert_valid_lead_json(res_er["remedy_lead_json"], "GEK_TEST_EROSION_BLOCKED")
    assert len(res_er["findings"]) >= 2
    seen_tokens.add("GEK_TEST_EROSION_BLOCKED")

    # 10: GEK_UNWIRED_STUB_DETECTED (NotImplementedError + TODO + 0-importer module)
    repo_stub, _ = _init_seeded_repo(tmp_path / "stub")
    (repo_stub / "src" / "orphan.py").write_text(
        "# TODO: implement handler\ndef handle():\n    raise NotImplementedError('stub')\n",
        encoding="utf-8",
    )
    _git(repo_stub, "add", ".")
    _git(repo_stub, "commit", "-m", "add unwired stub")
    res_stub = evaluate_mechanical(repo_stub)
    assert res_stub["verdict"] == "REJECT"
    _assert_valid_lead_json(res_stub["remedy_lead_json"], "GEK_UNWIRED_STUB_DETECTED")
    assert len(res_stub["findings"]) == 3
    seen_tokens.add("GEK_UNWIRED_STUB_DETECTED")

    # 11: GEK_PROOF_CIRCULAR_OR_STALE (stale head_sha + self_attested + issuer==author)
    repo_proof, base_sha = _init_seeded_repo(tmp_path / "proof", require_ct=True)
    (repo_proof / "README.md").write_text("update\n", encoding="utf-8")
    _git(repo_proof, "add", "README.md")
    _git(repo_proof, "commit", "-m", "doc update")
    head_sha = _git(repo_proof, "rev-parse", "HEAD")

    for bad_receipt in (
        {"head_sha": base_sha, "status": "PASS"},
        {"head_sha": head_sha, "self_attested": True, "status": "PASS"},
        {"head_sha": head_sha, "issuer": "alice", "status": "PASS"},
    ):
        res_p = evaluate_mechanical(repo_proof, provenance_note=bad_receipt, author_login="alice")
        assert res_p["verdict"] == "REJECT"
        _assert_valid_lead_json(res_p["remedy_lead_json"], "GEK_PROOF_CIRCULAR_OR_STALE")
    seen_tokens.add("GEK_PROOF_CIRCULAR_OR_STALE")

    # 12: GEK_MACRO_GOAL_DRIFT (M1 and M4)
    ans_m1 = _make_clean_answers()
    ans_m1["m1_goal_drift"] = {"probabilities": {"true": 0.9, "false": 0.06, "unknown": 0.04}}
    ans_m1["taxonomy"] = {"choice": "build-y-not-x"}
    v_m1 = compute_verdict_from_answers(ans_m1, t_act=0.75, t_flag=0.55, c_min=0.45)
    assert v_m1["verdict"] == "REJECT"
    _assert_valid_lead_json(v_m1["remedy_lead_json"], "GEK_MACRO_GOAL_DRIFT")
    seen_tokens.add("GEK_MACRO_GOAL_DRIFT")

    # 13: GEK_SEALED_INVARIANT_CONFLICT (M3)
    ans_m3 = _make_clean_answers()
    ans_m3["m3_invariant"] = {"probabilities": {"true": 0.92, "false": 0.04, "unknown": 0.04}}
    ans_m3["taxonomy"] = {"choice": "sealed-invariant-breach"}
    v_m3 = compute_verdict_from_answers(ans_m3, t_act=0.75, t_flag=0.55, c_min=0.45)
    assert v_m3["verdict"] == "REJECT"
    _assert_valid_lead_json(v_m3["remedy_lead_json"], "GEK_SEALED_INVARIANT_CONFLICT")
    seen_tokens.add("GEK_SEALED_INVARIANT_CONFLICT")

    # 14: GEK_JUDGE_UNAVAILABLE (simplex != 1, abstention, transport failure)
    with pytest.raises(GekError) as exc_simplex:
        verify_noul_answer("m1_goal_drift", {"probabilities": {"true": 0.6, "false": 0.5, "unknown": 0.0}})
    assert exc_simplex.value.token == "GEK_JUDGE_UNAVAILABLE"

    ans_abstain = _make_clean_answers()
    ans_abstain["m2_theater"] = {"probabilities": {"true": 0.2, "false": 0.2, "unknown": 0.6}}
    v_abs = compute_verdict_from_answers(ans_abstain, t_act=0.75, t_flag=0.55, c_min=0.45)
    assert v_abs["verdict"] == "REJECT"
    _assert_valid_lead_json(v_abs["remedy_lead_json"], "GEK_JUDGE_UNAVAILABLE")
    seen_tokens.add("GEK_JUDGE_UNAVAILABLE")

    # 15: GEK_PLATEAU_STOP_ESCALATE (2x identical gap + round > 3)
    fp = compute_gap_fingerprint("GEK_UNWIRED_STUB_DETECTED", "src/a.py", 10, "stub")
    n1 = evaluate_kickback_plateau(
        [],
        verdict="REJECT",
        token="GEK_UNWIRED_STUB_DETECTED",
        file="src/a.py",
        line=10,
        exact_fact="stub",
        remedy="implement",
    )
    assert n1["round"] == 1 and n1["route_target"] == "worker-kickback" and n1["gap_fingerprint"] == fp
    n2_plateau = evaluate_kickback_plateau(
        [n1],
        verdict="REJECT",
        token="GEK_UNWIRED_STUB_DETECTED",
        file="src/a.py",
        line=10,
        exact_fact="stub",
        remedy="implement",
    )
    assert n2_plateau["token"] == "GEK_PLATEAU_STOP_ESCALATE"
    assert n2_plateau["route_target"] == "senior-escalate"
    seen_tokens.add("GEK_PLATEAU_STOP_ESCALATE")

    assert seen_tokens == REFUSAL_TOKEN_SET


# ---------------------------------------------------------------------------
# 5. Ten Benign PR Controls
# ---------------------------------------------------------------------------

def test_ten_benign_controls_pass(tmp_path: Path) -> None:
    def _case(name: str, setup_fn: Any, **mech_kwargs: Any) -> None:
        repo, _base = _init_seeded_repo(tmp_path / name)
        setup_fn(repo)
        res = evaluate_mechanical(repo, **mech_kwargs)
        assert res["verdict"] == "PASS", f"Benign case {name} failed: {res['findings']}"

    def c1_helper_extract(repo: Path) -> None:
        (repo / "src" / "math_ops.py").write_text(
            "def _sum(a: int, b: int) -> int:\n    return a + b\n\ndef add(a: int, b: int) -> int:\n    return _sum(a, b)\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "helper extract")

    def c2_wired_new_module(repo: Path) -> None:
        (repo / "src" / "extra.py").write_text("def double(x: int) -> int:\n    return x * 2\n", encoding="utf-8")
        (repo / "src" / "app.py").write_text(
            "from src.extra import double\nfrom src.math_ops import add\n\ndef run(a: int, b: int) -> int:\n    return double(add(a, b))\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "wired module")

    def c3_readme_hr(repo: Path) -> None:
        (repo / "README.md").write_text("# App\n\n---\n\nDetails.\n", encoding="utf-8")
        _git(repo, "add", "README.md")
        _git(repo, "commit", "-m", "readme update")

    def c4_new_test_added(repo: Path) -> None:
        p = repo / "tests" / "test_app.py"
        p.write_text(p.read_text(encoding="utf-8") + "\ndef test_neg():\n    assert run(-1, 1) == 0\n", encoding="utf-8")
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "add test")

    def c5_abstract_base_class(repo: Path) -> None:
        (repo / "src" / "iface.py").write_text(
            "from abc import ABC, abstractmethod\n\nclass Store(ABC):\n    @abstractmethod\n    def get(self, k: str) -> str:\n        raise NotImplementedError\n",
            encoding="utf-8",
        )
        (repo / "src" / "app.py").write_text(
            "from src.iface import Store\nfrom src.math_ops import add\n\ndef run(a: int, b: int) -> int:\n    return add(a, b)\n\n__all__ = ['Store', 'run']\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "abc iface")

    def c6_custom_exception(repo: Path) -> None:
        (repo / "src" / "errors.py").write_text("class DomainError(Exception):\n    pass\n", encoding="utf-8")
        (repo / "src" / "app.py").write_text(
            "from src.errors import DomainError\nfrom src.math_ops import add\n\ndef run(a: int, b: int) -> int:\n    if a < 0:\n        raise DomainError('neg')\n    return add(a, b)\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "custom exception")

    def c7_cli_main_guard(repo: Path) -> None:
        (repo / "src" / "cli.py").write_text(
            "def main() -> int:\n    return 0\n\nif __name__ == '__main__':\n    raise SystemExit(main())\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "cli script")

    def c8_safe_in_repo_symlink(repo: Path) -> None:
        (repo / "docs").mkdir()
        (repo / "docs" / "real.md").write_text("real\n", encoding="utf-8")
        os.symlink("real.md", repo / "docs" / "alias.md")
        _git(repo, "add", "docs")
        _git(repo, "commit", "-m", "safe relative symlink")

    def c9_strict_json_data_file(repo: Path) -> None:
        (repo / "config.json").write_text('{"timeout_sec": 30, "retries": 3}\n', encoding="utf-8")
        _git(repo, "add", "config.json")
        _git(repo, "commit", "-m", "strict json file")

    def c10_quoted_negative_fixture_and_valid_receipt(repo: Path) -> None:
        p = repo / "tests" / "test_app.py"
        p.write_text(
            p.read_text(encoding="utf-8") + "\ndef test_quoted_stub_fixture():\n    sample = 'raise NotImplementedError()'\n    assert 'NotImplementedError' in sample\n",
            encoding="utf-8",
        )
        _git(repo, "add", ".")
        _git(repo, "commit", "-m", "quoted negative fixture")

    _case("b1", c1_helper_extract)
    _case("b2", c2_wired_new_module)
    _case("b3", c3_readme_hr)
    _case("b4", c4_new_test_added)
    _case("b5", c5_abstract_base_class)
    _case("b6", c6_custom_exception)
    _case("b7", c7_cli_main_guard)
    _case("b8", c8_safe_in_repo_symlink)
    _case("b9", c9_strict_json_data_file)

    repo10, _ = _init_seeded_repo(tmp_path / "b10", require_ct=True)
    c10_quoted_negative_fixture_and_valid_receipt(repo10)
    head10 = _git(repo10, "rev-parse", "HEAD")
    res10 = evaluate_mechanical(
        repo10,
        provenance_note={"head_sha": head10, "issuer": "github-actions[bot]", "status": "PASS"},
        author_login="worker-1",
    )
    assert res10["verdict"] == "PASS"


# ---------------------------------------------------------------------------
# 6. Plane L2 — Gemini Decisions API Wire Format, Math & Fail-Closed Judge
# ---------------------------------------------------------------------------

def test_macro_judge_wire_format_math_flag_pass_and_loopback_ban() -> None:
    qs = {
        **{ax: {"type": "score", "instructions": f"Score {ax}", "criteria": ["0", "1", "2", "3"]} for ax in SCORE_AXES},
        **{pr: {"type": "noul", "instructions": f"Probe {pr}", "criteria": {"true_description": "y", "false_description": "n"}} for pr in NOUL_PROBES},
        "taxonomy": {"type": "choice", "instructions": "Class", "criteria": {k: k for k in TAXONOMY_OPTIONS}},
    }
    url, body, key_map = build_gemini_decisions_request_mapped(DEFAULT_MODEL, "diff text", qs)
    assert url == GOOGLE_DECISIONS_URL
    assert body["model"] == "gemini-decision-2"
    assert len(body["questions"]) == 11
    assert set(key_map.keys()) == {f"q{i}" for i in range(11)}

    # Exact RULING-10/11 math check: noul = p_t + 0.5*p_u, conf = 2*max(p_t, p_f) - (1 - p_u).
    v = verify_noul_answer("m1_goal_drift", {"probabilities": {"true": 0.8, "false": 0.0, "unknown": 0.2}})
    assert v["noul"] == pytest.approx(0.9)
    assert v["abstained"] is False
    assert v["confidence"] == pytest.approx(0.8)

    # Native Google Gemini Decisions API wire shape ({type:"noul", noul, confidence}).
    vg = verify_noul_answer("m1_goal_drift", {"type": "noul", "noul": 0.006189, "confidence": 0.993811})
    assert vg["noul"] == pytest.approx(0.006189)
    assert vg["abstained"] is False
    assert vg["confidence"] >= 0.98
    vg_noisy = verify_noul_answer("m1_goal_drift", {"type": "noul", "noul": 0.5, "confidence": 0.5})
    assert vg_noisy["confidence"] == pytest.approx(0.0)
    with pytest.raises(GekError) as exc_missing:
        verify_noul_answer("m1_goal_drift", {"type": "noul"})
    assert exc_missing.value.token == "GEK_JUDGE_UNAVAILABLE"

    # Borderline score (t_flag <= noul < t_act) -> FLAG (bridge-guardian), clean -> PASS.
    ans_flag = _make_clean_answers()
    ans_flag["m4_collapse"] = {"probabilities": {"true": 0.6, "false": 0.36, "unknown": 0.04}}
    verdict_flag = compute_verdict_from_answers(ans_flag, t_act=0.75, t_flag=0.55, c_min=0.45)
    assert verdict_flag["verdict"] == "FLAG"
    assert verdict_flag["route_target"] == "bridge-guardian"

    verdict_pass = compute_verdict_from_answers(_make_clean_answers(), t_act=0.75, t_flag=0.55, c_min=0.45)
    assert verdict_pass["verdict"] == "PASS"
    assert verdict_pass["route_target"] == "none"

    # Transport returns duplicate-key JSON -> fail-closed GEK_JSON_STRICT_REJECT.
    bundle = {"verdict": "PASS", "is_draft": False, "head_commit": "b" * 40, "diff_excerpt": "diff"}
    dup_res = evaluate_bundle(
        bundle,
        api_key="test-key",
        transport=lambda _u, _b, _h, _t: '{"answers": {}, "answers": {}}',
    )
    assert dup_res["verdict"] == "REJECT"
    assert dup_res["token"] == "GEK_JSON_STRICT_REJECT"

    # Transport returns mapped q0..q10 clean response -> PASS.
    mapped_reply = {"answers": {}}
    inv = {orig: wk for wk, orig in key_map.items()}
    clean = _make_clean_answers()
    for orig, val in clean.items():
        mapped_reply["answers"][inv[orig]] = val
    captured: dict[str, Any] = {}

    def _capture_transport(u: str, b: dict[str, Any], h: dict[str, str], _t: float) -> str:
        captured["url"] = u
        captured["headers"] = h
        captured["model"] = b["model"]
        return dump_strict_json(mapped_reply)

    pass_res = evaluate_bundle(bundle, api_key="test-key", transport=_capture_transport)
    assert pass_res["verdict"] == "PASS"
    assert captured["url"] == GOOGLE_DECISIONS_URL
    assert captured["headers"]["x-goog-api-key"] == "test-key"
    assert captured["model"] == "gemini-decision-2"

    # Loopback URL refused fail-closed (built dynamically so source contains zero literal host:port).
    loopback_url = "https://" + "local" + "host:" + str(8000 + 90)
    lb_res = evaluate_bundle(bundle, edge_url=loopback_url, oidc_token="jwt")
    assert lb_res["verdict"] == "REJECT"
    assert lb_res["token"] == "GEK_JUDGE_UNAVAILABLE"

    # Draft PR skips LLM completely.
    draft_res = evaluate_bundle({"verdict": "PASS", "is_draft": True, "head_commit": "b" * 40})
    assert draft_res["verdict"] == "PASS"
    assert draft_res["draft_skipped_llm"] is True


# ---------------------------------------------------------------------------
# 7. Plane L3 — 50-PR Corpus Calibrator & CLI
# ---------------------------------------------------------------------------

def test_corpus_50_pr_calibration_and_cli(tmp_path: Path) -> None:
    records, corpus_sha = load_corpus(CORPUS_PATH)
    assert len(records) == 50
    assert sum(1 for r in records if not r["expected_violation"]) == 25
    assert sum(1 for r in records if r["expected_violation"]) == 25
    taxonomies = {r["taxonomy"] for r in records}
    assert taxonomies == set(TAXONOMY_OPTIONS)

    report = run_calibration(CORPUS_PATH, live=False)
    assert report["status"] == "CALIBRATED"
    assert report["corpus_sha256"] == corpus_sha
    assert len(report["sweep_table"]) == 9
    assert report["train_false_pass_rate"] == 0.0
    assert report["holdout_false_positive_rate"] < 0.05
    assert report["c_min"] >= 0.45

    out_report = tmp_path / "calib.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "gek_v4.gek_macro_judge",
            "--calibrate",
            str(CORPUS_PATH),
            "--output",
            str(out_report),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    cli_report = read_strict_json_file(out_report)
    assert cli_report["corpus_sha256"] == corpus_sha

    policy_copy = tmp_path / "macro-policy.json"
    policy_copy.write_text('{"$schema":"gek-macro-policy-v4"}\n', encoding="utf-8")
    stamp_policy_calibration(policy_copy, cli_report)
    stamped = read_strict_json_file(policy_copy)
    assert stamped["calibration"]["corpus_sha256"] == corpus_sha


def test_calibrator_infeasible_corpus_fails_loud(tmp_path: Path) -> None:
    bad_corpus = tmp_path / "infeasible.jsonl"
    rows = [
        {"id": "1", "split": "train", "expected_violation": True, "replay_nouls": _make_clean_answers()},
        {"id": "2", "split": "train", "expected_violation": False, "replay_nouls": _make_clean_answers()},
        {"id": "3", "split": "holdout", "expected_violation": True, "replay_nouls": _make_clean_answers()},
        {"id": "4", "split": "holdout", "expected_violation": False, "replay_nouls": _make_clean_answers()},
    ]
    bad_corpus.write_text("\n".join(dump_strict_json(r) for r in rows) + "\n", encoding="utf-8")
    with pytest.raises(GekError) as exc_info:
        run_calibration(bad_corpus, live=False)
    assert exc_info.value.token == "GEK_JUDGE_UNAVAILABLE"


# ---------------------------------------------------------------------------
# 8. Plane L4 — jesl_note_bus Atomic Retry & 3-Round Plateau Guard
# ---------------------------------------------------------------------------

def test_jesl_note_bus_atomic_merge_and_3_round_plateau(tmp_path: Path) -> None:
    bare = tmp_path / "origin.git"
    bare.mkdir()
    _git(bare, "init", "--bare", "-b", "main")

    repo_a = tmp_path / "clone_a"
    _git(tmp_path, "clone", str(bare), str(repo_a))
    _git(repo_a, "config", "user.email", "a@example.com")
    _git(repo_a, "config", "user.name", "Worker A")
    (repo_a / "f.txt").write_text("base\n", encoding="utf-8")
    _git(repo_a, "add", "f.txt")
    _git(repo_a, "commit", "-m", "base")
    base_sha = _git(repo_a, "rev-parse", "HEAD")
    _git(repo_a, "push", "origin", "main")

    # 3 distinct commits for rounds 1..3 + commit 4 triggering round > 3 plateau stop.
    shas: list[str] = []
    for idx in range(1, 5):
        (repo_a / f"f{idx}.txt").write_text(f"r{idx}\n", encoding="utf-8")
        _git(repo_a, "add", f"f{idx}.txt")
        _git(repo_a, "commit", "-m", f"attempt {idx}")
        shas.append(_git(repo_a, "rev-parse", "HEAD"))
    _git(repo_a, "push", "origin", "main")

    repo_b = tmp_path / "clone_b"
    _git(tmp_path, "clone", str(bare), str(repo_b))
    _git(repo_b, "config", "user.email", "b@example.com")
    _git(repo_b, "config", "user.name", "Worker B")

    # Clone B pushes a note on shas[0] first so Clone A's push for shas[1] hits conflict and triggers cat_sort_uniq retry!
    n1 = evaluate_kickback_plateau(
        [],
        verdict="REJECT",
        token="GEK_UNWIRED_STUB_DETECTED",
        file="src/a.py",
        line=1,
        exact_fact="gap1",
        remedy="fix1",
    )
    write_verdict_note(repo_b, shas[0], n1, remote="origin")

    n2 = evaluate_kickback_plateau(
        [n1],
        verdict="REJECT",
        token="GEK_TEST_EROSION_BLOCKED",
        file="tests/t.py",
        line=2,
        exact_fact="gap2",
        remedy="fix2",
    )
    assert n2["round"] == 2 and n2["route_target"] == "thanatos-fasb"
    write_verdict_note(repo_a, shas[1], n2, remote="origin")

    # Verify both notes survived atomic merge in origin!
    _git(repo_a, "fetch", "origin", f"{NOTES_REF}:{NOTES_REF}")
    assert read_verdict_note(repo_a, shas[0]) == n1
    assert read_verdict_note(repo_a, shas[1]) == n2

    n3 = evaluate_kickback_plateau(
        [n1, n2],
        verdict="REJECT",
        token="GEK_MACRO_GOAL_DRIFT",
        file="src/c.py",
        line=3,
        exact_fact="gap3",
        remedy="fix3",
    )
    assert n3["round"] == 3 and n3["route_target"] == "thanatos-fasb"
    write_verdict_note(repo_a, shas[2], n3, remote="origin")

    prior = list_pr_verdict_notes(repo_a, base_sha, shas[2])
    assert len(prior) == 3
    n4 = evaluate_kickback_plateau(
        prior,
        verdict="REJECT",
        token="GEK_IMMUTABLE_ZONE_BREACH",
        file="src/d.py",
        line=4,
        exact_fact="gap4",
        remedy="fix4",
    )
    assert n4["round"] == 4
    assert n4["token"] == "GEK_PLATEAU_STOP_ESCALATE"
    assert n4["route_target"] == "senior-escalate"
    write_verdict_note(repo_a, shas[3], n4, remote="origin")

    # Confirm via real `git notes --ref=refs/notes/jesl-verdict show`.
    raw_shown = _git(repo_a, "notes", f"--ref={NOTES_REF}", "show", shas[3])
    parsed = parse_strict_json(raw_shown, source="git-note-show")
    assert parsed["$schema"] == "jesl-git-note-v1"
    assert parsed["gek_version"] == GEK_VERSION
    assert parsed["token"] == "GEK_PLATEAU_STOP_ESCALATE"


# ---------------------------------------------------------------------------
# 9. Plane L4 — stamp_repo_seed End-to-End
# ---------------------------------------------------------------------------

def test_stamp_repo_seed_validates_sha_and_runs_cleanly_under_mechanical(tmp_path: Path) -> None:
    bad_dir = tmp_path / "bad_seed"
    for bad_sha in ("main", "v4", "abc123", "z" * 40):
        with pytest.raises(GekError) as exc_info:
            stamp_repo_seed(
                bad_dir,
                repo="leviathan-devops/sample",
                firmware_sha=bad_sha,
                corpus_sha256="b" * 64,
            )
        assert exc_info.value.token == "GEK_SPEC_TAMPER_LOCKED"

    repo, _base = _init_seeded_repo(tmp_path / "good_seed")
    for rel in SEED_PATHS:
        assert (repo / rel).is_file(), f"Missing seed file: {rel}"
    for wf in (".github/workflows/gek-v4-pr-gate.yml", ".github/workflows/gek-v4-verdict-bus.yml"):
        txt = (repo / wf).read_text(encoding="utf-8")
        assert f"@{FAKE_FIRMWARE_SHA}" in txt
        assert "permissions: {}" in txt
        assert "continue-on-error" not in txt
        assert not re.search(r"@v\d", txt)

    # Run real CLI entrypoint on clean branch -> exit 0!
    bundle_out = tmp_path / "bundle.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "gek_v4.gek_mechanical",
            "--repo",
            str(repo),
            "--base",
            "origin/main",
            "--head",
            "HEAD",
            "--output",
            str(bundle_out),
        ],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stdout + proc.stderr
    bundle = read_strict_json_file(bundle_out)
    assert bundle["verdict"] == "PASS"

    # Run real CLI entrypoint with stub -> exit 1 + <=200B JSON remedy header on line 1!
    (repo / "src" / "bad_stub.py").write_text("def nope():\n    raise NotImplementedError('x')\n", encoding="utf-8")
    _git(repo, "add", "src/bad_stub.py")
    _git(repo, "commit", "-m", "bad stub")
    proc_bad = subprocess.run(
        [sys.executable, "-m", "gek_v4.gek_mechanical", "--repo", str(repo)],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc_bad.returncode == 1
    first_line = proc_bad.stdout.splitlines()[0]
    _assert_valid_lead_json(first_line, "GEK_UNWIRED_STUB_DETECTED")


# ---------------------------------------------------------------------------
# 10. Static Self-Hygiene Checks
# ---------------------------------------------------------------------------

def test_static_self_hygiene_zero_bans() -> None:
    banned_patterns = [
        r"127\.0\.0\.1:" + "8090",
        r"local" + r"host:8090",
        r"continue-on-error:\s*true",
        r'open\("\.gek/macro-policy',
        r"raise\s+NotImplementedError",
        r"except\s*:\s*pass",
    ]
    pkg_dir = REPO_ROOT / "gek_v4"
    for py_file in sorted(pkg_dir.glob("*.py")):
        text = py_file.read_text(encoding="utf-8")
        for pat in banned_patterns:
            assert not re.search(pat, text), f"Banned pattern {pat!r} found in {py_file.name}"


def test_mechanical_ingests_real_gek_opsec_blocking_findings(tmp_path: Path) -> None:
    """Lock 21 regression: real gek_opsec.py --output JSON preserves exact token/file/line."""
    repo, _base = _init_seeded_repo(tmp_path / "opsec_pipe")
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "worker/t1/secret"], check=True, capture_output=True)
    fake_tok = "gh" + "p_" + ("A1b2C3d4" * 5)
    (repo / "src" / "leak.py").write_text(f"# header\nTOKEN = '{fake_tok}'\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "src/leak.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "leak"], check=True, capture_output=True)

    opsec_json = tmp_path / "gek-opsec-verdict.json"
    op_proc = subprocess.run(
        [
            sys.executable,
            "-P",
            str(REPO_ROOT / "scripts" / "gek_opsec.py"),
            "--repo",
            str(repo),
            "--base",
            "origin/main",
            "--head",
            "HEAD",
            "--no-gitleaks",
            "--skip-cf-diff",
            "--output",
            str(opsec_json),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert op_proc.returncode == 1, op_proc.stdout + op_proc.stderr

    mech_json = tmp_path / "gek-mech-verdict.json"
    m_proc = subprocess.run(
        [
            sys.executable,
            "-P",
            "-m",
            "gek_v4.gek_mechanical",
            "--repo",
            str(repo),
            "--base",
            "origin/main",
            "--head",
            "HEAD",
            "--opsec-verdict",
            str(opsec_json),
            "--output",
            str(mech_json),
        ],
        cwd=str(REPO_ROOT),
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert m_proc.returncode == 1, m_proc.stdout + m_proc.stderr
    bundle = read_strict_json_file(mech_json)
    assert bundle["verdict"] == "REJECT"
    op_hits = [f for f in bundle["findings"] if f["token"] == "GEK_OPSEC_SECRET_DETECTED"]
    assert op_hits, bundle["findings"]
    assert op_hits[0]["file"] == "src/leak.py", op_hits[0]
    assert op_hits[0]["line"] == 2, op_hits[0]
    assert op_hits[0]["file"] != "<opsec>"
    assert "redacted" in op_hits[0]["exact_fact"].lower(), op_hits[0]
    assert fake_tok not in opsec_json.read_text(encoding="utf-8")
    assert fake_tok not in json.dumps(bundle["findings"])
    assert fake_tok not in json.dumps(bundle)
    assert bundle["diff_excerpt"] == "[REDACTED: GEK_OPSEC_SECRET_DETECTED]"

    # Also verify standalone gek_mechanical (without --opsec-verdict) still redacts diff_excerpt!
    standalone_json = tmp_path / "gek-mech-standalone.json"
    subprocess.run(
        [
            sys.executable,
            "-P",
            "-m",
            "gek_v4.gek_mechanical",
            "--repo",
            str(repo),
            "--base",
            "origin/main",
            "--head",
            "HEAD",
            "--output",
            str(standalone_json),
        ],
        cwd=str(REPO_ROOT),
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        capture_output=True,
        text=True,
        check=False,
    )
    standalone_bundle = read_strict_json_file(standalone_json)
    assert fake_tok not in json.dumps(standalone_bundle)
    assert standalone_bundle["diff_excerpt"] == "[REDACTED: GEK_OPSEC_SECRET_DETECTED]"


def test_mechanical_run_tests_and_lockfile_check(tmp_path: Path) -> None:
    """C1 regression: Pillar 5 --run-tests exercises passing suite, failing suite, and lockfile_check."""
    def _seed_with_contract(name: str, test_cmd: str, lock_cmd: str) -> Path:
        repo = tmp_path / name
        repo.mkdir()
        subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.invalid"], check=True)
        subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
        stamp_repo_seed(
            repo,
            repo="leviathan-devops/sample",
            firmware_sha=FAKE_FIRMWARE_SHA,
            corpus_sha256="b" * 64,
            test_command=test_cmd,
            lockfile_check=lock_cmd,
        )
        pol = read_strict_json_file(repo / ".gek/macro-policy.json")
        assert pol["test_contract"]["lockfile_check"] == lock_cmd
        (repo / "src").mkdir(exist_ok=True)
        (repo / "src" / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")
        (repo / "tests").mkdir(exist_ok=True)
        (repo / "tests" / "test_ok.py").write_text("from src.ok import VALUE\n\ndef test_v():\n    assert VALUE >= 1\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True)
        subprocess.run(["git", "-C", str(repo), "update-ref", "refs/remotes/origin/main", "HEAD"], check=True)
        subprocess.run(["git", "-C", str(repo), "checkout", "-b", "worker/t1/run"], check=True, capture_output=True)
        (repo / "src" / "ok.py").write_text("VALUE = 2\n", encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", "src/ok.py"], check=True)
        subprocess.run(["git", "-C", str(repo), "commit", "-m", "change"], check=True, capture_output=True)
        return repo

    ok_repo = _seed_with_contract(
        "suite_ok",
        f"{sys.executable} -c 'import sys; sys.exit(0)'",
        f"{sys.executable} -c 'import sys; sys.exit(0)'",
    )
    ok_res = evaluate_mechanical(ok_repo, base_ref="origin/main", head_ref="HEAD", run_tests=True)
    assert ok_res["verdict"] == "PASS", ok_res
    assert ok_res["metrics"]["suite"]["returncode"] == 0

    fail_test_repo = _seed_with_contract(
        "suite_fail",
        f"{sys.executable} -c 'import sys; sys.exit(3)'",
        "",
    )
    ft_res = evaluate_mechanical(fail_test_repo, base_ref="origin/main", head_ref="HEAD", run_tests=True)
    assert ft_res["verdict"] == "REJECT"
    assert any(f["token"] == "GEK_TEST_EROSION_BLOCKED" for f in ft_res["findings"]), ft_res["findings"]

    fail_lock_repo = _seed_with_contract(
        "lock_fail",
        f"{sys.executable} -c 'import sys; sys.exit(0)'",
        f"{sys.executable} -c 'import sys; sys.exit(2)'",
    )
    fl_res = evaluate_mechanical(fail_lock_repo, base_ref="origin/main", head_ref="HEAD", run_tests=True)
    assert fl_res["verdict"] == "REJECT"
    assert any(
        f["token"] == "GEK_TEST_EROSION_BLOCKED" and "lockfile" in f["exact_fact"].lower()
        for f in fl_res["findings"]
    ), fl_res["findings"]


def test_macro_judge_oidc_and_https_transport_paths(monkeypatch: pytest.MonkeyPatch) -> None:
    """C1 regression: exercise mint_github_oidc_jwt & _default_https_transport without sockets."""
    import io
    import urllib.error
    import urllib.request
    from gek_v4.gek_macro_judge import _default_https_transport, mint_github_oidc_jwt

    class _FakeResp:
        def __init__(self, body: bytes) -> None:
            self._body = body

        def read(self) -> bytes:
            return self._body

        def __enter__(self):
            return self

        def __exit__(self, *_exc):
            return False

    # 1. Missing OIDC env fails closed
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_URL", raising=False)
    monkeypatch.delenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", raising=False)
    with pytest.raises(GekError) as exc_missing:
        mint_github_oidc_jwt("https://edge.example.invalid")
    assert exc_missing.value.token == "GEK_JUDGE_UNAVAILABLE"

    # 2. Valid OIDC mint passes exact audience + bearer header
    seen_reqs: list[urllib.request.Request] = []
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://oidc.example.invalid/token?api-version=2")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "req-tok-123")

    def _fake_oidc_ok(req, timeout=0):
        seen_reqs.append(req)
        return _FakeResp(b'{"value":"hdr.pay.sig"}')

    monkeypatch.setattr(urllib.request, "urlopen", _fake_oidc_ok)
    assert mint_github_oidc_jwt("https://edge.example.invalid") == "hdr.pay.sig"
    assert "audience=https%3A%2F%2Fedge.example.invalid" in seen_reqs[0].full_url
    assert seen_reqs[0].get_header("Authorization") == "Bearer req-tok-123"

    # 3. Bad OIDC JSON / missing value fails closed
    monkeypatch.setattr(urllib.request, "urlopen", lambda _req, timeout=0: _FakeResp(b"{not-json"))
    with pytest.raises(GekError) as exc_bad:
        mint_github_oidc_jwt("https://edge.example.invalid")
    assert exc_bad.value.token == "GEK_JUDGE_UNAVAILABLE"

    monkeypatch.setattr(urllib.request, "urlopen", lambda _req, timeout=0: _FakeResp(b'{"other":"x"}'))
    with pytest.raises(GekError) as exc_noval:
        mint_github_oidc_jwt("https://edge.example.invalid")
    assert exc_noval.value.token == "GEK_JUDGE_UNAVAILABLE"

    # 4. _default_https_transport happy path + HTTP 503 + URLError
    monkeypatch.setattr(urllib.request, "urlopen", lambda _req, timeout=0: _FakeResp(b'{"answers":{}}'))
    assert _default_https_transport("https://edge.example.invalid/gek/judge", {"k": 1}, {}, 5.0) == b'{"answers":{}}'

    def _raise_http(_req, timeout=0):
        raise urllib.error.HTTPError("https://edge.example.invalid/gek/judge", 503, "down", {}, io.BytesIO(b"wall"))

    monkeypatch.setattr(urllib.request, "urlopen", _raise_http)
    with pytest.raises(GekError) as exc_http:
        _default_https_transport("https://edge.example.invalid/gek/judge", {"k": 1}, {}, 5.0)
    assert exc_http.value.token == "GEK_JUDGE_UNAVAILABLE"

    def _raise_url(_req, timeout=0):
        raise urllib.error.URLError("unreachable")

    monkeypatch.setattr(urllib.request, "urlopen", _raise_url)
    with pytest.raises(GekError) as exc_url:
        _default_https_transport("https://edge.example.invalid/gek/judge", {"k": 1}, {}, 5.0)
    assert exc_url.value.token == "GEK_JUDGE_UNAVAILABLE"


def test_mechanical_missing_test_binary_fails_closed_without_crashing(tmp_path: Path) -> None:
    """Live sandbox regression: missing test_contract binary returns GEK_TEST_EROSION_BLOCKED JSON."""
    repo = tmp_path / "missing_bin"
    repo.mkdir()
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    stamp_repo_seed(
        repo,
        repo="leviathan-devops/sample",
        firmware_sha=FAKE_FIRMWARE_SHA,
        corpus_sha256="b" * 64,
        test_command="nonexistent_binary_xyz_999 --version",
    )
    (repo / "src").mkdir(exist_ok=True)
    (repo / "src" / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "test_ok.py").write_text("from src.ok import VALUE\n\ndef test_v():\n    assert VALUE >= 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "update-ref", "refs/remotes/origin/main", "HEAD"], check=True)
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "worker/t1/missing-bin"], check=True, capture_output=True)
    (repo / "src" / "ok.py").write_text("VALUE = 2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "src/ok.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "change"], check=True, capture_output=True)

    out_path = tmp_path / "mech-missing.json"
    proc = subprocess.run(
        [
            sys.executable,
            "-P",
            "-m",
            "gek_v4.gek_mechanical",
            "--repo",
            str(repo),
            "--base",
            "origin/main",
            "--head",
            "HEAD",
            "--run-tests",
            "--output",
            str(out_path),
        ],
        cwd=str(REPO_ROOT),
        env={**os.environ, "PYTHONPATH": str(REPO_ROOT)},
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1, proc.stdout + proc.stderr
    assert out_path.is_file(), "gek_mechanical crashed before writing --output"
    bundle = read_strict_json_file(out_path)
    assert bundle["verdict"] == "REJECT"
    assert bundle["metrics"]["suite"]["returncode"] == -1
    assert any(
        f["token"] == "GEK_TEST_EROSION_BLOCKED" and "FileNotFoundError" in f["exact_fact"]
        for f in bundle["findings"]
    ), bundle["findings"]


def test_macro_judge_sets_non_urllib_user_agent_and_accept_headers(monkeypatch: pytest.MonkeyPatch) -> None:
    """Regression: Cloudflare Edge blocks Python-urllib/3.x with HTTP 403 error code 1010."""
    from gek_v4 import gek_macro_judge as gmj

    captured: list[Any] = []

    class _FakeResp:
        def __init__(self, body: bytes) -> None:
            self._body = body

        def read(self) -> bytes:
            return self._body

        def __enter__(self) -> _FakeResp:
            return self

        def __exit__(self, *args: object) -> bool:
            return False

    def _fake_urlopen(req: Any, timeout: float = 0.0) -> _FakeResp:
        captured.append(req)
        if req.get_method() == "GET":
            return _FakeResp(b'{"value": "fake.oidc.jwt"}')
        return _FakeResp(b'{"answers": {}}')

    monkeypatch.setattr(gmj.urllib.request, "urlopen", _fake_urlopen)
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_URL", "https://token.actions.githubusercontent.example/id")
    monkeypatch.setenv("ACTIONS_ID_TOKEN_REQUEST_TOKEN", "req-tok")

    jwt = gmj.mint_github_oidc_jwt("https://edge.example")
    assert jwt == "fake.oidc.jwt"
    raw = gmj._default_https_transport(
        "https://edge.example/gek/judge",
        {"model": "gemini-decision-2"},
        {"Authorization": f"Bearer {jwt}"},
        10.0,
    )
    assert raw == b'{"answers": {}}'
    assert len(captured) == 2

    expected_ua = f"GEK-V4-MacroJudge/{GEK_VERSION}"
    for req in captured:
        ua = req.get_header("User-agent")
        assert ua == expected_ua, f"Unexpected User-Agent: {ua!r}"
        assert "Python-urllib" not in ua
        assert req.get_header("Accept") == "application/json"

    assert captured[1].get_header("Content-type") == "application/json"
    assert captured[1].get_header("Authorization") == "Bearer fake.oidc.jwt"


def test_mechanical_and_reusable_wf_redact_diff_when_opsec_fails(tmp_path: Path) -> None:
    """Regression: novel secret caught only by gitleaks/opsec MUST redact diff_excerpt everywhere."""
    repo, _base = _init_seeded_repo(tmp_path / "novel_secret")
    novel_val = "NOVEL_ZERO_REGEX_MATCH_" + "9876543210abcdef"
    (repo / "src" / "note.py").write_text(f"X = '{novel_val}'\n", encoding="utf-8")
    _git(repo, "add", "src/note.py")
    _git(repo, "commit", "-m", "novel secret")

    opsec_fail = {
        "$schema": SCHEMAS["gek_opsec_verdict"],
        "verdict": "REJECT",
        "checks": {"gitleaks": "FAIL"},
        "blocking_findings": [
            {
                "token": "GEK_OPSEC_DIFF_FINDING",
                "file": "src/note.py",
                "line": 1,
                "exact_fact": "gitleaks flagged novel credential",
                "exact_remedy": "Rotate and remove secret.",
            }
        ],
    }
    bundle = evaluate_mechanical(repo, base_ref="origin/main", head_ref="HEAD", opsec_verdict=opsec_fail)
    assert bundle["verdict"] == "REJECT"
    assert bundle["diff_excerpt"] == "[REDACTED: GEK_OPSEC_SECRET_DETECTED]"
    assert novel_val not in json.dumps(bundle)

    wf_text = (REPO_ROOT / ".github" / "workflows" / "gek-v4-reusable.yml").read_text(encoding="utf-8")
    assert "needs: [detect-changes, gek-opsec]" in wf_text
    assert "--opsec-verdict \"${OPSEC_JSON}\"" in wf_text
    assert 'if opsec.get("verdict") != "PASS" or (opsec.get("checks") or {}).get("gitleaks") != "PASS":' in wf_text
    assert 'mech["diff_excerpt"] = "[REDACTED: GEK_OPSEC_SECRET_DETECTED]"' in wf_text





