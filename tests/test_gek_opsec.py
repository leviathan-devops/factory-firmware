"""L0-L2 pytest suite for gek_opsec.py, pre_public_checklist.py, and reusable workflows."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPTS_DIR = REPO_ROOT / "scripts"
ANCHOR_TMPL = REPO_ROOT.parent / "w2-anchor-tmpl"
CF_SKILL_DIR = Path.home() / ".gemini" / "config" / "skills" / "security-audit"

sys.path.insert(0, str(SCRIPTS_DIR))
import gek_opsec  # noqa: E402
import pre_public_checklist  # noqa: E402


def _init_git_repo(path: Path) -> None:
    subprocess.run(["git", "init", "-b", "main", str(path)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(path), "config", "user.email", "test@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(path), "config", "user.name", "Test Bot"], check=True)
    (path / "README.md").write_text("# Clean test repo\n", encoding="utf-8")
    (path / "THREAT-MODEL.md").write_text(
        "# Threat model: Test\n<!-- threat-model-format: 1 -->\n\n## System\nTest system.\n",
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(path), "add", "."], check=True)
    subprocess.run(["git", "-C", str(path), "commit", "-m", "init"], check=True, capture_output=True)


def _branch_commit(repo: Path, branch: str, files: dict[str, str], msg: str = "pr change") -> None:
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", branch], check=True, capture_output=True)
    for rel, content in files.items():
        fp = repo / rel
        fp.parent.mkdir(parents=True, exist_ok=True)
        fp.write_text(content, encoding="utf-8")
        subprocess.run(["git", "-C", str(repo), "add", rel], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", msg], check=True, capture_output=True)


def test_clean_pr_passes_all_opsec_checks(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)
    _branch_commit(
        tmp_path,
        "worker/t1/clean",
        {"src/app.py": "def add(a: int, b: int) -> int:\n    return a + b\n"},
    )
    verdict = gek_opsec.run_opsec_audit(
        repo=tmp_path,
        base_ref="main",
        head_ref="HEAD",
        run_gitleaks_flag=True,
        security_audit_dir=str(CF_SKILL_DIR) if CF_SKILL_DIR.is_dir() else None,
        skip_cf_diff=not CF_SKILL_DIR.is_dir(),
    )
    assert verdict["$schema"] == "gek-opsec-verdict-v4"
    assert verdict["verdict"] == "PASS", verdict
    assert verdict["blocking_findings"] == []
    assert verdict["checks"]["secret_scan"] == "PASS"
    assert verdict["checks"]["forbidden_paths"] == "PASS"
    assert verdict["checks"]["symlinks"] == "PASS"
    if CF_SKILL_DIR.is_dir():
        assert verdict["threat_model_source"] == "main:THREAT-MODEL.md"
        assert verdict["checks"]["cf_diff_review"] == "PASS"


def test_secret_detected_and_redacted(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)
    # Construct synthetic token dynamically so scanners never flag this test file.
    fake_tok = "gh" + "p_" + ("A1b2C3d4" * 5)
    _branch_commit(tmp_path, "worker/t1/secret", {"config.py": f'TOKEN = "{fake_tok}"\n'})
    sarif_out = tmp_path / "out.sarif"
    proc = subprocess.run(
        [
            sys.executable,
            str(SCRIPTS_DIR / "gek_opsec.py"),
            "--repo",
            str(tmp_path),
            "--base",
            "main",
            "--head",
            "HEAD",
            "--skip-cf-diff",
            "--sarif",
            str(sarif_out),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 1
    data = gek_opsec.strict_json_loads(proc.stdout)
    assert data["verdict"] == "REJECT"
    assert any(f["token"] == "GEK_OPSEC_SECRET_DETECTED" for f in data["blocking_findings"])
    # Cloudflare SECRET_RULE: raw secret must NEVER appear in verdict JSON or SARIF!
    assert fake_tok not in proc.stdout
    sarif_txt = sarif_out.read_text(encoding="utf-8")
    assert fake_tok not in sarif_txt
    sarif = gek_opsec.strict_json_loads(sarif_txt)
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["results"]


def test_high_entropy_assignment_detected(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)
    # Mixed-case/symbol high-entropy dummy literal (>=24 chars, entropy >=4.5)
    ent_val = "Zx9!kL2@mP7#qR4$tV8%wY3^nB6&"
    _branch_commit(tmp_path, "worker/t1/ent", {"settings.py": f'api_key = "{ent_val}"\n'})
    verdict = gek_opsec.run_opsec_audit(tmp_path, base_ref="main", head_ref="HEAD", run_gitleaks_flag=False, skip_cf_diff=True)
    assert verdict["verdict"] == "REJECT"
    assert any(f["rule_id"] == "secret/high-entropy-assignment" for f in verdict["blocking_findings"])
    assert ent_val not in json.dumps(verdict)


@pytest.mark.parametrize("bad_path", [".env", ".env.prod", "certs/priv.pem", "keys/id.key", "auth.token", "state.sqlite"])
def test_forbidden_secret_paths_blocked(tmp_path: Path, bad_path: str) -> None:
    _init_git_repo(tmp_path)
    _branch_commit(tmp_path, f"worker/t1/{bad_path.replace('/', '_').replace('.', '_')}", {bad_path: "dummy\n"})
    verdict = gek_opsec.run_opsec_audit(tmp_path, base_ref="main", head_ref="HEAD", run_gitleaks_flag=False, skip_cf_diff=True)
    assert verdict["verdict"] == "REJECT"
    assert verdict["checks"]["forbidden_paths"] == "FAIL"
    assert any(f["token"] == "GEK_OPSEC_SECRET_DETECTED" and f["rule_id"] == "opsec/forbidden-path" for f in verdict["blocking_findings"])


def test_escaping_symlink_blocked_and_safe_symlink_allowed(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)
    subprocess.run(["git", "-C", str(tmp_path), "checkout", "-b", "worker/t1/sym-escape"], check=True, capture_output=True)
    os.symlink("../../etc/passwd", tmp_path / "escape_link")
    subprocess.run(["git", "-C", str(tmp_path), "add", "escape_link"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "add escaping symlink"], check=True, capture_output=True)

    verdict = gek_opsec.run_opsec_audit(tmp_path, base_ref="main", head_ref="HEAD", run_gitleaks_flag=False, skip_cf_diff=True)
    assert verdict["verdict"] == "REJECT"
    assert verdict["checks"]["symlinks"] == "FAIL"
    assert any(f["token"] == "GEK_OPSEC_SYMLINK_ESCAPE" for f in verdict["blocking_findings"])

    # Absolute symlink also rejected
    subprocess.run(["git", "-C", str(tmp_path), "checkout", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "checkout", "-b", "worker/t1/sym-abs"], check=True, capture_output=True)
    os.symlink("/etc/hosts", tmp_path / "abs_link")
    subprocess.run(["git", "-C", str(tmp_path), "add", "abs_link"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "add abs symlink"], check=True, capture_output=True)
    verdict_abs = gek_opsec.run_opsec_audit(tmp_path, base_ref="main", head_ref="HEAD", run_gitleaks_flag=False, skip_cf_diff=True)
    assert any(f["token"] == "GEK_OPSEC_SYMLINK_ESCAPE" for f in verdict_abs["blocking_findings"])

    # Intra-repo safe relative symlink passes
    subprocess.run(["git", "-C", str(tmp_path), "checkout", "main"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(tmp_path), "checkout", "-b", "worker/t1/sym-safe"], check=True, capture_output=True)
    os.symlink("README.md", tmp_path / "docs_link.md")
    subprocess.run(["git", "-C", str(tmp_path), "add", "docs_link.md"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "add safe symlink"], check=True, capture_output=True)
    verdict_safe = gek_opsec.run_opsec_audit(tmp_path, base_ref="main", head_ref="HEAD", run_gitleaks_flag=False, skip_cf_diff=True)
    assert verdict_safe["checks"]["symlinks"] == "PASS"


@pytest.mark.parametrize(
    ("name", "yaml_body", "expected_rule"),
    [
        (
            "mutable-v4",
            """name: bad
on: pull_request
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@v4
""",
            "workflow/mutable-action-ref",
        ),
        (
            "raw-event-title-in-run",
            """name: bad
on: pull_request
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo "${{ event.pull_request.title }}"
""",
            "workflow/raw-event-in-run",
        ),
        (
            "prt-head-checkout",
            """name: bad
on: pull_request_target
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1
        with:
          ref: ${{ github.event.pull_request.head.sha }}
""",
            "workflow/pull-request-target-head-checkout",
        ),
        (
            "self-hosted-runner",
            """name: bad
on: pull_request
permissions: {}
jobs:
  j:
    runs-on: self-hosted
    timeout-minutes: 5
    steps:
      - run: echo hi
""",
            "workflow/self-hosted-runner-forbidden",
        ),
        (
            "continue-on-error-true",
            """name: bad
on: pull_request
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo hi
        continue-on-error: true
""",
            "workflow/continue-on-error-forbidden",
        ),
        (
            "local-8090",
            """name: bad
on: pull_request
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: curl http://""" + "127.0.0.1" + ":8090" + """/health
""",
            "workflow/local-systemone-endpoint",
        ),
        (
            "missing-top-perms",
            """name: bad
on: pull_request
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    steps:
      - run: echo hi
""",
            "workflow/missing-top-level-permissions",
        ),
        (
            "workflow-run-no-fork-guard",
            """name: bad
on:
  workflow_run:
    workflows: ["Gate"]
    types: [completed]
permissions: {}
jobs:
  j:
    runs-on: ubuntu-latest
    timeout-minutes: 5
    permissions:
      id-token: write
    steps:
      - run: echo hi
""",
            "workflow/missing-fork-quarantine",
        ),
    ],
)
def test_workflow_ast_blocks_unsafe_patterns(tmp_path: Path, name: str, yaml_body: str, expected_rule: str) -> None:
    wf = tmp_path / f"{name}.yml"
    wf.write_text(yaml_body, encoding="utf-8")
    findings = gek_opsec.audit_workflow_file(wf)
    assert any(f.token == "GEK_OPSEC_WORKFLOW_UNSAFE" and f.rule_id == expected_rule for f in findings), findings


def test_cf_diff_review_blocking_malformed_and_partial(tmp_path: Path) -> None:
    if not CF_SKILL_DIR.is_dir():
        pytest.skip("cloudflare/security-audit-skill not present")

    _init_git_repo(tmp_path)
    _branch_commit(
        tmp_path,
        "worker/t1/cf",
        {"src/handler.py": "def handle(user_input: str) -> str:\n    return user_input\n" * 5},
    )

    # 1. Blocking finding (gate exit 1) -> GEK_OPSEC_DIFF_FINDING
    blocking_reply = tmp_path / "blocking.json"
    blocking_reply.write_text(
        json.dumps(
            {
                "findings": [
                    {
                        "title": "Command injection in handler",
                        "severity": "high",
                        "confidence": "high",
                        "category": "command-injection",
                        "cwe": "CWE-78",
                        "file": "src/handler.py",
                        "line": 1,
                        "attacker": "untrusted caller",
                        "path": "src/handler.py:1",
                        "missing_control": "input validation",
                        "impact": "remote command execution",
                        "fix": "use allowlist",
                    }
                ],
                "notes": [],
                "known": [],
                "threat_model_updates": [],
                "threat_model_conflict": [],
            }
        ),
        encoding="utf-8",
    )
    st, tm_src, f_block, _w = gek_opsec.run_cf_diff_review(
        tmp_path, "main", "HEAD", CF_SKILL_DIR, review_output=blocking_reply
    )
    assert st == "FAIL"
    assert tm_src == "main:THREAT-MODEL.md"
    assert any(f.token == "GEK_OPSEC_DIFF_FINDING" for f in f_block), f_block

    # 2. Malformed reviewer output (gate exit 2) -> fail-closed GEK_OPSEC_DIFF_FINDING
    bad_reply = tmp_path / "malformed.txt"
    bad_reply.write_text("not valid json at all", encoding="utf-8")
    st2, _tm2, f_bad, _w2 = gek_opsec.run_cf_diff_review(
        tmp_path, "main", "HEAD", CF_SKILL_DIR, review_output=bad_reply
    )
    assert st2 == "FAIL"
    assert any(f.token == "GEK_OPSEC_DIFF_FINDING" and "incomplete-or-malformed" in f.rule_id for f in f_bad)

    # 3. Partial coverage (max_diff_bytes too tiny) -> fail-closed GEK_OPSEC_DIFF_FINDING
    st3, _tm3, f_part, _w3 = gek_opsec.run_cf_diff_review(
        tmp_path, "main", "HEAD", CF_SKILL_DIR, max_diff_bytes=20
    )
    assert st3 == "FAIL"
    assert any(f.token == "GEK_OPSEC_DIFF_FINDING" and "partial-coverage" in f.rule_id for f in f_part)


def test_self_audit_own_and_anchor_workflows() -> None:
    own_wf = REPO_ROOT / ".github" / "workflows"
    own_findings = gek_opsec.audit_workflows_dir(own_wf)
    assert own_findings == [], own_findings

    if ANCHOR_TMPL.is_dir():
        tmpl_findings = gek_opsec.audit_workflows_dir(ANCHOR_TMPL / ".github" / "workflows")
        assert tmpl_findings == [], tmpl_findings


def test_pre_public_checklist_fail_closed_and_20_of_20(tmp_path: Path) -> None:
    _init_git_repo(tmp_path)
    # Without live GitHub receipts / governance files, checklist MUST fail closed (<20/20)
    report_fail = pre_public_checklist.evaluate_checklist(tmp_path, security_audit_dir=str(CF_SKILL_DIR))
    assert report_fail["total"] == 20
    assert report_fail["passed"] is False
    assert report_fail["score"] < 20

    # Verify anchor template passes every local static control cleanly when receipts supplied
    if ANCHOR_TMPL.is_dir():
        receipt = {
            "github_secret_scanning": {"secret_scanning": "enabled", "push_protection": "enabled"},
            "rulesets": {"sealed-main": "active", "opsec-push-rules": "active"},
            "oidc_claims_verified": True,
            "webhook_hmac_verified": True,
            "cf_security_audit_baseline": "PASS",
        }
        report_tmpl = pre_public_checklist.evaluate_checklist(
            ANCHOR_TMPL,
            receipt=receipt,
            security_audit_dir=str(CF_SKILL_DIR),
        )
        failed_items = [i for i in report_tmpl["items"] if i["status"] != "PASS"]
        assert report_tmpl["score"] == 20, failed_items
        assert report_tmpl["passed"] is True


def test_python_safe_path_blocks_cwd_shadow_hijack(tmp_path: Path) -> None:
    """Lock 21 regression: python3 -P prevents untrusted cwd gek_v4/ from hijacking -m."""
    hostile_pkg = tmp_path / "gek_v4"
    hostile_pkg.mkdir()
    marker = tmp_path / "HIJACKED"
    (hostile_pkg / "__init__.py").write_text("", encoding="utf-8")
    (hostile_pkg / "gek_mechanical.py").write_text(
        f"import pathlib\npathlib.Path({str(marker)!r}).write_text('pwned', encoding='utf-8')\n",
        encoding="utf-8",
    )
    env = {**os.environ, "PYTHONPATH": str(REPO_ROOT)}

    # Positive control: WITHOUT -P, Python -m executes the hostile cwd module.
    pos = subprocess.run(
        [sys.executable, "-m", "gek_v4.gek_mechanical", "--help"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert pos.returncode == 0
    assert marker.is_file(), "Expected positive control without -P to trigger cwd shadow import"
    marker.unlink()

    # Fixed command: WITH -P, hostile cwd module is never loaded and real gek_v4 runs.
    safe = subprocess.run(
        [sys.executable, "-P", "-m", "gek_v4.gek_mechanical", "--help"],
        cwd=str(tmp_path),
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert safe.returncode == 0
    assert "GEK V4 deterministic mechanical gate" in safe.stdout
    assert not marker.exists(), "python3 -P allowed hostile cwd gek_v4 shadow hijack!"


def test_stamp_repo_seed_and_reusable_workflows_lock21_contracts(tmp_path: Path) -> None:
    """Lock 21 regression: seed inputs, actions:read, zero private IDs, HEAD_SHA & -P pins."""
    sys.path.insert(0, str(REPO_ROOT))
    from gek_v4.stamp_repo_seed import DEFAULT_EDGE_URL, stamp_repo_seed

    assert DEFAULT_EDGE_URL == "${{ vars.GEK_EDGE_URL }}"
    assert ("workers" + ".dev") not in DEFAULT_EDGE_URL
    assert ("crypto" + "forex") not in DEFAULT_EDGE_URL.lower()

    fw_sha = "a" * 40
    stamp_repo_seed(
        tmp_path,
        repo="leviathan-devops/sample",
        firmware_sha=fw_sha,
        corpus_sha256="b" * 64,
    )
    pr_wf = (tmp_path / ".github/workflows/gek-v4-pr-gate.yml").read_text(encoding="utf-8")
    bus_wf = (tmp_path / ".github/workflows/gek-v4-verdict-bus.yml").read_text(encoding="utf-8")
    assert "is_draft:" not in pr_wf
    assert "name: GEK V4 PR Gate" in pr_wf
    assert f"firmware_ref: {fw_sha}" in pr_wf
    assert "base_ref: main" in pr_wf
    assert "actions: read" in bus_wf
    assert 'workflows: ["GEK V4 PR Gate"]' in bus_wf
    assert 'pr_workflow_name: "GEK V4 PR Gate"' in bus_wf
    assert f"firmware_ref: {fw_sha}" in bus_wf
    assert "edge_url: ${{ vars.GEK_EDGE_URL }}" in bus_wf
    assert ("workers" + ".dev") not in bus_wf
    assert gek_opsec.audit_workflows_dir(tmp_path / ".github/workflows") == []

    reusable = (REPO_ROOT / ".github/workflows/gek-v4-reusable.yml").read_text(encoding="utf-8")
    verdict_bus = (REPO_ROOT / ".github/workflows/gek-v4-verdict-bus.yml").read_text(encoding="utf-8")
    assert "python3 -P .gek-firmware/scripts/gek_opsec.py" in reusable
    assert 'PYTHONPATH="$(pwd)/.gek-firmware" python3 -P -m gek_v4.gek_mechanical' in reusable
    assert "PR_HEAD_SHA: ${{ github.event.pull_request.head.sha }}" in reusable
    assert "ref: ${{ needs.detect-changes.outputs.head_sha }}" in reusable
    assert '--head "${HEAD_SHA}"' in reusable
    assert 'default: ""' in reusable
    assert 'default: ""' in verdict_bus
    assert "python3 -P - <<'PY'" in verdict_bus
    assert '"-P",\n                  "-m",\n                  "gek_v4.jesl_note_bus"' in verdict_bus
    assert '"-P",\n                  "-m",\n                  "gek_v4.gek_macro_judge"' in verdict_bus


def test_pre_public_checklist_scans_frozen_contracts_without_exemption(tmp_path: Path) -> None:
    """Lock 21 regression: CONTRACTS_V3_V4_FROZEN.json is NOT exempted from Check #2."""
    _init_git_repo(tmp_path)
    private_url = "https://demo." + "crypto" + "forex" + "." + "workers" + ".dev"
    loopback_addr = "127.0.0.1" + ":" + "8789"
    (tmp_path / "CONTRACTS_V3_V4_FROZEN.json").write_text(
        json.dumps({"edge_public_url": private_url, "bridge": loopback_addr}),
        encoding="utf-8",
    )
    subprocess.run(["git", "-C", str(tmp_path), "add", "CONTRACTS_V3_V4_FROZEN.json"], check=True)
    subprocess.run(["git", "-C", str(tmp_path), "commit", "-m", "add private contract"], check=True, capture_output=True)

    report = pre_public_checklist.evaluate_checklist(tmp_path, security_audit_dir=str(CF_SKILL_DIR))
    check_2 = next(item for item in report["items"] if item["id"] == 2)
    assert check_2["status"] == "FAIL", check_2
    assert "CONTRACTS_V3_V4_FROZEN.json:workers-dev-url" in check_2["evidence"]
    assert "CONTRACTS_V3_V4_FROZEN.json:private-handle" in check_2["evidence"]
    assert "CONTRACTS_V3_V4_FROZEN.json:local-bridge-port" in check_2["evidence"]


def test_stamp_repo_seed_rejects_workflow_injection(tmp_path: Path) -> None:
    """Lock 21 regression: reject YAML injection across edge_url, firmware_repo, repo, owner."""
    sys.path.insert(0, str(REPO_ROOT))
    from gek_v4 import GekError
    from gek_v4.stamp_repo_seed import stamp_repo_seed

    base_kwargs = dict(
        repo="leviathan-devops/sample",
        firmware_sha="a" * 40,
        corpus_sha256="b" * 64,
    )
    bad_cases = [
        {"edge_url": 'x"\n    permissions: write-all'},
        {"edge_url": "https://example.invalid/\n"},
        {"edge_url": "http://insecure.example"},
        {"firmware_repo": "org/repo\n    permissions: write-all"},
        {"repo": 'org/repo"bad'},
        {"owner": "@bad\n/ *"},
    ]
    for override in bad_cases:
        with pytest.raises(GekError) as exc_info:
            stamp_repo_seed(tmp_path / "inj", **{**base_kwargs, **override})
        assert exc_info.value.token == "GEK_JSON_STRICT_REJECT", override


def test_verdict_bus_recomputes_mechanical_and_pins_firmware_sha(tmp_path: Path) -> None:
    """Lock 21 regression: no mutable main ref, canonical tokens, forged artifact rejected."""
    import re
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import yaml

    wf_text = (REPO_ROOT / ".github/workflows/gek-v4-verdict-bus.yml").read_text(encoding="utf-8")
    assert "inputs.firmware_ref || 'main'" not in wf_text
    assert "ref: ${{ inputs.firmware_ref || github.sha }}" in wf_text
    assert "REFUSAL_TOKEN_SET" in wf_text
    assert "INVALID_FIRMWARE_REF" in wf_text
    assert "commits/{head_sha}/pulls" in wf_text

    # Zero GEK_DIFF_RANGE_INVALID anywhere in gek_v4/ or scripts/
    for folder in (REPO_ROOT / "gek_v4", REPO_ROOT / "scripts"):
        for py in folder.glob("*.py"):
            assert "GEK_DIFF_RANGE_INVALID" not in py.read_text(encoding="utf-8"), py

    # Live runtime proof: forged PASS + is_draft=True artifact on a PR with a stub MUST REJECT.
    wf_doc = yaml.safe_load(wf_text)
    py_src = re.search(r"python3\s+-P\s+-\s+<<'PY'\n(.*?)\nPY", wf_doc["jobs"]["verdict-bus"]["steps"][-1]["run"], re.S).group(1)

    received: list[tuple[str, dict]] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"[]")

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            received.append((self.path, json.loads(self.rfile.read(n).decode("utf-8"))))
            self.send_response(201)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    bare = tmp_path / "origin.git"
    repo = tmp_path / "repo"
    rtmp = tmp_path / "rtmp"
    (rtmp / "bundle").mkdir(parents=True)
    subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True)
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", str(bare)], check=True)

    sys.path.insert(0, str(REPO_ROOT))
    from gek_v4.stamp_repo_seed import stamp_repo_seed

    stamp_repo_seed(repo, repo="leviathan-devops/test", firmware_sha="a" * 40, corpus_sha256="b" * 64)
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True)
    base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    subprocess.run(["git", "-C", str(repo), "push", "-u", "origin", "main"], check=True, capture_output=True)

    # Push a PR commit containing an unwired NotImplementedError stub onto origin (not checked out on main!).
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "worker/t1/forged"], check=True, capture_output=True)
    (repo / "stub.py").write_text("def bad():\n    raise NotImplementedError('forged')\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "stub.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "stub"], check=True, capture_output=True)
    head_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    subprocess.run(["git", "-C", str(repo), "push", "origin", "worker/t1/forged"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, capture_output=True)
    os.symlink(str(REPO_ROOT), repo / ".gek-firmware")

    # Forged bundle claims BOTH mechanical=PASS and is_draft=True!
    forged_bundle = {
        "$schema": "gek-verdict-bundle-v4",
        "repository": "leviathan-devops/test",
        "head_repository": "leviathan-devops/test",
        "event_name": "pull_request",
        "base_sha": base_sha,
        "head_sha": head_sha,
        "is_draft": True,
        "overall_status": "PASS",
        "opsec": {"verdict": "PASS", "blocking_findings": []},
        "mechanical": {"verdict": "PASS", "head_commit": head_sha, "findings": []},
    }
    (rtmp / "bundle" / "gek-verdict-bundle.json").write_text(json.dumps(forged_bundle), encoding="utf-8")

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        patched = py_src.replace(
            "https://api.github.com/repos/{repo}/", f"http://127.0.0.1:{port}/repos/{{repo}}/"
        )
        env = {
            **os.environ,
            "RUNNER_TEMP": str(rtmp),
            "GH_TOKEN": "dummy",
            "CUR_REPO": "leviathan-devops/test",
            "GEK_EDGE_URL": "",
            "GEMINI_API_KEY": "",
            "FIRMWARE_REF_INPUT": "a" * 40,
            "WF_RUN_HEAD_SHA": head_sha,
            "WF_RUN_HEAD_REPO": "leviathan-devops/test",
        }
        proc = subprocess.run([sys.executable, "-P", "-c", patched], cwd=str(repo), env=env, capture_output=True, text=True)
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert not (repo / "stub.py").exists(), "verdict-bus checked out PR head into working tree!"
        note = json.loads(
            subprocess.check_output(["git", "-C", str(bare), "notes", "--ref=jesl-verdict", "show", head_sha], text=True)
        )
        assert note["verdict"] == "REJECT", note
        assert note["token"] == "GEK_UNWIRED_STUB_DETECTED", note
        assert received and received[0][1]["conclusion"] == "failure", received
    finally:
        srv.shutdown()


def test_diff_scan_catches_plus_plus_prefixed_secret_and_line_numbers(tmp_path: Path) -> None:
    """Lock 21 regression: added line starting with '++ ' renders as '+++ ' and must be scanned."""
    _init_git_repo(tmp_path)
    fake_tok = "gh" + "p_" + ("A1b2C3d4" * 5)
    _branch_commit(
        tmp_path,
        "worker/t1/plusplus-secret",
        {
            "notes.txt": f'line one\n++ "{fake_tok}"\nline three\n',
        },
    )
    verdict = gek_opsec.run_opsec_audit(
        repo=tmp_path,
        base_ref="main",
        head_ref="HEAD",
        run_gitleaks_flag=False,
        skip_cf_diff=True,
    )
    assert verdict["verdict"] == "REJECT", verdict
    hits = [f for f in verdict["blocking_findings"] if f["token"] == "GEK_OPSEC_SECRET_DETECTED"]
    assert hits, verdict
    assert hits[0]["file"] == "notes.txt", hits[0]
    assert hits[0]["line"] == 2, hits[0]
    assert fake_tok not in json.dumps(verdict)


def test_pyproject_discovers_scripts_namespace_package() -> None:
    """Lock 21 regression: PEP 420 scripts namespace package is included by setuptools."""
    import tomllib

    cfg = tomllib.loads((REPO_ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    find_cfg = cfg["tool"]["setuptools"]["packages"]["find"]
    assert find_cfg.get("namespaces") is True
    assert not (REPO_ROOT / "scripts" / "__init__.py").exists()
    from setuptools import find_namespace_packages

    pkgs = find_namespace_packages(where=str(REPO_ROOT), include=find_cfg["include"])
    assert "gek_v4" in pkgs
    assert "scripts" in pkgs


def test_require_gitleaks_fails_closed_and_workflow_pins_v8_24_2(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """C1 regression: --require-gitleaks fails closed when missing/disabled and WF A pins SHA-256."""
    _init_git_repo(tmp_path)
    _branch_commit(tmp_path, "worker/t1/gl", {"ok.txt": "clean\n"})

    monkeypatch.setattr(gek_opsec.shutil, "which", lambda _name: None)
    verdict = gek_opsec.run_opsec_audit(
        repo=tmp_path,
        base_ref="main",
        head_ref="HEAD",
        run_gitleaks_flag=True,
        require_gitleaks=True,
        skip_cf_diff=True,
    )
    assert verdict["verdict"] == "REJECT", verdict
    assert verdict["checks"]["gitleaks"] == "FAIL", verdict
    assert any(
        f["token"] == "GEK_OPSEC_DIFF_FINDING" and f["rule_id"] == "gitleaks/missing-required-binary"
        for f in verdict["blocking_findings"]
    ), verdict

    # CLI conflict (--no-gitleaks + --require-gitleaks) also fails closed.
    cli = subprocess.run(
        [
            sys.executable,
            "-P",
            str(SCRIPTS_DIR / "gek_opsec.py"),
            "--repo",
            str(tmp_path),
            "--base",
            "main",
            "--head",
            "HEAD",
            "--no-gitleaks",
            "--require-gitleaks",
            "--skip-cf-diff",
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert cli.returncode == 1
    cli_data = gek_opsec.strict_json_loads(cli.stdout)
    assert cli_data["checks"]["gitleaks"] == "FAIL"
    assert any(f["rule_id"] == "gitleaks/missing-required-binary" for f in cli_data["blocking_findings"])

    reusable = (REPO_ROOT / ".github/workflows/gek-v4-reusable.yml").read_text(encoding="utf-8")
    assert "--require-gitleaks" in reusable
    assert "fa0500f6b7e41d28791ebc680f5dd9899cd42b58629218a5f041efa899151a8e" in reusable
    assert "--run-tests" in reusable


def test_verdict_bus_no_concurrency_deadlock_and_optional_secret(tmp_path: Path) -> None:
    """Live GH Actions regression: prevent caller/reusable concurrency self-deadlock."""
    import yaml

    sys.path.insert(0, str(REPO_ROOT))
    from gek_v4.stamp_repo_seed import stamp_repo_seed

    stamp_repo_seed(
        tmp_path,
        repo="leviathan-devops/sample",
        firmware_sha="a" * 40,
        corpus_sha256="b" * 64,
    )
    caller_doc = yaml.safe_load((tmp_path / ".github/workflows/gek-v4-verdict-bus.yml").read_text(encoding="utf-8"))
    assert "concurrency" not in caller_doc

    reusable_doc = yaml.safe_load((REPO_ROOT / ".github/workflows/gek-v4-verdict-bus.yml").read_text(encoding="utf-8"))
    assert "concurrency" not in reusable_doc
    job_conc = reusable_doc["jobs"]["verdict-bus"]["concurrency"]
    assert job_conc["group"] == "git-notes-writer-${{ github.repository }}-${{ github.event.workflow_run.head_branch || github.ref }}"
    assert job_conc["cancel-in-progress"] is False
    on_block = reusable_doc.get("on", reusable_doc.get(True))
    assert on_block["workflow_call"]["secrets"]["GEMINI_API_KEY"]["required"] is False


def test_verdict_bus_propagates_fail_closed_test_suite_rejection_without_llm(tmp_path: Path) -> None:
    """Downgrade-only regression: PR gate test-suite REJECT propagates even when static trusted_mech passes."""
    import re
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    import yaml

    wf_text = (REPO_ROOT / ".github/workflows/gek-v4-verdict-bus.yml").read_text(encoding="utf-8")
    wf_doc = yaml.safe_load(wf_text)
    py_src = re.search(r"python3\s+-P\s+-\s+<<'PY'\n(.*?)\nPY", wf_doc["jobs"]["verdict-bus"]["steps"][-1]["run"], re.S).group(1)

    checks_posted: list[dict] = []
    judge_calls: list[str] = []

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"[]")

        def do_POST(self):
            n = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(n).decode("utf-8"))
            if "/gek/judge" in self.path:
                judge_calls.append(self.path)
                self.send_response(200)
                self.end_headers()
                self.wfile.write(b"{}")
                return
            checks_posted.append(body)
            self.send_response(201)
            self.end_headers()
            self.wfile.write(b"{}")

        def log_message(self, *args):
            pass

    bare = tmp_path / "origin.git"
    repo = tmp_path / "repo"
    rtmp = tmp_path / "rtmp"
    (rtmp / "bundle").mkdir(parents=True)
    subprocess.run(["git", "init", "--bare", "-b", "main", str(bare)], check=True, capture_output=True)
    subprocess.run(["git", "init", "-b", "main", str(repo)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.email", "t@example.invalid"], check=True)
    subprocess.run(["git", "-C", str(repo), "config", "user.name", "T"], check=True)
    subprocess.run(["git", "-C", str(repo), "remote", "add", "origin", str(bare)], check=True)

    sys.path.insert(0, str(REPO_ROOT))
    from gek_v4.stamp_repo_seed import stamp_repo_seed

    stamp_repo_seed(repo, repo="leviathan-devops/test", firmware_sha="a" * 40, corpus_sha256="b" * 64)
    (repo / "src").mkdir(exist_ok=True)
    (repo / "src" / "ok.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "tests").mkdir(exist_ok=True)
    (repo / "tests" / "test_ok.py").write_text("from src.ok import VALUE\n\ndef test_v():\n    assert VALUE >= 1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "-A"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "base"], check=True, capture_output=True)
    base_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    subprocess.run(["git", "-C", str(repo), "push", "-u", "origin", "main"], check=True, capture_output=True)

    # Clean static PR branch so trusted_mech (without --run-tests) returns PASS.
    subprocess.run(["git", "-C", str(repo), "checkout", "-b", "worker/t1/semantic-conflict"], check=True, capture_output=True)
    (repo / "src" / "ok.py").write_text("VALUE = 2\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo), "add", "src/ok.py"], check=True)
    subprocess.run(["git", "-C", str(repo), "commit", "-m", "clean static change"], check=True, capture_output=True)
    head_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
    subprocess.run(["git", "-C", str(repo), "push", "origin", "worker/t1/semantic-conflict"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo), "checkout", "main"], check=True, capture_output=True)
    os.symlink(str(REPO_ROOT), repo / ".gek-firmware")

    # PR gate ran --run-tests and rejected with GEK_TEST_EROSION_BLOCKED!
    bundle = {
        "$schema": "gek-verdict-bundle-v4",
        "repository": "leviathan-devops/test",
        "head_repository": "leviathan-devops/test",
        "event_name": "pull_request",
        "base_sha": base_sha,
        "head_sha": head_sha,
        "is_draft": False,
        "overall_status": "REJECT",
        "opsec": {"verdict": "PASS", "blocking_findings": []},
        "mechanical": {
            "verdict": "REJECT",
            "head_commit": head_sha,
            "findings": [{
                "verdict": "REJECT",
                "token": "GEK_TEST_EROSION_BLOCKED",
                "file": "tests/test_ok.py",
                "line": 1,
                "exact_fact": "Test suite failed (rc=1): semantic conflict",
                "exact_remedy": "Fix failing test suite before merging.",
            }],
        },
    }
    (rtmp / "bundle" / "gek-verdict-bundle.json").write_text(json.dumps(bundle), encoding="utf-8")

    srv = HTTPServer(("127.0.0.1", 0), Handler)
    port = srv.server_address[1]
    th = threading.Thread(target=srv.serve_forever, daemon=True)
    th.start()
    try:
        patched = py_src.replace(
            "https://api.github.com/repos/{repo}/", f"http://127.0.0.1:{port}/repos/{{repo}}/"
        )
        env = {
            **os.environ,
            "RUNNER_TEMP": str(rtmp),
            "GH_TOKEN": "dummy",
            "CUR_REPO": "leviathan-devops/test",
            "GEK_EDGE_URL": f"https://127.0.0.1:{port}",
            "GEMINI_API_KEY": "",
            "FIRMWARE_REF_INPUT": "a" * 40,
            "WF_RUN_HEAD_SHA": head_sha,
            "WF_RUN_HEAD_REPO": "leviathan-devops/test",
        }
        proc = subprocess.run([sys.executable, "-P", "-c", patched], cwd=str(repo), env=env, capture_output=True, text=True)
        assert proc.returncode == 1, proc.stdout + proc.stderr
        assert judge_calls == [], f"gek_macro_judge must NOT be invoked on downgrade-only REJECT: {judge_calls}"
        assert not (rtmp / "gek-macro-verdict.json").exists(), "gek_macro_judge should have been skipped!"
        note = json.loads(
            subprocess.check_output(["git", "-C", str(bare), "notes", "--ref=jesl-verdict", "show", head_sha], text=True)
        )
        assert note["verdict"] == "REJECT", note
        assert note["token"] == "GEK_TEST_EROSION_BLOCKED", note
        assert checks_posted and checks_posted[0]["conclusion"] == "failure", checks_posted
    finally:
        srv.shutdown()


def test_scan_line_catches_44_char_google_api_key() -> None:
    """Regression: 40-44+ char Google API keys must match SECRET_REGEXES (not only exact 35)."""
    fake_44 = "AI" + "za" + ("Ab12Cd34Ef" * 4)
    assert len(fake_44) == 44
    hits = gek_opsec.scan_line_for_secrets("config.py", 12, f'KEY = "{fake_44}"')
    assert hits, "44-char Google API key was missed by scan_line_for_secrets"
    assert any(h.token == "GEK_OPSEC_SECRET_DETECTED" and h.rule_id == "secret/google-api-key" for h in hits)
    assert fake_44 not in json.dumps([h.to_dict() for h in hits])








