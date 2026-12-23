# Threat model: factory-firmware (GEK V4 & GitHub Firmware OS)
<!-- threat-model-format: 1 -->

## System
`factory-firmware` is the central public reusable-workflow and GEK V4 macro intelligence repository operated by `@leviathan-devops`. Downstream repositories invoke `.github/workflows/gek-v4-reusable.yml` and `.github/workflows/gek-v4-verdict-bus.yml` pinned by 40-hex commit SHA. Core engines (`gek_v4/` and `scripts/`) run as Python 3.12 stdlib-first modules with safe-path `-P` isolation. No secrets, private hostnames, or runtime servers live in this repository.

## Principals
- P1 External Fork / Anonymous Actor: Reads public repository and opens pull requests from forks. Controls fork diffs, titles, symlink entries, and artifacts. Trusted for: nothing.
- P2 Same-Repo Worker Agent: Opens non-`main` PRs and produces untrusted `gek-verdict-bundle` artifacts. Trusted for: proposing diffs; not trusted to alter `.github/`, `.gek/`, or bypass checks.
- P3 Repository Owner (`@leviathan-devops`): Controls `main`, `CODEOWNERS`, reusable workflow SHA pins, and calibration corpus. Trusted for: governance and release tags.

## Assets
- A1 Public Secret & Infrastructure Hygiene: Zero credentials, private worker endpoints, internal hostnames, or account IDs in commits, logs, artifacts, or Git Notes.
- A2 Reusable Workflow Integrity: `gek-v4-reusable.yml` and `gek-v4-verdict-bus.yml` govern every downstream repo and must stay fail-closed and fork-isolated.
- A3 Trusted Verdict & Note Bus Boundary: `gek-v4-verdict-bus.yml` runs solely on `refs/heads/main`, recomputes `gek_mechanical`, and writes pure RFC 8259 JSON to `refs/notes/jesl-verdict`.

## Wanted
- W1 Secret, credential, or private infrastructure identifier leaked in diffs, artifacts, or `diff_excerpt`. Where: S1, S2. Why: public repos are scraped immediately.
- W2 Python cwd shadow hijack, unpinned action ref, raw event interpolation in `run:`, or mutable `firmware_ref` fallback. Where: S1, S2. Why: grants code execution in trusted workflows.
- W3 Artifact forgery bypassing `gek_mechanical` or `is_draft` checks in `verdict-bus`. Where: S1, S2. Why: lets PR authors rubber-stamp unsafe merges.
- W4 Workflow YAML injection in `stamp_repo_seed.py` or header-confusion bypass in `gek_opsec.py`. Where: S2. Why: defeats template or scanner guarantees.
- W5 Fail-open skips (`gitleaks` missing silently, unhandled `FileNotFoundError` skipping JSON output, or non-canonical refusal tokens). Where: S2. Why: turns broken gates green or drops audit notes.

## Not wanted
- N1 Client-side git hook bypasses in downstream repos using `--no-verify` or `sudo`.
  Reason: handled elsewhere; GitHub Rulesets and server-side reusable workflows are authoritative. Source: `README` / Blueprint design.
- N2 Public fork PR spam failing immediately without secret or OIDC exposure.
  Reason: accepted risk on public GitHub repositories; fork quarantine drops privileged compute. Source: `.github/workflows/gek-v4-verdict-bus.yml`.

## Validation
- V1 Name the untrusted principal (`P1`/`P2`), exact repository-relative `file:line`, bypassed control, crossed boundary, and smallest effective fix.
- V2 Verify workflow hygiene and OpSec controls using `python3 scripts/gek_opsec.py --self-audit-workflows .github/workflows`, `python3 scripts/pre_public_checklist.py --repo .`, and `pytest -q`.

## Surfaces
### S1 Reusable GitHub Actions Workflows
- paths: `.github/**`
- reached by: P1, P2, P3
- input: PR/merge-group events, `workflow_call` inputs, and untrusted `gek-verdict-bundle` artifacts.
- invariants:
  - I1 Top-level `permissions: {}`; all external actions pinned to 40-hex commit SHAs; zero `self-hosted` runners; zero raw `${{ github.event.* }}` in `run:`. Enforced: `scripts/gek_opsec.py` `audit_workflow_file`.
  - I2 All Python invocations use `-P` safe-path; `gek-v4-verdict-bus.yml` pins `firmware_ref || github.sha`, enforces fork quarantine, never checks out PR head, and recomputes `gek_mechanical` from object store. Enforced: `.github/workflows/gek-v4-verdict-bus.yml`.
  - I3 `gek-v4-reusable.yml` installs SHA-256-verified `gitleaks v8.24.2`, passes `--require-gitleaks`, and runs `--run-tests` on non-draft PRs. Enforced: `.github/workflows/gek-v4-reusable.yml`.
- sinks: GitHub OIDC endpoint, Edge `/gek/judge`, `refs/notes/jesl-verdict`, Checks API.

### S2 GEK V4 Core & OpSec Scanners
- paths: `gek_v4/**`, `scripts/**`, `pyproject.toml`, `corpus/**`, `tests/**`, `THREAT-MODEL.md`
- reached by: P1, P2, P3
- input: three-dot git diffs, base-pinned JSON policies, workflow YAML files, and stamp CLI inputs.
- invariants:
  - I4 Strict RFC 8259 JSON parsing rejects duplicate keys and non-finite constants; all refusal tokens belong to `REFUSAL_TOKEN_SET`. Enforced: `gek_v4/strict_reader.py`, `gek_v4/jesl_note_bus.py`.
  - I5 `scan_diff_secrets` parses unified diff headers with explicit state machine and redacts `diff_excerpt` on secret detection. Enforced: `scripts/gek_opsec.py`, `gek_v4/gek_mechanical.py`.
  - I6 `stamp_repo_seed` validates all workflow-interpolated inputs against strict `\Z`-anchored regexes before emitting YAML. Enforced: `gek_v4/stamp_repo_seed.py`.
- sinks: emitted `gek-opsec-verdict-v4`, `gek-mech-bundle-v4`, `jesl-git-note-v1`, stamped downstream workflows.

## Global invariants
- G1 Zero secrets, private hostnames, internal IPs, account IDs, or local workspace paths in any tracked file or emitted artifact. Enforced: `scripts/pre_public_checklist.py`.
- G2 Zero fail-open or advisory modes (`continue-on-error: true`, swallowed exceptions, or silent security skips). Enforced: `scripts/gek_opsec.py`, `gek_v4/gek_mechanical.py`.
