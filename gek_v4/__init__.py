"""GEK V4 — Universal Server-Side Macro Intelligence Kernel."""

from __future__ import annotations

import json
from dataclasses import dataclass
from typing import Any

GEK_VERSION = "4.0.0"
REMEDY_LEAD_MAX_BYTES = 200

REFUSAL_TOKENS: tuple[str, ...] = (
    "GEK_OPSEC_SECRET_DETECTED",
    "GEK_OPSEC_WORKFLOW_UNSAFE",
    "GEK_OPSEC_SYMLINK_ESCAPE",
    "GEK_OPSEC_DIFF_FINDING",
    "GEK_SPEC_TAMPER_LOCKED",
    "GEK_IMMUTABLE_ZONE_BREACH",
    "GEK_YAML_FORBIDDEN",
    "GEK_JSON_STRICT_REJECT",
    "GEK_TEST_EROSION_BLOCKED",
    "GEK_UNWIRED_STUB_DETECTED",
    "GEK_PROOF_CIRCULAR_OR_STALE",
    "GEK_MACRO_GOAL_DRIFT",
    "GEK_SEALED_INVARIANT_CONFLICT",
    "GEK_JUDGE_UNAVAILABLE",
    "GEK_PLATEAU_STOP_ESCALATE",
)

REFUSAL_TOKEN_SET: frozenset[str] = frozenset(REFUSAL_TOKENS)

SCHEMAS: dict[str, str] = {
    "gek_macro_policy": "gek-macro-policy-v4",
    "gek_opsec_verdict": "gek-opsec-verdict-v4",
    "gek_mech_bundle": "gek-mech-bundle-v4",
    "gek_macro_verdict": "gek-macro-verdict-v4",
    "jesl_git_note": "jesl-git-note-v1",
}


def _truncate_utf8(text: str, max_bytes: int) -> str:
    """Truncate text cleanly to at most max_bytes UTF-8 bytes without splitting codepoints."""
    clean = " ".join((text or "").split())
    if max_bytes <= 0:
        return ""
    encoded = clean.encode("utf-8")
    if len(encoded) <= max_bytes:
        return clean
    if max_bytes <= 3:
        return encoded[:max_bytes].decode("utf-8", errors="ignore")
    budget = max_bytes - 3
    trimmed = encoded[:budget].decode("utf-8", errors="ignore").rstrip()
    return f"{trimmed}..."


def _compact_json(payload: dict[str, Any]) -> str:
    return json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)


def format_remedy_header(
    *,
    verdict: str,
    token: str,
    file: str,
    line: int,
    exact_fact: str,
    exact_remedy: str,
    max_bytes: int = REMEDY_LEAD_MAX_BYTES,
) -> str:
    """Emit compact machine-readable JSON remedy header guaranteed <= max_bytes UTF-8."""
    safe_verdict = verdict if verdict in {"REJECT", "FLAG", "PASS"} else "REJECT"
    safe_line = max(0, int(line))
    safe_file = _truncate_utf8(file or "<unknown>", 40)
    payload = {
        "verdict": safe_verdict,
        "token": token,
        "file": safe_file,
        "line": safe_line,
        "exact_fact": " ".join((exact_fact or "").split()),
        "exact_remedy": " ".join((exact_remedy or "").split()),
    }
    encoded = _compact_json(payload)
    if len(encoded.encode("utf-8")) <= max_bytes:
        return encoded

    # Shrink fact and remedy proportionally until serialized JSON fits strictly within max_bytes.
    for fact_cap, rem_cap in (
        (48, 48),
        (36, 40),
        (28, 32),
        (20, 24),
        (16, 18),
        (10, 12),
        (6, 6),
        (0, 0),
    ):
        payload["exact_fact"] = _truncate_utf8(exact_fact, fact_cap)
        payload["exact_remedy"] = _truncate_utf8(exact_remedy, rem_cap)
        encoded = _compact_json(payload)
        if len(encoded.encode("utf-8")) <= max_bytes:
            return encoded

    # Final safety clamp for unusually long file paths.
    payload["file"] = _truncate_utf8(safe_file, 12)
    encoded = _compact_json(payload)
    if len(encoded.encode("utf-8")) > max_bytes:
        raise ValueError(f"remedy header exceeds {max_bytes} bytes for token {token!r}")
    return encoded


@dataclass(frozen=True)
class Finding:
    """Standardized GEK V4 refusal or focus finding."""

    verdict: str
    token: str
    file: str
    line: int
    exact_fact: str
    exact_remedy: str
    decision_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        lead = format_remedy_header(
            verdict=self.verdict,
            token=self.token,
            file=self.file,
            line=self.line,
            exact_fact=self.exact_fact,
            exact_remedy=self.exact_remedy,
        )
        out: dict[str, Any] = {
            "verdict": self.verdict,
            "token": self.token,
            "file": self.file,
            "line": max(0, int(self.line)),
            "exact_fact": self.exact_fact,
            "exact_remedy": self.exact_remedy,
            "remedy_lead_json": lead,
        }
        if self.decision_id:
            out["decision_id"] = self.decision_id
        return out


class GekError(RuntimeError):
    """Fail-closed GEK V4 error carrying structured refusal token and remedy metadata."""

    def __init__(
        self,
        token: str,
        exact_fact: str,
        exact_remedy: str,
        *,
        file: str = "<input>",
        line: int = 0,
        verdict: str = "REJECT",
        decision_id: str | None = None,
    ) -> None:
        self.token = token
        self.file = file
        self.line = max(0, int(line))
        self.exact_fact = exact_fact
        self.exact_remedy = exact_remedy
        self.verdict = verdict
        self.decision_id = decision_id
        super().__init__(f"{token} ({self.file}:{self.line}): {exact_fact}")

    def to_finding(self) -> Finding:
        return Finding(
            verdict=self.verdict,
            token=self.token,
            file=self.file,
            line=self.line,
            exact_fact=self.exact_fact,
            exact_remedy=self.exact_remedy,
            decision_id=self.decision_id,
        )

    def to_lead_json(self) -> str:
        return format_remedy_header(
            verdict=self.verdict,
            token=self.token,
            file=self.file,
            line=self.line,
            exact_fact=self.exact_fact,
            exact_remedy=self.exact_remedy,
        )
