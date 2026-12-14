"""logxray - log redaction forensics.

Zero dependency. Scans sample logs for personal data and credentials that
should have been masked, distinguishes full exposure from weak masking, and
outputs the exact line and matched span as evidence.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

SEVERITIES = ("critical", "high", "medium", "low", "info")
SEV_ORDER = {s: i for i, s in enumerate(SEVERITIES)}
DEFAULT_PATTERNS: dict[str, str] = {
    "phone": r"(?<!\d)1[3-9]\d{9}(?!\d)",
    "email": r"[A-Za-z0-9._+-]+@[A-Za-z0-9-]+\.[A-Za-z]{2,}",
    "token": r"\b(?:tok|key|secret|sk)[_-][A-Za-z0-9]{12,}\b",
    "idcard": r"(?<!\d)\d{17}[\dXx](?!\d)",
}
WEAK_MASK_RE = re.compile(r"\d{7,}")


@dataclass(frozen=True)
class Rule:
    id: str
    title: str
    severity: str
    why: str


RULES: tuple[Rule, ...] = (
    Rule("LX001", "unmasked phone number", "high", "personal phone number appears in clear text"),
    Rule("LX002", "unmasked email", "medium", "email address appears in clear text"),
    Rule("LX003", "credential in log", "critical", "a token or secret was written to the log"),
    Rule("LX004", "weakly masked value", "medium", "mask leaves enough digits to reconstruct the value"),
    Rule("LX005", "PII keyword without match", "info", "log mentions personal data but no known pattern matched"),
)
RULE_BY_ID = {r.id: r for r in RULES}
KIND_RULE = {"phone": "LX001", "email": "LX002", "token": "LX003", "idcard": "LX003"}


@dataclass(frozen=True)
class Finding:
    source: str
    line: int
    rule: str
    title: str
    severity: str
    why: str
    evidence: str

    def as_dict(self) -> dict:
        return {"source": self.source, "line": self.line, "rule": self.rule,
                "title": self.title, "severity": self.severity, "why": self.why,
                "evidence": self.evidence}


@dataclass
class Report:
    findings: list[Finding] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    lines: int = 0
    exposures: int = 0

    def sorted(self) -> list[Finding]:
        return sorted(self.findings, key=lambda f: (SEV_ORDER[f.severity], f.source, f.line, f.rule))

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for f in self.findings:
            out[f.severity] = out.get(f.severity, 0) + 1
        return out

    def as_dict(self) -> dict:
        return {"findings": [f.as_dict() for f in self.sorted()],
                "finding_count": len(self.findings), "counts": self.counts(),
                "lines": self.lines, "exposures": self.exposures,
                "notes": self.notes, "errors": self.errors}


def scan_text(text: str, source: str = "<log>", patterns: dict[str, str] | None = None) -> Report:
    report = Report()
    compiled = {name: re.compile(expr) for name, expr in (patterns or DEFAULT_PATTERNS).items()}

    def add(rule_id: str, line: int, evidence: str) -> None:
        r = RULE_BY_ID[rule_id]
        report.findings.append(Finding(source, line, r.id, r.title, r.severity, r.why, evidence[:200]))

    for lineno, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        report.lines += 1
        matched_any = False
        for kind, regex in compiled.items():
            for m in regex.finditer(raw):
                matched_any = True
                report.exposures += 1
                rule_id = KIND_RULE.get(kind, "LX003")
                add(rule_id, lineno, f"{kind}={m.group(0)} | {raw.strip()}")
        if not matched_any and re.search(r"(phone|mobile|email|token|secret|\u624b\u673a|\u90ae\u7bb1)", raw, re.I):
            if WEAK_MASK_RE.search(raw):
                add("LX004", lineno, raw.strip())
            elif "*" in raw:
                add("LX005", lineno, raw.strip())
    if not report.findings:
        report.notes.append("no unmasked personal data detected; absence of findings is not proof of a clean log")
    report.notes.append("pattern matching is format-specific; extend patterns for your own log schema")
    return report


def audit_file(path: str, policy_path: str | None = None) -> Report:
    report = Report()
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            text = fh.read()
    except OSError as exc:
        report.errors.append(f"{path}: {exc}")
        return report
    patterns = None
    if policy_path:
        try:
            with open(policy_path, encoding="utf-8") as fh:
                cfg = json.load(fh)
            if isinstance(cfg, dict) and isinstance(cfg.get("patterns"), dict):
                patterns = {str(k): str(v) for k, v in cfg["patterns"].items()}
        except (OSError, ValueError) as exc:
            report.errors.append(f"{policy_path}: {exc}")
    return scan_text(text, path.split("/")[-1].split("\\")[-1], patterns)


def render_text(report: Report) -> str:
    lines = ["logxray report",
             f"  lines       : {report.lines}",
             f"  exposures   : {report.exposures}",
             f"  findings    : {len(report.findings)}"]
    for f in report.sorted():
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.source}:{f.line} {f.title}")
        lines.append(f"             evidence: {f.evidence}")
    lines += [f"  note: {n}" for n in report.notes]
    lines += [f"  error: {e}" for e in report.errors]
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.as_dict(), indent=2, ensure_ascii=False)


def passes(report: Report, fail_on: str | None) -> bool:
    if not fail_on or fail_on == "none":
        return True
    limit = SEV_ORDER.get(fail_on, len(SEVERITIES))
    return all(SEV_ORDER[f.severity] > limit for f in report.findings)
