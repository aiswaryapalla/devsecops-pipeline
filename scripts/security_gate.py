#!/usr/bin/env python3
"""Security gate: merge SARIF results from every scanner and decide pass/fail.

Each scanner in the pipeline (Semgrep, Gitleaks, Trivy, Checkov) writes SARIF.
This script normalizes severities across tools, writes a Markdown summary
(to $GITHUB_STEP_SUMMARY when it runs in Actions), and in ``enforce`` mode
exits non-zero when anything meets the blocking threshold.

    python scripts/security_gate.py results/*.sarif --mode enforce --block-on high
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

ORDER = ["critical", "high", "medium", "low", "info"]
LEVEL_MAP = {"error": "high", "warning": "medium", "note": "low", "none": "info"}


@dataclass
class Finding:
    tool: str
    rule_id: str
    severity: str
    message: str
    location: str


def cvss_to_severity(score: float) -> str:
    """Map a CVSS-style score (GitHub's security-severity property) to a band."""
    if score >= 9.0:
        return "critical"
    if score >= 7.0:
        return "high"
    if score >= 4.0:
        return "medium"
    if score > 0:
        return "low"
    return "info"


def severity_for(result: dict, rule: dict) -> str:
    for props in (result.get("properties", {}), rule.get("properties", {})):
        raw = props.get("security-severity")
        if raw is not None:
            try:
                return cvss_to_severity(float(raw))
            except ValueError:
                pass
    level = result.get("level") or rule.get("defaultConfiguration", {}).get("level", "warning")
    return LEVEL_MAP.get(level, "medium")


def location_of(result: dict) -> str:
    try:
        phys = result["locations"][0]["physicalLocation"]
        uri = phys["artifactLocation"]["uri"]
        line = phys.get("region", {}).get("startLine")
        return f"{uri}:{line}" if line else uri
    except (KeyError, IndexError):
        return "-"


def parse_sarif(path: Path) -> list[Finding]:
    data = json.loads(path.read_text())
    findings = []
    for run in data.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        tool = driver.get("name", path.stem)
        rules = {r.get("id"): r for r in driver.get("rules", [])}
        for result in run.get("results", []):
            if result.get("suppressions"):
                continue
            rule_id = result.get("ruleId", "unknown")
            rule = rules.get(rule_id, {})
            message = result.get("message", {}).get("text", "").splitlines()[0][:140] if result.get("message") else ""
            findings.append(Finding(tool, rule_id, severity_for(result, rule), message, location_of(result)))
    return findings


def summarize(findings: list[Finding], mode: str, block_on: str, blocked: list[Finding]) -> str:
    counts = Counter((f.tool, f.severity) for f in findings)
    tools = sorted({f.tool for f in findings})
    lines = ["## Security gate", ""]
    verdict = "BLOCKED" if blocked and mode == "enforce" else ("would block" if blocked else "passed")
    lines.append(f"**Mode:** `{mode}` · **Blocks on:** `{block_on}` and above · **Result:** {verdict}")
    lines += ["", "| Tool | " + " | ".join(s.title() for s in ORDER) + " |",
              "|---|" + "---|" * len(ORDER)]
    for tool in tools:
        lines.append(f"| {tool} | " + " | ".join(str(counts.get((tool, s), 0)) for s in ORDER) + " |")
    if blocked:
        lines += ["", f"### Findings at {block_on} or above ({len(blocked)})", "",
                  "| Severity | Tool | Rule | Location |", "|---|---|---|---|"]
        for f in sorted(blocked, key=lambda f: ORDER.index(f.severity))[:50]:
            lines.append(f"| {f.severity} | {f.tool} | `{f.rule_id}` | `{f.location}` |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("sarif", nargs="+", type=Path)
    parser.add_argument("--mode", choices=["audit", "enforce"], default="audit",
                        help="audit reports only; enforce fails the build")
    parser.add_argument("--block-on", choices=ORDER[:-1], default="high")
    args = parser.parse_args(argv)

    findings: list[Finding] = []
    for path in args.sarif:
        if path.exists() and path.stat().st_size:
            findings.extend(parse_sarif(path))
        else:
            print(f"warning: {path} missing or empty, skipped", file=sys.stderr)

    threshold = ORDER.index(args.block_on)
    blocked = [f for f in findings if ORDER.index(f.severity) <= threshold]
    report = summarize(findings, args.mode, args.block_on, blocked)
    print(report)

    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as fh:
            fh.write(report)

    return 1 if (args.mode == "enforce" and blocked) else 0


if __name__ == "__main__":
    sys.exit(main())
