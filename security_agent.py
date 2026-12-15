#!/usr/bin/env python3
"""CyberRange Security Code Review Agent.

Usage:
    python security_agent.py app.py
    python security_agent.py app.py --markdown security_report.md --json security_findings.json
    python security_agent.py app.py --context context_for_agent.json

--context (default: context_for_agent.json next to this script, if it exists)
cross-references every finding with the Member 1 threat model: the matching
MAN-xx finding, its severity/status, the covering regression tests, and whether
the finding is new to the threat model. It never changes the agent's own
severity; disagreements are only flagged for human review.

This is a deterministic static-review agent for the CyberRange Flask application.
It reports manually reviewable findings with evidence, STRIDE, severity, impact,
remediation, and regression-test recommendations. It does not claim that a
finding is fixed merely because a test exists; each finding must be validated in
the running application and reviewed by the team.
"""
from __future__ import annotations

import argparse
import ast
import json
import re
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Callable, Iterable


@dataclass
class Finding:
    id: str
    title: str
    severity: str
    confidence: str
    affected_route_or_function: str
    evidence: str
    reproduction_steps: list[str]
    expected_behavior: str
    actual_behavior: str
    impact: str
    stride: list[str]
    severity_rationale: str
    remediation: str
    regression_test: str
    source_lines: list[int]
    threat_model: dict = field(default_factory=dict)


def lines_for(text: str, pattern: str) -> list[int]:
    rx = re.compile(pattern, re.I)
    return [i for i, line in enumerate(text.splitlines(), 1) if rx.search(line)]


def has_route(text: str, route_pattern: str) -> bool:
    return bool(re.search(route_pattern, text, re.I | re.S))


def function_lines(tree: ast.AST, names: Iterable[str]) -> dict[str, list[int]]:
    wanted = set(names)
    result: dict[str, list[int]] = {}
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)) and node.name in wanted:
            end = getattr(node, "end_lineno", node.lineno)
            result[node.name] = list(range(node.lineno, end + 1))
    return result


def build_findings(source: str, filename: str) -> list[Finding]:
    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        return [Finding(
            id="AGENT-001", title="Source cannot be parsed safely", severity="High",
            confidence="High", affected_route_or_function="module", evidence=str(exc),
            reproduction_steps=[f"Run: python -m py_compile {filename}"],
            expected_behavior="The application source parses successfully.",
            actual_behavior="The source contains a syntax error and cannot be reliably reviewed or executed.",
            impact="Security review and deployment validation can be bypassed or become incomplete.",
            stride=["Tampering"], severity_rationale="The review cannot establish security properties for unparseable code.",
            remediation="Fix the syntax error and require compilation/tests in CI.",
            regression_test="Run py_compile and the complete test suite in CI.", source_lines=[exc.lineno or 1]
        )]

    funcs = function_lines(tree, {"login", "logout", "challenge_file", "submit", "new_challenge", "announcement", "leaderboard"})
    findings: list[Finding] = []

    def add(**kwargs: object) -> None:
        findings.append(Finding(**kwargs))  # type: ignore[arg-type]

    secret_lines = lines_for(source, r'SECRET_KEY.*os\.environ\.get\([^\n]*,')
    if secret_lines:
        add(
            id="AGENT-001", title="Predictable fallback Flask secret key", severity="High", confidence="High",
            affected_route_or_function="app configuration / session handling", source_lines=secret_lines,
            evidence="SECRET_KEY is read from the environment with a hard-coded fallback value.",
            reproduction_steps=["Start the application without SECRET_KEY.", "Decode or forge a Flask session using the public fallback secret."],
            expected_behavior="A missing production secret prevents startup or uses a unique secret from a secret manager.",
            actual_behavior="Every deployment without the environment variable shares the known fallback key.",
            impact="Session forgery can permit account impersonation and privilege escalation.", stride=["Spoofing", "Elevation of Privilege"],
            severity_rationale="A leaked/predictable signing key compromises every session in the deployment.",
            remediation="Require SECRET_KEY in production, use a high-entropy secret manager value, and fail closed when absent.",
            regression_test="Start with no SECRET_KEY and assert production configuration fails; assert secure cookie/session behavior with a random key."
        )

    debug_lines = lines_for(source, r'app\.run\([^\n]*debug\s*=\s*True')
    if debug_lines:
        add(
            id="AGENT-002", title="Debug mode enabled in executable application path", severity="High", confidence="High",
            affected_route_or_function="__main__ / app.run", source_lines=debug_lines,
            evidence="The executable path calls app.run(..., debug=True).",
            reproduction_steps=["Run: python app.py", "Trigger an unhandled exception and inspect the response/logging behavior."],
            expected_behavior="Production execution disables debug mode and interactive traceback exposure.",
            actual_behavior="Debug mode is explicitly enabled when the file is run directly.",
            impact="Tracebacks and internal details may be disclosed; unsafe debugger exposure may enable code execution if reachable.", stride=["Information Disclosure", "Elevation of Privilege"],
            severity_rationale="Debug behavior is unsafe in any environment accidentally exposed beyond localhost.",
            remediation="Set debug=False by default and control it only through a development-only environment setting; never expose the debugger publicly.",
            regression_test="Run the production entry point and assert app.debug is False."
        )

    if not re.search(r'csrf|csrf_token|wtforms', source, re.I):
        add(
            id="AGENT-003", title="State-changing forms lack CSRF protection", severity="Medium", confidence="High",
            affected_route_or_function="register, profile, join_team, submit, new_challenge, announcement", source_lines=lines_for(source, r' methods=.?\[.?POST|methods=.POST'),
            evidence="Multiple POST routes use session authentication but there is no CSRF token validation or CSRF middleware.",
            reproduction_steps=["Log in as a victim.", "Host an attacker page that auto-submits a POST to /profile, /team/join, or /submit/<id>.", "Open it in the victim browser while the session cookie is present."],
            expected_behavior="Cross-site state-changing requests are rejected without a valid per-session CSRF token.",
            actual_behavior="The routes accept POST requests without a CSRF token.",
            impact="An attacker can cause authenticated actions, alter profile data, join a team, submit flags, or create author content.", stride=["Tampering", "Repudiation"],
            severity_rationale="The attack requires a logged-in victim but is practical for browser-based attacks.",
            remediation="Use Flask-WTF/CSRFProtect or equivalent tokens on every state-changing endpoint and validate Origin/Referer as defense in depth.",
            regression_test="POST each protected route without a token and assert 400/403; POST with a valid token and assert success."
        )

    flag_lines = lines_for(source, r'submitted_flag|submitted_flag.*flag')
    if flag_lines:
        add(
            id="AGENT-004", title="Submitted flags are stored in plaintext", severity="Medium", confidence="High",
            affected_route_or_function="submit", source_lines=sorted(set(flag_lines + funcs.get("submit", []))),
            evidence="The submitted flag is inserted directly into submissions.submitted_flag.",
            reproduction_steps=["Submit any flag to POST /submit/<challenge_id>.", "Read the corresponding submissions row or call an endpoint with excessive database access."],
            expected_behavior="Raw submitted flags are not retained; only a minimal audit result or a keyed digest is stored.",
            actual_behavior="The raw value is persisted, truncated only to 250 characters.",
            impact="Database compromise or privileged read access reveals player-submitted secrets and challenge-solving attempts.", stride=["Information Disclosure"],
            severity_rationale="The data is sensitive and persistence increases blast radius after a database leak.",
            remediation="Do not store the raw flag; store is_correct, timestamp, and optionally an HMAC/digest with strict access controls and retention limits.",
            regression_test="Submit a known marker and assert it never appears in the submissions table or API response."
        )

    invite_lines = lines_for(source, r'invite_code')
    if invite_lines:
        add(
            id="AGENT-005", title="Team invite codes are stored and compared as plaintext", severity="Medium", confidence="High",
            affected_route_or_function="setup / join_team", source_lines=invite_lines,
            evidence="teams.invite_code is stored directly and compared directly with the submitted code.",
            reproduction_steps=["Obtain a database read or backup containing teams.invite_code.", "POST /team/join with the recovered code and a team_id."],
            expected_behavior="Invitation secrets are high-entropy, hashed at rest, scoped, expirable, and revocable.",
            actual_behavior="A database reader can immediately use every stored invite code.",
            impact="Unauthorized users can join teams and access team-scoped information.", stride=["Spoofing", "Elevation of Privilege", "Information Disclosure"],
            severity_rationale="A database read becomes direct authorization bypass for team membership.",
            remediation="Generate random invite tokens, store only a hash, add expiration/revocation and rate limits, and rotate demo credentials.",
            regression_test="Assert the database does not contain the raw invite token and expired/revoked tokens are rejected."
        )

    upload_lines = lines_for(source, r'allowed_extensions|secure_filename|f\.save')
    if upload_lines:
        add(
            id="AGENT-006", title="Upload validation relies on filename extension only", severity="Medium", confidence="High",
            affected_route_or_function="new_challenge", source_lines=sorted(set(upload_lines + funcs.get("new_challenge", []))),
            evidence="The upload checks the sanitized filename extension and size but does not verify MIME type or file contents.",
            reproduction_steps=["Upload a polyglot or executable-content file named with an allowed extension.", "Download it through /challenge-file/<filename> and inspect the content/type."],
            expected_behavior="Uploaded content is type-validated, stored outside executable/static paths, and scanned or safely transformed.",
            actual_behavior="Any content with an allowed suffix is accepted and later served as a download.",
            impact="Malicious files can reach other users, trigger client-side exploitation, or abuse downstream file processors.", stride=["Tampering", "Information Disclosure"],
            severity_rationale="The route is restricted to authors/admins, but a compromised author account can distribute malicious content.",
            remediation="Validate magic bytes/MIME, enforce per-type parsers, scan uploads, set safe Content-Disposition/Content-Type, and isolate storage.",
            regression_test="Upload mismatched-content files and assert rejection; verify accepted files are served with safe download headers."
        )

    if has_route(source, r'@app\.route\("/challenge-file'):
        add(
            id="AGENT-007", title="Challenge file download does not enforce challenge publication/authorization", severity="Medium", confidence="Medium",
            affected_route_or_function="challenge_file", source_lines=sorted(set(lines_for(source, r'@app\.route\("/challenge-file') + funcs.get("challenge_file", []))),
            evidence="The handler authorizes any logged-in user and checks only that the resolved path exists; it does not map the file to a published challenge.",
            reproduction_steps=["Create or identify a file belonging to an unpublished challenge.", "Authenticate as a normal player and request /challenge-file/<known-filename>."],
            expected_behavior="Only files attached to published challenges visible to the requester are downloadable.",
            actual_behavior="Any authenticated user who knows a stored filename can request it.",
            impact="Unpublished challenge artifacts may be disclosed before release.", stride=["Information Disclosure"],
            severity_rationale="UUID filenames reduce guessing but do not replace object-level authorization.",
            remediation="Resolve filename to its challenge row and require is_published=1 plus the competition access policy before send_file.",
            regression_test="Request an unpublished challenge file as a player and assert 404/403; request a published file and assert 200."
        )

    if has_route(source, r'@app\.route\("/leaderboard/<int:cid>'):
        add(
            id="AGENT-008", title="Leaderboard ignores the competition identifier", severity="Low", confidence="High",
            affected_route_or_function="leaderboard", source_lines=sorted(set(lines_for(source, r'@app\.route\("/leaderboard') + funcs.get("leaderboard", []))),
            evidence="The route accepts cid but the SQL query aggregates all teams and solves without filtering by competition.",
            reproduction_steps=["Create solves associated with challenges from two competitions.", "Request /leaderboard/<first-competition-id> and compare it with the second competition."],
            expected_behavior="A leaderboard contains only solves for the requested competition.",
            actual_behavior="The score query aggregates every solve in the database.",
            impact="Users see incorrect scores and information from unrelated competitions; business rules can be violated.", stride=["Information Disclosure", "Tampering"],
            severity_rationale="Primarily an integrity and confidentiality issue, but impact grows with multiple competitions.",
            remediation="Join solves to challenges and filter challenges.competition_id = cid; verify the competition exists.",
            regression_test="Seed two competitions with distinct solves and assert each leaderboard includes only its own scores."
        )

    if has_route(source, r'@app\.route\("/login"') and not re.search(r'rate.?limit|limiter|failed.?login|lockout', source, re.I):
        add(
            id="AGENT-009", title="Login has no brute-force protection", severity="Medium", confidence="Medium",
            affected_route_or_function="login", source_lines=sorted(set(lines_for(source, r'@app\.route\("/login"') + funcs.get("login", []))),
            evidence="The login handler performs password verification without throttling, lockout, or failure tracking.",
            reproduction_steps=["Send repeated POST requests with one username and many passwords to /login.", "Observe that every request reaches password verification and receives a normal response."],
            expected_behavior="Repeated failures are throttled and monitored without revealing account existence.",
            actual_behavior="Unlimited online guesses are accepted by the handler.",
            impact="Weak or reused passwords can be guessed; resources can be exhausted with expensive hash checks.", stride=["Spoofing", "Denial of Service"],
            severity_rationale="Password hashes are strong, but unrestricted online guessing remains a preventable account-takeover risk.",
            remediation="Add per-IP and per-account rate limits, exponential backoff, monitoring, and generic failure responses.",
            regression_test="Send a burst of failed attempts and assert throttling; verify legitimate login works after the cooldown."
        )

    if has_route(source, r'@app\.route\("/logout"') and not re.search(r'POST.*logout|csrf', source, re.I):
        add(
            id="AGENT-010", title="Logout is a state-changing GET request", severity="Low", confidence="High",
            affected_route_or_function="logout", source_lines=sorted(set(lines_for(source, r'@app\.route\("/logout"') + funcs.get("logout", []))),
            evidence="/logout is exposed as a GET route and mutates the session.",
            reproduction_steps=["While logged in, embed an image or link pointing to /logout.", "Load the attacker page and observe that the victim session is terminated."],
            expected_behavior="State-changing session actions use POST and CSRF protection.",
            actual_behavior="A cross-site GET can log a user out.",
            impact="Forced logout and workflow disruption; may enable denial-of-service-style nuisance attacks.", stride=["Tampering", "Denial of Service"],
            severity_rationale="Impact is limited but the fix is simple and aligns with safe HTTP semantics.",
            remediation="Change logout to POST, protect it with CSRF, and use a form/button instead of a GET link.",
            regression_test="Assert GET /logout is rejected and CSRF-protected POST /logout clears the session."
        )

    return findings


# Agent rule -> threat-model finding (MAN-xx) it corresponds to. None = not in the model.
AGENT_TO_MAN = {
    "AGENT-001": "MAN-07", "AGENT-002": "MAN-09", "AGENT-003": "MAN-06",
    "AGENT-004": None, "AGENT-005": "MAN-27", "AGENT-006": "MAN-10",
    "AGENT-007": "MAN-05", "AGENT-008": None, "AGENT-009": "MAN-16",
    "AGENT-010": "MAN-06",
}
SEV_RANK = {"low": 1, "low-med": 2, "medium-low": 2, "medium": 3, "high": 4, "critical": 5}


def sev_rank(text: str) -> int:
    t = text.lower().split("(")[0].strip()
    return SEV_RANK.get(t, 0)


def load_context(path: str | None) -> dict | None:
    if not path:
        return None
    p = Path(path)
    if not p.is_file():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def apply_context(findings: list[Finding], ctx: dict, source: str) -> list[str]:
    """Attach threat-model cross-references. Returns warnings for the console/report."""
    warnings: list[str] = []
    expected = ctx.get("app", {}).get("line_count")
    actual = len(source.splitlines())
    if expected and expected != actual:
        warnings.append(
            f"STALE CONTEXT: context_for_agent.json was written for a {expected}-line app.py, "
            f"this file has {actual} lines. Line numbers and false-positive rules may be outdated."
        )
    open_by_id = {f["id"]: f for f in ctx.get("open_findings", [])}
    mitigated_by_id = {f["id"]: f for f in ctx.get("mitigated_findings", [])}
    for f in findings:
        man = AGENT_TO_MAN.get(f.id)
        if man is None:
            f.threat_model = {
                "match": None,
                "note": "Not in the threat model (new finding) - validate manually and consider adding it.",
            }
            continue
        info = open_by_id.get(man)
        if info:
            tm_sev = info.get("severity", "")
            note = "Confirmed by threat model (open)."
            if sev_rank(tm_sev) and sev_rank(tm_sev) != sev_rank(f.severity):
                note += f" Severity differs: agent={f.severity}, threat model={tm_sev} - human review needed."
            f.threat_model = {
                "match": man, "title": info.get("title"), "status": info.get("status"),
                "threat_model_severity": tm_sev, "regression_tests": info.get("tests", []), "note": note,
            }
        elif man in mitigated_by_id:
            m = mitigated_by_id[man]
            f.threat_model = {
                "match": man, "status": m.get("status"), "evidence": m.get("evidence"),
                "regression_tests": m.get("tests", []),
                "note": "Threat model says this is already mitigated; agent hit is probably a residual/false positive - check the cited lines.",
            }
        else:
            f.threat_model = {"match": man, "note": "Referenced MAN id not found in context."}
    # Regression guards: sinks the context says must NOT exist.
    try:
        for node in ast.walk(ast.parse(source)):
            if (isinstance(node, ast.Call) and isinstance(node.func, ast.Name)
                    and node.func.id == "page" and node.args
                    and not (isinstance(node.args[0], ast.Constant) and isinstance(node.args[0].value, str))):
                warnings.append(f"REGRESSION: non-literal first argument to page() at line {node.lineno} (SSTI, MAN-19).")
    except SyntaxError:
        pass
    for i, line in enumerate(source.splitlines(), 1):
        if re.search(r"execute\(\s*(f[\"']|[\"'][^\"']*[\"']\s*%|[\"'][^\"']*[\"']\s*\+)", line):
            warnings.append(f"REGRESSION: string-built SQL at line {i} (MAN-01/02).")
        if re.search(r"UPDATE users SET role", line, re.I) and "request.form" in source:
            warnings.append(f"REVIEW: users.role is written at line {i}; confirm the value is not client-controlled (MAN-14).")
    return warnings


def render_markdown(findings: list[Finding], source: str, warnings: list[str] | None = None) -> str:
    lines = [
        "# CyberRange Security Agent Report", "",
        "This report was generated by `security_agent.py` using deterministic static rules. "
        "Each item requires manual validation in the running application before submission.", "",
        f"**Findings:** {len(findings)}", "",
    ]
    for w in warnings or []:
        lines += [f"> **WARNING:** {w}", ""]
    for f in findings:
        lines += [
            f"## {f.id}: {f.title}", "",
            f"- **Severity:** {f.severity}  ", f"- **Confidence:** {f.confidence}  ",
            f"- **Affected route/function:** `{f.affected_route_or_function}`  ",
            f"- **Source lines:** {', '.join(map(str, f.source_lines)) or 'n/a'}  ",
            f"- **STRIDE:** {', '.join(f.stride)}",
            *([f"- **Threat model:** {f.threat_model.get('match') or 'not in model'} - {f.threat_model['note']}  "] if f.threat_model else []),
            "", "### Evidence", f.evidence, "",
            "### Reproduction steps", *[f"1. {x}" for x in f.reproduction_steps], "",
            "### Expected behavior", f.expected_behavior, "",
            "### Actual behavior", f.actual_behavior, "",
            "### Impact", f.impact, "",
            "### Severity rationale", f.severity_rationale, "",
            "### Remediation", f.remediation, "",
            "### Regression test", f.regression_test, "", "---", "",
        ]
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the CyberRange Security Code Review Agent")
    parser.add_argument("source", help="Python source file to review")
    parser.add_argument("--markdown", default="security_report.md", help="Markdown report path")
    parser.add_argument("--json", dest="json_path", default="security_findings.json", help="JSON findings path")
    parser.add_argument("--context", default=None,
                        help="Threat-model context JSON (default: context_for_agent.json next to this script)")
    args = parser.parse_args()

    source_path = Path(args.source)
    source = source_path.read_text(encoding="utf-8")
    findings = build_findings(source, str(source_path))
    ctx_path = args.context or str(Path(__file__).with_name("context_for_agent.json"))
    ctx = load_context(ctx_path)
    warnings: list[str] = []
    if args.context and ctx is None:
        parser.error(f"context file not found: {args.context}")
    if ctx:
        warnings = apply_context(findings, ctx, source)
        print(f"Context loaded: {ctx_path} (schema {ctx.get('schema')})")
    else:
        print("No context file loaded (running without threat-model context)")
    Path(args.markdown).write_text(render_markdown(findings, source, warnings), encoding="utf-8")
    Path(args.json_path).write_text(json.dumps([asdict(f) for f in findings], indent=2), encoding="utf-8")
    print(f"Security Agent: {len(findings)} finding(s) written")
    print(f"- Markdown: {args.markdown}")
    print(f"- JSON: {args.json_path}")
    for w in warnings:
        print(f"WARNING: {w}")
    for f in findings:
        tm = f" -> {f.threat_model.get('match') or 'NEW (not in threat model)'}" if f.threat_model else ""
        print(f"[{f.severity}] {f.id} {f.title}{tm}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())