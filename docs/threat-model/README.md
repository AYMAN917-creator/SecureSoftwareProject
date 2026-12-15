# CyberRange — Threat Model & Security Architecture (Member 1) — Revision 2.0

**Workstream:** Member 1 — Threat Modeling & Application Security Architecture.
**Target:** `CyberRange` CTF platform (Flask + SQLite), **remediated `app.py` (582 lines)** with its regression suite **`test_security.py`** (23 test functions → 33 cases).
**Date:** 2026-12-13 · **Revision history:** 1.0 (baseline) → 1.1 (added MAN‑19 SSTI) → **2.0 (re-baselined to the remediated code and tests)**.

This package is the technical threat model: architecture, roles/permissions, assets and entry points, Level 1 DFD, the Microsoft Threat Modeling Tool (TMT) model with generated-threat review, code-level manual threats, the STRIDE mapping, test traceability, and the context for Member 5's Security Review Agent. **In revision 2.0 every statement, line number and status refers to the current `app.py` and `test_security.py`.** Line anchors use `L<n>` = line in `app.py`; `TS‑xx` = test id (see `09_…`).

## Deliverables
| # | Deliverable | File | Task |
|---|-------------|------|------|
| 1 | Application architecture | [`01_Application_Architecture.md`](01_Application_Architecture.md) | Architecture |
| 2 | Users, roles & permissions | [`02_Users_Roles_Permissions.md`](02_Users_Roles_Permissions.md) | Roles/permissions |
| 3 | Assets & entry points | [`03_Assets_and_Entry_Points.md`](03_Assets_and_Entry_Points.md) | Assets & entry points |
| 4 | Level 1 DFD | [`04_Level1_DFD.md`](04_Level1_DFD.md) · [`svg`](diagrams/CyberRange_Level1_DFD.svg) · [`mmd`](diagrams/CyberRange_Level1_DFD.mmd) | DFD |
| 5 | TMT model (baseline) | [`tmt/CyberRange.tm7`](tmt/CyberRange.tm7) | TMT model |
| 6 | Reviewed generated threats (+ v2.0 status) | [`05_TMT_Model_and_Generated_Threats.md`](05_TMT_Model_and_Generated_Threats.md) §3, §6 | Review generated threats |
| 7 | Manual threats (status per threat, 28 total) | [`06_Manual_Threats.md`](06_Manual_Threats.md) | Missing threats |
| 8 | Excluded/irrelevant threats | [`05_…`](05_TMT_Model_and_Generated_Threats.md) §3–§4 | Irrelevant threats |
| 9 | Complete STRIDE mapping (with status) | [`07_STRIDE_Mapping.md`](07_STRIDE_Mapping.md) | STRIDE |
| 10 | Support for Member 5 | [`08_Member5_Agent_Support.md`](08_Member5_Agent_Support.md) · [`context_for_agent.json`](context_for_agent.json) | Agent collaboration |
| 11 | **Test ↔ threat traceability (new)** | [`09_Test_Traceability.md`](09_Test_Traceability.md) | Evidence & gaps |

Evidence for this revision: [`evidence/pytest_run.txt`](evidence/pytest_run.txt) (33 passed), [`evidence/dynamic_probes.py`](evidence/dynamic_probes.py) and its output [`evidence/probe_output.txt`](evidence/probe_output.txt) (run next to `app.py`; numbered probes are cited as "probe N" in the documents).

Supporting evidence (**baseline, not regenerated**): [`tmt/CyberRange_TMT_FullReport.htm`](tmt/CyberRange_TMT_FullReport.htm), [`tmt/generated_threats.json`](tmt/generated_threats.json), [`tmt/screenshots/`](tmt/screenshots/), and [`CyberRange_Member1_Threat_Model_Explained.pdf`](CyberRange_Member1_Threat_Model_Explained.pdf) (describes the vulnerable v1.1 state; **stale** relative to these files).

## Headline results (v2.0)
- **DFD:** unchanged structure — 2 external entities, 4 handler groups (1 OS process), 3 data stores, 2 trust boundaries, 10 flows; flow annotations and 5 diagram labels updated.
- **Baseline manual threats MAN‑01…19:** **8 mitigated with a regression test** (01, 02, 03, 04, 08, 11, 15, 19) · **3 mitigated in code without a test** (05, 10, 14) · **2 partial** (17, 18) · **6 open** (06, 07, 09, 12, 13, 16).
- **New threats MAN‑20…28 (9):** latent SSTI helper, no request-size limit, enumeration, 404/403 oracle, published demo credentials, unvalidated author fields, no security headers, guessable invite codes, per-request schema bootstrap.
- **Open Critical:** MAN‑07 (default `SECRET_KEY`, L11) and MAN‑09 (`debug=True`, L582) — down from five Critical in v1.1. CSRF (MAN‑06) lowered High → Medium because the role-escalation chain is closed.
- **TMT (baseline):** 95 generated threats (S15/T16/R14/I12/D24/E14); §3 of `05_…` now carries a v2.0 status per threat type; §6 lists the property changes needed to regenerate.
- **Tests:** `pytest test_security.py` → 33 passed. Controls with no test: traversal (MAN‑05), upload (MAN‑10), `/profile` role (MAN‑14), `/team/<id>`, `/manage*` role checks, concurrent double-solve.

## How this revision was produced (evidence)
1. Re-read the 582-line `app.py`; static checks: all 11 `page()` calls take a string literal, no f-string/`%` SQL, no `|safe` on data (only `{{ body|safe }}` L28), no `logging` import.
2. Ran `test_security.py` (Flask 3.1.3 / Werkzeug 3.1.9 / Python 3.12): 33 passed.
3. Ran dynamic probes with the Flask test client (no code changed): role-change attempt, traversal variants, upload variants, cross-origin POST, cookie attributes, 404/403 oracle, invite join, login timing, 8-thread double-solve, blank-flag/negative-points challenge, logout replay, forged cookie with the default key, template/attribute injection on untested pages, wildcard search, request-size behaviour, response headers.

## How reviewers use this
- **Members 2–4:** open [`06_…`](06_Manual_Threats.md) (status, line, residual risk, gap) and [`09_…`](09_Test_Traceability.md) (which tests to add). The open list is MAN‑06, 07, 09, 12, 13, 16, 17, 18, 20…28.
- **Member 5:** load [`context_for_agent.json`](context_for_agent.json) (schema 2.0) and follow [`08_…`](08_Member5_Agent_Support.md); FP rules are scoped by route + rule id and **expire if the cited line changes**.
- **Everyone:** open `tmt/CyberRange.tm7` in TMT to view the DFD; regenerate only after applying `05_…` §6.

## Assumptions & limitations
- Analysis is static plus black-box probes on the Flask test client; no production deployment, reverse proxy or WSGI server was tested. Severities are Member 1's judgement and assume loopback deployment unless stated "off-loopback".
- **Not regenerated in this revision:** `.tm7`, TMT full report, `generated_threats.json`, screenshots and the 30-page PDF (TMT is a Windows desktop tool; the PDF's source was not part of the upload). They describe the vulnerable baseline and are labelled as such.
- Library versions in the probes (Flask 3.1.3 / Werkzeug 3.1.9) are newer than the project's pins (3.1.0 / 3.1.3); behaviours noted as version-sensitive (request-size limits) should be re-checked on the pinned versions.
- Items marked "not reproduced" / "unverified" (Windows `commonpath` edge, concurrent team-join race, first-request seeding race) are reasoned from code, not demonstrated.
- Deployment assumption: single host, loopback, plain HTTP, `debug=True` — several severities rise sharply off-loopback.

## Reproduce
1. `pip install flask pytest` · place `app.py` and `test_security.py` side by side · `pytest test_security.py -v` → 33 passed.
2. Open `tmt/CyberRange.tm7` in Microsoft Threat Modeling Tool 2016 → Analysis View (baseline: 95 threats).
