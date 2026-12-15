# CyberRange — Microsoft Threat Modeling Tool: Model, Generated Threats & Review

> Deliverables 5, 6 & 8. Member 1 — Threat Modeling & Security Architecture.

> **Revision 2.0 (2026-12-13) — scope of this update.** The TMT artefacts (`tmt/CyberRange.tm7`, `tmt/CyberRange_TMT_FullReport.htm`, `tmt/generated_threats.json`, screenshots) and the 30-page PDF were produced from the **vulnerable baseline** and were **not regenerated** (Microsoft Threat Modeling Tool is a Windows application and was not available for this revision). The DFD *structure* (2 entities, 4 handler groups, 3 data stores, 2 trust boundaries, 10 flows) is unchanged, so the 95 generated threats remain a valid *generic* inventory. What changed is the **verdict per threat type**: the last column of §3 states the status against the remediated `app.py` (582 lines) and `test_security.py` (33 passing cases). §6 lists the exact TMT property changes to apply before regenerating.

## 1. How the model was actually built and used (honest method statement)

- **Tool:** Microsoft Threat Modeling Tool 2016 (`TMT7.exe`), installed at
  `C:\Program Files (x86)\Microsoft Threat Modeling Tool 2016`, with its Azure/SDL KnowledgeBase
  (`KnowledgeBase\default.tb7`, 47 threat types).
- **Model file:** [`tmt/CyberRange.tm7`](tmt/CyberRange.tm7) — a native `.tm7` model containing the Level 1 DFD
  (2 external entities, 1 web-app process, 3 data stores, 2 trust boundaries, 10 data flows) with element
  properties set to match the real app (plain HTTP → no confidentiality/integrity; web-app process → no
  input/output sanitizers; SQLite typed as a SQL store; DB stores credentials/log data; app uses a custom
  authorization mechanism; request flows authenticated by the session cookie with no forgery protection).
- **Verification (the tool was genuinely run):** the file was **opened in TMT7**, which reported
  **"No issues found"** (valid model), rendered the DFD, and in **Analysis View generated 95 threats**
  (`State = Generated`). A native **Full Report** was exported to
  [`tmt/CyberRange_TMT_FullReport.htm`](tmt/CyberRange_TMT_FullReport.htm). Screenshots are in
  [`tmt/screenshots/`](tmt/screenshots/) (`01_tmt_design_view_dfd.jpg`, `02_tmt_analysis_view_95_threats.jpg`).
- **Reproducibility:** the same 95 threats were **independently recomputed** by applying the KnowledgeBase's
  own generation filters (`Include`/`Exclude`) to the model's interactions; the machine-readable result is
  [`tmt/generated_threats.json`](tmt/generated_threats.json). The two counts match exactly (95), which is why
  this review can be precise about *which rule produced each threat*.

> Why the `.tm7` process is a single node: the four DFD handler groups (P1–P4) are one Flask OS process and
> share one session/authorization context, so consolidating them changes no trust-boundary crossing. See the
> consistency note in [`04_Level1_DFD.md`](04_Level1_DFD.md).

## 2. Generated threats — summary

**95 threats, all `Not Started`**, across STRIDE:

| STRIDE | Count |
|--------|------:|
| Spoofing | 15 |
| Tampering | 16 |
| Repudiation | 14 |
| Information Disclosure | 12 |
| Denial of Service | 24 |
| Elevation of Privilege | 14 |
| **Total** | **95** |

They expand **30 distinct TMT threat types** across the 10 flows. Full per-interaction list:
[`tmt/generated_threats.json`](tmt/generated_threats.json).

## 3. Review of the generated threats (applicable vs. irrelevant, with justification)

Verdict legend: **Keep‑High / Keep‑Med / Keep‑Low** = applicable at that priority to *this* app;
**Context** = applicable only under a stated condition; **Downgrade** = generated but low real risk here.

| TMT id | Threat type | n | STRIDE | Verdict | Baseline justification (v1.1 — vulnerable starter; its `app.py` line anchors no longer match) | **v2.0 status (current `app.py`, 582 lines)** |
|--------|-------------|--:|--------|---------|----------------------------------------|---|
| T7 | SQL Injection (process→SQL) | 1 | T | **Keep‑Critical** | Confirmed: `/login` builds SQL with `%`-formatting (baseline app.py:142) and `/search` with an f-string (baseline app.py:258). See MAN‑01/02. | ✅ Mitigated — every SQL statement is parameterised (L193‑196, L463‑467; static check finds no f-string/`%` SQL). MAN‑01/02 closed; TS‑01, TS‑05. |
| T1 | Lack of input validation | 2 | T | **Keep‑Critical** | Root cause of SQLi, XSS and path traversal; no server-side validation/encoding anywhere. | 🟡 Partial — validation now on register/login/profile/search/upload (L166‑168, L190, L417‑419, L459‑460, L499‑510); still missing on `/manage/new` fields and announcements (MAN‑25) and on request size (MAN‑21). |
| T13.1 | Cross-Site Scripting | 5 | T | **Keep‑High** | Reflected XSS in `/search` (`value='"+q+"'`) and unescaped f-string sinks. See MAN‑03. | ✅ Mitigated — Jinja autoescape on all data (L470); TS‑07. |
| T13.2 | Persistent XSS | 3 | T | **Keep‑High** | Stored XSS: announcement `body` and challenge `description|safe` rendered unescaped from DB. See MAN‑04. | ✅ Mitigated — no `|safe` on data (only `{{ body|safe }}` at L28 on rendered Markup); TS‑09, TS‑11. |
| CSRF (`8404dcf5…`) | Cross-Site Request Forgery | 2 | E | **Keep‑High** | No CSRF token on any POST; `/profile` role change + `/submit` + `/team/join` are forgeable. See MAN‑06. | 🔴 Open, now **Medium** — no token/SameSite (MAN‑06); role-escalation chain closed. |
| E5 | Elevation using impersonation | 2 | E | **Keep‑High** | Weak `SECRET_KEY` → forge a session for any `user_id` → impersonate admin. See MAN‑07. | 🔴 Open — default `SECRET_KEY` L11 (MAN‑07); probe: forged admin cookie accepted. |
| E6 | EoP via remote code execution | 5 | E | **Keep‑High** | `debug=True` exposes the Werkzeug console (RCE); server-side template injection through `page()` is a second, player-reachable path (MAN‑19); unrestricted upload is a third. See MAN‑09/19/10. | 🟡 SSTI path closed (MAN‑19 ✅) and upload path mitigated (MAN‑10 🟢); **`debug=True` L582 still open** (MAN‑09); latent `page()` hazard (MAN‑20). |
| E7 | EoP by changing execution flow | 5 | E | **Keep‑Med** | Manifests through the injection flaws (SQLi/XSS); tracked via those concrete findings. | ✅ Mitigated through the closed injection flaws (MAN‑01/02/03/04/19). |
| I2 | Authorization bypass | 3 | I | **Keep‑High** | `/profile` self-role change (AUTHZ‑1) and missing object checks (IDOR). | ✅ Mitigated — role no longer writable (L423); ownership/publish checks (L143‑151, L368, L570, L559); TS‑14…18. |
| I6 | Data-flow sniffing | 5 | I | **Context→High** | Plain HTTP (baseline app.py:320); credentials & session cookie sniffable on any non-loopback network. High if deployed beyond localhost. | 🔴 Open — HTTP only (MAN‑13). |
| I23 | Weak access control for a resource | 3 | I | **Keep‑High** | Path traversal read of DS2/host (`<path:filename>`); any team's data via API. See MAN‑05/08. | 🟡 Traversal read and API IDOR fixed (MAN‑05 🟢, MAN‑08 ✅); residual: any logged-in user can read an existing upload by its random name. |
| I24 | Weak credential storage | 1 | I | **Downgrade→note** | Passwords **are** hashed with Werkzeug (adequate). Real issue is credential/secret **exposure** (flag hashes via API, no at-rest encryption, weak `SECRET_KEY`), not the hashing. Reclassify as exposure (MAN‑08/07). | Unchanged verdict — hashing adequate; flag-hash/submitted-flag exposure closed (MAN‑08/15); key weakness open (MAN‑07). |
| S2 | Spoofing the web-app process | 5 | S | **Keep‑Med** | Client cannot authenticate the server over plain HTTP; combined with weak key enables session/MITM spoofing off-localhost. | 🔴 Open — plain HTTP, no server authentication (MAN‑13). |
| S3 | Spoofing an external entity | 2 | S | **Keep‑High** | Login is bypassable (SQLi) and there is no MFA / lockout; identities are spoofable. | 🟡 SQLi bypass closed (MAN‑01 ✅); no MFA/lockout (MAN‑16/18); demo credentials published (MAN‑24). |
| S7 / S7.1 | Spoofing source/destination data store | 6 | S | **Context→Med** | The uploads directory accepts attacker-named files, so a planted/overwritten file is realistic; DB-file spoofing needs host access (lower). | 🟢 Reduced — server-generated random upload names (L511) and allow-listed extensions. |
| S8 | Spoofing external destination entity | 2 | S | **Downgrade** | App→browser destination spoofing is subsumed by the transport/session findings above. | Unchanged (downgrade). |
| R1–R4 | Log update / unknown source / insufficient auditing / weak audit protection | 4 | R | **Keep‑Med** | There is **no security audit log**: role changes, challenge edits, uploads and logins are not recorded; `submissions` is not tamper-evident. See MAN‑12. | 🔴 Open — no audit logging (MAN‑12). |
| R6 | Data repudiation by the process | 5 | R | **Keep‑Med** | Same gap — actions cannot be non-repudiably attributed. | 🔴 Open (MAN‑12). |
| R8 | Data store denies writing | 3 | R | **Keep‑Low** | Write auditing gap on DB/uploads; low standalone impact. | 🔴 Open, Low. |
| R7 | External entity denies receiving | 2 | R | **Downgrade** | Classic receipt-repudiation; negligible impact for a CTF platform. | Unchanged (downgrade). |
| T5 | Risks from logging | 2 | T | **Keep‑Med** | `submissions.submitted_flag` stores raw attacker input (baseline app.py:200‑201) → log/stored-data injection and sensitive data in a "log". | 🟡 Bounded — `flag[:250]` (L324); stored as data and always escaped on output. |
| T18 | Data store could be corrupted | 3 | T | **Keep‑Med** | SQLi can tamper DB rows; unsanitized uploads corrupt DS2. | 🟢 DB tampering via SQLi closed; upload corruption mitigated (MAN‑10). |
| D2 | Excessive resource consumption | 3 | D | **Keep‑Med** | No rate limiting on `/login`, `/submit` (flag brute force) or uploads (unbounded size/type). | 🔴 Open — no throttling, no body-size cap (MAN‑16, MAN‑21). |
| D3 | Process crash/stop | 5 | D | **Keep‑Low** | Unhandled inputs + `debug` can crash/leak; low priority vs. the injection issues. | 🔴 Open, Low (debug mode, MAN‑09). |
| D5 | Data store inaccessible | 6 | D | **Keep‑Low** | SQLite write-lock contention (the double-solve path opens with a 10s timeout). | 🔴 Open, Low — per-request `setup()` (MAN‑28). |
| D4 | Data flow interrupted | 10 | D | **Downgrade** | Generic network-availability threat; out of scope for a localhost teaching app. | Unchanged (downgrade). |

### Score integrity note
The business-logic weakness behind seeded challenge *"The Scorekeeper"* (double-solve / race, MAN‑11) is a
**Tampering** of AS6 that TMT's generic rules do **not** express as a dedicated threat — it is added manually.
**v2.0:** mitigated in the current code — unique index `idx_solves_team_challenge` (L92‑94) + `INSERT OR IGNORE` (L329) + `changes()` check (L331); regression test TS‑19; 8-thread concurrent probe produced a single `solves` row.

## 4. Generated threats intentionally NOT produced — and why that is correct (excluded/irrelevant)

These KnowledgeBase threat types did **not** fire for this model; the exclusion is *correct* and documented so
reviewers know they were considered, not missed:

| TMT id | Threat | Why correctly excluded |
|--------|--------|------------------------|
| T2 | Process memory tampered | Requires an **unmanaged** target; Flask/Python is managed code. N/A. |
| T3 / T4 | Replay / collision attacks | Require a custom communication protocol on the process; the app uses standard HTTP, no bespoke protocol. |
| T6 | Authenticated data flow compromised | Fires only when a flow is marked source/destination-authenticated; the CSRF rule already covers the authenticated-request risk. |
| T8 | SQLi from an external entity directly to a SQL store | There is **no** browser→database flow; the browser only talks to the app. SQLi is captured by T7 (process→DB). |
| T11 / T12 | XML DTD/XSLT / JSON processing by a process | The app **emits** JSON to the browser; it does not parse attacker XML/JSON into a *process* target. N/A. |
| I25 | Weak credential transit across a **machine** boundary | No machine boundary is crossed (single host). The plaintext-HTTP risk is instead captured by I6 (sniffing) and MAN‑13. |
| I26 | Weak authentication scheme (process→process) | No process→process flow exists (single process). |
| E3 | Weakness in SSO authorization | No external SSO / authorization provider is used. N/A. |
| S1 | Spoofing the source process | Excluded because the web-app process is marked as implementing an authentication mechanism. |
| SU/TU/RU/IU/DU/EU | STRIDE "(v3)" migration placeholders | Legacy migration categories; not generated per-interaction by design. |

## 5. From generated to actionable

The generated set is **element/flow-level and generic**. The concrete, code-level issues (which route, which
line, which payload) are enumerated as **manually identified threats** in
[`06_Manual_Threats.md`](06_Manual_Threats.md), and everything is consolidated in the STRIDE mapping in
[`07_STRIDE_Mapping.md`](07_STRIDE_Mapping.md).

## 6. Re-baselining the `.tm7` (to do in TMT 2016 — not performed here)
The `.tm7` encodes the *vulnerable* properties. To make the regenerated threat list match the remediated code, change these properties and regenerate (**expect the generated count to drop; do not assume the old 95**):

| Element (in `.tm7`) | Property | v1.x value | Value matching current `app.py` | Code evidence |
|---|---|---|---|---|
| CyberRange Flask Web App (process) | **Sanitizes Input** | No | Yes (partial: not applied to `/manage/new` fields, announcements, body size) | L166‑168, L190, L417‑419, L459‑460, L499‑510 |
| CyberRange Flask Web App (process) | **Sanitizes Output** | No | Yes (Jinja autoescape; all 11 `page()` calls use literal templates) | L218, 250, 273, 345, 378, 432, 468, 482, 529 |
| SQLite store | typed as SQL store, **Stores Credentials / Stores Log Data** | Yes | unchanged | `users.password_hash`, `submissions` |
| Request flows browser→app | **Forgery Protection** | No | **No (unchanged)** — keeps the CSRF threat (MAN‑06) | no token in any POST |
| HTTP flows | **Provides Confidentiality / Integrity** | No | **No (unchanged)** | L582 plain HTTP |
| Process | Implements or Uses an Authorization Mechanism | Yes (custom) | Yes (custom) | `role_required` L132‑141, `can_access_team` L143‑151 |

Not representable in TMT (stay manual, see `06_…`): the open items MAN‑07, MAN‑09, MAN‑20…28 and the regression-test mapping in `09_…`.
