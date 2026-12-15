# Support for Member 5 — Security Review Agent (STRIDE context) — Revision 2.0

> Deliverable 10. Member 1 → Member 5. Machine-readable companion: [`context_for_agent.json`](context_for_agent.json) (schema `cyberrange.threatmodel.context/2.0`).
> **v2.0 aligns the agent context to the remediated `app.py` (582 lines) and `test_security.py`.** Several v1.1 true-positive rules are now **false positives on the current code** (and must stay scoped, human-approved); other rules became *regression guards*. `L<n>` = line in the current `app.py`.

## 1. Architecture the agent should assume
Monolithic **Flask** app, **SQLite**, server-rendered HTML through `page(body, **kwargs)` (`render_template_string`, autoescape on), **session-cookie** auth signed with `SECRET_KEY` (default public string, L11), local **uploads**, plain **HTTP** on loopback, `debug=True` under `__main__` (L582). Roles `player` (default) / `author` / `admin` (admin ≡ author, plus team bypass). Team roles unenforced. Trust boundaries **TB1** client↔app, **TB2** app↔data.
**The injection, IDOR, upload, traversal, role-write and double-solve flaws of v1.x are remediated;** the open items are secrets/transport/hardening (see §6).

## 2. Trust boundaries & flows
Anything arriving at TB1 is attacker-controlled (form fields, query, **URL path segments**, headers, cookie). A finding is more severe when TB1 data reaches a TB2 sink without a control. Current controls are listed per flow in [`04_…` §4](04_Level1_DFD.md).

## 3. Assets
`AS1` password hashes · `AS2` SECRET_KEY · `AS3` sessions · `AS4` flag hashes · `AS5` submitted flags · `AS6` scores · `AS7` invite codes · `AS8` PII · `AS9` role · `AS10` uploads · `AS11` content · `AS12` host FS · `AS13` availability · `AS14` audit trail · `AS15` demo credentials (new). Full table: [`03_…`](03_Assets_and_Entry_Points.md).

## 4. STRIDE classification rules keyed to this app (use for **new** findings)
| If the finding is about… | STRIDE | Current locus / note |
|--------------------------|--------|----------------------|
| Untrusted input reaching a SQL *string* (`%`, f-string, `+` into `execute`) | **T** (+I, +S/E on auth) | **None present** (static check). Any new hit is a regression of MAN‑01/02. |
| Untrusted data reaching HTML without escaping (`|safe`, `Markup(user)`, f-string body) | **T** (XSS) | None on data. The only `|safe` is `{{ body|safe }}` L28 on already-rendered `Markup` (L45). |
| Data concatenated into the string passed to `page()` / `render_template_string` | **E** (+T, +I) — SSTI | **None present** (all 11 calls literal). The helper itself is MAN‑20 (latent). |
| User-controlled path/filename into `open`/`send_file`/`save` | **I** read / **T** write | Controlled: L447‑453, L499‑514. |
| Client value written to an authorization field (`role`) | **E** | None present (L423 writes `email` only). |
| Missing ownership/membership/publish check before returning data | **I** (IDOR) | None present; see rule R5. |
| Secret with a default / in source | **S/E** | **L11 (open, MAN‑07)**. |
| State-changing POST without anti-CSRF | **S/T/E** | **All POST routes (open, MAN‑06)**. |
| Action with no audit record | **R** | login, upload, challenge/announcement, join (MAN‑12). |
| Cleartext transport | **I** | L582 (MAN‑13). |
| Missing rate limit / unbounded size | **D** | `/login`, `/submit`, `/team/join`, request bodies (MAN‑16/21). |
| Debug / verbose errors | **I + E** | L582 (MAN‑09). |

## 5. False-positive / context rules (human-approved by Member 1; scoped by route + rule id)
1. **Parameterised queries are safe.** `execute(sql, (params,))` with `?` is not SQLi. On the current code *every* query is parameterised (login L193‑196, search L463‑467); a Bandit `B608`/"SQL injection" hit anywhere is a **false positive unless the SQL string is built with `%`/f-string/`+`** — in which case it is a regression (MAN‑01/02).
2. **Password hashing is adequate** (Werkzeug `generate_password_hash`/`check_password_hash`, L106, L120, L173, L197, L315, L523). Do not report weak hashing. Real credential issues: default key (MAN‑07), published credentials (MAN‑24), transport (MAN‑13).
3. **`debug=True` (L582) is a true positive** (MAN‑09) even though it is a dev setting — it is only active when started with `python app.py`.
4. **SSTI (rewritten for v2.0).** A literal template with data passed as keyword arguments is **not** SSTI. **All 11 current `page()` calls are literal** (L181, 202, 218, 250, 273, 345, 378, 432, 468, 482, 529) → an SSTI alert on them is a **false positive**. Report SSTI only if a `page()`/`render_template_string` first argument becomes non-literal. Separately, report the helper design `render_template_string(body, **kwargs)` at **L44 once, as MAN‑20 (latent, Medium)** — not as an exploitable sink.
5. **XSS:** the `|safe` at L28 is **not** an XSS sink (applies to server-rendered `Markup`, L45). Autoescaped `{{ x }}` of DB/query data is safe; TS‑07/09/11 are the regression evidence.
6. **IDOR needs a missing check.** `/api/team/<id>/activity` (L567‑571), `/team/<id>` (L364‑369) and `/api/challenge/<id>` (L556‑559) now have membership/publish checks and column allow-lists → IDOR alerts there are **false positives**. `/competition/<id>`, `/leaderboard/<id>` return shared data → not IDOR. A 404-vs-403 difference is MAN‑23 (Low), not IDOR.
7. **CSRF applies only to cookie-authed state-changing requests** (`/profile`, `/submit`, `/team/join`, `/manage/*`, and `GET /logout` as a nit). It is a **true positive** (MAN‑06, Medium) because no token or SameSite is configured.
8. **Path traversal:** `send_file`/`os.path.join` with `realpath`+`commonpath` containment (L447‑450) and server-generated upload names is a **false positive** for traversal; do not report `<path:filename>` alone. A residual **Low** is "any logged-in user can read an existing upload by name" (MAN‑05).
9. **Upload:** `secure_filename` + allow-list + size + `uuid4` name (L499‑514) → "unrestricted upload" is a **false positive**; report only the body-size/buffering gap (MAN‑21) and the absence of content inspection (info).
10. **Availability (D)** is lower priority on loopback unless it enables another class; MAN‑21 (no body cap, anonymous reachable) and MAN‑16 (hash cost per attempt) are the real D items.
11. **Role note.** `admin ≡ author` (AUTHZ‑2). Role changes are no longer client-reachable, so management-surface findings need an author/admin account — or the published credentials (MAN‑24), or a forged cookie (MAN‑07); weigh severity accordingly.
12. **De-duplicate:** one line under several rule ids is one finding.

## 6. Severity guidance (aligned to `06_…` v2.0)
- **Critical (open):** MAN‑07 default `SECRET_KEY`; MAN‑09 `debug=True`.
- **High (open):** MAN‑13 plaintext HTTP (off-loopback); MAN‑24 published admin credentials (lab design).
- **Medium (open):** MAN‑06 CSRF, MAN‑12 auditing, MAN‑16 rate limiting, MAN‑20 latent `page()` SSTI hazard, MAN‑27 invite codes. **Low‑Med / Low:** MAN‑17/21/25/26 and MAN‑18/22/23/28.
- **Critical if reintroduced:** any non-literal `page()` body (MAN‑19), any string-built SQL (MAN‑01/02), any client-writable `role` (MAN‑14).

## 7. What to cite in each agent finding
`finding_id`, title, **route/function + file:line (current numbering)**, STRIDE with a one-line reason, affected **assets**, trust boundary, severity, confidence, remediation, and — new in v2.0 — the **regression test id** (`TS‑xx`, see [`09_…`](09_Test_Traceability.md)) or "no test". Mapping: [`07_…`](07_STRIDE_Mapping.md), [`context_for_agent.json`](context_for_agent.json).

## 8. False-positive registry seed
Seed items **1, 2, 4, 5, 6, 8, 9** (all human-reviewed, scoped by route + rule id, and **expire if the cited line changes** — re-validate when `app.py` differs from the 582-line revision).
