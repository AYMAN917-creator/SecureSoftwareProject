# CyberRange — Manually Identified Threats (code-level) — Revision 2.0

> Deliverable 7. Member 1 — Threat Modeling & Security Architecture.
> **Revision 2.0 (2026-12-13)** re-baselines every manual threat against the **remediated `app.py` (582 lines)** and the
> regression suite **`test_security.py` (23 test functions → 33 collected cases, all passing; Flask 3.1.3 / Werkzeug 3.1.9)**.
> `L<n>` = line number in the current `app.py`. `TS-xx` = test id from [`09_Test_Traceability.md`](09_Test_Traceability.md).
> "Probe" = behaviour re-verified dynamically with the Flask test client on 2026-12-13 (no code was changed).
> The v1.0/v1.1 text described the vulnerable starter; MAN-ids are kept stable for traceability, and each now carries a status.

**Status legend**
✅ **Mitigated + regression test** · 🟢 **Mitigated in code, no regression test** · 🟡 **Partially mitigated** · 🔴 **Open (still present)** · 🆕 **New in v2.0**

## Index

| ID | Title | Route / function | STRIDE | v1.1 sev. | **v2.0 status** | **Residual sev.** | Tests |
|----|-------|------------------|--------|-----------|-----------------|-------------------|-------|
| MAN‑01 | SQL injection → authentication bypass | `/login` | T, S, E | Critical | ✅ Mitigated | — | TS‑01, TS‑02 |
| MAN‑02 | SQL injection (read-only exfiltration) | `/search` | T, I | High | ✅ Mitigated | — | TS‑05 (weak, see §notes) |
| MAN‑03 | Reflected XSS | `/search` | T | High | ✅ Mitigated | — | TS‑07 |
| MAN‑04 | Stored XSS | `/dashboard`, `/challenge/<id>` | T | High | ✅ Mitigated | — | TS‑09, TS‑11 |
| MAN‑05 | Path traversal / arbitrary file read | `/challenge-file/<path:filename>` | I | High | 🟢 Mitigated | Low | none |
| MAN‑06 | Cross-site request forgery | all state-changing routes | S, T, E | High | 🔴 Open | **Medium** (↓ from High) | none |
| MAN‑07 | Forgeable sessions (hard-coded `SECRET_KEY` default) | app config L11 | S, E | Critical | 🔴 Open | **Critical** | none (fixture overrides key) |
| MAN‑08 | Broken object-level authorization (IDOR) | `/api/team/<id>/activity`, `/api/challenge/<id>`, `/team/<id>` | I | High | ✅ Mitigated | Low (MAN‑23, MAN‑27) | TS‑14…TS‑18 (`/team/<id>` untested) |
| MAN‑09 | Debug console RCE + stack-trace disclosure | `app.run(debug=True)` L582 | E, I | Critical | 🔴 Open | **Critical** (impact) | none |
| MAN‑10 | Unrestricted file upload (+ filename traversal) | `/manage/new` | T, E | High | 🟢 Mitigated | Low (MAN‑21) | none |
| MAN‑11 | Double-solve / score inflation (race) | `/submit/<id>` | T | High | ✅ Mitigated | — | TS‑19, TS‑20 (sequential only) |
| MAN‑12 | Insufficient security auditing | role/upload/login events | R | Medium | 🔴 Open | **Medium** | none |
| MAN‑13 | Sensitive data over plaintext HTTP | transport L582 | I | High (off-localhost) | 🔴 Open | **High** (off-localhost) | none |
| MAN‑14 | Vertical privilege escalation via self role change | `/profile` | E | Critical | 🟢 Mitigated | — | none (gap) |
| MAN‑15 | Unpublished challenge / answer-hash exposure | `/challenge/<id>`, `/api/challenge/<id>`, `/submit/<id>` | I | Medium | ✅ Mitigated | — | TS‑15, TS‑21, TS‑23 |
| MAN‑16 | No rate limiting → credential & flag brute force | `/login`, `/submit/<id>`, `/team/join` | S, D | Medium | 🔴 Open | **Medium** | none |
| MAN‑17 | Weak session/cookie hardening | session config, `/logout` | S | Medium | 🟡 Partial | **Low‑Med** | none |
| MAN‑18 | Weak password policy & no lockout | `/register`, `/login` | S | Low‑Med | 🟡 Partial | **Low** | TS‑03 (length only) |
| MAN‑19 | SSTI via the `page()` helper | `/search`, `/team`, `/dashboard`, `/competition`, `/manage` | E, T, I | Critical | ✅ Mitigated (all exploitable sinks) | — (root cause → MAN‑20) | TS‑06, TS‑08, TS‑10, TS‑12, TS‑13, TS‑03 |
| MAN‑20 | 🆕 `page()` still renders `body` as template source (latent SSTI hazard) | `page()` L32‑45 | E, T, I | — | 🆕 Open (latent) | **Medium** | indirect only |
| MAN‑21 | 🆕 No request-size limit; upload size checked after buffering | all POST routes; `/manage/new` L506‑510 | D | — | 🆕 Open | **Medium‑Low** | none |
| MAN‑22 | 🆕 Account enumeration (message + login timing) | `/register` L179, `/login` L190‑197 | I | — | 🆕 Open | **Low** | none |
| MAN‑23 | 🆕 Object-existence oracle (404 vs 403) | `/team/<id>` L364‑369, `/api/team/<id>/activity` L567‑571 | I | — | 🆕 Open | **Low** | TS‑17/18 pin the behaviour |
| MAN‑24 | 🆕 Demo credentials published on the login page; seeded admin | `/login` L205, `setup()` L99‑102 | S, E | — | 🆕 Open (by design for the lab) | **High** if exposed | TS‑02 depends on them |
| MAN‑25 | 🆕 Unvalidated author/admin content fields | `/manage/new` L519‑524, `/manage/announcement` L542‑543 | T | — | 🆕 Open | **Low‑Med** | none |
| MAN‑26 | 🆕 No security response headers | all responses | T, I | — | 🆕 Open | **Low‑Med** | none |
| MAN‑27 | 🆕 Guessable team invite codes; no throttle; join grants data access | `/team/join` L389‑411, `setup()` L107‑108 | S, E | — (was AUTHZ‑5 only) | 🆕 Open | **Medium** | none |
| MAN‑28 | 🆕 Per-request schema bootstrap + destructive one-time migration | `setup()` L76‑95, `before_request` L153‑155 | D, T | — | 🆕 Open | **Low** | none |

**Totals — baseline MAN‑01…19:** 8 ✅ · 3 🟢 · 2 🟡 · 6 🔴. **New in v2.0:** 9 (MAN‑20…28).
**Open Critical:** MAN‑07, MAN‑09 (down from 5 Critical in v1.1). Highest new item: MAN‑24 (accepted lab design).

---

## Details — baseline threats, current state

### MAN‑01 — SQL injection → authentication bypass (`/login`) — ✅ Mitigated
- **Was:** `%`-formatted SQL. **Now:** `SELECT * FROM users WHERE username = ? OR email = ?` with `(identity, identity)` — L193‑196; inputs capped (`identity` ≤ 254, `password` ≤ 128, L190); over-length input short-circuits to `user=None`.
- **Tests:** TS‑01 (5 payloads: `admin' --`, `admin' OR '1'='1`, `' OR 1=1 --`, `' OR '1'='1' OR username='admin`, UNION) asserts the response is **not** a 302 to `/dashboard`; TS‑02 proves legitimate login still returns 302 → `/dashboard`.
- **Residual:** none for SQLi. Side-channels are tracked separately (MAN‑22 timing, MAN‑16 throttling).

### MAN‑02 — SQL injection (`/search`) — ✅ Mitigated
- **Now:** `title LIKE ? ESCAPE '\' OR category LIKE ? ESCAPE '\'` with a bound `%q%` — L463‑467; `\`, `%`, `_` in `q` are escaped (L461) so user wildcards are literal; `is_published=1` is enforced in SQL; `len(q) > 100` → HTTP 400 (L459‑460).
- **Tests:** TS‑05 (3 payloads) asserts **HTTP 200 only** (no 500). It does **not** assert that no extra rows are returned; absence of leakage rests on parameterisation (code) and on probe 14 (`q=%` → 0 results, `q=_` → 0, 101 chars → 400).
- **Residual:** none.

### MAN‑03 — Reflected XSS (`/search`) — ✅ Mitigated
- **Now:** `<input name=q value="{{ q }}">` as a literal template with `q` passed as a variable — L470/L476; Jinja autoescape applies. Probe: `" onfocus="alert(1)` is emitted as `&#34; onfocus…` (no attribute break).
- **Tests:** TS‑07 (`<script>` appears only as `&lt;script&gt;`).

### MAN‑04 — Stored XSS (announcements, challenge fields) — ✅ Mitigated
- **Now:** dashboard renders `{{ a.title }}`, `{{ a.body }}`, `{{ a.author }}` (L231‑233); challenge page renders `{{c.description}}`, `{{c.hint}}` with **no `|safe`** (L274‑279). The only `|safe` left in the file is `{{ body|safe }}` in `LAYOUT` (L28), applied to already-rendered `Markup` (L45) — not to raw data.
- **Tests:** TS‑09, TS‑11.
- **Residual:** no CSP (MAN‑26) as defence in depth.

### MAN‑05 — Path traversal / arbitrary file read — 🟢 Mitigated (no regression test)
- **Now:** `realpath` of both the upload folder and the joined path, then `os.path.commonpath([...]) != upload_folder → 403`, `not isfile → 404`, served `as_attachment=True` — L447‑453. Uploaded names are server-generated (MAN‑10).
- **Probe 2:** `../../app.py`, `..%2f..%2fapp.py`, `%2e%2e/%2e%2e/app.py` → **403**; missing file → 404; `//etc/passwd` → 308 (Werkzeug slash merge).
- **Residual (Low):** (a) any logged-in user can fetch **any existing** upload by name, regardless of the owning challenge's publish state — protected only by the 128-bit random name (capability URL); (b) on Windows, `os.path.commonpath` raises `ValueError` for paths on different drives, which would surface as a 500 (documented stdlib behaviour; not reproduced on Linux).
- **Gap:** no test; see proposed `test_challenge_file_blocks_traversal` in file 09.

### MAN‑06 — CSRF — 🔴 Open (severity lowered to Medium)
- **Evidence:** no token or Origin check anywhere; no `SESSION_COOKIE_SAMESITE` configured (default `None`, probe 5). Probe 4: a cross-origin `POST /profile` (`Origin: http://evil.example`, no token) → **302 accepted**.
- **Why lowered from High:** the escalation chain MAN‑14 is closed, so CSRF can no longer make a victim admin. What remains: forced email change (`/profile` L416‑430), forced flag submission/team join (needs attacker-known values), forced announcement/challenge creation when the victim is an author/admin (content is escaped, but integrity of the lab content is affected), and `GET /logout` (L208‑211) logout-CSRF.
- **Remediation:** CSRF tokens (Flask‑WTF/own), `SameSite=Lax`, make logout POST.

### MAN‑07 — Forgeable sessions (hard-coded default `SECRET_KEY`) — 🔴 Open, Critical
- **Evidence:** L11 is unchanged: `os.environ.get("SECRET_KEY", "cyberrange-dev-secret-change-me")`. **Probe 12:** with the default key, a cookie signed for `{"user_id":1,"role":"admin"}` → `GET /manage` **200** and `/api/me` returns the admin account.
- **Test blind spot:** the `client` fixture does `monkeypatch.setitem(app.config, "SECRET_KEY", "test-secret-key")`, so the suite never exercises the default; TS‑08's "SECRET_KEY not in body" check compares against the fixture value.
- **Remediation:** refuse to start without a strong env key; rotate.

### MAN‑08 — Broken object-level authorization (IDOR) — ✅ Mitigated
- **`/api/team/<tid>/activity`:** 404 if team missing (L567‑569) → `can_access_team` else 403 (L570‑571); returns only `username, is_correct, submitted_at` (L573) — **`submitted_flag` is no longer returned**.
- **`/api/challenge/<cid>`:** column allow-list `id, title, category, description, points` and `is_published=1` (L556‑559) — `flag_hash`, `hint`, `file_name` removed.
- **`/team/<id>`:** same 404 → `can_access_team` → 403 ordering (L364‑369); template prints only `t.name` and member username/role (the invite code is **not** rendered — probe 7).
- **`can_access_team`** (L143‑151): admin bypass (L148‑149, by design) or row in `members`.
- **Tests:** TS‑14, TS‑15 (API challenge); TS‑16 (member sees data, no `submitted_flag`); TS‑17 (non-member 403); TS‑18 (missing team 404). **`/team/<id>` has no test.**
- **Residual:** MAN‑23 (existence oracle), MAN‑27 (membership obtainable via guessable invite code).

### MAN‑09 — Debug console RCE — 🔴 Open, Critical (impact)
- **Evidence:** L582 `app.run(host="127.0.0.1", port=5000, debug=True)` unchanged; only in effect when the file is launched with `python app.py` (guarded by `__main__`, L580). Loopback binding limits exposure; impact if reachable is arbitrary code execution + tracebacks.

### MAN‑10 — Unrestricted file upload — 🟢 Mitigated (no regression test)
- **Now (L499‑514):** `secure_filename` (empty → 400), extension allow-list `{txt,pdf,zip,png,jpg,jpeg,pcap,pcapng}` (else 400), size > 10 MiB → 413, stored as `uuid4().hex + "." + ext`, downloaded `as_attachment=True` (L453).
- **Probe 3:** `.html`, `.php`, no-extension → 400; `../../evil.txt` → accepted but stored under a random name; 11 MB `.txt` → 413; download returns `Content-Disposition: attachment`.
- **Residual:** extension-only validation — an `.png` containing HTML is accepted (harmless today because of `attachment`); no `X-Content-Type-Options` header (MAN‑26); size check runs after the body is buffered (MAN‑21).

### MAN‑11 — Double-solve / score inflation — ✅ Mitigated
- **Now:** `CREATE UNIQUE INDEX idx_solves_team_challenge ON solves(team_id, challenge_id)` (L92‑94) + `INSERT OR IGNORE INTO solves` (L329) + `SELECT changes()` to distinguish first solve from repeat (L331‑334).
- **Tests:** TS‑19 submits the same correct flag twice → exactly 1 `solves` row, 100 points, 2 `submissions` rows; TS‑20 wrong flag → no solve. **Probe 9:** 8 concurrent correct submissions from the same team → 1 solve row (150 pts), 8 submission rows. TS‑19 is sequential; the concurrency guarantee comes from the DB unique index, not from a test.
- **Residual:** `submissions` rows are unbounded (by design, asserted by TS‑19); see MAN‑16/MAN‑21. Legacy-data migration: MAN‑28.

### MAN‑12 — Insufficient security auditing — 🔴 Open
- No `logging` import and no audit table (static check). Logins, failed logins, uploads, challenge/announcement creation, team joins are not recorded. `submissions` remains the only activity record (now append-only from the app's point of view, since SQLi is closed).

### MAN‑13 — Plaintext HTTP — 🔴 Open
- L582: plain HTTP; no TLS, no HSTS, cookie not `Secure` (probe 5). Loopback-only today.

### MAN‑14 — Vertical privilege escalation via `/profile` — 🟢 Mitigated (no regression test)
- **Now:** `profile()` reads and validates **only `email`** (L417‑419), updates **only** `email` (L423); the role field in the form is `disabled` and display-only (L438). **Probe 1:** `POST /profile` with `role=admin` → 302 and `/api/me` still reports `player`.
- `role_required` re-reads `users.role` from the DB on every call (L137‑138), so `session["role"]` (L199, never used for enforcement) cannot be abused.
- **Gap:** no test; see proposed `test_profile_cannot_change_role`.

### MAN‑15 — Unpublished challenge / answer-hash exposure — ✅ Mitigated
- `is_published=1` is enforced in `/challenge/<id>` (L270), `/api/challenge/<id>` (L559), `/competition/<id>` list (L248), `/search` (L465) and `/submit/<id>` (`not c["is_published"]` → 404, L302‑303).
- **Tests:** TS‑15, TS‑21, TS‑23. **Note:** unpublished challenges (seeded ids 3 and 4) now return 404 **for every role**, including author/admin, on these routes; they are visible only in `/manage`.

### MAN‑16 — No rate limiting — 🔴 Open
- No limiter on `/login`, `/submit/<id>`, `/team/join`, `/register`. Each login for an existing user runs a Werkzeug password hash verify (≈75 ms vs ≈2 ms for an unknown user, probe 8), so unthrottled login is also a CPU-amplification DoS.

### MAN‑17 — Session/cookie hardening — 🟡 Partial
- ✅ `session.clear()` before establishing the session on login (L198). ✅ `HttpOnly` is on (Flask default, probe 5).
- 🔴 `Secure` not set; `SameSite` not set (default `None`). 🔴 `logout()` only does `session.pop("user_id")` (L210) — a stateless signed cookie captured earlier **still authenticates after logout** (probe 11). 🔴 `register()` sets `session["user_id"]` without clearing (L175). Stale `role` is left in the cookie (L199, never enforced).

### MAN‑18 — Password policy / lockout — 🟡 Partial
- ✅ Length 8–128 enforced at registration (L168; TS‑03 case `short`). 🔴 No complexity/breached-password check, no lockout (MAN‑16).

### MAN‑19 — Server-side template injection via `page()` — ✅ Mitigated (all exploitable sinks)
- **Static audit (AST):** all 11 `page()` call sites (L181, 202, 218, 250, 273, 345, 378, 432, 468, 482, 529) pass a **string literal** as `body`; every dynamic value is passed as a keyword and referenced with `{{ }}`/`{% %}`. No f-string/`+`/`%` builds template text anywhere.
- **Tests:** TS‑06 (`{{7*7}}` in `/search?q=` stays literal), TS‑08 (`{{config.SECRET_KEY}}` in an announcement is not evaluated and the key is not leaked), TS‑10 (`{{7*9}}` in description/hint), TS‑12 (title in `/search` results), TS‑13 (title in `/competition/1`; negative assertion only), TS‑03 (usernames must match `[A-Za-z0-9_.-]{3,30}`, L166, so `{`/`}` can never be stored as a username — the suite's case is `<script>…`, not `{{…}}`).
- **Probe 13:** `/manage` titles/categories with `{{7*7}}` and `<b>` render literally/escaped; a profile email `{{7*7}}@a.com` is stored and shown literally. `/manage`, `/team/<id>`, `/profile`, `/leaderboard` have **no SSTI regression test**.

---

## Details — new threats (v2.0)

### MAN‑20 🆕 — `page()` is still a template-source sink (latent SSTI hazard) — Medium
- **Evidence:** `rendered_body = render_template_string(body, **kwargs)` — L44. The helper's design is unchanged; safety depends on every caller passing a literal (enforced only by the comment at L33‑43 and by the route-specific tests). Any future `page(f"...{x}...")` reintroduces MAN‑19 (Critical).
- **STRIDE:** E (primary), T, I. **Assets:** AS2, AS11, AS12, AS13.
- **Remediation:** make `page()` accept only template *files* (`render_template`) or add a CI/AST guard that rejects non-literal first arguments (the check used in this revision); keep TS‑06/08/10/12/13 as canaries.

### MAN‑21 🆕 — No request-size limit; upload size checked after buffering — Medium‑Low (D)
- **Evidence:** `MAX_CONTENT_LENGTH` is unset (probe: `None`). Observed on Flask 3.1.3 / Werkzeug 3.1.9: urlencoded bodies of 20 MB are accepted by `/submit/<id>` (302) and a 5 MB password is accepted by anonymous `/register` (reaches validation, then redirects); only multipart *non-file* fields are capped at 500 000 bytes (`MAX_FORM_MEMORY_SIZE`, probe: 5 MB field → 413). The 10 MiB file limit (L509‑510) runs only after the upload was received.
- **Remediation:** set `MAX_CONTENT_LENGTH` (e.g. 11 MiB for upload routes, far less elsewhere).

### MAN‑22 🆕 — Account enumeration — Low
- `/register` answers "Username or email is already registered." (L179). `/login` skips the hash verification when the identity does not exist, so existing users respond slower (≈75 ms vs ≈2 ms, probe 8). Message text on failure is generic (L201).

### MAN‑23 🆕 — Object-existence oracle — Low
- `/team/<id>` and `/api/team/<id>/activity` return 404 for unknown ids but 403 for existing ones the caller cannot access (L364‑369, L567‑571; probe 6). TS‑17/TS‑18 lock this behaviour in; returning 404 for both would remove the oracle (team ids are small integers).

### MAN‑24 🆕 — Published demo credentials and seeded admin — High if exposed (accepted for the lab)
- The login page prints all four demo passwords, including `admin / AdminPass!2026` (L205), and `setup()` seeds them (L99‑102). Because `admin ≡ author` (AUTHZ‑2) this gives pre-auth control of the management surface in any shared deployment. TS‑02 and the helper logins in the suite rely on these accounts, so removing them requires a fixture change. Not recorded in v1.x.

### MAN‑25 🆕 — Unvalidated author/admin fields — Low‑Med
- `/manage/new` inserts `title/category/description/hint` as-is (may be `NULL`), `points` as any integer (probe 10: `-500` accepted) and `flag` as `""` when missing (L519‑524). **Probe 10:** a challenge created with no flag was solved by submitting an empty flag, awarding −500 points to the team. `/manage/announcement` has no length limits (L542‑543). Output is escaped, so this is an integrity/robustness issue, reachable only by author/admin (and by anyone holding those credentials, MAN‑24).

### MAN‑26 🆕 — No security response headers — Low‑Med
- Probe 19: no `Content-Security-Policy`, `X-Frame-Options`/`frame-ancestors`, `X-Content-Type-Options`, `Strict-Transport-Security`, `Referrer-Policy`. Matters for clickjacking of state-changing pages (with MAN‑06) and as XSS defence in depth.

### MAN‑27 🆕 — Guessable invite codes, no throttle, join grants data access — Medium
- Seeded codes `NULL-2026` / `PACKET-2026` (L107‑108); comparison is a plain `!=` (L398); no rate limit. **Probe 7:** a freshly registered user joined team 1 with the known code and then received **200** from `/api/team/1/activity`. A user who joins one team cannot join another (L401‑407), but the check-then-insert is not atomic (`members` PK is `(team_id, user_id)`) — concurrent joins to two teams are *possible in principle, not reproduced*.

### MAN‑28 🆕 — Per-request schema bootstrap and destructive migration — Low
- `setup()` runs `executescript(SCHEMA)`, an index check and a user count on **every** request (L153‑155, L76‑95). On a database that has no `idx_solves_team_challenge`, it first **deletes duplicate `solves` rows** (keeps `MIN(id)`, L86‑91) without backup — irreversible score changes on legacy data. Concurrent first requests on an empty DB could both attempt seeding (unique-constraint 500) — not reproduced.

---

## Severity rationale (v2.0)
- **Critical (open):** MAN‑07 (trivial admin session forgery with the default key), MAN‑09 (RCE console when launched via `python app.py`).
- **High (open):** MAN‑13 (off-localhost), MAN‑24 (lab design; pre-auth admin credentials).
- **Medium (open):** MAN‑06, MAN‑12, MAN‑16, MAN‑20, MAN‑27; **Medium‑Low / Low‑Med:** MAN‑21, MAN‑25, MAN‑26, MAN‑17; **Low:** MAN‑18, MAN‑22, MAN‑23, MAN‑28.
- **Mitigated (no longer a finding, kept for regression tracking):** MAN‑01, 02, 03, 04, 05, 08, 10, 11, 14, 15, 19.

## Notes on test quality that affect confidence
1. TS‑05 proves "no SQL error", not "no data leaked". 2. TS‑13 only asserts `"49"+marker not in body` (would also pass if the row were missing); TS‑12 asserts the literal is present. 3. TS‑19 is sequential; concurrency safety is a DB-level guarantee (unique index), verified by probe 9 only. 4. The fixture replaces `SECRET_KEY`, so MAN‑07 is invisible to the suite. 5. No test covers CSRF, headers, rate limiting, uploads, traversal, `/profile`, `/team/*`, `/manage*`, `/leaderboard`.
