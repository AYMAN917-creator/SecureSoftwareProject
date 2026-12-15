# CyberRange — Test ↔ Threat Traceability (new in Revision 2.0)

> Links every test in `test_security.py` to the threats in [`06_Manual_Threats.md`](06_Manual_Threats.md) and to the code it exercises in `app.py` (582 lines), and lists what is **not** covered.
> **Run result (2026-12-13, Flask 3.1.3 / Werkzeug 3.1.9, Python 3.12):** `pytest test_security.py` → **33 passed** (23 test functions; 3 are parametrised: TS‑01 ×5, TS‑03 ×5, TS‑05 ×3).
> Fixture: temp SQLite + uploads dir per test, `TESTING=True`, **`SECRET_KEY` overridden to `"test-secret-key"`**; seed data comes from `setup()` (L97‑122) on the first request.

## 1. Test inventory

| TS | Test function (cases) | Route / code (app.py) | Threat | What it asserts | What it does **not** prove |
|----|-----------------------|-----------------------|--------|-----------------|----------------------------|
| TS‑01 | `test_login_sql_injection_does_not_bypass_auth` (5) | `/login` L186‑206, SQL L193‑196 | MAN‑01 | Payload logins are not a 302→`/dashboard` | Doesn't assert the rendered failure; no throttling/timing |
| TS‑02 | `test_login_legit_credentials_still_work` | `/login` | MAN‑01, MAN‑24 | `admin / AdminPass!2026` → 302 `/dashboard` | Depends on the published demo credentials |
| TS‑03 | `test_register_rejects_invalid_input` (5) | `/register` L160‑183 (L166‑168) | MAN‑19, MAN‑18, MAN‑01 | Short username, bad email, short password, SQLi-shaped and `<script>` usernames → 302 `/register` | No `{{…}}` username case (excluded by the same regex, L166); no max-length cases; no duplicate-user case |
| TS‑04 | `test_register_accepts_valid_input` | `/register` | — (functional) | Valid input → 302 `/dashboard` | — |
| TS‑05 | `test_search_sql_injection_does_not_error_or_leak` (3) | `/search` L455‑476 | MAN‑02 | HTTP 200 for 3 payloads | **Only status 200** — no assertion that rows are not leaked/dropped; wildcard escaping and the 100-char limit are untested |
| TS‑06 | `test_search_reflected_query_is_not_evaluated_as_template` | `/search` L470 | MAN‑19, MAN‑20 | `{{7*7}}` stays literal, not `49` | — |
| TS‑07 | `test_search_reflected_query_escapes_script_tags` | `/search` L470 | MAN‑03 | `<script>` becomes `&lt;script&gt;` | Attribute-context breakouts (probe 13 only) |
| TS‑08 | `test_dashboard_does_not_execute_template_syntax_in_announcements` | `/dashboard` L218‑236, `/manage/announcement` L539‑544 | MAN‑19, MAN‑07 | `{{config.SECRET_KEY}}` stored by `sara` is literal; fixture key absent from body | Compares against the fixture key, not the production default |
| TS‑09 | `test_dashboard_escapes_script_tags_in_announcements` | `/dashboard` L231‑233 | MAN‑04 | Script tag escaped, text still shown | — |
| TS‑10 | `test_challenge_page_does_not_execute_template_syntax_in_stored_fields` | `/challenge/<id>` L264‑290, `/manage/new` | MAN‑19 | `{{7*9}}` in description/hint not evaluated | Category/title on this page |
| TS‑11 | `test_challenge_page_escapes_script_tags_in_stored_fields` | `/challenge/<id>` | MAN‑04 | Script tag escaped | — |
| TS‑12 | `test_search_results_do_not_execute_stored_challenge_titles` | `/search` L472‑474 | MAN‑19 | Stored `{{7*7}}` title literal, not `49` | — |
| TS‑13 | `test_competition_page_does_not_execute_stored_challenge_titles` | `/competition/<id>` L239‑261 | MAN‑19 | `"49"+marker` not in body | **Negative assertion only** — would also pass if the title were missing |
| TS‑14 | `test_api_challenge_does_not_expose_sensitive_challenge_fields` | `/api/challenge/<id>` L553‑562 | MAN‑08, MAN‑15 | Keys are exactly `{id,title,category,description,points}` | — |
| TS‑15 | `test_api_challenge_hides_unpublished_challenge` | `/api/challenge/3` | MAN‑15 | 404 | — |
| TS‑16 | `test_api_team_activity_allows_member_but_does_not_return_submitted_flag` | `/api/team/<id>/activity` L564‑578 | MAN‑08 | Member gets 200; keys `username,is_correct,submitted_at`; no `submitted_flag` | Admin bypass (L148) untested |
| TS‑17 | `test_api_team_activity_denies_non_member` | same | MAN‑08, MAN‑23 | `omar` → 403 for team 1 | Pins the 404/403 oracle |
| TS‑18 | `test_api_team_activity_returns_404_for_missing_team` | same | MAN‑08, MAN‑23 | 404 for id 9999 | — |
| TS‑19 | `test_submit_does_not_award_points_twice_for_same_team_and_challenge` | `/submit/<id>` L293‑338, unique index L92‑94 | MAN‑11 | 2 submissions → 2 `submissions` rows, 1 `solves` row, 100 points | **Sequential**; not a concurrent test |
| TS‑20 | `test_submit_incorrect_flag_does_not_create_solve_or_award_points` | `/submit/<id>` | MAN‑11 | Wrong flag → 302, no solve | — |
| TS‑21 | `test_submit_rejects_unpublished_challenge` | `/submit/3` L302‑303 | MAN‑15 | 404 even with the correct flag | — |
| TS‑22 | `test_challenge_page_allows_published_challenge` | `/challenge/1` | — (functional) | 200 + "Cookie Crumbs" | — |
| TS‑23 | `test_challenge_page_hides_unpublished_challenge` | `/challenge/3` L270 | MAN‑15 | 404 | — |

## 2. Coverage by threat

| Threat | Status | Regression coverage |
|--------|--------|---------------------|
| MAN‑01, 02, 03, 04, 15, 19 | ✅ | TS‑01…TS‑13, TS‑21, TS‑23 (see caveats above) |
| MAN‑08 | ✅ | TS‑14…TS‑18; **`/team/<id>` (L364‑369) untested** |
| MAN‑11 | ✅ | TS‑19, TS‑20 (sequential) |
| **MAN‑05** traversal | 🟢 | **none** |
| **MAN‑10** upload controls | 🟢 | **none** |
| **MAN‑14** role change via `/profile` | 🟢 | **none** |
| MAN‑06, 07, 09, 12, 13, 16, 17, 18(partial), 20…28 | 🔴/🟡/🆕 | none (controls absent or untested) |

## 3. Mitigated-in-code but untested (highest value to add)

| Proposed test | Assertion | Guards |
|---------------|-----------|--------|
| `test_profile_cannot_change_role` | `POST /profile role=admin` → `/api/me` role stays `player` | MAN‑14 |
| `test_challenge_file_blocks_traversal` | `/challenge-file/../../app.py` and encoded variants → 403/404 | MAN‑05 |
| `test_upload_rejects_disallowed_extension_and_large_file` | `.html`/`.php`/no extension → 400; >10 MiB → 413; stored name is `<32 hex>.ext` | MAN‑10 |
| `test_team_page_requires_membership` | non-member `/team/1` → 403, member → 200, admin → 200 | MAN‑08 |
| `test_manage_routes_require_author_or_admin` | player → 403 on `/manage`, `/manage/new`, `/manage/announcement` | AUTHZ‑2 |
| `test_manage_and_profile_do_not_evaluate_templates` | `{{7*7}}` in challenge title / email renders literally on `/manage`, `/profile` | MAN‑19/20 |
| `test_concurrent_submit_awards_once` | N threads submit the same correct flag → 1 `solves` row | MAN‑11 |
| `test_page_helper_only_called_with_literals` | AST check: first arg of every `page()` call is a string constant | MAN‑20 |
| `test_search_wildcards_are_literal` | `q=%` and `q=_` return no rows; 101 chars → 400 | MAN‑02 |

## 4. Tests that would **fail today** if the open threats were asserted

`default SECRET_KEY must not be accepted` (MAN‑07), `app.run debug must be False` (MAN‑09), `POST without CSRF token is rejected` (MAN‑06), `session cookie has SameSite/Secure` (MAN‑17), `logout invalidates the cookie` (MAN‑17), `security headers present` (MAN‑26), `request bodies > limit → 413` (MAN‑21), `blank flag / negative points rejected` (MAN‑25). These are intentionally not in the suite; they document what remains.

## 5. Suite hygiene (non-security)
Duplicate imports (`import app as app_module` ×2, `pytest` ×3), unused imports (`os`, `tempfile`, `io`, `re`), and a function-local `import re` in `_find_challenge_id`; `test_security.py` also hard-codes the demo passwords (MAN‑24).
