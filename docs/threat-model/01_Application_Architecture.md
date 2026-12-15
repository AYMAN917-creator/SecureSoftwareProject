# CyberRange — Application Architecture — Revision 2.0

> Deliverable 1. Member 1 — Threat Modeling & Security Architecture.
> **Revision 2.0 (2026-12-13):** re-derived from the **remediated `app.py` (582 lines)**, cross-checked against `test_security.py` (23 test functions / 33 cases, all passing). `L<n>` = line in `app.py`.
> The v1.x text described the vulnerable 321-line starter; it is superseded here.

## 1. What the application is
CyberRange is a **Capture-the-Flag (CTF) competition platform**: players register, join teams, open competitions and challenges, submit flags for points and view leaderboards; authors/admins publish challenges, upload challenge files and post announcements. It remains a teaching target — run on loopback only (`127.0.0.1:5000`, L582).

## 2. Technology stack
| Layer | Technology | Evidence |
|-------|-----------|----------|
| Web framework | Flask 3.1.x / Werkzeug 3.1.x (project pins 3.1.0 / 3.1.3; behaviour re-verified on 3.1.3 / 3.1.9) | L1‑8 |
| Rendering | Server-side HTML via `render_template_string` (Jinja2, autoescape on); `page(body, **kwargs)` renders `body` as a template **then** wraps it in `LAYOUT` | L32‑45 |
| Persistence | SQLite (`sqlite3`, `Row` factory, 10 s timeout), per-request connection on `g` | L65‑74 |
| AuthN | Signed session cookie (`session["user_id"]`), Werkzeug password hashing; `session.clear()` on login | L197‑200 |
| AuthZ | `login_required` (L124‑130), `role_required(*roles)` re-reading the role from the DB (L132‑141), `can_access_team` (L143‑151) | |
| Input validation | Regex/length validation on register/login/profile/search; upload allow-list + size | L166‑168, L190, L417‑419, L459, L499‑510 |
| File storage | `instance/uploads`, files named `uuid4().hex.<ext>`, served as attachments | L13, L511‑514, L444‑453 |
| Runtime | `app.run(host="127.0.0.1", port=5000, debug=True)` under `__main__` | L580‑582 |
| Tests | `pytest test_security.py` — regression suite for the SQLi/XSS/SSTI/IDOR/double-solve fixes | [`09_…`](09_Test_Traceability.md) |

## 3. Component structure
A **monolith**: one process, one module, one SQLite file, one upload directory, no separate frontend. HTML is produced by an inline `LAYOUT` (L16‑30) plus per-route **literal** body templates passed through `page()`; data is supplied only as keyword arguments (static audit: all 11 `page()` calls — L181, 202, 218, 250, 273, 345, 378, 432, 468, 482, 529 — pass a string literal).

Handler groups (Level 1 DFD): **P1 Auth & Session** (`/register`, `/login`, `/logout`, `/profile`) · **P2 Challenges & Scoring** (`/dashboard`, `/competition/<id>`, `/challenge/<id>`, `/submit/<id>`, `/leaderboard/<id>`, `/team/<id>`, `/team/join`, `/search`, `/challenge-file/<path>`) · **P3 Content Management** (`/manage`, `/manage/new`, `/manage/announcement`) · **P4 JSON API** (`/api/me`, `/api/challenge/<id>`, `/api/team/<id>/activity`).
Cross-cutting: `setup()` (schema, unique index, seed) runs on **every** request via `@app.before_request` (L153‑155).

## 4. Data model (SQLite schema, L47‑63)
| Table | Key columns | Purpose |
|-------|-------------|---------|
| `users` | id, username, email, **password_hash**, **role** (`player` default / `author` / `admin`) | Accounts & privilege |
| `teams` | id, name, captain_id, **invite_code** | Teams; seeded codes `NULL-2026`, `PACKET-2026` (L107‑108) |
| `members` | PK(team_id, user_id), member_role | Membership (`captain` not enforced anywhere) |
| `competitions` | id, name, description, status | Competitions |
| `challenges` | …, **flag_hash**, hint, file_name, **is_published** | Content + answer hash |
| `submissions` | user_id, team_id, challenge_id, **submitted_flag** (≤250 chars, L324), is_correct, submitted_at | Append-only attempt log |
| `solves` | team_id, challenge_id, points_awarded, **UNIQUE(team_id, challenge_id)** via `idx_solves_team_challenge` (L92‑94) | Scored solves |
| `announcements` | author_id, title, body | Dashboard messages |

## 5. Request lifecycle
1. Browser → route over **plain HTTP** (crosses TB1). 2. `before_request` → `setup()`. 3. `login_required` / `role_required` (role read from DB each time). 4. Handler reads/writes DS1 (**parameterised SQL only**) and/or DS2 (containment-checked paths) across TB2. 5. Handler returns `page(<literal>, **data)` (autoescaped) or `jsonify` of an explicit column list. 6. Login issues the DS3 session cookie signed with `SECRET_KEY`.

## 6. Security-relevant architectural facts (v2.0 status)
| # | Fact (current code) | Location | Status | Threat |
|---|---------------------|----------|--------|--------|
| A1 | `SECRET_KEY` still defaults to `"cyberrange-dev-secret-change-me"` | L11 | 🔴 unchanged | MAN‑07 |
| A2 | Login SQL is parameterised (`WHERE username = ? OR email = ?`), inputs length-capped | L190‑196 | ✅ fixed (was string-formatted) | MAN‑01 |
| A3 | Search is parameterised with `LIKE ? ESCAPE '\'`, wildcards escaped, ≤100 chars, published-only; query reflected via `{{ q }}` | L458‑476 | ✅ fixed | MAN‑02/03 |
| A4 | `/profile` updates **email only**; role field is `disabled` display | L416‑430, L438 | 🟢 fixed (no test) | MAN‑14 |
| A5 | Dashboard/challenge/competition/manage render DB text with `{{ }}`; no `|safe` on data | L218‑236, L250‑261, L273‑290, L482‑490 | ✅ fixed | MAN‑04/19 |
| A6 | Upload: `secure_filename`, extension allow-list, 10 MiB cap, `uuid4` name; download: `realpath` + `commonpath` containment, `as_attachment` | L499‑514, L447‑453 | 🟢 fixed (no test) | MAN‑05/10 |
| A7 | API/team routes enforce membership/admin (`can_access_team`), publish state, and return explicit columns only (no `flag_hash`, `hint`, `file_name`, `submitted_flag`) | L555‑578, L364‑369 | ✅ fixed | MAN‑08/15 |
| A8 | Scoring is idempotent: unique index + `INSERT OR IGNORE` + `changes()` | L92‑94, L329‑334 | ✅ fixed | MAN‑11 |
| A9 | `debug=True` still in the entry point | L582 | 🔴 unchanged | MAN‑09 |
| A10 | No CSRF protection; no `SameSite`/`Secure` on the session cookie | all POST routes | 🔴 unchanged | MAN‑06/17 |
| A11 | `page()` still renders `body` as template **source**; safe only because every caller passes a literal | L44 | 🆕 latent hazard | MAN‑20 |
| A12 | No request-size limit (`MAX_CONTENT_LENGTH` unset) | config | 🆕 | MAN‑21 |
| A13 | Demo credentials (incl. admin) printed on the login page and seeded | L205, L99‑102 | 🆕 | MAN‑24 |
| A14 | No security response headers; no audit logging; no rate limiting | — | 🔴 | MAN‑26/12/16 |

Non-security observation: the registration form markup contains a stray `<Email>` tag (L182) in place of a label — cosmetic only.
