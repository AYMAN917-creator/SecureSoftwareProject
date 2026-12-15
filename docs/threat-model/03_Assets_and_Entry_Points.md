# CyberRange — Assets & Entry Points Inventory — Revision 2.0

> Deliverable 3. Member 1. Re-derived from the remediated `app.py` (582 lines). `L<n>` = line in `app.py`.

## 1. Assets and their current exposure
| ID | Asset | Where | Sensitivity | v2.0 protection state |
|----|-------|-------|-------------|-----------------------|
| AS1 | User password hashes | `users.password_hash` (DS1) | High | Not reachable by SQLi (parameterised), traversal (containment) or API (column allow-list). Hash method: Werkzeug default (adequate). |
| AS2 | **`SECRET_KEY`** | L11 | Critical | 🔴 Still defaults to a public string; forged admin cookie accepted (probe 12). No longer leakable via SSTI (TS‑08). |
| AS3 | Session cookies | DS3 (client) | High | HttpOnly ✅; no `Secure`/`SameSite`; stateless — valid after logout (MAN‑17). |
| AS4 | Flag hashes | `challenges.flag_hash` | High | ✅ Not returned by any route (L556‑557, L268). |
| AS5 | Submitted flags | `submissions.submitted_flag` (≤250 chars) | Medium‑High | ✅ Not returned by `/api/team/<id>/activity` (L573). Stored raw in DS1. |
| AS6 | Scores / solves | `solves`, leaderboard | Medium | ✅ Unique index + `INSERT OR IGNORE`; author-set `points` unvalidated (MAN‑25). |
| AS7 | Team invite codes | `teams.invite_code` | Medium | Not rendered anywhere; but seeded values are guessable and unthrottled (MAN‑27). |
| AS8 | User PII (username, email) | `users`, `/api/me` | Medium | `/api/me` is self-only; enumeration via message/timing (MAN‑22). |
| AS9 | Role / privilege data | `users.role` | High | ✅ Not client-writable; re-read from DB on every authorization (L137). |
| AS10 | Uploaded challenge files | DS2 `instance/uploads` | Medium | 🟢 Random names, allow-listed types, 10 MiB cap, attachment download. Readable by any logged-in user who knows the name. |
| AS11 | Announcements / challenge content | DS1 | Medium (integrity) | ✅ Always autoescaped; author fields unvalidated (MAN‑25). |
| AS12 | Host filesystem | server host | High | 🟢 Traversal blocked (L447‑450); RCE paths: debug console (MAN‑09) only. |
| AS13 | Flask process / availability | runtime | Medium | 🔴 No throttling, no body-size cap, per-request `setup()` (MAN‑16/21/28). |
| AS14 | Audit / attribution trail | `submissions` only | Medium | 🔴 No security logging (MAN‑12). |
| AS15 🆕 | Seeded demo accounts & displayed credentials | L99‑102, L205 | High (if exposed) | 🔴 Published on the login page (MAN‑24). |

## 2. Entry points (attack surface) — current state
All browser routes cross **TB1** over plain HTTP. "Input" = attacker-controlled parameter.

| EP | Route | Method | Auth | Attacker-controlled input | Current control (line) | Residual |
|----|-------|--------|------|---------------------------|------------------------|----------|
| EP1 | `/register` | GET/POST | anon | `username`, `email`, `password` | regex `[A-Za-z0-9_.-]{3,30}`, email regex ≤254, password 8‑128 (L166‑168); parameterised insert (L172) | enumeration message (MAN‑22); large body (MAN‑21); no throttle |
| EP2 | `/login` | GET/POST | anon | `identity`, `password` | parameterised lookup (L193‑196), length caps (L190), `session.clear()` (L198) | timing oracle (MAN‑22); brute force (MAN‑16); published creds (MAN‑24) |
| EP3 | `/logout` | GET | any | — | `session.pop("user_id")` (L210) | GET logout-CSRF; cookie replay (MAN‑17) |
| EP4 | `/dashboard` | GET | login | — | autoescaped announcements (L231‑233) | — |
| EP5 | `/competition/<cid>` | GET | login | `cid` (int) | published-only (L248), autoescape | — |
| EP6 | `/challenge/<id>` | GET | login | `id` (int) | published-only (L270), autoescape, no `|safe` | — |
| EP7 | `/submit/<id>` | POST | login | `flag`, `id` | published check, idempotent scoring (L329‑334), `flag[:250]` | brute force (MAN‑16); CSRF (MAN‑06); large body (MAN‑21) |
| EP8 | `/leaderboard/<cid>` | GET | login | `cid` | read-only (query does not filter by `cid`) | — |
| EP9 | `/team/<id>` | GET | login | `id` | `can_access_team` (L368) | 404/403 oracle (MAN‑23) |
| EP10 | `/team/join` | POST | login | `team_id`, `invite_code` | exact code match (L398), one team per user | guessable codes, no throttle (MAN‑27); CSRF |
| EP11 | `/profile` | GET/POST | login | `email` (only) | email regex + length, parameterised update, unique constraint handled (L417‑428) | CSRF (MAN‑06) |
| EP12 | `/challenge-file/<path:filename>` | GET | login | `filename` | `realpath` + `commonpath` (L447‑450), `as_attachment` | readable by name for any user; Windows drive edge (MAN‑05) |
| EP13 | `/search` | GET | login | `q` | ≤100 chars, escaped wildcards, `LIKE ?`, autoescaped echo | — |
| EP14 | `/manage` | GET | author/admin | — | `role_required` (L479) | — |
| EP15 | `/manage/new` | GET/POST | author/admin | `title`,`category`,`description`,`points`,`flag`,`hint`,**file** | file controls (L499‑514) | unvalidated text/points/flag (MAN‑25); size after buffering (MAN‑21) |
| EP16 | `/manage/announcement` | POST | author/admin | `title`, `body` | parameterised insert, escaped on output | no length limits (MAN‑25); CSRF |
| EP17 | `/api/me` | GET | login | — | self-only columns (L549) | — |
| EP18 | `/api/challenge/<cid>` | GET | login | `cid` | published + column allow-list | — |
| EP19 | `/api/team/<tid>/activity` | GET | login | `tid` | `can_access_team` (L570), no `submitted_flag` | existence oracle (MAN‑23) |

### Non-HTTP / infrastructure entry points
- **Werkzeug debug console** — `debug=True` at L582 (MAN‑09), only under `python app.py`.
- **SQLite file & uploads directory** — direct host access (DS1/DS2).
- **Environment** — `SECRET_KEY` read from env with a public fallback (L11).
- **Schema bootstrap** — `setup()` on every request, including a one-time destructive dedup of `solves` (L76‑95, MAN‑28).

## 3. What each trust boundary protects (v2.0)
- **TB1** should enforce validation, output encoding, authN/authZ, CSRF, throttling, TLS, headers. **Now present:** validation, encoding, authN/authZ. **Still absent:** CSRF, throttling, TLS, security headers, request-size limit, strong key.
- **TB2** should enforce parameterised queries and least-privilege file access. **Now present:** parameterised queries everywhere; path containment and random upload names.
