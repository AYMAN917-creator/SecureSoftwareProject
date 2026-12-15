# CyberRange — Users, Roles & Permissions — Revision 2.0

> Deliverable 2. Member 1. Derived from the authorization code in the **remediated `app.py` (582 lines)**, not from the UI; behaviour re-verified with the Flask test client and with `test_security.py`. `L<n>` = line in `app.py`.

## 1. Roles
Three application roles in `users.role` and two team roles in `members.member_role`.

| Role | Source | Capability (as enforced now) |
|------|--------|------------------------------|
| `player` | default on registration (schema default; `register()` L172‑173 inserts no role) | Browse **published** content, submit flags (needs a team), join a team with its invite code, edit **own email**. |
| `author` | assigned (seed: `sara`, L102) | Player capabilities + `/manage*` (challenge creation, upload, announcements). |
| `admin` | assigned (seed: `admin`, L99) | Same as author **plus** access to every team via `can_access_team` (L148‑149). |
| team `captain` | seed only (L109‑110) | **Not enforced** by any route. |
| team `member` | default on join (L408) | Team participation; grants read access to the team page/activity API. |
| *anonymous* | no session | `/`, `/register`, `/login`, `/logout` only; every other route redirects to `/login` (probe 18). |

Seed accounts (L99‑102, **printed on the login page**, L205): `admin` (admin), `maya` (player, team 1 captain), `omar` (player, team 2 captain), `sara` (author). Passwords are the demo values used by `test_security.py` (MAN‑24).

## 2. Authorization mechanisms (actual code)
- **`login_required`** (L124‑130) — redirect to `/login` unless `session["user_id"]`.
- **`role_required(*roles)`** (L132‑141) — reads `users.role` **from the DB on every call** and returns 403 if not allowed. Cannot be bypassed through the cookie's `role` entry, which is written at login (L199) but never read for enforcement.
- **`can_access_team(team_id)`** (L143‑151) — `True` for `admin`, otherwise requires a row in `members`. Used by `/team/<id>` (L368) and `/api/team/<id>/activity` (L570).
- **Publish checks** — `is_published=1` in `/challenge/<id>` (L270), `/api/challenge/<id>` (L559), `/competition/<id>` (L248), `/search` (L465); `/submit/<id>` returns 404 if unpublished (L302‑303).
- No ownership checks are needed or present elsewhere; `/api/me` returns only the caller's own row (L549).

## 3. Permission matrix (route → required role)
✅ allowed · ❌ denied · 🔒 allowed only with membership (admin always) · ↪ redirect to `/login`

| Route | Method | Check (line) | anon | player | author | admin |
|-------|--------|--------------|:---:|:---:|:---:|:---:|
| `/`, `/register`, `/login`, `/logout` | GET/POST | none | ✅ | ✅ | ✅ | ✅ |
| `/dashboard` | GET | login (L214) | ↪ | ✅ | ✅ | ✅ |
| `/competition/<id>` | GET | login; published list (L248) | ↪ | ✅ | ✅ | ✅ |
| `/challenge/<id>` | GET | login; **published only** → else 404 for every role (L270) | ↪ | ✅ | ✅ | ✅ |
| `/submit/<id>` | POST | login; published; team membership (L302‑313) | ↪ | ✅ | ✅ | ✅ |
| `/leaderboard/<id>` | GET | login (L341) | ↪ | ✅ | ✅ | ✅ |
| `/team/<id>` | GET | login + `can_access_team` (404 unknown, 403 otherwise) | ↪ | 🔒 | 🔒 | ✅ |
| `/team/join` | POST | login + invite code (L398); one team per user (L401‑407) | ↪ | ✅ | ✅ | ✅ |
| `/profile` | GET/POST | login; **email only** (L417‑423) | ↪ | ✅ | ✅ | ✅ |
| `/challenge-file/<path>` | GET | login + containment (L447‑450) | ↪ | ✅ | ✅ | ✅ |
| `/search` | GET | login; published only | ↪ | ✅ | ✅ | ✅ |
| `/manage`, `/manage/new`, `/manage/announcement` | GET/POST | `role_required("admin","author")` (L479, L494, L540) | ↪ | ❌ 403 | ✅ | ✅ |
| `/api/me` | GET | login | ↪ | ✅ | ✅ | ✅ |
| `/api/challenge/<id>` | GET | login; published; explicit columns (L556‑559) | ↪ | ✅ | ✅ | ✅ |
| `/api/team/<id>/activity` | GET | login + `can_access_team` (L567‑571) | ↪ | 🔒 | 🔒 | ✅ |

Verified: `maya` → `/manage` 403; `omar` → `POST /manage/announcement` 403 (probe 17). **Not covered by `test_security.py`:** the `/manage*` role checks, `/team/<id>`, `/team/join`, `/profile`, `/challenge-file`.

## 4. Authorization findings — status
| ID | Finding | v2.0 status | Evidence | Threat |
|----|---------|-------------|----------|--------|
| AUTHZ‑1 | Self privilege escalation via `/profile` | 🟢 **Fixed** (no test) | only `email` read and written (L417‑423); probe 1 | MAN‑14 |
| AUTHZ‑2 | `admin ≡ author` for all management routes | 🔴 **Open (design gap)** | `role_required("admin","author")` L479/L494/L540; admin's only extra power is the team bypass (L148) | E‑i |
| AUTHZ‑3 | No object-level authorization (any team's activity, any challenge incl. `flag_hash`/`submitted_flag`) | ✅ **Fixed** | L556‑559, L567‑573; TS‑14…TS‑18 | MAN‑08 |
| AUTHZ‑4 | Unpublished challenges reachable by id | ✅ **Fixed** | L270, L302, L559; TS‑15, TS‑21, TS‑23 | MAN‑15 |
| AUTHZ‑5 | Weak/guessable invite codes | 🔴 **Open** → tracked as MAN‑27 | L107‑108, L398; probe 7 (joiner then reads team activity) | MAN‑27 |
| AUTHZ‑6 | Captain role unenforced | 🔴 **Open (design gap)** | no route checks `member_role` | — |
| AUTHZ‑7 🆕 | Authz responses distinguish "does not exist" (404) from "not allowed" (403) | 🔴 Open, Low | L364‑369, L567‑571; TS‑17/18 | MAN‑23 |
| AUTHZ‑8 🆕 | Unpublished challenges are invisible even to their authors on `/challenge/<id>`; only `/manage` lists them | Info (behaviour change) | L270 | — |

These are the authoritative role/permission facts for Member 5's agent ([`08_…`](08_Member5_Agent_Support.md)).
