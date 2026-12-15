# CyberRange — STRIDE Mapping (complete) — Revision 2.0

> Deliverable 9. Member 1. Consolidates the TMT-generated threats ([`05_…`](05_TMT_Model_and_Generated_Threats.md)) and the manual threats ([`06_…`](06_Manual_Threats.md)).
> **v2.0:** every row now has a **status against the remediated `app.py` (582 lines) and `test_security.py`** (✅ mitigated+test · 🟢 mitigated, no test · 🟡 partial · 🔴 open · 🆕 new). `L<n>` = line in `app.py`. Machine-readable twin: [`context_for_agent.json`](context_for_agent.json).
> Fixes vs v1.1: the duplicated id `E‑g` is split (SSTI = E‑g, IDOR = E‑h); stale line numbers replaced.

STRIDE ↔ property: **S**poofing↔Authentication · **T**ampering↔Integrity · **R**epudiation↔Non-repudiation · **I**nformation disclosure↔Confidentiality · **D**enial of service↔Availability · **E**levation of privilege↔Authorization.

## S — Spoofing
| # | Threat | Element | Evidence | Status |
|---|--------|---------|----------|--------|
| S‑a | Forge a session for any user (hard-coded default `SECRET_KEY`) | DS3 / TB1 | MAN‑07, L11; probe 12 forged admin cookie → `/manage` 200 | 🔴 |
| S‑b | Auth bypass via SQLi login | P1 / EP2 | MAN‑01, L193‑196 parameterised; TS‑01/02 | ✅ |
| S‑c | Guessable team invite codes → join as member | P2 / EP10 | MAN‑27, L107‑108, L398; probe 7 | 🆕🔴 |
| S‑d | No server authentication (plain HTTP) | TB1 | MAN‑13, L582 | 🔴 |
| S‑e | Credential / flag brute force (no lockout, no throttle) | P1/P2 | MAN‑16/18 | 🔴 |
| S‑f | Cookie hardening gaps: no `Secure`/`SameSite`, stateless cookie valid after logout | DS3 | MAN‑17; probes 5, 11 (`session.clear()` on login L198 ✅) | 🟡 |
| S‑g | Published demo credentials incl. admin | P1 / EP2 | MAN‑24, L205, L99‑102 | 🆕🔴 |
| S‑h | Account enumeration (message L179; login timing L190‑197) | P1 | MAN‑22; probe 8 | 🆕🔴 |

## T — Tampering
| # | Threat | Element | Evidence | Status |
|---|--------|---------|----------|--------|
| T‑a | SQL injection (login, search) | P1/P2 ⇄ DS1 | MAN‑01/02; all SQL uses `?` (static check: no f-string/`%` SQL); TS‑01, TS‑05 | ✅ |
| T‑b | Reflected XSS (`/search`) | P2 / EP13 | MAN‑03, L470; TS‑07 | ✅ |
| T‑c | Stored XSS (announcements, challenge fields) | DS1 → P2 | MAN‑04, L231‑233, L274‑279; TS‑09/11 | ✅ |
| T‑d | Upload / filename traversal / overwrite | P3 → DS2 | MAN‑10, L499‑514; probe 3 | 🟢 |
| T‑e | Double-solve / score inflation | P2 → DS1 | MAN‑11, L92‑94 + L329‑331; TS‑19; probe 9 | ✅ |
| T‑f | Role tampering via `/profile` | P1 → DS1 | MAN‑14, L417‑423; probe 1 | 🟢 |
| T‑g | Raw attacker input persisted in `submissions` | P2 → DS1 | T5; `flag[:250]` L324; stored as data, rendered nowhere | 🟡 (bounded) |
| T‑h | Template injection: data becomes Jinja source | P1/P2/P3 | MAN‑19, all 11 `page()` calls literal; TS‑06/08/10/12/13 | ✅ |
| T‑i | `page()` can reintroduce T‑h | helper L32‑45 | MAN‑20 | 🆕🔴 (latent) |
| T‑j | Unvalidated author fields (negative points, blank flag) | P3 → DS1 | MAN‑25; probe 10 | 🆕🔴 |
| T‑k | CSRF-driven state change | TB1 | MAN‑06 (see E‑e) | 🔴 |
| T‑l | Destructive legacy migration (dedups `solves`) | `setup()` | MAN‑28, L86‑91 | 🆕🔴 |
| T‑m | Missing `nosniff`/CSP/frame protections | responses | MAN‑26 | 🆕🔴 |

## R — Repudiation
| # | Threat | Element | Evidence | Status |
|---|--------|---------|----------|--------|
| R‑a | No audit log of uploads / challenge & announcement creation / team joins | P1/P3 | MAN‑12 (no `logging` import) | 🔴 |
| R‑b | No login/authn event logging | P1 | MAN‑12 | 🔴 |
| R‑c | `submissions` is the only record; no longer forgeable via SQLi but not tamper-evident | DS1 | T‑a ✅ + R8 | 🟡 |
| R‑d | No structured server-side security log (debug traces only) | process | MAN‑09/12 | 🔴 |

## I — Information Disclosure
| # | Threat | Element | Evidence | Status |
|---|--------|---------|----------|--------|
| I‑a | Other teams' submissions / `submitted_flag` | P4 / EP19 | MAN‑08: member/admin only, flag not returned (L567‑573); TS‑16/17 | ✅ |
| I‑b | `flag_hash` & unpublished challenges via API | P4 / EP18 | MAN‑15: column allow-list + published-only (L556‑559); TS‑14/15 | ✅ |
| I‑c | Path traversal arbitrary file read | EP12 | MAN‑05, L447‑453; probe 2 | 🟢 |
| I‑d | SQLi exfiltration | P1/P2 ⇄ DS1 | closed with T‑a | ✅ |
| I‑e | Plaintext HTTP sniffing | TB1 | MAN‑13 | 🔴 |
| I‑f | Stack-trace / debug disclosure | process | MAN‑09, L582 | 🔴 |
| I‑g | PII via `/api/me` | P4 | self-only (L549‑550) | ✅ (by design) |
| I‑h | Config/secret disclosure via template injection | process | MAN‑19; TS‑08 | ✅ (latent: MAN‑20) |
| I‑i | Object-existence oracle (404 vs 403) | P2/P4 | MAN‑23; TS‑17/18 | 🆕🔴 |
| I‑j | Any logged-in user can fetch any existing upload by (random) name | EP12 | MAN‑05 residual | 🆕🟡 |

## D — Denial of Service
| # | Threat | Element | Evidence | Status |
|---|--------|---------|----------|--------|
| D‑a | No rate limiting; each login/flag check runs a password-hash verification (~75 ms) | P1/P2 | MAN‑16; probe 8 | 🔴 |
| D‑b | Upload size: 10 MiB cap exists but runs after buffering; no `MAX_CONTENT_LENGTH` | P3 → DS2 | MAN‑10/21; L509‑510 | 🟡 |
| D‑c | SQLite single-writer contention; `setup()` on every request | ⇄ DS1 | generated D5; MAN‑28, L153‑155, L67 (timeout 10 s) | 🔴 |
| D‑d | Crash via unhandled input / debug | process | generated D3; MAN‑09 | 🔴 |
| D‑e | Unbounded urlencoded request bodies (anonymous too) | TB1 | MAN‑21; probe 16 | 🆕🔴 |

## E — Elevation of Privilege
| # | Threat | Element | Evidence | Status |
|---|--------|---------|----------|--------|
| E‑a | Self role change to admin | P1 → DS1 | MAN‑14; probe 1 | 🟢 |
| E‑b | Session forgery → admin impersonation | DS3 | MAN‑07 | 🔴 |
| E‑c | Debug console RCE | process | MAN‑09 | 🔴 |
| E‑d | Upload → execution path | P3 → DS2 | MAN‑10: allow-list, uuid name, attachment download | 🟢 |
| E‑e | CSRF-driven privileged actions | TB1 | MAN‑06; role-escalation chain closed, author/admin-victim actions remain | 🔴 (Medium) |
| E‑f | SQLi/XSS changing execution flow | P1/P2 | closed with T‑a/T‑b/T‑c | ✅ |
| E‑g | Server-side template injection (any registered player) | process | MAN‑19 sinks closed; helper still hazardous (MAN‑20) | ✅ / 🆕 latent |
| E‑h | IDOR as horizontal privilege abuse | P4 | MAN‑08; TS‑14…18 | ✅ |
| E‑i | admin ≡ author (no admin-only capability); captain role unenforced | authz | AUTHZ‑2/6, L479/L494/L540 `role_required("admin","author")` | 🔴 (design gap) |
| E‑j | Join any team with a guessable code → team-scoped data access | P2 | MAN‑27; probe 7 | 🆕🔴 |

## Coverage check (every DFD flow has STRIDE coverage)
| Flow | S | T | R | I | D | E |
|------|:-:|:-:|:-:|:-:|:-:|:-:|
| Browser ⇄ P1/P2 (HTTP) | S‑a/d/e/g/h | T‑a/b/k | R‑b | I‑e/i | D‑a/e | E‑e/j |
| App → Browser (HTML/JSON) | S‑d | T‑b/c/h/i/m | — | I‑a/b/g/h | D‑d | — |
| App ⇄ DS1 (SQL) | — | T‑a/e/f/g/j/l | R‑a/c | I‑d | D‑c | E‑f/h |
| P3 ⇄ DS2 (files) | S‑? (planted file: low, random names) | T‑d | R‑a | I‑c/j | D‑b | E‑d |
| App ⇄ DS3 (cookie) | S‑a/f | T‑f | — | I‑e | — | E‑b |

All six categories remain represented; **open** items concentrate in S (keys/credentials/throttling), R (auditing), D (limits) and the transport/hardening layer, while the T and I injection/authorization classes are now mitigated.
