# CyberRange — Level 1 Data Flow Diagram (DFD) — Revision 2.0

> Deliverable 4. Member 1. Diagram sources: [`diagrams/CyberRange_Level1_DFD.svg`](diagrams/CyberRange_Level1_DFD.svg) (rendered) and [`diagrams/CyberRange_Level1_DFD.mmd`](diagrams/CyberRange_Level1_DFD.mmd) (Mermaid). Native TMT model: [`tmt/CyberRange.tm7`](tmt/CyberRange.tm7) (baseline, see §5).
> **Revision 2.0 (2026-12-13):** the DFD **structure is unchanged** (the remediation did not add or remove processes, stores, boundaries or flows). What changed is the *security annotation* of each flow, and five edge labels in the diagram (response encoding, profile update, file save/serve, API reads). `L<n>` = line in the remediated `app.py` (582 lines).

## 1. Scope and method
Built from source: every component, store and flow is traced to a route, SQL statement or file-system call in `app.py`. Re-verified on 2026-12-13 by reading the code, running `test_security.py` (33 passed) and a set of dynamic probes (see `06_…`).

## 2. Context (Level 0)
```
[ Human users (player / author / admin) ] ⇄ ( CyberRange CTF Platform ) ⇄ [ local disk: SQLite + uploads ]
```

## 3. Level 1 DFD
![CyberRange Level 1 DFD](diagrams/CyberRange_Level1_DFD.svg)

### External entities
| ID | Entity | Notes |
|----|--------|-------|
| EE1 | **Participant Browser** (`player`) | Registers, joins teams, submits flags, reads published content. |
| EE2 | **Staff Browser** (`author` / `admin`) | Player capabilities + `/manage*`; admin also reads any team. |

### Processes (handler groups in one Flask OS process)
| ID | Process | Routes (lines) |
|----|---------|----------------|
| P1 | Auth & Session | `/register` L160, `/login` L185, `/logout` L208, `/profile` L413 |
| P2 | Challenges & Scoring | `/dashboard` L213, `/competition/<id>` L239, `/challenge/<id>` L264, `/submit/<id>` L293, `/leaderboard/<id>` L340, `/team/<id>` L355, `/team/join` L389, `/challenge-file/<path>` L444, `/search` L455 |
| P3 | Content Management | `/manage` L478, `/manage/new` L493, `/manage/announcement` L539 |
| P4 | JSON API | `/api/me` L546, `/api/challenge/<id>` L553, `/api/team/<id>/activity` L564 |

### Data stores
| ID | Store | Backing | Evidence |
|----|-------|---------|----------|
| DS1 | SQLite Database | `instance/cyberrange.sqlite` (8 tables) | L12, schema L47‑63, `db()` L65‑69 |
| DS2 | Uploads Folder | `instance/uploads` | L13‑14; write L511‑514; read L444‑453 |
| DS3 | Session Cookie | Flask signed cookie (client-side) | set L175/L199, key L11 |

### Trust boundaries
| ID | Boundary | Separates | Why it matters (v2.0) |
|----|----------|-----------|-----------------------|
| TB1 | Client / Browser | Browsers + cookie ↔ Flask | All input (form, query, path segments, cookie) is attacker-controlled; **plain HTTP** (L582). Validation and output encoding now exist; CSRF, throttling, TLS, headers, size limit, strong key do not. |
| TB2 | Server data-store | Flask ↔ SQLite + uploads | Queries are parameterised; upload names are server-generated; reads are containment-checked. |

## 4. Key data flows — security annotation (v2.0)
| # | Flow | Crosses | v1.x risk → **current state** |
|---|------|---------|-------------------------------|
| F1 | Browser → P1 login (`identity`,`password`) | TB1 | SQLi bypass → ✅ **parameterised** (L193‑196, TS‑01); residual: timing oracle, no throttle, published creds (MAN‑22/16/24) |
| F2 | Browser → P2 search (`q`) | TB1 | SQLi + XSS + SSTI → ✅ **`LIKE ?` + escaped wildcards, autoescaped echo, literal template** (L458‑476, TS‑05/06/07) |
| F3 | Browser → P1 profile | TB1 | role write → 🟢 **email only** (L417‑423); CSRF still open (MAN‑06) |
| F4 | P1/P2/P3/P4 → DS1 (SQL) | TB2 | mixed SQL → ✅ **all statements parameterised** (static check); `setup()` on every request (MAN‑28) |
| F5 | P3 → DS2 (save upload) | TB2 | raw filename → 🟢 **`secure_filename` + allow-list + 10 MiB + `uuid4` name** (L499‑514); size checked after buffering (MAN‑21) |
| F6 | DS2 → browser (serve file) | TB2/TB1 | `<path:filename>` traversal → 🟢 **`realpath`+`commonpath`, attachment** (L447‑453) |
| F7 | P4 → Browser (JSON) | TB1 | IDOR / hash leak → ✅ **membership/admin check, published-only, explicit columns** (L556‑573, TS‑14…18); 404/403 oracle (MAN‑23) |
| F8 | App ⇄ DS3 session cookie | TB1 | weak key → 🔴 **unchanged** (L11, MAN‑07); no `Secure`/`SameSite`, stateless after logout (MAN‑17) |
| F9 | App → Browser (HTML) | TB1 | unescaped HTML/SSTI → ✅ **Jinja-autoescaped literal templates** (all 11 `page()` calls; TS‑06…13); `page()` remains a template-source sink by design (MAN‑20); no CSP/headers (MAN‑26) |

## 5. Consistency with the Microsoft Threat Modeling Tool model
The `.tm7` consolidates P1–P4 into one process; entities, stores, boundaries and boundary-crossing flows are identical to this DFD, so the model **structure remains valid**. Its **element properties** (e.g. *Sanitizes Input/Output = No*) describe the vulnerable baseline and were **not regenerated** — see [`05_…` §6](05_TMT_Model_and_Generated_Threats.md) for the property changes to apply.
