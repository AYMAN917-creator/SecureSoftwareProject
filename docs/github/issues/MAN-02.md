# MAN-02: SQL Injection in challenge search can alter result query

**Finding ID:** MAN-02  
**Affected route/function:** GET /search — search()  
**STRIDE:** Tampering, Information Disclosure  
**Severity:** High in the vulnerable baseline: authenticated users could manipulate a dynamically constructed search SQL statement and potentially read challenge records outside the intended query.

## Attacker role, preconditions and affected assets
Authenticated player; attacker controls the `q` query parameter. Affected assets: challenge metadata and database integrity/confidentiality.

## Reproduction steps
1. Sign in as a player.
2. Request `/search?q=%27%20OR%20%271%27%3D%271`.
3. Compare results with a literal search for the same text and inspect whether unrelated challenge rows are returned.

## Expected behavior
Search input is treated only as a literal search term; it must not alter SQL syntax or expose unrelated rows.

## Actual behavior in `old_app.py`
The vulnerable implementation interpolated `q` into a `LIKE` statement using an f-string.

## Impact and severity rationale
High in the vulnerable baseline: authenticated users could manipulate a dynamically constructed search SQL statement and potentially read challenge records outside the intended query.

## Remediation in `app.py`
Use bound SQL parameters, escape SQL LIKE metacharacters (`\`, `%`, `_`) so they are literal, and cap the query length.

## Before-and-after evidence
Before: `old_app.py` constructs `sql=f"... LIKE '%{q}%' ..."`. After: `app.py` uses two placeholders and a parameter tuple. The supplied trace notes TS-05 originally asserted only HTTP 200; added wildcard and length assertions strengthen coverage.

## Regression test
`test_search_sql_injection_does_not_error_or_leak` in `test_security.py`; `test_man02_search_wildcards_are_literal_and_query_length_is_bounded` in `tests/test_additional_regressions.py`.

## Delivery checklist
- [ ] Dedicated branch: `fix/MAN-02-search-sql-injection`
- [ ] Meaningful commit message includes `MAN-02`
- [ ] Pull Request links this Issue with `Closes #<issue-number>`
- [ ] GitHub Actions passes on push and pull request
- [ ] Teammate review comments are resolved before merge
