# MAN-01: SQL Injection in login allows authentication bypass

**Finding ID:** MAN-01  
**Affected route/function:** POST /login — login()  
**STRIDE:** Tampering, Spoofing, Elevation of Privilege  
**Severity:** Critical in the vulnerable baseline: unauthenticated input was interpolated into an authentication query, so an attacker could alter its predicate.

## Attacker role, preconditions and affected assets
Unauthenticated remote user; only the login endpoint is required. Affected assets: user identities, accounts and privileged sessions.

## Reproduction steps
1. Start the vulnerable baseline.
2. Submit a SQL-injection-shaped identity such as `admin' --` with an incorrect password to `/login`.
3. Observe whether authentication is bypassed.

## Expected behavior
The identity must be treated as data; invalid credentials must not create an authenticated session.

## Actual behavior in `old_app.py`
The vulnerable code formatted the identity directly into the SQL statement (`%` formatting), changing the SQL expression.

## Impact and severity rationale
Critical in the vulnerable baseline: unauthenticated input was interpolated into an authentication query, so an attacker could alter its predicate.

## Remediation in `app.py`
Use a parameterized query with placeholders for username and email; enforce sensible input length bounds and clear any existing session before establishing the authenticated session.

## Before-and-after evidence
Before: `old_app.py` formats `identity` into `SELECT * FROM users ...`. After: `app.py` uses `WHERE username = ? OR email = ?` with a parameter tuple. The supplied threat-model trace maps this to TS-01 and TS-02.

## Regression test
`test_login_sql_injection_does_not_bypass_auth` (parameterized attack payloads) and `test_login_legit_credentials_still_work` in `test_security.py`.

## Delivery checklist
- [ ] Dedicated branch: `fix/MAN-01-login-sql-injection`
- [ ] Meaningful commit message includes `MAN-01`
- [ ] Pull Request links this Issue with `Closes #<issue-number>`
- [ ] GitHub Actions passes on push and pull request
- [ ] Teammate review comments are resolved before merge
