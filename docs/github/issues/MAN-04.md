# MAN-04: Stored XSS in announcements and challenge descriptions

**Finding ID:** MAN-04  
**Affected route/function:** GET /dashboard`, GET /challenge/<id> — dashboard(), challenge()  
**STRIDE:** Tampering  
**Severity:** High in the vulnerable baseline: stored attacker-controlled content could execute in users’ browsers when rendered by the application.

## Attacker role, preconditions and affected assets
Author/admin can submit an announcement or author challenge content; any authenticated viewer of the affected page may be impacted. Assets: user sessions and page integrity.

## Reproduction steps
1. Sign in as an author.
2. Publish an announcement containing `<script>alert(1)</script>`.
3. Sign in as a player and open `/dashboard`.
4. For the challenge sink, create a challenge with HTML in its description and open its challenge page.

## Expected behavior
Stored content is displayed as text with HTML metacharacters escaped.

## Actual behavior in `old_app.py`
The baseline dashboard concatenated database fields into HTML; the challenge template explicitly marked the description as `safe`.

## Impact and severity rationale
High in the vulnerable baseline: stored attacker-controlled content could execute in users’ browsers when rendered by the application.

## Remediation in `app.py`
Use static Jinja templates with database fields passed as context variables; remove `|safe` from untrusted challenge descriptions and hints.

## Before-and-after evidence
Before: `dashboard()` built a body string from announcement fields and `challenge()` used `{{ c.description|safe }}`. After: values are rendered with ordinary `{{ ... }}` expressions. The supplied trace maps these to TS-09 and TS-11.

## Regression test
`test_dashboard_escapes_script_tags_in_announcements`, `test_challenge_page_escapes_script_tags_in_stored_fields`, and their template-syntax regression tests in `test_security.py`.

## Delivery checklist
- [ ] Dedicated branch: `fix/MAN-04-stored-xss`
- [ ] Meaningful commit message includes `MAN-04`
- [ ] Pull Request links this Issue with `Closes #<issue-number>`
- [ ] GitHub Actions passes on push and pull request
- [ ] Teammate review comments are resolved before merge
