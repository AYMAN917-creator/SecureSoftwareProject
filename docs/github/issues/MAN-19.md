# MAN-19: Server-side template injection through dynamic page HTML

**Finding ID:** MAN-19  
**Affected route/function:** page() and dynamic routes including /dashboard, /competition/<id>, /team/<id>, /leaderboard/<id>, /manage and /search  
**STRIDE:** Elevation of Privilege, Tampering, Information Disclosure  
**Severity:** Critical in the vulnerable baseline: user-controlled or stored values were concatenated into strings that were later interpreted as Jinja templates.

## Attacker role, preconditions and affected assets
Unauthenticated or authenticated user depending on the sink; an author/player can control query parameters or stored fields rendered by dynamic routes. Assets: server-side configuration/secrets and application integrity.

## Reproduction steps
1. Store or submit template syntax such as `{{7*7}}` in a field reflected by a dynamic page (or pass it in the search query).
2. Open the affected page.
3. Observe whether the expression is evaluated instead of shown literally.

## Expected behavior
Template source must be static; dynamic values are passed as context variables and autoescaped, never concatenated into template source.

## Actual behavior in `old_app.py`
The baseline assembled HTML with f-strings/string concatenation and passed the resulting body into `render_template_string`, allowing Jinja to interpret attacker-controlled delimiters.

## Impact and severity rationale
Critical in the vulnerable baseline: user-controlled or stored values were concatenated into strings that were later interpreted as Jinja templates.

## Remediation in `app.py`
Convert dynamic route bodies to fixed template strings and pass database/query values as keyword context. Keep the `page()` contract restricted to literal templates; track the helper’s latent template-source risk separately as MAN-20.

## Before-and-after evidence
The supplied threat model’s AST review reports all current `page()` call sites use string literals after remediation and maps the regression coverage to TS-06, TS-08, TS-10, TS-12 and TS-13. The residual latent helper design is documented separately as MAN-20, not claimed closed by this issue.

## Regression test
SSTI regression tests for search, announcements, challenge descriptions, search titles and competition titles in `test_security.py`.

## Delivery checklist
- [ ] Dedicated branch: `fix/MAN-19-prevent-template-injection`
- [ ] Meaningful commit message includes `MAN-19`
- [ ] Pull Request links this Issue with `Closes #<issue-number>`
- [ ] GitHub Actions passes on push and pull request
- [ ] Teammate review comments are resolved before merge
