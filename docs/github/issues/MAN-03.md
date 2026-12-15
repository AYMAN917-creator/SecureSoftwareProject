# MAN-03: Reflected XSS in search query parameter

**Finding ID:** MAN-03  
**Affected route/function:** GET /search — search()  
**STRIDE:** Tampering  
**Severity:** High in the vulnerable baseline: an authenticated victim could be served attacker-controlled markup in the search response.

## Attacker role, preconditions and affected assets
Authenticated attacker can craft a URL and persuade another signed-in user to open it. Affected assets: victim browser session and page integrity.

## Reproduction steps
1. Sign in as a player.
2. Open `/search?q=%3Cscript%3Ealert(1)%3C%2Fscript%3E`.
3. Inspect the reflected query field and rendered result page.

## Expected behavior
Untrusted query-string data is HTML-escaped and rendered as text, not executable markup.

## Actual behavior in `old_app.py`
The vulnerable implementation concatenated `q` into an HTML string and passed that string to the template renderer.

## Impact and severity rationale
High in the vulnerable baseline: an authenticated victim could be served attacker-controlled markup in the search response.

## Remediation in `app.py`
Keep the page template static and pass `q` as a template context variable so Jinja autoescaping handles the value.

## Before-and-after evidence
Before: the search response assembled HTML using string concatenation with `q`. After: `app.py` renders a literal form template using `value="{{ q }}"`. The supplied trace maps this to TS-07.

## Regression test
`test_search_reflected_query_is_not_evaluated_as_template` and `test_search_reflected_query_escapes_script_tags` in `test_security.py`.

## Delivery checklist
- [ ] Dedicated branch: `fix/MAN-03-search-reflected-xss`
- [ ] Meaningful commit message includes `MAN-03`
- [ ] Pull Request links this Issue with `Closes #<issue-number>`
- [ ] GitHub Actions passes on push and pull request
- [ ] Teammate review comments are resolved before merge
