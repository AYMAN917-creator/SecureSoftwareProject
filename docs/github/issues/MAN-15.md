# MAN-15: Unpublished challenge data and answer hashes are exposed

**Finding ID:** MAN-15  
**Affected route/function:** GET /competition/<id>, GET /challenge/<id>, GET /api/challenge/<id>, POST /submit/<id>, GET /search  
**STRIDE:** Information Disclosure  
**Severity:** Medium in the baseline: unpublished challenge records and sensitive fields (including flag hashes) could be exposed to authenticated players.

## Attacker role, preconditions and affected assets
Authenticated player; attacker can guess challenge IDs or enumerate the competition/search/API endpoints. Assets: unreleased challenge content, hints, file names and flag hashes.

## Reproduction steps
1. Sign in as a player.
2. Request known unpublished challenge IDs through the challenge page and API.
3. Inspect competition/search results and attempt submission to an unpublished challenge.

## Expected behavior
Unpublished challenges are not shown, cannot be fetched or submitted, and APIs return only an explicit allow-list of public fields.

## Actual behavior in `old_app.py`
The baseline selected all challenge columns and did not consistently enforce `is_published=1` across routes.

## Impact and severity rationale
Medium in the baseline: unpublished challenge records and sensitive fields (including flag hashes) could be exposed to authenticated players.

## Remediation in `app.py`
Apply publication predicates across all player-facing routes and submission; use an explicit API column allow-list that excludes flag_hash, hint and file_name.

## Before-and-after evidence
The supplied trace maps this mitigation to TS-15, TS-21 and TS-23 and states that unpublished challenges return 404 for every role on these public routes.

## Regression test
`test_api_challenge_does_not_expose_sensitive_challenge_fields`, `test_api_challenge_hides_unpublished_challenge`, `test_submit_rejects_unpublished_challenge`, and `test_challenge_page_hides_unpublished_challenge` in `test_security.py`.

## Delivery checklist
- [ ] Dedicated branch: `fix/MAN-15-hide-unpublished-challenges`
- [ ] Meaningful commit message includes `MAN-15`
- [ ] Pull Request links this Issue with `Closes #<issue-number>`
- [ ] GitHub Actions passes on push and pull request
- [ ] Teammate review comments are resolved before merge
