# MAN-08: IDOR exposes team activity and private team details

**Finding ID:** MAN-08  
**Affected route/function:** GET /team/<id>, GET /api/team/<id>/activity — team_detail(), api_team_activity()  
**STRIDE:** Information Disclosure  
**Severity:** High in the vulnerable baseline: an authenticated user could enumerate another team’s information without being a member.

## Attacker role, preconditions and affected assets
Any authenticated user who can guess or obtain another team ID. Assets: team membership details and submission/activity data.

## Reproduction steps
1. Sign in as a user who belongs to team 2.
2. Request `/team/1` and `/api/team/1/activity`.
3. Confirm access is denied and no submitted flags are returned.

## Expected behavior
Only team members (and the explicitly authorized admin role) can view team details/activity; sensitive submitted flag values are never returned by the activity API.

## Actual behavior in `old_app.py`
The baseline team page and activity API queried by team ID without verifying caller membership; activity returned submitted_flag.

## Impact and severity rationale
High in the vulnerable baseline: an authenticated user could enumerate another team’s information without being a member.

## Remediation in `app.py`
Add a shared `can_access_team` authorization check; return 403 for non-members; narrow API projections to non-sensitive activity fields.

## Before-and-after evidence
The supplied threat model maps API checks to TS-14…TS-18 and records that `/team/<id>` had no direct regression test. This pack adds a non-member denial test for that route.

## Regression test
`test_api_team_activity_allows_member_but_does_not_return_submitted_flag`, `test_api_team_activity_denies_non_member`, `test_api_team_activity_returns_404_for_missing_team` in `test_security.py`; `test_man08_team_page_denies_non_members` in the additional regression suite.

## Delivery checklist
- [ ] Dedicated branch: `fix/MAN-08-team-object-authorization`
- [ ] Meaningful commit message includes `MAN-08`
- [ ] Pull Request links this Issue with `Closes #<issue-number>`
- [ ] GitHub Actions passes on push and pull request
- [ ] Teammate review comments are resolved before merge
