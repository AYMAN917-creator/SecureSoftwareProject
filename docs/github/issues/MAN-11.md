# MAN-11: Duplicate solves allow score inflation

**Finding ID:** MAN-11  
**Affected route/function:** POST /submit/<id> — submit(); solves database constraint  
**STRIDE:** Tampering  
**Severity:** High in the vulnerable baseline: repeated correct submissions could insert duplicate solve rows and award points multiple times.

## Attacker role, preconditions and affected assets
Authenticated member of a team; attacker can submit the same correct flag repeatedly or concurrently. Asset: competition scoring integrity.

## Reproduction steps
1. Sign in as a team member.
2. Submit the same correct flag for one challenge twice.
3. Compare the number of submission rows, solve rows and awarded points.

## Expected behavior
A team can receive points for a given challenge only once, even if requests are repeated or concurrent.

## Actual behavior in `old_app.py`
The baseline inserted a new `solves` row on every correct submission with no uniqueness constraint.

## Impact and severity rationale
High in the vulnerable baseline: repeated correct submissions could insert duplicate solve rows and award points multiple times.

## Remediation in `app.py`
Create a unique index on `(team_id, challenge_id)` and use `INSERT OR IGNORE`; award/display points only when that insert succeeds.

## Before-and-after evidence
The supplied threat model reports an 8-request concurrent probe producing exactly one solve row. Existing TS-19/TS-20 regression tests verify repeated sequential submissions and incorrect flags.

## Regression test
`test_submit_does_not_award_points_twice_for_same_team_and_challenge` and `test_submit_incorrect_flag_does_not_create_solve_or_award_points` in `test_security.py`.

## Delivery checklist
- [ ] Dedicated branch: `fix/MAN-11-prevent-duplicate-solves`
- [ ] Meaningful commit message includes `MAN-11`
- [ ] Pull Request links this Issue with `Closes #<issue-number>`
- [ ] GitHub Actions passes on push and pull request
- [ ] Teammate review comments are resolved before merge
