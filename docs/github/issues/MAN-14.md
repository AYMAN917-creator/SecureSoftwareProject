# MAN-14: Privilege escalation by changing role in profile

**Finding ID:** MAN-14  
**Affected route/function:** POST /profile — profile()  
**STRIDE:** Elevation of Privilege  
**Severity:** Critical in the vulnerable baseline: a normal user could supply `role=admin` to promote their own account.

## Attacker role, preconditions and affected assets
Authenticated player; attacker controls profile form fields. Assets: role assignments and admin/author-only challenge management.

## Reproduction steps
1. Sign in as `maya` (player).
2. POST `/profile` with `role=admin` and a valid email.
3. Request `/api/me` or `/manage` and check whether the role changed.

## Expected behavior
A user may update profile attributes explicitly allowed by the application, but cannot assign their own authorization role.

## Actual behavior in `old_app.py`
The baseline accepted the role form field and wrote it directly to `users.role` for the current user.

## Impact and severity rationale
Critical in the vulnerable baseline: a normal user could supply `role=admin` to promote their own account.

## Remediation in `app.py`
Remove role updates from the profile handler and form; update only the validated email field. Authorization continues to read the persisted role.

## Before-and-after evidence
The supplied threat model reports a role-change probe leaving the user as `player`, but marks this mitigation as lacking a regression test. This pack adds that test.

## Regression test
`test_man14_profile_cannot_change_account_role` in `tests/test_additional_regressions.py`.

## Delivery checklist
- [ ] Dedicated branch: `fix/MAN-14-block-self-role-escalation`
- [ ] Meaningful commit message includes `MAN-14`
- [ ] Pull Request links this Issue with `Closes #<issue-number>`
- [ ] GitHub Actions passes on push and pull request
- [ ] Teammate review comments are resolved before merge
