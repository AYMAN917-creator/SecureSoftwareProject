# MAN-05: Path traversal through challenge file download

**Finding ID:** MAN-05  
**Affected route/function:** GET /challenge-file/<path:filename> — challenge_file()  
**STRIDE:** Information Disclosure  
**Severity:** High in the vulnerable baseline: a logged-in attacker could request paths outside the uploads directory and attempt to read arbitrary server files.

## Attacker role, preconditions and affected assets
Authenticated user; attacker controls the `filename` path segment. Assets: application source, configuration and local files readable by the app process.

## Reproduction steps
1. Sign in.
2. Request a traversal path such as `/challenge-file/../../app.py` (also test URL-encoded separators).
3. Check that no file outside the uploads directory is returned.

## Expected behavior
Only regular files whose canonical path remains inside the uploads directory may be downloaded.

## Actual behavior in `old_app.py`
The baseline joined the upload directory and user-supplied filename without canonical path containment validation.

## Impact and severity rationale
High in the vulnerable baseline: a logged-in attacker could request paths outside the uploads directory and attempt to read arbitrary server files.

## Remediation in `app.py`
Resolve both paths with `realpath`, enforce containment with `commonpath`, ensure the target is a regular file and send it as an attachment.

## Before-and-after evidence
The supplied threat model reports traversal probes rejected after the `realpath`/`commonpath` check; it also explicitly notes that this mitigation did not originally have a regression test. The additional regression test is included in this pack.

## Regression test
`test_man05_challenge_file_rejects_path_traversal` in `tests/test_additional_regressions.py`.

## Delivery checklist
- [ ] Dedicated branch: `fix/MAN-05-file-download-path-traversal`
- [ ] Meaningful commit message includes `MAN-05`
- [ ] Pull Request links this Issue with `Closes #<issue-number>`
- [ ] GitHub Actions passes on push and pull request
- [ ] Teammate review comments are resolved before merge
