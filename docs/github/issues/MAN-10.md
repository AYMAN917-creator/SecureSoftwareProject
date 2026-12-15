# MAN-10: Unrestricted challenge file upload

**Finding ID:** MAN-10  
**Affected route/function:** POST /manage/new — new_challenge()  
**STRIDE:** Tampering, Elevation of Privilege  
**Severity:** High in the vulnerable baseline: authors/admins could store arbitrary file types under attacker-controlled names in the server upload directory.

## Attacker role, preconditions and affected assets
Authenticated author or admin; attacker controls uploaded filename, extension and content. Assets: server upload directory and users downloading challenge files.

## Reproduction steps
1. Sign in as an author.
2. Submit a challenge with an upload named `payload.html` or a traversal-style filename.
3. Inspect the stored filename and downloadable response.

## Expected behavior
Only explicitly allowed file extensions and files within the size limit are accepted; the server generates storage names.

## Actual behavior in `old_app.py`
The baseline saved `f.filename` directly under the upload folder without extension, size or path validation.

## Impact and severity rationale
High in the vulnerable baseline: authors/admins could store arbitrary file types under attacker-controlled names in the server upload directory.

## Remediation in `app.py`
Sanitize the supplied name, enforce an extension allow-list and 10 MiB limit, generate a random server-side filename, and serve downloads as attachments.

## Before-and-after evidence
The supplied threat model records `.html`, `.php` and extensionless files rejected, traversal names stored under random names, and files larger than 10 MiB rejected. It notes that a dedicated regression test was missing; tests are added here.

## Regression test
`test_man10_upload_rejects_disallowed_extension` and `test_man10_allowed_upload_uses_random_server_filename` in `tests/test_additional_regressions.py`.

## Delivery checklist
- [ ] Dedicated branch: `fix/MAN-10-restrict-challenge-uploads`
- [ ] Meaningful commit message includes `MAN-10`
- [ ] Pull Request links this Issue with `Closes #<issue-number>`
- [ ] GitHub Actions passes on push and pull request
- [ ] Teammate review comments are resolved before merge
