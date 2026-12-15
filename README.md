# SecureSoftwareProject — CyberRange CTF

Academic security-review repository. This initial commit deliberately starts from the vulnerable `old_app.py` application snapshot so each identified remediation can be introduced in its own reviewable branch and pull request.

**Do not deploy this baseline.** The vulnerable `app.py` is retained only to demonstrate before/after changes for the assignment. Merge the remediation PRs in this order, using merge commits: MAN-01 → MAN-02 → MAN-03 → MAN-04 → MAN-05 → MAN-08 → MAN-10 → MAN-11 → MAN-14 → MAN-15 → MAN-19. The final PR ends at the supplied remediated `app.py`.

The original vulnerable source is preserved at `docs/baseline/old_app.py`. The GitHub Actions workflow runs `pytest -q` on every push and pull request. The `scripts/` directory contains GitHub CLI helpers for creating the prepared Issues and sequential PRs.

The supplied threat model still records open or partially mitigated findings (including CSRF, default secret key, debug mode, plaintext transport, rate limiting, session hardening, request-size limits and missing security headers). This academic lab is not production-ready.
