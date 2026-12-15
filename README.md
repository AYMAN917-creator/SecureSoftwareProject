# SecureSoftwareProject — CyberRange CTF

Flask application used for the Secure Software Development final project.

- `app.py` is the current remediated application after the MAN-19 pull request.
- `docs/baseline/old_app.py` preserves the vulnerable baseline for before/after comparison. Do not deploy it.
- `test_security.py` contains the supplied security regression suite; `tests/` contains the finding-specific tests added with the remediation branches.
- `.github/workflows/tests.yml` runs `pytest -q` on every push and pull request.
- `security_report.md` and `security_agent.py` are project artifacts; automated output is not a substitute for manual validation.

## Local setup

```powershell
py -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
pytest -q
python app.py
```

Open `http://127.0.0.1:5000`. The app uses a local SQLite database under `instance/`.

## Security status

The supplied threat model marks MAN-01, MAN-02, MAN-03, MAN-04, MAN-05, MAN-08, MAN-10, MAN-11, MAN-14, MAN-15 and MAN-19 as mitigated in the current `app.py`. Findings MAN-05, MAN-10 and MAN-14 did not originally have regression tests; tests were added in their dedicated branches. Other findings remain open or partially mitigated, including CSRF, the default Flask secret, debug mode, plaintext transport, rate limiting, session-cookie hardening, latent template-source risk, request body limits and missing security headers. This academic lab is not production-ready.

See [`docs/github/REMEDIATION_WORKFLOW.md`](docs/github/REMEDIATION_WORKFLOW.md) for the Issue/branch/PR sequence and review requirements.
