# GitHub remediation workflow

## Scope and status source

The vulnerable baseline is `docs/baseline/old_app.py`; the remediated application after the final PR is `app.py`. The supplied threat model marks 11 findings as mitigated in code: MAN-01, MAN-02, MAN-03, MAN-04, MAN-05, MAN-08, MAN-10, MAN-11, MAN-14, MAN-15 and MAN-19. The sequence below adds regression tests for the original coverage gaps in MAN-05, MAN-08 team-page access, MAN-10 and MAN-14, and strengthens MAN-02 wildcard/length assertions.

The repository was empty when this workflow was prepared. The supplied delivery pack reconstructs the remediation branch history locally from the vulnerable and remediated source files; it does not claim that these PRs existed earlier. All Issues, PRs, commits and teammate reviews must be genuine.

## Finding delivery matrix

| Finding | Dedicated branch | Issue body | Regression evidence |
|---|---|---|---|
| MAN-01 | `fix/MAN-01-login-sql-injection` | `issues/MAN-01.md` | Login injection payloads and valid login regression |
| MAN-02 | `fix/MAN-02-search-sql-injection` | `issues/MAN-02.md` | Parameterized search, wildcard and query-length tests |
| MAN-03 | `fix/MAN-03-search-reflected-xss` | `issues/MAN-03.md` | Reflected script tag is HTML-escaped |
| MAN-04 | `fix/MAN-04-stored-xss` | `issues/MAN-04.md` | Stored announcement and challenge fields are escaped |
| MAN-05 | `fix/MAN-05-file-download-path-traversal` | `issues/MAN-05.md` | Traversal paths are rejected |
| MAN-08 | `fix/MAN-08-team-object-authorization` | `issues/MAN-08.md` | Non-members denied; submitted flags excluded from activity |
| MAN-10 | `fix/MAN-10-restrict-challenge-uploads` | `issues/MAN-10.md` | Extension allow-list, random server filename and size limit |
| MAN-11 | `fix/MAN-11-prevent-duplicate-solves` | `issues/MAN-11.md` | Repeated solve awards points once |
| MAN-14 | `fix/MAN-14-block-self-role-escalation` | `issues/MAN-14.md` | Profile POST cannot change account role |
| MAN-15 | `fix/MAN-15-hide-unpublished-challenges` | `issues/MAN-15.md` | Unpublished route/API/submit paths return 404; API omits sensitive fields |
| MAN-19 | `fix/MAN-19-prevent-template-injection` | `issues/MAN-19.md` | Dynamic stored text remains literal in static templates |

## CI and local validation

The workflow at `.github/workflows/tests.yml` triggers on every `push` and `pull_request`, installs `requirements.txt`, then runs `pytest -q`. Run the same commands locally before pushing.

The final generated MAN-19 branch was tested locally with **57 passing cases**. GitHub Actions must still pass against the actual GitHub repository after publishing.

## Publishing Issues and sequential PRs

Install GitHub CLI and authenticate with the repository-owning account:

```powershell
gh auth login --hostname github.com --web
gh auth status
```

From the generated repository working folder, push the empty remote repository's main baseline and all prepared branches, then create the 11 prepared Issues:

```powershell
git remote add origin https://github.com/AYMAN917-creator/SecureSoftwareProject.git
git push -u origin main
git push origin --all
.\scripts\create_issues.ps1
```

Open PRs one at a time in the matrix order. Start with:

```powershell
.\scripts\create_pr.ps1 -Finding MAN-01
```

Wait for CI, invite the teammate to review, resolve their genuine review comments with meaningful follow-up commits, then merge using a **merge commit**:

```powershell
gh pr merge <number> --merge --repo AYMAN917-creator/SecureSoftwareProject
```

Only after the previous PR is merged should the next PR be created. The helper checks this ancestry. Do not squash or rebase; chained branches are prepared so each PR contains one finding's change. Use `-Reviewer <github-username>` on `create_pr.ps1` once the collaborator has accepted the repository invitation. Never invent or self-author review comments on behalf of a teammate.

## Findings that remain open or partial

The threat model still records MAN-06 CSRF, MAN-07 default secret key, MAN-09 debug mode, MAN-12 auditing, MAN-13 plaintext HTTP, MAN-16 rate limiting, MAN-17 session/cookie hardening, MAN-18 password-policy gaps, MAN-20 latent template-source risk, MAN-21 request-body limits, MAN-22 account enumeration, MAN-23 object-existence oracle, MAN-24 demo credentials, MAN-25 author-content validation, MAN-26 response headers, MAN-27 invite-code strength and MAN-28 setup/migration concerns as open or partially mitigated. Do not describe the project as fully secure or production-ready.
