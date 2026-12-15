# GitHub remediation workflow

## Source of truth and scope

The vulnerable baseline is `docs/baseline/old_app.py`; the remediated application is `app.py`. The supplied manual threat model labels the following 11 findings mitigated in code: MAN-01, MAN-02, MAN-03, MAN-04, MAN-05, MAN-08, MAN-10, MAN-11, MAN-14, MAN-15 and MAN-19. This pack adds regression coverage where the threat model noted a gap (MAN-05, MAN-08 team page, MAN-10 and MAN-14) and strengthens search-query assertions for MAN-02.

**Important:** the live GitHub repository was checked after connection and was empty (`main` existed as the default branch, with no files or commits). The standard ChatGPT GitHub connection allows repository reads only; it does not publish commits, create Issues or open PRs. Use GitHub CLI or Codex to perform write actions.

## Finding delivery matrix

| Finding | Dedicated branch | Issue body | Test coverage in this pack |
|---|---|---|---|
| MAN-01 | `fix/MAN-01-login-sql-injection` | `issues/MAN-01.md` | Existing `test_security.py` TS-01/02 |
| MAN-02 | `fix/MAN-02-search-sql-injection` | `issues/MAN-02.md` | Existing TS-05 + wildcard/length test |
| MAN-03 | `fix/MAN-03-search-reflected-xss` | `issues/MAN-03.md` | Existing TS-06/07 |
| MAN-04 | `fix/MAN-04-stored-xss` | `issues/MAN-04.md` | Existing TS-09/11 |
| MAN-05 | `fix/MAN-05-file-download-path-traversal` | `issues/MAN-05.md` | Additional path traversal test |
| MAN-08 | `fix/MAN-08-team-object-authorization` | `issues/MAN-08.md` | Existing API tests + additional team-page test |
| MAN-10 | `fix/MAN-10-restrict-challenge-uploads` | `issues/MAN-10.md` | Additional allow-list and random-name upload tests |
| MAN-11 | `fix/MAN-11-prevent-duplicate-solves` | `issues/MAN-11.md` | Existing TS-19/20 |
| MAN-14 | `fix/MAN-14-block-self-role-escalation` | `issues/MAN-14.md` | Additional profile role test |
| MAN-15 | `fix/MAN-15-hide-unpublished-challenges` | `issues/MAN-15.md` | Existing TS-14/15/21/23 |
| MAN-19 | `fix/MAN-19-prevent-template-injection` | `issues/MAN-19.md` | Existing TS-06/08/10/12/13 |

## Reconstructed review history

The repository is empty, so the build script reconstructs the vulnerable `app.py` baseline locally and then creates 11 chained branches. Each branch has one finding-scoped application change and a corresponding regression test. Push `main` and all branches once; then open PRs one at a time. Merge each PR with a **merge commit** (not squash or rebase) before creating the next PR, so the next PR shows only its own finding's commit. The final MAN-19 branch ends at the supplied remediated `app.py`.

The chronology is a transparent reconstruction from the supplied old and final files, not proof that these commits existed previously. Keep the pull requests and review timestamps real; the teammate must perform their own review.

## Reconstructed review history

The repository is empty, so the build script reconstructs the vulnerable `app.py` baseline locally and then creates 11 chained branches. Each branch has one finding-scoped application change and a corresponding regression test. Push `main` and all branches once; then open PRs one at a time. Merge each PR with a **merge commit** (not squash or rebase) before creating the next PR, so the next PR shows only its own finding's commit. The final MAN-19 branch ends at the supplied remediated `app.py`.

The chronology is a transparent reconstruction from the supplied old and final files, not proof that these commits existed previously. Keep the pull requests and review timestamps real; the teammate must perform their own review.

## Reconstructed review history

The repository is empty, so the build script reconstructs the vulnerable `app.py` baseline locally and then creates 11 chained branches. Each branch has one finding-scoped application change and a corresponding regression test. Push `main` and all branches once; then open PRs one at a time. Merge each PR with a **merge commit** (not squash or rebase) before creating the next PR, so the next PR shows only its own finding's commit. The final MAN-19 branch ends at the supplied remediated `app.py`.

The chronology is a transparent reconstruction from the supplied old and final files, not proof that these commits existed previously. Keep the pull requests and review timestamps real; the teammate must perform their own review.

## Local validation

```powershell
python -m pip install -r requirements.txt
pytest -q
```

The test suite must pass locally before pushing. The Actions workflow runs the same command on every `push` and `pull_request`.

## GitHub CLI setup

Install GitHub CLI (`gh`) and authenticate with the GitHub account that owns the repository:

```powershell
gh auth login --hostname github.com --web
gh auth status
```

The builder reconstructs the branch history from the vulnerable baseline and the final remediated source. Run it in the extracted pack directory:

```powershell
.\scripts\build_history.ps1
gh auth login --hostname github.com --web
git remote add origin https://github.com/AYMAN917-creator/SecureSoftwareProject.git
git push -u origin main
git push origin --all
.\scripts\create_issues.ps1
```

## Branch, commit and PR convention

Open PRs in the order listed in the matrix. Run `scripts/create_pr.ps1 -Finding MAN-01` first. Wait for Actions, ask a teammate to review and comment, address any comments with meaningful follow-up commits, and merge with `gh pr merge <number> --merge`. Only then open MAN-02, and continue in order. The script checks that the preceding branch is already part of `main`, preventing combined PR diffs. Do not squash or rebase these PRs; this would break the one-finding-per-PR ancestry. The collaborator must leave genuine review comments; never fabricate reviews.

## Unresolved findings

The threat model still marks other findings open or partial (for example MAN-06 CSRF, MAN-07 default secret key, MAN-09 debug mode, MAN-13 plaintext transport, MAN-16 rate limiting, MAN-17 cookie/session hardening, MAN-20 latent template-source risk, MAN-21 request body limits, MAN-22 account enumeration, MAN-26 security headers and MAN-27 invite-code strength). Do not describe the project as fully secure or production-ready.

## GitHub Issue references

| Finding | Issue |
|---|---:|
| MAN-01 | #1 |
| MAN-02 | #2 |
| MAN-03 | #3 |
| MAN-04 | #4 |
| MAN-05 | #5 |
| MAN-08 | #6 |
| MAN-10 | #7 |
| MAN-11 | #8 |
| MAN-14 | #9 |
| MAN-15 | #10 |
| MAN-19 | #11 |
