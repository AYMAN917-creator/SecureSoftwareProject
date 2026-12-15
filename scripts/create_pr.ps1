param(
    [Parameter(Mandatory=$true)]
    [ValidateSet("MAN-01","MAN-02","MAN-03","MAN-04","MAN-05","MAN-08","MAN-10","MAN-11","MAN-14","MAN-15","MAN-19")]
    [string]$Finding,
    [string]$Reviewer = ""
)
$ErrorActionPreference = "Stop"
$Repo = "AYMAN917-creator/SecureSoftwareProject"
$Stages = @(
    @{ Id="MAN-01"; Branch="fix/MAN-01-login-sql-injection"; Previous="main"; Title="[MAN-01] Prevent SQL injection in login" },
    @{ Id="MAN-02"; Branch="fix/MAN-02-search-sql-injection"; Previous="fix/MAN-01-login-sql-injection"; Title="[MAN-02] Prevent SQL injection in search" },
    @{ Id="MAN-03"; Branch="fix/MAN-03-search-reflected-xss"; Previous="fix/MAN-02-search-sql-injection"; Title="[MAN-03] Escape reflected search input" },
    @{ Id="MAN-04"; Branch="fix/MAN-04-stored-xss"; Previous="fix/MAN-03-search-reflected-xss"; Title="[MAN-04] Escape stored announcement and challenge content" },
    @{ Id="MAN-05"; Branch="fix/MAN-05-file-download-path-traversal"; Previous="fix/MAN-04-stored-xss"; Title="[MAN-05] Block path traversal in challenge downloads" },
    @{ Id="MAN-08"; Branch="fix/MAN-08-team-object-authorization"; Previous="fix/MAN-05-file-download-path-traversal"; Title="[MAN-08] Enforce team object authorization" },
    @{ Id="MAN-10"; Branch="fix/MAN-10-restrict-challenge-uploads"; Previous="fix/MAN-08-team-object-authorization"; Title="[MAN-10] Restrict challenge uploads" },
    @{ Id="MAN-11"; Branch="fix/MAN-11-prevent-duplicate-solves"; Previous="fix/MAN-10-restrict-challenge-uploads"; Title="[MAN-11] Prevent duplicate solves" },
    @{ Id="MAN-14"; Branch="fix/MAN-14-block-self-role-escalation"; Previous="fix/MAN-11-prevent-duplicate-solves"; Title="[MAN-14] Block self-service role escalation" },
    @{ Id="MAN-15"; Branch="fix/MAN-15-hide-unpublished-challenges"; Previous="fix/MAN-14-block-self-role-escalation"; Title="[MAN-15] Hide unpublished challenge data" },
    @{ Id="MAN-19"; Branch="fix/MAN-19-prevent-template-injection"; Previous="fix/MAN-15-hide-unpublished-challenges"; Title="[MAN-19] Prevent template injection in rendered pages" }
)
$Stage = $Stages | Where-Object { $_.Id -eq $Finding }
if (-not (Get-Command gh -ErrorAction SilentlyContinue)) { throw "Install GitHub CLI first: https://cli.github.com/" }
gh auth status --hostname github.com
if ($LASTEXITCODE -ne 0) { throw "Authenticate with gh auth login --hostname github.com --web" }
git fetch origin
if ($LASTEXITCODE -ne 0) { throw "Could not fetch origin." }

# Require previous finding's branch commit to be present in main, ensuring this PR only adds one finding.
if ($Stage.Previous -ne "main") {
    git merge-base --is-ancestor $Stage.Previous origin/main
    if ($LASTEXITCODE -ne 0) {
        throw "Merge the previous PR ($($Stage.Previous)) into main using a merge commit before creating $Finding."
    }
}

$IssueNumber = gh issue list --repo $Repo --state all --search "$Finding in:title" --json number --jq '.[0].number'
if ($LASTEXITCODE -ne 0 -or -not $IssueNumber) { throw "Could not find the Issue for $Finding. Run scripts/create_issues.ps1 first." }
$Existing = gh pr list --repo $Repo --head $Stage.Branch --state all --json number --jq '.[0].number'
if ($LASTEXITCODE -ne 0) { throw "Could not check existing PRs." }
if ($Existing) { Write-Host "PR already exists for $Finding: #$Existing"; exit 0 }
$Body = "Closes #$IssueNumber`n`nThis pull request contains the dedicated $Finding remediation and its regression test. GitHub Actions must pass and a teammate must leave a genuine review before merge."
$Args = @("pr","create","--repo",$Repo,"--base","main","--head",$Stage.Branch,"--title",$Stage.Title,"--body",$Body)
if ($Reviewer) { $Args += @("--reviewer",$Reviewer) }
& gh @Args
if ($LASTEXITCODE -ne 0) { throw "Could not create the pull request for $Finding." }
Write-Host "Created $Finding pull request. Do not create the next PR until this one is reviewed and merged with: gh pr merge <number> --merge --repo $Repo"
