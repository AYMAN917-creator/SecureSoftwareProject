$ErrorActionPreference = "Stop"
$Repo = "AYMAN917-creator/SecureSoftwareProject"
$IssueDir = Join-Path $PSScriptRoot "..\docs\github\issues"

if (-not (Get-Command gh -ErrorAction SilentlyContinue)) {
    throw "GitHub CLI (gh) is not installed. Install it from https://cli.github.com/ and reopen PowerShell."
}

gh auth status --hostname github.com
if ($LASTEXITCODE -ne 0) {
    throw "Authenticate first with: gh auth login --hostname github.com --web"
}

$items = @(
    @{ Id = "MAN-01"; Title = "[MAN-01] SQL Injection in login allows authentication bypass" },
    @{ Id = "MAN-02"; Title = "[MAN-02] SQL Injection in challenge search can alter result query" },
    @{ Id = "MAN-03"; Title = "[MAN-03] Reflected XSS in search query parameter" },
    @{ Id = "MAN-04"; Title = "[MAN-04] Stored XSS in announcements and challenge descriptions" },
    @{ Id = "MAN-05"; Title = "[MAN-05] Path traversal through challenge file download" },
    @{ Id = "MAN-08"; Title = "[MAN-08] IDOR exposes team activity and private team details" },
    @{ Id = "MAN-10"; Title = "[MAN-10] Unrestricted challenge file upload" },
    @{ Id = "MAN-11"; Title = "[MAN-11] Duplicate solves allow score inflation" },
    @{ Id = "MAN-14"; Title = "[MAN-14] Privilege escalation by changing role in profile" },
    @{ Id = "MAN-15"; Title = "[MAN-15] Unpublished challenge data and answer hashes are exposed" },
    @{ Id = "MAN-19"; Title = "[MAN-19] Server-side template injection through dynamic page HTML" }
)

foreach ($item in $items) {
    $existing = gh issue list --repo $Repo --state all --search "$($item.Id) in:title" --json number --jq 'length'
    if ($LASTEXITCODE -ne 0) { throw "Could not check existing Issues for $($item.Id)." }
    if ([int]$existing -gt 0) {
        Write-Host "Skipping $($item.Id): an Issue with this ID already exists."
        continue
    }

    $body = Join-Path $IssueDir "$($item.Id).md"
    if (-not (Test-Path $body)) { throw "Missing Issue body: $body" }

    gh issue create --repo $Repo --title $item.Title --body-file $body
    if ($LASTEXITCODE -ne 0) { throw "Issue creation failed for $($item.Id)." }
}

Write-Host "Finished creating the available security-finding Issues. Record their numbers in docs/github/REMEDIATION_WORKFLOW.md."
