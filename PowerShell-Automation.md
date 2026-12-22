# From PowerShell

Two scripts that reach the queries and your detection rules by way of Microsoft Graph. Save each one under the name above it.

Install the sign-in module once, then connect with the rights that the script needs:

```powershell
Install-Module Microsoft.Graph.Authentication -Scope CurrentUser
Connect-MgGraph -Scopes 'ThreatHunting.Read.All'
```

An administrator has to approve these rights the first time. The account you sign in with also needs a role: Security Reader is enough to run queries and to read rules, and changing a rule takes Security Administrator.

## Test-HuntingQueries.ps1

Runs every query of a file, one after the other, and writes a page with the number of rows, the time and the error of each. It is the quickest way to see which queries work in your tenant and which wait for a change.

```powershell
param(
    [Parameter(Mandatory)] [string] $QueryFile,
    [string] $ReportPath = '.\query-test.html'
)

$text    = Get-Content $QueryFile -Raw
$queries = [regex]::Matches($text, '(?ms)^## ([^\r\n]+).*?```kql\s*(.*?)```')

$results = foreach ($query in $queries) {
    $watch = [System.Diagnostics.Stopwatch]::StartNew()
    $rows  = $null
    $fault = $null
    try {
        $body   = @{ Query = $query.Groups[2].Value } | ConvertTo-Json
        $answer = Invoke-MgGraphRequest -Method POST -ContentType 'application/json; charset=utf-8' -Body $body -Uri 'https://graph.microsoft.com/v1.0/security/runHuntingQuery'
        $rows   = @($answer.results).Count
    }
    catch {
        $fault = $_.Exception.Message
    }
    [pscustomobject]@{
        Query   = $query.Groups[1].Value
        Rows    = $rows
        Seconds = [math]::Round($watch.Elapsed.TotalSeconds, 1)
        Error   = $fault
    }
}

$results | Format-Table -Wrap
$results | ConvertTo-Html -Title 'Query test' | Set-Content $ReportPath -Encoding utf8
```

```powershell
.\Test-HuntingQueries.ps1 -QueryFile .\Email-Security-Queries.md
```

## Manage-DefenderQueries.ps1

Four functions for the custom detection rules you already have. Reading them needs `CustomDetection.Read.All`, and changing them `CustomDetection.ReadWrite.All`.

```powershell
$RulesUri = 'https://graph.microsoft.com/v1.0/security/rules/detectionRules'

function Get-RulePage {
    $next = $RulesUri
    while ($next) {
        $page = Invoke-MgGraphRequest -Method GET -Uri $next
        $page.value
        $next = $page.'@odata.nextLink'
    }
}

function Get-CustomDetectionRules {
    foreach ($rule in Get-RulePage) {
        [pscustomobject]@{
            Id        = $rule.id
            Name      = $rule.displayName
            Status    = $rule.status
            Severity  = $rule.detectionAction.alertTemplate.severity
            Frequency = $rule.schedule.frequency
            Changed   = $rule.lastModifiedDateTime
        }
    }
}

function Update-DetectionRule {
    param(
        [Parameter(Mandatory)] [string] $RuleId,
        [string] $NewQuery,
        [bool] $Enabled
    )
    $change = @{}
    if ($PSBoundParameters.ContainsKey('NewQuery')) { $change.queryCondition = @{ queryText = $NewQuery } }
    if ($PSBoundParameters.ContainsKey('Enabled')) { $change.status = if ($Enabled) { 'enabled' } else { 'disabled' } }
    $body = $change | ConvertTo-Json -Depth 5
    Invoke-MgGraphRequest -Method PATCH -ContentType 'application/json; charset=utf-8' -Body $body -Uri "$RulesUri/$RuleId"
}

function Disable-DetectionRulesByPattern {
    param([Parameter(Mandatory)] [string] $Pattern)
    foreach ($rule in Get-CustomDetectionRules) {
        if ($rule.Status -eq 'enabled' -and $rule.Name -like "*$Pattern*") {
            Update-DetectionRule -RuleId $rule.Id -Enabled $false | Out-Null
            $rule.Name
        }
    }
}

function Export-DetectionRulesToJson {
    param([Parameter(Mandatory)] [string] $ExportPath)
    Get-RulePage | ConvertTo-Json -Depth 10 | Set-Content $ExportPath -Encoding utf8
}
```

Load the file with a dot in front of it, then call what you need:

```powershell
. .\Manage-DefenderQueries.ps1

Get-CustomDetectionRules | Format-Table
Export-DetectionRulesToJson -ExportPath .\rules.json
Disable-DetectionRulesByPattern -Pattern 'Test'
```

Save your rules with `Export-DetectionRulesToJson` before you change any of them, and try the change on a test tenant first.

The rules are read from [version 1.0 of Microsoft Graph](https://learn.microsoft.com/graph/api/resources/security-detectionrule?view=graph-rest-1.0), where `status` says `enabled`, `disabled` or `autoDisabled`. Scripts written for the beta version read `isEnabled` and `lastRunDetails`, and Microsoft set 1 October 2026 as the day these two go. Version 1.0 does not say when a rule last ran or whether it failed: look in the portal for that.
