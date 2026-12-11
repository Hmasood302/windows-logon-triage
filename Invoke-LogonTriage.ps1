<#
.SYNOPSIS
Triages Windows security events for logon abuse and risky account changes.

.DESCRIPTION
Reads a CSV of Windows security events and writes the findings to a CSV file.
Expected input columns: TimeCreated, EventId, AccountName, SourceIP, Computer, Detail.

Rules:
  High    Logon succeeded after a failure burst on the same account
  High    Member added to a privileged group (Administrators, Domain Admins)
  High    Security audit log cleared (event 1102)
  Medium  Brute-force burst: repeated failed logons (4625) for one account from one source
  Medium  Password spraying: one source failing against many accounts in the window
  Medium  User account created (4720)
  Medium  New service installed (7045)

.PARAMETER InputPath
CSV file with the events to triage.

.PARAMETER OutputPath
Findings CSV to write. Defaults to findings.csv in the current folder.

.PARAMETER FailureThreshold
Failed logons for one account from one source inside the window that count as a burst.

.PARAMETER SprayAccountThreshold
Distinct accounts failing from one source inside the window that count as spraying.

.PARAMETER WindowMinutes
Length of the sliding window in minutes.

.EXAMPLE
.\Invoke-LogonTriage.ps1 -InputPath .\sample\security-events.csv -OutputPath .\findings.csv
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $InputPath,
    [string] $OutputPath = (Join-Path (Get-Location) 'findings.csv'),
    [int] $FailureThreshold = 10,
    [int] $SprayAccountThreshold = 5,
    [int] $WindowMinutes = 10
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$window = [TimeSpan]::FromMinutes($WindowMinutes)
$rank = @{ High = 0; Medium = 1; Low = 2 }
$findings = New-Object System.Collections.Generic.List[object]

function Add-Finding {
    param($Time, $Severity, $Rule, $AccountName, $SourceIP, $Computer, $Count, $Detail)
    $findings.Add([pscustomobject]@{
        Time        = $Time
        Severity    = $Severity
        Rule        = $Rule
        AccountName = $AccountName
        SourceIP    = $SourceIP
        Computer    = $Computer
        Count       = $Count
        Detail      = $Detail
    })
}

# Largest number of times that fall inside any window of the given length.
function Get-MaxInWindow {
    param([datetime[]] $Times, [TimeSpan] $Window)
    $max = 0
    $start = 0
    for ($end = 0; $end -lt $Times.Count; $end++) {
        while (($Times[$end] - $Times[$start]) -gt $Window) { $start++ }
        $n = $end - $start + 1
        if ($n -gt $max) { $max = $n }
    }
    return $max
}

$events = @(Import-Csv -LiteralPath $InputPath | ForEach-Object {
    [pscustomobject]@{
        Time        = [datetime]::Parse($_.TimeCreated, [Globalization.CultureInfo]::InvariantCulture)
        EventId     = [int]$_.EventId
        AccountName = $_.AccountName
        SourceIP    = $_.SourceIP
        Computer    = $_.Computer
        Detail      = $_.Detail
    }
} | Sort-Object Time)

$fails = @($events | Where-Object { $_.EventId -eq 4625 })
$successes = @($events | Where-Object { $_.EventId -eq 4624 })

# Brute-force bursts: many failures for one account from one source.
foreach ($g in @($fails | Group-Object { $_.AccountName + '|' + $_.SourceIP })) {
    $list = @($g.Group | Sort-Object Time)
    $times = [datetime[]]@($list | ForEach-Object { $_.Time })
    $max = Get-MaxInWindow -Times $times -Window $window
    if ($max -ge $FailureThreshold) {
        Add-Finding $list[0].Time 'Medium' 'Brute-force burst' $list[0].AccountName $list[0].SourceIP $list[0].Computer $max "$max failed logons within $WindowMinutes minutes"
    }
}

# Password spraying: one source failing against many different accounts.
foreach ($g in @($fails | Group-Object SourceIP)) {
    $list = @($g.Group | Sort-Object Time)
    $flagged = $false
    for ($i = 0; $i -lt $list.Count -and -not $flagged; $i++) {
        $start = $list[$i].Time
        $end = $start + $window
        $accounts = @($list | Where-Object { $_.Time -ge $start -and $_.Time -le $end } | ForEach-Object { $_.AccountName } | Sort-Object -Unique)
        if ($accounts.Count -ge $SprayAccountThreshold) {
            Add-Finding $start 'Medium' 'Password spraying' '(multiple)' $g.Name $list[$i].Computer $accounts.Count ('Accounts tried: ' + ($accounts -join ', '))
            $flagged = $true
        }
    }
}

# A success that follows a failure burst on the same account is the strongest signal here.
foreach ($s in $successes) {
    $earliest = $s.Time - $window
    $prior = @($fails | Where-Object { $_.AccountName -eq $s.AccountName -and $_.Time -ge $earliest -and $_.Time -le $s.Time })
    if ($prior.Count -ge $FailureThreshold) {
        Add-Finding $s.Time 'High' 'Logon succeeded after failure burst' $s.AccountName $s.SourceIP $s.Computer $prior.Count "$($prior.Count) failed logons in the $WindowMinutes minutes before this logon"
    }
}

# Account and configuration changes.
foreach ($e in $events) {
    if ($e.EventId -eq 1102) {
        Add-Finding $e.Time 'High' 'Audit log cleared' $e.AccountName $e.SourceIP $e.Computer 1 $e.Detail
    }
    elseif ($e.EventId -eq 4720) {
        Add-Finding $e.Time 'Medium' 'User account created' $e.AccountName $e.SourceIP $e.Computer 1 $e.Detail
    }
    elseif ($e.EventId -eq 7045) {
        Add-Finding $e.Time 'Medium' 'New service installed' $e.AccountName $e.SourceIP $e.Computer 1 $e.Detail
    }
    elseif (@(4728, 4732, 4756) -contains $e.EventId -and $e.Detail -match 'Administrators|Domain Admins') {
        Add-Finding $e.Time 'High' 'Member added to privileged group' $e.AccountName $e.SourceIP $e.Computer 1 $e.Detail
    }
}

if ($findings.Count -eq 0) {
    Write-Host 'No findings.'
    return
}

$findings |
    Sort-Object { $rank[$_.Severity] }, Time |
    Select-Object Severity, Rule, Time, AccountName, SourceIP, Computer, Count, Detail |
    Export-Csv -LiteralPath $OutputPath -NoTypeInformation -Encoding UTF8

Write-Host "Findings written to $OutputPath"
$findings | Group-Object Severity | Sort-Object { $rank[$_.Name] } | ForEach-Object { Write-Host ('{0}: {1}' -f $_.Name, $_.Count) }
