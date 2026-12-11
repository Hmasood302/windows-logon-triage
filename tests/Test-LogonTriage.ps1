#Requires -Version 5.1
<#
Runs Invoke-LogonTriage.ps1 against sample/security-events.csv and checks the findings
against the scenarios written into that file.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$here = Split-Path -Parent $MyInvocation.MyCommand.Path
$root = Split-Path -Parent $here
$triageScript = Join-Path $root 'Invoke-LogonTriage.ps1'
$samplePath = Join-Path $root 'sample\security-events.csv'
$output = Join-Path ([IO.Path]::GetTempPath()) ('logon-triage-test-' + [guid]::NewGuid().ToString('N') + '.csv')

& $triageScript -InputPath $samplePath -OutputPath $output | Out-Null
$rows = @(Import-Csv -LiteralPath $output)

$failed = 0
function Assert-True {
    param([bool] $Condition, [string] $Message)
    if ($Condition) { Write-Host "PASS  $Message" }
    else { Write-Host "FAIL  $Message"; $script:failed++ }
}

# Scenario checks
$brute = @($rows | Where-Object { $_.Rule -eq 'Brute-force burst' -and $_.AccountName -eq 'svc_backup' })
Assert-True ($brute.Count -eq 1 -and [int]$brute[0].Count -eq 12) 'Brute-force burst on svc_backup is found with 12 failures'

$success = @($rows | Where-Object { $_.Rule -eq 'Logon succeeded after failure burst' })
Assert-True ($success.Count -eq 1 -and $success[0].AccountName -eq 'svc_backup' -and $success[0].Severity -eq 'High') 'Success after burst is High and points at svc_backup'

$spray = @($rows | Where-Object { $_.Rule -eq 'Password spraying' })
Assert-True ($spray.Count -eq 1 -and $spray[0].SourceIP -eq '203.0.113.50' -and [int]$spray[0].Count -eq 6) 'Spraying from 203.0.113.50 across 6 accounts is found'

$aliceLogon = @($rows | Where-Object { $_.AccountName -eq 'alice' -and @('Brute-force burst', 'Logon succeeded after failure burst') -contains $_.Rule })
Assert-True ($aliceLogon.Count -eq 0) 'alice one-off failure and normal logon are not flagged as logon abuse'

$created = @($rows | Where-Object { $_.Rule -eq 'User account created' })
Assert-True ($created.Count -eq 1 -and $created[0].Detail -eq 'temp_admin') 'Account creation of temp_admin is found'

$priv = @($rows | Where-Object { $_.Rule -eq 'Member added to privileged group' })
Assert-True ($priv.Count -eq 1 -and $priv[0].Severity -eq 'High') 'Privileged group add is High'

$svc = @($rows | Where-Object { $_.Rule -eq 'New service installed' })
Assert-True ($svc.Count -eq 1 -and $svc[0].Detail -like 'UpdaterSvc*') 'New service UpdaterSvc is found'

$cleared = @($rows | Where-Object { $_.Rule -eq 'Audit log cleared' })
Assert-True ($cleared.Count -eq 1 -and $cleared[0].Severity -eq 'High') 'Audit log clearing is High'

# Totals and ordering
Assert-True ($rows.Count -eq 7) ('Total findings is 7 (got ' + $rows.Count + ')')
Assert-True (@($rows | Where-Object { $_.Severity -eq 'High' }).Count -eq 3) 'Three High findings'
Assert-True ($rows[0].Severity -eq 'High') 'High findings are listed first'

Remove-Item -LiteralPath $output -Force
if ($failed -gt 0) { Write-Host "$failed check(s) failed."; exit 1 }
Write-Host 'All checks passed.'
