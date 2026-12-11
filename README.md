# Windows logon triage

A small PowerShell tool that reads Windows security events from a CSV and flags logon abuse and risky account changes. It is written for first-pass SOC triage: it ranks events so an analyst knows where to look first. It does not confirm an attack.

## What it flags

| Severity | Rule | Event IDs |
|---|---|---|
| High | Logon succeeded after a failure burst on the same account | 4624 after many 4625 |
| High | Member added to a privileged group (Administrators, Domain Admins) | 4728, 4732, 4756 |
| High | Security audit log cleared | 1102 |
| Medium | Brute-force burst: repeated failed logons for one account from one source | 4625 |
| Medium | Password spraying: one source failing against many accounts in a short window | 4625 |
| Medium | User account created | 4720 |
| Medium | New service installed | 7045 |

The thresholds are starting points. Tune `-FailureThreshold`, `-SprayAccountThreshold` and `-WindowMinutes` for your environment.

## Input format

A CSV with these columns:

```
TimeCreated,EventId,AccountName,SourceIP,Computer,Detail
```

- `TimeCreated`: ISO 8601, for example `2026-12-01T10:00:00`
- `AccountName`: the account in the event. For 4720 and group changes, this is the account that made the change.
- `SourceIP`: blank for events that have no network source
- `Detail`: the new account name, the group and member, the service and its image path, or a short note

This repository does not include a live exporter yet. You can build the CSV from your own export. The sample file `sample/security-events.csv` shows the format.

## Usage

```powershell
.\Invoke-LogonTriage.ps1 -InputPath .\sample\security-events.csv -OutputPath .\findings.csv
```

The script writes `findings.csv`, sorted High first, and prints a count per severity.

## Tests

```powershell
.\tests\Test-LogonTriage.ps1
```

The test runs the tool on the sample file and checks each scenario in it. The sample data is made up. It uses documentation IP ranges (RFC 5737) and example host names.

## Limits

- The sample data is synthetic, so the tests show the rules work, not how they perform on real traffic.
- Spraying and burst detection work on the events in the CSV. They do not know about lockout policies or events that are missing from the export.
- A finding is a lead to investigate, not a confirmed incident.
