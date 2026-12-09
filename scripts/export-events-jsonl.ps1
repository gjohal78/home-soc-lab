<#
.SYNOPSIS
  Exports Sysmon (and optionally Security) events from the lab VM to JSON Lines for `soclab hunt`.

.EXAMPLE
  .\scripts\export-events-jsonl.ps1 -Minutes 60 -OutFile private-logs\run1.jsonl
  # then, on any machine with the repo:
  soclab hunt private-logs\run1.jsonl

.NOTES
  Output goes to private-logs\ (git-ignored). Real logs contain your hostnames and usernames:
  sanitize them before committing anything to samples\.
#>
param(
  [int]$Minutes = 60,
  [string]$OutFile = "private-logs\events.jsonl",
  [switch]$IncludeSecurity
)
$ErrorActionPreference = "Stop"
$since = (Get-Date).AddMinutes(-$Minutes)
$logs = @("Microsoft-Windows-Sysmon/Operational")
if ($IncludeSecurity) { $logs += "Security" }

New-Item -ItemType Directory -Force -Path (Split-Path $OutFile) | Out-Null
$writer = [System.IO.StreamWriter]::new((Join-Path (Get-Location) $OutFile), $false, [System.Text.UTF8Encoding]::new($false))
$count = 0
try {
  foreach ($log in $logs) {
    Get-WinEvent -FilterHashtable @{ LogName = $log; StartTime = $since } -ErrorAction SilentlyContinue |
      Sort-Object TimeCreated |
      ForEach-Object {
        $xml = [xml]$_.ToXml()
        $event = [ordered]@{
          EventID  = $_.Id
          Channel  = $_.LogName
          Computer = $_.MachineName
          UtcTime  = $_.TimeCreated.ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss.fff")
        }
        foreach ($data in $xml.Event.EventData.Data) {
          if ($data.Name -and $data.Name -ne "UtcTime") { $event[$data.Name] = $data.'#text' }
        }
        $writer.WriteLine(($event | ConvertTo-Json -Compress))
        $count++
      }
  }
} finally {
  $writer.Close()
}
Write-Host "Wrote $count events to $OutFile"
