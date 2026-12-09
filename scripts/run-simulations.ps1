<#
.SYNOPSIS
  Runs the lab's Atomic Red Team simulations one at a time, with a pause to check the SIEM.

.DESCRIPTION
  LAB VM ONLY. Take a snapshot first. Some tests need an elevated shell and will turn off
  Defender protections or clear the System log (the -Cleanup step reverts what it can).

  Install Invoke-AtomicRedTeam once:
    IEX (IWR 'https://raw.githubusercontent.com/redcanaryco/invoke-atomicredteam/master/install-atomicredteam.ps1' -UseBasicParsing)
    Install-AtomicRedTeam -getAtomics

  Then:
    .\scripts\run-simulations.ps1                 # all simulations
    .\scripts\run-simulations.ps1 -Only SIM-07    # one simulation
    .\scripts\run-simulations.ps1 -CheckOnly      # show details and check prerequisites, run nothing

  The list below mirrors simulations/simulations.yml. Tests are selected by GUID so they keep
  working when the Atomic Red Team project renumbers tests.
#>
param(
  [string[]]$Only,
  [switch]$CheckOnly,
  [int]$PauseSeconds = 0
)
$ErrorActionPreference = "Stop"
Import-Module "C:\AtomicRedTeam\invoke-atomicredteam\Invoke-AtomicRedTeam.psd1" -Force

$simulations = @(
  @{ Id = "SIM-01"; Technique = "T1059.001"; Guid = "a538de64-1c74-46ed-aa60-b995ed302598"; Expect = "Wazuh 100100" },
  @{ Id = "SIM-02"; Technique = "T1105";     Guid = "dd3b61dd-7bbc-48cd-ab51-49ad1a776df0"; Expect = "Wazuh 100140" },
  @{ Id = "SIM-03"; Technique = "T1547.001"; Guid = "e55be3fd-3521-4610-9d1a-e210e42dcf05"; Expect = "Wazuh 100130" },
  @{ Id = "SIM-04"; Technique = "T1053.005"; Guid = "42f53695-ad4a-4546-abb6-7d837f644a71"; Expect = "Wazuh 100120" },
  @{ Id = "SIM-05"; Technique = "T1033";     Guid = "aab580c7-cc30-4a7c-b5a9-46a29066b022"; Expect = "Wazuh 100150" },
  @{ Id = "SIM-06"; Technique = "T1136.001"; Guid = "6657864e-0323-4206-9344-ac9cd7265a4f"; Expect = "Wazuh 100160 + built-in 60109" },
  @{ Id = "SIM-07"; Technique = "T1003.001"; Guid = "2536dee2-12fb-459a-8c37-971844fa73be"; Expect = "Wazuh 100110, 100111" },
  @{ Id = "SIM-08"; Technique = "T1685";     Guid = "6b8df440-51ec-4d53-bf83-899591c9b5d7"; Expect = "Wazuh 100170" },
  @{ Id = "SIM-09"; Technique = "T1685.005"; Guid = "e6abb60e-26b8-41da-8aae-0c35174b0967"; Expect = "Wazuh 100180" }
)
if ($Only) { $simulations = $simulations | Where-Object { $Only -contains $_.Id } }

$log = Join-Path $PSScriptRoot "..\private-logs\simulation-run-$(Get-Date -Format yyyyMMdd-HHmmss).csv"
New-Item -ItemType Directory -Force -Path (Split-Path $log) | Out-Null
"id,technique,guid,started_utc,expected" | Out-File $log -Encoding utf8

foreach ($sim in $simulations) {
  Write-Host "`n=== $($sim.Id) $($sim.Technique) (expect: $($sim.Expect)) ===" -ForegroundColor Cyan
  Invoke-AtomicTest $sim.Technique -TestGuids $sim.Guid -ShowDetailsBrief
  Invoke-AtomicTest $sim.Technique -TestGuids $sim.Guid -CheckPrereqs
  if ($CheckOnly) { continue }

  $started = (Get-Date).ToUniversalTime().ToString("yyyy-MM-dd HH:mm:ss")
  Invoke-AtomicTest $sim.Technique -TestGuids $sim.Guid
  "$($sim.Id),$($sim.Technique),$($sim.Guid),$started,$($sim.Expect)" | Out-File $log -Append -Encoding utf8

  if ($PauseSeconds -gt 0) { Start-Sleep -Seconds $PauseSeconds }
  else { Read-Host "Check the Wazuh dashboard for '$($sim.Expect)', screenshot it, then press Enter to clean up" }
  Invoke-AtomicTest $sim.Technique -TestGuids $sim.Guid -Cleanup
}
Write-Host "`nRun log: $log" -ForegroundColor Green
