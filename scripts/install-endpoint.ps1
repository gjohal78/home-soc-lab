<#
.SYNOPSIS
  Prepares the Windows 11 lab VM as a monitored endpoint: Sysmon, Wazuh agent, audit policy and
  PowerShell logging.

.DESCRIPTION
  Run in an elevated PowerShell on the LAB VM ONLY (never on your own PC):
    Set-ExecutionPolicy -Scope Process Bypass
    .\scripts\install-endpoint.ps1 -WazuhManager 192.168.56.10

  Downloads Sysmon from Microsoft (live.sysinternals.com) and the Wazuh agent from packages.wazuh.com.

.PARAMETER WazuhManager
  IP or hostname of the Wazuh manager (the Docker host).
#>
param(
  [Parameter(Mandatory = $true)][string]$WazuhManager,
  [string]$AgentName = $env:COMPUTERNAME,
  [string]$WazuhVersion = "4.14.11-1"
)
$ErrorActionPreference = "Stop"
$RepoRoot = Split-Path -Parent $PSScriptRoot
$Work = Join-Path $env:TEMP "soc-lab-setup"
New-Item -ItemType Directory -Force -Path $Work | Out-Null

Write-Host "[1/5] Sysmon" -ForegroundColor Cyan
$sysmon = Join-Path $Work "Sysmon64.exe"
Invoke-WebRequest -Uri "https://live.sysinternals.com/Sysmon64.exe" -OutFile $sysmon -UseBasicParsing
$config = Join-Path $RepoRoot "sysmon\sysmonconfig.xml"
if (Get-Service Sysmon64 -ErrorAction SilentlyContinue) {
  & $sysmon -c $config
} else {
  & $sysmon -accepteula -i $config
}

Write-Host "[2/5] Audit policy (process creation with command line, accounts, scheduled tasks)" -ForegroundColor Cyan
auditpol /set /subcategory:"Process Creation" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"User Account Management" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Other Object Access Events" /success:enable /failure:enable | Out-Null
auditpol /set /subcategory:"Logon" /success:enable /failure:enable | Out-Null
$audit = "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit"
New-Item -Path $audit -Force | Out-Null
Set-ItemProperty -Path $audit -Name ProcessCreationIncludeCmdLine_Enabled -Value 1 -Type DWord

Write-Host "[3/5] PowerShell script block logging (event 4104)" -ForegroundColor Cyan
$sbl = "HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging"
New-Item -Path $sbl -Force | Out-Null
Set-ItemProperty -Path $sbl -Name EnableScriptBlockLogging -Value 1 -Type DWord

Write-Host "[4/5] Wazuh agent $WazuhVersion -> $WazuhManager" -ForegroundColor Cyan
$msi = Join-Path $Work "wazuh-agent-$WazuhVersion.msi"
Invoke-WebRequest -Uri "https://packages.wazuh.com/4.x/windows/wazuh-agent-$WazuhVersion.msi" -OutFile $msi -UseBasicParsing
Start-Process msiexec.exe -Wait -ArgumentList "/i `"$msi`" /q WAZUH_MANAGER=`"$WazuhManager`" WAZUH_AGENT_NAME=`"$AgentName`""

Write-Host "[5/5] Forward Sysmon, PowerShell and Defender logs" -ForegroundColor Cyan
$ossec = "C:\Program Files (x86)\ossec-agent\ossec.conf"
$conf = Get-Content $ossec -Raw
if ($conf -notmatch "Microsoft-Windows-Sysmon/Operational") {
  $snippet = Get-Content (Join-Path $RepoRoot "wazuh\agent\ossec-agent-localfile.xml") -Raw
  $blocks = [regex]::Match($snippet, "(?s)<ossec_config>(.*)</ossec_config>").Groups[1].Value
  Add-Content -Path $ossec -Value "`n<ossec_config>$blocks</ossec_config>"
}
Restart-Service wazuhsvc -ErrorAction SilentlyContinue
if (-not (Get-Service wazuhsvc -ErrorAction SilentlyContinue)) { throw "Wazuh agent service not found" }
Start-Service wazuhsvc

Write-Host "`nDone. Check: Wazuh dashboard > Agents shows $AgentName as Active." -ForegroundColor Green
Write-Host "Take a VM snapshot named 'clean-baseline' now, before running any simulations." -ForegroundColor Yellow
