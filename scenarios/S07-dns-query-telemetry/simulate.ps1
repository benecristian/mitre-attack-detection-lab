#Requires -Version 5.1
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

# Uses Win32 GetAddrInfoW ([Net.Dns]) so Dnsapi.dll / Microsoft-Windows-DNS-Client ETW
# triggers Sysmon DNS logging against RFC 6761 reserved '.invalid' names (air-gapped).
$labels = @(
    'a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4.telemetry-check.invalid',
    'f0e1d2c3b4a5968778695a4b3c2d1e0f9a8b7c6d.telemetry-check.invalid',
    '1928374655647382910abcdef0123456789abcde.telemetry-check.invalid',
    'deadbeefcafebabe0123456789abcdeffedcba98.telemetry-check.invalid'
)
foreach ($q in $labels) {
    try { [void][System.Net.Dns]::GetHostAddresses($q) } catch {}
}
Write-Host "[S07] Issued 4 synthetic high-length .invalid DNS queries via Win32 resolver"
