#Requires -Version 5.1
# Held-Out Variant V07 (S07 / T1071): issues RFC 6761 .invalid DNS queries with 24-char
# leftmost hex labels (below the frozen rule's 32-char regex threshold).
# Tests static label-length threshold boundary evasion while verifying Sysmon EID 22 capture.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
if ($env:COMPUTERNAME -ne 'DETLAB-WIN11') { throw "Refusing to run outside DETLAB-WIN11" }

$labels = @(
    'a1b2c3d4e5f60718293a4b5c.v07-chunk.invalid',
    'f0e1d2c3b4a5968778695a4b.v07-chunk.invalid',
    '1928374655647382910abcde.v07-chunk.invalid',
    'deadbeefcafebabe01234567.v07-chunk.invalid'
)
foreach ($q in $labels) {
    try { [void][System.Net.Dns]::GetHostAddresses($q) } catch {}
}
Write-Host "[V07] Issued 4 synthetic 24-char hex .invalid DNS queries via Win32 resolver"
