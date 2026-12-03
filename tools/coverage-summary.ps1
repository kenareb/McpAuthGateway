<#
.SYNOPSIS
  Summarizes line and branch coverage per class from a Cobertura report and checks a branch-coverage threshold.

.EXAMPLE
  dotnet test --project tests/McpAuthGateway.Core.Tests -- --coverage --coverage-output-format cobertura --coverage-output core.cobertura.xml
  ./tools/coverage-summary.ps1 -Report TestResults/core.cobertura.xml -Include 'McpAuthGateway.Core.Pipeline.*' -MinBranch 90
#>
param(
    [Parameter(Mandatory)] [string] $Report,
    [Parameter(Mandatory)] [string[]] $Include,
    [double] $MinBranch = 0,
    # Lists every line with uncovered branches.
    [switch] $ShowGaps
)

$ErrorActionPreference = 'Stop'
[xml] $xml = Get-Content -Raw -Path $Report

# Compiler-generated nested types (async state machines, closures) are folded into their declaring type
# ("Outer.<Inner>d__1" -> "Outer"); source-generated code (*.g.cs, e.g. LoggerMessage) is excluded.
$lines = @{}
foreach ($class in $xml.coverage.packages.package.classes.class) {
    $name = ($class.name -replace '[./+]<.*$', '' -split '[/+]')[0]
    if (-not ($Include | Where-Object { $name -like $_ })) { continue }
    if ($class.filename -match '\.g\.cs$') { continue }
    foreach ($line in $class.lines.line) {
        $key = "$name|$($class.filename)|$($line.number)"
        $covered = 0; $total = 0
        if ($line.'branch' -eq 'True' -and $line.'condition-coverage' -match '\((\d+)/(\d+)\)') {
            $covered = [int]$Matches[1]; $total = [int]$Matches[2]
        }
        $hit = [int]$line.hits -gt 0
        if ($lines.ContainsKey($key)) {
            $old = $lines[$key]
            $old.Hit = $old.Hit -or $hit
            $old.Covered = [math]::Max($old.Covered, $covered)
            $old.Total = [math]::Max($old.Total, $total)
        } else {
            $lines[$key] = [pscustomobject]@{ Name = $name; Hit = $hit; Covered = $covered; Total = $total; File = $class.filename; Line = [int]$line.number }
        }
    }
}

$rows = $lines.Values | Group-Object { $_.Name } | ForEach-Object {
    $items = $_.Group
    $branches = ($items | Measure-Object -Property Total -Sum).Sum
    $coveredBranches = ($items | Measure-Object -Property Covered -Sum).Sum
    [pscustomobject]@{
        Class    = $_.Name
        Lines    = '{0:N1} %' -f (100 * @($items | Where-Object Hit).Count / [math]::Max(1, $items.Count))
        Branches = if ($branches -gt 0) { '{0:N1} % ({1}/{2})' -f (100 * $coveredBranches / $branches), $coveredBranches, $branches } else { '-' }
    }
}
$rows | Sort-Object Class | Format-Table -AutoSize | Out-String -Width 200 | Write-Output

if ($ShowGaps) {
    $lines.Values | Where-Object { $_.Covered -lt $_.Total -or -not $_.Hit } | Sort-Object File, Line |
        ForEach-Object { '{0}:{1} branches {2}/{3}{4}' -f (Split-Path -Leaf $_.File), $_.Line, $_.Covered, $_.Total, $(if (-not $_.Hit) { ' (not hit)' } else { '' }) } |
        Write-Output
}

$all = @($lines.Values)
$totalBranches = ($all | Measure-Object -Property Total -Sum).Sum
$coveredTotal = ($all | Measure-Object -Property Covered -Sum).Sum
$branchRate = if ($totalBranches -gt 0) { 100 * $coveredTotal / $totalBranches } else { 100 }
$lineRate = 100 * @($all | Where-Object Hit).Count / [math]::Max(1, $all.Count)
Write-Output ('Total: lines {0:N1} %, branches {1:N1} % ({2}/{3})' -f $lineRate, $branchRate, $coveredTotal, $totalBranches)

if ($branchRate -lt $MinBranch) {
    Write-Error ('Branch coverage {0:N1} % is below {1} %.' -f $branchRate, $MinBranch)
}
