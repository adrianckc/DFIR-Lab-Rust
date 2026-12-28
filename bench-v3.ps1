# Synthetic cases only. Run from the repository with PowerShell on Windows.
[CmdletBinding()]
param([ValidateRange(1, 31)][int]$Runs = 5)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Get-LabMedian($Values) {
    $sorted = @($Values | Where-Object { $null -ne $_ } | Sort-Object)
    if ($sorted.Count -eq 0) { return $null }
    $half = [int][Math]::Floor($sorted.Count / 2)
    if ($sorted.Count % 2) { return $sorted[$half] }
    return ($sorted[$half - 1] + $sorted[$half]) / 2.0
}

function Invoke-LabSample([string]$InputName, [string]$CaseName) {
    $info = [Diagnostics.ProcessStartInfo]::new()
    $info.FileName = $binary
    $info.WorkingDirectory = $workspace
    $info.Arguments = "analyze $CaseName journal $InputName --timings"
    $info.UseShellExecute = $false
    $info.CreateNoWindow = $true
    $info.RedirectStandardError = $true
    $info.RedirectStandardOutput = $true
    $process = [Diagnostics.Process]::new()
    $process.StartInfo = $info
    $peak = $null
    $cpu = $null
    try {
        $clock = [Diagnostics.Stopwatch]::StartNew()
        if (!$process.Start()) { throw 'Could not start benchmark' }
        while (!$process.WaitForExit(5)) {
            try {
                $process.Refresh()
                $sample = $process.PeakWorkingSet64
                if ($sample -gt 0 -and $sample -gt $peak) { $peak = $sample }
            } catch [InvalidOperationException] { break }
        }
        $process.WaitForExit()
        $clock.Stop()
        try { $cpu = $process.TotalProcessorTime.TotalMilliseconds } catch { $cpu = $null }
        $details = $process.StandardError.ReadToEnd()
        if ($process.ExitCode -ne 0 -or $details -notmatch 'load_us=(\d+) parse_us=(\d+) write_us=(\d+)') {
            throw "Analyze failed or no metrics $details"
        }
        $result = [pscustomobject]@{
            WallMs = $clock.Elapsed.TotalMilliseconds
            CpuMs = $cpu
            SampledPeakBytes = $peak
            LoadUs = [long]$Matches[1]
            ParseUs = [long]$Matches[2]
            WriteUs = [long]$Matches[3]
        }
    } finally { $process.Dispose() }
    $casePath = Join-Path $workspace $CaseName
    & $binary verify-v3 $casePath | Out-Null
    if ($LASTEXITCODE -ne 0) { throw 'Replay verification failed' }
    foreach ($file in 'evidence.raw','manifest.json','report.csv','report.html','report.json') {
        Remove-Item -LiteralPath (Join-Path $casePath $file)
    }
    [IO.Directory]::Delete($casePath, $false)
    return $result
}

Push-Location -LiteralPath $PSScriptRoot
try {
    cargo build --offline --locked --release --bin dfir-lab --target-dir target
    if ($LASTEXITCODE -ne 0) { throw 'Release build failed' }
    $binary = (Resolve-Path -LiteralPath 'target/release/dfir-lab.exe').Path
    $workspace = Join-Path $PSScriptRoot ('target/bench-v3-' + [guid]::NewGuid().ToString('N'))
    New-Item -ItemType Directory -Path $workspace | Out-Null
    $small = [IO.File]::ReadAllBytes((Join-Path $PSScriptRoot 'fixtures/v3-journal.jsonl'))
    [IO.File]::WriteAllBytes((Join-Path $workspace 'small'), $small)
    # 16,384 valid 512-byte lines. Pad a recognized synthetic observation with JSON whitespace.
    $row = [IO.File]::ReadAllLines((Join-Path $PSScriptRoot 'fixtures/v3-journal.jsonl'))[0]
    $block = [Text.Encoding]::ASCII.GetBytes($row.PadRight(511) + [char]10)
    if ($block.Length -ne 512) { throw 'Fixture changed' }
    $stream = [IO.File]::Open((Join-Path $workspace 'near'), [IO.FileMode]::CreateNew)
    try {
        for ($i = 0; $i -lt 16384; $i++) { $stream.Write($block, 0, $block.Length) }
    } finally { $stream.Dispose() }
    foreach ($size in 'small','near') {
        Invoke-LabSample $size "warmup-$size" | Out-Null
        $samples = @(for ($i = 0; $i -lt $Runs; $i++) { Invoke-LabSample $size "case-$size-$i" })
        $summary = [ordered]@{
            Input = $size
            Bytes = (Get-Item -LiteralPath (Join-Path $workspace $size)).Length
            Runs = $Runs
        }
        foreach ($metric in 'WallMs','CpuMs','LoadUs','ParseUs','WriteUs','SampledPeakBytes') {
            $values = @($samples | ForEach-Object { $_.$metric } | Where-Object { $null -ne $_ })
            $summary["Median$metric"] = Get-LabMedian $values
            $summary["Samples$metric"] = $values.Count
        }
        [pscustomobject]$summary
        Remove-Item -LiteralPath (Join-Path $workspace $size)
    }
    [IO.Directory]::Delete($workspace, $false)
} finally { Pop-Location }
