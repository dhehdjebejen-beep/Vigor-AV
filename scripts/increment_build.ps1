[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$Path,
    [string]$PublishedPath
)
$ErrorActionPreference = 'Stop'
$workspace = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))

function Resolve-CounterPath([string]$Candidate) {
    $resolved = [IO.Path]::GetFullPath($Candidate)
    if (-not $resolved.StartsWith($workspace + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw 'Build counter must stay inside the workspace.'
    }
    $current = $resolved
    while ($current.Length -gt $workspace.Length) {
        if (([IO.File]::GetAttributes($current) -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw 'Build counter cannot traverse a link.' }
        $current = [IO.Path]::GetDirectoryName($current)
    }
    return $resolved
}

function Read-Counter([IO.FileStream]$Stream) {
    if ($Stream.Length -gt 16) { throw 'Build counter exceeds its size limit.' }
    $bytes = New-Object byte[] ([int]$Stream.Length)
    if ($Stream.Read($bytes, 0, $bytes.Length) -ne $bytes.Length) { throw 'Cannot read build counter.' }
    $text = [Text.Encoding]::ASCII.GetString($bytes).Trim()
    $number = 0
    if ($text -cnotmatch '^(0|[1-9][0-9]*)$' -or -not [int]::TryParse($text, [ref]$number) -or $number -ge 65534) {
        throw 'Build counter must be an integer between 0 and 65533.'
    }
    return $number
}

# A locked read/modify/write prevents simultaneous releases from reusing an ID.
# Never reset a malformed counter or wrap it around.
$counter = [IO.File]::Open((Resolve-CounterPath $Path), [IO.FileMode]::Open, [IO.FileAccess]::ReadWrite, [IO.FileShare]::None)
try {
    $number = Read-Counter $counter
    if ($PublishedPath) {
        $published = [IO.File]::OpenRead((Resolve-CounterPath $PublishedPath))
        try { $number = [Math]::Max($number, (Read-Counter $published)) }
        finally { $published.Dispose() }
    }
    $next = $number + 1
    $encoded = [Text.Encoding]::ASCII.GetBytes("$next`n")
    $counter.Position = 0
    $counter.Write($encoded, 0, $encoded.Length)
    $counter.SetLength($encoded.Length)
    $counter.Flush($true)
    Write-Output $next
} finally { $counter.Dispose() }
