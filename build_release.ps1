[CmdletBinding()]
param(
    [switch]$SkipTests,
    [switch]$SelfContained,
    [switch]$IncludeForge
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$workspace = [IO.Path]::GetFullPath($PSScriptRoot)
Set-Location -LiteralPath $workspace

function Assert-WorkspacePath([string]$Path) {
    $resolved = [IO.Path]::GetFullPath($Path)
    if (-not $resolved.StartsWith($workspace + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Refusing a generated path outside the workspace: $resolved"
    }
    # Avoid traversing junctions in staging, package or tool-cache directories.
    $current = $resolved
    while ($current.Length -gt $workspace.Length) {
        if (Test-Path -LiteralPath $current) {
            $item = Get-Item -LiteralPath $current -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) { throw "Junction/link is not allowed: $current" }
        }
        $current = [IO.Path]::GetDirectoryName($current)
    }
    return $resolved
}

function Invoke-Checked([scriptblock]$Command) {
    $timer = [Diagnostics.Stopwatch]::StartNew()
    $label = $Command.ToString().Trim().Split('|')[0].Trim()
    Write-Output "Running $label"
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$label failed with exit code $LASTEXITCODE" }
    Write-Output ('Completed in {0:N2}s' -f $timer.Elapsed.TotalSeconds)
}

function Move-GeneratedItem([string]$Source, [string]$Destination) {
    $sourcePath = Assert-WorkspacePath $Source
    $destinationPath = Assert-WorkspacePath $Destination
    # Security scanners can briefly retain resource handles after verification.
    # Retry only sharing/lock violations; preserve the old tree on any failure.
    for ($attempt = 0; $attempt -lt 12; $attempt++) {
        try {
            Assert-WorkspacePath $sourcePath | Out-Null
            Assert-WorkspacePath $destinationPath | Out-Null
            if ([IO.Directory]::Exists($sourcePath)) {
                [IO.Directory]::Move($sourcePath, $destinationPath)
            } else {
                [IO.File]::Move($sourcePath, $destinationPath)
            }
            return
        } catch {
            $failure = $_.Exception.GetBaseException()
            $nativeCode = $failure.HResult -band 0xffff
            if ($attempt -eq 11 -or $failure -isnot [IO.IOException] -or $nativeCode -notin @(32, 33)) { throw }
            Start-Sleep -Milliseconds 500
        }
    }
}

$env:DOTNET_CLI_HOME = Assert-WorkspacePath (Join-Path $workspace 'target/dotnet-home')
$env:CARGO_HOME = Assert-WorkspacePath (Join-Path $workspace 'target/cargo-home')
$env:CARGO_TARGET_DIR = Assert-WorkspacePath (Join-Path $workspace 'target')
$env:CARGO_BUILD_JOBS = '1'
$env:RUST_TEST_THREADS = '1'
# Cargo's encoded form preserves spaces in the workspace as one argument.
# Preserve caller flags while removing build-machine paths from artifacts.
$separator = [string][char]31
$existingFlags = if ($env:CARGO_ENCODED_RUSTFLAGS) { $env:CARGO_ENCODED_RUSTFLAGS } else { (($env:RUSTFLAGS -split '\s+' | Where-Object { $_ }) -join $separator) }
$remapFlag = '--remap-path-prefix=' + $workspace + '=Vigor-Scanner-Engine'
$releaseFlags = (@($existingFlags, $remapFlag) | Where-Object { $_ }) -join $separator
$env:NUGET_PACKAGES = Assert-WorkspacePath (Join-Path $workspace 'target/nuget')
$env:NUGET_HTTP_CACHE_PATH = Assert-WorkspacePath (Join-Path $workspace 'target/nuget-http')
$env:NUGET_SCRATCH = Assert-WorkspacePath (Join-Path $workspace 'target/nuget-scratch')
$env:DOTNET_CLI_TELEMETRY_OPTOUT = '1'
$env:DOTNET_NOLOGO = '1'
$env:DOTNET_PROCESSOR_COUNT = '2'
$env:MSBUILDDISABLENODEREUSE = '1'
$env:DOTNET_CLI_USE_MSBUILD_SERVER = '0'
$env:TEMP = Assert-WorkspacePath (Join-Path $workspace 'target/tmp')
$env:TMP = $env:TEMP
$env:DOTNET_BUNDLE_EXTRACT_BASE_DIR = Assert-WorkspacePath (Join-Path $workspace 'target/bundle-cache')
New-Item -ItemType Directory -Force -Path $env:TEMP | Out-Null

# Increment once for this release; build/test/publish all consume the same ID.
$publishedCounter = Assert-WorkspacePath (Join-Path $workspace 'dist/BUILD_NUMBER')
if (-not (Test-Path -LiteralPath $publishedCounter)) { $publishedCounter = $null }
$buildNumber = & (Join-Path $workspace 'scripts/increment_build.ps1') -Path (Join-Path $workspace 'BUILD_NUMBER') -PublishedPath $publishedCounter
Write-Output "Building Vigor 0.1.0, build $buildNumber"
$releaseId = [Guid]::NewGuid().ToString('N')

Invoke-Checked { python scripts/signature_hygiene.py }
Invoke-Checked { python scripts/test_signature_hygiene.py }
Invoke-Checked { cargo fmt --all -- --check }
Invoke-Checked { cargo build -j 1 }
if (-not $SkipTests) {
    $results = Assert-WorkspacePath (Join-Path $workspace ('target/release-checks/' + $releaseId))
    New-Item -ItemType Directory -Path $results | Out-Null
    Write-Output "Release test evidence in $results"
    Invoke-Checked { python scripts/test_test_executables.py }
    Invoke-Checked { python scripts/test_indicator_reference.py }
    Invoke-Checked { python scripts/test_self_contained.py }
    Invoke-Checked { python scripts/test_desktop_results.py }
    $nodeCommand = Get-Command node -ErrorAction SilentlyContinue
    $nodeExecutable = if ($nodeCommand) { $nodeCommand.Source } else {
        $cached = Get-ChildItem -Path (Join-Path $workspace 'target/test-runtimes/*/node.exe') -File -ErrorAction SilentlyContinue | Sort-Object FullName | Select-Object -Last 1
        if (-not $cached) { throw 'Node.js is required for HTML report checks. Install Node.js or place a verified runtime under target/test-runtimes/<version>/node.exe.' }
        Assert-WorkspacePath $cached.FullName
    }
    Invoke-Checked { & $nodeExecutable scripts/test_report.cjs }
    Invoke-Checked { & $nodeExecutable scripts/test_report_interaction.cjs }
    Invoke-Checked { & $nodeExecutable scripts/test_desktop_report.cjs }
    Invoke-Checked { & $nodeExecutable --max-old-space-size=128 scripts/test_report_schema.cjs }
    Invoke-Checked { & $nodeExecutable --max-old-space-size=128 scripts/test_report_http.cjs }
    Invoke-Checked { python scripts/verify_test_executables.py }
    $listings = Join-Path $results 'rust-listings.json'
    $rustLog = Join-Path $results 'rust.log'
    Copy-Item -LiteralPath (Join-Path $workspace 'target/test-executable-launches.json') -Destination $listings
    Invoke-Checked { cargo test -j 1 -- --test-threads=1 --format pretty --color never | Tee-Object -FilePath $rustLog }
    Invoke-Checked { python scripts/verify_rust_results.py $listings $rustLog }
    # Clippy 1.93 flags existing style lints in protected parser sources; keep
    # all other warnings fatal without changing those out-of-scope parsers.
    Invoke-Checked { cargo clippy -j 1 --all-targets -- -D warnings -A clippy::needless_question_mark -A clippy::needless_borrow }
}
# Native UI Automation exercises host-wide Quick Triage with a real-time
# deadline. Build the optimized engine before the desktop tests stage it.
$previousEncodedFlags = $env:CARGO_ENCODED_RUSTFLAGS
try {
    $env:CARGO_ENCODED_RUSTFLAGS = $releaseFlags
    Invoke-Checked { cargo build --release -j 1 }
} finally {
    $env:CARGO_ENCODED_RUSTFLAGS = $previousEncodedFlags
}
# Optimized binaries must preserve runtime-only decoding as well as debug tests.
Invoke-Checked { python scripts/signature_hygiene.py --binary target/release/vigor_scanner.exe }
Invoke-Checked { dotnet build VigorGui/VigorGui.sln -c Release -m:1 --disable-build-servers --nologo }

$stage = Assert-WorkspacePath (Join-Path $workspace ('target/release-package/' + $releaseId))
New-Item -ItemType Directory -Path $stage -Force | Out-Null
if ($SelfContained) {
    Invoke-Checked { dotnet publish VigorGui/VigorGui.csproj -c Release -r win-x64 --self-contained true -m:1 --disable-build-servers -p:PublishSingleFile=true -p:EnableCompressionInSingleFile=true -p:DebugType=None -p:DebugSymbols=false -o $stage --nologo }
    Invoke-Checked { python scripts/verify_self_contained.py (Join-Path $stage 'VigorScanner.exe') }
} else {
    Invoke-Checked { dotnet publish VigorGui/VigorGui.csproj -c Release -r win-x64 --self-contained false -m:1 --disable-build-servers -p:PublishSingleFile=true -p:DebugType=None -p:DebugSymbols=false -o $stage --nologo }
}
New-Item -ItemType Directory -Path (Join-Path $stage 'engine') | Out-Null
Copy-Item -LiteralPath (Join-Path $workspace 'target/release/vigor_scanner.exe') -Destination (Join-Path $stage 'engine/vigor_scanner.exe')
Copy-Item -LiteralPath (Join-Path $workspace 'THIRD_PARTY_NOTICES.txt') -Destination $stage
Copy-Item -LiteralPath (Join-Path $workspace 'BUILD_NUMBER') -Destination $stage
New-Item -ItemType Directory -Path (Join-Path $stage 'rules') | Out-Null
Copy-Item -LiteralPath (Join-Path $workspace 'rules/builtin.pack.xor') -Destination (Join-Path $stage 'rules')
$rulesHash = (Get-FileHash -LiteralPath (Join-Path $stage 'rules/builtin.pack.xor') -Algorithm SHA256).Hash.ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path $stage 'rules/builtin.pack.xor.manifest'), "VIGORM1`n$rulesHash`n", [Text.UTF8Encoding]::new($false))
if ($IncludeForge) {
    $forge = Assert-WorkspacePath (Join-Path $workspace 'rules/yara_forge')
    if (-not (Test-Path -LiteralPath $forge -PathType Container)) { throw 'Optional YARA-Forge rule directory is missing.' }
    $links = Get-ChildItem -LiteralPath $forge -Force -Recurse | Where-Object { ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0 }
    if ($links) { throw 'Rule packs cannot contain links or junctions.' }
    Copy-Item -LiteralPath $forge -Destination (Join-Path $stage 'rules/yara_forge') -Recurse
}
if (Test-Path -LiteralPath (Join-Path $workspace 'data/feeds.vdb') -PathType Leaf) {
    New-Item -ItemType Directory -Path (Join-Path $stage 'data') | Out-Null
    Copy-Item -LiteralPath (Join-Path $workspace 'data/feeds.vdb') -Destination (Join-Path $stage 'data/feeds.vdb')
    $databaseHash = (Get-FileHash -LiteralPath (Join-Path $stage 'data/feeds.vdb') -Algorithm SHA256).Hash.ToLowerInvariant()
    [IO.File]::WriteAllText((Join-Path $stage 'data/feeds.vdb.manifest'), "VIGORM1`n$databaseHash`n", [Text.UTF8Encoding]::new($false))
}
foreach ($relative in @('rules/builtin.pack.xor', 'data/feeds.vdb')) {
    $primary = Join-Path $stage $relative
    if (Test-Path -LiteralPath $primary -PathType Leaf) {
        $recovery = Join-Path $stage ('.recovery/' + $relative)
        New-Item -ItemType Directory -Force -Path ([IO.Path]::GetDirectoryName($recovery)) | Out-Null
        Copy-Item -LiteralPath $primary -Destination $recovery
        if ((Get-FileHash -LiteralPath $primary -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath $recovery -Algorithm SHA256).Hash) { throw "Recovery copy failed: $relative" }
    }
}
$runtimeNote = if ($SelfContained) { 'The .NET 8 desktop runtime is bundled.' } else { 'Requires the Microsoft .NET 8 Desktop Runtime (Windows x64).' }
[IO.File]::WriteAllText((Join-Path $stage 'START-HERE.txt'), @"
Vigor Scanner — portable Windows x64 desktop
Double-click VigorScanner.exe. Keep engine/, rules/, data/ and .recovery/ with the launcher.
$runtimeNote
Scanning is read-only. Quarantine/restore/deletion require explicit review and confirmation.
New Quarantine/*.vq containers use ChaCha20 with a random installation key protected by Windows user-scoped DPAPI.
Preserve .vigor/quarantine.key with the vault; restore requires the same Windows user and machine. Legacy XOR containers remain readable.
Settings are in .vigor/settings.json. Preserve Quarantine and .vigor when upgrading.
integrity.json detects changes against a local manifest; it is not a publisher signature.
Startup recovery checks are read-only. Explicit --live repair requires a reviewed hash, backup directory and confirmation.
Optional AI rules are local reviewed files only; no cloud model or automatic rule downloads.
"@, [Text.UTF8Encoding]::new($false))

$hashes = [ordered]@{}
foreach ($file in Get-ChildItem -LiteralPath $stage -File -Recurse | Sort-Object FullName) {
    $relative = $file.FullName.Substring($stage.Length + 1).Replace('\', '/')
    $hashes[$relative] = (Get-FileHash -LiteralPath $file.FullName -Algorithm SHA256).Hash.ToLowerInvariant()
}
[IO.File]::WriteAllText((Join-Path $stage 'integrity.json'), ($hashes | ConvertTo-Json), [Text.UTF8Encoding]::new($false))

if (-not $SkipTests) {
    # Run the full suite once. LiveDesktop copies this build's staged assets
    # into isolated fixtures. Keep the TRX outside the files copied to dist.
    $discovery = Join-Path $results 'desktop-tests.txt'
    # Preserve non-ASCII xUnit theory arguments when Windows PowerShell
    # decodes the redirected UTF-8 output from the .NET CLI.
    $previousEncoding = [Console]::OutputEncoding
    try {
        [Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
        Invoke-Checked { dotnet test VigorGui/VigorGui.sln -c Release -m:1 --disable-build-servers --no-build --no-restore --nologo --list-tests | Set-Content -Encoding UTF8 -LiteralPath $discovery }
    } finally {
        [Console]::OutputEncoding = $previousEncoding
    }
    $previousUiPackage = $env:VIGOR_UI_PACKAGE_PATH
    $previousStandaloneCheck = $env:VIGOR_SELF_CONTAINED_CHECK
    try {
        $env:VIGOR_UI_PACKAGE_PATH = $stage
        $env:VIGOR_SELF_CONTAINED_CHECK = if ($SelfContained) { '1' } else { '0' }
        Invoke-Checked { dotnet test VigorGui/VigorGui.sln -c Release -m:1 --disable-build-servers --no-build --no-restore --nologo --results-directory $results --logger 'trx;LogFileName=desktop.trx' }
        Invoke-Checked { python scripts/verify_desktop_results.py (Join-Path $results 'desktop.trx') $discovery }
    } finally {
        $env:VIGOR_UI_PACKAGE_PATH = $previousUiPackage
        $env:VIGOR_SELF_CONTAINED_CHECK = $previousStandaloneCheck
    }
}

$distribution = Assert-WorkspacePath (Join-Path $workspace 'dist')
New-Item -ItemType Directory -Path $distribution -Force | Out-Null
# Keep operator vaults, settings and reports. Previous generated resource trees
# are moved into target rather than merged, so removed rules cannot linger.
foreach ($name in @('rules', 'data', 'engine', '.recovery')) {
    $old = Assert-WorkspacePath (Join-Path $distribution $name)
    if (Test-Path -LiteralPath $old) {
        $backup = Assert-WorkspacePath (Join-Path $workspace ('target/previous-' + $name + '-' + [Guid]::NewGuid().ToString('N')))
        Move-GeneratedItem $old $backup
    }
}
# Retire only known generated files from the previous flat package. Preserve
# all operator settings, vaults, reports and other files in dist.
foreach ($name in @('vigor_scanner.exe', 'VigorScanner.dll', 'VigorScanner.deps.json', 'VigorScanner.runtimeconfig.json', 'VigorGui.Core.dll')) {
    $old = Assert-WorkspacePath (Join-Path $distribution $name)
    if (Test-Path -LiteralPath $old) {
        $retired = Assert-WorkspacePath (Join-Path $workspace ('target/previous-' + [Guid]::NewGuid().ToString('N') + '-' + $name))
        Move-GeneratedItem $old $retired
    }
}
foreach ($item in Get-ChildItem -LiteralPath $stage -Force) {
    $destination = Assert-WorkspacePath (Join-Path $distribution $item.Name)
    Copy-Item -LiteralPath $item.FullName -Destination $destination -Recurse -Force
}
foreach ($entry in $hashes.GetEnumerator()) {
    $path = Assert-WorkspacePath (Join-Path $distribution $entry.Key)
    if ((Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant() -ne $entry.Value) { throw "Package verification failed: $($entry.Key)" }
}
$installedManifest = Assert-WorkspacePath (Join-Path $distribution 'integrity.json')
if ((Get-FileHash -LiteralPath $installedManifest -Algorithm SHA256).Hash -ne (Get-FileHash -LiteralPath (Join-Path $stage 'integrity.json') -Algorithm SHA256).Hash) {
    throw 'Installed integrity manifest differs from the tested package.'
}
if ($SelfContained) {
    Invoke-Checked { python scripts/verify_self_contained.py (Join-Path $distribution 'VigorScanner.exe') }
}
Write-Output "Portable package verified: $distribution\VigorScanner.exe"
Write-Output $runtimeNote
