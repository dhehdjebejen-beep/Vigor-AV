param(
    [string]$SourcePath = (Join-Path (Split-Path -Parent (Split-Path -Parent $PSScriptRoot)) 'Vigor-Rulepack-Studio\rules'),
    [switch]$RebuildOnly
)

$ErrorActionPreference = 'Stop'
$projectRoot = Split-Path -Parent $PSScriptRoot
$ruleRoot = Join-Path $projectRoot 'rules'
$studioRoot = Join-Path $ruleRoot 'studio'
$importedCount = 0
if (-not $RebuildOnly) {
    $resolvedSource = (Resolve-Path -LiteralPath $SourcePath).Path

    if (-not (Test-Path -LiteralPath $resolvedSource -PathType Container)) {
        throw "Rule source directory does not exist: $resolvedSource"
    }

    New-Item -ItemType Directory -Path $studioRoot -Force | Out-Null
    $ruleFiles = @(Get-ChildItem -LiteralPath $resolvedSource -File -Filter '*.yar' |
        Where-Object { $_.Extension -eq '.yar' } | Sort-Object Name)
    if ($ruleFiles.Count -eq 0) {
        throw "No .yar files found in $resolvedSource"
    }

    # Never silently include retired modules or delete unrelated local work.
    foreach ($local in Get-ChildItem -LiteralPath $studioRoot -File -Filter '*.yar') {
        if ($local.Name -notin $ruleFiles.Name) {
            throw "Retire the obsolete Studio module before syncing: $($local.Name)"
        }
    }
    foreach ($file in $ruleFiles) {
        Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $studioRoot $file.Name) -Force
    }

    $importedCount = $ruleFiles.Count
}

# Studio retired these five rules. Keep their stricter local variants outside
# the import directory and repair older two-signal versions on rebuild.
$localPath = Join-Path $ruleRoot 'local_phishing.yar'
$localSource = [IO.File]::ReadAllText($localPath)
$guarded = $localSource
foreach ($ruleName in @(
    'vigor_email_reply_to_sender_mismatch',
    'vigor_pdf_link_action_external_uri',
    'vigor_pdf_open_action_external_target',
    'vigor_pdf_form_submit_post_flag',
    'vigor_pdf_annotation_action_submit'
)) {
    $mail = $ruleName -eq 'vigor_email_reply_to_sender_mismatch'
    $third = if ($mail) { 'dmarc=fail' } else { 'verify your account' }
    $fourth = if ($mail) { 'verify your account' } else { 'password' }
    $start = '(?m)^rule ' + [regex]::Escape($ruleName) + '\b[^}]*?\$signal_b = "[^"\r\n]+" ascii nocase'
    $legacy = '(' + $start + ')\s*condition:\s*\$signal_a and \$signal_b(?=\s*})'
    $extra = '        $signal_c = "' + $third + '" ascii nocase' + "`n" +
             '        $signal_d = "' + $fourth + '" ascii nocase'
    $replacement = '$1' + "`n" + $extra + "`n" + '    condition:' + "`n" + '        all of them'
    $guarded = [regex]::Replace($guarded, $legacy, $replacement)
    $expected = $start + '\s*\$signal_c = "' + $third + '" ascii nocase\s*\$signal_d = "' + $fourth + '" ascii nocase\s*condition:\s*all of them\s*}'
    if ($guarded -cnotmatch $expected) {
        throw "Could not apply the phishing false-positive guardrail to $ruleName."
    }
}
if ($guarded -cne $localSource) {
    [IO.File]::WriteAllText($localPath, $guarded, [Text.UTF8Encoding]::new($false))
}

# Keep ordinary protection re-enables and inventory checks from matching.
$evasionPath = Join-Path $studioRoot 'evasion_antidebug.yar'
if (Test-Path -LiteralPath $evasionPath -PathType Leaf) {
    $original = [IO.File]::ReadAllText($evasionPath)
    $evasion = $original
    $signals = @{
        vigor_defender_realtime_disable = @('-DisableRealtimeMonitoring', '$true')
        vigor_virtual_machine_environment_checks = @('VirtualBox', 'IsDebuggerPresent')
    }
    foreach ($ruleName in $signals.Keys) {
        $second, $third = $signals[$ruleName]
        $start = '(?m)^rule ' + $ruleName + '\b[^}]*?\$signal_b = "' + [regex]::Escape($second) + '" ascii nocase'
        $legacy = '(' + $start + ')\s*condition:\s*\$signal_a and \$signal_b(?=\s*})'
        $replacement = '$1' + "`n" + '        $signal_c = "' + $third + '" ascii nocase' + "`n" +
                       '    condition:' + "`n" + '        $signal_a and $signal_b and $signal_c'
        $evasion = [regex]::Replace($evasion, $legacy, $replacement)
        $expected = $start + '\s*\$signal_c = "' + [regex]::Escape($third) + '" ascii nocase\s*condition:\s*\$signal_a and \$signal_b and \$signal_c\s*}'
        if ($evasion -cnotmatch $expected) {
            throw "Could not apply the false-positive guardrail to $ruleName."
        }
    }

    # Timing imports alone are evidence only. Scoring needs corroboration.
    foreach ($ruleName in @('vigor_timing_sleep_measurement', 'vigor_tickcount_sleep_evasion')) {
        $pattern = '(?m)(^rule ' + [regex]::Escape($ruleName) + '\b[^}]*?severity = ")\w+("[^}]*?severity_weight = )\d+'
        $updated = [regex]::Replace($evasion, $pattern, '${1}informational${2}0')
        if ($updated -cnotmatch ('(?m)^rule ' + $ruleName + '\b[^}]*severity = "informational"[^}]*severity_weight = 0\b')) {
            throw "Could not apply timing-import evidence calibration to $ruleName."
        }
        $evasion = $updated
    }
    if ($evasion -cne $original) {
        [IO.File]::WriteAllText($evasionPath, $evasion, [Text.UTF8Encoding]::new($false))
    }
} elseif (-not $RebuildOnly) {
    throw 'Studio import is missing evasion_antidebug.yar.'
}

# A library can decrypt data and construct a loader without loading a class.
# Keep Studio's DEX/APK header checks and require class resolution as well.
$androidPath = Join-Path $studioRoot 'android_dex.yar'
if (Test-Path -LiteralPath $androidPath -PathType Leaf) {
    $android = [IO.File]::ReadAllText($androidPath)
    $start = '(?ms)^rule vigor_android_dex_memory_cipher_loader\b(?:(?!^}).)*?\$signal_2 = "doFinal" ascii nocase'
    $condition = '\s*condition:\s*\(\$dex_035 at 0 [^\r\n]+\) and \$signal_0 and \$signal_1 and \$signal_2'
    $legacy = '(' + $start + ')(' + $condition + ')(?=\s*})'
    $replacement = '$1' + "`n" + '        $signal_3 = "loadClass" ascii nocase$2 and $signal_3'
    $updated = [regex]::Replace($android, $legacy, $replacement)
    $expected = $start + '\s*\$signal_3 = "loadClass" ascii nocase' + $condition + ' and \$signal_3\s*}'
    if ($updated -cnotmatch $expected) {
        throw 'Could not apply the Android class-loading guardrail.'
    }
    if ($updated -cne $android) {
        [IO.File]::WriteAllText($androidPath, $updated, [Text.UTF8Encoding]::new($false))
    }
} elseif (-not $RebuildOnly) {
    throw 'Studio import is missing android_dex.yar.'
}

$allRules = Get-ChildItem -LiteralPath $ruleRoot -Recurse -File |
    Where-Object {
        $_.Extension.ToLowerInvariant() -in '.yar', '.yara', '.rule' -and
        -not $_.FullName.StartsWith((Join-Path $ruleRoot 'yara_forge') + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)
    } |
    Sort-Object FullName
$content = [System.Collections.Generic.List[byte]]::new()
$names = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal)
foreach ($file in $allRules) {
    # Normalize CRLF checkouts so rebuilds are byte-identical.
    $source = [IO.File]::ReadAllText($file.FullName).Replace("`r`n", "`n")
    foreach ($match in [regex]::Matches($source, '(?m)^\s*(?:(?:private|global)\s+)*rule\s+(\w+)')) {
        if (-not $names.Add($match.Groups[1].Value)) {
            throw "Duplicate rule $($match.Groups[1].Value) in $($file.Name)"
        }
    }
    [byte[]]$bytes = [Text.Encoding]::UTF8.GetBytes($source)
    $content.AddRange($bytes)
    $content.Add(10)
}

[byte[]]$encoded = foreach ($byte in $content) { [byte]($byte -bxor 0x5A) }
[System.IO.File]::WriteAllBytes((Join-Path $ruleRoot 'builtin.pack.xor'), $encoded)
Write-Output "Imported $importedCount modular files and encoded $($names.Count) rules from $($allRules.Count) sources."
