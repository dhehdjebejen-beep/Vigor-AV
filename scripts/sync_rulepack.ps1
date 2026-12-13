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
    $ruleFiles = Get-ChildItem -LiteralPath $resolvedSource -File |
        Where-Object { $_.Extension.ToLowerInvariant() -in '.yar', '.yara', '.rule' } |
        Sort-Object Name
    if ($ruleFiles.Count -eq 0) {
        throw "No .yar, .yara, or .rule files found in $resolvedSource"
    }

    foreach ($file in $ruleFiles) {
        Copy-Item -LiteralPath $file.FullName -Destination (Join-Path $studioRoot $file.Name) -Force
    }

    $evasionPath = Join-Path $studioRoot 'evasion_antidebug.yar'
    $evasionSource = [System.IO.File]::ReadAllText($evasionPath)
    $evasionPattern = '(?s)(rule vigor_defender_realtime_disable\b.*?strings:.*?\$signal_b = "-DisableRealtimeMonitoring" ascii nocase\s*)(condition:\s*)\$signal_a and \$signal_b'
    $evasionReplacement = '$1        $signal_c = "$true" ascii nocase' + "`n" + '$2$signal_a and $signal_b and $signal_c'
    $evasionUpdated = [System.Text.RegularExpressions.Regex]::Replace($evasionSource, $evasionPattern, $evasionReplacement, 1)
    if ($evasionUpdated -eq $evasionSource) {
        throw 'Could not apply the protection re-enable false-positive guardrail.'
    }
    [System.IO.File]::WriteAllText($evasionPath, $evasionUpdated, [System.Text.UTF8Encoding]::new($false))

    $vmPattern = '(?s)(rule vigor_virtual_machine_environment_checks\b.*?strings:.*?\$signal_b = "VirtualBox" ascii nocase\s*)(condition:\s*)\$signal_a and \$signal_b'
    $vmReplacement = '$1        $signal_c = "IsDebuggerPresent" ascii nocase' + "`n" + '$2$signal_a and $signal_b and $signal_c'
    $vmUpdated = [System.Text.RegularExpressions.Regex]::Replace($evasionUpdated, $vmPattern, $vmReplacement, 1)
    if ($vmUpdated -eq $evasionUpdated) {
        throw 'Could not apply the virtual-machine inventory false-positive guardrail.'
    }
    [System.IO.File]::WriteAllText($evasionPath, $vmUpdated, [System.Text.UTF8Encoding]::new($false))

    $importedCount = $ruleFiles.Count
}

# A sender and reply address alone are ordinary mail. Keep the conservative
# local guardrail when refreshing from older Studio rule sources as well.
$emailPath = Join-Path $studioRoot 'email_phishing.yar'
$emailSource = [System.IO.File]::ReadAllText($emailPath)
$emailPattern = '(?s)(rule vigor_email_reply_to_sender_mismatch\b.*?strings:.*?\$signal_b = "From:" ascii nocase\s*)(condition:\s*)\$signal_a and \$signal_b'
$emailReplacement = '$1        $signal_c = "dmarc=fail" ascii nocase' + "`n" + '        $signal_d = "verify your account" ascii nocase' + "`n" + '$2all of them'
$emailUpdated = [System.Text.RegularExpressions.Regex]::Replace($emailSource, $emailPattern, $emailReplacement, 1)
if ($emailUpdated -eq $emailSource -and $emailSource -notmatch '(?s)rule vigor_email_reply_to_sender_mismatch\b[^}]*\$signal_d = "verify your account"') {
    throw 'Could not apply the ordinary-mail false-positive guardrail.'
}
[System.IO.File]::WriteAllText($emailPath, $emailUpdated, [System.Text.UTF8Encoding]::new($false))

# Ordinary hyperlinks, automatic web navigation and form flags need lures.
# Keep these local guardrails when importing an older Studio rule pack.
$pdfPath = Join-Path $studioRoot 'pdf_phishing.yar'
$pdfSource = [System.IO.File]::ReadAllText($pdfPath)
foreach ($ruleName in @('vigor_pdf_link_action_external_uri', 'vigor_pdf_open_action_external_target', 'vigor_pdf_form_submit_post_flag', 'vigor_pdf_annotation_action_submit')) {
    $escapedName = [System.Text.RegularExpressions.Regex]::Escape($ruleName)
    $pdfPattern = '(?s)(rule ' + $escapedName + '\b[^}]*?\$signal_b = "[^"]+" ascii nocase)\s*condition:\s*\$signal_a and \$signal_b'
    $pdfReplacement = '$1' + "`n" + '        $signal_c = "verify your account" ascii nocase' + "`n" + '        $signal_d = "password" ascii nocase' + "`n" + '    condition:' + "`n" + '        all of them'
    $pdfUpdated = [System.Text.RegularExpressions.Regex]::Replace($pdfSource, $pdfPattern, $pdfReplacement, 1)
    if ($pdfUpdated -eq $pdfSource -and $pdfSource -notmatch ('(?s)rule ' + $escapedName + '\b[^}]*\$signal_c = "verify your account"[^}]*\$signal_d = "password"[^}]*condition:\s*all of them')) {
        throw "Could not apply the ordinary-PDF navigation guardrail to $ruleName."
    }
    $pdfSource = $pdfUpdated
}
[System.IO.File]::WriteAllText($pdfPath, $pdfSource, [System.Text.UTF8Encoding]::new($false))

# Timing imports alone do not establish sleep evasion. Retain evidence, but
# require the structural/behavioral engines to establish a scored pattern.
# Keep this calibration when importing older Studio sources as well.
$timingPath = Join-Path $studioRoot 'evasion_antidebug.yar'
if (Test-Path -LiteralPath $timingPath -PathType Leaf) {
    $timingSource = [IO.File]::ReadAllText($timingPath)
    foreach ($ruleName in @('vigor_timing_sleep_measurement', 'vigor_tickcount_sleep_evasion')) {
        $pattern = '(?s)(rule ' + [regex]::Escape($ruleName) + '\b.*?severity = ")\w+(".*?severity_weight = )\d+'
        $updated = [regex]::Replace($timingSource, $pattern, '${1}informational${2}0', 1)
        if ($updated -eq $timingSource -and $timingSource -notmatch ('(?s)rule ' + $ruleName + '\b[^}]*severity = "informational"')) {
            throw "Could not apply timing-import evidence calibration to $ruleName."
        }
        $timingSource = $updated
    }
    [IO.File]::WriteAllText($timingPath, $timingSource, [Text.UTF8Encoding]::new($false))
}

$allRules = Get-ChildItem -LiteralPath $ruleRoot -Recurse -File |
    Where-Object {
        $_.Extension.ToLowerInvariant() -in '.yar', '.yara', '.rule' -and
        -not $_.FullName.StartsWith((Join-Path $ruleRoot 'yara_forge') + [System.IO.Path]::DirectorySeparatorChar, [System.StringComparison]::OrdinalIgnoreCase)
    } |
    Sort-Object FullName
$content = [System.Collections.Generic.List[byte]]::new()
foreach ($file in $allRules) {
    [byte[]]$bytes = [System.IO.File]::ReadAllBytes($file.FullName)
    $content.AddRange($bytes)
    $content.Add(10)
}

[byte[]]$encoded = foreach ($byte in $content) { [byte]($byte -bxor 0x5A) }
[System.IO.File]::WriteAllBytes((Join-Path $ruleRoot 'builtin.pack.xor'), $encoded)
Write-Output "Imported $importedCount modular files and encoded $($allRules.Count) sources."
