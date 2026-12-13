"""Require a complete, passing VSTest run with the release desktop workflows."""
from collections import Counter
from pathlib import Path
import sys
from xml.etree import ElementTree


# VSTest can exit successfully when discovery returns no tests. Check the
# individual results, including the regressions for the current QA findings.
REQUIRED_WORKFLOWS = {
    'WindowTests.ActualWpfWindowRendersFourModesAndCompletesASyntheticReadOnlyScan',
    'LiveExecutableTests.RealExecutableCompletesFirstLaunchScanVaultAndReportWorkflow',
    'BackendSprintTests.PackagedBackendHelpersExposeTheBuildAndRealNetworkSnapshotWithoutOpeningWindows',
    'VaultIntegrityTests.RealDesktopShowsCorruptPayloadAsAnErrorBeforeInspectionAndDisablesActions',
    'ReportExportTests.ExportNeverCreatesAMissingScanInput',
    'QaSecurityTests.LiveFullScanHonorsRootExclusionsAndReturnsToDashboardResults',
    'QaSecurityTests.LiveReadOnlySystemAuditRetainsAllDetailsAcrossLanguageChanges',
    'QaSecurityTests.LiveLanguageSwitchAndExplicitSaveRecoverAfterSettingsLock',
    'QaSecurityTests.LiveCustomRetryKeepsSameNamedDocumentsDistinctAfterMissingTargetReturns',
    'QaSecurityTests.LiveDeepScanSeparatesAccessIssuesFromInspectableFilesAndExportsBothLanguages',
    'QaSecurityTests.LiveVaultDeletionRequiresConfirmationAndLeavesRestoredDocumentIntact',
}


def verify(source, listing=None):
    run = ElementTree.parse(source)
    summary = run.find('{*}ResultSummary')
    if summary is None or summary.get('outcome') not in ('Completed', 'Passed'):
        raise ValueError('Desktop test run did not complete successfully')
    results = run.findall('{*}Results/{*}UnitTestResult')
    counters = summary.find('{*}Counters')
    if not results or counters is None or any(
            counters.get(key) != str(len(results)) for key in ('total', 'executed', 'passed')):
        raise ValueError('Desktop test totals do not match a complete, passing run')
    passed = Counter()
    for result in results:
        name = result.get('testName')
        if not name or result.get('outcome') != 'Passed':
            raise ValueError(f'Desktop test did not pass: {name}')
        passed[name.removeprefix('VigorGui.Tests.')] += 1
    missing = REQUIRED_WORKFLOWS - passed.keys()
    if missing:
        raise ValueError('Missing release workflows: ' + ', '.join(sorted(missing)))
    if listing is not None:
        # VSTest reports only selected cases in its TRX totals. Compare full
        # xUnit display names, including theory arguments, across both runs.
        prefix = 'VigorGui.Tests.'
        discovered = Counter(line.strip()[len(prefix):] for line in listing
                             if line.strip().startswith(prefix))
        if not discovered or discovered != passed:
            raise ValueError(f'Desktop results differ from discovery. '
                             f'Missing: {list(discovered - passed)[:5]!r}. '
                             f'Unexpected: {list(passed - discovered)[:5]!r}')
    return len(results)


if __name__ == '__main__':
    try:
        listing = Path(sys.argv[2]).read_text(encoding='utf-8-sig').splitlines() if len(sys.argv) > 2 else None
        count = verify(sys.argv[1], listing)
    except (OSError, ElementTree.ParseError, ValueError) as error:
        sys.exit(f'Desktop verification failed: {error}')
    print(f'All {count} desktop tests passed, including the required release workflows.')
