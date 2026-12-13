"""Regression tests for the packaged desktop release result check."""
from io import StringIO
import unittest

from verify_desktop_results import REQUIRED_WORKFLOWS, verify


def report(names, *, outcome='Completed', result='Passed', total=None):
    rows = ''.join(f'<UnitTestResult testName="VigorGui.Tests.{name}" outcome="{result}"/>'
                   for name in names)
    count = len(names)
    return StringIO(f'<TestRun xmlns="http://microsoft.com/schemas/VisualStudio/TeamTest/2010">'
                    f'<Results>{rows}</Results><ResultSummary outcome="{outcome}">'
                    f'<Counters total="{count if total is None else total}" executed="{count}" '
                    f'passed="{count}"/></ResultSummary></TestRun>')


class DesktopResultsTests(unittest.TestCase):
    def test_completed_run_includes_additional_tests(self):
        names = REQUIRED_WORKFLOWS | {'ReportExportTests.StreamedLargeExportMatchesRenderedHtmlWithLowerManagedAllocation'}
        listing = ['The following Tests are available:'] + ['    VigorGui.Tests.' + name for name in names]
        self.assertEqual(len(names), verify(report(names), reversed(listing)))

    def test_passing_workflows_do_not_hide_a_filtered_or_duplicated_theory_case(self):
        names = sorted(REQUIRED_WORKFLOWS) + ['Reports.Label(English)', 'Reports.Label(Русский)']
        listing = ['    VigorGui.Tests.' + name for name in names]
        for selected in [names[:-1], names[:-1] + [names[-2]], names + ['Extra.Test']]:
            with self.subTest(selected=selected), self.assertRaisesRegex(ValueError, 'discovery'):
                verify(report(selected), listing)
        with self.assertRaisesRegex(ValueError, 'discovery'):
            verify(report(names), [])

    def test_no_discovery_or_incomplete_run_cannot_publish(self):
        for source in [report([]), report(REQUIRED_WORKFLOWS, outcome='Aborted'),
                       report(REQUIRED_WORKFLOWS, total=len(REQUIRED_WORKFLOWS) + 1),
                       report(REQUIRED_WORKFLOWS, result='NotExecuted')]:
            with self.subTest(source=source), self.assertRaises(ValueError):
                verify(source)

    def test_another_passing_test_cannot_replace_a_live_workflow(self):
        names = sorted(REQUIRED_WORKFLOWS)
        missing = names.pop()
        names.append(names[0])
        with self.assertRaises(ValueError) as failure:
            verify(report(names))
        self.assertIn(missing, str(failure.exception))


if __name__ == '__main__':
    unittest.main()
