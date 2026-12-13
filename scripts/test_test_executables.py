"""Regressions for the native test-launch verification gate."""
from contextlib import contextmanager, redirect_stdout
from io import StringIO
import json
import subprocess
import shutil
import unittest
import uuid
from unittest.mock import patch

from verify_test_executables import ROOT, list_executable, main, test_executables, verify
from verify_rust_results import verify as verify_rust_results


@contextmanager
def gate_fixture():
    # Use an ordinary workspace directory. Python 3.14's private Windows temp
    # directory ACL excludes the restricted build token on this host.
    fixture_root = (ROOT / 'target/tmp').resolve()
    if not fixture_root.is_relative_to(ROOT.resolve()):
        raise ValueError('Gate fixtures must stay inside the workspace')
    directory = fixture_root / ('launch-gate-' + uuid.uuid4().hex)
    directory.mkdir(parents=True)
    try:
        yield directory
    finally:
        if directory.resolve().parent != fixture_root:
            raise ValueError('Refusing cleanup outside the gate fixture directory')
        shutil.rmtree(directory)


class ExecutableGateTests(unittest.TestCase):
    def test_passing_cargo_run_must_cover_discovery_and_documentation(self):
        listings = [{'ok': True, 'listing': 'alpha: test\nmodule::beta: test\n\n2 tests, 0 benchmarks\n'}]
        summary = 'test result: ok. {} passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.00s\n'
        native = 'test alpha ... ok\ntest module::beta ... ok\n' + summary.format(2)
        docs = 'test src/lib.rs - (line 7) - compile ... ok\n' + summary.format(1)
        self.assertEqual(3, verify_rust_results(listings, native + docs))
        for run in [native, native + docs.split('test result:')[0],
                    native.replace('module::beta', 'alpha') + docs,
                    native.replace('0 ignored', '1 ignored') + docs,
                    native + docs.replace('0 filtered out', '1 filtered out')]:
            with self.subTest(run=run), self.assertRaises(ValueError):
                verify_rust_results(listings, run)

    def test_artifacts_require_the_test_profile_and_are_deduplicated(self):
        target = ROOT / 'target'
        path = target / 'debug/deps/example.exe'
        artifact = {'reason': 'compiler-artifact', 'profile': {'test': True},
                    'executable': str(path)}
        messages = [artifact, artifact, {'reason': 'build-finished'},
                    dict(artifact, executable=None), dict(artifact, profile={'test': False})]
        self.assertEqual([path.resolve()], test_executables(messages, target))
        with self.assertRaisesRegex(ValueError, 'no test executables'):
            test_executables(messages[2:], target)
        with self.assertRaisesRegex(ValueError, 'outside the workspace target'):
            test_executables([dict(artifact, executable=str(ROOT / 'other.exe'))], target)

    def test_denied_launch_and_timeout_are_failures_without_retry_or_renaming(self):
        for error in [PermissionError(5, 'Access is denied'),
                      subprocess.TimeoutExpired(['example.exe', '--list'], 60)]:
            calls = []

            def denied(command, **options):
                calls.append((command, options))
                raise error

            result = list_executable(ROOT / 'target/example.exe', denied)
            self.assertFalse(result['ok'])
            self.assertIn('error', result)
            self.assertEqual(1, len(calls))
            self.assertEqual('--list', calls[0][0][-1])
            self.assertEqual(ROOT, calls[0][1]['cwd'])

    def test_malformed_cargo_artifacts_fail_with_actionable_errors(self):
        target = ROOT / 'target'
        artifact = {'reason': 'compiler-artifact', 'profile': {'test': True},
                    'executable': str(target / 'example.exe')}
        malformed = [None, [], 'compiler-artifact',
                     dict(artifact, profile=None), dict(artifact, profile=[]),
                     dict(artifact, profile={'test': 'true'}),
                     dict(artifact, target=None), dict(artifact, target={'kind': ['test']}),
                     dict(artifact, executable=[]), dict(artifact, executable=123),
                     dict(artifact, executable=''), dict(artifact, executable='bad\0path')]
        for message in malformed:
            with self.subTest(message=message), self.assertRaises(ValueError):
                test_executables([artifact, message], target)

    def test_success_requires_a_complete_rust_test_listing(self):
        for code, output, expected in [(0, b'test_name: test\n\n1 test, 0 benchmarks\n', True),
                                       (0, b'a::test: test\nb: benchmark\n\n1 test, 1 benchmark\n', True),
                                       (0, b'0 tests, 0 benchmarks\n', True),
                                       (1, b'1 test, 0 benchmarks\n', False),
                                       (0, b'1 test, 0 benchmarks\n', False),
                                       (0, b'a: test\n\n2 tests, 0 benchmarks\n', False),
                                       (0, b'a: test\na: test\n\n2 tests, 0 benchmarks\n', False),
                                       (0, b'a: test\n\n0 tests, 1 benchmark\n', False),
                                       (0, b'Usage: application\n0 tests, 0 benchmarks\n', False),
                                       (0, b'0 tests, 0 benchmarks\ntruncated', False),
                                       (0, b'', False),
                                       (0, b'Usage: application', False)]:
            result = list_executable(ROOT / 'target/example.exe',
                                     lambda *args, **kwargs: subprocess.CompletedProcess(
                                         args[0], code, output, b''))
            self.assertEqual(expected, result['ok'])

    def test_binary_audit_failure_is_recorded_and_other_harnesses_are_checked(self):
        paths = [ROOT / 'target/first.exe', ROOT / 'target/second.exe']
        with patch('verify_test_executables.audit_binaries',
                   side_effect=[SystemExit('Plaintext indicator probe found'), None]), \
             patch('verify_test_executables.list_executable',
                   return_value={'path': str(paths[1]), 'ok': True}) as launch, \
             redirect_stdout(StringIO()) as output:
            results = verify(paths)
        self.assertEqual([False, True], [result['ok'] for result in results])
        self.assertEqual('compiled indicator audit', results[0]['stage'])
        self.assertIn('FAIL indicator audit: first.exe', output.getvalue())
        self.assertIn('PASS --list: second.exe', output.getvalue())
        launch.assert_called_once_with(paths[1])

    def test_early_failures_replace_stale_success_evidence_and_record_the_stage(self):
        scenarios = [
            ('source indicator audit', SystemExit('unmasked fixture'), None),
            ('Cargo build', None, PermissionError(5, 'Access is denied')),
            ('Cargo build', None, subprocess.CompletedProcess([], 101, b'', b'')),
            ('Cargo artifact selection', None, subprocess.CompletedProcess([], 0, b'{}\n', b'')),
            ('Cargo artifact selection', None, subprocess.CompletedProcess([], 0, b'invalid json\n', b'')),
            ('Cargo artifact selection', None, subprocess.CompletedProcess([], 0, b'null\n', b'')),
            ('Cargo artifact selection', None, subprocess.CompletedProcess([], 0,
             b'{"reason":"compiler-artifact","profile":null}\n', b'')),
        ]
        for stage, audit_error, build in scenarios:
            with self.subTest(stage=stage, build=type(build).__name__), \
                 gate_fixture() as root:
                target = root / 'target'
                target.mkdir()
                evidence = target / 'test-executable-launches.json'
                evidence.write_text('[{"ok": true}]', encoding='utf-8')
                (root / 'BLOCKER_REPORT.md').write_text('stale success', encoding='utf-8')
                options = {'side_effect': build} if isinstance(build, OSError) else {'return_value': build}
                with patch('verify_test_executables.ROOT', root), \
                     patch('verify_test_executables.audit', side_effect=audit_error), \
                     patch('verify_test_executables.subprocess.run', **options) as run, \
                     patch('verify_test_executables.sys.stderr'), redirect_stdout(StringIO()):
                    self.assertNotEqual(0, main())
                self.assertEqual('[]\n', evidence.read_text(encoding='utf-8'))
                report = (root / 'BLOCKER_REPORT.md').read_text(encoding='utf-8')
                self.assertIn('Stage: ' + stage, report)
                self.assertNotIn('stale success', report)
                if audit_error:
                    run.assert_not_called()
                else:
                    run.assert_called_once()

    def test_completed_gate_replaces_prior_blockers_with_current_launch_results(self):
        for ok in [False, True]:
            with self.subTest(ok=ok), gate_fixture() as root:
                path = root / 'target/example.exe'
                artifact = {'reason': 'compiler-artifact', 'profile': {'test': True},
                            'executable': str(path)}
                result = {'path': str(path), 'ok': ok, 'error': 'denied'} if not ok else {'path': str(path), 'ok': True}
                build = subprocess.CompletedProcess([], 0, json.dumps(artifact).encode(), b'')
                with patch('verify_test_executables.ROOT', root), \
                     patch('verify_test_executables.audit'), \
                     patch('verify_test_executables.subprocess.run', return_value=build), \
                     patch('verify_test_executables.verify', return_value=[result]), \
                     redirect_stdout(StringIO()):
                    self.assertEqual(0 if ok else 1, main())
                evidence = json.loads((root / 'target/test-executable-launches.json').read_text(encoding='utf-8'))
                self.assertEqual([result], evidence)
                report = (root / 'BLOCKER_REPORT.md').read_text(encoding='utf-8')
                self.assertNotIn('verification incomplete', report)
                self.assertEqual(ok, 'No unresolved test-executable blockers.' in report)

    def test_grouped_modules_must_be_listed_by_their_own_suite(self):
        with gate_fixture() as root, patch('verify_test_executables.ROOT', root):
            artifacts, results = [], []
            for index, name in enumerate(['first', 'second']):
                suite = root / 'tests' / name
                suite.mkdir(parents=True)
                (suite / 'main.rs').touch()
                (suite / 'cases.rs').touch()
                path = str(root / 'target' / f'harness-{index}.exe')
                artifact = {'reason': 'compiler-artifact', 'profile': {'test': True},
                            'target': {'kind': ['test'], 'src_path': str(suite / 'main.rs')},
                            'executable': path}
                artifacts.append(json.dumps(artifact).encode())
                results.append({'ok': True, 'path': path, 'listing': 'cases::nested::works: test\n\n1 test, 0 benchmarks\n'})

            def run_gate(messages):
                build = subprocess.CompletedProcess([], 0, b'\n'.join(messages), b'')
                with patch('verify_test_executables.audit'), \
                     patch('verify_test_executables.subprocess.run', return_value=build), \
                     patch('verify_test_executables.verify', return_value=[dict(r) for r in results]), \
                     patch('verify_test_executables.sys.stderr'), redirect_stdout(StringIO()):
                    return main()

            self.assertEqual(0, run_gate(artifacts))
            self.assertNotEqual(0, run_gate(artifacts[:1]))
            self.assertIn('Cargo did not build', (root / 'BLOCKER_REPORT.md').read_text(encoding='utf-8'))
            (root / 'tests/second/extra.rs').touch()
            results[0]['listing'] = 'cases::works: test\nextra::works: test\n\n2 tests, 0 benchmarks\n'
            self.assertNotEqual(0, run_gate(artifacts))
            self.assertIn('second: extra.rs', (root / 'BLOCKER_REPORT.md').read_text(encoding='utf-8'))
            results[1]['listing'] = results[0]['listing']
            self.assertEqual(0, run_gate(artifacts))

    def test_interrupted_build_leaves_an_incomplete_report_instead_of_stale_success(self):
        with gate_fixture() as root:
            with patch('verify_test_executables.ROOT', root), \
                 patch('verify_test_executables.audit'), \
                 patch('verify_test_executables.subprocess.run', side_effect=KeyboardInterrupt), \
                 redirect_stdout(StringIO()), self.assertRaises(KeyboardInterrupt):
                main()
            self.assertEqual([], json.loads((root / 'target/test-executable-launches.json').read_text(encoding='utf-8')))
            report = (root / 'BLOCKER_REPORT.md').read_text(encoding='utf-8')
            self.assertIn('Stage: verification incomplete', report)
            self.assertNotIn('No unresolved test-executable blockers.', report)


if __name__ == '__main__':
    unittest.main()
