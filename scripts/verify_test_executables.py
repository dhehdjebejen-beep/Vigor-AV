"""Build and launch every Cargo test harness without executing test payloads.

The source audit alone cannot prove that Windows will start an executable.
Keep this gate ahead of the full suite, with one compiler worker and bounded,
serial --list invocations. Never alter antivirus settings or executable names.
"""
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from signature_hygiene import ROOT, audit, audit_binaries


def test_executables(messages, target, *, suites=None):
    """Use Cargo's test profile, distinguishing the CLI from its test harness."""
    executables = set()
    for message in messages:
        if not isinstance(message, dict):
            raise ValueError('Cargo message must be an object')
        if message.get('reason') != 'compiler-artifact':
            continue
        profile = message.get('profile')
        if not isinstance(profile, dict) or not isinstance(profile.get('test'), bool):
            raise ValueError('Cargo artifact has an invalid test profile')
        executable = message.get('executable')
        if not profile['test'] or executable is None:
            continue
        if not isinstance(executable, str) or not executable or '\0' in executable:
            raise ValueError('Cargo test executable must be a nonempty path string')
        path = Path(executable).resolve()
        if not path.is_relative_to(target.resolve()):
            raise ValueError(f'Test executable is outside the workspace target: {path}')
        metadata = message.get('target', {})
        if not isinstance(metadata, dict):
            raise ValueError('Cargo artifact has invalid target metadata')
        if metadata.get('kind') == ['test']:
            source = metadata.get('src_path')
            if not isinstance(source, str) or not source or '\0' in source:
                raise ValueError('Cargo integration test has an invalid source path')
            if suites is not None:
                suites[Path(source)] = path
        executables.add(path)
    if not executables:
        raise ValueError('Cargo reported no test executables')
    return sorted(executables)


def valid_listing(output):
    """Require each declared test/benchmark to appear in the native listing."""
    lines = output.splitlines()
    while lines and not lines[-1].strip():
        lines.pop()
    if not lines:
        return False
    summary = re.fullmatch(r'(\d+) tests?, (\d+) benchmarks?', lines.pop())
    if summary is None:
        return False
    counts = {'test': 0, 'benchmark': 0}
    names = set()
    for line in lines:
        if not line:
            continue
        entry = re.fullmatch(r'(.+): (test|benchmark)', line)
        if entry is None or entry[1] in names:
            return False
        names.add(entry[1])
        counts[entry[2]] += 1
    return counts['test'] == int(summary[1]) and counts['benchmark'] == int(summary[2])


def list_executable(path, run=subprocess.run):
    try:
        result = run([str(path), '--list'], cwd=ROOT, capture_output=True,
                     timeout=60, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return {'path': str(path), 'ok': False, 'error': str(error)}
    output = result.stdout.decode('utf-8', errors='replace')
    valid = valid_listing(output)
    return {'path': str(path), 'ok': result.returncode == 0 and valid,
            'exit_code': result.returncode, 'listing': output,
            'stderr': result.stderr.decode('utf-8', errors='replace')}


def verify(paths):
    results = []
    for path in paths:
        # A probe failure is a masking defect, even if this host permits launch.
        try:
            audit_binaries([path])
        except (OSError, SystemExit) as error:
            results.append({'path': str(path), 'ok': False, 'error': str(error),
                            'stage': 'compiled indicator audit'})
            print(f'FAIL indicator audit: {path.name}: {error}', flush=True)
            continue
        result = list_executable(path)
        results.append(result)
        print(f"{'PASS' if result['ok'] else 'FAIL'} --list: {path.name}", flush=True)
    return results


def check_grouped_suites(suites, results):
    """Catch a missing `mod` declaration even if the remaining tests pass."""
    # Cargo supplies the entry point and executable together. Never infer the
    # suite from a hashed executable name or from an old file in target/.
    by_path = {Path(result['path']): result for result in results}
    for entry in sorted((ROOT / 'tests').glob('*/main.rs')):
        result = by_path.get(suites.get(entry))
        if result is None:
            results.append({'path': str(entry), 'ok': False, 'stage': 'suite discovery',
                            'error': 'Cargo did not build this integration suite'})
            continue
        if not result['ok']:
            continue  # Preserve the original audit or native launch error.
        modules = {line.split('::', 1)[0] for line in result['listing'].splitlines()
                   if '::' in line and line.endswith(': test')}
        missing = sorted(file.name for file in entry.parent.glob('*.rs')
                         if file != entry and file.stem not in modules)
        if missing:
            result.update(ok=False, stage='suite discovery',
                          error=f'No tests listed for {entry.parent.name}: {", ".join(missing)}')


def write_blocker_report(failures, evidence):
    """Record the current gate outcome, including failures before native launch."""
    report = ['# Test executable verification', '',
              'No antivirus settings were changed. Executables were not renamed.', '']
    if failures:
        report.extend(['The following checks remain unresolved. A Windows launch denial',
                       'alone does not establish its cause; compiled indicator failures',
                       'identify their probe only in XOR-masked form.', ''])
        for failure in failures:
            report.extend([f"- Stage: {failure.get('stage', 'native --list')}",
                           f"  File: `{failure.get('path', 'all Cargo test targets')}`",
                           f"  Failure: {failure.get('error') or failure.get('stderr') or 'Invalid test listing'}"])
    else:
        report.append('No unresolved test-executable blockers. Every current Cargo test')
        report.append('harness passed its compiled indicator audit and native `--list` check.')
    report.extend(['', f'Evidence: `{evidence.relative_to(ROOT)}`', '',
                   'This gate does not establish that the full test suite or desktop release passed.', ''])
    (ROOT / 'BLOCKER_REPORT.md').write_text('\n'.join(report), encoding='utf-8')


def main():
    target = ROOT / 'target'
    target.mkdir(exist_ok=True)
    temporary = target / 'tmp'
    temporary.mkdir(exist_ok=True)
    environment = dict(os.environ, CARGO_HOME=str(target / 'cargo-home'),
                       CARGO_TARGET_DIR=str(target), TEMP=str(temporary), TMP=str(temporary))
    evidence = target / 'test-executable-launches.json'
    # Replace prior evidence before starting: an interrupted/failed build must
    # never leave an earlier successful launch list looking like this run.
    evidence.write_text('[]\n', encoding='utf-8')
    write_blocker_report([{'stage': 'verification incomplete',
                           'error': 'Gate started; no completed result is available for this run.'}], evidence)
    try:
        audit()
    except (OSError, SystemExit, ValueError) as error:
        write_blocker_report([{'stage': 'source indicator audit', 'error': str(error)}], evidence)
        print(f'Source indicator audit failed: {error}', file=sys.stderr)
        return 1
    print('Building all test harnesses with one Cargo worker...', flush=True)
    try:
        build = subprocess.run(['cargo', 'test', '-j', '1', '--no-run', '--message-format=json'],
                               cwd=ROOT, env=environment, capture_output=True, check=False)
    except OSError as error:
        write_blocker_report([{'stage': 'Cargo build', 'error': str(error)}], evidence)
        print(f'Cannot launch Cargo: {error}', file=sys.stderr)
        return 1
    (target / 'test-executable-build.jsonl').write_bytes(build.stdout)
    (target / 'test-executable-build.log').write_bytes(build.stderr)
    if build.returncode:
        write_blocker_report([{'stage': 'Cargo build',
                               'error': f'Cargo exited with {build.returncode}; see target/test-executable-build.log and .jsonl'}], evidence)
        sys.stderr.buffer.write(build.stderr)
        return build.returncode
    try:
        messages = [json.loads(line) for line in build.stdout.splitlines() if line.strip()]
        suites = {}
        paths = test_executables(messages, target, suites=suites)
    except (TypeError, ValueError) as error:
        write_blocker_report([{'stage': 'Cargo artifact selection', 'error': str(error)}], evidence)
        print(f'Cannot identify test harnesses: {error}', file=sys.stderr)
        return 1
    results = verify(paths)
    check_grouped_suites(suites, results)
    evidence.write_text(json.dumps(results, indent=2, ensure_ascii=False), encoding='utf-8')
    failed = [result for result in results if not result['ok']]
    write_blocker_report(failed, evidence)
    if failed:
        for result in failed:
            if result.get('stage') == 'suite discovery':
                print(f"FAIL {result['path']}: {result['error']}", file=sys.stderr)
        return 1
    print(f'All {len(results)} test executables launched with --list. Evidence: {evidence}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
