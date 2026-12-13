"""Match one complete Cargo test run to the audited native test listings."""
from collections import Counter
import json
from pathlib import Path
import re
import sys


def verify(launches, output):
    if not launches or not all(row['ok'] for row in launches):
        raise ValueError('Missing or failed test executable checks')
    expected = Counter(line.removesuffix(': test') for row in launches
                       for line in row['listing'].splitlines() if line.endswith(': test'))
    passed = Counter()
    summaries = 0
    total = 0
    # Stable libtest's pretty format includes both the per-case outcomes and
    # totals. Cargo also runs rustdoc cases which have no native --list entry.
    for line in output.splitlines():
        if line.startswith('test result:'):
            summary = re.match(r'test result: ok\. (\d+) passed; 0 failed; 0 ignored; '
                               r'0 measured; 0 filtered out;', line)
            if not summary:
                raise ValueError(f'Incomplete Rust test run: {line}')
            summaries += 1
            total += int(summary[1])
        elif line.startswith('test ') and line.endswith(' ... ok'):
            passed[line[5:-7]] += 1
    if not expected or summaries < len(launches) or total != passed.total():
        raise ValueError('Rust test summaries are missing or inconsistent')
    missing = expected - passed
    if missing:
        raise ValueError(f'Missing Rust tests: {list(missing)[:5]!r}')
    extra = passed - expected
    if not extra or any(not re.search(r'\.rs - .*\(line \d+\)', name) for name in extra):
        raise ValueError(f'Expected documentation tests after the native tests, got {list(extra)[:5]!r}')
    return total


if __name__ == '__main__':
    try:
        listings = json.loads(Path(sys.argv[1]).read_text(encoding='utf-8'))
        # Tee-Object uses UTF-16 on Windows PowerShell and UTF-8 on PowerShell 7.
        log = Path(sys.argv[2]).read_bytes()
        count = verify(listings, log.decode('utf-16' if log.startswith(b'\xff\xfe') else 'utf-8-sig'))
    except (OSError, KeyError, TypeError, ValueError) as error:
        sys.exit(f'Rust verification failed: {error}')
    print(f'All {count} Rust tests passed, including every listed test and the documentation tests.')
