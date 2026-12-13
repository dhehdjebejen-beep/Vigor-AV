"""Measure real CLI startup, scanning and JSON output on safe local fixtures."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import time


ROOT = Path(__file__).resolve().parent.parent


def workspace_path(value):
    path = (ROOT / value).resolve()
    if not path.is_relative_to(ROOT):
        raise ValueError("Benchmark paths must stay inside the workspace")
    return path


def run_engine(engine, directory, profile, environment=None, system_triage=False, database=None):
    arguments = [str(engine), "scan", str(directory), "--profile", profile,
                 "--threads", "2", "--json", "-", "--progress-json"]
    if system_triage:
        arguments.append("--system-triage")
    if database:
        arguments.extend(["--db", str(database)])
    started = time.perf_counter()
    process = subprocess.run(arguments, cwd=ROOT, env=environment, capture_output=True, timeout=60)
    elapsed = time.perf_counter() - started
    if process.returncode not in ((0, 1) if system_triage else (0,)):
        raise RuntimeError(process.stderr.decode("utf-8", errors="replace"))
    report = json.loads(process.stdout)
    summary = report["summary"]
    assert not report["cancelled"], "A cancelled benchmark cannot count as completed"
    progress = [json.loads(line) for line in process.stderr.splitlines() if line.startswith(b'{"type":"progress"')]
    assert progress, "The engine must emit measured progress"
    for field in ("scanned", "skipped", "errors", "bytes_scanned"):
        assert progress[-1][field] == summary[field], (field, progress[-1], summary)
    return report, {"wall_ms": round(elapsed * 1000, 3),
                    "files_per_second": round(summary["scanned"] / elapsed, 2),
                    "mib_per_second": round(summary["bytes_scanned"] / 1048576 / elapsed, 2),
                    "scan_files_per_second": round(summary["scanned"] / max(report["elapsed_ms"] / 1000, .001), 2),
                    "scan_ms": report["elapsed_ms"]}


def measure_triage(engines, fixture, iterations, database):
    directory = fixture / "system-triage"
    environment = os.environ.copy()
    for variable, relative in [("USERPROFILE", "profile"), ("LOCALAPPDATA", "profile/AppData/Local"),
                               ("APPDATA", "profile/AppData/Roaming"), ("ProgramData", "program-data"),
                               ("TEMP", "profile/AppData/Local/Temp"), ("TMP", "profile/AppData/Local/Temp")]:
        path = directory / relative
        path.mkdir(parents=True, exist_ok=True)
        environment[variable] = str(path)
    expected = []
    for relative in ["profile/Downloads/triage-probe.ps1", "profile/AppData/Local/Temp/probe.txt"]:
        path = directory / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"# ordinary synthetic comment\n")
        expected.append(path.resolve())
    ignored = []
    for relative in ["profile/AppData/Local/unrelated.txt", "profile/AppData/Roaming/unrelated.txt",
                     "profile/AppData/Local/Temp/Cache/probe.txt", "profile/Downloads/Code Cache/probe.ps1",
                     "profile/Downloads/GPUCache/probe.ps1", "profile/Downloads/node_modules/probe.js"]:
        path = directory / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(b"# ordinary synthetic comment\n")
        ignored.append(path.resolve())
    samples = {label: [] for label in engines}
    for _ in range(iterations):
        for label, engine in engines.items():
            report, sample = run_engine(engine, directory, "quick", environment, system_triage=True, database=database)
            scanned = {Path(file["path"]).resolve() for file in report["files"] if file["status"]["kind"] == "scanned"}
            assert all(path in scanned for path in expected), "Triage must inspect the staging fixtures"
            assert all(path not in scanned for path in ignored), "Triage must skip AppData roots and caches"
            # Real process/autorun targets can be locked or disappear. Retain
            # those counts explicitly instead of presenting them as clean.
            sample.update(report["summary"])
            samples[label].append(sample)
    return [{"case": "system-triage", "profile": "quick", "engine": label, "samples": values,
             "median_files_per_second": statistics.median(sample["files_per_second"] for sample in values)}
            for label, values in samples.items()]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--engine", default="dist/engine/vigor_scanner.exe")
    parser.add_argument("--baseline-engine", help="Alternate baseline/current runs on identical fixtures")
    parser.add_argument("--database", help="Include verified binary feed startup using this workspace-local .vdb")
    parser.add_argument("--min-files-per-second", type=float, default=0,
                        help="Require this current-engine median end-to-end rate for the 4 KiB corpus")
    parser.add_argument("--iterations", type=int, choices=range(1, 11), default=3)
    parser.add_argument("--system-triage", action="store_true", help="Also measure real process discovery with isolated staging folders")
    parser.add_argument("--output", default="target/fast-scan-performance.json")
    parser.add_argument("--profiles", nargs="+", default=["quick", "smart"], choices=["quick", "smart"])
    args = parser.parse_args()
    if args.min_files_per_second < 0:
        parser.error("--min-files-per-second must be nonnegative")
    database = workspace_path(args.database) if args.database else None
    engines = {"current": workspace_path(args.engine)}
    if args.baseline_engine:
        engines = {"baseline": workspace_path(args.baseline_engine), **engines}
    output = workspace_path(args.output)
    fixture = workspace_path("target/iteration17-benchmark")
    fixture.mkdir(parents=True, exist_ok=True)
    cases = [("small", 512, 4096, ".txt"), ("scripts", 64, 65536, ".ps1"), ("large", 16, 1048576, ".bin")]
    measurements = []
    for name, count, size, extension in cases:
        directory = fixture / name
        directory.mkdir(exist_ok=True)
        content = (b"# ordinary synthetic comment\n" * (size // 29 + 1))[:size]
        digest = hashlib.sha256(content).hexdigest()
        for index in range(count):
            path = directory / (str(index) + extension)
            if not path.exists():
                path.write_bytes(content)
            if path.read_bytes() != content:
                raise ValueError("Unexpected benchmark fixture contents: " + str(path))
        for profile in args.profiles:
            samples = {label: [] for label in engines}
            for _ in range(args.iterations):
                for label, engine in engines.items():
                    report, sample = run_engine(engine, directory, profile, database=database)
                    summary = report["summary"]
                    assert summary["scanned"] == count and summary["errors"] == 0 and summary["skipped"] == 0, summary
                    assert summary["bytes_scanned"] == count * size
                    assert all(file["hashes"]["sha256"] == digest and file["score"] == 0 for file in report["files"])
                    samples[label].append(sample)
            for label, values in samples.items():
                result = {"case": name, "profile": profile, "engine": label, "files": count, "bytes": count * size,
                          "samples": values, "median_files_per_second": statistics.median(sample["files_per_second"] for sample in values)}
                measurements.append(result)
                print(json.dumps(result), flush=True)
                if label == "current" and name == "small":
                    assert result["median_files_per_second"] >= args.min_files_per_second, result
    if args.system_triage:
        for result in measure_triage(engines, fixture, args.iterations, database):
            measurements.append(result)
            print(json.dumps(result), flush=True)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps({"engines": {label: str(engine) for label, engine in engines.items()},
                                 "database": str(database) if database else None,
                                 "measurements": measurements}, indent=2), encoding="utf-8")


if __name__ == "__main__":
    main()
