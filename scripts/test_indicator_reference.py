"""Check reference links and execute its inert Rust examples without source files.

Run from any directory with Python, Cargo and rustc available. All generated
artifacts and tool caches stay under the workspace; no network access is needed
once the project's Rust dependencies are cached.
"""

import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
from uuid import uuid4
from urllib.parse import unquote, urlsplit


ROOT = Path(__file__).resolve().parent.parent
REFERENCE = ROOT / "docs/research/INDICATOR_EXPLANATIONS.md"


def workspace_path(path):
    resolved = path.resolve()
    if not resolved.is_relative_to(ROOT):
        raise ValueError(f"Generated path escapes workspace: {path}")
    return resolved


def check_links(document):
    links = re.findall(r"(?<!!)\[[^\]\n]+\]\(([^\s)]+)\)", document)
    checked = 0
    for link in links:
        parts = urlsplit(link)
        if parts.scheme or parts.netloc or not parts.path:
            continue
        target = workspace_path(REFERENCE.parent / unquote(parts.path))
        if not target.is_file():
            raise ValueError(f"Missing local reference: {link}")
        checked += 1
    used = set(re.findall(r"\[(S\d+)\]", document))
    defined = re.findall(r"^\| (S\d+) \|", document, re.MULTILINE)
    if len(defined) != len(set(defined)) or used != set(defined):
        raise ValueError("Source references must have unique definitions and be used")
    print(f"Reference links: {checked} local targets, {len(defined)} sources passed.", flush=True)


def rust_examples(document):
    examples = []
    fence = None
    current = []
    for line in document.splitlines():
        if line.startswith("```"):
            if fence is None:
                fence = line[3:].strip()
                current = []
            elif line.strip() == "```":
                if fence == "rust":
                    examples.append("\n".join(current))
                fence = None
            else:
                raise ValueError("Unexpected nested code fence")
        elif fence is not None:
            current.append(line)
    if fence is not None:
        raise ValueError("Unclosed code fence")
    if not examples or any(not example.strip() for example in examples):
        raise ValueError("Expected nonempty Rust reference examples")
    # Each fence must define a runnable test rather than silently compiling a
    # function the harness never calls. rustc supplies the authoritative parse.
    for example in examples:
        if not re.search(r"#\[test\]\s*fn\s+\w+\s*\(", example):
            raise ValueError("Each Rust example must contain a #[test] function")
    return examples


def main():
    document = REFERENCE.read_text(encoding="utf-8")
    check_links(document)
    examples = rust_examples(document)
    temporary_root = workspace_path(ROOT / "target/test-fixtures")
    temporary_root.mkdir(parents=True, exist_ok=True)
    cache = workspace_path(ROOT / "target/cargo-home")
    scratch = workspace_path(ROOT / "target/tmp")
    scratch.mkdir(parents=True, exist_ok=True)
    environment = os.environ.copy()
    environment.update({
        "CARGO_HOME": str(cache),
        "CARGO_TARGET_DIR": str(workspace_path(ROOT / "target")),
        "CARGO_NET_OFFLINE": "true",
        "CARGO_BUILD_JOBS": "1",
        "RUST_TEST_THREADS": "1",
        "TEMP": str(scratch),
        "TMP": str(scratch),
        "TMPDIR": str(scratch),
    })
    build = subprocess.run(
        ["cargo", "build", "--lib", "-j", "1", "--message-format=json-render-diagnostics"],
        cwd=ROOT, env=environment, text=True, encoding="utf-8",
        stdout=subprocess.PIPE, check=True, timeout=300,
    )
    artifacts = []
    for line in build.stdout.splitlines():
        item = json.loads(line)
        if (item.get("reason") == "compiler-artifact"
                and item.get("target", {}).get("name") == "vigor_scanner"
                and "lib" in item["target"].get("kind", [])):
            artifacts.extend(Path(name) for name in item["filenames"] if name.endswith(".rlib"))
    if len(artifacts) != 1:
        raise ValueError("Cargo did not return one scanner library artifact")
    library = artifacts[0]
    # Private mkdtemp Windows ACLs can exclude a restricted build token.
    # Inherit this workspace's ACL for these inert test artifacts.
    directory = workspace_path(temporary_root / f"indicator-reference-{uuid4().hex}")
    directory.mkdir()
    try:
        executable = directory / ("reference_tests.exe" if os.name == "nt" else "reference_tests")
        subprocess.run(
            ["rustc", "--edition=2024", "--test", "-D", "warnings", "-C", "codegen-units=1",
             "--crate-name", "vigor_indicator_reference",
             "--extern", f"vigor_scanner={library}", "-L", f"dependency={library.parent / 'deps'}",
             "-L", f"dependency={library.parent}", "-o", str(executable), "-"],
            cwd=ROOT, env=environment, input="\n\n".join(examples),
            text=True, encoding="utf-8", check=True, timeout=120,
        )
        subprocess.run(
            [sys.executable, str(ROOT / "scripts/signature_hygiene.py"),
             "--binary", str(executable)],
            cwd=ROOT, env=environment, check=True, timeout=60,
        )
        subprocess.run(
            [str(executable), "--test-threads=1"], cwd=ROOT, env=environment,
            check=True, timeout=60,
        )
    finally:
        shutil.rmtree(directory)
    print(f"Indicator reference: all {len(examples)} Rust examples passed.")


if __name__ == "__main__":
    main()
