"""Verify the actual .NET single-file bundle, using bounded reads only."""
import argparse
import json
import struct
import zlib
from contextlib import nullcontext
from io import BytesIO
from pathlib import Path

# .NET apphost's bundle_marker_t signature (dotnet/runtime, bundle_marker.h).
SIGNATURE = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")
CHUNK_SIZE = 64 * 1024
MAX_STUB = 64 * 1024 * 1024
MAX_ASSEMBLY = 128 * 1024 * 1024
MAX_PE_PREFIX = 2 * 1024 * 1024
APP_ASSEMBLIES = ("VigorScanner.dll", "VigorGui.Core.dll")
COMPOSITE = "VigorScanner.r2r.dll"
DEPENDENCIES = "VigorScanner.deps.json"
CONFIGURATION = "VigorScanner.runtimeconfig.json"
COMPONENT_FLAG = 0x20
RUNTIME_FUNCTIONS = 102
OWNER_COMPOSITE_EXECUTABLE = 116


def bundle_header(source, size):
    # Native apphosts can exceed 1 MiB. Search in chunks, retaining both the
    # signature and its preceding offset when either crosses a chunk boundary.
    source.seek(0)
    remaining = min(size, MAX_STUB)
    previous = b""
    while remaining:
        chunk = source.read(min(remaining, CHUNK_SIZE))
        if not chunk:
            break
        remaining -= len(chunk)
        data = previous + chunk
        marker = data.find(SIGNATURE)
        if marker >= 8:
            header = struct.unpack_from("<Q", data, marker - 8)[0]
            if not 0 < header < size:
                raise ValueError("Apphost has no valid bundle header")
            return header
        previous = data[-(len(SIGNATURE) + 7):]
    raise ValueError("Single-file apphost marker missing within stub budget")


def pe_directory(source, size, index):
    """Return a PE32+ directory and its bounded section-relative reader."""
    def at(offset, count):
        if offset < 0 or offset + count > min(size, MAX_STUB):
            raise ValueError("Invalid PE metadata")
        source.seek(offset)
        data = source.read(count)
        if len(data) != count:
            raise ValueError("Truncated PE metadata")
        return data

    dos = at(0, 64)
    if dos[:2] != b"MZ":
        raise ValueError("Missing PE image")
    pe = struct.unpack_from("<I", dos, 60)[0]
    coff = at(pe, 24)
    if coff[:4] != b"PE\0\0" or struct.unpack_from("<H", coff, 4)[0] != 0x8664:
        raise ValueError("Expected a Windows x64 image")
    sections = struct.unpack_from("<H", coff, 6)[0]
    optional_size = struct.unpack_from("<H", coff, 20)[0]
    if not 0 < sections <= 96 or not 120 + 8 * index <= optional_size <= 4096:
        raise ValueError("Invalid PE header")
    optional = at(pe + 24, optional_size)
    if struct.unpack_from("<H", optional)[0] != 0x20B or struct.unpack_from("<I", optional, 108)[0] <= index:
        raise ValueError("Missing PE32+ directory")
    table = at(pe + 24 + optional_size, 40 * sections)

    def rva(value, length, *, validate_only=False):
        for position in range(0, len(table), 40):
            address, raw_size, raw_offset = struct.unpack_from("<III", table, position + 12)
            if address <= value and value + length <= address + raw_size:
                offset = raw_offset + value - address
                if offset + length > size:
                    raise ValueError("PE directory exceeds the image")
                return None if validate_only else at(offset, length)
        raise ValueError("PE metadata is outside a section")

    return (*struct.unpack_from("<II", optional, 112 + 8 * index), rva)


def has_linked_runtime(source, size):
    """Recognize the .NET singlefilehost's statically linked CoreCLR exports."""
    export_rva, export_size, rva = pe_directory(source, size, 0)
    if not export_rva or export_size < 40:
        return False

    directory = rva(export_rva, 40)
    count = struct.unpack_from("<I", directory, 24)[0]
    names_rva = struct.unpack_from("<I", directory, 32)[0]
    if count > 4096:
        raise ValueError("Native host export count exceeds budget")
    names = rva(names_rva, count * 4)
    exports = set()
    for position in range(0, len(names), 4):
        address = struct.unpack_from("<I", names, position)[0]
        name = bytearray()
        for index in range(256):
            byte = rva(address + index, 1)
            if byte == b"\0":
                break
            name.extend(byte)
        else:
            raise ValueError("Native host export name exceeds budget")
        exports.add(bytes(name))
    return {b"DotNetRuntimeInfo", b"g_CLREngineMetrics", b"g_dacTable"} <= exports


def assembly_prefix(source, entry):
    """Validate the entry length while retaining only the PE metadata region."""
    offset, length, compressed = entry
    if not 0 < length <= MAX_ASSEMBLY or compressed > MAX_ASSEMBLY:
        raise ValueError("Assembly exceeds budget or is empty")
    source.seek(offset)
    remaining = compressed or length
    decoder = zlib.decompressobj(-15) if compressed else None
    prefix = BytesIO()
    total = 0
    while remaining or (decoder and decoder.unconsumed_tail):
        block = decoder.unconsumed_tail if decoder else b""
        if not block:
            block = source.read(min(CHUNK_SIZE, remaining))
            if not block:
                raise ValueError("Truncated assembly")
            remaining -= len(block)
        try:
            data = decoder.decompress(block, CHUNK_SIZE) if decoder else block
        except zlib.error as error:
            raise ValueError("Invalid compressed assembly") from error
        total += len(data)
        if total > length or (decoder and decoder.unused_data):
            raise ValueError("Invalid assembly length")
        prefix.write(data[:MAX_PE_PREFIX - prefix.tell()])
    if total != length or (decoder and not decoder.eof):
        raise ValueError("Incomplete assembly")
    return prefix


def ready_to_run_component(source, entry):
    """Follow the CLI managed native header to the ReadyToRun section table."""
    image = assembly_prefix(source, entry)
    cli, size, rva = pe_directory(image, entry[1], 14)
    if not cli or size < 72:
        raise ValueError("Missing CLI header")
    address, length = struct.unpack_from("<II", rva(cli, 72), 64)
    if not address or not 28 <= length <= CHUNK_SIZE:
        raise ValueError("Missing ReadyToRun header")
    header = rva(address, length)
    signature, major, _, flags, count = struct.unpack_from("<4sHHII", header)
    if signature != b"RTR\0" or not major or length != 16 + 12 * count:
        raise ValueError("Invalid ReadyToRun header")
    sections = {kind: (start, size) for kind, start, size in struct.iter_unpack("<III", header[16:])}
    if len(sections) != count:
        raise ValueError("Duplicate ReadyToRun section")
    if flags & COMPONENT_FLAG:
        owner = COMPOSITE.encode() + b"\0"
        start, size = sections.get(OWNER_COMPOSITE_EXECUTABLE, (0, 0))
        if size != len(owner) or rva(start, size) != owner:
            raise ValueError("Invalid ReadyToRun composite owner")
        return True
    start, size = sections.get(RUNTIME_FUNCTIONS, (0, 0))
    if not start or not size or size % 12:
        raise ValueError("ReadyToRun runtime functions missing")
    rva(start, size, validate_only=True)
    return False


def read_manifest(source, name, entry, location):
    offset, length, compressed = entry
    if (offset, length) != location or not offset or not length:
        raise ValueError(f"Invalid host location for {name}")
    if max(length, compressed) > CHUNK_SIZE:
        raise ValueError(f"Bundle manifest exceeds budget: {name}")
    source.seek(offset)
    payload = source.read(compressed or length)
    if len(payload) != (compressed or length):
        raise ValueError(f"Truncated bundle manifest: {name}")
    if compressed:
        decoder = zlib.decompressobj(-15)
        try:
            payload = decoder.decompress(payload, length + 1)
        except zlib.error as error:
            raise ValueError(f"Invalid compressed manifest: {name}") from error
        if not decoder.eof or decoder.unconsumed_tail or decoder.unused_data or len(payload) != length:
            raise ValueError(f"Invalid compressed manifest: {name}")
    document = json.loads(payload)
    if not isinstance(document, dict):
        raise ValueError(f"Invalid bundle manifest: {name}")
    return document


def verify_dependencies(document):
    runtime = document.get("runtimeTarget")
    target = runtime.get("name") if isinstance(runtime, dict) else None
    targets = document.get("targets")
    if not isinstance(target, str) or not target.endswith("/win-x64") or not isinstance(targets, dict):
        raise ValueError("Invalid dependency manifest runtime target")
    packages = targets.get(target)
    if not isinstance(packages, dict):
        raise ValueError("Missing dependency manifest target")
    assemblies = set()
    for package in packages.values():
        assets = package.get("runtime", {}) if isinstance(package, dict) else None
        if not isinstance(assets, dict):
            raise ValueError("Invalid dependency manifest runtime assets")
        assemblies.update(assets)
    if not assemblies.issuperset(APP_ASSEMBLIES):
        raise ValueError("Application assemblies missing from dependency manifest")


def verify(path):
    with (nullcontext(path) if hasattr(path, "read") else Path(path).open("rb")) as source:
        size = source.seek(0, 2)

        def read(count):
            data = source.read(count)
            if len(data) != count:
                raise ValueError("Truncated bundle")
            return data

        def number(fmt):
            return struct.unpack(fmt, read(struct.calcsize(fmt)))[0]

        def string():
            length = 0
            for shift in range(0, 35, 7):
                byte = number("<B")
                length |= (byte & 127) << shift
                if not byte & 128:
                    if length > 16384:
                        raise ValueError("Bundle string exceeds budget")
                    return read(length).decode("utf-8")
            raise ValueError("Invalid bundle string")

        header = bundle_header(source, size)
        source.seek(header)
        major, minor, count = struct.unpack("<IIi", read(12))
        if major not in (2, 6) or count <= 0 or count > 4096:
            raise ValueError(f"Unsupported bundle header: {major}.{minor}, {count} files")
        string()  # bundle ID
        deps_offset, deps_length, config_offset, config_length, _ = struct.unpack("<qqqqQ", read(40))
        entries = {}
        for _ in range(count):
            offset, length = struct.unpack("<qq", read(16))
            compressed = number("<q") if major >= 6 else 0
            kind = number("<B")
            name = string()
            if (name == DEPENDENCIES and kind != 3) or (name == CONFIGURATION and kind != 4):
                raise ValueError("Invalid bundle manifest entry type")
            if name in (*APP_ASSEMBLIES, COMPOSITE) and kind != 1:
                raise ValueError("Invalid application assembly entry type")
            if name in entries or offset < 0 or length < 0 or compressed < 0 or offset + (compressed or length) > header:
                raise ValueError("Invalid or duplicate bundle entry")
            entries[name] = (offset, length, compressed)
        required = {"System.Private.CoreLib.dll", "PresentationFramework.dll", *APP_ASSEMBLIES}
        missing = required - entries.keys()
        if missing:
            raise ValueError("Standalone runtime assets missing: " + ", ".join(sorted(missing)))
        # Modern Windows singlefilehost links CoreCLR/hostpolicy into the PE;
        # older hosts bundle those DLLs. Both are self-contained deployments.
        linked = not {"coreclr.dll", "hostpolicy.dll"} <= entries.keys()
        if linked and not has_linked_runtime(source, header):
            raise ValueError("Standalone native runtime missing")
        if DEPENDENCIES not in entries or CONFIGURATION not in entries:
            raise ValueError("Missing dependency or runtime configuration manifest")
        dependencies = read_manifest(source, DEPENDENCIES, entries[DEPENDENCIES], (deps_offset, deps_length))
        verify_dependencies(dependencies)
        configuration = read_manifest(source, CONFIGURATION, entries[CONFIGURATION], (config_offset, config_length))
        options = configuration["runtimeOptions"]
        frameworks = {entry["name"] for entry in options.get("includedFrameworks", [])}
        if options.get("framework") or options.get("frameworks") or not {"Microsoft.NETCore.App", "Microsoft.WindowsDesktop.App"} <= frameworks:
            raise ValueError("Bundle still depends on an installed .NET desktop runtime")
        components = [ready_to_run_component(source, entries[name]) for name in APP_ASSEMBLIES]
        if any(components):
            if COMPOSITE not in entries or ready_to_run_component(source, entries[COMPOSITE]):
                raise ValueError("ReadyToRun composite image missing or invalid")
        return {"self_contained": True, "ready_to_run": True, "bundle_version": f"{major}.{minor}", "bundled_files": count,
                "native_runtime": "linked" if linked else "bundled", "included_frameworks": sorted(frameworks)}


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("executable", type=Path)
    args = parser.parse_args()
    print(json.dumps(verify(args.executable)))
