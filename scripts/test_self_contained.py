"""Package verifier regressions using inert bundle metadata, never executable code."""
import json
import struct
from io import BytesIO
import unittest
import zlib
from verify_self_contained import verify

# Independent fixture from the .NET apphost format, not the verifier constant.
APPHOST_MARKER = bytes.fromhex("8b1202b96a612038727b930214d7a03213f5b9e6efae3318ee3b2dce24b36aae")


def text(value):
    data = value.encode()
    if len(data) >= 128:
        raise ValueError("test string too long")
    return bytes([len(data)]) + data


def pe_headers(image):
    image[:2] = b"MZ"
    struct.pack_into("<I", image, 60, 128)
    struct.pack_into("<4sHH", image, 128, b"PE\0\0", 0x8664, 1)
    struct.pack_into("<H", image, 148, 240)
    struct.pack_into("<H", image, 152, 0x20B)
    struct.pack_into("<I", image, 260, 16)
    struct.pack_into("<III", image, 404, 0x1000, 512, 512)


def managed_image(component=False):
    image = bytearray(1024)
    pe_headers(image)
    struct.pack_into("<II", image, 376, 0x1000, 72)
    struct.pack_into("<II", image, 576, 0x1048, 28)
    struct.pack_into("<4sHHII", image, 584, b"RTR\0", 9, 1, 0x20 if component else 0, 1)
    if component:
        struct.pack_into("<III", image, 600, 116, 0x1080, 21)
        image[640:661] = b"VigorScanner.r2r.dll\0"
    else:
        struct.pack_into("<III", image, 600, 102, 0x1080, 12)
    return image


def bundle(frameworks=True, missing=False, compressed=False, marker_offset=16, linked=False, assemblies=None):
    stub = bytearray(marker_offset + 48)
    stub[marker_offset:marker_offset + 32] = APPHOST_MARKER
    names = ["coreclr.dll", "hostpolicy.dll", "System.Private.CoreLib.dll", "PresentationFramework.dll", "VigorScanner.dll", "VigorGui.Core.dll"]
    if linked:
        names = names[2:]
        # Inert PE32+ metadata describing the real singlefilehost's exports.
        # There are no executable instructions in this synthetic fixture.
        pe_headers(stub)
        struct.pack_into("<II", stub, 264, 0x1000, 256)
        struct.pack_into("<I", stub, 536, 3)
        struct.pack_into("<I", stub, 544, 0x1028)
        location = 564
        for index, name in enumerate((b"DotNetRuntimeInfo", b"g_CLREngineMetrics", b"g_dacTable")):
            struct.pack_into("<I", stub, 552 + 4 * index, 0x1000 + location - 512)
            stub[location:location + len(name) + 1] = name + b"\0"
            location += len(name) + 1
    if missing:
        names.remove("coreclr.dll")
    payloads = {name: b"x" for name in names}
    payloads.update({"VigorScanner.dll": managed_image(), "VigorGui.Core.dll": managed_image()})
    payloads.update(assemblies or {})
    options = {"includedFrameworks": [{"name": name} for name in ("Microsoft.NETCore.App", "Microsoft.WindowsDesktop.App")]}
    if not frameworks:
        options = {"framework": {"name": "Microsoft.NETCore.App"}}
    target = ".NETCoreApp,Version=v8.0/win-x64"
    dependencies = {"runtimeTarget": {"name": target}, "targets": {target: {
        "VigorScanner/0.1.0": {"runtime": {"VigorScanner.dll": {}}},
        "VigorGui.Core/0.1.0": {"runtime": {"VigorGui.Core.dll": {}}},
    }}}
    payloads["VigorScanner.deps.json"] = json.dumps(dependencies).encode()
    payloads["VigorScanner.runtimeconfig.json"] = json.dumps({"runtimeOptions": options}).encode()
    entries = []
    locations = {}
    for name, raw in payloads.items():
        data = raw
        if compressed and name.startswith("Vigor"):
            encoder = zlib.compressobj(wbits=-15)
            data = encoder.compress(raw) + encoder.flush()
        kind = 1 if name.endswith(".dll") else 3 if name.endswith(".deps.json") else 4
        if kind in (3, 4):
            locations[kind] = (len(stub), len(raw))
        entries.append(struct.pack("<qqqB", len(stub), len(raw), len(data) if data != raw else 0, kind) + text(name))
        stub.extend(data)
    struct.pack_into("<Q", stub, marker_offset - 8, len(stub))
    metadata = struct.pack("<qqqqQ", *locations[3], *locations[4], 0)
    stub.extend(struct.pack("<IIi", 6, 0, len(entries)) + text("test") + metadata + b"".join(entries))
    return stub


class SelfContainedTests(unittest.TestCase):
    def test_host_locations_must_match_the_named_manifests(self):
        for compressed in (True, False):
            for field in range(4):
                with self.subTest(compressed=compressed, field=field):
                    data = bundle(compressed=compressed)
                    header = struct.unpack_from("<Q", data, 8)[0]
                    position = header + 12 + len(text("test")) + field * 8
                    data[position] ^= 1
                    with self.assertRaisesRegex(ValueError, "host location"):
                        verify(BytesIO(data))

    def test_both_manifests_require_their_names_and_types(self):
        for name in ("VigorScanner.deps.json", "VigorScanner.runtimeconfig.json"):
            for field in (-1, 1):
                with self.subTest(name=name, field=field):
                    data = bundle()
                    data[data.index(text(name)) + field] = 0
                    with self.assertRaisesRegex(ValueError, "manifest"):
                        verify(BytesIO(data))

    def test_dependency_manifest_must_describe_both_desktop_assemblies_for_win_x64(self):
        for original, replacement in ((b"win-x64", b"win-x86"), (b"VigorScanner.dll", b"OtherScanner.dll"),
                                      (b"VigorGui.Core.dll", b"OtherGui.Core.dll")):
            with self.subTest(original=original):
                data = bundle()
                offset = data.index(original)
                data[offset:offset + len(original)] = replacement
                with self.assertRaisesRegex(ValueError, "dependency manifest"):
                    verify(BytesIO(data))

    def test_metadata_read_is_bounded_before_decompression(self):
        for name, field in (("VigorScanner.deps.json", 1), ("VigorScanner.runtimeconfig.json", 3)):
            with self.subTest(name=name):
                data = bundle(compressed=True)
                header = struct.unpack_from("<Q", data, 8)[0]
                struct.pack_into("<q", data, header + 12 + len(text("test")) + field * 8, 2**31)
                struct.pack_into("<q", data, data.index(text(name)) - 17, 2**31)
                with self.assertRaisesRegex(ValueError, "exceeds budget"):
                    verify(BytesIO(data))

    def test_ready_to_run_requires_the_referenced_composite(self):
        assemblies = {name: managed_image(True) for name in ("VigorScanner.dll", "VigorGui.Core.dll")}
        with self.assertRaisesRegex(ValueError, "composite image"):
            verify(BytesIO(bundle(assemblies=assemblies)))
        assemblies["VigorScanner.r2r.dll"] = managed_image(True)
        with self.assertRaisesRegex(ValueError, "composite image"):
            verify(BytesIO(bundle(assemblies=assemblies)))
        assemblies["VigorScanner.r2r.dll"] = managed_image() + bytes(3 * 1024 * 1024)
        for compressed in (True, False):
            result = verify(BytesIO(bundle(assemblies=assemblies, compressed=compressed)))
            self.assertTrue(result["ready_to_run"])
        assemblies["VigorGui.Core.dll"][640] ^= 1
        with self.assertRaisesRegex(ValueError, "composite owner"):
            verify(BytesIO(bundle(assemblies=assemblies)))

    def test_ready_to_run_requires_valid_headers_in_both_assemblies(self):
        for name in ("VigorScanner.dll", "VigorGui.Core.dll"):
            for field in (132, 260, 376, 576, 584, 596, 600, 608):
                with self.subTest(name=name, field=field):
                    image = managed_image()
                    struct.pack_into("<I", image, field, 0)
                    with self.assertRaises(ValueError):
                        verify(BytesIO(bundle(assemblies={name: image}, compressed=True)))

    def test_ready_to_run_checks_entry_kind_and_bounded_decompression(self):
        for field, value, fmt in ((-1, 0, "<B"), (-17, 700, "<q"), (-17, 1025, "<q"), (-17, 2**31, "<q")):
            data = bundle(compressed=True)
            position = data.index(text("VigorScanner.dll"))
            struct.pack_into(fmt, data, position + field, value)
            with self.assertRaises(ValueError):
                verify(BytesIO(data))

    def test_ready_to_run_runtime_functions_must_fit_the_image_and_section(self):
        for address, length in ((0x11FC, 12), (0x1080, 13), (0xFFFFFFFF, 12)):
            with self.subTest(address=address, length=length):
                image = managed_image()
                struct.pack_into("<II", image, 604, address, length)
                with self.assertRaises(ValueError):
                    verify(BytesIO(bundle(assemblies={"VigorScanner.dll": image})))
        with self.assertRaisesRegex(ValueError, "exceeds the image"):
            verify(BytesIO(bundle(assemblies={"VigorGui.Core.dll": managed_image()[:641]})))

    def test_damaged_compressed_assembly_fails_verification(self):
        data = bundle(compressed=True)
        position = data.index(text("VigorGui.Core.dll"))
        offset = struct.unpack_from("<q", data, position - 25)[0]
        data[offset] = 0xFF
        with self.assertRaisesRegex(ValueError, "compressed assembly"):
            verify(BytesIO(data))

    def test_statically_linked_native_runtime_is_supported(self):
        data = bundle(linked=True, marker_offset=2048)
        self.assertEqual("linked", verify(BytesIO(data))["native_runtime"])
        name = data.index(b"DotNetRuntimeInfo")
        data[name] = ord("X")
        with self.assertRaisesRegex(ValueError, "native runtime missing"):
            verify(BytesIO(data))

    def test_large_native_apphost_and_chunk_boundaries_use_bounded_reads(self):
        class BoundedStream(BytesIO):
            def read(self, count=-1):
                if not 0 <= count <= 65536:
                    raise AssertionError("Verifier must use bounded reads")
                return super().read(count)

        for offset in (2 * 1024 * 1024 + 16, 65536 - 4, 65536 + 4, 65536 - 32):
            with self.subTest(marker_offset=offset):
                result = verify(BoundedStream(bundle(marker_offset=offset)))
                self.assertTrue(result["self_contained"])

    def test_unbundled_or_invalid_apphosts_are_rejected(self):
        data = bundle()
        struct.pack_into("<Q", data, 8, len(data) + 1)
        with self.assertRaisesRegex(ValueError, "no valid bundle header"):
            verify(BytesIO(data))
        struct.pack_into("<Q", data, 8, 0)
        with self.assertRaisesRegex(ValueError, "no valid bundle header"):
            verify(BytesIO(data))

    def test_actual_runtime_assets_and_included_frameworks_are_required(self):
        for compressed in (False, True):
            self.assertTrue(verify(BytesIO(bundle(compressed=compressed)))["self_contained"])
        for data in (bundle(frameworks=False), bundle(missing=True), bundle()[:-5], b"ordinary"):
            with self.assertRaises((ValueError, KeyError)):
                verify(BytesIO(data))


if __name__ == "__main__":
    unittest.main()
