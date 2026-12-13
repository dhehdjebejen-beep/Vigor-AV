"""Exercise source/binary indicator auditing with in-memory masked fixtures."""
from contextlib import redirect_stdout
from io import BytesIO, StringIO
import json
import unittest

from signature_hygiene import MASKED_INSTRUCTION_PROBES, audit_binaries, encoded, literals, risky


# Preserve the exact fixture spellings without storing active script fragments.
CASES = [bytes.fromhex(value).decode('ascii') for value in (
    '27496e76272b276f6b652d45787072657373696f6e27',
    '27496e7627202b20226f6b652d45787072657373696f6e22',
    '275c7836355c7837365c7836315c7836635c78323827',
    '275c75303036355c75303037365c75303036315c75303036635c753030323827',
    '247061796c6f61643d275c783439455820247465787427',
    '3c773a696e737472546578743e443c2f773a696e737472546578743e3c773a696e737472546578743e44454155544f20696e6572743c2f773a696e737472546578743e',
    '3c70617373776f7264456469742f3e3c7375626d6974207461726765743d2268747470733a2f2f6578616d706c652e746573742f222f3e',
    '5365742d4d70507265666572656e6365',
    '4164642d4d70507265666572656e6365',
    '3c52656c6174696f6e73686970205461726765744d6f64653d2245787465726e616c22205461726765743d2268747470733a2f2f6578616d706c652e746573742f222f3e',
    '3c3c202f555249202868747470733a2f2f6578616d706c652e746573742f29203e3e',
)]


class MemoryBinary:
    def __init__(self, data):
        self.data = data

    def open(self, mode):
        if mode != 'rb':
            raise AssertionError('The binary audit must remain read-only')
        return BytesIO(self.data)

    def __str__(self):
        return 'in-memory fixture'


class SignatureHygieneTests(unittest.TestCase):
    def test_obfuscated_indicators_are_checked_after_rust_literal_decoding(self):
        for value in CASES:
            for source in (json.dumps(value), 'r##"' + value + '"##'):
                with self.subTest(source_kind=source[:3], case=CASES.index(value)):
                    tokens = list(literals(source))
                    self.assertEqual(1, len(tokens))
                    self.assertEqual(value, tokens[0][3])
                    self.assertTrue(risky(tokens[0][3]))

    def test_unrelated_strings_and_stable_rule_ids_remain_allowed(self):
        for value in ("'ordinary'+'text'", r"const value='\x41';", r"bad='\xGG'",
                      "'ex'+'ample'", 'script.eval', 'script.invoke_expression', 'pdf.objects'):
            with self.subTest(value=value):
                self.assertFalse(risky(value))

    def test_comments_and_runtime_encoded_resources_are_not_source_indicators(self):
        for value in CASES:
            source = '// ' + value + '\n' + encoded(value)
            self.assertEqual([], list(literals(source)))

    def test_binary_audit_rejects_obfuscated_ascii_and_utf16_across_chunk_boundaries(self):
        for value in (CASES[0], CASES[2], CASES[5], *CASES[7:]):
            for encoding in ('ascii', 'utf-16le'):
                payload = value.upper().encode(encoding)
                binary = MemoryBinary(b'\xff' * (65536 - 4) + payload + b'\xfe')
                with self.subTest(case=CASES.index(value), encoding=encoding):
                    with self.assertRaisesRegex(SystemExit, 'Plaintext indicator probe found'):
                        audit_binaries([binary])

    def test_binary_audit_accepts_masked_resources(self):
        payload = b'\0'.join(bytes(byte ^ 0x5a for byte in value.encode('ascii')) for value in CASES)
        with redirect_stdout(StringIO()) as output:
            audit_binaries([MemoryBinary(payload)])
        self.assertIn('Compiled indicator probe audit passed', output.getvalue())

    def test_binary_instruction_fixture_requires_runtime_decoding(self):
        for index, values in enumerate(MASKED_INSTRUCTION_PROBES):
            encoded = bytes(values)
            decoded = bytes(value ^ 0x5a for value in encoded)
            for padding in (0, 65536 - 4):
                with self.subTest(probe=index, padding=padding):
                    with self.assertRaisesRegex(SystemExit, 'Plaintext indicator probe found'):
                        audit_binaries([MemoryBinary(b'\xff' * padding + decoded)])
            with redirect_stdout(StringIO()):
                audit_binaries([MemoryBinary(encoded)])


if __name__ == '__main__':
    unittest.main()
