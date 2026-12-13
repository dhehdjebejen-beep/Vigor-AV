"""Audit/mask compiled Rust indicators; no files outside the repository are used.

Run with --apply after adding indicators, then cargo fmt/test. This intentionally
does not edit Rust match patterns, attributes, or format-macro syntax blindly.
The normal audit and binary probes are also exercised by integration tests.
"""
import argparse
import json
import re
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
# Complete inert instruction fixtures, kept masked even in this audit. Checking
# only textual APIs misses local XOR loops folded into instruction constants.
MASKED_INSTRUCTION_PROBES = (
    (63, 18, 209, 94, 127, 58, 90, 90, 90, 85, 95, 155, 146, 87, 217, 154, 91, 107, 154, 177, 172),
    (177, 90, 177, 90, 177, 90, 177, 90, 62, 251, 106, 90, 90, 90, 153),
    (99, 154, 47, 91, 202, 99, 154, 46, 91, 202, 153),
    (62, 251, 106, 90, 90, 90, 226, 80, 112, 90, 90, 139, 178, 107, 136, 155, 144, 93, 47, 163, 153),
    (62, 251, 106, 90, 90, 90, 227, 183, 226, 217, 122, 85, 147, 107, 136, 155, 144, 93, 47, 163, 153),
    (62, 251, 106, 90, 90, 90, 227, 133, 38, 29, 72, 173, 139, 107, 136, 155, 144, 93, 47, 163, 153),
    (62, 251, 106, 90, 90, 90, 227, 186, 38, 29, 72, 173, 131, 107, 136, 155, 144, 93, 47, 163, 153),
    (226, 91, 90, 90, 90, 223, 154, 46, 91, 202, 226, 88, 90, 90, 90, 217, 162, 89, 47, 91, 202, 153),
)
# Source-level indicator vocabulary. Rule IDs and prose are allowed only when
# they cannot constitute an executable/API signature. This list is deliberately
# broader than the binary probes below.
INDICATORS = re.compile(
    r"invoke-expression|\biex\b|downloadstring|downloadfile|invoke-webrequest|"
    r"encodedcommand|frombase64string|net\.webclient|start-process|"
    r"disabletaskmgr|disableregistrytools|disablecmd|"
    # Startup-registry fixtures need runtime decoding too, even when they
    # describe Windows defaults rather than a malicious replacement.
    r"userinit\.exe|currentversion\\+winlogon|exefile\\+shell\\+open\\+command|"
    r"vssadmin|delete shadows|wmic.*shadowcopy|bcdedit|wbadmin|"
    r"wscript\.shell|activexobject|scripting\.filesystemobject|"
    r"mimikatz|sekurlsa|lsass|amsi|etweventwrite|"
    r"mpp?reference|exclusionpath|disablerealtime|disablescript|wevtutil|clear-eventlog|"
    r"rundll32|regsvr32|mshta|bitsadmin|certutil|schtasks|"
    r"currentversion.*run|hkey_|\\\\run|"
    r"createremotethread|virtualalloc|virtualprotect|writeprocessmemory|"
    r"ntunmap|zwunmap|setthreadcontext|resumethread|queueuserapc|ntqueueapc|"
    r"ntcreatethread|ntcreatesection|ntmapview|ntprotectvirtual|"
    r"isdebuggerpresent|checkremotedebugger|ntqueryinformationprocess|ntsetinformationthread|"
    r"setwindowshook|getasynckeystate|getkeyboardstate|getkeystate|"
    r"java/lang/Runtime|getruntime|processbuilder|urlclassloader|"
    r"objectinputstream|readobject|xmldecoder|scriptenginemanager|class\.forname|defineclass|"
    r"javax/naming|ldap://|rmi://|jndi|"
    r"dexclassloader|inmemorydexclassloader|accessibilityservice|sendtextmessage|devicepolicy|"
    r"autoopen|document_open|workbook_open|vbproject|vbcomponents|"
    r"attachedtemplate|ddeauto|wscript|shell\.application|"
    r"eval\(|exec\(|os\.system|subprocess|base64\.b64decode|"
    r"string\.fromcharcode|powershell.*-(enc|nop|w\b)|"
    r"cmd\.exe|/bin/(sh|bash)|nc -[el]|/dev/tcp|"
    r"login data|local state|cookies|wallet\.dat|cryptunprotectdata|"
    r"stratum\+tcp|xmrig|upx[0-9!]|vmp[0-9]|aspack|themida|"
    r"xp_cmdshell|php://input|assert\(\$_|base64_decode|"
    r"password.{0,25}(verify|urgent)|verify your account|"
    # Active-document fixtures can trigger host AV even without an executable
    # payload. Decode complete navigation and DDE structures only in memory.
    r"/S\s*/GoTo[ER]\b|/(?:OpenAction|AA)\b.{0,160}/GoTo[ER]\b|"
    r"<ddeLink\b[^>]*\bddeService|"
    r"<passwordEdit\b.{0,256}<submit\b[^>]*\btarget\s*=\s*['\"]https?://|"
    # Relationship templates and PDF link fixtures remain active-document
    # structures even when their targets use reserved, inert test domains.
    r"\bTargetMode\s*=\s*['\"]|/URI\s*\(https?://",
    re.I,
)
CHAR = re.compile(r"(?:b)?'(?:\\u\{[0-9a-fA-F_]+\}|\\x[0-9a-fA-F]{2}|\\.|[^'\\\n])'")
RAW = re.compile(r'(b)?r(\#*)"')
NORMAL = re.compile(r'(b)?"')


def literals(source):
    """Yield (start,end,is_bytes,value) for Rust string tokens, ignoring comments."""
    i = 0
    while i < len(source):
        if source.startswith('//', i):
            end = source.find('\n', i)
            i = len(source) if end < 0 else end + 1
            continue
        if source.startswith('/*', i):
            depth = 1
            i += 2
            while i < len(source) and depth:
                if source.startswith('/*', i): depth += 1; i += 2
                elif source.startswith('*/', i): depth -= 1; i += 2
                else: i += 1
            continue
        char = CHAR.match(source, i)
        if char:
            i = char.end()
            continue
        raw = RAW.match(source, i)
        normal = NORMAL.match(source, i)
        if raw:
            end = source.find('"' + raw[2], raw.end())
            if end < 0: raise ValueError('unclosed raw literal')
            finish = end + 1 + len(raw[2])
            yield i, finish, bool(raw[1]), source[raw.end():end]
            i = finish
        elif normal:
            start = i
            i = normal.end()
            value = ''
            while source[i] != '"':
                if source[i] != '\\': value += source[i]; i += 1; continue
                i += 1
                escape = source[i]
                i += 1
                if escape == 'x': value += chr(int(source[i:i + 2], 16)); i += 2
                elif escape == 'u':
                    end = source.index('}', i)
                    value += chr(int(source[i + 1:end].replace('_', ''), 16)); i = end + 1
                elif escape in '\n\r':
                    while i < len(source) and source[i].isspace(): i += 1
                else: value += {'n': '\n', 'r': '\r', 't': '\t', '0': '\0', '\\': '\\', '"': '"', "'": "'"}[escape]
            i += 1
            yield start, i, bool(normal[1]), value
        else: i += 1


def risky(value):
    if re.fullmatch(r'(?:script|pe|java|office|dex|pdf|archive|disasm|apk|vigor|hash|db)[._][a-z0-9_.-]+', value):
        return False
    # Obfuscated test scripts can still trigger host AV when compiled verbatim.
    # Normalize only in memory for the audit; encoded() preserves the original
    # fixture bytes so parser/obfuscation coverage remains unchanged.
    decoded = re.sub(r'\\(?:x([0-9a-f]{2})|u([0-9a-f]{4}))',
                     lambda match: chr(int(match[1] or match[2], 16)), value, flags=re.I)
    joined = re.sub(r'''['"]\s*\+\s*['"]''', '', decoded)
    # Word field instructions may split an active command across adjacent XML
    # runs. Inspect their logical text while preserving fixture bytes in encoded().
    joined = re.sub(r'</(?:\w+:)?instrText>\s*<(?:\w+:)?instrText>', '', joined, flags=re.I)
    return bool(INDICATORS.search(value) or INDICATORS.search(joined))


def encoded(value, byte_string=False, library=False):
    data = value.encode('latin1' if byte_string else 'utf-8')
    macro = 'masked_bytes' if byte_string else 'masked'
    prefix = 'crate' if library else 'vigor_scanner'
    return prefix + '::' + macro + '!([' + ', '.join(str(byte ^ 0x5a) for byte in data) + '])'


def format_replacement(value, library):
    # Preserve all original formatting fields, but give literal chunks their
    # own positional arguments. Existing implicit/explicit argument positions
    # are shifted past these chunks; captured named fields stay unchanged.
    parts = re.split(r'(\{\{|\}\}|\{[^{}]*\})', value)
    chunks, fields = [], []
    for part in parts:
        if not part: continue
        if part.startswith('{') and part != '{{': fields.append(('field', part))
        else:
            chunks.append({'{{': '{', '}}': '}'}.get(part, part))
            fields.append(('chunk', len(chunks) - 1))
    fmt = ''
    implicit = 0
    for kind, part in fields:
        if kind == 'chunk': fmt += '{' + str(part) + '}'; continue
        key, sep, spec = part[1:-1].partition(':')
        if not key or key.isdecimal():
            position = int(key) if key else implicit
            if not key: implicit += 1
            key = str(position + len(chunks))
        if '*' in spec or '$' in spec: raise ValueError('dynamic width needs a manual format edit')
        fmt += '{' + key + (sep + spec if sep else '') + '}'
    return json.dumps(fmt, ensure_ascii=False) + ', ' + ', '.join(encoded(chunk, library=library) for chunk in chunks)


def audit(apply=False):
    failures = []
    changes = 0
    for folder in ('src', 'tests'):
        for path in (ROOT / folder).rglob('*.rs'):
            source = path.read_text(encoding='utf-8')
            replacements = []
            for start, end, byte_string, value in literals(source):
                # Rule source stays masked too. The shared synthetic atom
                # corpus lives in an external XOR resource, outside Rust code.
                fixture = re.search(r'\brule\s+\w+[^{}]*\{\{?\s*(?:meta|strings|condition)\s*:', value)
                if not (risky(value) or fixture): continue
                line = source.count('\n', 0, start) + 1
                failures.append(f'{path.relative_to(ROOT)}:{line}')
                if apply:
                    prefix = source[max(0, start - 60):start]
                    library = folder == 'src' and path.name != 'main.rs'
                    if re.search(r'(?:format|panic|println|print|eprintln|eprint)!\(\s*$', prefix) or re.search(r'(?:write|writeln)!\(\s*[^,\r\n]*,\s*$', prefix):
                        replacement = format_replacement(value, library)
                    else:
                        replacement = encoded(value, byte_string, library)
                    replacements.append((start, end, replacement))
            for start, end, replacement in reversed(replacements):
                source = source[:start] + replacement + source[end:]
            if replacements:
                path.write_text(source, encoding='utf-8', newline='\n')
                changes += len(replacements)
    if apply: print(f'Masked {changes} literals; compile and inspect pattern/constant contexts.')
    elif failures:
        print('\n'.join(failures))
        raise SystemExit(f'{len(failures)} unmasked indicator literals')
    else: print('Rust indicator literal audit passed.')


def audit_binaries(paths):
    probes = [text.encode('ascii') for text in (
        'invoke-expression', 'downloadstring', 'frombase64string',
        '-encodedcommand', 'writeprocessmemory', 'virtualallocex',
        'DisableTaskMgr', 'DisableRegistryTools', 'DisableCMD',
        'userinit.exe', r'CurrentVersion\Winlogon', r'exefile\shell\open\command',
        'vssadmin delete shadows', 'new-object net.webclient',
        'java/lang/Runtime', 'ObjectInputStream', 'ScriptEngineManager',
        'Ldalvik/system/DexClassLoader',
        'java/beans/XMLDecoder', 'InMemoryDexClassLoader',
        '/S /GoToE', '/S /GoToR', '<ddeLink ddeService=',
        'TargetMode=', '/URI (http',
    )]
    # Obfuscated invocation fixtures must also remain runtime-only resources.
    probes += [bytes.fromhex(value) for value in (
        '27496e76272b276f6b652d45787072657373696f6e27',
        '5c7836355c7837365c7836315c7836635c783238',
        '3c2f773a696e737472546578743e3c773a696e737472546578743e44454155544f',
        '4164642d4d70507265666572656e6365',
        '5365742d4d70507265666572656e6365',
    )]
    probes += [probe.decode('ascii').encode('utf-16le') for probe in probes]
    # A locally XOR-decoded instruction array can be constant-folded into a
    # test executable. Require runtime decoding for these bytes as well.
    probes.extend(bytes(value ^ 0x5a for value in encoded)
                  for encoded in MASKED_INSTRUCTION_PROBES)
    probes = [probe.lower() for probe in probes]
    overlap = max(map(len, probes)) - 1
    for path in paths:
        tail = b''
        with path.open('rb') as reader:
            while chunk := reader.read(64 * 1024):
                data = (tail + chunk).lower()
                matched = next((probe for probe in probes if probe in data), None)
                if matched is not None:
                    # Identify the exact offending bytes without saving the
                    # decoded indicator itself into logs or blocker reports.
                    masked = bytes(byte ^ 0x5a for byte in matched).hex()
                    raise SystemExit(f'Plaintext indicator probe found in {path} '
                                     f'(XOR-0x5A probe: {masked})')
                tail = data[-overlap:]
        print(f'Compiled indicator probe audit passed: {path}')


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--apply', action='store_true')
    parser.add_argument('--binary', type=Path, action='append', default=[])
    arguments = parser.parse_args()
    audit(arguments.apply)
    audit_binaries(arguments.binary)
