'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const schemaValidator = require('../src/web/schema.js');
const schema = JSON.parse(fs.readFileSync('src/report/schema.json', 'utf8'));

assert.equal(schema.$id, 'urn:vigor:report:1');
assert.equal(schema.oneOf.length, 2);
const validReport = {schema_version: 1, max_upload_bytes: 32, database_configured: false, rule_packs: [], report: {
  schema_version: 1, root: 'sample', summary: {scanned: 0, skipped: 0, errors: 0, bytes_scanned: 0, max_score: 0},
  elapsed_ms: 0, cancelled: false, telemetry: {files_per_second: 0, bytes_per_second: 0, mib_per_second: 0}, files: [],
  mitre_attack: {source: 'explicit_id_shaped_tokens_in_finding_fields', inferred: false, catalog_validated: false, truncated: false, unique_techniques: 0, techniques: []},
  ioc_summary: {complete: true, total_indicators: 0, unique_indicators: 0, truncated: false, indicators: []}, issues: []
}};
const validResult = schemaValidator.validate(validReport, schema);
assert.equal(validResult.valid, true, `${validResult.errors.join('\n')}\ndashboard: ${schemaValidator.validate(validReport, schema.$defs.dashboard, schema).errors.join('\n')}\nreport: ${schemaValidator.validate(validReport.report, schema.$defs.report, schema).errors.join('\n')}`);
validReport.report.files.push({
  path: 'invoice\u202efdp.exe', size: 4, bytes_scanned: 4, score: 55, severity: 'Malicious', elapsed_ms: 1,
  status: {kind: 'scanned'}, hashes: {sha256: 'a'.repeat(64), fast_hash: 'b'.repeat(16), fuzzy_hash: `v1:${'0'.repeat(32)}`},
  findings: [{engine: 'static', rule_id: 'sample.rule', offset: null, explanation: 'bounded synthetic evidence'}],
  intelligence: {
    disassembly_truncated: false, disassembly: [], phishing_iocs_truncated: false, phishing_iocs: [],
    format_summary: [{name: 'format', value: 'PDF'}], sections_truncated: false, sections: [{name: '.text', offset: 0, size: 4, entropy: 4.25}],
    entry_instructions_truncated: false, entry_instructions: [{offset: 0, address: '0x401000', bytes: 'c3', kind: 'ret', target: null}],
    certificate_sha256: ['c'.repeat(64)],
    iocs: {
      complete: true,
      indicators: [{kind: 'Url', value: 'https://example.invalid/a,"b"\r\n=2+2', source: 'original', decoded_source: null, offset: null}],
      decoded: [{transform: 'base64', depth: 1, parent: null, text: 'safe, quoted\ntext'}]
    }
  }
});
validReport.report.summary.scanned = 1;
validReport.report.summary.bytes_scanned = 4;
validReport.report.summary.max_score = 55;
assert.equal(schemaValidator.validate(validReport, schema).valid, true);
const invalidVersion = structuredClone(validReport); invalidVersion.schema_version = 2;
assert.equal(schemaValidator.validate(invalidVersion, schema).valid, false);
const invalidScore = structuredClone(validReport); invalidScore.report.files[0].score = 101;
assert.equal(schemaValidator.validate(invalidScore, schema).valid, false);
const invalidDigest = structuredClone(validReport); invalidDigest.report.files[0].hashes.sha256 = 'not-a-digest';
assert.equal(schemaValidator.validate(invalidDigest, schema).valid, false);
const unexpectedField = structuredClone(validReport); unexpectedField.report.files[0].intelligence.extra = true;
assert.equal(schemaValidator.validate(unexpectedField, schema).valid, false);
const invalidConfig = {schema_version: 1, max_upload_bytes: -1, database_configured: false, rule_packs: []};
assert.equal(schemaValidator.validate(invalidConfig, schema).valid, false);
const validConfig = {schema_version: 1, max_upload_bytes: 32, database_configured: false, rule_packs: []};
assert.equal(schemaValidator.validate(validConfig, schema).valid, true);

let checks = 10;
function expectSchema(value, expected, rule = schema) {
  const result = schemaValidator.validate(value, rule, schema);
  assert.equal(result.valid, expected, result.errors.join('\n'));
  assert.ok(result.errors.length <= 1, 'diagnostics remain bounded');
  checks++;
}
expectSchema({...validConfig, max_upload_bytes: 0}, true); // supported empty-only scans
const threatView = structuredClone(validReport);
for (const family of ['Heuristic', 'Trojan', 'Ransomware', 'Dropper', 'Downloader', 'HackTool', 'PUP', 'Suspicious.Filename', null]) {
  const classified = structuredClone(validReport);
  Object.assign(classified.report.files[0], {threat_family: family, summary_ru: 'Статический анализ; требуется проверка.'});
  classified.report.live_process_audit = {processes_checked: 3, commands_unavailable: 1,
    observations: [{rule_id: 'process.shell_command', location: 'pid:7 (<image>)', explanation: 'review'}], issues: []};
  expectSchema(classified, true);
  classified.report.files[0].threat_family = 'unknown-family';
  expectSchema(classified, false);
  classified.report.files[0].threat_family = family;
  classified.report.live_process_audit.observations[0].command_text = 'must not be published';
  expectSchema(classified, false);
}
threatView.report.view = 'threats';
expectSchema(threatView, true);
for (const view of ['all', '', null, 1, true]) {
  const invalid = structuredClone(threatView);
  invalid.report.view = view;
  expectSchema(invalid, false);
}
const cleanThreat = structuredClone(threatView);
Object.assign(cleanThreat.report.files[0], {score: 0, severity: 'Clean'});
expectSchema(cleanThreat, false); // the view contract forbids zero-score files
delete cleanThreat.report.view;
expectSchema(cleanThreat, true); // the full inventory still accepts clean files
const emptyThreat = structuredClone(threatView);
emptyThreat.report.files = [];
expectSchema(emptyThreat, true); // totals continue to describe the original scan
// Validate the same view contract in both public JSON envelopes. Filtering
// must never admit clean verdicts or require the scan totals to be rewritten.
for (const [score, severity] of [[0, 'Clean'], [1, 'Suspicious'], [49, 'Suspicious'], [50, 'Malicious'], [79, 'Malicious'], [80, 'Critical'], [100, 'Critical']]) {
  const data = structuredClone(threatView);
  Object.assign(data.report.files[0], {score, severity});
  for (const envelope of [data, data.report]) expectSchema(envelope, score > 0);
}
expectSchema(emptyThreat.report, true);
for (const view of ['all', '', null, 1, true]) expectSchema({...emptyThreat.report, view}, false);
const mutations = [
  data => { delete data.report.summary; },
  data => { data.report.schema_version = '1'; },
  data => { data.report.summary.scanned = -1; },
  data => { data.report.files[0].size = 1.5; },
  data => { data.report.files[0].elapsed_ms = Infinity; },
  data => { data.report.telemetry.files_per_second = NaN; },
  data => { data.report.cancelled = 0; },
  data => { data.report.files[0].severity = 'Unknown'; },
  data => { data.report.files[0].status = {kind: 'scanned', reason: 'TooLarge'}; },
  data => { data.report.files[0].status = {kind: 'skipped', reason: 'Unknown'}; },
  data => { data.report.files[0].status = {kind: 'error'}; },
  data => { data.report.files[0].findings[0].offset = -1; },
  data => { data.report.files[0].hashes.sha256 += '\n'; },
  data => { data.report.files[0].hashes.fast_hash += '\n'; },
  data => { data.report.files[0].hashes.fuzzy_hash = 'v1:123'; },
  data => { data.report.files[0].hashes = null; },
  data => { data.report.files[0].severity = 'Clean'; },
  data => { data.report.files[0].status = {kind: 'skipped', reason: 'TooLarge'}; },
  data => { data.report.files[0].intelligence.format_summary = [['format', 'PDF']]; },
  data => { data.report.files[0].intelligence.format_summary[0].unexpected = true; },
  data => { data.report.files[0].intelligence.sections[0].entropy = 8.1; },
  data => { data.report.files[0].intelligence.entry_instructions[0].address = '0x1000\n'; },
  data => { data.report.files[0].intelligence.entry_instructions[0].target = 123; },
  data => { data.report.files[0].intelligence.certificate_sha256[0] += '\n'; },
  data => { data.report.files[0].intelligence.iocs.indicators[0].source = 'network'; },
  data => { data.report.files[0].intelligence.iocs.indicators[0].kind = 'Executable'; },
  data => { data.report.files[0].intelligence.iocs.indicators[0].decoded_source = 0; },
  data => { data.report.files[0].intelligence.iocs.indicators[0].source = 'decoded'; },
  data => { data.report.files[0].intelligence.iocs.decoded[0].parent = -1; },
  data => { data.report.files[0].intelligence.iocs.complete = 'true'; },
  data => { data.report.files[0].intelligence.phishing_iocs = null; },
  data => { data.rule_packs = [{source: 'test', rules: -1}]; },
  data => { data.report.issues = [{path: 'x', message: 'x'}]; },
  data => { Object.defineProperty(data.report.files[0], '__proto__', {value: {}, enumerable: true}); }
];
for (const mutate of mutations) {
  const data = structuredClone(validReport);
  mutate(data);
  expectSchema(data, false);
}
for (const status of [{kind: 'skipped', reason: 'FileChanged'}, {kind: 'error', issue: {path: 'x', operation: 'read', kind: 'Other', message: 'synthetic'}}]) {
  const data = structuredClone(validReport);
  data.report.files[0].status = status;
  data.report.files[0].hashes = null;
  data.report.files[0].score = 0;
  data.report.files[0].severity = 'Clean';
  expectSchema(data, true);
  data.report.files[0].score = 1;
  data.report.files[0].severity = 'Suspicious';
  expectSchema(data, false);
}
for (const [score, severity] of [[0, 'Clean'], [1, 'Suspicious'], [49, 'Suspicious'], [50, 'Malicious'], [79, 'Malicious'], [80, 'Critical'], [100, 'Critical']]) {
  const data = structuredClone(validReport);
  Object.assign(data.report.files[0], {score, severity});
  expectSchema(data, true);
  data.report.files[0].severity = severity === 'Clean' ? 'Critical' : 'Clean';
  expectSchema(data, false);
}
for (const source of ['original', 'document', 'decoded']) {
  const data = structuredClone(validReport);
  const indicator = data.report.files[0].intelligence.iocs.indicators[0];
  Object.assign(indicator, {source, decoded_source: source === 'decoded' ? 0 : null, offset: null});
  expectSchema(data, true);
  if (source === 'decoded') indicator.offset = 1;
  else indicator.decoded_source = 0;
  expectSchema(data, false);
}
// Probe every closed object in a real-shaped response for extra properties and
// wrong container types, including nested array elements.
function probeObjects(value, location = []) {
  if (value === null || typeof value !== 'object') return;
  if (!Array.isArray(value)) {
    for (const replacement of [null, [], 1]) {
      const copy = structuredClone(validReport);
      if (!location.length) { expectSchema(replacement, false); continue; }
      const parent = location.slice(0, -1).reduce((node, key) => node[key], copy);
      parent[location.at(-1)] = replacement;
      expectSchema(copy, false);
    }
    const copy = structuredClone(validReport);
    const target = location.reduce((node, key) => node[key], copy);
    target.extra_field = 'rejected';
    expectSchema(copy, false);
    for (const key of Object.keys(value)) {
      if (!location.length && key === 'report') continue; // Optional dashboard result.
      const missing = structuredClone(validReport);
      const object = location.reduce((node, key) => node[key], missing);
      delete object[key];
      expectSchema(missing, false);
    }
  }
  for (const [key, child] of Object.entries(value)) probeObjects(child, [...location, key]);
}
probeObjects(validReport);

expectSchema([], false, {type: 'array', items: false, minItems: 1});
expectSchema(['x'], false, {type: 'array', items: false});
expectSchema(['x', 1], true, {type: 'array', prefixItems: [{type: 'string'}, {type: 'integer'}], items: false});
expectSchema(['x', 1, 2], false, {type: 'array', prefixItems: [{type: 'string'}, {type: 'integer'}], items: false});
expectSchema({x: 1}, false, {type: 'object', additionalProperties: false});
expectSchema({x: 'wrong'}, false, {type: 'object', additionalProperties: {type: 'integer'}});
expectSchema({x: 1}, true, {type: 'object', additionalProperties: {type: 'integer'}});
expectSchema('😀', true, {type: 'string', minLength: 1, maxLength: 1});
expectSchema('😀😀', false, {type: 'string', maxLength: 1});
expectSchema('x', false, {oneOf: [{type: 'string'}, {type: 'string'}]});
expectSchema(4, true, {allOf: [{type: 'integer'}, {minimum: 1}, {maximum: 5}]});
expectSchema(6, false, {allOf: [{type: 'integer'}, {maximum: 5}]});
expectSchema(4, false, {allOf: [true, false]});
expectSchema({}, false, {$ref: '#/missing'});
const recursive = {$ref: '#/$defs/loop', $defs: {loop: {$ref: '#/$defs/loop'}}};
assert.equal(schemaValidator.validate({}, recursive).valid, false);
expectSchema(Object.create({required: 1}), false, {type: 'object', required: ['required']});
const nestedPath = schemaValidator.validate({groups: [{values: [1, 'bad']}]}, {
  type: 'object', properties: {groups: {type: 'array', items: {
    type: 'object', properties: {values: {type: 'array', items: {type: 'integer'}}}
  }}}
});
assert.equal(nestedPath.valid, false);
assert.equal(nestedPath.errors[0], '$.groups[0].values[1]: invalid type');
const failedUnion = schemaValidator.validate('overlap', {oneOf: [{type: 'string'}, {type: 'string'}]});
assert.equal(failedUnion.valid, false);
assert.equal(failedUnion.errors[0], '$: expected exactly one schema variant');
checks += 2;
const manyErrors = Array(100_000).fill(null);
expectSchema(manyErrors, false, {type: 'array', items: {type: 'string'}});
const hugeKey = {['x'.repeat(1_000_000)]: true};
const bounded = schemaValidator.validate(hugeKey, {type: 'object', additionalProperties: false});
assert.ok(bounded.errors[0].length < 128);

// More than 600 MiB of logical evidence shares one immutable string. A
// validator that clones or stringifies records exhausts the 128 MiB test heap.
// Repeated references are only a stress fixture; decoded JSON is acyclic.
const large = structuredClone(validReport);
large.report.files[0].findings[0].explanation = '界<&> inert evidence '.repeat(4096);
large.report.files = Array(10_000).fill(large.report.files[0]);
expectSchema(large, true);
const badTail = {...large.report.files[0], score: 101};
large.report.files[large.report.files.length - 1] = badTail;
expectSchema(large, false);

// A deterministic corpus includes HTML delimiters, CSV formulas, NULs, bidi
// controls, supplementary characters and unpaired JSON surrogate escapes.
let seed = 0x60c0ffee;
const alphabet = ['<', '>', '&', '"', "'", '\\', ',', '\r', '\n', '\t', '\0', '=', '+', '-', '@', '\u202e', '\u2066', '\u2069', '\u200b', '\ufeff', 'é', 'я', '界', '😀', '\ud800', '\udfff', 'a'];
for (let index = 0; index < 512; index++) {
  let text = '';
  for (let count = 0; count < index % 97; count++) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    text += alphabet[seed % alphabet.length];
  }
  const data = structuredClone(validReport);
  const file = data.report.files[0];
  if (index % 2) data.report.view = 'threats';
  file.path = text;
  file.findings[0] = {engine: text, rule_id: text, offset: null, explanation: text};
  file.intelligence.iocs.indicators[0].value = text;
  file.intelligence.iocs.decoded[0].text = text;
  expectSchema(JSON.parse(JSON.stringify(data)), true);
}

// Exercise the actual Rust serializers, not just a hand-written report fixture.
const path = require('node:path');
const {spawnSync} = require('node:child_process');
const root = path.resolve(__dirname, '..');
const binary = path.resolve(root, process.env.CARGO_TARGET_DIR || 'target', 'debug', process.platform === 'win32' ? 'vigor_scanner.exe' : 'vigor_scanner');
fs.mkdirSync(path.join(root, 'target', 'test-fixtures'), {recursive: true});
const fixture = fs.mkdtempSync(path.join(root, 'target', 'test-fixtures', 'report-schema-'));
const corpus = path.join(fixture, 'corpus');
fs.mkdirSync(corpus);
let uiChecks;
try {
  fs.writeFileSync(path.join(corpus, '=quoted,é\u202efdп.txt'), 'Notes https://example.invalid/help?q=%22value%22\n192.0.2.1\n');
  fs.writeFileSync(path.join(corpus, 'document.pdf'), '%PDF-1.7\n1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n2 0 obj\n<< /Type /Page /URI (https://example.invalid/document) >>\nendobj\n%%EOF\n');
  const pe = Buffer.alloc(0x2400), header = 0x80, optional = header + 24;
  pe.write('MZ'); pe.writeUInt32LE(header, 60); pe.write('PE\0\0', header);
  pe.writeUInt16LE(0x8664, header + 4); pe.writeUInt16LE(2, header + 6);
  pe.writeUInt32LE(1_700_000_000, header + 8); pe.writeUInt16LE(240, header + 20); pe.writeUInt16LE(0x22, header + 22);
  pe.writeUInt16LE(0x20b, optional); pe.writeUInt32LE(0x1000, optional + 16); pe.writeBigUInt64LE(0x140000000n, optional + 24);
  pe.writeUInt32LE(0x1000, optional + 32); pe.writeUInt32LE(0x200, optional + 36);
  pe.writeUInt32LE(0x4000, optional + 56); pe.writeUInt32LE(0x200, optional + 60); pe.writeUInt16LE(3, optional + 68);
  pe.writeUInt32LE(16, optional + 108);
  for (const [index, name, address, size, raw, flags] of [[0, '.text', 0x1000, 0x200, 0x200, 0x60000020], [1, '.idata', 0x2000, 0x2000, 0x400, 0xc0000040]]) {
    const section = optional + 240 + index * 40;
    pe.write(name, section); pe.writeUInt32LE(size, section + 8); pe.writeUInt32LE(address, section + 12);
    pe.writeUInt32LE(size, section + 16); pe.writeUInt32LE(raw, section + 20); pe.writeUInt32LE(flags, section + 36);
  }
  fs.writeFileSync(path.join(corpus, 'inert-pe.bin'), pe); // structural bytes only; never executed
  let invocation = 0;
  const scan = extra => {
    const stdoutPath = path.join(fixture, `stdout-${invocation}.json`), stderrPath = path.join(fixture, `stderr-${invocation++}.txt`);
    const stdout = fs.openSync(stdoutPath, 'wx'), stderr = fs.openSync(stderrPath, 'wx');
    let result;
    try {
      result = spawnSync(binary, ['scan', corpus, '--profile', 'deep', '--no-forge', '--threads', '1', '--json', '-', ...extra], {cwd: root, timeout: 30_000, windowsHide: true, stdio: ['ignore', stdout, stderr]});
    } finally { fs.closeSync(stdout); fs.closeSync(stderr); }
    return {...result, stdout: fs.readFileSync(stdoutPath, 'utf8'), stderr: fs.readFileSync(stderrPath, 'utf8')};
  };
  const complete = scan(['--html', path.join(fixture, 'report.html'), '--csv', path.join(fixture, 'report.csv')]);
  assert.equal(complete.status, 0, String(complete.error || complete.stderr));
  const actual = JSON.parse(complete.stdout);
  expectSchema(actual, true);
  assert.equal(actual.files.length, 3);
  const executable = actual.files.find(file => file.path.endsWith('inert-pe.bin')).intelligence;
  assert.equal(executable.sections.length, 2);
  assert.ok(executable.disassembly.length > 0 && executable.entry_instructions.length > 0);
  assert.ok(executable.format_summary.every(entry => typeof entry.name === 'string' && typeof entry.value === 'string'));
  assert.ok(actual.files.some(file => file.intelligence.phishing_iocs.length > 0));
  uiChecks = checkDashboardUi(actual);
  assert.ok(fs.readFileSync(path.join(fixture, 'report.html'), 'utf8').includes('⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧'));
  assert.ok(fs.readFileSync(path.join(fixture, 'report.csv'), 'utf8').startsWith('schema_version,record_type,'));
  // Keep output reports out of the second scan's input corpus.
  fs.unlinkSync(path.join(fixture, 'report.html')); fs.unlinkSync(path.join(fixture, 'report.csv'));
  const skipped = scan(['--max-file-size', '1']);
  assert.equal(skipped.status, 0, String(skipped.error || skipped.stderr));
  const partial = JSON.parse(skipped.stdout);
  expectSchema(partial, true);
  assert.equal(partial.summary.skipped, 3);
} finally {
  fs.rmSync(fixture, {recursive: true, force: true});
}
uiChecks.then(() => console.log(`report schema checks passed (${checks}, including 512 fuzz cases, real Rust exports and dashboard UI)`))
  .catch(error => { console.error(error); process.exitCode = 1; });

async function checkDashboardUi(actual) {
  const vm = require('node:vm');
  const source = fs.readFileSync(path.join(root, 'src', 'web', 'app.js'), 'utf8');
  class Element {
    constructor() { this.children = []; this.dataset = {}; this.events = new Map(); this.value = ''; this.classList = {add() {}, remove() {}}; }
    set textContent(value) { this.text = String(value); this.children = []; }
    get textContent() { return (this.text || '') + this.children.map(child => child.textContent).join(''); }
    set innerHTML(_) { throw new Error('Untrusted HTML sink'); }
    replaceChildren(...children) { this.text = ''; this.children = children; }
    append(...children) { this.children.push(...children); }
    setAttribute() {}
    addEventListener(event, handler) { this.events.set(event, handler); }
  }
  const result = structuredClone(validConfig);
  result.report = structuredClone(actual);
  result.report.files = result.report.files.slice(0, 1);
  result.report.files[0].path = '<img data-probe="inert">invoice\u202efdp.txt';
  result.report.files[0].intelligence.iocs.indicators.push({kind: 'Url', value: 'https://example.invalid/<img>\u0000', source: 'original', decoded_source: null, offset: null});
  async function launch(configuration, response) {
    const elements = new Map(), tags = [];
    const get = id => {
      if (!elements.has(id)) elements.set(id, new Element());
      return elements.get(id);
    };
    get('file').disabled = true; get('results').hidden = true;
    let requests = 0, nextResponse = response;
    const context = vm.createContext({
      window: {VigorSchema: schemaValidator, addEventListener() {}},
      document: {
        getElementById: get,
        createElement(tag) { tags.push(tag); return new Element(); },
        createElementNS(_, tag) { tags.push(tag); return new Element(); },
        createTextNode(text) { const node = new Element(); node.textContent = text; return node; }
      },
      fetch: async url => ({ok: true, json: async () => {
        if (url === '/schema.json') return schema;
        if (url === '/api/config') return configuration;
        assert.ok(url.startsWith('/api/analyze?name=')); requests++;
        return nextResponse;
      }}),
      AbortController, setTimeout: () => 1, clearTimeout() {}
    });
    vm.runInContext(source, context);
    await new Promise(setImmediate);
    return {
      get, tags, requests: () => requests,
      async upload(next = nextResponse) {
        nextResponse = next;
        await get('file').events.get('change')({target: {files: [{name: 'safe.txt', size: 1}]}});
      }
    };
  }
  for (const configuration of [actual, {...validConfig, max_upload_bytes: -1}, result]) {
    const page = await launch(configuration, result);
    assert.equal(page.get('file').disabled, true);
    await page.upload();
    assert.equal(page.requests(), 0, 'failed configuration must not authorize uploads');
    checks++;
  }
  const page = await launch(validConfig, result);
  assert.equal(page.get('file').disabled, false);
  const contradictory = structuredClone(result);
  contradictory.report.files[0].hashes = null;
  for (const response of [validConfig, actual, contradictory, {...result, report: {...result.report, files: []}}, {...result, report: {...result.report, files: [result.report.files[0], result.report.files[0]]}}]) {
    await page.upload(response);
    assert.equal(page.get('results').hidden, true);
    assert.match(page.get('status').textContent, /^Analysis failed:/);
    checks++;
  }
  await page.upload(result);
  assert.equal(page.get('results').hidden, false);
  assert.match(page.get('status').textContent, /^Analysis complete/);
  assert.ok(page.get('filename').textContent.includes('<img data-probe="inert">'));
  assert.ok(page.get('filename').textContent.includes('⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧'));
  assert.ok(page.get('iocs').textContent.includes('⟦U+0000⟧'));
  assert.ok(!page.tags.includes('img') && !page.tags.includes('script'));
  assert.equal(page.get('file').disabled, false);
  checks++;
}
