// Exercise the exact JavaScript embedded in desktop HTML exports.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const testClock = require('./report_test_clock.cjs');

class Element {
  constructor(text = '', dataset = {}) {
    this.textContent = text; this.dataset = dataset; this.hidden = false;
    this.value = ''; this.children = []; this.listeners = new Map(); this.moves = 0;
    this.attributes = new Map();
  }
  get textContent() { this.textReads = (this.textReads || 0) + 1; return this.text; }
  set textContent(value) { this.text = value; }
  get nextElementSibling() {
    if (!this.parent) return null;
    return this.parent.children[this.parent.children.indexOf(this) + 1] || null;
  }
  setAttribute(name, value) { this.attributes.set(name, value); }
  addEventListener(name, callback) { this.listeners.set(name, callback); }
  emit(name, properties = {}) {
    const event = { prevented: false, preventDefault() { this.prevented = true; }, ...properties };
    this.listeners.get(name)(event);
    return event;
  }
  querySelectorAll() { return this.children; }
  appendChild(child) {
    const index = this.children.indexOf(child);
    if (index >= 0) {
      if (index !== this.children.length - 1) this.moves++;
      this.children.splice(index, 1);
    }
    this.children.push(child);
  }
  insertBefore(child, anchor) {
    this.moves++;
    child.parent = this;
    this.children = this.children.filter(row => row !== child);
    this.children.splice(anchor === null ? this.children.length : this.children.indexOf(anchor), 0, child);
  }
}
const script = fs.readFileSync(path.join(__dirname, '../src/report/interaction.js'), 'utf8') + '\n'
  + fs.readFileSync(path.join(__dirname, '../VigorGui/Core/ReportAssets.js'), 'utf8');
const ids = ['report-controls', 'report-files', 'report-search', 'report-filter', 'report-sort', 'report-reset', 'report-count', 'report-empty'];
function run(rows) {
  const elements = Object.fromEntries(ids.map(id => [id, new Element()]));
  elements['report-controls'].hidden = true;
  elements['report-filter'].value = 'all'; elements['report-sort'].value = 'score';
  elements['report-files'].children = rows;
  rows.forEach(row => { row.parent = elements['report-files']; });
  const clock = testClock();
  const context = vm.createContext({ document: { getElementById: id => elements[id] },
    setTimeout: clock.setTimeout, clearTimeout: clock.clearTimeout });
  vm.runInContext('globalThis.sortCalls = 0; const nativeSort = Array.prototype.sort; Array.prototype.sort = function(compare) { globalThis.sortCalls++; return nativeSort.call(this, compare); };', context);
  vm.runInContext(script, context);
  clock.flush();
  elements.sortCalls = () => context.sortCalls;
  elements.clock = clock;
  return elements;
}
const rows = [
  new Element('Zulu benign ordinary text', { score: '0', path: 'zulu.txt', status: 'scanned' }),
  new Element('Alpha marker yara.inert_rule https://example.test/review', { score: '82', path: 'alpha.pdf', status: 'scanned' }),
  new Element('Beta locked file', { path: 'beta.bin', status: 'error' }),
  new Element('Delta parser evidence', { score: '12', path: 'delta.exe', status: 'scanned' })
];
const e = run(rows);
assert.ok(rows.every(row => !row.textReads), 'opening a report does not copy evidence into a search index');
const visible = () => e['report-files'].children.filter(row => !row.hidden).map(row => row.dataset.path);
assert.equal(e['report-controls'].hidden, false);
assert.equal(e['report-count'].textContent, '4 / 4');
assert.deepEqual(visible(), ['alpha.pdf', 'delta.exe', 'zulu.txt', 'beta.bin']);
assert.equal(e.sortCalls(), 1, 'the initial score order is computed once');
const initialMoves = e['report-files'].moves;
e['report-filter'].value = 'scored'; e['report-filter'].emit('change');
assert.deepEqual(visible(), ['alpha.pdf', 'delta.exe']);
e['report-search'].value = '  YARA.INERT_RULE  '; e['report-search'].emit('input');
assert.deepEqual(visible(), ['alpha.pdf', 'delta.exe'], 'typing yields before scanning the report');
e.clock.flush();
assert.deepEqual(visible(), ['alpha.pdf']);
e['report-search'].value = 'absent'; e['report-search'].emit('input');
e.clock.flush();
assert.equal(e['report-empty'].hidden, false); assert.equal(e['report-count'].textContent, '0 / 4');
assert.equal(e['report-files'].moves, initialMoves, 'search and filtering do not reorder rows');
assert.equal(e.sortCalls(), 1, 'search and filtering reuse the cached order');
e['report-reset'].emit('click'); assert.equal(e['report-empty'].hidden, true);
e['report-filter'].value = 'errors'; e['report-filter'].emit('change');
assert.deepEqual(visible(), ['beta.bin']);
e['report-filter'].value = 'critical'; e['report-filter'].emit('change');
assert.deepEqual(visible(), ['alpha.pdf']);
e['report-reset'].emit('click'); e['report-sort'].value = 'path'; e['report-sort'].emit('change');
assert.deepEqual(visible(), ['alpha.pdf', 'beta.bin', 'delta.exe', 'zulu.txt']);
assert.equal(e.sortCalls(), 2, 'changing to path order computes one new sort');
const pathMoves = e['report-files'].moves;
e['report-search'].value = 'example.test'; e['report-search'].emit('input');
e.clock.flush();
assert.deepEqual(visible(), ['alpha.pdf']);
assert.equal(e['report-files'].moves, pathMoves, 'search after sorting reuses the cached order');
e['report-sort'].emit('change');
assert.equal(e['report-files'].moves, pathMoves, 'selecting the active sort does not reorder rows');
assert.equal(e.sortCalls(), 2, 'search and repeated sort selection reuse the cached order');
e['report-reset'].emit('click');
assert.deepEqual(visible(), ['alpha.pdf', 'delta.exe', 'zulu.txt', 'beta.bin']);
assert.ok(e['report-files'].moves > pathMoves, 'changing sort reorders rows');
assert.equal(e.sortCalls(), 3, 'reset computes one sort after restoring the score order');
for (let index = 0; index < 10_000; index++) {
  e['report-search'].value = index === 9_999 ? 'delta' : 'no match';
  e['report-search'].emit('input');
}
assert.equal(e.clock.size, 1, 'a typing burst retains only one callback');
assert.equal(e['report-count'].textContent, '4 / 4', 'typing does not synchronously rescan rows');
e.clock.flush();
assert.deepEqual(visible(), ['delta.exe'], 'the final query wins');
e['report-search'].value = 'stale'; e['report-search'].emit('input');
e['report-reset'].emit('click');
assert.equal(e.clock.size, 0, 'reset cancels a pending search');
assert.equal(e['report-count'].textContent, '4 / 4');
e.clock.flush();
e['report-search'].value = 'alpha'; e['report-search'].emit('input');
e['report-filter'].value = 'critical'; e['report-filter'].emit('change');
assert.deepEqual(visible(), ['alpha.pdf'], 'select controls immediately use the current query');
assert.equal(e.clock.size, 0, 'explicit filtering cancels pending work');
e['report-search'].value = 'absent'; e['report-search'].emit('input');
assert.equal(e['report-search'].emit('keydown', { key: 'Enter', isComposing: true }).prevented, false);
assert.equal(e.clock.size, 1, 'IME Enter retains the pending search');
assert.equal(e['report-search'].emit('keydown', { key: 'Enter', keyCode: 229 }).prevented, false);
assert.equal(e['report-search'].emit('keydown', { key: 'Enter' }).prevented, true);
assert.equal(e['report-count'].textContent, '0 / 4', 'Enter searches immediately');
assert.equal(e.clock.size, 0);
assert.equal(e['report-search'].emit('keydown', { key: 'Escape' }).prevented, true);
assert.deepEqual(visible(), ['alpha.pdf'], 'Escape clears only the query, retaining the critical filter');
assert.equal(e['report-search'].value, '');
assert.equal(e['report-filter'].value, 'critical');
assert.equal(e['report-search'].emit('keydown', { key: 'Escape' }).prevented, false, 'empty Escape retains browser behavior');
const empty = run([]); assert.equal(empty['report-count'].textContent, '0 / 0'); assert.equal(empty['report-empty'].hidden, false);
const alreadySorted = run([
  new Element('First', { score: '90', path: 'a', status: 'scanned' }),
  new Element('Second', { score: '0', path: 'b', status: 'scanned' })
]);
assert.equal(alreadySorted['report-files'].moves, 0, 'initialization preserves an already sorted DOM');
const unavailable = run([
  new Element('Failed', { score: '99', path: 'error', status: 'error' }),
  new Element('Scored', { score: '82', path: 'scanned', status: 'scanned' })
]);
for (const filter of ['critical', 'scored']) {
  unavailable['report-filter'].value = filter; unavailable['report-filter'].emit('change');
  assert.deepEqual(unavailable['report-files'].children.filter(row => !row.hidden).map(row => row.dataset.path), ['scanned']);
}
const lockedPath = '資料-📄-\u202Efdp.exe';
const access = run([
  new Element('資料-📄-\\u202Efdp.exe Error · Not scored', { path: lockedPath, status: 'error' }),
  new Element('Private Skipped · Not scored', { path: 'private.txt', status: 'skipped' }),
  new Element('Empty 0/100 · Clean', { path: 'empty.txt', score: '0', status: 'scanned' })
]);
access['report-filter'].value = 'errors'; access['report-filter'].emit('change');
for (const [query, expected] of [['\\u202E', [lockedPath]], ['0/100', []], ['', [lockedPath, 'private.txt']]]) {
  access['report-search'].value = query; access['report-search'].emit('change');
  assert.deepEqual(access['report-files'].children.filter(row => !row.hidden).map(row => row.dataset.path), expected);
}
vm.runInNewContext(script, { document: { getElementById: () => null } });
const largeRows = Array.from({ length: 10_000 }, (_, index) => new Element('inert evidence '.repeat(256), {
  score: index === 9999 ? '90' : '0', path: `file-${index}.txt`, status: 'scanned'
}));
const large = run(largeRows);
assert.ok(largeRows.every(row => !row.textReads), 'large inventory initialization retains no evidence search copies');
large['report-filter'].value = 'critical'; large['report-filter'].emit('change');
large['report-search'].value = 'INERT'; large['report-search'].emit('input');
assert.ok(largeRows.every(row => !row.textReads), 'evidence indexing also yields during typing');
large.clock.flush();
assert.equal(largeRows.reduce((sum, row) => sum + (row.textReads || 0), 0), 1, 'index only rows eligible for the selected verdict');
large['report-search'].value = 'evidence'; large['report-search'].emit('change');
assert.equal(largeRows[9999].textReads, 1, 'reuse the index across nonempty queries');
large['report-search'].value = ''; large['report-search'].emit('change');
largeRows[9999].textContent = 'new synthetic evidence';
large['report-search'].value = 'new synthetic'; large['report-search'].emit('change');
large.clock.flush();
assert.equal(largeRows[9999].textReads, 2, 'clearing the query releases the old search copy');
assert.equal(large['report-count'].textContent, '1 / 10000');
// A full search yields between batches and never publishes a superseded count.
large['report-filter'].value = 'all'; large['report-filter'].emit('change');
assert.equal(large.clock.size, 1);
assert.equal(large['report-files'].attributes.get('aria-busy'), 'true');
assert.ok(largeRows.filter(row => row.textReads).length <= 128);
large['report-search'].value = 'absent'; large['report-search'].emit('change');
assert.equal(large.clock.size, 1, 'a replacement query cancels the in-flight batch');
large.clock.flush();
assert.equal(large['report-count'].textContent, '0 / 10000');
assert.equal(large['report-files'].attributes.get('aria-busy'), 'false');
large['report-reset'].emit('click'); large.clock.flush();
assert.equal(large['report-count'].textContent, '10000 / 10000');
console.log('Desktop report behavior: PASS (search, evidence, filters, sorting, counts, reset, empty state).');
