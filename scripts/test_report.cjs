// Dependency-free behavioral checks for the shipped report script.
// Run: node scripts/test_report.cjs
// Rust tests separately verify the generated, escaped HTML/attribute structure.
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const testClock = require('./report_test_clock.cjs');

class Element {
  constructor(text = '', dataset = {}) {
    this.textContent = text;
    this.dataset = dataset;
    this.hidden = false;
    this.value = '';
    this.checked = false;
    this.children = [];
    this.selectors = new Map();
    this.listeners = new Map();
    this.attributes = new Map();
    this.classes = new Set();
    this.moves = 0;
    this.classList = {
      add: value => this.classes.add(value),
      remove: value => this.classes.delete(value),
      toggle: value => {
        if (this.classes.has(value)) { this.classes.delete(value); return false; }
        this.classes.add(value); return true;
      }
    };
  }
  get textContent() { this.textReads = (this.textReads || 0) + 1; return this.text; }
  set textContent(value) { this.text = value; }
  querySelector(selector) { return this.selectors.get(selector) || null; }
  querySelectorAll(selector) { return this.selectors.get(selector) || []; }
  get nextElementSibling() {
    if (!this.parent) return null;
    return this.parent.children[this.parent.children.indexOf(this) + 1] || null;
  }
  setAttribute(name, value) { this.attributes.set(name, value); }
  addEventListener(name, handler) {
    if (!this.listeners.has(name)) this.listeners.set(name, []);
    this.listeners.get(name).push(handler);
  }
  emit(name, properties = {}) {
    const event = { currentTarget: this, prevented: false, preventDefault() { this.prevented = true; }, ...properties };
    for (const handler of this.listeners.get(name) || []) handler(event);
    return event;
  }
  insertBefore(node, anchor) {
    this.moves++;
    this.children = this.children.filter(child => child !== node);
    this.children.splice(anchor === null ? this.children.length : this.children.indexOf(anchor), 0, node);
  }
}

function inventoryEntry(name, index, score, engine) {
  const node = new Element(`${name} ${engine}`, {
    index: String(index), score: String(score), size: String(100 + index),
    status: 'scanned', severity: score === 0 ? 'Clean' : 'Malicious'
  });
  node.selectors.set('.file strong', new Element(name));
  node.selectors.set('[data-engine]', engine ? [new Element('', { engine })] : []);
  return node;
}

function intelligencePanel(rows) {
  const panel = new Element();
  const form = new Element();
  const format = new Element();
  const query = new Element();
  const flagged = new Element();
  const sort = new Element();
  sort.value = 'original';
  const count = new Element();
  const empty = new Element();
  form.hidden = true;
  form.selectors.set('.intel-format', format);
  form.selectors.set('.intel-query', query);
  form.selectors.set('.intel-flagged', flagged);
  form.selectors.set('.intel-sort', sort);
  const body = new Element();
  body.children = rows;
  rows.forEach(node => { node.parent = body; });
  panel.selectors.set('.intel-filters', form);
  panel.selectors.set('.intel-rows', body);
  panel.selectors.set('.intel-count', count);
  panel.selectors.set('.intel-empty', empty);
  return { panel, form, format, query, flagged, sort, count, empty, rows, body };
}

const row = (format, text, flagged, metric = 0) => new Element(text, { format, flagged: String(flagged), signals: flagged ? '1' : '0', metric: String(metric) });
const code = intelligencePanel([
  row('PE', 'alpha.exe x86-64 code.signal', true, 2),
  row('PE', 'beta.exe x86', false, 20),
  row('ELF', 'gamma.bin x86-64', false, 20)
]);
const iocs = intelligencePanel([
  row('PDF', 'manual.pdf https://example.invalid/manual', false),
  row('PDF', 'link.pdf https://192.0.2.1/document pdf.ip_url', true),
  row('EML', 'message.eml https://example.invalid/help document-level', true)
]);
const ids = new Map();
for (const id of ['filters', 'verdicts', 'query', 'severity', 'status', 'engine', 'min-score', 'sort', 'no-results', 'filter-count', 'toggle-findings']) {
  ids.set(id, new Element());
}
ids.get('sort').value = 'original';
const inventory = [inventoryEntry('alpha.pdf', 0, 60, 'pdf'), inventoryEntry('beta.exe', 1, 0, '')];
inventory[0].selectors.get('[data-engine]').push(new Element('', { engine: 'pdf' }));
for (let index = 0; index < 5000; index++) {
  inventory[0].selectors.get('[data-engine]').push(new Element('', { engine: `omitted-engine-${index}` }));
}
function chart(dataset) {
  const node = new Element('', dataset);
  node.selectors.set('meter', new Element());
  node.selectors.set('strong', new Element());
  return node;
}
const charts = [chart({ chartSeverity: 'Malicious' }), chart({ chartScore: '2' }), chart({ chartEngine: 'pdf' })];
ids.get('verdicts').selectors.set('.file-entry', inventory);
ids.get('verdicts').children = [...inventory, ids.get('no-results')];
for (const child of ids.get('verdicts').children) child.parent = ids.get('verdicts');
const clock = testClock();
const link = new Element();
ids.get('filters').reset = () => {
  ids.get('filters').emit('reset');
  for (const id of ['query', 'severity', 'status', 'engine', 'min-score']) ids.get(id).value = '';
  ids.get('sort').value = 'original';
};
const dashboardContext = vm.createContext({
  document: {
    getElementById: id => { assert(ids.has(id), `unexpected element ${id}`); return ids.get(id); },
    querySelectorAll: selector => {
      if (selector === '.intel-panel') return [code.panel, iocs.panel, new Element()];
      if (selector === '.chart-bar') return charts;
      if (selector === '.intel-file-link') return [link];
      throw new Error(`unexpected selector ${selector}`);
    }
  },
  setTimeout: clock.setTimeout, clearTimeout: clock.clearTimeout
});
vm.runInContext('globalThis.sortCalls = 0; const nativeSort = Array.prototype.sort; Array.prototype.sort = function(compare) { globalThis.sortCalls++; return nativeSort.call(this, compare); };', dashboardContext);
vm.runInContext('globalThis.maxMapSize = 0; const nativeSet = Map.prototype.set; Map.prototype.set = function(key, value) { nativeSet.call(this, key, value); globalThis.maxMapSize = Math.max(globalThis.maxMapSize, this.size); return this; };', dashboardContext);
vm.runInContext(fs.readFileSync(path.join(__dirname, '../src/report/interaction.js'), 'utf8') + '\n'
  + fs.readFileSync(path.join(__dirname, '../src/report/dashboard.js'), 'utf8'), dashboardContext,
  { filename: 'report/dashboard.js', timeout: 1000 });

const visible = view => view.rows.filter(node => !node.hidden);
assert.ok(dashboardContext.maxMapSize <= 64, 'omitted engines must not grow chart count maps');
assert.ok([...inventory, ...code.rows, ...iocs.rows].every(row => !row.textReads),
  'opening a report does not copy inventory or intelligence evidence into search indexes');
assert.deepEqual(charts.map(bar => bar.querySelector('meter').value), [1, 1, 1], 'each chart counts files, including repeated engine findings');
assert.deepEqual(charts.map(bar => bar.querySelector('meter').max), [2, 2, 1]);
const refresh = view => { view.form.emit('input'); clock.flush(); };
const reset = view => {
  view.format.value = '';
  view.query.value = '';
  view.flagged.checked = false;
  view.sort.value = 'original';
  view.form.emit('reset');
  clock.flush();
};

assert.equal(code.form.hidden, false);
assert.equal(iocs.form.hidden, false);
assert.match(code.count.textContent, /^Showing 3 of 3 displayed rows/);
assert.match(iocs.count.textContent, /^Showing 3 of 3 displayed rows/);
code.format.value = 'PE'; refresh(code);
assert.equal(visible(code).length, 2);
code.query.value = 'ALPHA'; refresh(code);
assert.deepEqual(visible(code), [code.rows[0]]);
code.flagged.checked = true; code.form.emit('change');
assert.deepEqual(visible(code), [code.rows[0]]);
code.query.value = 'missing'; refresh(code);
assert.equal(visible(code).length, 0);
assert.equal(code.empty.hidden, false);
assert.match(code.count.textContent, /^Showing 0 of 3 displayed rows/);
reset(code);
assert.equal(visible(code).length, 3);
assert.equal(code.empty.hidden, true);
assert.equal(code.body.moves, 0, 'filtering does not reorder DOM nodes');
assert.equal(ids.get('verdicts').moves, 0, 'unchanged inventory order does not move nodes');
code.sort.value = 'metric'; refresh(code);
assert.deepEqual(code.body.children, [code.rows[1], code.rows[2], code.rows[0]], 'numeric descending sort and stable ties');
const moves = code.body.moves;
refresh(code);
assert.equal(code.body.moves, moves, 'unchanged sort does not move nodes');
code.sort.value = 'format'; refresh(code);
assert.deepEqual(code.body.children, [code.rows[2], code.rows[0], code.rows[1]]);
code.sort.value = 'signals'; refresh(code);
assert.deepEqual(code.body.children, code.rows);
reset(code);
assert.deepEqual(code.body.children, code.rows);

iocs.format.value = 'PDF'; iocs.flagged.checked = true; refresh(iocs);
assert.deepEqual(visible(iocs), [iocs.rows[1]]);
iocs.query.value = '192.0.2.1'; refresh(iocs);
assert.equal(visible(iocs).length, 1);
assert.equal(visible(code).length, 3);
ids.get('query').value = 'no inventory match'; ids.get('filters').emit('input');
clock.flush();
assert.equal(inventory.filter(node => !node.hidden).length, 0);
assert.equal(visible(iocs).length, 1);
assert.match(ids.get('filter-count').textContent, /^Showing 0 of 2 files/);
assert.deepEqual(charts.map(bar => bar.querySelector('meter').value), [0, 0, 0], 'empty filters clear every chart');
assert.ok(charts.every(bar => bar.querySelector('meter').max === 1), 'empty chart scales remain valid');
link.emit('click');
assert.equal(inventory.filter(node => !node.hidden).length, 2, 'file verdict navigation reveals filtered inventory');
assert.deepEqual(charts.map(bar => bar.querySelector('meter').value), [1, 1, 1], 'reset restores chart totals');

ids.get('query').value = 'missing'; ids.get('filters').emit('input');
assert.equal(ids.get('query').emit('keydown', { key: 'Enter', isComposing: true }).prevented, false);
assert.equal(clock.size, 1);
assert.equal(ids.get('query').emit('keydown', { key: 'Enter' }).prevented, true);
assert.equal(clock.size, 0);
assert.equal(inventory.filter(node => !node.hidden).length, 0, 'inventory Enter commits without submitting or navigating');
assert.equal(ids.get('query').emit('keydown', { key: 'Escape' }).prevented, true);
assert.equal(inventory.filter(node => !node.hidden).length, 2);
assert.deepEqual(visible(iocs), [iocs.rows[1]], 'inventory keyboard actions preserve intelligence filters');

code.format.value = 'PE'; code.query.value = 'missing'; code.form.emit('input');
assert.equal(code.query.emit('keydown', { key: 'Enter' }).prevented, true);
assert.equal(visible(code).length, 0);
assert.equal(code.query.emit('keydown', { key: 'Escape' }).prevented, true);
assert.equal(visible(code).length, 2, 'intelligence Escape retains the selected format');
assert.equal(code.format.value, 'PE');
assert.equal(code.query.emit('keydown', { key: 'Escape' }).prevented, false);
reset(code);

ids.get('query').value = 'alpha'; ids.get('filters').emit('input');
assert.equal(ids.get('filters').emit('submit').prevented, true);
assert.equal(clock.size, 0, 'form submission commits and cancels its pending debounce');
assert.equal(inventory.filter(node => !node.hidden).length, 1);
link.emit('click');
code.query.value = 'missing'; code.form.emit('input');
assert.equal(code.form.emit('submit').prevented, true);
assert.equal(visible(code).length, 0, 'intelligence form submission also commits immediately');
reset(code);
assert.equal(visible(iocs).length, 1, 'navigation preserves intelligence filters');
clock.flush();
reset(iocs);
assert.equal(visible(iocs).length, 3);

assert.equal(code.form.emit('submit').prevented, true);
assert.equal(iocs.form.emit('submit').prevented, true);
assert.equal(ids.get('filters').emit('submit').prevented, true);
assert.equal(dashboardContext.sortCalls, 4, 'only sort changes recompute the four explicit non-original orders');
ids.get('toggle-findings').emit('click');
assert.equal(ids.get('verdicts').classes.has('hide-findings'), true);
ids.get('filters').emit('reset');
clock.flush();
assert.equal(ids.get('verdicts').classes.has('hide-findings'), false);
assert.equal(ids.get('toggle-findings').attributes.get('aria-pressed'), 'true');
for (let index = 0; index < 10_000; index++) {
  code.query.value = index === 9_999 ? 'beta' : 'not present';
  code.form.emit('input');
}
iocs.query.value = 'link.pdf'; iocs.form.emit('input');
ids.get('query').value = 'alpha'; ids.get('filters').emit('input');
assert.equal(clock.size, 3, 'each independent panel retains just one callback');
assert.equal(visible(code).length, 3, 'typing yields before searching rows');
code.form.emit('change');
assert.deepEqual(visible(code), [code.rows[1]], 'explicit controls immediately apply the final query');
assert.equal(clock.size, 2, 'committing one panel preserves the other timers');
clock.flush();
assert.deepEqual(visible(iocs), [iocs.rows[1]]);
assert.deepEqual(inventory.filter(node => !node.hidden), [inventory[0]]);
code.query.value = 'stale'; code.form.emit('input');
code.form.emit('reset');
code.query.value = ''; // Browser default restoration follows the reset event.
assert.equal(clock.size, 1, 'reset replaces a pending search');
clock.flush();
assert.equal(visible(code).length, 3, 'reset observes restored defaults');
ids.get('query').value = 'stale'; ids.get('filters').emit('input');
link.emit('click');
assert.equal(clock.size, 0, 'navigation cancels both pending search and reset');
assert.equal(inventory.filter(node => !node.hidden).length, 2);
const inventoryMoves = ids.get('verdicts').moves;
ids.get('sort').value = 'size'; ids.get('filters').emit('change');
assert.deepEqual(ids.get('verdicts').children, [inventory[1], inventory[0], ids.get('no-results')]);
assert.equal(ids.get('verdicts').moves - inventoryMoves, 1, 'sorting moves only the misplaced row');
ids.get('filters').emit('change');
assert.equal(ids.get('verdicts').moves - inventoryMoves, 1, 'unchanged sort leaves DOM order intact');
// A reset releases cached evidence in both kinds of panel. Cheap eligibility
// filters run before text indexing, including when a new query is committed.
reset(code);
code.rows.forEach(node => { node.textReads = 0; });
code.format.value = 'ELF'; code.query.value = 'gamma'; code.form.emit('change');
assert.deepEqual(code.rows.map(node => node.textReads), [0, 0, 1]);
code.query.value = 'x86'; code.form.emit('change');
assert.equal(code.rows[2].textReads, 1, 'intelligence queries reuse a nonempty index');
reset(code);
code.rows[2].textContent = 'updated synthetic evidence';
code.query.value = 'updated'; code.form.emit('change');
assert.deepEqual(visible(code), [code.rows[2]], 'reset discards the old intelligence index');
ids.get('filters').reset(); clock.flush();
inventory.forEach(node => { node.textReads = 0; });
ids.get('min-score').value = '50'; ids.get('query').value = 'alpha'; ids.get('filters').emit('change');
assert.deepEqual(inventory.map(node => node.textReads), [1, 0], 'inventory eligibility precedes evidence indexing');
ids.get('query').value = 'pdf'; ids.get('filters').emit('change');
assert.equal(inventory[0].textReads, 1, 'inventory queries reuse a nonempty index');
ids.get('filters').reset(); clock.flush();
inventory[0].textContent = 'updated inventory evidence';
ids.get('query').value = 'updated'; ids.get('filters').emit('change');
assert.deepEqual(inventory.filter(node => !node.hidden), [inventory[0]], 'reset discards the old inventory index');
// Exercise actual inventory/intelligence wiring across multiple batches.
{
  const largeIds = new Map([...ids.keys()].map(id => [id, new Element()]));
  largeIds.get('sort').value = 'original';
  const files = Array.from({ length: 10_000 }, (_, index) => inventoryEntry('inert-' + index, index, 0, ''));
  const verdicts = largeIds.get('verdicts');
  verdicts.children = [...files, largeIds.get('no-results')];
  verdicts.children.forEach(node => { node.parent = verdicts; });
  verdicts.selectors.set('.file-entry', files);
  const panel = intelligencePanel(Array.from({ length: 2048 }, (_, index) => row('PE', 'inert-' + index, false)));
  const timers = testClock();
  const largeContext = vm.createContext({
    document: {
      getElementById: id => largeIds.get(id),
      querySelectorAll: selector => selector === '.intel-panel' ? [panel.panel] : []
    },
    setTimeout: timers.setTimeout, clearTimeout: timers.clearTimeout
  });
  vm.runInContext(fs.readFileSync(path.join(__dirname, '../src/report/interaction.js'), 'utf8') + '\n'
    + fs.readFileSync(path.join(__dirname, '../src/report/dashboard.js'), 'utf8'), largeContext);
  assert.equal(timers.size, 2, 'large inventory and intelligence initialization both yield');
  timers.flush();
  assert.equal(verdicts.attributes.get('aria-busy'), 'false');
  largeIds.get('query').value = 'inert-9999'; largeIds.get('filters').emit('change');
  panel.query.value = 'inert-2047'; panel.form.emit('change');
  assert.equal(timers.size, 2);
  assert.ok(files.reduce((sum, node) => sum + (node.textReads || 0), 0) <= 128);
  assert.ok(panel.rows.reduce((sum, node) => sum + (node.textReads || 0), 0) <= 128);
  largeIds.get('query').value = 'missing'; largeIds.get('filters').emit('change');
  timers.flush();
  assert.match(largeIds.get('filter-count').textContent, /^Showing 0 of 10000 files/);
  assert.deepEqual(panel.rows.filter(node => !node.hidden), [panel.rows[2047]], 'independent intelligence work completes after inventory replacement');
  assert.equal(verdicts.attributes.get('aria-busy'), 'false');
  assert.equal(panel.body.attributes.get('aria-busy'), 'false');
  assert.equal(largeIds.get('no-results').hidden, false);
}
console.log('PASS: report format/search/indicator filters, counts, empty states, resets, independent inventory and progressive enhancement');
