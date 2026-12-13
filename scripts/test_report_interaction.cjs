'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const testClock = require('./report_test_clock.cjs');
const clock = testClock();
let milliseconds = 0;
const context = vm.createContext({ setTimeout: clock.setTimeout, clearTimeout: clock.clearTimeout,
  Date: { now: () => milliseconds } });
vm.runInContext(fs.readFileSync(path.join(__dirname, '../src/report/interaction.js'), 'utf8')
  + '\nglobalThis.interaction = vigorReportInteraction;', context);
const { refresh, searchCache } = context.interaction;
const target = () => ({ attributes: new Map(), setAttribute(name, value) { this.attributes.set(name, value); } });

let query = 'old';
const completions = [];
const visited = [];
const element = target();
const view = refresh(element, () => {
  const selected = query;
  let count = 0;
  return { length: 10_000, visit(index) { visited.push([selected, index]); count++; },
    finish() { completions.push([selected, count]); } };
});
view.now();
assert.equal(visited.length, 128, 'large filtering performs at most 128 rows before yielding');
assert.equal(clock.size, 1);
assert.equal(element.attributes.get('aria-busy'), 'true');
clock.tick();
assert.equal(visited.length, 256);
for (let index = 0; index < 10_000; index++) { query = String(index); view.input(); }
assert.equal(clock.size, 1, 'a burst cancels both queued batches and older debounces');
assert.equal(visited.length, 256, 'typing does not synchronously filter');
clock.flush();
assert.deepEqual(completions, [['9999', 10_000]], 'only the latest job can publish totals');
assert.equal(element.attributes.get('aria-busy'), 'false');

query = 'before reset'; view.now(); view.reset(); query = 'restored defaults';
clock.flush();
assert.deepEqual(completions.at(-1), ['restored defaults', 10_000], 'reset snapshots values after native defaults are restored');
assert.ok(!completions.some(([value]) => value === 'before reset'));

// Independent views keep their own callback and busy state.
let secondVisits = 0;
const secondElement = target();
const second = refresh(secondElement, () => ({ length: 500, visit() { secondVisits++; }, finish() {} }));
query = 'independent'; view.input(); second.now();
assert.equal(clock.size, 2);
view.reset();
assert.equal(clock.size, 2);
clock.flush();
assert.equal(secondVisits, 500);
assert.equal(secondElement.attributes.get('aria-busy'), 'false');

// A slow row reduces a batch further; no hardware-specific timing assertion.
let timedVisits = 0;
refresh(target(), () => ({ length: 200, visit() { timedVisits++; milliseconds++; }, finish() {} })).now();
assert.equal(timedVisits, 8);
clock.flush();
assert.equal(timedVisits, 200);

function row(text) {
  return { reads: 0, get textContent() { this.reads++; return text; } };
}
const cache = searchCache();
const text = 'inert evidence '.repeat(2048); // 30,720 characters; shared input.
const rows = Array.from({ length: 10_000 }, () => row(text));
for (const node of rows) assert.equal(cache.includes(node, 'evidence'), true);
for (const node of rows) assert.equal(cache.includes(node, 'absent'), false);
const cached = rows.filter(node => node.reads === 1).length;
assert.equal(cached, Math.floor(1024 * 1024 / text.length), 'retained lowercase evidence stays within one Mi-character per panel');
cache.clear();
cache.includes(rows[0], 'inert');
assert.equal(rows[0].reads, 2, 'clearing a query releases cached evidence');

const oversized = row('a'.repeat(100_000) + ' END ШАБЛОН 🛡');
assert.equal(cache.includes(oversized, 'end шаблон 🛡'), true, 'long evidence is fully searchable');
assert.equal(cache.includes(oversized, 'absent'), false);
assert.equal(oversized.reads, 2, 'oversized rows are transient, never cached');
const unicode = row('Проверка ÉVIDENCE İ');
assert.equal(cache.includes(unicode, 'проверка évidence i\u0307'), true, 'Unicode lowercasing preserves the complete text');
const emptyRows = Array.from({ length: 5000 }, () => row(''));
const emptyCache = searchCache();
for (const node of emptyRows) emptyCache.includes(node, 'x');
for (const node of emptyRows) emptyCache.includes(node, 'x');
assert.equal(emptyRows.filter(node => node.reads === 1).length, 4096, 'the cache also bounds zero-length entries');
let emptyFinished = false;
const emptyElement = target();
refresh(emptyElement, () => ({ length: 0, visit() { assert.fail('empty view visited'); }, finish() { emptyFinished = true; } })).now();
assert.equal(emptyFinished, true);
assert.equal(emptyElement.attributes.get('aria-busy'), 'false');
assert.equal(clock.size, 0);

// Keyboard commits also invalidate batches already in flight. They leave
// independent views and active select filters under their caller's control.
const listeners = new Map();
const input = { value: 'old', addEventListener(name, callback) { listeners.set(name, callback); } };
let keyboardFinished;
let keyboardVisits = 0;
const keyboard = refresh(target(), () => {
  const selected = input.value;
  return { length: 10_000, visit() { keyboardVisits++; }, finish() { keyboardFinished = selected; } };
});
context.interaction.keyboardSearch(input, keyboard);
function key(properties) {
  const event = { prevented: false, preventDefault() { this.prevented = true; }, ...properties };
  listeners.get('keydown')(event);
  return event;
}
keyboard.now();
assert.equal(keyboardVisits, 128);
input.value = 'new';
assert.equal(key({ key: 'Enter', defaultPrevented: true }).prevented, false);
assert.equal(key({ key: 'Enter', isComposing: true }).prevented, false);
assert.equal(key({ key: 'Enter', keyCode: 229 }).prevented, false);
assert.equal(keyboardVisits, 128);
assert.equal(key({ key: 'Enter' }).prevented, true);
assert.equal(clock.size, 1);
assert.equal(key({ key: 'Escape' }).prevented, true);
assert.equal(input.value, '');
clock.flush();
assert.equal(keyboardFinished, '', 'a cleared query supersedes the older active batches');
assert.equal(key({ key: 'Escape' }).prevented, false);
assert.equal(key({ key: 'a' }).prevented, false);

function sortFixture(current, wanted, withAnchor = false) {
  const nodes = Array.from({ length: current.length }, (_, id) => ({ id,
    get nextElementSibling() { return container.children[container.children.indexOf(this) + 1] || null; }
  }));
  const anchor = withAnchor ? { id: 'empty' } : null;
  const container = { moves: 0, children: current.map(index => nodes[index]), insertBefore(node, next) {
    this.moves++;
    this.children.splice(this.children.indexOf(node), 1);
    this.children.splice(next === null ? this.children.length : this.children.indexOf(next), 0, node);
  } };
  if (anchor) container.children.push(anchor);
  context.interaction.reorder(container, wanted.map(index => nodes[index]), node => node, anchor);
  assert.deepEqual(container.children.map(node => node.id), withAnchor ? [...wanted, 'empty'] : wanted);
  return container.moves;
}
assert.equal(sortFixture([0, 1, 2, 3], [0, 1, 2, 3]), 0);
assert.equal(sortFixture([0, 1, 2, 3], [3, 0, 1, 2]), 1);
assert.equal(sortFixture([0, 1, 2, 3], [1, 2, 3, 0], true), 1);
assert.equal(sortFixture([0, 1, 2, 3], [3, 2, 1, 0]), 3);
// Independent quadratic reference checks the minimum move count for shuffled
// 32-row views; it does not share the production binary-search algorithm.
let seed = 11;
for (let trial = 0; trial < 128; trial++) {
  const current = Array.from({ length: 32 }, (_, index) => index);
  for (let index = current.length - 1; index > 0; index--) {
    seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
    const swap = seed % (index + 1);
    [current[index], current[swap]] = [current[swap], current[index]];
  }
  const lengths = current.map(() => 1);
  for (let index = 0; index < current.length; index++) {
    for (let before = 0; before < index; before++) {
      if (current[before] < current[index]) lengths[index] = Math.max(lengths[index], lengths[before] + 1);
    }
  }
  const wanted = Array.from({ length: current.length }, (_, index) => index);
  assert.equal(sortFixture(current, wanted, trial % 2 === 0), current.length - Math.max(...lengths));
}
console.log('Shared report interaction: PASS (bounded search memory, Unicode, yielding, cancellation, resets, independent panels, minimal DOM moves).');
