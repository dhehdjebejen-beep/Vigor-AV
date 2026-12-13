'use strict';
// Execute the shipped gallery script against a small inert DOM, as the report
// interaction checks do. Native WPF capture/layout checks run separately.
const assert = require('node:assert/strict');
const crypto = require('node:crypto');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const root = path.resolve(__dirname, '../_ui_prototypes/vigor_redesign');
const pages = JSON.parse(fs.readFileSync(path.join(root, 'screens.json'), 'utf8'));
const html = fs.readFileSync(path.join(root, 'index.html'), 'utf8');
assert.equal(pages.length, 15);
let captures = 0;
for (const page of pages) {
  for (const language of ['ru', 'en']) assert.ok(page.captures.some(c => c.language === language));
  for (const capture of page.captures) {
    const bytes = fs.readFileSync(path.join(root, 'screenshots', capture.file));
    assert.equal(crypto.createHash('sha256').update(bytes).digest('hex'), capture.sha256);
    assert.equal(bytes.readUInt32BE(16), capture.width);
    assert.equal(bytes.readUInt32BE(20), capture.height);
    captures++;
  }
}
assert.equal(captures, 48);
for (const language of ['ru', 'en']) assert.ok(fs.statSync(path.join(root, `screenshots/contact-sheet-${language}.jpg`)).size > 0);
assert.doesNotMatch(html, /https?:\/\/|<div[^>]*onclick|user-scalable=no|maximum-scale=1/i);
for (const id of ['locale', 'size']) assert.match(html, new RegExp(`<label for="${id}"`));
assert.match(html, /aria-live="polite"/);

class Element {
  constructor() { this.attributes = new Map(); this.listeners = new Map(); this.children = []; this.value = ''; }
  setAttribute(key, value) { this.attributes.set(key, value); }
  getAttribute(key) { return this.attributes.get(key); }
  replaceChildren(...children) { this.children = children; }
  addEventListener(name, callback) { this.listeners.set(name, callback); }
  querySelector() { return this.children.find(c => c.attributes.get('aria-current') === 'page'); }
  focus() { this.focused = true; }
  emit(name, event = {}) { this.listeners.get(name)(event); }
}
const elements = new Map([...html.matchAll(/id="([^"]+)"/g)].map(match => [match[1], new Element()]));
const skip = new Element();
const document = {
  documentElement: {},
  getElementById(id) { assert.ok(elements.has(id), `existing HTML control ${id}`); return elements.get(id); },
  querySelector(selector) { assert.equal(selector, '.skip'); return skip; },
  createElement(tag) { assert.equal(tag, 'a'); return new Element(); }
};
const location = {
  href: 'http://127.0.0.1:8798/index.html?screen=missing&lang=unknown&size=0',
  get search() { return new URL(this.href).search; }
};
const history = { pushState(_, __, url) { location.href = new URL(url, location.href).href; }, replaceState(_, __, url) { location.href = new URL(url, location.href).href; } };
const listeners = new Map();
const context = vm.createContext({ document, location, history, URL, URLSearchParams, Intl,
  window: {}, Option: function(text, value, _, selected) { return { text, value, selected }; },
  addEventListener(name, callback) { listeners.set(name, callback); }
});
vm.runInContext(fs.readFileSync(path.join(root, 'screens.js'), 'utf8'), context);
vm.runInContext(fs.readFileSync(path.join(root, 'preview.js'), 'utf8'), context);
const element = id => elements.get(id);
assert.equal(document.documentElement.lang, 'ru');
assert.equal(element('title').textContent, 'Обзор');
assert.match(location.search, /screen=home&lang=ru&size=1240/);
for (const page of pages) {
  for (const capture of page.captures) {
    location.href = `http://127.0.0.1:8798/?screen=${page.id}&lang=${capture.language}&size=${capture.window}`;
    listeners.get('popstate')();
    assert.equal(document.documentElement.lang, capture.language);
    assert.equal(element('title').textContent, page[capture.language]);
    assert.equal(element('preview').src, 'screenshots/' + capture.file);
    assert.equal(element('preview').width, capture.width);
    assert.equal(element('preview').height, capture.height);
    assert.ok(element('preview').alt.includes(page[capture.language]));
    assert.equal(element('original').href, element('preview').src);
    assert.equal(element('screens').querySelector().textContent, page[capture.language]);
    assert.equal(element('size').children.filter(option => option.selected).length, 1);
  }
}
element('locale').value = 'en'; element('locale').emit('change');
assert.equal(document.documentElement.lang, 'en');
assert.equal(element('studies').textContent, 'Interactive design studies (Russian):');
assert.equal(element('blue-study').textContent, 'Blue workspace');
assert.equal(element('violet-study').textContent, 'Violet desk');
assert.match(location.search, /lang=en/);
const home = element('screens').children[0];
let prevented = false;
home.emit('click', { preventDefault() { prevented = true; } });
assert.equal(prevented, true);
assert.equal(element('title').textContent, 'Overview');
assert.equal(element('screens').querySelector().focused, true);
assert.equal(element('size').children.length, 2);
element('size').value = '1080'; element('size').emit('change');
assert.match(element('preview').src, /1080\.png$/);
assert.match(location.search, /size=1080/);
const before = location.href;
element('screens').children[1].emit('click', { ctrlKey: true, preventDefault() { assert.fail('modified click must retain native navigation'); } });
assert.equal(location.href, before);
console.log(`UI preview: PASS (${captures} capture hashes/dimensions, 15 bilingual screens, URL state, navigation, focus, sizing, modified clicks).`);
