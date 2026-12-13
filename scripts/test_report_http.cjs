// Dependency-free export fuzzing against the actual built scanner process.
// Run after cargo build: node --max-old-space-size=128 scripts/test_report_http.cjs
'use strict';
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const net = require('node:net');
const {once} = require('node:events');
const {spawn} = require('node:child_process');
const {validate} = require('../src/web/schema.js');
const root = path.resolve(__dirname, '..');
const schema = JSON.parse(fs.readFileSync(path.join(root, 'src/report/schema.json'), 'utf8'));

// An independent RFC 4180 reader verifies record and column boundaries, not
// just the presence of escaped substrings. Records may contain quoted CR/LF.
function records(text) {
  const rows = [], row = [];
  let value = '', quoted = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (ch === '"') {
      if (quoted && text[i + 1] === '"') { value += '"'; i++; }
      else quoted = !quoted;
    } else if (!quoted && ch === ',') {
      row.push(value); value = '';
    } else if (!quoted && ch === '\r') {
      assert.equal(text[++i], '\n', 'CSV record separator');
      row.push(value); rows.push(row.splice(0)); value = '';
    } else {
      assert.ok(quoted || ch !== '\n', 'unquoted CSV newline');
      value += ch;
    }
  }
  assert.equal(quoted, false);
  assert.equal(value, '');
  assert.equal(row.length, 0);
  return rows;
}

async function run() {
  // Select an unused loopback port without assuming a developer's default is free.
  const reservation = net.createServer();
  reservation.listen(0, '127.0.0.1');
  await once(reservation, 'listening');
  const port = reservation.address().port;
  await new Promise((resolve, reject) => reservation.close(error => error ? reject(error) : resolve()));
  const binary = path.resolve(root, process.env.CARGO_TARGET_DIR || 'target', 'debug', process.platform === 'win32' ? 'vigor_scanner.exe' : 'vigor_scanner');
  const fixtures = path.join(root, 'target/test-fixtures');
  fs.mkdirSync(fixtures, {recursive: true});
  const directory = fs.mkdtempSync(path.join(fixtures, 'report-http-'));
  const stdoutPath = path.join(directory, 'stdout.txt'), stderrPath = path.join(directory, 'stderr.txt');
  let server;
  try {
    // A harmless marker guarantees nonzero-score evidence in threat exports.
    // Keep this runtime rule under the workspace; no live threat fixture is used.
    const rules = path.join(directory, 'rules');
    fs.mkdirSync(rules);
    fs.writeFileSync(path.join(rules, 'report.yar'), 'rule report_fixture { strings: $a = "VIGOR_REPORT_FIXTURE" condition: $a }');
    // File handles also work in Windows sandboxes that prohibit child-process
    // named pipes. Only this workspace owns the logs, fixtures and cleanup.
    const stdout = fs.openSync(stdoutPath, 'wx'), stderr = fs.openSync(stderrPath, 'wx');
    try {
      server = spawn(binary, ['serve', '--port', String(port), '--rules', rules, '--max-file-size', '65536'], {
        cwd: root, windowsHide: true, stdio: ['ignore', stdout, stderr]
      });
    } finally { fs.closeSync(stdout); fs.closeSync(stderr); }
    await new Promise((resolve, reject) => {
      let poll;
      const timer = setTimeout(() => { clearTimeout(poll); reject(new Error('Scanner startup timeout')); }, 15_000);
      const ready = () => {
        if (fs.readFileSync(stdoutPath, 'utf8').includes('Vigor local dashboard:')) { clearTimeout(timer); resolve(); }
        else poll = setTimeout(ready, 25);
      };
      server.once('error', error => { clearTimeout(timer); clearTimeout(poll); reject(error); });
      server.once('exit', code => {
        clearTimeout(timer); clearTimeout(poll);
        reject(new Error(`Scanner exited (${code}): ${fs.readFileSync(stderrPath, 'utf8').slice(-4096)}`));
      });
      ready();
    });
    const origin = `http://127.0.0.1:${port}`;
    const request = target => fetch(`${origin}${target}`, {signal: AbortSignal.timeout(15_000)});
    const config = await (await request('/api/config')).json();
    assert.equal(validate(config, schema).valid, true);
    let checks = 1, seed = 0x64c0ffee;
    const alphabet = ['a', 'é', 'я', '界', '😀', '"', "'", ',', '<', '>', '=', '+', '-', '@', '\u202e', '\u2066', '\u2069'];
    const prefixes = ['=', '+', '-', '@', ' =', '\ufeff=', '\u200d=', 'safe-'];
    const markers = new Map([
      ['\u202e', '⟦U+202E RIGHT-TO-LEFT OVERRIDE⟧'],
      ['\u2066', '⟦U+2066 LEFT-TO-RIGHT ISOLATE⟧'],
      ['\u2069', '⟦U+2069 POP DIRECTIONAL ISOLATE⟧']
    ]);
    const visibleText = value => value.replace(/[\u202e\u2066\u2069]/gu, ch => markers.get(ch));
    const payload = 'VIGOR_REPORT_FIXTURE inert notes https://example.invalid/a,%22quoted%22?value=%3Ctag%3E\n192.0.2.1\n';
    const names = Array.from({length: 128}, (_, caseIndex) => {
      let name = prefixes[caseIndex % prefixes.length] + '<img data-probe="inert">';
      for (let index = 0; index < caseIndex % 24; index++) {
        seed = (Math.imul(seed, 1664525) + 1013904223) >>> 0;
        name += alphabet[seed % alphabet.length];
      }
      return name + '.txt';
    });
    names.push('a'.repeat(240), 'é'.repeat(120), '界'.repeat(80), '😀'.repeat(60));
    // Percent-looking text is filename evidence, never another query to parse.
    names.push('report%26format%3Dthreat-csv+.txt');
    for (const [caseIndex, name] of names.entries()) {
      // Encode token delimiters so the test compares complete IOC values rather
      // than depending on the extractor's deliberately conservative boundaries.
      const encoded = encodeURIComponent(Array.from(name).slice(-24).join(''))
        .replace(/[!'()*]/g, ch => `%${ch.charCodeAt(0).toString(16).toUpperCase()}`);
      const url = `https://ioc-${caseIndex}.invalid/a%2C%22${encoded}%22?value=%3Ctag%3E&case=${caseIndex}`;
      const body = `${payload}${url}\n192.0.2.${caseIndex + 1}\n`;
      const visibleName = visibleText(name);
      const escapedName = visibleName.replace(/[&<>"']/g, ch => ({'&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;'}[ch]));
      let expectedIocs;
      for (const format of ['json', 'html', 'csv', 'threat-json', 'threat-html', 'threat-csv']) {
        const threat = format.startsWith('threat-'), encoding = format.replace('threat-', '');
        const response = await fetch(`${origin}/api/analyze?name=${encodeURIComponent(name)}&format=${format}`, {
          method: 'POST', headers: {'Content-Type': 'application/octet-stream', 'X-Vigor-Request': '1', Origin: origin},
          body, signal: AbortSignal.timeout(15_000)
        });
        assert.equal(response.status, 200, `${caseIndex}: ${format}`);
        assert.equal(response.headers.get('transfer-encoding'), 'chunked');
        assert.equal(response.headers.get('x-content-type-options'), 'nosniff');
        const text = await response.text();
        if (encoding === 'json') {
          const data = JSON.parse(text), result = validate(data, schema);
          assert.equal(result.valid, true, result.errors.join('\n'));
          const report = threat ? data : data.report;
          assert.equal(report.files.length, 1);
          assert.equal(report.files[0].path, name);
          assert.ok(report.files[0].score > 0);
          assert.equal(report.view, threat ? 'threats' : undefined);
          assert.ok(report.files[0].intelligence.iocs.indicators.some(ioc => ioc.value.startsWith('https://example.invalid/')));
          const iocs = report.files[0].intelligence.iocs.indicators.map(ioc => [ioc.kind, ioc.value, ioc.source, ioc.offset]);
          assert.ok(iocs.some(ioc => ioc[1] === url), `IOC URL changed in case ${caseIndex}`);
          assert.ok(iocs.some(ioc => ioc[1] === `192.0.2.${caseIndex + 1}`));
          if (expectedIocs) assert.deepEqual(iocs, expectedIocs, 'full and threat IOC evidence agree');
          else expectedIocs = iocs;
          assert.ok(!/[<>&\u202e\u2066\u2069]/u.test(text), 'JSON is safe in HTML raw-text contexts');
        } else if (encoding === 'html') {
          assert.equal(response.headers.get('content-disposition'), 'attachment; filename="vigor-report.html"');
          assert.ok(text.startsWith('<!doctype html>'));
          assert.ok(!text.includes('<img data-probe="inert">'));
          assert.ok(text.includes(escapedName), `HTML filename changed in case ${caseIndex}`);
          assert.ok(!/[\u202e\u2066\u2069]/u.test(text));
          const displayedUrl = threat ? url : url.slice(0, 256);
          assert.ok(text.includes(displayedUrl.replace(/&/g, '&amp;')), `HTML IOC preview changed in case ${caseIndex}: ${format}`);
          if (!threat && url.length > 256) assert.ok(text.includes('(display truncated)'));
        } else {
          assert.equal(response.headers.get('content-disposition'), 'attachment; filename="vigor-report.csv"');
          const rows = records(text);
          assert.ok(rows.length > 2 && rows.every(row => row.length === 15));
          const expected = (caseIndex < 128 && caseIndex % prefixes.length !== 7 ? "'" : '') + visibleName;
          for (const row of rows.slice(1)) assert.equal(row[2], expected, `CSV path in case ${caseIndex}`);
          assert.ok(rows.some(row => row[1] === (threat ? 'threat_ioc' : 'ioc') && row[11].startsWith('https://example.invalid/')));
          assert.deepEqual(rows.filter(row => row[1] === (threat ? 'threat_ioc' : 'ioc'))
            .map(row => [row[10], row[11], row[12], row[13] === '' ? null : Number(row[13])]),
          expectedIocs.map(([kind, value, source, offset]) => [kind, visibleText(value), source, offset]),
          'CSV preserves every IOC, its provenance, and its original offset');
        }
        checks++;
      }
    }
    // Rejected encodings and parameter confusion must leave the listener usable.
    for (const format of ['threat-json', 'threat-html', 'threat-csv']) {
      const response = await fetch(`${origin}/api/analyze?name=clean.txt&format=${format}`, {
        method: 'POST', headers: {'Content-Type': 'application/octet-stream', 'X-Vigor-Request': '1', Origin: origin},
        body: 'ordinary synthetic notes', signal: AbortSignal.timeout(15_000)
      });
      assert.equal(response.status, 200);
      const text = await response.text();
      if (format === 'threat-json') {
        const report = JSON.parse(text);
        assert.equal(validate(report, schema).valid, true);
        assert.deepEqual(report.files, []);
        assert.equal(report.summary.scanned, 1);
      } else if (format === 'threat-csv') assert.equal(records(text).length, 1);
      else assert.ok(text.includes('No nonzero-score file verdicts'));
      checks++;
    }
    for (const query of [
      'name=%00bad', 'name=%FF', 'name=%', 'name=%0', 'name=%GG', 'name=%C0%AF',
      'name=%ED%A0%80', 'name=%F4%90%80%80', 'name=%0D%0AX-Name%3Aevil',
      `name=${'a'.repeat(241)}`, `name=${encodeURIComponent('é'.repeat(121))}`,
      `name=${encodeURIComponent('界'.repeat(81))}`, `name=${encodeURIComponent('😀'.repeat(61))}`,
      'name=a&name=b', 'name=a&format=csv&format=json',
      'name=a&format=threat-json&format=threat-csv',
      'name=a&format=threat-html&format=html', 'name=a&format=threat-xml',
      'name=a&format=threat-json&%66ormat=csv', 'name=a&format=threat%2Djson',
      'name=a%26format%3Dcsv&format=threat-json'
    ]) {
      const response = await fetch(`${origin}/api/analyze?${query}`, {
        method: 'POST', headers: {'Content-Type': 'application/octet-stream', 'X-Vigor-Request': '1', Origin: origin},
        body: payload, signal: AbortSignal.timeout(15_000)
      });
      assert.equal(response.status, 400);
      await response.text();
      checks++;
    }
    assert.deepEqual(await (await request('/api/config')).json(), config);
    console.log(`Live report export stress: PASS (${checks + 1} checks, ${names.length} names across full and threat JSON/HTML/CSV)`);
  } finally {
    if (server?.pid && server.exitCode === null && server.signalCode === null) {
      const exited = once(server, 'exit');
      server.kill();
      await exited;
    }
    fs.rmSync(directory, {recursive: true, force: true});
  }
}

run().catch(error => { console.error(error); process.exitCode = 1; });
