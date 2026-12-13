'use strict';
// Real Chromium interaction checks, screenshots and clean browser shutdown.
// Node 22+, no packages. Set VIGOR_PROTOTYPE_BROWSER to another Chromium binary.
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const { pathToFileURL } = require('node:url');
const { spawn } = require('node:child_process');
const root = __dirname;
const workspace = path.resolve(root, '../..');
const scratch = fs.mkdtempSync(path.join(workspace, 'target/sprint130-prototypes-'));
const binary = process.env.VIGOR_PROTOTYPE_BROWSER || path.join(workspace,
  'target/prototype-browser120/chrome-headless-shell-win64/chrome-headless-shell.exe');
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));

class Cdp {
  constructor(socket) {
    this.socket = socket; this.sequence = 0; this.pending = new Map();
    this.events = [];
    socket.addEventListener('message', event => {
      const message = JSON.parse(event.data);
      if (message.id) {
        const pending = this.pending.get(message.id);
        if (!pending) return;
        clearTimeout(pending.timer); this.pending.delete(message.id);
        if (message.error) pending.reject(new Error(message.error.message));
        else pending.resolve(message.result);
      } else this.events.push(message);
    });
  }
  static async open(url) {
    const socket = new WebSocket(url);
    await new Promise((resolve, reject) => {
      socket.addEventListener('open', resolve, { once: true });
      socket.addEventListener('error', reject, { once: true });
    });
    return new Cdp(socket);
  }
  send(method, params = {}, sessionId) {
    return new Promise((resolve, reject) => {
      const id = ++this.sequence;
      const timer = setTimeout(() => { this.pending.delete(id); reject(new Error('Timeout: ' + method)); }, 12000);
      this.pending.set(id, { resolve, reject, timer });
      this.socket.send(JSON.stringify({ id, method, params, ...(sessionId ? { sessionId } : {}) }));
    });
  }
}

async function verifyGallery(cdp) {
  const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
  const send = (method, params) => cdp.send(method, params, sessionId);
  const evaluate = async expression => {
    const result = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
    assert.ok(!result.exceptionDetails, JSON.stringify(result.exceptionDetails));
    return result.result.value;
  };
  try {
    await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable');
    await send('Page.navigate', { url: pathToFileURL(path.join(root, 'index.html')).href });
    for (let n = 0; n < 60; n++) {
      if (await evaluate(`document.readyState==='complete' && !!document.querySelector('#screens a')`)) break;
      await delay(50);
    }
    assert.equal(await evaluate('document.documentElement.lang'), 'ru');
    // Drive the shipped controls and browser history before checking every
    // capture. This also catches file-URL failures that an inert DOM cannot.
    await evaluate(`document.querySelector('#locale').value='en';document.querySelector('#locale').dispatchEvent(new Event('change'))`);
    assert.equal(await evaluate('document.documentElement.lang'), 'en');
    await evaluate(`document.querySelector('#screens a:nth-child(6)').click()`);
    assert.equal(await evaluate('document.activeElement.textContent'), 'Vault inspector');
    await evaluate(`document.querySelector('#size').value='1080';document.querySelector('#size').dispatchEvent(new Event('change'))`);
    assert.match(await evaluate('location.search'), /size=1080/);
    await evaluate('history.back()');
    for (let n = 0; n < 60 && !/size=1240/.test(await evaluate('location.search')); n++) await delay(50);
    assert.match(await evaluate('location.search'), /screen=vault-inspector&lang=en&size=1240/);
    const pages = JSON.parse(fs.readFileSync(path.join(root, 'screens.json'), 'utf8'));
    for (const page of pages) for (const capture of page.captures) {
      await evaluate(`history.replaceState(null,'', '?screen=${page.id}&lang=${capture.language}&size=${capture.window}');dispatchEvent(new PopStateEvent('popstate'))`);
      await evaluate(`document.querySelector('#preview').decode()`);
      assert.equal(await evaluate('document.documentElement.lang'), capture.language);
      assert.equal(await evaluate(`document.querySelector('#title').textContent`), page[capture.language]);
      assert.deepEqual(await evaluate(`({width:document.querySelector('#preview').naturalWidth,height:document.querySelector('#preview').naturalHeight})`),
        { width: capture.width, height: capture.height });
      assert.equal(await evaluate(`document.querySelectorAll('#screens [aria-current="page"]').length`), 1);
    }
    for (const width of [390, 320]) {
      await send('Emulation.setDeviceMetricsOverride', { width, height: 844, deviceScaleFactor: 1, mobile: true });
      assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'), true, 'Gallery reflow at ' + width);
    }
    assert.equal(cdp.events.filter(event => event.sessionId === sessionId && event.method === 'Runtime.exceptionThrown').length, 0);
    assert.equal(cdp.events.filter(event => event.sessionId === sessionId && event.method === 'Network.requestWillBeSent'
      && /^https?:/.test(event.params.request.url)).length, 0);
    console.log('PASS index.html (48 loaded captures, RU/EN controls, history, focus, mobile reflow, offline)');
    return { file: 'index.html', passed: true, captures: 48, checks: 'bilingual controls, browser history, navigation focus, image decoding, mobile reflow, no external requests or runtime errors' };
  } finally { await cdp.send('Target.closeTarget', { targetId }); }
}

(async () => {
  assert.ok(fs.existsSync(binary), 'Test browser missing. Restore the documented local Headless Shell runtime or set VIGOR_PROTOTYPE_BROWSER to a local Chromium executable.');
  const log = fs.openSync(path.join(scratch, 'browser.log'), 'w');
  const browser = spawn(binary, ['--headless', '--no-sandbox', '--single-process', '--in-process-gpu', '--disable-gpu', '--disable-software-rasterizer',
    '--disable-background-networking', '--disable-component-update', '--no-first-run',
    '--no-proxy-server', '--enable-features=NetworkServiceInProcess', '--disable-features=AudioServiceOutOfProcess,StorageServiceOutOfProcess,VizDisplayCompositor',
    '--js-flags=--max-old-space-size=128', '--remote-debugging-port=0',
    '--user-data-dir=' + path.join(scratch, 'profile'), 'about:blank'],
    { windowsHide: true, stdio: ['ignore', log, log], env: { ...process.env, TEMP: path.join(workspace, 'target/tmp'), TMP: path.join(workspace, 'target/tmp') } });
  let cdp, launchError;
  browser.on('error', error => { launchError = error; });
  try {
    let endpoint;
    for (let attempt = 0; attempt < 60; attempt++) {
      if (launchError) throw launchError;
      try {
        const port = fs.readFileSync(path.join(scratch, 'profile/DevToolsActivePort'), 'utf8').split('\n')[0];
        endpoint = await (await fetch(`http://127.0.0.1:${port}/json/version`)).json(); break;
      }
      catch { if (browser.exitCode !== null) throw new Error('Renderer exited: ' + browser.exitCode); await delay(150); }
    }
    assert.ok(endpoint, 'Browser endpoint starts');
    cdp = await Cdp.open(endpoint.webSocketDebuggerUrl);
    await cdp.send('Browser.setDownloadBehavior', { behavior: 'allow', downloadPath: scratch, eventsEnabled: true });
    const summary = [];
    for (const file of ['blue-workspace.html', 'violet-desk.html']) {
      const html = fs.readFileSync(path.join(root, file), 'utf8');
      assert.doesNotMatch(html, /https?:\/\/|user-scalable=no|maximum-scale=1|transition:\s*all|<div[^>]+onclick/);
      assert.doesNotMatch(html, /Нулевая оценка|Режим отчёта|Только отчёт/);
      const { targetId } = await cdp.send('Target.createTarget', { url: 'about:blank' });
      const { sessionId } = await cdp.send('Target.attachToTarget', { targetId, flatten: true });
      const send = (method, params) => cdp.send(method, params, sessionId);
      const evaluate = async expression => {
        const result = await send('Runtime.evaluate', { expression, returnByValue: true, awaitPromise: true });
        assert.ok(!result.exceptionDetails, JSON.stringify(result.exceptionDetails));
        return result.result.value;
      };
      const click = selector => evaluate(`document.querySelector(${JSON.stringify(selector)}).click()`);
      const capture = async name => {
        // Capture the settled screen, after the keyboard-focus checks. This
        // avoids publishing a focused skip link or the main focus outline.
        await evaluate(`document.activeElement?.blur();new Promise(resolve=>requestAnimationFrame(()=>requestAnimationFrame(resolve)))`);
        const { data } = await send('Page.captureScreenshot', { format: 'png', captureBeyondViewport: true });
        fs.writeFileSync(path.join(root, name), Buffer.from(data, 'base64'));
      };
      try {
        await send('Page.enable'); await send('Runtime.enable'); await send('Network.enable');
        await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 960, deviceScaleFactor: 1, mobile: false });
        await send('Page.navigate', { url: pathToFileURL(path.join(root, file)).href });
        for (let n = 0; n < 60; n++) {
          if (await evaluate(`document.readyState==='complete' && !!document.querySelector('#connections tr')`)) break;
          await delay(50);
        }
        assert.equal(await evaluate(`document.querySelectorAll('#connections tr').length`), 4);
        await evaluate('localStorage.clear()');
        assert.equal(await evaluate(`document.querySelector('#target').hidden`), true);
        assert.equal(await evaluate(`document.querySelectorAll('input:not([aria-label]):not([id]):not(label input)').length`), 0);
        assert.equal(await evaluate(`document.querySelectorAll('.table[tabindex="0"][aria-label]').length`), 2);
        assert.equal(fs.existsSync(path.join(scratch, 'vigor-demo-ip.json')), false, 'No background logging');
        await capture(file.replace('.html', '.png'));
        // The mode must follow browser history even when an older URL has
        // no mode parameter. A previous Custom choice must not leak back.
        await click('[data-view=network]');
        await click('[name=mode][value=custom]');
        await evaluate('history.back()');
        for (let n = 0; n < 60 && await evaluate(`new URL(location.href).searchParams.get('view')==='network'`); n++) await delay(50);
        assert.equal(await evaluate(`document.querySelector('[name=mode]:checked').value`), 'quick');
        assert.equal(await evaluate(`document.querySelector('#target').hidden`), true);
        await evaluate('history.forward()');
        for (let n = 0; n < 60 && await evaluate(`new URL(location.href).searchParams.get('view')!=='network'`); n++) await delay(50);
        assert.equal(await evaluate(`document.querySelector('[name=mode]:checked').value`), 'custom');
        await click('[data-view=scan]');
        await click('[name=mode][value=custom]');
        assert.equal(await evaluate(`document.querySelector('#target').hidden`), false);
        await click('#start');
        assert.equal(await evaluate(`document.querySelector('#scan-form fieldset').disabled`), true);
        assert.equal(await evaluate(`document.activeElement.id`), 'cancel');
        await click('#cancel');
        assert.equal(await evaluate(`document.querySelector('#scan-form fieldset').disabled`), false);
        assert.equal(await evaluate(`document.activeElement.id`), 'start');
        assert.match(await evaluate(`document.querySelector('#notice').textContent`), /остановлена/);
        await click('#start'); await delay(900);
        assert.equal(await evaluate(`document.querySelector('#result').hidden`), false);
        assert.equal(await evaluate(`document.querySelector('#scan-form fieldset').disabled`), false);
        await capture(file.replace('.html', '-results.png'));
        await click('#result [data-inspect]');
        assert.equal(await evaluate(`document.querySelector('#inspector').open`), true);
        await send('Input.dispatchKeyEvent', { type: 'keyDown', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
        await send('Input.dispatchKeyEvent', { type: 'keyUp', key: 'Escape', code: 'Escape', windowsVirtualKeyCode: 27 });
        assert.equal(await evaluate(`document.querySelector('#inspector').open`), false);
        await click('[data-view=network]');
        assert.match(await evaluate(`document.querySelector('#connections td').textContent`), /192\.0\.2\.42/);
        assert.equal(await evaluate(`document.querySelector('#ip-log').textContent`), 'Записать логи IP');
        await capture(file.replace('.html', '-network.png'));
        await click('#active');
        assert.equal(await evaluate(`document.querySelectorAll('#connections tr').length`), 2);
        await evaluate(`document.querySelector('#query').value='absent';document.querySelector('#query').dispatchEvent(new Event('input'))`);
        assert.equal(await evaluate(`document.querySelector('#empty').hidden`), false);
        await evaluate(`document.querySelector('#query').value='192.0.2.42';document.querySelector('#query').dispatchEvent(new Event('input'))`);
        assert.equal(await evaluate(`document.querySelectorAll('#connections tr').length`), 1);
        assert.match(await evaluate('location.search'), /active=1/);
        await send('Page.reload'); await delay(200);
        assert.equal(await evaluate(`document.querySelectorAll('#connections tr').length`), 1, 'Filter survives reload');
        await click('#ip-log'); await delay(200);
        const ipLog = JSON.parse(fs.readFileSync(path.join(scratch, 'vigor-demo-ip.json'), 'utf8'));
        assert.equal(ipLog.synthetic, true); assert.equal(ipLog.connections.length, 4);
        fs.unlinkSync(path.join(scratch, 'vigor-demo-ip.json'));
        await click('[data-view=vault]'); await click('#inspect-vault');
        assert.equal(await evaluate(`document.querySelector('#inspector').open`), true);
        await capture(file.replace('.html', '-vault.png'));
        await click('#close'); await click('[data-view=settings]');
        await evaluate(`document.querySelector('[name=threads]').value='1';document.querySelector('[name="api-key"]').value='inert-test-secret'`);
        await click('#settings-form button');
        assert.match(await evaluate(`document.querySelector('#notice').textContent`), /сохранены/);
        assert.doesNotMatch(await evaluate('JSON.stringify(localStorage)'), /inert-test-secret/);
        await send('Page.reload'); await delay(200);
        assert.equal(await evaluate(`document.querySelector('[name=threads]').value`), '1');
        // Omitted FormData checkboxes must also restore their saved false state.
        await click('[name=forge]'); await click('[name=local]');
        await click('#settings-form button');
        await send('Page.reload'); await delay(200);
        assert.equal(await evaluate(`document.querySelector('[name=forge]').checked && document.querySelector('[name=local]').checked`), true);
        await click('[name=forge]'); await click('[name=local]');
        await click('#settings-form button');
        // Simulate older or edited storage containing an API key and an
        // unsaved checkbox value; neither may overwrite the saved UI state.
        await evaluate(`const key='vigor-demo-'+document.querySelector('.brand small').textContent;const saved=JSON.parse(localStorage.getItem(key));saved['api-key']='inert-test-secret';localStorage.setItem(key,JSON.stringify(saved));document.querySelector('[name=forge]').checked=true`);
        await send('Page.reload'); await delay(200);
        assert.equal(await evaluate(`document.querySelector('[name=forge]').checked || document.querySelector('[name=local]').checked`), false);
        assert.equal(await evaluate(`document.querySelector('[name="api-key"]').value`), '');
        await click('#settings-form button');
        assert.doesNotMatch(await evaluate('JSON.stringify(localStorage)'), /inert-test-secret/);
        await capture(file.replace('.html', '-settings.png'));
        await click('[data-view=scan]'); await click('#report'); await delay(200);
        assert.match(fs.readFileSync(path.join(scratch, 'vigor-demo-report.html'), 'utf8'), /248/);
        fs.unlinkSync(path.join(scratch, 'vigor-demo-report.html'));
        // Completing the demonstration in another view must leave a user
        // typing in settings focused on that field.
        await click('#start'); await click('[data-view=settings]');
        await evaluate(`document.querySelector('[name=excluded]').focus()`);
        await delay(900);
        assert.equal(await evaluate('document.activeElement.name'), 'excluded');
        for (const view of ['scan', 'network', 'vault', 'settings']) {
          await click(`[data-view=${view}]`);
          await send('Emulation.setDeviceMetricsOverride', { width: 390, height: 844, deviceScaleFactor: 1, mobile: true });
          assert.equal(await evaluate('document.documentElement.scrollWidth <= innerWidth'), true, 'No page overflow: ' + view);
          if (view === 'scan') {
            assert.equal(await evaluate(`document.querySelector('#report').getClientRects().length > 0`), true, 'Report export remains available on mobile');
            await click('#report'); await delay(200);
            assert.match(fs.readFileSync(path.join(scratch, 'vigor-demo-report.html'), 'utf8'), /248/);
            fs.unlinkSync(path.join(scratch, 'vigor-demo-report.html'));
          }
          if (view === 'vault') {
            await evaluate(`document.querySelector('#inspect-vault').focus()`);
            await click('#inspect-vault');
            assert.equal(await evaluate(`document.querySelector('#inspector').open`), true);
            await click('#close');
            assert.equal(await evaluate(`document.activeElement.id`), 'inspect-vault', 'Modal returns keyboard focus');
          }
          await capture(file.replace('.html', '-' + view + '-mobile.png'));
          await send('Emulation.setDeviceMetricsOverride', { width: 1440, height: 960, deviceScaleFactor: 1, mobile: false });
        }
        const exceptions = cdp.events.filter(event => event.sessionId === sessionId && event.method === 'Runtime.exceptionThrown');
        assert.equal(exceptions.length, 0, 'No runtime exceptions');
        const external = cdp.events.filter(event => event.sessionId === sessionId && event.method === 'Network.requestWillBeSent'
          && /^https?:/.test(event.params.request.url));
        assert.equal(external.length, 0, 'Works without network requests');
        summary.push({ file, passed: true, checks: 'scan lock/cancel/focus, URL back/forward, background completion focus, review, active-first/search/reload, explicit downloads, vault/modal focus, settings including unchecked boxes and credential isolation, mobile export/reflow, no network or runtime errors' });
        console.log('PASS', file);
      } finally { await cdp.send('Target.closeTarget', { targetId }); }
    }
    summary.push(await verifyGallery(cdp));
    fs.writeFileSync(path.join(scratch, 'verification.json'), JSON.stringify(summary, null, 2));
    console.log('Verification:', path.join(scratch, 'verification.json'));
  } finally {
    if (cdp) { await cdp.send('Browser.close').catch(() => {}); cdp.socket.close(); }
    if (browser.exitCode === null) browser.kill();
    fs.closeSync(log);
  }
})().catch(error => { console.error(error); process.exitCode = 1; });
