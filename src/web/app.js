(() => {
  'use strict';
  const get = id => document.getElementById(id);
  const bidiNames = new Map([
    ['\u061c', 'ARABIC LETTER MARK'], ['\u200e', 'LEFT-TO-RIGHT MARK'], ['\u200f', 'RIGHT-TO-LEFT MARK'],
    ['\u202a', 'LEFT-TO-RIGHT EMBEDDING'], ['\u202b', 'RIGHT-TO-LEFT EMBEDDING'], ['\u202c', 'POP DIRECTIONAL FORMATTING'],
    ['\u202d', 'LEFT-TO-RIGHT OVERRIDE'], ['\u202e', 'RIGHT-TO-LEFT OVERRIDE'], ['\u2066', 'LEFT-TO-RIGHT ISOLATE'],
    ['\u2067', 'RIGHT-TO-LEFT ISOLATE'], ['\u2068', 'FIRST STRONG ISOLATE'], ['\u2069', 'POP DIRECTIONAL ISOLATE'],
    ['\u206a', 'INHIBIT SYMMETRIC SWAPPING'], ['\u206b', 'ACTIVATE SYMMETRIC SWAPPING'], ['\u206c', 'INHIBIT ARABIC FORM SHAPING'],
    ['\u206d', 'ACTIVATE ARABIC FORM SHAPING'], ['\u206e', 'NATIONAL DIGIT SHAPES'], ['\u206f', 'NOMINAL DIGIT SHAPES']
  ]);
  const displayText = value => String(value).replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f\u061c\u200e\u200f\u202a-\u202e\u2066-\u206f]/g, ch => `⟦U+${ch.codePointAt(0).toString(16).toUpperCase().padStart(4, '0')}${bidiNames.has(ch) ? ` ${bidiNames.get(ch)}` : ''}⟧`);
  const node = (tag, text, className) => {
    const item = document.createElement(tag);
    if (text !== undefined) item.textContent = displayText(text);
    if (className) item.className = className;
    return item;
  };
  const hex = value => value === null ? 'Unmapped' : typeof value === 'string' && /^0x[0-9a-f]+$/i.test(value) ? value : `0x${Number(value).toString(16)}`;
  const status = (text, error = false) => { get('status').textContent = displayText(text); get('status').className = error ? 'error' : ''; };
  let config, responseSchema, busy = false;
  const validate = value => {
    if (!responseSchema || !window.VigorSchema) throw new Error('Report schema is unavailable.');
    const result = window.VigorSchema.validate(value, responseSchema);
    if (!result.valid) throw new Error(`Invalid scanner response: ${result.errors[0]}`);
  };
  function table(id, headings, rows, empty = 'No evidence of this type was recovered.') {
    const container = get(id);
    container.replaceChildren();
    if (!rows.length) { container.append(node('p', empty, 'empty')); return; }
    const wrap = node('div', undefined, 'table-wrap');
    const grid = node('table');
    const head = node('thead'), tr = node('tr');
    for (const heading of headings) { const th = node('th', heading); th.scope = 'col'; tr.append(th); }
    head.append(tr); grid.append(head);
    const body = node('tbody');
    for (const values of rows) { const row = node('tr'); for (const value of values) row.append(node('td', value)); body.append(row); }
    grid.append(body); wrap.append(grid); container.append(wrap);
  }
  function entropy(sections, truncated) {
    const container = get('entropy'); container.replaceChildren();
    if (!sections.length) { container.append(node('p', 'No supported executable section entropy is available.', 'empty')); return; }
    const svgNode = (tag, attributes, text) => {
      const result = document.createElementNS('http://www.w3.org/2000/svg', tag);
      for (const [name, value] of Object.entries(attributes)) result.setAttribute(name, String(value));
      if (text !== undefined) result.textContent = displayText(text);
      return result;
    };
    const height = 50 + sections.length * 32;
    const chart = svgNode('svg', {viewBox: `0 0 900 ${height}`, role: 'img', 'aria-label': 'Per-section entropy from zero to eight bits per byte', class: 'entropy-chart'});
    for (let value = 0; value <= 8; value += 2) {
      const x = 190 + value / 8 * 600;
      chart.append(svgNode('line', {x1: x, y1: 26, x2: x, y2: height - 8, stroke: '#29374a'}), svgNode('text', {x, y: 15, 'text-anchor': 'middle'}, String(value)));
    }
    sections.forEach((section, index) => {
      const y = 37 + index * 32;
      const name = section.name || '(unnamed)';
      const label = svgNode('text', {x: 0, y: y + 13}, name.length > 24 ? `${name.slice(0, 23)}…` : name);
      label.append(svgNode('title', {}, name));
      chart.append(label, svgNode('rect', {x: 190, y, width: Math.max(0, Math.min(8, section.entropy)) / 8 * 600, height: 18, rx: 3, fill: '#85efba'}), svgNode('text', {x: 810, y: y + 13, class: 'value'}, section.entropy.toFixed(3)));
    });
    const wrap = node('div', undefined, 'table-wrap'); wrap.append(chart); container.append(wrap);
    if (truncated) container.append(node('p', 'Some sections were omitted at the report limit.', 'warning'));
  }
  function render(data) {
    const file = data.report.files[0], intel = file.intelligence;
    const yara = file.findings.filter(f => f.engine === 'signature-rules');
    get('results').hidden = false;
    get('filename').textContent = displayText(file.path);
    get('file-meta').textContent = `${file.size.toLocaleString()} bytes · ${file.elapsed_ms.toFixed(1)} ms · ${file.status.kind}`;
    get('verdict').textContent = file.status.kind === 'scanned' ? file.severity : 'Incomplete';
    get('verdict').dataset.severity = file.severity;
    get('score').replaceChildren(document.createTextNode(String(file.score)), node('small', '/ 100'));
    get('scan-state').textContent = file.status.kind === 'scanned' ? 'Static evidence score' : 'Analysis did not complete';
    get('match-count').textContent = String(yara.length);
    get('ioc-count').textContent = String(intel.iocs.indicators.length);
    const hashMatch = file.findings.some(f => f.rule_id === 'db.sha256');
    get('hash-verdict').textContent = !data.database_configured ? 'Hash feed not checked: no database configured.' : hashMatch ? 'Exact SHA-256 match in the configured local feed.' : 'No exact SHA-256 match in the configured local feed.';
    table('hashes', ['Digest', 'Value'], file.hashes ? Object.entries(file.hashes).map(([key, value]) => [key, value]) : [], 'Complete hashes are unavailable.');
    get('cert-verdict').textContent = `${intel.certificate_sha256.length} embedded DER certificate fingerprint(s). ${data.database_configured ? 'Compared with the configured certificate feed.' : 'Certificate feed not checked.'} Signature validity, signer identity, and trust are not verified.`;
    table('certificates', ['Certificate SHA-256', 'Feed result'], intel.certificate_sha256.map(digest => [digest, !data.database_configured ? 'Not checked' : file.findings.some(f => f.rule_id === 'db.certificate.sha256' && f.explanation.includes(digest)) ? 'Exact certificate feed match' : 'No exact match']));
    table('matches', ['Rule', 'Offset', 'Rule pack / evidence'], yara.map(f => [f.rule_id, hex(f.offset), f.explanation]), 'No enabled YARA rules matched.');
    entropy(intel.sections, intel.sections_truncated);
    table('instructions', ['Virtual address', 'File offset', 'Bytes', 'Instruction class', 'Branch target'], intel.entry_instructions.map(i => [hex(i.address), hex(i.offset), i.bytes, i.kind, i.target === null ? '—' : hex(i.target)]), 'No supported x86/x64 entry point was available.');
    if (intel.entry_instructions_truncated) get('instructions').append(node('p', 'Listing truncated at the bounded instruction / byte limit.', 'warning'));
    table('links', ['Destination', 'Original offset', 'URL indicators'], intel.phishing_iocs.map(i => [i.value, hex(i.offset), i.indicators.join(', ') || 'See document findings for context']));
    if (intel.phishing_iocs_truncated) get('links').append(node('p', 'Some document links were omitted at the report limit.', 'warning'));
    get('ioc-completeness').textContent = intel.iocs.complete ? 'Bounded extraction completed.' : 'Partial extraction: an input, transform, preview, or indicator limit was reached.';
    get('ioc-completeness').className = intel.iocs.complete ? 'quiet' : 'warning';
    table('iocs', ['Type', 'Candidate value', 'Source', 'Original offset'], intel.iocs.indicators.map(i => [i.kind, i.value, i.source === 'document' ? 'Document parser' : i.decoded_source === null ? 'Original text' : `Decoded #${i.decoded_source + 1}`, hex(i.offset)]));
    get('decoded').replaceChildren();
    intel.iocs.decoded.forEach((source, index) => {
      const details = node('details');
      details.append(node('summary', `#${index + 1} · ${source.transform} · depth ${source.depth} · parent ${source.parent === null ? 'original' : `#${source.parent + 1}`}`), node('pre', source.text));
      get('decoded').append(details);
    });
    if (!intel.iocs.decoded.length) get('decoded').append(node('p', 'No decoded representations were recovered.', 'empty'));
    table('findings', ['Engine', 'Rule / limit', 'Offset', 'Explanation'], file.findings.map(f => [f.engine, f.rule_id, hex(f.offset), f.explanation]), 'No findings were recorded. A zero score is not a safety guarantee.');
  }
  async function analyze(files) {
    if (busy || !config) return;
    if (files.length !== 1) { status('Choose one file at a time.', true); return; }
    const file = files[0];
    if (file.size > config.max_upload_bytes) { status('This file exceeds the configured upload limit.', true); return; }
    busy = true; get('file').disabled = true; get('results').hidden = true;
    status(`Analyzing ${file.name} locally…`);
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 120000);
    try {
      const response = await fetch(`/api/analyze?name=${encodeURIComponent(file.name)}`, {method: 'POST', headers: {'Content-Type': 'application/octet-stream', 'X-Vigor-Request': '1'}, body: file, signal: controller.signal, credentials: 'omit'});
      const data = await response.json();
      if (!response.ok) throw new Error(data.error || 'Analysis request failed.');
      validate(data);
      if (!data.report || data.report.files.length !== 1) throw new Error('Expected one uploaded file verdict.');
      render(data); status('Analysis complete. Results remain in this page until the next upload or reload.');
    } catch (error) { status(error.name === 'AbortError' ? 'Request timed out. The server may still be completing analysis.' : `Analysis failed: ${error.message}`, true); }
    finally { clearTimeout(timer); busy = false; get('file').disabled = false; get('file').value = ''; }
  }
  get('file').addEventListener('change', event => analyze(event.target.files));
  for (const eventName of ['dragenter', 'dragover']) get('dropzone').addEventListener(eventName, event => { event.preventDefault(); get('dropzone').classList.add('dragging'); });
  get('dropzone').addEventListener('dragleave', () => get('dropzone').classList.remove('dragging'));
  get('dropzone').addEventListener('drop', event => { event.preventDefault(); get('dropzone').classList.remove('dragging'); analyze(event.dataTransfer.files); });
  window.addEventListener('dragover', event => event.preventDefault());
  window.addEventListener('drop', event => event.preventDefault());
  Promise.all([fetch('/api/config', {credentials: 'omit'}), fetch('/schema.json', {credentials: 'omit'})]).then(async ([configResponse, schemaResponse]) => {
    if (!configResponse.ok || !schemaResponse.ok) throw new Error('Unable to read the local report schema.');
    responseSchema = await schemaResponse.json();
    if (responseSchema.$id !== 'urn:vigor:report:1') throw new Error('Unsupported report schema version.');
    if (!window.VigorSchema) throw new Error('Report schema validation is unavailable.');
    const candidate = await configResponse.json();
    validate(candidate);
    if (!Object.hasOwn(candidate, 'max_upload_bytes') || Object.hasOwn(candidate, 'report')) throw new Error('Invalid dashboard configuration.');
    config = candidate;
    get('connection').textContent = '127.0.0.1 · Local only';
    get('limit').textContent = `One file at a time · Up to ${(config.max_upload_bytes / 1048576).toFixed(1)} MiB`;
    get('coverage').textContent = config.rule_packs.map(p => `${p.source}: ${p.rules.toLocaleString()} rules`).join(' · ') + ` · Hash / certificate feed ${config.database_configured ? 'enabled' : 'not configured'}`;
    get('file').disabled = false; status('Ready for a file.');
  }).catch(error => { get('connection').textContent = 'Connection unavailable'; status(error.message, true); });
})();
