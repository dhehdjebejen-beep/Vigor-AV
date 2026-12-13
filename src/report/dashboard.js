(() => {
  'use strict';
  const form = document.getElementById('filters');
  const table = document.getElementById('verdicts');
  const get = id => document.getElementById(id);
  if (!form || !table) return;
  const inventoryCache = vigorReportInteraction.searchCache();
  const charts = Array.from(document.querySelectorAll('.chart-bar'), node => ({
    data: node.dataset, meter: node.querySelector('meter'), label: node.querySelector('strong')
  }));
  // The exporter shares a 64-engine ceiling between charts and filter options.
  // Retain only those names; full finding text remains in the searchable DOM.
  const trackedEngines = new Set(charts.filter(bar => 'chartEngine' in bar.data).map(bar => bar.data.chartEngine));
  const entries = Array.from(table.querySelectorAll('.file-entry'), node => {
    const engines = new Set();
    for (const finding of node.querySelectorAll('[data-engine]')) {
      if (trackedEngines.has(finding.dataset.engine)) engines.add(finding.dataset.engine);
    }
    return {node, path: node.querySelector('.file strong').textContent, engines: [...engines]};
  });
  let inventorySort = get('sort').value;
  const update = () => {
    const query = get('query').value.trim().toLowerCase();
    const severity = get('severity').value;
    const status = get('status').value;
    const engine = get('engine').value;
    const minimum = Math.max(0, Math.min(100, Number(get('min-score').value) || 0));
    const sort = get('sort').value;
    if (!query) inventoryCache.clear();
    let visible = 0, scanned = 0;
    const severityCounts = new Map(), engineCounts = new Map();
    const scoreCounts = [0, 0, 0, 0];
    let maximumEngineCount = 0;
    function visit(index) {
      const entry = entries[index];
      const data = entry.node.dataset;
      const hidden = (severity !== '' && (data.status !== 'scanned' || data.severity !== severity)) ||
        (status !== '' && data.status !== status) ||
        (engine !== '' && !entry.engines.includes(engine)) || (minimum > 0 && Number(data.score ?? -1) < minimum) ||
        (query !== '' && !inventoryCache.includes(entry.node, query));
      if (entry.node.hidden !== hidden) entry.node.hidden = hidden;
      if (hidden) return;
      visible++;
      if (data.status === 'scanned') {
        scanned++;
        severityCounts.set(data.severity, (severityCounts.get(data.severity) || 0) + 1);
        scoreCounts[Math.min(3, Math.floor(Number(data.score) / 25))]++;
      }
      for (const name of entry.engines) {
        const count = (engineCounts.get(name) || 0) + 1;
        engineCounts.set(name, count);
        maximumEngineCount = Math.max(maximumEngineCount, count);
      }
    }
    function finish() {
      const anchor = get('no-results');
      if (sort !== inventorySort) {
        const ordered = [...entries].sort((a, b) => {
          let difference = 0;
          if (sort === 'score' || sort === 'size') difference = Number(b.node.dataset[sort] ?? -1) - Number(a.node.dataset[sort] ?? -1);
          if (sort === 'path') difference = a.path.localeCompare(b.path);
          return difference || Number(a.node.dataset.index) - Number(b.node.dataset.index);
        });
        vigorReportInteraction.reorder(table, ordered, entry => entry.node, anchor);
        inventorySort = sort;
      }
      anchor.hidden = visible !== 0 || entries.length === 0;
      get('filter-count').textContent = `Showing ${visible} of ${entries.length} files`;
      for (const bar of charts) {
        let count, max = scanned;
        if ('chartSeverity' in bar.data) count = severityCounts.get(bar.data.chartSeverity) || 0;
        else if ('chartScore' in bar.data) count = scoreCounts[Number(bar.data.chartScore)] || 0;
        else { count = engineCounts.get(bar.data.chartEngine) || 0; max = maximumEngineCount; }
        bar.meter.max = Math.max(1, max);
        bar.meter.value = count;
        bar.label.textContent = String(count);
      }
    }
    return { length: entries.length, visit, finish };
  };
  const inventoryRefresh = vigorReportInteraction.refresh(table, update);
  vigorReportInteraction.keyboardSearch(get('query'), inventoryRefresh);
  form.addEventListener('submit', event => { event.preventDefault(); inventoryRefresh.now(); });
  form.addEventListener('input', inventoryRefresh.input);
  form.addEventListener('change', inventoryRefresh.now);
  form.addEventListener('reset', () => {
    table.classList.remove('hide-findings');
    get('toggle-findings').setAttribute('aria-pressed', 'true');
    get('toggle-findings').textContent = 'Hide findings';
    inventoryRefresh.reset();
  });
  get('toggle-findings').addEventListener('click', event => {
    const hidden = table.classList.toggle('hide-findings');
    event.currentTarget.setAttribute('aria-pressed', String(!hidden));
    event.currentTarget.textContent = hidden ? 'Show findings' : 'Hide findings';
  });
  for (const link of document.querySelectorAll('.intel-file-link')) {
    link.addEventListener('click', () => {
      form.reset();
      inventoryRefresh.now();
    });
  }
  for (const panel of document.querySelectorAll('.intel-panel')) {
    const controls = panel.querySelector('.intel-filters');
    if (!controls) continue;
    const body = panel.querySelector('.intel-rows');
    const rows = Array.from(body.children, (node, index) => ({
      node, format: node.dataset.format, formatName: decodeURIComponent(node.dataset.format),
      flagged: node.dataset.flagged === 'true', index
    }));
    const format = controls.querySelector('.intel-format');
    const query = controls.querySelector('.intel-query');
    const flagged = controls.querySelector('.intel-flagged');
    const sort = controls.querySelector('.intel-sort');
    const cache = vigorReportInteraction.searchCache();
    let activeSort = sort.value;
    const refresh = () => {
      const needle = query.value.trim().toLowerCase();
      const selectedFormat = format.value;
      const flaggedOnly = flagged.checked;
      const selectedSort = sort.value;
      if (!needle) cache.clear();
      let visible = 0;
      function visit(index) {
        const row = rows[index];
        const hidden = (selectedFormat !== '' && row.format !== selectedFormat) ||
          (flaggedOnly && !row.flagged) ||
          (needle !== '' && !cache.includes(row.node, needle));
        if (row.node.hidden !== hidden) row.node.hidden = hidden;
        if (!hidden) visible++;
      }
      function finish() {
        if (selectedSort !== activeSort) {
          const ordered = [...rows].sort((a, b) => {
            let difference = 0;
            if (selectedSort === 'signals' || selectedSort === 'metric') {
              difference = Number(b.node.dataset[selectedSort]) - Number(a.node.dataset[selectedSort]);
            }
            if (selectedSort === 'format') difference = a.formatName.localeCompare(b.formatName);
            return difference || a.index - b.index;
          });
          vigorReportInteraction.reorder(body, ordered, row => row.node);
          activeSort = selectedSort;
        }
        panel.querySelector('.intel-count').textContent = `Showing ${visible} of ${rows.length} displayed rows. Intelligence filters are independent of inventory filters; format summaries cover all retained evidence.`;
        panel.querySelector('.intel-empty').hidden = visible !== 0;
      }
      return { length: rows.length, visit, finish };
    };
    const panelRefresh = vigorReportInteraction.refresh(body, refresh);
    vigorReportInteraction.keyboardSearch(query, panelRefresh);
    controls.addEventListener('submit', event => { event.preventDefault(); panelRefresh.now(); });
    controls.addEventListener('input', panelRefresh.input);
    controls.addEventListener('change', panelRefresh.now);
    controls.addEventListener('reset', panelRefresh.reset);
    controls.hidden = false;
    panelRefresh.now();
  }
  form.hidden = false;
  inventoryRefresh.now();
})();
