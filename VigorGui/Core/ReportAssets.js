/* Self-contained progressive enhancement. Evidence always remains inert text. */
(() => {
  'use strict';
  const controls = document.getElementById('report-controls');
  const container = document.getElementById('report-files');
  if (!controls || !container) return;
  const search = document.getElementById('report-search');
  const filter = document.getElementById('report-filter');
  const sort = document.getElementById('report-sort');
  const reset = document.getElementById('report-reset');
  const count = document.getElementById('report-count');
  const empty = document.getElementById('report-empty');
  const rows = Array.from(container.querySelectorAll('.report-file')).map((element, index) => ({
    element, index, score: Number(element.dataset.score ?? -1), path: element.dataset.path,
    status: element.dataset.status
  }));
  const cache = vigorReportInteraction.searchCache();
  let orderedRows = rows;
  let activeSort = null;
  function orderRows() {
    if (sort.value === activeSort) return;
    orderedRows = rows.slice().sort((a, b) =>
      (sort.value === 'path' ? a.path.localeCompare(b.path) : b.score - a.score) || a.index - b.index);
    vigorReportInteraction.reorder(container, orderedRows, row => row.element);
    activeSort = sort.value;
  }
  function apply() {
    orderRows();
    const query = search.value.trim().toLowerCase();
    const selected = filter.value;
    if (!query) cache.clear();
    let visible = 0;
    function visit(index) {
      const row = orderedRows[index];
      const matches = selected === 'all' || (selected === 'scored' && row.status === 'scanned' && row.score > 0)
        || (selected === 'critical' && row.status === 'scanned' && row.score >= 80)
        || (selected === 'errors' && row.status !== 'scanned');
      const hidden = !matches || (query !== '' && !cache.includes(row.element, query));
      if (row.element.hidden !== hidden) row.element.hidden = hidden;
      if (!hidden) visible++;
    }
    return { length: orderedRows.length, visit, finish() {
      count.textContent = `${visible} / ${rows.length}`;
      empty.hidden = visible !== 0;
    } };
  }
  const refresh = vigorReportInteraction.refresh(container, apply);
  vigorReportInteraction.keyboardSearch(search, refresh);
  const commit = refresh.now;
  search.addEventListener('input', refresh.input);
  search.addEventListener('change', commit);
  filter.addEventListener('change', commit);
  sort.addEventListener('change', commit);
  reset.addEventListener('click', () => { search.value = ''; filter.value = 'all'; sort.value = 'score'; commit(); });
  controls.hidden = false;
  commit();
})();
