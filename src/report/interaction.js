/* Shared by both offline report renderers; no network or external assets. */
const vigorReportInteraction = (() => {
  'use strict';
  const batchSize = 128;
  const cacheLimit = 1024 * 1024;
  const entryLimit = 4096;
  const entrySizeLimit = 32 * 1024;

  function searchCache() {
    const values = new Map();
    let characters = 0;
    return {
      includes(node, query) {
        let value = values.get(node);
        if (value === undefined) {
          value = node.textContent.toLowerCase();
          // Large evidence remains searchable without retaining a second copy
          // of every row. One transient row is independent of corpus size.
          if (values.size < entryLimit && value.length <= entrySizeLimit && characters + value.length <= cacheLimit) {
            values.set(node, value);
            characters += value.length;
          }
        }
        return value.includes(query);
      },
      clear() { values.clear(); characters = 0; }
    };
  }

  // Keep one timer per view. Both pending debounces and in-flight batches are
  // invalidated by the next edit, selection, reset or verdict navigation.
  function refresh(target, begin) {
    let pending;
    let generation = 0;
    function cancel() {
      clearTimeout(pending);
      pending = undefined;
      generation++;
    }
    function now() {
      cancel();
      const current = generation;
      const job = begin();
      let index = 0;
      target.setAttribute('aria-busy', 'true');
      function batch() {
        if (current !== generation) return;
        const started = Date.now();
        const end = Math.min(index + batchSize, job.length);
        while (index < end) {
          job.visit(index++);
          if (index % 8 === 0 && Date.now() - started >= 8) break;
        }
        if (index < job.length) pending = setTimeout(batch, 0);
        else {
          pending = undefined;
          job.finish();
          target.setAttribute('aria-busy', 'false');
        }
      }
      batch();
    }
    function later(delay) {
      cancel();
      target.setAttribute('aria-busy', 'true');
      pending = setTimeout(now, delay);
    }
    return { now, input: () => later(120), reset: () => later(0) };
  }

  function keyboardSearch(input, refresh) {
    input.addEventListener('keydown', event => {
      // Enter confirms an IME candidate before it confirms a search. Some
      // browsers expose the final composition key only through keyCode 229.
      if (event.defaultPrevented || event.isComposing || event.keyCode === 229) return;
      if (event.key === 'Enter') {
        event.preventDefault();
        refresh.now();
      } else if (event.key === 'Escape' && input.value !== '') {
        event.preventDefault();
        input.value = '';
        refresh.now();
      }
    });
  }

  function reorder(container, rows, nodeOf, anchor = null) {
    // Keep the longest subsequence already in the requested order. A one-row
    // rotation must move one node, rather than rewriting thousands of siblings.
    // Typed scratch arrays use nine bytes per row, only when sorting changes.
    const desired = new Map();
    rows.forEach((row, index) => desired.set(nodeOf(row), index));
    const tails = new Int32Array(rows.length);
    const previous = new Int32Array(rows.length);
    previous.fill(-1);
    let length = 0;
    for (const child of container.children) {
      const position = desired.get(child);
      if (position === undefined) continue;
      let low = 0, high = length;
      while (low < high) {
        const middle = (low + high) >>> 1;
        if (tails[middle] < position) low = middle + 1;
        else high = middle;
      }
      if (low > 0) previous[position] = tails[low - 1];
      tails[low] = position;
      if (low === length) length++;
    }
    const keep = new Uint8Array(rows.length);
    for (let position = length ? tails[length - 1] : -1; position !== -1; position = previous[position]) keep[position] = 1;
    let next = anchor;
    for (let index = rows.length - 1; index >= 0; index--) {
      const node = nodeOf(rows[index]);
      if (!keep[index] && node.nextElementSibling !== next) container.insertBefore(node, next);
      next = node;
    }
  }

  return { searchCache, refresh, keyboardSearch, reorder };
})();
