'use strict';

// Deterministic browser timer substitute: cancelled callbacks never execute.
module.exports = function testClock() {
  let sequence = 0;
  const pending = new Map();
  function tick() {
    if (!pending.size) return false;
    const [id, timer] = [...pending].sort((a, b) => a[1].delay - b[1].delay || a[0] - b[0])[0];
    pending.delete(id);
    timer.callback();
    return true;
  }
  return {
    setTimeout(callback, delay) { const id = ++sequence; pending.set(id, { callback, delay }); return id; },
    clearTimeout(id) { pending.delete(id); },
    get size() { return pending.size; },
    tick,
    flush() { while (tick()) { /* Drain deterministic scheduled work. */ } }
  };
};
