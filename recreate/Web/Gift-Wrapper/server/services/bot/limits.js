'use strict';

const prune = (a, now, w) => { let i = 0; while (i < a.length && a[i] <= now - w) i++; return i ? a.slice(i) : a; };

module.exports = (cfg) => {
  const per = new Map();
  let all = [];
  return (key) => {
    const now = Date.now();
    all = prune(all, now, cfg.gwin);
    if (all.length >= cfg.grate) return 'global report rate limit reached; retry shortly';
    let h = prune(per.get(key) || [], now, cfg.twin);
    if (h.length >= cfg.budget) return 'per-team visit budget reached';
    all.push(now); h.push(now); per.set(key, h);
    if (per.size > cfg.max) per.delete(per.keys().next().value);
    return null;
  };
};
