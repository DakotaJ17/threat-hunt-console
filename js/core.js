/*
 * core.js — shared helpers for every case: a seeded RNG, time helpers,
 * answer normalisation/hashing, and the case registry.
 *
 * Each case file in js/cases/ calls HUNT.registerCase({...}) with its
 * metadata, questions and a build() function that generates its logs.
 * build() is only called when the case is opened, so the landing page
 * can list every case without generating any data.
 */
(function (root) {
  'use strict';
  const HUNT = (root.HUNT = root.HUNT || {});

  // ---------- deterministic RNG ----------
  function mulberry32(a) {
    return function () {
      a |= 0; a = (a + 0x6d2b79f5) | 0;
      let t = Math.imul(a ^ (a >>> 15), 1 | a);
      t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
      return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
    };
  }
  function rng(seed) {
    const rnd = mulberry32(seed);
    return {
      rnd,
      pick: (a) => a[Math.floor(rnd() * a.length)],
      between: (lo, hi) => lo + Math.floor(rnd() * (hi - lo + 1)),
    };
  }

  const pad = (n) => String(n).padStart(2, '0');
  const T = (h, m, s = 0) => h * 3600 + m * 60 + s;
  const clock = (sec) =>
    pad(Math.floor(sec / 3600)) + ':' + pad(Math.floor((sec % 3600) / 60)) + ':' + pad(sec % 60);

  // Collects events and finalises them (sorted by time, stable ids).
  function eventLog() {
    const events = [];
    return {
      events,
      add: (sec, source, fields) => events.push(Object.assign({ _t: sec, time: clock(sec), source }, fields)),
      finish() {
        events.sort((a, b) => a._t - b._t);
        events.forEach((e, i) => (e._id = i));
        return events;
      },
    };
  }

  // PowerShell -EncodedCommand: Base64 of UTF-16LE
  const psEncode = (s) =>
    (typeof btoa === 'function' ? btoa : (x) => Buffer.from(x, 'binary').toString('base64'))(
      s.split('').map((ch) => ch + '\0').join('')
    );

  // ---------- answers ----------
  // Answers are stored only as salted FNV-1a hashes so they don't jump out
  // of the source code. (Determined readers can still brute-force them —
  // this is a training tool, not a CTF scoreboard.)
  function fnv(str) {
    let h = 0x811c9dc5;
    for (let i = 0; i < str.length; i++) { h ^= str.charCodeAt(i); h = Math.imul(h, 0x01000193); }
    return (h >>> 0).toString(16).padStart(8, '0');
  }

  const base = (s) => s.trim().replace(/^["'`]+|["'`]+$/g, '').replace(/\[\.\]/g, '.').toLowerCase();
  const NORM = {
    text: (s) => base(s).replace(/\s+/g, ' '),
    user: (s) => base(s).replace(/@[\w.-]+$/, '').replace(/^[^\\]*\\+/, ''),
    email: (s) => base(s).replace(/^mailto:/, '').replace(/^<|>$/g, ''),
    file: (s) => base(s).split(/[\\/]/).pop(),
    host: (s) => base(s).replace(/^\\+/, '').replace(/\.[\w-]+\.(local|lan|corp)$/, ''),
    domain: (s) => base(s).replace(/^.*@/, '').replace(/^h(xx|tt)ps?:\/\//, '').split('/')[0].replace(/\.$/, ''),
    ip: (s) => base(s),
    task: (s) => base(s).replace(/^\\+/, ''),
    proc: (s) => base(s).split(/[\\/]/).pop().replace(/\.exe$/, ''),
    ext: (s) => base(s).replace(/^\*/, '').replace(/^\.+/, ''),
    num: (s) => base(s).replace(/[^\d]/g, ''),
    word: (s) => base(s).replace(/[^a-z0-9]/g, ''),
    time: (s) => {
      const m = base(s).match(/(\d{1,2}):(\d{2})(?::\d{2})?\s*(am|pm)?/);
      if (!m) return base(s);
      let h = +m[1];
      if (m[3] === 'pm' && h < 12) h += 12;
      if (m[3] === 'am' && h === 12) h = 0;
      return String(h).padStart(2, '0') + ':' + m[2];
    },
  };
  const check = (q, answer) => fnv(q.id + ':' + NORM[q.norm](answer)) === q.hash;

  // ---------- registry ----------
  const cases = [];
  function registerCase(c) {
    c.check = check;
    c.maxScore = c.QUESTIONS.length * 100;
    c.DETECTIONS = c.DETECTIONS || [];
    c.detMax = c.DETECTIONS.length * 100;
    cases.push(c);
    return c;
  }
  const getCase = (slug) => cases.find((c) => c.slug === slug);

  // Reads a case's saved progress (shared by the landing page and console).
  const storageKey = (c) => 'hunt-console:' + c.id;
  function progress(c) {
    let s = {};
    try { s = JSON.parse(localStorage.getItem(storageKey(c))) || {}; } catch (e) { /* storage unavailable */ }
    const solved = s.solved || {};
    const hints = s.hints || {};
    const done = c.QUESTIONS.filter((q) => solved[q.id]);
    const det = s.detections || {};
    const detPts = (d) => (det[d.id] && det[d.id].points) || 0;
    return {
      detScore: c.DETECTIONS.reduce((n, d) => n + detPts(d), 0),
      detPassed: c.DETECTIONS.filter((d) => detPts(d) > 0).length,
      detBehavioral: c.DETECTIONS.filter((d) => detPts(d) === 100).length,
      detTotal: c.DETECTIONS.length,
      writeup: !!s.writeupOk,
      solved: done.length,
      total: c.QUESTIONS.length,
      score: done.reduce((n, q) => n + (hints[q.id] ? 75 : 100), 0),
      started: !!(done.length || Object.keys(hints).length || (s.history && s.history.length)),
    };
  }

  HUNT.util = { rng, pad, T, clock, eventLog, psEncode, fnv, NORM };
  HUNT.cases = cases;
  HUNT.registerCase = registerCase;
  HUNT.getCase = getCase;
  HUNT.storageKey = storageKey;
  HUNT.progress = progress;
})(typeof window !== 'undefined' ? window : globalThis);
