/*
 * detect.js — grades a learner's detection rule against a case's dataset.
 *
 * A rule is any query. If it returns events, those events are what it would
 * alert on. If it returns an aggregate table (stats/top/rare), every event in
 * the base search that belongs to a returned group counts as flagged, the way
 * a SIEM alert on "count by src_ip > 10" fires for that IP's events.
 *
 * Rules that only work because they name an attacker-controlled indicator
 * (IP, domain, file name, account) still pass, but for half points: the
 * attacker can change those in minutes (the "Pyramid of Pain").
 */
(function (root) {
  'use strict';
  const HUNT = root.HUNT;

  function flaggedIds(rule, events) {
    const res = HUNT.query.run(rule, events);
    if (!res.rows.length) return new Set();
    if (res.rows[0]._id !== undefined) return new Set(res.rows.map((r) => r._id));
    const by = res.fields || [];
    if (!by.length) throw new Error('Group your stats by a field (e.g. "by src_ip") so the alert knows which events it covers.');
    const keys = new Set(res.rows.map((r) => by.map((f) => r[f]).join('\u0001')));
    const base = events.filter(HUNT.query.compileSearch(HUNT.query.splitOutside(rule, '|')[0]));
    return new Set(base.filter((e) => keys.has(by.map((f) => e[f]).join('\u0001'))).map((e) => e._id));
  }

  function grade(rule, ch, events) {
    rule = (rule || '').trim();
    if (!rule) return { error: 'Write a rule first.' };
    let flagged;
    try { flagged = flaggedIds(rule, events); } catch (err) { return { error: err.message }; }
    const truth = events.filter(ch.truth);
    const truthIds = new Set(truth.map((e) => e._id));
    const missed = truth.filter((e) => !flagged.has(e._id));
    // ch.ignore: other attacker activity that is neither required nor a false alarm
    const fps = events.filter((e) => flagged.has(e._id) && !truthIds.has(e._id) && !(ch.ignore && ch.ignore(e)));
    const low = rule.toLowerCase();
    const iocs = (ch.iocs || []).filter((i) => low.includes(i.toLowerCase()));
    const passed = missed.length === 0 && fps.length <= (ch.allowFP || 0);
    return {
      passed, caught: truth.length - missed.length, total: truth.length,
      fp: fps.length, missed: missed.slice(0, 3), fps: fps.slice(0, 3), iocs,
      points: passed ? (iocs.length ? 50 : 100) : 0,
    };
  }

  HUNT.detect = { grade };
})(typeof window !== 'undefined' ? window : globalThis);
