/*
 * query.js — a small Splunk-style query language.
 *
 *   source=process host=WS-14 cmd="*powershell*"     field match (wildcards *)
 *   bytes_out>1000000   time>=11:00                  comparisons
 *   user!=SYSTEM                                     exclusion
 *   NOT dest_port=443                                negation
 *   source=dns OR source=network                     OR (AND binds tighter)
 *   lsass                                            free text across all fields
 *   ... | stats count by dest_ip | sort -count | head 5
 */
(function (root) {
  'use strict';
  const HUNT = (root.HUNT = root.HUNT || {});

  function splitOutside(str, sep) {
    const parts = [];
    let cur = '', inQ = false;
    for (const ch of str) {
      if (ch === '"') inQ = !inQ;
      if (ch === sep && !inQ) { parts.push(cur); cur = ''; } else cur += ch;
    }
    if (inQ) throw new Error('Unclosed quote in query');
    parts.push(cur);
    return parts.map((s) => s.trim());
  }

  function tokenize(s) {
    const out = [];
    let cur = '', inQ = false;
    for (const ch of s) {
      if (ch === '"') { inQ = !inQ; cur += ch; continue; }
      if (/\s/.test(ch) && !inQ) { if (cur) { out.push(cur); cur = ''; } continue; }
      cur += ch;
    }
    if (cur) out.push(cur);
    return out;
  }

  const unquote = (v) => (v.length >= 2 && v[0] === '"' && v[v.length - 1] === '"' ? v.slice(1, -1) : v);

  function globRe(v, anchored) {
    const body = v.replace(/[.+?^${}()|[\]\\]/g, '\\$&').replace(/\*/g, '.*');
    return new RegExp(anchored ? '^' + body + '$' : body, 'i');
  }

  const isNum = (v) => v !== '' && v !== null && v !== undefined && !isNaN(Number(v));

  function compareVals(a, b) {
    if (a === undefined && b === undefined) return 0;
    if (a === undefined) return 1;
    if (b === undefined) return -1;
    if (isNum(a) && isNum(b)) return Number(a) - Number(b);
    return String(a).localeCompare(String(b), undefined, { sensitivity: 'base' });
  }

  function compileTerm(tok) {
    // field names may be stats outputs like dc(user) or sum(bytes_out)
    const m = tok.match(/^([A-Za-z_][\w.]*(?:\([\w.]*\))?)(!=|>=|<=|=|>|<)(.*)$/);
    if (m) {
      const [, field, op, raw] = m;
      const val = unquote(raw);
      if (op === '=' || op === '!=') {
        const re = globRe(val, true);
        return op === '='
          ? (e) => e[field] !== undefined && re.test(String(e[field]))
          : (e) => e[field] !== undefined && !re.test(String(e[field]));
      }
      return (e) => {
        if (e[field] === undefined) return false;
        const c = compareVals(e[field], val);
        return op === '>' ? c > 0 : op === '<' ? c < 0 : op === '>=' ? c >= 0 : c <= 0;
      };
    }
    const re = globRe(unquote(tok), false);
    return (e) => {
      for (const k in e) if (k[0] !== '_' && re.test(String(e[k]))) return true;
      return false;
    };
  }

  function compileSearch(str) {
    const tokens = tokenize(str || '');
    if (!tokens.length) return () => true;
    const groups = [[]];
    let negate = false;
    for (const t of tokens) {
      if (t === 'OR') { groups.push([]); continue; }
      if (t === 'NOT' || t === 'AND') { if (t === 'NOT') negate = !negate; continue; }
      const fn = compileTerm(t);
      groups[groups.length - 1].push(negate ? (e) => !fn(e) : fn);
      negate = false;
    }
    const clauses = groups.filter((g) => g.length);
    return (e) => clauses.some((g) => g.every((fn) => fn(e)));
  }

  const splitList = (s) => s.split(/[\s,]+/).filter(Boolean);

  function stats(rows, args, ctx) {
    const [aggPart, byPart] = args.split(/\s+by\s+/i);
    const by = byPart ? splitList(byPart) : [];
    const aggs = splitList(aggPart || 'count').map((a) => {
      const m = a.match(/^(count|dc|sum|avg|min|max|values)(?:\(([^)]*)\))?$/i);
      if (!m) throw new Error(`Unknown stats function "${a}"`);
      const fn = m[1].toLowerCase();
      if (fn !== 'count' && !m[2]) throw new Error(`${fn}() needs a field, e.g. ${fn}(bytes_out)`);
      return { fn, field: m[2], name: m[2] ? `${fn}(${m[2]})` : 'count' };
    });
    const groups = new Map();
    for (const r of rows) {
      if (by.some((f) => r[f] === undefined)) continue;
      const key = by.map((f) => r[f]).join('\u0001');
      let g = groups.get(key);
      if (!g) {
        g = { row: Object.fromEntries(by.map((f) => [f, r[f]])), acc: aggs.map(() => ({ n: 0, sum: 0, min: undefined, max: undefined, set: new Set() })) };
        groups.set(key, g);
      }
      aggs.forEach((a, i) => {
        const acc = g.acc[i];
        if (a.fn === 'count') { acc.n++; return; }
        const v = r[a.field];
        if (v === undefined) return;
        acc.n++;
        acc.set.add(v);
        if (isNum(v)) acc.sum += Number(v);
        if (acc.min === undefined || compareVals(v, acc.min) < 0) acc.min = v;
        if (acc.max === undefined || compareVals(v, acc.max) > 0) acc.max = v;
      });
    }
    const out = [];
    for (const g of groups.values()) {
      aggs.forEach((a, i) => {
        const acc = g.acc[i];
        g.row[a.name] =
          a.fn === 'count' ? acc.n :
          a.fn === 'dc' ? acc.set.size :
          a.fn === 'sum' ? acc.sum :
          a.fn === 'avg' ? (acc.n ? Math.round((acc.sum / acc.n) * 100) / 100 : 0) :
          a.fn === 'min' ? acc.min :
          a.fn === 'max' ? acc.max :
          [...acc.set].slice(0, 12).join(', ') + (acc.set.size > 12 ? ', …' : '');
      });
      out.push(g.row);
    }
    if (by.length) out.sort((a, b) => compareVals(b[aggs[0].name], a[aggs[0].name]));
    ctx.columns = [...by, ...aggs.map((a) => a.name)];
    ctx.fields = by;
    return out;
  }

  function topRare(rows, args, ctx, rare) {
    const parts = splitList(args);
    let limit = 10;
    const fields = [];
    for (const p of parts) {
      const m = p.match(/^limit=(\d+)$/i);
      if (m) limit = +m[1]; else if (/^\d+$/.test(p)) limit = +p; else fields.push(p);
    }
    if (!fields.length) throw new Error(`${rare ? 'rare' : 'top'} needs a field, e.g. top dest_ip`);
    const counted = stats(rows, 'count by ' + fields.join(','), ctx);
    const total = counted.reduce((s, r) => s + r.count, 0) || 1;
    counted.forEach((r) => (r.percent = Math.round((r.count / total) * 1000) / 10));
    if (rare) counted.reverse();
    ctx.columns = [...fields, 'count', 'percent'];
    return counted.slice(0, limit);
  }

  function runCommand(rows, seg, ctx) {
    const m = seg.match(/^(\S+)\s*(.*)$/);
    if (!m) throw new Error('Empty command after |');
    const name = m[1].toLowerCase();
    const args = m[2].trim();
    switch (name) {
      case 'head': return rows.slice(0, parseInt(args, 10) || 10);
      case 'tail': return rows.slice(-(parseInt(args, 10) || 10));
      case 'reverse': return [...rows].reverse();
      case 'sort': {
        const keys = splitList(args).map((k) => (k[0] === '-' ? { f: k.slice(1), d: -1 } : { f: k.replace(/^\+/, ''), d: 1 }));
        if (!keys.length) throw new Error('sort needs a field, e.g. sort -bytes_out');
        return [...rows].sort((a, b) => {
          for (const k of keys) { const c = compareVals(a[k.f], b[k.f]); if (c) return c * k.d; }
          return 0;
        });
      }
      case 'table': case 'fields':
        if (!args) throw new Error(`${name} needs field names, e.g. table time host cmd`);
        ctx.columns = splitList(args);
        ctx.fields = ctx.columns.slice();
        return rows;
      case 'dedup': {
        const fs = splitList(args);
        if (!fs.length) throw new Error('dedup needs a field');
        const seen = new Set();
        return rows.filter((r) => {
          const key = fs.map((f) => r[f]).join('\u0001');
          if (seen.has(key)) return false;
          seen.add(key);
          return true;
        });
      }
      case 'search': case 'where': return rows.filter(compileSearch(args));
      case 'stats': return stats(rows, args, ctx);
      case 'top': return topRare(rows, args, ctx, false);
      case 'rare': return topRare(rows, args, ctx, true);
      default:
        throw new Error(`Unknown command "${name}". Try: stats, top, rare, sort, head, tail, table, dedup, search`);
    }
  }

  function run(query, events) {
    const segments = splitOutside(query || '', '|');
    const ctx = { columns: null, fields: null };
    let rows = events.filter(compileSearch(segments[0]));
    for (const seg of segments.slice(1)) rows = runCommand(rows, seg, ctx);
    return { rows, columns: ctx.columns, fields: ctx.fields, kind: ctx.columns ? 'table' : 'events' };
  }

  HUNT.query = { run, splitOutside, compileSearch };
})(typeof window !== 'undefined' ? window : globalThis);
