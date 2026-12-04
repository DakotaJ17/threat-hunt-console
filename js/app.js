/* app.js — UI wiring for the Threat Hunt Console (console.html?case=<slug>) */
(function () {
  'use strict';
  const CASE = HUNT.getCase(new URLSearchParams(location.search).get('case'));
  if (!CASE) { location.replace('index.html'); return; }
  const { DATE } = CASE;
  const ORG = CASE.org;
  const Q = CASE.QUESTIONS;
  const events = CASE.build();
  document.title = `${CASE.title} · Threat Hunt Console`;

  const $ = (s, el = document) => el.querySelector(s);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const byId = new Map(events.map((e) => [e._id, e]));

  // ---------- persistence ----------
  const KEY = HUNT.storageKey(CASE);
  function load() { try { return JSON.parse(localStorage.getItem(KEY)) || {}; } catch (e) { return {}; } }
  function save() { try { localStorage.setItem(KEY, JSON.stringify(state)); } catch (e) { /* storage unavailable */ } }
  const state = Object.assign({ solved: {}, hints: {}, pinned: [], history: [], seenReport: false, detections: {} }, load());

  const points = (id) => (state.hints[id] ? 75 : 100);
  const score = () => Q.reduce((s, q) => s + (state.solved[q.id] ? points(q.id) : 0), 0);
  const solvedCount = () => Q.filter((q) => state.solved[q.id]).length;

  // ---------- formatting ----------
  function fmtBytes(n) {
    n = Number(n);
    if (!isFinite(n)) return String(n);
    if (n < 1024) return n + ' B';
    const u = ['KB', 'MB', 'GB', 'TB'];
    let i = -1;
    do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
    return n.toFixed(n < 10 ? 1 : 0) + ' ' + u[i];
  }
  const LOGON = { 2: 'local', 3: 'network', 10: 'rdp' };
  const k = (s) => `<span class="k">${s}</span>`;

  function summary(e) {
    switch (e.source) {
      case 'auth': {
        const cls = e.result === 'success' ? 'ok' : 'bad';
        const what = e.event_id === 4672 ? 'special privileges assigned' : e.result + ' logon';
        return `<span class="${cls}">${esc(what)}</span> ${k('user=')}${esc(e.user)} ${k('type=')}${esc(e.logon_type)} (${LOGON[e.logon_type] || '?'}) ${k('from=')}${esc(e.src_ip)} ${k('id=')}${e.event_id}`;
      }
      case 'process':
        return `${k(esc(e.user))} ${esc(e.parent)} → <b>${esc(e.process)}</b> ${k('·')} ${esc(e.cmd)}`;
      case 'network':
        return `${esc(e.src_ip)} → ${esc(e.dest_ip)}:${e.dest_port} ${k(e.proto)} ${k('proc=')}${esc(e.process)} ${k('out=')}${fmtBytes(e.bytes_out)} ${k('in=')}${fmtBytes(e.bytes_in)}`;
      case 'dns':
        return `${esc(e.src_ip)} ${k('queried')} ${esc(e.query)} ${k('→')} ${esc(e.answer)}`;
      case 'email': {
        const cls = e.verdict === 'delivered' ? '' : 'bad';
        const dir = e.direction ? k(e.direction) + ' ' : '';
        return `${dir}${esc(e.sender)} → ${esc(e.recipient)} ${k('·')} "${esc(e.subject)}" ${k('att=')}${esc(e.attachment)} <span class="${cls}">${esc(e.verdict)}</span>`;
      }
      case 'signin': {
        const cls = e.result === 'success' ? 'ok' : 'bad';
        return `<span class="${cls}">${esc(e.result)}</span> ${k('user=')}${esc(e.user)} ${k('app=')}${esc(e.app)} ${k('from')} ${esc(e.src_ip)} (${esc(e.location)} · ${esc(e.isp)}) ${k('client=')}${esc(e.client)} ${k('mfa=')}${esc(e.mfa)}` +
          (e.error_code ? ` ${k('code=')}<span class="bad">${e.error_code}</span> ${k(esc(e.detail))}` : '');
      }
      case 'audit':
        return `${k(esc(e.user))} <b>${esc(e.operation)}</b> ${k(esc(e.workload))} ${k('·')} ${esc(e.object)}${e.detail && e.detail !== '-' ? ' ' + k('·') + ' ' + esc(e.detail) : ''} ${k('from=')}${esc(e.src_ip)}`;
      case 'web': {
        const cls = e.status >= 500 ? 'bad' : e.status >= 400 ? 'k' : 'ok';
        return `${esc(e.src_ip)} <b>${esc(e.method)}</b> ${esc(e.uri)} <span class="${cls}">${e.status}</span> ${k(fmtBytes(e.bytes))} ${k('ua=')}${esc(e.user_agent)}`;
      }
      case 'file':
        return `${k(esc(e.user))} ${esc(e.process)} ${k(esc(e.action))} ${e.prev_path && e.prev_path !== '-' ? esc(e.prev_path) + ' ' + k('→') + ' ' : ''}${esc(e.path)}${e.bytes ? ' ' + k(fmtBytes(e.bytes)) : ''}`;
      case 'ssh': {
        const cls = e.result === 'success' ? 'ok' : 'bad';
        return `<span class="${cls}">${esc(e.result)}</span> ${k('user=')}${esc(e.user)} ${k('from')} ${esc(e.src_ip)} ${k('method=')}${esc(e.method)}${e.reason !== '-' ? ' ' + k(esc(e.reason)) : ''}`;
      }
      case 'cloudtrail':
        return `${k(esc(e.user))} <b>${esc(e.event)}</b> ${k(esc(e.service))} ${k(esc(e.region))}${e.resource !== '-' ? ' ' + esc(e.resource) : ''} ${k('from=')}${esc(e.src_ip)}` +
          (e.error !== '-' ? ` <span class="bad">${esc(e.error)}</span>` : '') + (e.detail ? ' ' + k(esc(e.detail)) : '');
      case 'github':
        return `${k(esc(e.actor))} <b>${esc(e.action)}</b> ${esc(e.repo)} ${k('·')} ${esc(e.detail)}`;
      case 'usb':
        return `${k(esc(e.user))} ${k(esc(e.action))} <b>${esc(e.device)}</b>${e.serial !== '-' ? ' ' + k('sn=' + esc(e.serial)) : ''}${e.path !== '-' ? ' ' + esc(e.path) : ''}${e.bytes ? ' ' + k(fmtBytes(e.bytes)) : ''}`;
      case 'proxy':
        return `${k(esc(e.user))} <b>${esc(e.method)}</b> ${esc(e.domain)} ${k(esc(e.category))} ${k('out=')}${fmtBytes(e.bytes_out)} ${k('in=')}${fmtBytes(e.bytes_in)}`;
      default:
        return esc(JSON.stringify(e));
    }
  }
  const plainSummary = (e) => {
    const d = document.createElement('div');
    d.innerHTML = summary(e);
    return d.textContent;
  };

  // ---------- header ----------
  $('#case-name').textContent = CASE.title;
  $('#case-meta').textContent = `${ORG}, ${DATE}, case ${CASE.id}`;
  $('#briefing').textContent = CASE.briefing;
  $('#q').placeholder = CASE.placeholder || 'press / to focus';
  $('#max-score').textContent = CASE.maxScore;
  $('#help-tpl').content.querySelector('#help-fields').innerHTML = Object.entries(CASE.fields)
    .map(([src, f]) => `<tr><td><code>${esc(src)}</code></td><td>${esc(f)}</td></tr>`).join('');
  function renderScore() {
    $('#score').textContent = score();
    $('#progress').textContent = `${solvedCount()}/${Q.length}`;
    $('#xp-fill').style.width = Math.round((score() / CASE.maxScore) * 100) + '%';
    $('#obj-count').textContent = `${solvedCount()} of ${Q.length} complete`;
  }

  // ---------- tabs ----------
  document.querySelectorAll('.tab').forEach((t) =>
    t.addEventListener('click', () => {
      document.querySelectorAll('.tab').forEach((x) => x.classList.toggle('active', x === t));
      ['case', 'evidence', 'detect', 'decoder'].forEach((n) => $('#tab-' + n).classList.toggle('hidden', n !== t.dataset.tab));
    })
  );

  // ---------- questions ----------
  function renderQuestions() {
    $('#questions').innerHTML = Q.map((q, i) => {
      const solved = state.solved[q.id];
      const num = String(i + 1).padStart(2, '0');
      const head = `<div class="q-head"><span class="q-num">${solved ? '✓' : num}</span><span class="q-title">${esc(q.title)}</span><span class="q-pts">${solved ? '+' + points(q.id) : points(q.id)} pts</span></div>
        <p class="q-prompt">${esc(q.prompt)}</p>`;
      const body = solved
        ? `<div class="q-answer"><code>${esc(solved)}</code><span class="mitre">${esc(q.mitre)}</span><p>${esc(q.explain)}</p></div>`
        : `<form class="q-form"><input name="a" placeholder="answer" autocomplete="off" spellcheck="false" aria-label="Answer for question ${i + 1}"><button class="btn" type="submit">Submit</button></form>
           <div class="q-foot"><button type="button" class="link hint-btn">${state.hints[q.id] || CASE.tutorial ? '' : 'Need a hint? (−25)'}</button><span class="q-msg"></span></div>
           ${CASE.tutorial ? `<p class="hint how"><b>How to do it</b>${esc(q.hint)}</p>` : state.hints[q.id] ? `<p class="hint">${esc(q.hint)}</p>` : ''}`;
      return `<li class="q ${solved ? 'solved' : ''}" data-id="${q.id}">${head}${body}</li>`;
    }).join('');
    renderScore();
    const cb = document.getElementById('btn-cert-tab');
    if (cb) cb.classList.toggle('hidden', solvedCount() !== Q.length);
  }

  $('#questions').addEventListener('submit', (ev) => {
    ev.preventDefault();
    const li = ev.target.closest('.q');
    const q = Q.find((x) => x.id === li.dataset.id);
    const input = ev.target.elements.a;
    const val = input.value.trim();
    if (!val) return;
    if (CASE.check(q, val)) {
      const before = HUNT.profile.summary();
      state.solved[q.id] = val;
      save();
      announceUnlocks(before);
      renderQuestions();
      const fresh = $(`.q[data-id="${q.id}"]`);
      fresh.classList.add('flash');
      fresh.insertAdjacentHTML('beforeend', `<span class="pts-pop" aria-hidden="true">+${points(q.id)}</span>`);
      if (solvedCount() === Q.length) {
        if (!state.completedAt) { state.completedAt = new Date().toISOString().slice(0, 10); save(); }
        renderDetections();
      }
      if (solvedCount() === Q.length && !state.seenReport) setTimeout(showReport, 700);
    } else {
      $('.q-msg', li).textContent = 'Not quite. Keep hunting.';
      li.classList.remove('shake'); void li.offsetWidth; li.classList.add('shake');
      input.select();
    }
  });
  $('#questions').addEventListener('click', (ev) => {
    const b = ev.target.closest('.hint-btn');
    if (!b || !b.textContent) return;
    const id = b.closest('.q').dataset.id;
    state.hints[id] = true;
    save();
    renderQuestions();
  });

  // ---------- query ----------
  const SOURCES = CASE.sources;
  $('#chips').innerHTML =
    `<button class="chip" data-q="" type="button">all events</button>` +
    SOURCES.map((s) => `<button class="chip" data-q="source=${s}" type="button"><span class="dot" style="background:var(--c-${s})"></span>${s}</button>`).join('') +
    `<button class="chip" data-q="| stats count by source" type="button">| stats count by source</button>`;
  $('#chips').addEventListener('click', (ev) => {
    const c = ev.target.closest('.chip');
    if (c) runQuery(c.dataset.q);
  });

  let current = { rows: [], kind: 'events', columns: null, shown: 0, query: '' };
  let histIdx = -1;
  const PAGE = 200;

  $('#qform').addEventListener('submit', (ev) => {
    ev.preventDefault();
    runQuery($('#q').value);
  });

  function runQuery(query) {
    query = (query || '').trim();
    $('#q').value = query;
    histIdx = -1;
    if (query && state.history[0] !== query) {
      state.history.unshift(query);
      state.history = state.history.slice(0, 50);
      save();
    }
    const t0 = performance.now();
    let res;
    try {
      res = HUNT.query.run(query, events);
    } catch (err) {
      $('#meta').innerHTML = `<span class="err">✕ ${esc(err.message)}</span>`;
      return;
    }
    const ms = Math.max(1, Math.round(performance.now() - t0));
    current = Object.assign(res, { shown: 0, query });
    $('#meta').textContent = `${res.rows.length.toLocaleString()} ${res.kind === 'events' ? 'events' : 'rows'} · ${ms} ms · searched ${events.length.toLocaleString()} events`;
    $('#results').scrollTop = 0;
    if (res.kind === 'events') renderEvents(true); else renderTable(true);
  }

  // ---------- event view ----------
  function renderEvents(reset) {
    const box = $('#results');
    if (reset) {
      if (!current.rows.length) { box.innerHTML = `<div class="empty"><h2>No matches</h2><p>Try loosening the search. Wildcards help: <code>cmd="*keyword*"</code></p></div>`; return; }
      box.innerHTML = `<table class="grid"><thead><tr><th>Time</th><th>Source</th><th class="host">Host / user</th><th>Event</th></tr></thead><tbody></tbody></table>`;
    }
    const tbody = $('tbody', box);
    const slice = current.rows.slice(current.shown, current.shown + PAGE);
    tbody.insertAdjacentHTML('beforeend', slice.map((e) =>
      `<tr class="ev" data-id="${e._id}"><td class="time">${e.time}</td><td><span class="src ${e.source}">${e.source}</span></td><td class="host">${esc(entity(e))}</td><td class="sum">${summary(e)}</td></tr>`
    ).join(''));
    current.shown += slice.length;
    moreButton();
  }

  function moreButton() {
    const box = $('#results');
    const old = $('.more', box);
    if (old) old.remove();
    if (current.shown < current.rows.length) {
      box.insertAdjacentHTML('beforeend', `<button class="btn more" type="button">Show more (${(current.rows.length - current.shown).toLocaleString()} remaining)</button>`);
    }
  }

  // Events without a host (cloud sign-ins, audit records) are keyed by user.
  const ENTITY = ['host', 'user', 'actor', 'sender'];
  const entityField = (e) => ENTITY.find((f) => e[f] !== undefined) || 'source';
  const entity = (e) => e[entityField(e)];

  function detailHTML(e) {
    const pinned = state.pinned.includes(e._id);
    const rows = Object.keys(e).filter((f) => f[0] !== '_').map((f) => {
      let v = String(e[f]);
      const shown = (f === 'bytes_out' || f === 'bytes_in') ? `${esc(v)} <span class="k">(${fmtBytes(v)})</span>` : esc(v);
      return `<div class="k">${esc(f)}</div><div class="v"><span>${shown}</span>
        <button class="mini" data-f="${esc(f)}" data-op="=" title="Filter for this value" type="button">+</button>
        <button class="mini" data-f="${esc(f)}" data-op="!=" title="Exclude this value" type="button">−</button></div>`;
    }).join('');
    return `<tr class="detail" data-id="${e._id}"><td colspan="4"><div class="kv-grid">${rows}</div>
      <div class="detail-actions"><button class="btn pin-btn" type="button">${pinned ? '★ Pinned' : '☆ Pin as evidence'}</button>
      <button class="btn ghost ctx-btn" type="button">Show ±2 min for ${esc(entity(e))}</button></div></td></tr>`;
  }

  function quoteVal(v) {
    v = String(v).replace(/"/g, '*');
    return /[\s|=<>!]/.test(v) || v === '' ? `"${v}"` : v;
  }

  function addFilter(field, op, value, dropPipes) {
    const parts = HUNT.query.splitOutside(current.query || '', '|');
    const term = `${field}${op}${quoteVal(value)}`;
    parts[0] = (parts[0] ? parts[0] + ' ' : '') + term;
    runQuery(dropPipes ? parts[0] : parts.join(' | '));
  }

  const clock = (sec) => [Math.floor(sec / 3600), Math.floor((sec % 3600) / 60), sec % 60].map((n) => String(n).padStart(2, '0')).join(':');

  $('#results').addEventListener('click', (ev) => {
    const t = ev.target;
    if (t.closest('.more')) { current.kind === 'events' ? renderEvents(false) : renderTable(false); return; }
    if (t.closest('.example')) { runQuery(t.closest('.example').dataset.q); return; }

    const mini = t.closest('.mini');
    if (mini) {
      const id = +mini.closest('tr.detail').dataset.id;
      addFilter(mini.dataset.f, mini.dataset.op, byId.get(id)[mini.dataset.f], false);
      return;
    }
    if (t.closest('.pin-btn')) {
      const id = +t.closest('tr.detail').dataset.id;
      togglePin(id);
      t.closest('.pin-btn').textContent = state.pinned.includes(id) ? '★ Pinned' : '☆ Pin as evidence';
      return;
    }
    if (t.closest('.ctx-btn')) {
      const e = byId.get(+t.closest('tr.detail').dataset.id);
      runQuery(`${entityField(e)}=${quoteVal(entity(e))} time>=${clock(Math.max(0, e._t - 120))} time<=${clock(e._t + 120)}`);
      return;
    }
    const cell = t.closest('td.cell');
    if (cell) { addFilter(cell.dataset.f, '=', cell.dataset.v, true); return; }

    const row = t.closest('tr.ev');
    if (row) {
      const next = row.nextElementSibling;
      if (next && next.classList.contains('detail')) { next.remove(); row.classList.remove('open'); return; }
      row.classList.add('open');
      row.insertAdjacentHTML('afterend', detailHTML(byId.get(+row.dataset.id)));
    }
  });

  // ---------- table view ----------
  function renderTable(reset) {
    const box = $('#results');
    const cols = current.columns;
    const fieldSet = new Set(current.fields || []);
    if (reset) {
      if (!current.rows.length) { box.innerHTML = `<div class="empty"><h2>No rows</h2><p>The search matched nothing, or the field you grouped by doesn't exist in these events.</p></div>`; return; }
      box.innerHTML = `<table class="grid"><thead><tr>${cols.map((c) => `<th>${esc(c)}</th>`).join('')}</tr></thead><tbody></tbody></table>`;
    }
    const max = Math.max(1, ...current.rows.map((r) => Number(r.count) || 0));
    const slice = current.rows.slice(current.shown, current.shown + PAGE);
    $('tbody', box).insertAdjacentHTML('beforeend', slice.map((r) => '<tr>' + cols.map((c) => {
      const v = r[c];
      if (v === undefined) return '<td class="muted">—</td>';
      if (c === 'count') return `<td class="num"><span class="bar" style="width:${Math.max(2, Math.round((v / max) * 120))}px"></span>${v.toLocaleString()}</td>`;
      if (/^(sum|avg|min|max)\(bytes_/.test(c) || ((c === 'bytes_out' || c === 'bytes_in') && typeof v === 'number')) return `<td class="num" title="${v}">${fmtBytes(v)}</td>`;
      if (typeof v === 'number' && !fieldSet.has(c)) return `<td class="num">${v.toLocaleString()}</td>`;
      if (fieldSet.has(c)) return `<td class="cell" data-f="${esc(c)}" data-v="${esc(v)}" title="Drill into ${esc(c)}=${esc(v)}">${esc(v)}</td>`;
      return `<td>${esc(v)}</td>`;
    }).join('') + '</tr>').join(''));
    current.shown += slice.length;
    moreButton();
  }

  // ---------- empty state ----------
  const EXAMPLES = CASE.examples;
  function renderWelcome() {
    $('#results').innerHTML = `<div class="empty"><h2>Start hunting</h2>
      <p>Write a query above, click a source chip, or try one of these. Click any event to expand it, then use <b>+</b>/<b>−</b> to pivot on a field. Press <kbd>?</kbd> for the full syntax.</p>
      <div class="examples">${EXAMPLES.map(([q, why]) => `<button class="example" data-q="${esc(q)}" type="button">${esc(q)}<span class="why">${esc(why)}</span></button>`).join('')}</div></div>`;
    $('#meta').textContent = `${events.length.toLocaleString()} events loaded · ${DATE}`;
  }

  // ---------- evidence ----------
  function togglePin(id) {
    const before = HUNT.profile.summary();
    const i = state.pinned.indexOf(id);
    if (i >= 0) state.pinned.splice(i, 1); else state.pinned.push(id);
    state.pinned.sort((a, b) => a - b);
    save();
    announceUnlocks(before);
    renderEvidence();
  }
  function renderEvidence() {
    $('#pin-count').textContent = state.pinned.length;
    const list = state.pinned.map((id) => byId.get(id)).filter(Boolean);
    $('#evidence').innerHTML = list.length
      ? list.map((e) => `<li><span class="t">${e.time}</span><span class="src ${e.source}">${e.source}</span> ${esc(entity(e))}<br>${esc(plainSummary(e))}<button class="rm" data-id="${e._id}" title="Remove" type="button">×</button></li>`).join('')
      : '<li class="muted">Nothing pinned yet.</li>';
  }
  $('#evidence').addEventListener('click', (ev) => {
    const b = ev.target.closest('.rm');
    if (b) togglePin(+b.dataset.id);
  });
  $('#btn-clear-pins').addEventListener('click', () => { state.pinned = []; save(); renderEvidence(); });
  // ---------- incident write-up ----------
  const TEMPLATE = '## Summary\n\n\n## How they got in\n\n\n## What they did\n\n\n## Impact\n\n\n## Recommendations\n\n';
  if (typeof state.writeup !== 'string') state.writeup = TEMPLATE;
  const FACTS = CASE.REPORT_FACTS || [];
  function reportChecks() {
    const text = state.writeup.replace(/^##.*$/gm, '');
    const low = text.toLowerCase();
    const words = (text.match(/[A-Za-z0-9][\w.'@-]*/g) || []).length;
    return [
      { label: `At least 120 words (${words} so far)`, ok: words >= 120 },
      { label: 'Includes times (HH:MM) so it reads as a timeline', ok: /\b\d{1,2}:\d{2}\b/.test(text) },
      ...FACTS.map((f) => ({ label: f.label, ok: f.any.some((a) => low.includes(a)) })),
      { label: 'Recommends what to do next', ok: /recommend|should|next step|prevent|reset|block|rotate|enable|disable|remove/i.test(text) },
    ];
  }
  function renderChecklist() {
    const checks = reportChecks();
    const done = checks.filter((c) => c.ok).length;
    $('#checklist').innerHTML = checks.map((c) => `<li class="${c.ok ? 'ok' : ''}"><span aria-hidden="true">${c.ok ? '✓' : '○'}</span>${esc(c.label)}</li>`).join('');
    $('#rep-status').textContent = `${done} of ${checks.length}`;
    if (done === checks.length && !state.writeupOk) {
      const before = HUNT.profile.summary();
      state.writeupOk = true;
      save();
      announceUnlocks(before);
    }
  }
  let saveTimer;
  $('#writeup').value = state.writeup;
  $('#writeup').addEventListener('input', () => {
    state.writeup = $('#writeup').value;
    clearTimeout(saveTimer);
    saveTimer = setTimeout(() => { save(); renderChecklist(); }, 350);
  });

  function reportMarkdown() {
    const solvedQ = Q.filter((q) => state.solved[q.id]);
    const timeline = state.pinned.map((id) => byId.get(id)).filter(Boolean)
      .map((e) => `- ${e.time} [${e.source}] ${entity(e)}: ${plainSummary(e)}`);
    const dets = D.filter((d) => state.detections[d.id]);
    return [
      `# Incident report: ${CASE.title}`,
      `${ORG}, ${DATE}. Case ${CASE.id}. Analyst rank: ${HUNT.profile.summary().rank.name}.`,
      '',
      state.writeup.trim(),
      '',
      '## Evidence timeline',
      timeline.length ? timeline.join('\n') : '(no events pinned)',
      '',
      '## Findings',
      solvedQ.length ? solvedQ.map((q) => `- **${q.title}:** ${state.solved[q.id]} (${q.mitre})`).join('\n') : '(none yet)',
      ...(dets.length ? ['', '## Detections written', dets.map((d) => `- **${d.title}:** \`${state.detections[d.id].rule}\``).join('\n')] : []),
      '',
    ].join('\n');
  }
  $('#btn-export').addEventListener('click', () => {
    const blob = new Blob([reportMarkdown()], { type: 'text/markdown' });
    const a = document.createElement('a');
    a.href = URL.createObjectURL(blob);
    a.download = `${CASE.slug}-incident-report.md`;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    toast('Report downloaded');
  });
  $('#btn-copy-notes').addEventListener('click', async () => {
    try { await navigator.clipboard.writeText(reportMarkdown()); toast('Report copied to clipboard'); }
    catch (e) { toast('Clipboard blocked. Use Download report instead.'); }
  });

  // ---------- decoder ----------
  function b64decode(s) {
    s = s.trim().replace(/^.*\s-(e|ec|en|enc|enco|encodedcommand)\s+/i, '').replace(/\s/g, '');
    const bin = atob(s);
    const bytes = Uint8Array.from(bin, (c) => c.charCodeAt(0));
    let zeros = 0;
    for (let i = 1; i < bytes.length; i += 2) if (bytes[i] === 0) zeros++;
    const utf16 = bytes.length > 3 && zeros > bytes.length / 4;
    return (utf16 ? '[UTF-16LE detected]\n' : '') + new TextDecoder(utf16 ? 'utf-16le' : 'utf-8').decode(bytes);
  }
  document.querySelectorAll('[data-dec]').forEach((b) =>
    b.addEventListener('click', () => {
      const input = $('#dec-in').value;
      const out = $('#dec-out');
      try {
        out.textContent =
          b.dataset.dec === 'b64' ? b64decode(input) :
          b.dataset.dec === 'url' ? decodeURIComponent(input.replace(/\+/g, ' ')) :
          input.replace(/\./g, '[.]').replace(/http/gi, 'hxxp');
        out.style.color = '';
      } catch (e) {
        out.textContent = 'Could not decode: ' + e.message;
        out.style.color = 'var(--red)';
      }
    })
  );

  // ---------- modal ----------
  function openModal(html) { $('#modal-body').innerHTML = html; $('#modal').classList.remove('hidden'); }
  function closeModal() { $('#modal').classList.add('hidden'); }
  $('#modal-x').addEventListener('click', closeModal);
  $('#modal').addEventListener('click', (e) => { if (e.target.id === 'modal') closeModal(); });
  $('#btn-help').addEventListener('click', () => openModal($('#help-tpl').innerHTML));

  const CHAIN = CASE.CHAIN;
  function showReport() {
    state.seenReport = true;
    save();
    const hints = Object.keys(state.hints).filter((k) => !k.startsWith('det-')).length;
    openModal(`<h2>Case closed</h2>
      <p class="muted">You reconstructed the full intrusion at ${esc(ORG)}</p>
      <div class="report-score">${score()}<span class="muted" style="font-size:18px"> / ${CASE.maxScore}</span></div>
      <p class="muted small">${hints} hint${hints === 1 ? '' : 's'} used, ${state.pinned.length} events pinned as evidence</p>
      ${rankLine()}
      <h3>Attack chain</h3>
      <ul class="chain">${CHAIN.map(([t, text, qid, m]) => {
        const mitre = qid ? Q.find((q) => q.id === qid).mitre : m;
        return `<li><span class="t">${t}</span>${esc(text)}<span class="m">${esc(mitre)}</span></li>`;
      }).join('')}</ul>
      <h3>Recommended response</h3>
      <ul class="small">${CASE.response.map((r) => `<li>${esc(r)}</li>`).join('')}      </ul>
      <div class="report-actions">${CASE.DETECTIONS.length ? '<button type="button" class="btn primary" id="btn-go-detect">Write detections</button> ' : ''}<button type="button" class="btn" id="btn-go-report">Write the report</button> <button type="button" class="btn" id="btn-cert">Get certificate</button> <a class="btn" href="index.html">Choose another case</a></div>`);
  }

  // ---------- reset ----------
  $('#btn-reset').addEventListener('click', () => {
    if (!window.confirm('Reset all progress, hints, pinned evidence and history?')) return;
    Object.assign(state, { solved: {}, hints: {}, pinned: [], history: [], seenReport: false, detections: {}, writeup: TEMPLATE, writeupOk: false });
    $('#writeup').value = TEMPLATE;
    renderChecklist();
    save();
    renderQuestions();
    renderEvidence();
    renderDetections();
    renderWelcome();
    $('#q').value = '';
  });

  // ---------- keyboard ----------
  document.addEventListener('keydown', (e) => {
    const typing = /^(INPUT|TEXTAREA)$/.test(document.activeElement.tagName);
    if (e.key === 'Escape') closeModal();
    if (typing) return;
    if (e.key === '/') { e.preventDefault(); $('#q').focus(); }
    if (e.key === '?') openModal($('#help-tpl').innerHTML);
  });
  // ---------- autocomplete ----------
  const COMMANDS = [
    ['stats', 'count by field, sum(), dc()…'], ['top', 'most common values'], ['rare', 'least common values'],
    ['sort', 'sort -field for biggest first'], ['head', 'first N rows'], ['tail', 'last N rows'],
    ['table', 'choose columns'], ['dedup', 'one row per value'], ['search', 'filter the results again'],
  ];
  const FIELDS = {};
  events.forEach((e) => { for (const f in e) if (f[0] !== '_') (FIELDS[e.source] = FIELDS[e.source] || new Set()).add(f); });
  const ALL_FIELDS = [...new Set(Object.values(FIELDS).flatMap((s) => [...s]))];
  const valCache = new Map();
  function topValues(field, src) {
    const key = field + '|' + (src || '');
    if (valCache.has(key)) return valCache.get(key);
    const counts = new Map();
    for (const e of events) {
      if (src && e.source !== src) continue;
      const v = e[field];
      if (v === undefined) continue;
      counts.set(v, (counts.get(v) || 0) + 1);
    }
    const list = [...counts.entries()].sort((a, b) => b[1] - a[1]);
    valCache.set(key, list);
    return list;
  }
  const ac = { open: false, items: [], sel: -1, start: 0, end: 0 };
  function suggest() {
    const input = $('#q');
    const pos = input.selectionStart;
    const before = input.value.slice(0, pos);
    const segs = before.split('|');
    const cur = segs[segs.length - 1];
    const token = (cur.match(/(\S*)$/) || ['', ''])[1];
    const srcM = input.value.match(/\bsource=("?)([\w-]+)\1/);
    const src = srcM && FIELDS[srcM[2]] ? srcM[2] : null;
    const fields = src ? [...FIELDS[src]] : ALL_FIELDS;
    const low = token.toLowerCase();
    let items = [];
    const inPipe = segs.length > 1;
    const firstWord = inPipe && !/\S\s/.test(cur.trimStart());
    if (inPipe && firstWord) {
      items = COMMANDS.filter(([c]) => c.startsWith(low)).map(([c, why]) => ({ text: c + ' ', label: c, kind: why }));
    } else if (inPipe && !/^\s*(search|where)\b/i.test(cur)) {
      if (!token) return closeAc();
      const sign = token[0] === '-' ? '-' : '';
      const fl = low.replace(/^-/, '');
      items = fields.filter((f) => f.toLowerCase().startsWith(fl) && f.toLowerCase() !== fl).map((f) => ({ text: sign + f, label: sign + f, kind: 'field' }));
      if ('by'.startsWith(fl) && /^\s*stats\b/i.test(cur) && !/\bby\b/i.test(cur)) items.unshift({ text: 'by ', label: 'by', kind: 'group results by a field' });
    } else {
      if (!token) return closeAc();
      const m = token.match(/^([A-Za-z_][\w.]*)(!=|=)("?)(.*)$/);
      if (m) {
        const [, field, op, , raw] = m;
        const vlow = raw.toLowerCase();
        items = topValues(field, field === 'source' ? null : src)
          .filter(([v]) => String(v).toLowerCase().includes(vlow) && String(v).toLowerCase() !== vlow)
          .slice(0, 8).map(([v, n]) => ({ text: `${field}${op}${quoteVal(v)} `, label: `${field}${op}${v}`, kind: `${n.toLocaleString()} event${n === 1 ? '' : 's'}` }));
      } else {
        items = fields.filter((f) => f.toLowerCase().startsWith(low)).map((f) => ({ text: f + '=', label: f + '=', kind: 'field' }));
        ['NOT', 'OR'].forEach((w) => { if (w.toLowerCase().startsWith(low) && low) items.push({ text: w + ' ', label: w, kind: 'operator' }); });
      }
    }
    items = items.slice(0, 8);
    if (!items.length) return closeAc();
    Object.assign(ac, { open: true, items, sel: -1, start: pos - token.length, end: pos });
    if (inPipe && firstWord) ac.start = pos - token.length;
    renderAc();
  }
  function renderAc() {
    const box = $('#ac');
    box.innerHTML = ac.items.map((it, i) => `<li role="option" id="ac-${i}" class="${i === ac.sel ? 'sel' : ''}" aria-selected="${i === ac.sel}" data-i="${i}"><span>${esc(it.label)}</span><span class="ac-kind">${esc(it.kind)}</span></li>`).join('') +
      '<li class="ac-tip" aria-hidden="true">Tab to complete · ↑↓ to choose · Esc to close</li>';
    box.classList.remove('hidden');
    $('#q').setAttribute('aria-expanded', 'true');
    if (ac.sel >= 0) $('#q').setAttribute('aria-activedescendant', 'ac-' + ac.sel); else $('#q').removeAttribute('aria-activedescendant');
  }
  function closeAc() {
    ac.open = false;
    $('#ac').classList.add('hidden');
    $('#q').setAttribute('aria-expanded', 'false');
    $('#q').removeAttribute('aria-activedescendant');
  }
  function acceptAc(i) {
    const it = ac.items[i];
    if (!it) return;
    const input = $('#q');
    const v = input.value;
    input.value = v.slice(0, ac.start) + it.text + v.slice(ac.end);
    const caret = ac.start + it.text.length;
    input.setSelectionRange(caret, caret);
    input.focus();
    closeAc();
    suggest();
  }
  $('#q').addEventListener('input', suggest);
  $('#q').addEventListener('blur', () => setTimeout(closeAc, 150));
  $('#ac').addEventListener('mousedown', (e) => {
    const li = e.target.closest('li[data-i]');
    if (li) { e.preventDefault(); acceptAc(+li.dataset.i); }
  });
  $('#qform').addEventListener('submit', closeAc);

  $('#q').addEventListener('keydown', (e) => {
    if (ac.open) {
      if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
        e.preventDefault();
        const n = ac.items.length;
        ac.sel = e.key === 'ArrowDown' ? (ac.sel + 1) % n : (ac.sel - 1 + n) % n;
        renderAc();
        return;
      }
      if (e.key === 'Tab' || (e.key === 'Enter' && ac.sel >= 0)) { e.preventDefault(); acceptAc(Math.max(0, ac.sel)); return; }
      if (e.key === 'Escape') { e.stopPropagation(); closeAc(); return; }
    }
    if (e.key !== 'ArrowUp' && e.key !== 'ArrowDown') return;
    if (!state.history.length) return;
    e.preventDefault();
    histIdx = e.key === 'ArrowUp' ? Math.min(histIdx + 1, state.history.length - 1) : Math.max(histIdx - 1, -1);
    $('#q').value = histIdx < 0 ? '' : state.history[histIdx];
  });

  // ---------- detection challenges ----------
  const D = CASE.DETECTIONS;
  const caseClosed = () => solvedCount() === Q.length;
  const lastResult = {};
  function openTab(name) { document.querySelector(`.tab[data-tab="${name}"]`).click(); }

  function resultHTML(d, r) {
    if (!r) return '';
    if (r.error) return `<div class="det-result bad"><b>Rule error</b><p>${esc(r.error)}</p></div>`;
    const row = (e) => `<li><span class="t">${e.time}</span> ${esc(entity(e))}: ${esc(plainSummary(e)).slice(0, 140)}</li>`;
    const verdict = r.passed
      ? (r.iocs.length ? `<b>Passed, but brittle</b> <span class="det-pts">+${r.points}</span><p>It depends on ${r.iocs.map((i) => `<code>${esc(i)}</code>`).join(', ')}, which the attacker can change in minutes. Detect what they do, not what they used, for full points.</p>`
        : `<b>Passed</b> <span class="det-pts">+${r.points}</span><p>Caught every attacker event with no false alarms, using behaviour the attacker can't easily change.</p>`)
      : `<b>Not yet</b><p>${r.caught < r.total ? `Missed ${r.total - r.caught} attacker event${r.total - r.caught === 1 ? '' : 's'}. ` : ''}${r.fp ? `Raised ${r.fp} false alarm${r.fp === 1 ? '' : 's'} on normal activity.` : ''}</p>`;
    return `<div class="det-result ${r.passed ? (r.iocs.length ? 'warn' : 'ok') : 'bad'}">
      <div class="det-stats"><span><b>${r.caught}/${r.total}</b> attacker events caught</span><span><b>${r.fp}</b> false alarm${r.fp === 1 ? '' : 's'}</span></div>
      ${verdict}
      ${r.missed.length ? `<p class="det-sub">Missed, for example:</p><ul class="det-ev">${r.missed.map(row).join('')}</ul>` : ''}
      ${r.fps.length ? `<p class="det-sub">False alarms, for example:</p><ul class="det-ev">${r.fps.map(row).join('')}</ul>` : ''}
    </div>`;
  }

  function renderDetections() {
    const passed = D.filter((d) => state.detections[d.id]).length;
    $('#det-count').textContent = `${passed}/${D.length}`;
    document.querySelector('.tab[data-tab="detect"]').classList.toggle('hidden', !D.length);
    if (!D.length) { $('#det-intro').innerHTML = '<p class="muted small">This case has no detection challenges.</p>'; $('#detections').innerHTML = ''; return; }
    if (!caseClosed()) {
      $('#det-intro').innerHTML = `<div class="det-lock"><b>Locked</b><p>Close the case first. Then turn what you found into detection rules that would catch this attack next time.</p></div>`;
      $('#detections').innerHTML = D.map((d) => `<li class="det locked"><div class="q-head"><span class="q-num">?</span><span class="q-title">${esc(d.title)}</span><span class="q-pts">100 pts</span></div></li>`).join('');
      return;
    }
    $('#det-intro').innerHTML = `<p class="small muted">Write a query that would alert on this attack. It's tested against every event in the case: catch all the attacker activity, with no false alarms. Rules built on IOCs like IPs, domains or file names earn half points.</p>`;
    $('#detections').innerHTML = D.map((d, i) => {
      const saved = state.detections[d.id];
      const r = lastResult[d.id];
      return `<li class="det ${saved ? (saved.points === 100 ? 'solved' : 'partial') : ''}" data-id="${d.id}">
        <div class="q-head"><span class="q-num">${saved ? '✓' : i + 1}</span><span class="q-title">${esc(d.title)}</span><span class="q-pts">${saved ? '+' + saved.points : 100} pts</span></div>
        <p class="q-prompt">${esc(d.prompt)}</p>
        <textarea class="det-rule" rows="3" spellcheck="false" aria-label="Detection rule for ${esc(d.title)}" placeholder="source=... | stats ...">${esc((saved && saved.rule) || (r && r.rule) || '')}</textarea>
        <div class="row-actions"><button type="button" class="btn primary det-test">Test rule</button><button type="button" class="btn ghost det-run">Show matches</button>
          <button type="button" class="link det-hint">${state.hints['det-' + d.id] ? '' : 'Hint'}</button></div>
        ${state.hints['det-' + d.id] ? `<p class="hint">${esc(d.hint)}</p>` : ''}
        ${resultHTML(d, r)}
        ${saved ? `<div class="det-ref"><span class="det-sub">One behavioural answer</span><code>${esc(d.example)}</code><p>${esc(d.explain)}</p></div>` : ''}
      </li>`;
    }).join('');
  }

  $('#detections').addEventListener('click', (ev) => {
    const li = ev.target.closest('.det[data-id]');
    if (!li) return;
    const d = D.find((x) => x.id === li.dataset.id);
    const rule = $('.det-rule', li).value.trim();
    if (ev.target.closest('.det-hint')) { state.hints['det-' + d.id] = true; save(); renderDetections(); return; }
    if (ev.target.closest('.det-run')) { if (rule) runQuery(rule); return; }
    if (ev.target.closest('.det-test')) {
      const r = HUNT.detect.grade(rule, d, events);
      r.rule = rule;
      lastResult[d.id] = r;
      const prev = state.detections[d.id];
      if (r.passed && (!prev || r.points >= prev.points)) {
        const before = HUNT.profile.summary();
        state.detections[d.id] = { rule, points: r.points };
        save();
        announceUnlocks(before);
      }
      renderDetections();
      const fresh = $(`.det[data-id="${d.id}"]`);
      if (r.passed) { fresh.classList.add('flash'); fresh.insertAdjacentHTML('beforeend', `<span class="pts-pop" aria-hidden="true">+${r.points}</span>`); }
      else { fresh.classList.remove('shake'); void fresh.offsetWidth; fresh.classList.add('shake'); }
    }
  });
  document.addEventListener('click', (ev) => {
    if (ev.target.closest('#btn-go-detect')) { closeModal(); openTab('detect'); }
    if (ev.target.closest('#btn-go-report')) { closeModal(); openTab('evidence'); }
    if (ev.target.closest('#btn-cert, #btn-cert-tab')) openCert();
    if (ev.target.closest('#cert-dl')) HUNT.certificate.download($('#cert-canvas'), CASE, $('#cert-name').value.trim());
  });

  // ---------- certificate ----------
  async function drawCert() {
    const name = $('#cert-name').value.trim();
    const look = HUNT.profile.prefs();
    if (look.name !== name) { look.name = name; HUNT.profile.savePrefs(look); }
    await HUNT.certificate.draw($('#cert-canvas'), CASE, name, document.documentElement.dataset.theme === 'light' ? 'light' : 'dark');
  }
  function openCert() {
    if (solvedCount() !== Q.length) return;
    const name = HUNT.profile.prefs().name || '';
    openModal(`<h2>Your certificate</h2>
      <p class="muted">A record of closing ${esc(CASE.title)}. It shows your current score, detections and report, so finish those first if you want them on it.</p>
      <label class="cert-label" for="cert-name">Name to print</label>
      <input id="cert-name" class="cert-input" maxlength="40" placeholder="Your name" value="${esc(name)}" autocomplete="name">
      <canvas id="cert-canvas" class="cert-canvas" aria-label="Certificate preview"></canvas>
      <div class="report-actions"><button type="button" class="btn primary" id="cert-dl">Download PNG</button></div>`);
    let tmr;
    $('#cert-name').addEventListener('input', () => { clearTimeout(tmr); tmr = setTimeout(drawCert, 200); });
    drawCert();
  }

  // ---------- ranks & unlocks ----------
  function announceUnlocks(before) {
    let msgs = HUNT.profile.diff(before, HUNT.profile.summary());
    if (msgs.length > 4) msgs = msgs.slice(0, 3).concat(`More: ${msgs.length - 3} other unlocks, see your locker on the home page`);
    msgs.forEach((msg, i) =>
      setTimeout(() => {
        let stack = $('#unlock-stack');
        if (!stack) { stack = document.createElement('div'); stack.id = 'unlock-stack'; document.body.appendChild(stack); }
        const t = document.createElement('div');
        t.className = 'unlock-toast';
        const [kind, ...rest] = msg.split(': ');
        t.innerHTML = `<b>${esc(kind)}</b> · ${esc(rest.join(': '))}`;
        while (stack.children.length >= 4) stack.firstChild.remove();
        stack.appendChild(t);
        setTimeout(() => t.remove(), 4200);
      }, i * 500));
  }
  function rankLine() {
    const p = HUNT.profile.summary();
    const next = p.next ? `, ${(p.next.min - p.points).toLocaleString()} more to reach ${esc(p.next.name)}` : '';
    return `<p class="report-rank">You're now <b>${esc(p.rank.name)}</b> with ${p.points.toLocaleString()} points across all cases${next}. <a href="index.html">Check your gear</a></p>`;
  }

  function toast(msg) {
    const t = document.createElement('div');
    t.className = 'toast';
    t.textContent = msg;
    document.body.appendChild(t);
    setTimeout(() => t.remove(), 2200);
  }

  // ---------- boot ----------
  renderQuestions();
  renderEvidence();
  renderDetections();
  renderChecklist();
  renderWelcome();
  if (new URLSearchParams(location.search).get('tab') === 'detect') openTab('detect');
  if (new URLSearchParams(location.search).get('cert') === '1') openCert();
})();
