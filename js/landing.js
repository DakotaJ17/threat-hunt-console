/* landing.js — home page: your ops room, the case files, and your locker */
(function () {
  'use strict';
  const P = HUNT.profile;
  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  const RANK = { Tutorial: 0, Beginner: 1, Intermediate: 2, Advanced: 3 };
  const cases = HUNT.cases.slice().sort((a, b) => (RANK[a.difficulty] ?? 9) - (RANK[b.difficulty] ?? 9));
  const fmtDate = (d) => new Date(d + 'T12:00:00').toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  const href = (c) => `console.html?case=${encodeURIComponent(c.slug)}`;
  let look = P.prefs();
  let customizing = false;
  let firstPaint = true;

  // ---------- hero copy + primary action ----------
  function renderHeroCopy() {
    const prog = cases.map((c) => ({ c, p: HUNT.progress(c) }));
    const inProgress = prog.find(({ p }) => p.started && p.solved < p.total);
    const fresh = prog.find(({ p }) => !p.started);
    const allDone = prog.every(({ p }) => p.solved === p.total);
    let main;
    if (inProgress) main = `<a class="btn primary" href="${href(inProgress.c)}">Continue ${esc(inProgress.c.title)}</a>`;
    else if (fresh) main = `<a class="btn primary" href="${href(fresh.c)}">${prog.some(({ p }) => p.started) ? 'Start' : 'Start your first case:'} ${esc(fresh.c.title)}</a>`;
    else main = `<a class="btn primary" href="#cases-sec">Replay a case</a>`;
    $('#hero-actions').innerHTML = main + `<a class="btn ghost" href="#cases-sec">See all cases</a>`;
    const totalQ = cases.reduce((n, c) => n + c.QUESTIONS.length, 0);
    $('#hero-meta').textContent = allDone
      ? 'Every case closed. More are on the way.'
      : `${cases.length} cases and ${totalQ} objectives across ${new Set(cases.flatMap((c) => c.sources)).size} kinds of logs, from cloud sign-ins to web servers.`;
  }

  // ---------- your ops room + rank plate ----------
  function renderRoom() {
    const sum = P.summary();
    const pct = Math.round(sum.toNext * 100);
    const pips = P.RANKS.map((r, i) => {
      if (i < sum.rankIndex) return '<i class="on"></i>';
      if (i === sum.rankIndex && sum.next) return `<i class="cur" style="--p:${pct}%"></i>`;
      return i === sum.rankIndex ? '<i class="on"></i>' : '<i></i>';
    }).slice(1).join('');
    const swatch = (arr, key) => arr.map((c, i) =>
      `<button type="button" class="swatch ${look[key] === i ? 'on' : ''}" data-k="${key}" data-v="${i}" style="background:${c}" aria-label="${key === 'skin' ? 'Skin tone' : 'Hair color'} ${i + 1}" aria-pressed="${look[key] === i}"></button>`).join('');
    $('#ops-room').innerHTML = `
      <div class="scene">${P.avatarSVG(sum, look)}<div class="corners" aria-hidden="true"></div>
        <button type="button" class="btn customize-btn" id="btn-customize" aria-expanded="${customizing}">${customizing ? 'Done' : 'Customize'}</button>
        <div class="rank-plate">
          <div class="rp-top"><span class="lvl-chip">Lv ${sum.rankIndex + 1}</span><span class="rp-rank">${esc(sum.rank.name)}</span></div>
          <div class="rp-pips" aria-hidden="true">${pips}</div>
          <div class="rp-xp"><span><b>${sum.points.toLocaleString()}</b> points</span><span>${sum.next ? `${(sum.next.min - sum.points).toLocaleString()} to ${esc(sum.next.name)}` : 'Top rank reached'}</span></div>
        </div>
      </div>
      ${customizing ? `<figcaption class="customize">
        <div><span class="cz-label">Skin tone</span><div class="swatches">${swatch(P.SKIN, 'skin')}</div></div>
        <div><span class="cz-label">Hair color</span><div class="swatches">${swatch(P.HAIR_COLOR, 'hairColor')}</div></div>
        <div><span class="cz-label">Hair style</span><div class="swatches">${P.HAIR_STYLE.map((h) =>
          `<button type="button" class="style-btn ${look.hair === h ? 'on' : ''}" data-k="hair" data-v="${h}" aria-pressed="${look.hair === h}">${h}</button>`).join('')}</div></div>
      </figcaption>` : ''}`;

    // header meter
    $('#hud-rank').innerHTML = `<span class="lvl-chip">Lv ${sum.rankIndex + 1}</span>
      <span class="meter-label">${esc(sum.rank.name)}</span>
      <span class="xp" title="${sum.points} points"><span style="width:${firstPaint ? 0 : pct}%"></span></span>`;
    if (firstPaint) requestAnimationFrame(() => requestAnimationFrame(() => { const f = $('#hud-rank .xp > span'); if (f) f.style.width = (sum.next ? pct : 100) + '%'; }));
    else $('#hud-rank .xp > span').style.width = (sum.next ? pct : 100) + '%';
  }

  // ---------- case files ----------
  function renderCases() {
    $('#cases').innerHTML = cases.map((c) => {
      const p = HUNT.progress(c);
      const pct = Math.round((p.solved / p.total) * 100);
      const done = p.solved === p.total;
      const lvl = RANK[c.difficulty] ?? 1;
      const detLeft = done && p.detTotal && p.detPassed < p.detTotal;
      const cta = detLeft ? 'Write detections' : done ? 'Replay case' : p.started ? 'Continue' : 'Start case';
      const link = detLeft ? href(c) + '&tab=detect' : href(c);
      const status = done
        ? `<span class="ok">Closed with ${p.score} of ${c.maxScore} points</span>${p.detTotal ? `<span>Detections: ${p.detPassed} of ${p.detTotal} written</span>` : ''}`
        : p.started ? `${p.solved} of ${p.total} objectives, ${p.score} points` : `${p.total} objectives, about ${esc(c.est)}`;
      return `<article class="case-file lvl-${esc(c.difficulty.toLowerCase())}">
        <div class="cf-tab">${esc(c.difficulty)}</div>
        <div class="cf-body">
          <div class="cf-head"><h3>${esc(c.title)}</h3>
            ${c.tutorial ? '' : `<span class="threat" role="img" aria-label="Difficulty ${lvl} of 3">${[1, 2, 3].map((n) => `<i class="${n <= lvl ? 'on' : ''}"></i>`).join('')}</span>`}</div>
          <p class="cf-org">${esc(c.org)} <span>on ${fmtDate(c.DATE)}</span></p>
          <p class="cf-tag">${esc(c.tagline)}</p>
          <h4>You'll learn to</h4>
          <ul class="cf-learn">${c.learn.map((l) => `<li>${esc(l)}</li>`).join('')}</ul>
          <div class="cf-src" aria-label="Log sources">${c.sources.map((s) => `<span class="src-chip"><span class="dot" style="background:var(--c-${s})"></span>${esc(s)}</span>`).join('')}</div>
          <div class="cf-foot">
            <div class="cf-prog"><div class="cf-bar"><span style="width:${pct}%"></span></div>${status}</div>
            <div class="cf-actions">${done ? `<a class="btn ghost" href="${href(c)}&cert=1">Certificate</a>` : ''}<a class="btn ${done && !detLeft ? '' : 'primary'}" href="${link}">${cta}</a></div>
          </div>
        </div>
        ${done ? '<div class="stamp" aria-hidden="true">Case closed</div>' : ''}
      </article>`;
    }).join('');
  }

  // ---------- locker: rank track, badges, gear ----------
  function renderLocker() {
    const sum = P.summary();
    const n = P.RANKS.length;
    const seg = sum.next ? sum.rankIndex + sum.toNext : n - 1;
    const fillPct = (seg / (n - 1)) * 80; // track spans 10%..90%
    const track = P.RANKS.map((r, i) => `<div class="rk ${sum.points >= r.min ? 'got' : ''} ${i === sum.rankIndex ? 'cur' : ''}">
        <span class="rk-node">${i + 1}</span><span class="rk-name">${esc(r.name)}</span>
        <span class="rk-meta">${r.min.toLocaleString()} pts${r.gear ? `, ${esc(P.GEAR[r.gear])}` : ''}</span></div>`).join('');
    const medals = sum.achievements.map((a) => `<li class="medal ${a.done ? 'got' : ''}">
        <span class="hex" aria-hidden="true">${a.done ? '◆' : '◇'}</span>
        <b>${esc(a.name)}</b><span class="md-desc">${esc(a.desc)}</span>
        <span class="md-gear">${a.done ? 'Unlocked' : 'Unlocks'}: ${esc(P.GEAR[a.gear])}</span></li>`).join('');
    const gear = Object.keys(P.GEAR).map((g) => {
      const got = sum.gear.has(g);
      const on = got && !look.hidden.includes(g);
      const how = got ? (on ? 'On your desk' : 'Hidden') : lockedHow(g);
      return `<button type="button" class="gear-chip ${got ? 'got' : ''} ${on ? 'on' : ''}" data-gear="${g}" ${got ? `aria-pressed="${on}"` : 'disabled'}>
        ${esc(P.GEAR[g])}<small>${esc(how)}</small></button>`;
    }).join('');
    const earned = sum.achievements.filter((a) => a.done).length;
    $('#locker').innerHTML = `
      <div class="sec-head"><h2>Your locker</h2><p>Your rank comes from points across every case. Badges and ranks unlock gear for your desk.</p></div>
      <div class="rank-track"><div class="fill" style="width:${firstPaint ? 0 : fillPct}%"></div>${track}</div>
      <div class="locker-grid">
        <div><h3>Badges<span>${earned} of ${sum.achievements.length} earned</span></h3><ul class="medals">${medals}</ul></div>
        <div><h3>Gear<span>${sum.gear.size} of ${Object.keys(P.GEAR).length} unlocked, click to show or hide</span></h3><div class="gear">${gear}</div></div>
      </div>`;
    const fill = $('#locker .fill');
    if (firstPaint) requestAnimationFrame(() => requestAnimationFrame(() => (fill.style.width = fillPct + '%')));
  }
  function lockedHow(g) {
    const r = P.RANKS.find((x) => x.gear === g);
    if (r) return `Reach ${r.name}`;
    const a = P.ACHIEVEMENTS.find((x) => x.gear === g);
    return a ? `Earn ${a.name}` : 'Locked';
  }

  document.addEventListener('click', (ev) => {
    if (ev.target.closest('#btn-customize')) { customizing = !customizing; renderRoom(); return; }
    const opt = ev.target.closest('[data-k]');
    if (opt) {
      look[opt.dataset.k] = opt.dataset.k === 'hair' ? opt.dataset.v : +opt.dataset.v;
      P.savePrefs(look); renderRoom(); return;
    }
    const g = ev.target.closest('.gear-chip.got');
    if (g) {
      const id = g.dataset.gear;
      look.hidden = look.hidden.includes(id) ? look.hidden.filter((x) => x !== id) : look.hidden.concat(id);
      P.savePrefs(look); renderRoom(); renderLocker();
    }
  });

  renderHeroCopy();
  renderRoom();
  renderCases();
  renderLocker();
  firstPaint = false;
})();
