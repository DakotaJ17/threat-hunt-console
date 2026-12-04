/*
 * profile.js — the analyst avatar: rank from total points across every case,
 * achievements, and gear that unlocks on the character.
 *
 * Everything is derived from each case's saved progress, so nothing new has
 * to be tracked; only the look (skin, hair, hidden gear) is stored here.
 */
(function (root) {
  'use strict';
  const HUNT = root.HUNT;

  const RANKS = [
    { name: 'Trainee', min: 0 },
    { name: 'Tier 1 Analyst', min: 400, gear: 'lanyard' },
    { name: 'Tier 2 Analyst', min: 1500, gear: 'headset' },
    { name: 'Incident Responder', min: 3000, gear: 'monitor2' },
    { name: 'Threat Hunter', min: 5000, gear: 'hoodie' },
  ];

  const GEAR = {
    lanyard: 'SOC ID lanyard',
    headset: 'Headset',
    monitor2: 'Second monitor',
    hoodie: 'Hunter hoodie',
    mug: 'Coffee mug',
    plant: 'Desk plant',
    glasses: 'Glasses',
    notes: 'Sticky notes',
    phone: 'Authenticator phone',
    poster: 'ATT&CK poster',
    lamp: 'Desk lamp',
    trophy: 'Trophy',
    wallboard: 'SIEM wallboard',
    notebook: 'Field notebook',
  };

  const byCase = (stats, slug) => stats.cases.find((c) => c.slug === slug) || {};
  const ACHIEVEMENTS = [
    { id: 'first', name: 'First Find', desc: 'Answer any question', gear: 'mug', test: (s) => s.solved > 0 },
    { id: 'closed', name: 'Case Closed', desc: 'Finish any case', gear: 'plant', test: (s) => s.cases.some((c) => c.done) },
    { id: 'nohints', name: 'No Hints Needed', desc: 'Finish a case without using a hint', gear: 'glasses', test: (s) => s.cases.some((c) => c.done && c.hints === 0) },
    { id: 'evidence', name: 'Evidence Locker', desc: 'Pin 10 events as evidence in one case', gear: 'notes', test: (s) => s.cases.some((c) => c.pinned >= 10) },
    { id: 'identity', name: 'Identity Defender', desc: 'Finish Push Fatigue', gear: 'phone', test: (s) => byCase(s, 'push-fatigue').done },
    { id: 'killchain', name: 'Kill Chain', desc: 'Finish Overdue Invoice', gear: 'poster', test: (s) => byCase(s, 'overdue-invoice').done },
    { id: 'lights', name: 'Lights Back On', desc: 'Finish Lights Out', gear: 'lamp', test: (s) => byCase(s, 'lights-out').done },
    { id: 'detector', name: 'Detection Engineer', desc: 'Pass every detection in a case without relying on IOCs', gear: 'wallboard', test: (s) => s.cases.some((c) => c.detTotal > 0 && c.detBehavioral === c.detTotal) },
    { id: 'writer', name: 'Report Writer', desc: 'Write an incident report that covers every key fact', gear: 'notebook', test: (s) => s.cases.some((c) => c.writeup) },
    { id: 'all', name: 'Full Coverage', desc: 'Finish every case', gear: 'trophy', test: (s) => s.cases.length > 0 && s.cases.every((c) => c.done) },
  ];

  function readCase(c) {
    let s = {};
    try { s = JSON.parse(localStorage.getItem(HUNT.storageKey(c))) || {}; } catch (e) { /* storage unavailable */ }
    return s;
  }

  function stats() {
    const cases = HUNT.cases.map((c) => {
      const p = HUNT.progress(c);
      const raw = readCase(c);
      return {
        slug: c.slug, title: c.title, score: p.score, solved: p.solved, total: p.total,
        done: p.solved === p.total, hints: Object.keys(raw.hints || {}).filter((k) => !k.startsWith('det-')).length, pinned: (raw.pinned || []).length,
        detScore: p.detScore, detTotal: p.detTotal, detBehavioral: p.detBehavioral, writeup: p.writeup,
      };
    });
    return {
      cases,
      points: cases.reduce((n, c) => n + c.score + c.detScore, 0),
      max: HUNT.cases.reduce((n, c) => n + c.maxScore + c.detMax, 0),
      solved: cases.reduce((n, c) => n + c.solved, 0),
    };
  }

  function summary() {
    const s = stats();
    let ri = 0;
    RANKS.forEach((r, i) => { if (s.points >= r.min) ri = i; });
    const rank = RANKS[ri];
    const next = RANKS[ri + 1] || null;
    const gear = new Map(); // id -> how it was unlocked
    RANKS.slice(1, ri + 1).forEach((r) => gear.set(r.gear, 'Rank: ' + r.name));
    const achievements = ACHIEVEMENTS.map((a) => ({ id: a.id, name: a.name, desc: a.desc, gear: a.gear, done: !!a.test(s) }));
    achievements.forEach((a) => { if (a.done) gear.set(a.gear, 'Badge: ' + a.name); });
    const toNext = next ? (s.points - rank.min) / (next.min - rank.min) : 1;
    return { ...s, rank, rankIndex: ri, next, toNext, gear, achievements };
  }

  // What changed between two summaries (for "unlocked!" toasts).
  function diff(before, after) {
    const out = [];
    if (after.rankIndex > before.rankIndex) out.push('Rank up: ' + after.rank.name);
    after.achievements.forEach((a, i) => { if (a.done && !before.achievements[i].done) out.push('Badge: ' + a.name); });
    after.gear.forEach((_, g) => { if (!before.gear.has(g)) out.push('Gear: ' + GEAR[g]); });
    return out;
  }

  // ---------- look ----------
  const SKIN = ['#f3d0b0', '#e0ac85', '#c08359', '#8d5a3b', '#5e3b26'];
  const HAIR_COLOR = ['#1c1714', '#4a2f1c', '#8b5a2b', '#d4b06a', '#9aa3ad'];
  const HAIR_STYLE = ['short', 'long', 'buzz', 'bun', 'curly'];
  const PREFS_KEY = 'hunt-console:profile';
  function prefs() {
    let p = {};
    try { p = JSON.parse(localStorage.getItem(PREFS_KEY)) || {}; } catch (e) { /* storage unavailable */ }
    return Object.assign({ skin: 1, hairColor: 1, hair: 'short', hidden: [] }, p);
  }
  function savePrefs(p) { try { localStorage.setItem(PREFS_KEY, JSON.stringify(p)); } catch (e) { /* storage unavailable */ } }

  // ---------- avatar (original SVG, drawn in code) ----------
  // A shaded, side-on illustration of the analyst at their desk at night.
  function shade(hex, amt) {
    const n = parseInt(hex.slice(1), 16);
    const f = (c) => Math.max(0, Math.min(255, Math.round(c + (amt < 0 ? c * amt : (255 - c) * amt))));
    return '#' + [f(n >> 16), f((n >> 8) & 255), f(n & 255)].map((v) => v.toString(16).padStart(2, '0')).join('');
  }

  function avatarSVG(sum, look) {
    sum = sum || summary();
    look = look || prefs();
    const has = (g) => sum.gear.has(g) && !look.hidden.includes(g);
    const skin = SKIN[look.skin] || SKIN[1];
    const hair = HAIR_COLOR[look.hairColor] || HAIR_COLOR[1];
    const top = has('hoodie') ? '#1f3b63' : '#3b4a66';
    const uid = 'av' + Math.floor(Math.random() * 1e6);
    const id = (n) => `${uid}-${n}`;
    const url = (n) => `url(#${id(n)})`;
    const out = [];
    const o = (x) => out.push(x);
    // horizontal light: dark on the left (room), lit on the right (monitors)
    const lit = (name, c) => `<linearGradient id="${id(name)}" x1="0" x2="1" y1="0" y2="0"><stop offset="0" stop-color="${shade(c, -0.38)}"/><stop offset="0.55" stop-color="${c}"/><stop offset="1" stop-color="${shade(c, 0.22)}"/></linearGradient>`;

    o(`<svg viewBox="0 0 640 400" xmlns="http://www.w3.org/2000/svg" role="img" aria-label="Your analyst at their desk">`);
    o('<defs>');
    o(`<linearGradient id="${id('wall')}" x1="0" x2="1" y1="0" y2="0"><stop offset="0" stop-color="#0c1328"/><stop offset="0.6" stop-color="#121c3a"/><stop offset="1" stop-color="#18284a"/></linearGradient>`);
    o(`<linearGradient id="${id('sky')}" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#0a1030"/><stop offset="0.7" stop-color="#1f2a5c"/><stop offset="1" stop-color="#4a3a6a"/></linearGradient>`);
    o(`<linearGradient id="${id('floor')}" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#0e1530"/><stop offset="1" stop-color="#070b1a"/></linearGradient>`);
    o(`<linearGradient id="${id('desk')}" x1="0" x2="0" y1="0" y2="1"><stop offset="0" stop-color="#3a4566"/><stop offset="1" stop-color="#252e4a"/></linearGradient>`);
    o(`<linearGradient id="${id('deskfront')}" x1="0" x2="1"><stop offset="0" stop-color="#151c33"/><stop offset="1" stop-color="#1d2744"/></linearGradient>`);
    o(`<radialGradient id="${id('glow')}" cx="0.72" cy="0.48" r="0.55"><stop offset="0" stop-color="#4fe0ff" stop-opacity="0.32"/><stop offset="0.5" stop-color="#4fa8ff" stop-opacity="0.10"/><stop offset="1" stop-color="#4fa8ff" stop-opacity="0"/></radialGradient>`);
    o(`<radialGradient id="${id('lampglow')}" cx="0.5" cy="0" r="1"><stop offset="0" stop-color="#ffcf7a" stop-opacity="0.45"/><stop offset="1" stop-color="#ffcf7a" stop-opacity="0"/></radialGradient>`);
    o(`<linearGradient id="${id('screen')}" x1="0" x2="1"><stop offset="0" stop-color="#0a1a2e"/><stop offset="1" stop-color="#0d2440"/></linearGradient>`);
    o(lit('skin', skin) + lit('hair', hair) + lit('top', top) + lit('pants', '#2a3247') + lit('chair', '#1c2338'));
    o(`<clipPath id="${id('win')}"><rect x="40" y="44" width="176" height="168" rx="3"/></clipPath>`);
    o(`<clipPath id="${id('scr1')}"><path d="M416 116 L566 104 L566 236 L416 230Z"/></clipPath>`);
    o('</defs>');

    // ---------- room ----------
    o(`<rect width="640" height="400" fill="${url('wall')}"/>`);
    o(`<rect y="330" width="640" height="70" fill="${url('floor')}"/>`);
    o('<rect y="328" width="640" height="3" fill="#1b2444"/>');
    // acoustic wall panels behind the desk
    if (has('wallboard')) {
      o('<rect x="356" y="22" width="270" height="62" rx="3" fill="#05080f"/><rect x="360" y="26" width="262" height="54" fill="#0a1a2e"/>');
      o('<path d="M366 70 L382 60 L398 64 L414 48 L430 56 L446 40 L462 52 L478 46" fill="none" stroke="#4fe0ff" stroke-width="1.6"/>');
      [[490, 18, '#3ee08f'], [502, 30, '#ffb43d'], [514, 12, '#3ee08f'], [526, 36, '#ff5a6e'], [538, 22, '#3ee08f']].forEach(([x, h, c]) => o(`<rect x="${x}" y="${76 - h}" width="8" height="${h}" fill="${c}" opacity="0.75"/>`));
      o('<circle cx="580" cy="52" r="18" fill="none" stroke="#2f4072" stroke-width="6"/><path d="M580 34 A18 18 0 0 1 596 60" fill="none" stroke="#ffb43d" stroke-width="6"/>');
      o('<rect x="366" y="30" width="40" height="3" fill="#8d98c0" opacity="0.6"/><rect x="560" y="30" width="22" height="3" fill="#ff5a6e" opacity="0.8"/>');
    } else {
      for (let i = 0; i < 4; i++) o(`<rect x="${360 + i * 68}" y="34" width="60" height="44" rx="3" fill="#16213f" stroke="#1d2a4d"/>`);
    }

    // window with a night skyline
    o(`<rect x="34" y="38" width="188" height="180" rx="5" fill="#0b1124"/>`);
    o(`<g clip-path="${url('win')}"><rect x="40" y="44" width="176" height="168" fill="${url('sky')}"/>`);
    o('<circle cx="182" cy="76" r="11" fill="#f2efe0" opacity="0.9"/><circle cx="187" cy="72" r="10" fill="#1a2350" opacity="0.95"/>');
    const towers = [[40, 150, 26], [64, 120, 22], [86, 160, 30], [114, 104, 24], [136, 140, 20], [154, 128, 28], [180, 158, 22], [200, 136, 18]];
    let seed = 7;
    const r = () => (seed = (seed * 9301 + 49297) % 233280) / 233280;
    towers.forEach(([x, y, w]) => {
      o(`<rect x="${x}" y="${y}" width="${w}" height="${212 - y}" fill="#141a3a"/>`);
      for (let yy = y + 6; yy < 206; yy += 9) for (let xx = x + 4; xx < x + w - 4; xx += 6)
        if (r() < 0.32) o(`<rect x="${xx}" y="${yy}" width="3" height="4" fill="${r() < 0.8 ? '#ffd88a' : '#9fe7ff'}" opacity="${(0.45 + r() * 0.5).toFixed(2)}"/>`);
    });
    // blinds, half down
    for (let y = 46; y < 104; y += 6) o(`<rect x="40" y="${y}" width="176" height="4" fill="#26304f" opacity="0.92"/>`);
    o('<rect x="40" y="102" width="176" height="3" fill="#3a4568"/>');
    o('</g>');
    o('<rect x="126" y="44" width="4" height="168" fill="#0b1124"/><rect x="30" y="216" width="196" height="8" rx="2" fill="#1d2747"/>');

    if (has('poster')) {
      o('<g transform="translate(246 46)"><rect width="92" height="64" rx="2" fill="#0f1730" stroke="#7d6bd6" stroke-width="2"/>');
      o('<rect x="6" y="6" width="80" height="6" fill="#7d6bd6" opacity="0.5"/>');
      const cols = ['#b49cff', '#63b3ed', '#3ee08f', '#ffb43d', '#ff5a6e', '#4fe0ff'];
      for (let c = 0; c < 8; c++) for (let rr = 0; rr < 5; rr++) {
        if ((c * 5 + rr * 3) % 4 === 0) continue;
        o(`<rect x="${6 + c * 10}" y="${16 + rr * 9}" width="8" height="6" fill="${cols[(c + rr) % 6]}" opacity="${0.3 + ((c * rr) % 3) * 0.2}"/>`);
      }
      o('</g>');
    }
    if (has('trophy')) {
      o('<rect x="462" y="92" width="120" height="5" rx="1" fill="#2a3456"/><rect x="470" y="97" width="4" height="8" fill="#222b49"/><rect x="570" y="97" width="4" height="8" fill="#222b49"/>');
      o('<g transform="translate(540 60)"><path d="M-11 0 H11 V9 Q11 22 0 24 Q-11 22 -11 9Z" fill="#f5c04a"/><path d="M-4 2 V16" stroke="#fff2c2" stroke-width="2" opacity="0.6"/>');
      o('<path d="M-11 3 Q-19 3 -18 10 Q-17 15 -10 15 M11 3 Q19 3 18 10 Q17 15 10 15" fill="none" stroke="#e0a933" stroke-width="2.5"/>');
      o('<rect x="-3" y="23" width="6" height="5" fill="#c89228"/><rect x="-9" y="28" width="18" height="4" rx="1" fill="#a87a20"/></g>');
      o('<rect x="496" y="74" width="10" height="18" fill="#3b4a6e"/><rect x="508" y="78" width="8" height="14" fill="#4b3b6e"/><rect x="518" y="70" width="9" height="22" fill="#2f5a6e"/>');
    }

    // floor plant in the corner
    if (has('plant')) {
      o('<g transform="translate(70 262)">');
      [[-30, -70, -8], [-10, -96, 4], [14, -84, 18], [30, -56, 26], [-22, -40, -18], [6, -60, 6]].forEach(([dx, dy, rot]) =>
        o(`<path d="M0 40 Q${dx * 0.4} ${dy * 0.4} ${dx} ${dy} Q${dx * 0.9 + 8} ${dy * 0.5} 4 40Z" fill="${rot > 0 ? '#3f8f5f' : '#2f7350'}"/>`));
      o('<path d="M-18 40 H22 L17 72 H-13Z" fill="#8a4f33"/><path d="M-18 40 H22 V46 H-18Z" fill="#a3603e"/></g>');
    }

    // ---------- desk & gear behind the person ----------
    if (has('monitor2')) {
      o('<path d="M578 112 L640 118 L640 232 L578 230Z" fill="#05080f"/><path d="M582 117 L640 122 L640 226 L582 225Z" fill="#0b1d2f"/>');
      [[594, 30], [606, 52], [618, 22], [630, 44]].forEach(([x, h]) => o(`<rect x="${x}" y="${218 - h}" width="7" height="${h}" fill="#4fe0ff" opacity="0.55"/>`));
      o('<path d="M586 135 Q600 128 612 140 T640 134" fill="none" stroke="#ffb43d" stroke-width="1.6" opacity="0.8"/>');
      o('<rect x="604" y="232" width="10" height="18" fill="#232b45"/>');
    }
    // main monitor
    o('<rect x="486" y="232" width="12" height="20" fill="#232b45"/><path d="M464 252 L520 252 L516 246 L468 246Z" fill="#2c3554"/>');
    o('<path d="M410 110 L572 97 L572 242 L410 236Z" fill="#05080f"/>');
    o(`<path d="M416 116 L566 104 L566 236 L416 230Z" fill="${url('screen')}"/>`);
    o(`<g clip-path="${url('scr1')}">`);
    o('<rect x="416" y="104" width="150" height="16" fill="#12304d"/><circle cx="424" cy="114" r="2.5" fill="#ff5a6e"/><circle cx="432" cy="113.6" r="2.5" fill="#ffb43d"/><circle cx="440" cy="113.2" r="2.5" fill="#3ee08f"/>');
    const rows = [['#4fe0ff', 70], ['#8d98c0', 110], ['#8d98c0', 92], ['#ff5a6e', 120, true], ['#8d98c0', 84], ['#ffb43d', 64], ['#8d98c0', 104], ['#8d98c0', 76], ['#3ee08f', 58], ['#8d98c0', 98], ['#8d98c0', 88]];
    rows.forEach(([c, w, alert], k) => {
      const y = 128 + k * 9.4 - k * 0.15;
      if (alert) o(`<rect x="416" y="${y - 3}" width="150" height="8" fill="#ff5a6e" opacity="0.16"/>`);
      o(`<rect x="422" y="${y}" width="16" height="2.6" rx="1" fill="#4b5a85"/><rect x="442" y="${y}" width="${w}" height="2.6" rx="1" fill="${c}" opacity="0.85"/>`);
    });
    o('</g>');
    if (has('notes')) {
      o('<rect x="552" y="96" width="18" height="18" fill="#ffd36b" transform="rotate(9 561 105)"/><path d="M555 101 h11 M555 105 h9 M555 109 h10" stroke="#a87b1f" stroke-width="1" transform="rotate(9 561 105)"/>');
      o('<rect x="556" y="216" width="15" height="15" fill="#ff8fb7" transform="rotate(-7 563 223)"/>');
    }

    if (has('lamp')) {
      o(`<path d="M414 128 L470 256 L372 256Z" fill="${url('lampglow')}"/>`);
      o('<ellipse cx="398" cy="252" rx="12" ry="3.2" fill="#39445f"/><path d="M398 251 L392 168 L404 136" fill="none" stroke="#56617f" stroke-width="4" stroke-linecap="round"/>');
      o('<circle cx="392" cy="168" r="3.4" fill="#6b7697"/><path d="M398 122 L424 126 L420 142 L396 136Z" fill="#ffb43d"/><path d="M398 137 L420 142" stroke="#ffe3a8" stroke-width="2"/>');
    }
    // desk
    o(`<path d="M318 252 L640 252 L640 268 L318 268Z" fill="${url('desk')}"/>`);
    o(`<path d="M318 268 L640 268 L640 282 L318 282Z" fill="${url('deskfront')}"/>`);
    o('<rect x="330" y="282" width="10" height="50" fill="#141b31"/><rect x="616" y="282" width="10" height="50" fill="#141b31"/>');
    // keyboard + mouse
    o('<path d="M372 254 L452 254 L456 260 L368 260Z" fill="#1a2038"/><path d="M374 255 L450 255 L452 258 L372 258Z" fill="#2b3352"/>');
    o('<ellipse cx="472" cy="258" rx="7" ry="3" fill="#2b3352"/><path d="M372 258.6 L452 258.6" stroke="#4fe0ff" stroke-width="0.8" opacity="0.5"/>');
    if (has('notebook')) {
      o('<path d="M486 262 L520 262 L526 255 L492 255Z" fill="#e8edf7"/><path d="M486 262 L520 262 L520 264 L486 264Z" fill="#9aa5c0"/>');
      o('<path d="M495 257 h20 M494 259 h18 M493 261 h16" stroke="#8d98c0" stroke-width="0.7"/><path d="M490 256 L524 258" stroke="#ffb43d" stroke-width="1.6" stroke-linecap="round"/>');
    }
    if (has('mug')) {
      o('<g transform="translate(536 230)"><path d="M4 -8 q4 -5 0 -10 M11 -8 q4 -5 0 -10" stroke="#8d98c0" stroke-width="1.3" fill="none" opacity="0.55"/>');
      o('<path d="M0 0 H18 V20 Q18 24 14 24 H4 Q0 24 0 20Z" fill="#e8edf7"/><path d="M0 0 H6 V24 H4 Q0 24 0 20Z" fill="#b9c3d8"/>');
      o('<path d="M18 5 q8 0 8 7 q0 7 -8 7" fill="none" stroke="#d8deeb" stroke-width="3"/><path d="M9 7 L13 11 L9 15 L5 11Z" fill="none" stroke="#1f3b63" stroke-width="1.8"/></g>');
    }
    if (has('phone')) {
      o('<g transform="translate(588 226) rotate(-8)"><rect width="15" height="26" rx="3" fill="#0a0f1d" stroke="#56617f" stroke-width="1.4"/>');
      o('<circle cx="7.5" cy="12" r="5" fill="none" stroke="#3ee08f" stroke-width="1.6"/><path d="M5 12 L6.8 13.9 L10.2 10.3" fill="none" stroke="#3ee08f" stroke-width="1.6"/></g>');
    }

    // ---------- chair ----------
    o(`<path d="M226 128 C236 116 262 116 270 130 L280 292 L240 300 C230 250 222 180 226 128Z" fill="${url('chair')}"/>`);
    o('<path d="M234 140 C244 132 258 134 262 144 L268 262" fill="none" stroke="#2a3352" stroke-width="2"/>');
    o(`<path d="M244 292 L346 290 Q354 290 354 298 L352 306 L246 308 Q238 308 240 300Z" fill="${url('chair')}"/>`);
    o('<rect x="292" y="306" width="9" height="30" fill="#0f1426"/><path d="M296 336 L254 352 M296 336 L338 352 M296 336 L296 356" stroke="#0f1426" stroke-width="6" stroke-linecap="round"/>');
    o('<circle cx="254" cy="355" r="4.5" fill="#05070f"/><circle cx="338" cy="355" r="4.5" fill="#05070f"/><circle cx="296" cy="359" r="4.5" fill="#05070f"/>');

    // ---------- person (facing right, toward the monitors) ----------
    // legs
    o(`<path d="M262 280 L352 284 Q366 287 364 302 Q362 310 350 310 L270 308 Q252 304 254 290Z" fill="${url('pants')}"/>`);
    o(`<path d="M340 296 L362 298 L360 350 L344 352Z" fill="${url('pants')}"/>`);
    o('<path d="M340 348 L366 348 Q382 350 382 358 L340 360Z" fill="#e8edf7"/><path d="M340 356 L382 356 L382 360 L340 360Z" fill="#9aa5c0"/>');

    // long hair hangs behind the shoulders
    if (look.hair === 'long') o(`<path d="M282 146 C272 170 274 200 286 214 L304 212 C296 196 294 174 298 156Z" fill="${url('hair')}"/>`);

    // torso
    o(`<path d="M276 190 C288 180 318 182 330 194 C340 210 340 244 334 270 L336 292 L262 296 C256 270 258 226 266 204 C268 198 271 193 276 190Z" fill="${url('top')}"/>`);
    if (has('hoodie')) {
      o(`<path d="M274 192 C266 176 280 162 296 168 L300 190 C290 196 280 198 274 192Z" fill="${shade(top, -0.25)}"/>`);
      o('<path d="M330 198 L332 226 M326 200 L327 222" stroke="#d6dee8" stroke-width="1.4" stroke-linecap="round" opacity="0.85"/>');
      o('<path d="M262 270 L336 268 L336 278 L262 280Z" fill="#1a3356"/>');
      o('<path d="M300 222 L307 229 L300 236 L293 229Z" fill="none" stroke="#4fe0ff" stroke-width="2.2"/>');
    }
    // neck
    o(`<path d="M292 166 L310 172 L314 194 L292 194Z" fill="${shade(skin, -0.18)}"/>`);
    if (!has('hoodie')) o(`<path d="M288 190 Q300 198 316 192" fill="none" stroke="${shade(top, -0.3)}" stroke-width="3"/>`);

    if (has('lanyard')) {
      o('<path d="M294 186 C304 196 318 200 328 204" fill="none" stroke="#4fe0ff" stroke-width="2.6"/>');
      o('<g transform="translate(322 204) rotate(6)"><rect width="13" height="18" rx="2" fill="#eef2fa"/><rect x="2.5" y="2.5" width="8" height="6" rx="1" fill="#4fe0ff"/><rect x="2.5" y="11" width="8" height="1.6" fill="#8d98c0"/><rect x="2.5" y="14" width="5" height="1.6" fill="#8d98c0"/></g>');
    }

    // arm reaching to the keyboard
    const sleeve = has('hoodie') ? `url(#${id('top')})` : `url(#${id('top')})`;
    o(`<path d="M290 200 C304 194 318 200 320 214 L324 248 C322 258 306 260 302 252 L296 214Z" fill="${sleeve}"/>`);
    if (has('hoodie')) {
      o(`<path d="M306 244 L384 248 C392 249 392 262 384 262 L310 262 C298 260 298 246 306 244Z" fill="${sleeve}"/>`);
      o(`<path d="M380 248 L386 248 L386 262 L380 262Z" fill="${shade(top, -0.2)}"/>`);
    } else {
      o(`<path d="M306 244 L384 250 C392 251 392 262 384 262 L310 262 C298 260 298 246 306 244Z" fill="${url('skin')}"/>`);
      o(`<path d="M300 236 L324 236 L326 256 L304 258Z" fill="${sleeve}"/>`);
    }
    o(`<path d="M384 249 Q398 250 402 256 Q398 261 384 262Z" fill="${url('skin')}"/>`);

    // head (profile facing right)
    o(`<ellipse cx="294" cy="152" rx="5" ry="8" fill="${shade(skin, -0.12)}"/>`);
    o(`<path d="M290 118 C300 108 320 108 330 120 C334 126 335 134 334 140 C337 145 341 150 343 155 C341 157 338 158 336 159 C337 161 337 163 336 164 C337 166 336 168 334 169 C335 174 332 178 327 180 C320 183 313 182 308 178 L300 172 C290 168 284 158 284 144 C284 132 285 124 290 118Z" fill="${url('skin')}"/>`);
    o(`<ellipse cx="300" cy="148" rx="5" ry="8" fill="${shade(skin, -0.1)}"/><path d="M299 144 Q302 148 299 152" fill="none" stroke="${shade(skin, -0.35)}" stroke-width="1.2"/>`);
    // face details
    o(`<path d="M323 140 Q328 138 332 140" fill="none" stroke="${shade(hair, -0.1)}" stroke-width="2" stroke-linecap="round"/>`);
    o('<ellipse cx="328" cy="145.5" rx="2.2" ry="1.7" fill="#1b1b22"/><circle cx="329" cy="145" r="0.6" fill="#fff"/>');
    o(`<path d="M336 165.5 Q333 166.5 330 165.5" fill="none" stroke="${shade(skin, -0.4)}" stroke-width="1.3" stroke-linecap="round"/>`);
    o(`<path d="M341 155 Q338 157 335 156" fill="none" stroke="${shade(skin, -0.3)}" stroke-width="1"/>`);
    // monitor light on the face
    o('<path d="M334 140 C337 145 341 150 343 155 C341 157 338 158 336 159" fill="none" stroke="#bff3ff" stroke-width="1.2" opacity="0.5"/>');

    // hair on top
    const H = url('hair');
    if (look.hair === 'short' || look.hair === 'long') o(`<path d="M284 146 C280 124 296 106 316 106 C328 106 336 114 336 126 C328 120 318 120 312 122 C304 126 300 134 298 146 C292 142 288 146 284 146Z" fill="${H}"/>`);
    if (look.hair === 'bun') o(`<path d="M284 146 C280 124 296 106 316 106 C328 106 336 114 336 126 C328 120 318 120 312 122 C304 126 300 134 298 146 C292 142 288 146 284 146Z" fill="${H}"/><circle cx="286" cy="114" r="10" fill="${H}"/>`);
    if (look.hair === 'buzz') o(`<path d="M286 140 C284 122 298 110 316 110 C326 110 333 116 334 124 C326 120 318 120 312 122 C304 126 300 134 298 142 C292 140 288 142 286 140Z" fill="${H}" opacity="0.88"/>`);
    if (look.hair === 'curly') o(`<g fill="${H}">${[[290, 126, 11], [302, 114, 11], [317, 110, 10], [330, 118, 8], [286, 142, 9], [298, 130, 9]].map(([x, y, rr]) => `<circle cx="${x}" cy="${y}" r="${rr}"/>`).join('')}</g>`);

    if (has('glasses')) {
      o('<rect x="322" y="140" width="13" height="10" rx="3" fill="rgba(180,230,255,0.22)" stroke="#11131c" stroke-width="1.8"/>');
      o('<path d="M322 144 L302 147" stroke="#11131c" stroke-width="1.8"/>');
    }
    if (has('headset')) {
      o('<path d="M296 158 C286 118 312 100 330 112" fill="none" stroke="#2b3350" stroke-width="5" stroke-linecap="round"/>');
      o('<ellipse cx="299" cy="150" rx="8" ry="11" fill="#39425f"/><ellipse cx="300" cy="150" rx="5" ry="7.5" fill="#262d47"/>');
      o('<path d="M304 160 Q314 172 330 170" fill="none" stroke="#2b3350" stroke-width="2.4"/><circle cx="331" cy="170" r="2.8" fill="#4fe0ff"/>');
    }

    // monitor glow over everything
    o(`<rect width="640" height="400" fill="${url('glow')}" style="mix-blend-mode:screen"/>`);
    o('</svg>');
    return out.join('');
  }

  HUNT.profile = { RANKS, GEAR, ACHIEVEMENTS, SKIN, HAIR_COLOR, HAIR_STYLE, summary, diff, prefs, savePrefs, avatarSVG };
})(typeof window !== 'undefined' ? window : globalThis);
