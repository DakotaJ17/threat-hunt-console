/*
 * certificate.js — draws a case completion record on a canvas and downloads
 * it as a PNG. Progress lives in the player's browser, so the record says it
 * is a self-reported training exercise, not a certification.
 */
(function (root) {
  'use strict';
  const HUNT = root.HUNT;

  const THEMES = {
    dark: { bg1: '#0b1328', bg2: '#16244c', text: '#e8edff', soft: '#b9c3e4', muted: '#8d98c0', amber: '#ffb43d', cyan: '#4fe0ff', line: '#2f4072', panel: 'rgba(19,29,58,0.85)' },
    light: { bg1: '#f7f9fe', bg2: '#e6ecf8', text: '#121a33', soft: '#3a4566', muted: '#5f6b8c', amber: '#b86a00', cyan: '#0077a8', line: '#c4cde2', panel: 'rgba(255,255,255,0.9)' },
  };

  function details(c) {
    let s = {};
    try { s = JSON.parse(localStorage.getItem(HUNT.storageKey(c))) || {}; } catch (e) { /* storage unavailable */ }
    const p = HUNT.progress(c);
    const hints = Object.keys(s.hints || {}).filter((k) => !k.startsWith('det-')).length;
    const techniques = [...new Set(c.QUESTIONS.map((q) => (q.mitre.match(/^T\d{4}(?:\.\d{3})?/) || [])[0]).filter(Boolean))];
    return {
      done: p.solved === p.total, score: p.score + p.detScore, max: c.maxScore + c.detMax,
      objectives: `${p.solved}/${p.total}`, detections: p.detTotal ? `${p.detPassed}/${p.detTotal}` : 'n/a',
      report: p.writeup ? 'Written' : 'Not written', hints, techniques,
      skills: c.learn,
      date: s.completedAt || new Date().toISOString().slice(0, 10),
    };
  }

  const fmtDate = (d) => new Date(d + 'T12:00:00').toLocaleDateString('en-US', { month: 'long', day: 'numeric', year: 'numeric' });

  async function draw(canvas, c, name, theme) {
    const t = THEMES[theme] || THEMES.dark;
    const d = details(c);
    try { await Promise.all(['500 40px Tektur', '400 20px "Instrument Sans"', '700 20px "Instrument Sans"', '400 16px "JetBrains Mono"'].map((f) => document.fonts.load(f))); } catch (e) { /* fall back to system fonts */ }
    const W = 1600, H = 1130;
    canvas.width = W; canvas.height = H;
    const x = canvas.getContext('2d');
    const HUD = 'Tektur, "Instrument Sans", sans-serif';
    const SANS = '"Instrument Sans", system-ui, sans-serif';
    const MONO = '"JetBrains Mono", monospace';

    // background
    const g = x.createRadialGradient(W * 0.75, -100, 50, W * 0.75, -100, 1300);
    g.addColorStop(0, t.bg2); g.addColorStop(1, t.bg1);
    x.fillStyle = g; x.fillRect(0, 0, W, H);
    // faint grid
    x.strokeStyle = t.line; x.globalAlpha = 0.25; x.lineWidth = 1;
    for (let gx = 0; gx < W; gx += 40) { x.beginPath(); x.moveTo(gx, 0); x.lineTo(gx, H); x.stroke(); }
    for (let gy = 0; gy < H; gy += 40) { x.beginPath(); x.moveTo(0, gy); x.lineTo(W, gy); x.stroke(); }
    x.globalAlpha = 1;
    // frame + HUD corners
    x.strokeStyle = t.line; x.lineWidth = 2; x.strokeRect(50, 50, W - 100, H - 100);
    x.strokeStyle = t.amber; x.lineWidth = 5;
    const L = 60;
    [[40, 40, 1, 1], [W - 40, 40, -1, 1], [40, H - 40, 1, -1], [W - 40, H - 40, -1, -1]].forEach(([cx, cy, sx, sy]) => {
      x.beginPath(); x.moveTo(cx, cy + sy * L); x.lineTo(cx, cy); x.lineTo(cx + sx * L, cy); x.stroke();
    });

    // header
    x.textBaseline = 'alphabetic';
    x.fillStyle = t.amber; x.font = `500 30px ${HUD}`; x.fillText('◆', 110, 140);
    x.fillStyle = t.text; x.fillText('HUNT', 150, 140);
    const hw = x.measureText('HUNT').width;
    x.fillStyle = t.cyan; x.fillText('//', 150 + hw + 8, 140);
    x.fillStyle = t.text; x.fillText('CONSOLE', 150 + hw + 8 + x.measureText('//').width + 8, 140);
    x.textAlign = 'right'; x.fillStyle = t.muted; x.font = `500 26px ${HUD}`;
    x.fillText('Case completion record', W - 110, 140);
    x.textAlign = 'left';

    // body
    x.fillStyle = t.soft; x.font = `400 28px ${SANS}`; x.fillText('This records that', 110, 260);
    x.fillStyle = t.text; x.font = `500 76px ${HUD}`; x.fillText(name || 'Analyst', 110, 345);
    x.fillStyle = t.soft; x.font = `400 28px ${SANS}`; x.fillText('investigated and closed the case', 110, 410);
    x.fillStyle = t.amber; x.font = `500 96px ${HUD}`; x.fillText(c.title, 110, 510);
    x.fillStyle = t.soft; x.font = `400 26px ${SANS}`;
    x.fillText(`${c.difficulty} case at ${c.org}, a fictional company. ${c.sources.length} log sources.`, 110, 560);

    // stats strip
    const stats = [['Score', `${d.score.toLocaleString()} / ${d.max.toLocaleString()}`], ['Objectives', d.objectives], ['Detections', d.detections], ['Incident report', d.report], ['Hints used', String(d.hints)]];
    const sw = (W - 220) / stats.length;
    x.fillStyle = t.panel; x.fillRect(110, 600, W - 220, 120);
    x.fillStyle = t.amber; x.fillRect(110, 600, 6, 120);
    stats.forEach(([k, v], i) => {
      const sx = 140 + i * sw;
      x.fillStyle = t.muted; x.font = `400 22px ${SANS}`; x.fillText(k, sx, 645);
      x.fillStyle = t.text; x.font = `500 38px ${HUD}`; x.fillText(v, sx, 695);
    });

    // skills + techniques
    x.fillStyle = t.text; x.font = `500 26px ${HUD}`; x.fillText('Skills practiced', 110, 790);
    x.fillStyle = t.soft; x.font = `400 22px ${SANS}`;
    const half = Math.ceil(d.skills.length / 2);
    d.skills.forEach((s, i) => {
      const col = i < half ? 0 : 1;
      const row = i < half ? i : i - half;
      x.fillStyle = t.amber; x.fillRect(116 + col * 700, 815 + row * 34, 8, 8);
      x.fillStyle = t.soft; x.fillText(s, 136 + col * 700, 825 + row * 34);
    });
    const ty = 825 + half * 34 + 22;
    x.fillStyle = t.muted; x.font = `400 18px ${MONO}`;
    x.fillText(('MITRE ATT&CK  ' + d.techniques.join('  ')).slice(0, 120), 110, ty);

    // footer
    const id = HUNT.util.fnv(`${c.id}|${name}|${d.score}|${d.date}`).toUpperCase();
    x.strokeStyle = t.line; x.lineWidth = 1; x.beginPath(); x.moveTo(110, H - 150); x.lineTo(W - 110, H - 150); x.stroke();
    x.fillStyle = t.text; x.font = `500 24px ${HUD}`; x.fillText(`Completed ${fmtDate(d.date)}`, 110, H - 108);
    x.fillStyle = t.muted; x.font = `400 18px ${MONO}`; x.fillText(`Record ${c.id}-${id}`, 110, H - 78);
    x.textAlign = 'right';
    x.fillStyle = t.cyan; x.font = `400 20px ${SANS}`; x.fillText('dakotaj17.github.io/threat-hunt-console', W - 110, H - 108);
    x.fillStyle = t.muted; x.font = `400 17px ${SANS}`; x.fillText('Self-reported training exercise. Not a professional certification.', W - 110, H - 78);
    x.textAlign = 'left';
    return d;
  }

  function download(canvas, c, name) {
    const safe = (name || 'analyst').toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'analyst';
    canvas.toBlob((blob) => {
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = `${c.slug}-certificate-${safe}.png`;
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(() => URL.revokeObjectURL(a.href), 1000);
    }, 'image/png');
  }

  HUNT.certificate = { draw, download, details };
})(typeof window !== 'undefined' ? window : globalThis);
