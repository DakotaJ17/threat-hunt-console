/* theme.js — light/dark toggle. Loaded in <head> so the saved theme applies before first paint. */
(function () {
  'use strict';
  const KEY = 'hunt-console:theme';
  const root = document.documentElement;
  try { if (localStorage.getItem(KEY) === 'light') root.dataset.theme = 'light'; } catch (e) { /* storage unavailable */ }
  const isLight = () => root.dataset.theme === 'light';
  function sync(btn) {
    btn.textContent = isLight() ? '☾' : '☀';
    btn.setAttribute('aria-label', isLight() ? 'Switch to dark mode' : 'Switch to light mode');
    btn.title = btn.getAttribute('aria-label');
  }
  document.addEventListener('DOMContentLoaded', () => {
    const btn = document.getElementById('theme-toggle');
    if (!btn) return;
    sync(btn);
    btn.addEventListener('click', () => {
      if (isLight()) delete root.dataset.theme; else root.dataset.theme = 'light';
      try { localStorage.setItem(KEY, isLight() ? 'light' : 'dark'); } catch (e) { /* storage unavailable */ }
      sync(btn);
    });
  });
})();
