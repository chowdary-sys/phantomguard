/* PhantomGuard — lightweight charts (no dependencies) */

const Charts = (() => {
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  /** Stacked daily bars: total with the high-risk portion highlighted. */
  function daily(host, rows) {
    if (!host) return;
    if (!rows || !rows.length) { host.innerHTML = '<div class="pad muted">No data yet.</div>'; return; }
    const max = Math.max(1, ...rows.map((r) => r.total));
    host.innerHTML = `<div class="bars">${rows.map((r) => {
      const h = (r.total / max) * 100;
      const hh = r.total ? (r.high / r.total) * 100 : 0;
      const d = new Date(r.day + 'T00:00:00');
      const lbl = d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' });
      return `<div class="b" title="${esc(r.day)} — ${r.total} scans, ${r.high} high risk">
        <div class="b-stack" style="height:${Math.max(h, 1.5)}%">
          <i style="height:${hh}%"></i></div>
        <div class="b-label">${esc(lbl)}</div></div>`;
    }).join('')}</div>`;
  }

  /** Horizontal ranked bars. */
  function ranked(host, rows, { labelKey = 'label', valueKey = 'value', empty = 'No data yet.' } = {}) {
    if (!host) return;
    if (!rows || !rows.length) { host.innerHTML = `<div class="pad muted">${esc(empty)}</div>`; return; }
    const max = Math.max(1, ...rows.map((r) => r[valueKey]));
    host.innerHTML = `<div class="hbars">${rows.map((r) => `
      <div class="hbar">
        <div class="h-name" title="${esc(r[labelKey])}">${esc(r[labelKey])}</div>
        <div class="h-track"><div class="h-fill" style="width:${(r[valueKey] / max) * 100}%"></div></div>
        <div class="h-val">${r[valueKey]}</div>
      </div>`).join('')}</div>`;
  }

  /** Waveform strip for audio. */
  function wave(points) {
    if (!points || !points.length) return '';
    const step = Math.max(1, Math.floor(points.length / 180));
    const out = [];
    for (let i = 0; i < points.length; i += step) {
      out.push(`<i style="height:${Math.max(3, points[i] * 100)}%"></i>`);
    }
    return `<div class="wave">${out.join('')}</div>`;
  }

  /** Spectrogram painted on a canvas from the [frames][bins] grid. */
  function spectrogram(canvas, grid) {
    if (!canvas || !grid || !grid.length) return;
    const frames = grid.length, bins = grid[0].length;
    const w = canvas.width = Math.min(frames * 4, 1100);
    const h = canvas.height = 260;
    const ctx = canvas.getContext('2d');
    const img = ctx.createImageData(w, h);
    for (let x = 0; x < w; x++) {
      const f = grid[Math.min(frames - 1, Math.floor((x / w) * frames))];
      for (let y = 0; y < h; y++) {
        const v = f[Math.min(bins - 1, Math.floor(((h - 1 - y) / h) * bins))] || 0;
        const [r, g, b] = magma(v);
        const i = (y * w + x) * 4;
        img.data[i] = r; img.data[i + 1] = g; img.data[i + 2] = b; img.data[i + 3] = 255;
      }
    }
    ctx.putImageData(img, 0, 0);
  }

  /** Perceptually-ordered dark→bright ramp (magma-like). */
  function magma(t) {
    t = Math.max(0, Math.min(1, t));
    const stops = [
      [3, 5, 14], [24, 15, 62], [80, 18, 102], [140, 33, 100],
      [199, 55, 80], [239, 106, 58], [252, 172, 74], [252, 240, 190],
    ];
    const s = t * (stops.length - 1);
    const i = Math.min(stops.length - 2, Math.floor(s));
    const f = s - i;
    return [0, 1, 2].map((k) => Math.round(stops[i][k] + (stops[i + 1][k] - stops[i][k]) * f));
  }

  /** Per-frame deepfake score strip for video. */
  function frameStrip(scores) {
    if (!scores || !scores.length) return '';
    return `<div class="wave" style="height:56px;align-items:flex-end">${scores.map((s) => {
      const c = s >= 70 ? 'var(--red)' : s >= 40 ? 'var(--amber)' : 'var(--green)';
      return `<i title="frame score ${Math.round(s)}" style="height:${Math.max(4, s)}%;
        background:${c};opacity:.85"></i>`;
    }).join('')}</div>`;
  }

  return { daily, ranked, wave, spectrogram, frameStrip, magma };
})();
