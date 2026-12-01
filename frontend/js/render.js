/* PhantomGuard - result rendering */

const Render = (() => {
  const esc = (s) => String(s ?? '').replace(/[&<>"']/g,
    (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  const MOD_ICON = { text: 'TXT', voice: 'AUD', video: 'VID' };
  const MOD_COLOR = {
    text: '#176f70',
    voice: '#405461',
    video: '#687981',
  };

  function timeAgo(ts) {
    const s = Math.max(0, Date.now() / 1000 - ts);
    if (s < 60) return 'just now';
    if (s < 3600) return `${Math.floor(s / 60)}m ago`;
    if (s < 86400) return `${Math.floor(s / 3600)}h ago`;
    if (s < 604800) return `${Math.floor(s / 86400)}d ago`;
    return new Date(ts * 1000).toLocaleDateString();
  }

  /* ---------------- verdict ---------------- */
  function verdict(result) {
    const f = result.fusion || {};
    const level = f.level || 'low';
    const gid = 'g' + Math.random().toString(36).slice(2, 8);

    const mods = Object.entries(f.modalities || {});
    const weights = f.weights || {};
    const bars = mods.map(([name, score]) => `
      <div class="mod-bar">
        <div class="m-name">${MOD_ICON[name] || ''} ${esc(name[0].toUpperCase() + name.slice(1))}</div>
        <div class="m-track"><div class="m-fill" data-w="${score}"
          style="width:0%;background:${MOD_COLOR[name] || '#31e6ff'}"></div></div>
        <div class="m-val">${Math.round(score)}</div>
        <div class="m-weight">w=${(weights[name] ?? 0).toFixed(2)}</div>
      </div>`).join('');

    return `
    <div class="verdict ${esc(level)}">
      <div class="verdict-top">
        <div class="verdict-gauge" id="${gid}"></div>
        <div class="verdict-info">
          <div class="verdict-label">Social Engineering Probability Score</div>
          <div class="verdict-title">${esc(f.label || 'UNKNOWN')}</div>
          <div class="verdict-text">${esc(f.explanation || '')}</div>
          <div class="conf-bar"><i data-w="${(f.confidence || 0) * 100}" style="width:0%"></i></div>
          <div class="conf-note">Confidence ${Math.round((f.confidence || 0) * 100)}% -
            based on how many channels were available and how well they agree.</div>
          ${bars ? `<div class="mod-bars">${bars}</div>` : ''}
        </div>
      </div>
      <div class="rec">${esc(f.recommendation || '')}</div>
    </div>`;
  }

  function mountGauge(container, result) {
    const host = container.querySelector('.verdict-gauge');
    const f = result.fusion || {};
    if (host) {
      const g = Gauge.create(host);
      requestAnimationFrame(() => g && g.set(f.seps || 0, f.label || ''));
    }
    // animate bars in
    requestAnimationFrame(() => {
      container.querySelectorAll('[data-w]').forEach((el) => {
        el.style.width = Math.max(0, Math.min(100, +el.dataset.w)) + '%';
      });
    });
  }

  /* ---------------- indicators ---------------- */
  function indicators(list) {
    if (!list || !list.length) {
      return `<div class="card"><h3>Indicators</h3>
        <p class="muted">No manipulation techniques or forensic artefacts were detected.</p></div>`;
    }
    const cards = list.map((i) => `
      <div class="ind ${esc(i.severity || 'medium')}">
        <div class="ind-head">
          <strong>${esc(i.name)}</strong>
          <div style="display:flex;gap:6px;align-items:center">
            ${i.modality ? `<span class="mod-tag">${esc(i.modality)}</span>` : ''}
            <span class="ind-sev ${esc(i.severity || 'medium')}">${esc(i.severity || 'medium')}</span>
          </div>
        </div>
        <p>${esc(i.description || i.detail || '')}</p>
        ${(i.evidence && i.evidence.length)
          ? `<div class="ind-ev">${i.evidence.slice(0, 4).map((e) => `<code>${esc(e)}</code>`).join('')}</div>`
          : ''}
      </div>`).join('');
    return `<div class="card"><h3>Why this verdict - ${list.length} indicator${list.length > 1 ? 's' : ''}</h3>
      <div class="ind-grid">${cards}</div></div>`;
  }

  /* ---------------- text detail ---------------- */
  function textDetail(t, rawText) {
    if (!t) return '';
    const eng = t.engines || {};
    const engineRows = [
      ['Manipulation rules', eng.rules, `${eng.rules?.techniques_found ?? 0} techniques matched`],
      ['Statistical model', eng.statistical, eng.statistical?.metrics
        ? `trained on ${eng.statistical.metrics.train_samples ?? '-'} samples · F1 ${(eng.statistical.metrics.f1 ?? 0).toFixed(3)}`
        : 'TF-IDF + calibrated SVM'],
      ['BERT', eng.bert, eng.bert?.model || 'transformer'],
    ].map(([label, e, sub]) => `
      <div class="feat">
        <span>${esc(label)}</span>
        <strong style="color:${e && e.available ? '#e8eeff' : '#5f6d90'}">
          ${e && e.available && e.score != null ? Math.round(e.score) : '-'}</strong>
        <div class="muted" style="font-size:10px;margin-top:3px">
          ${e && e.available ? esc(sub) : esc((e && e.note) || 'not installed')}</div>
      </div>`).join('');

    let highlighted = '';
    if (rawText && t.highlights && t.highlights.length) {
      let out = '', last = 0;
      for (const h of t.highlights) {
        if (h.start < last) continue;
        out += esc(rawText.slice(last, h.start)) +
               `<mark title="${esc(h.technique)}">${esc(rawText.slice(h.start, h.end))}</mark>`;
        last = h.end;
      }
      out += esc(rawText.slice(last));
      highlighted = `<div class="card"><h3>Message with manipulation spans marked</h3>
        <div class="highlighted">${out}</div></div>`;
    }

    const urls = (t.url_findings || []).length ? `
      <div class="card"><h3>Link forensics</h3><div class="ind-grid">
        ${t.url_findings.map((u) => `
          <div class="ind high"><div class="ind-head"><strong>${esc(u.type.replace(/_/g, ' '))}</strong></div>
          <p>${esc(u.detail)}</p><div class="ind-ev"><code>${esc(u.value)}</code></div></div>`).join('')}
      </div></div>` : '';

    return `<div class="card"><h3>Text layer engines</h3><div class="feat-grid">${engineRows}</div></div>
      ${urls}${highlighted}`;
  }

  /* ---------------- voice detail ---------------- */
  function voiceDetail(v) {
    if (!v) return '';
    const id = 'spec' + Math.random().toString(36).slice(2, 8);
    const eng = v.engines || {};
    const f = v.features || {};
    const featCards = [
      ['Duration', f.duration_sec != null ? f.duration_sec.toFixed(1) + 's' : '-'],
      ['Sample rate', f.sample_rate ? (f.sample_rate / 1000).toFixed(1) + ' kHz' : '-'],
      ['Pitch jitter', f.jitter != null ? (f.jitter * 100).toFixed(2) + '%' : '-'],
      ['Shimmer', f.shimmer != null ? (f.shimmer * 100).toFixed(2) + '%' : '-'],
      ['Pitch variation', f.f0_cv != null ? f.f0_cv.toFixed(3) : '-'],
      ['Spectral flux', f.spectral_flux != null ? f.spectral_flux.toFixed(3) : '-'],
      ['HF flatness', f.hf_flatness_mean != null ? f.hf_flatness_mean.toFixed(3) : '-'],
      ['Mean F0', f.f0_mean != null ? Math.round(f.f0_mean) + ' Hz' : '-'],
    ].map(([k, val]) => `<div class="feat"><span>${esc(k)}</span><strong>${esc(val)}</strong></div>`).join('');

    return `
      <div class="card">
        <h3>Voice layer</h3>
        ${Charts.wave(v.waveform)}
        <canvas class="spec" id="${id}"></canvas>
        <div class="muted" style="margin-top:8px">Spectrogram - vocoder artefacts show up as an
          unnaturally smooth, evenly-lit high band.</div>
        <div class="feat-grid" style="margin-top:16px">
          <div class="feat"><span>Neural engine</span>
            <strong style="color:${eng.neural?.available ? '#e8eeff' : '#5f6d90'}">
              ${eng.neural?.score != null ? Math.round(eng.neural.score) : '-'}</strong>
            <div class="muted" style="font-size:10px;margin-top:3px">
              ${esc(eng.neural?.available ? (eng.neural.model || '') : (eng.neural?.note || 'not installed'))}</div></div>
          <div class="feat"><span>Acoustic forensics</span>
            <strong>${eng.acoustic?.score != null ? Math.round(eng.acoustic.score) : '-'}</strong>
            <div class="muted" style="font-size:10px;margin-top:3px">
              ${eng.acoustic?.artefacts_found ?? 0} artefacts</div></div>
          ${featCards}
        </div>
      </div>
      ${v.transcript ? `<div class="card"><h3>Transcript</h3>
        <div class="transcript">${esc(v.transcript)}</div>
        ${v.transcript_analysis ? `<div class="muted" style="margin-top:10px">
          Spoken content scored <b style="color:#e8eeff">${Math.round(v.transcript_analysis.risk_score)}</b>
          by the text layer.</div>` : ''}</div>` : ''}
      <script type="application/json" data-spec="${id}">${JSON.stringify(v.spectrogram || [])}</script>`;
  }

  /* ---------------- video detail ---------------- */
  function videoDetail(vi) {
    if (!vi) return '';
    const m = vi.meta || {}, s = vi.stats || {}, eng = vi.engines || {};
    const cards = [
      ['Frames analysed', m.frames_analyzed ?? '-'],
      ['Suspicious frames', s.suspicious_frames != null
        ? `${s.suspicious_frames} (${s.suspicious_frame_pct}%)` : '-'],
      ['Resolution', m.width ? `${m.width}×${m.height}` : '-'],
      ['Duration', m.duration ? m.duration + 's' : '-'],
      ['Spectral anomaly', s.face_spectral_anomaly_mean ?? '-'],
      ['Noise ratio', s.noise_ratio_mean ?? '-'],
      ['Sharpness ratio', s.sharpness_ratio_mean ?? '-'],
      ['Temporal flicker', s.temporal_flicker ?? '-'],
    ].map(([k, val]) => `<div class="feat"><span>${esc(k)}</span><strong>${esc(val)}</strong></div>`).join('');

    return `<div class="card">
      <h3>Video layer</h3>
      ${(vi.thumbnails && vi.thumbnails.length)
        ? `<div class="thumbs">${vi.thumbnails.map((t) => `<img src="${t}" alt="analysed frame">`).join('')}</div>
           <div class="muted" style="margin:8px 0 14px">Sampled frames with the detected face boxed.</div>`
        : ''}
      ${Charts.frameStrip(vi.frame_scores)}
      ${vi.frame_scores?.length ? '<div class="muted">Per-frame manipulation score across the clip.</div>' : ''}
      <div class="feat-grid" style="margin-top:16px">
        <div class="feat"><span>Neural engine</span>
          <strong style="color:${eng.neural?.available ? '#e8eeff' : '#5f6d90'}">
            ${eng.neural?.score != null ? Math.round(eng.neural.score) : '-'}</strong>
          <div class="muted" style="font-size:10px;margin-top:3px">
            ${esc(eng.neural?.available ? (eng.neural.model || '') : (eng.neural?.note || 'not installed'))}</div></div>
        <div class="feat"><span>Forensic engine</span>
          <strong>${eng.forensic?.score != null ? Math.round(eng.forensic.score) : '-'}</strong>
          <div class="muted" style="font-size:10px;margin-top:3px">
            ${eng.forensic?.face_detector_available === false
              ? esc(eng.forensic.note || 'Face analysis unavailable; whole-frame checks only')
              : `${eng.forensic?.artefacts_found ?? 0} artefacts`}</div></div>
        ${cards}
      </div></div>`;
  }

  /* ---------------- full result ---------------- */
  function full(result, { feedback = true } = {}) {
    const inds = [
      ...((result.text?.indicators) || []).map((i) => ({ ...i, modality: 'text' })),
      ...((result.voice?.indicators) || []).map((i) => ({ ...i, modality: 'voice', description: i.detail })),
      ...((result.video?.indicators) || []).map((i) => ({ ...i, modality: 'video', description: i.detail })),
    ];
    return `
      ${verdict(result)}
      ${indicators(inds)}
      ${textDetail(result.text, result.input_text)}
      ${voiceDetail(result.voice)}
      ${videoDetail(result.video)}
      ${feedback && result.scan_id ? feedbackBar(result.scan_id) : ''}`;
  }

  function feedbackBar(scanId) {
    return `<div class="card" data-fb="${esc(scanId)}">
      <h3>Was this verdict right?</h3>
      <p class="muted">Your answer trains the models on this device. Nothing is uploaded.</p>
      <div class="feedback-bar">
        <span>Confirming a verdict feeds the next learning cycle.</span>
        <button class="btn small" data-verdict="scam">✋ It was a scam</button>
        <button class="btn small" data-verdict="safe">✓ It was legitimate</button>
      </div></div>`;
  }

  /** Paint any spectrogram canvases that full() embedded. */
  function hydrate(container) {
    container.querySelectorAll('script[data-spec]').forEach((tag) => {
      try {
        const grid = JSON.parse(tag.textContent || '[]');
        Charts.spectrogram(container.querySelector('#' + tag.dataset.spec), grid);
      } catch (_) {}
    });
  }

  /* ---------------- rows ---------------- */
  function scanRow(s) {
    const level = s.level || 'low';
    const fb = s.feedback
      ? `<span class="tag fb-${esc(s.feedback.verdict)}">you: ${esc(s.feedback.verdict)}</span>` : '';
    return `<div class="scan-row" data-scan="${esc(s.id)}">
      <div class="sr-score ${esc(level)}">${s.seps != null ? Math.round(s.seps) : '-'}</div>
      <div class="sr-body">
        <strong>${esc(s.title || s.excerpt || 'Untitled scan')}</strong>
        <div class="sr-meta">
          <span class="tag">${esc(s.modality)}</span>
          <span class="tag">${esc(s.source)}</span>
          ${fb}
          <span>${esc(timeAgo(s.created_at))}</span>
        </div>
      </div></div>`;
  }

  function kpi(label, value, sub, cls = '') {
    return `<div class="kpi ${cls}"><div class="k-label">${esc(label)}</div>
      <div class="k-value">${esc(value)}</div><div class="k-sub">${esc(sub || '')}</div></div>`;
  }

  return { verdict, mountGauge, indicators, full, hydrate, scanRow, kpi,
           feedbackBar, timeAgo, esc, textDetail, voiceDetail, videoDetail };
})();
