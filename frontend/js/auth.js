/* PhantomGuard — sign-in gate and permission screen */

const Auth = (() => {
  const $ = (s, r = document) => r.querySelector(s);
  const $$ = (s, r = document) => [...r.querySelectorAll(s)];

  const state = { email: '', config: null, terms: null, user: null, resendAt: 0 };
  let onSignedIn = () => {};

  /* ------------------------------------------------------------------ */
  function showScreen(which) {
    $('#gate').hidden = which !== 'gate';
    $('#consent').hidden = which !== 'consent';
    $('#shell').hidden = which !== 'app';
    document.body.classList.toggle('gated', which !== 'app');
  }

  function step(name) {
    $$('#auth-card .auth-step').forEach((s) => { s.hidden = s.dataset.step !== name; });
    $('#auth-error').hidden = true;
    if (name === 'email') setTimeout(() => $('#auth-email')?.focus(), 60);
    if (name === 'code') setTimeout(() => $$('#otp-row input')[0]?.focus(), 60);
  }

  function fail(message) {
    const el = $('#auth-error');
    el.textContent = message;
    el.hidden = false;
    el.animate(
      [{ transform: 'translateX(-7px)' }, { transform: 'translateX(7px)' },
       { transform: 'translateX(0)' }],
      { duration: 240, easing: 'ease-out' }
    );
  }

  const otpValue = () => $$('#otp-row input').map((i) => i.value).join('');

  function clearOtp() {
    $$('#otp-row input').forEach((i) => { i.value = ''; });
    $$('#otp-row input')[0].focus();
  }

  /* ------------------------------------------------------------------ */
  async function sendCode() {
    const email = $('#auth-email').value.trim();
    if (!email || !/^[^@\s]+@[^@\s.]+\.[^@\s]{2,}$/.test(email)) {
      return fail('Enter a valid email address.');
    }
    const btn = $('#btn-send-code');
    btn.disabled = true;
    btn.textContent = 'Sending…';
    try {
      const r = await API.requestCode(email);
      state.email = r.email;
      $('#auth-sent-to').textContent = r.email;
      $('#auth-ttl').textContent = Math.round(r.expires_in / 60);
      step('code');
      clearOtp();
      startResendTimer(r.resend_after || 45);

      const dev = $('#dev-code');
      if (r.dev_code) {
        dev.hidden = false;
        dev.innerHTML =
          `<strong>Dev mode — SMTP is not configured</strong>
           <span>Your code is <code>${r.dev_code}</code>. It was also printed to the
           server console. Set the <code>PG_SMTP_*</code> variables to send real email.</span>`;
      } else {
        dev.hidden = true;
        if (!r.delivered && r.note) fail(r.note);
      }
    } catch (e) {
      fail(e.message);
    } finally {
      btn.disabled = false;
      btn.textContent = 'Send me a code';
    }
  }

  function startResendTimer(seconds) {
    const btn = $('#btn-resend');
    state.resendAt = Date.now() + seconds * 1000;
    const tick = () => {
      const left = Math.ceil((state.resendAt - Date.now()) / 1000);
      if (left > 0) {
        btn.disabled = true;
        btn.textContent = `Resend code in ${left}s`;
        setTimeout(tick, 500);
      } else {
        btn.disabled = false;
        btn.textContent = 'Resend code';
      }
    };
    tick();
  }

  async function verify() {
    const code = otpValue();
    if (code.length !== 6) return fail('Enter all six digits.');
    $('#auth-busy-text').textContent = 'Verifying…';
    step('busy');
    try {
      const r = await API.verifyCode(state.email, code);
      API.setToken(r.token);
      state.user = r.user;
      await afterSignIn(r.user);
    } catch (e) {
      step('code');
      clearOtp();
      fail(e.message);
    }
  }

  /* ------------------------------------------------------------------ */
  async function afterSignIn(user) {
    state.user = user;
    if (!user.consent) {
      await renderConsent();
      showScreen('consent');
    } else {
      showScreen('app');
      onSignedIn(user);
    }
  }

  /* ------------------------------------------------------------------ */
  async function renderConsent() {
    if (!state.terms) state.terms = await API.consentTerms();
    const t = state.terms;
    $('#consent-summary').textContent = t.summary;

    $('#consent-items').innerHTML = t.items.map((it) => `
      <label class="consent-item">
        <input type="checkbox" data-grant="${it.key}" ${it.key === 'learning' ? 'checked' : ''}>
        <div class="ci-body">
          <div class="ci-head"><strong>${it.title}</strong><span class="ci-switch"></span></div>
          <div class="ci-row"><span>Reads</span><p>${it.reads}</p></div>
          <div class="ci-row"><span>Why</span><p>${it.why}</p></div>
          <div class="ci-row"><span>Kept</span><p>${it.retained}</p></div>
        </div>
      </label>`).join('');

    $('#consent-rights').innerHTML = t.rights.map((r) => `<li>${r}</li>`).join('');

    const accept = $('#consent-accept');
    const grant = $('#btn-consent-grant');
    const sync = () => {
      const any = $$('#consent-items input[data-grant]').some((i) => i.checked);
      grant.disabled = !(accept.checked && any);
      grant.textContent = any ? 'Turn on protection' : 'Select at least one option';
    };
    accept.onchange = sync;
    $$('#consent-items input[data-grant]').forEach((i) => { i.onchange = sync; });
    sync();
  }

  async function grantConsent() {
    const grants = { monitoring: true };
    $$('#consent-items input[data-grant]').forEach((i) => {
      grants[i.dataset.grant] = i.checked;
    });
    // "monitoring" only means something if a watcher was actually chosen
    grants.monitoring = !!(grants.clipboard || grants.folders || grants.inbox);
    const btn = $('#btn-consent-grant');
    btn.disabled = true;
    btn.textContent = 'Applying…';
    try {
      const r = await API.grantConsent(grants);
      state.user = r.user;
      showScreen('app');
      onSignedIn(r.user);
      (r.notes || []).forEach((n) => App.toast('Protection', n));
      if (r.agent && r.agent.protected) {
        App.toast('Protection is on',
          `${r.agent.active_watchers} watcher(s) running`, 'ok');
      }
    } catch (e) {
      btn.disabled = false;
      btn.textContent = 'Turn on protection';
      App.toast('Could not save permission', e.message, 'err');
    }
  }

  async function skipConsent() {
    try {
      const r = await API.grantConsent({
        monitoring: false, clipboard: false, folders: false, inbox: false, learning: true,
      });
      state.user = r.user;
    } catch (_) {}
    showScreen('app');
    onSignedIn(state.user);
  }

  /* ------------------------------------------------------------------ */
  async function signOut() {
    try { await API.logout(); } catch (_) {}
    API.setToken(null);
    state.user = null;
    location.reload();
  }

  /* ------------------------------------------------------------------ */
  function wireOtpInputs() {
    const inputs = $$('#otp-row input');
    inputs.forEach((input, i) => {
      input.addEventListener('input', () => {
        input.value = input.value.replace(/\D/g, '').slice(0, 1);
        if (input.value && i < inputs.length - 1) inputs[i + 1].focus();
        if (otpValue().length === 6) verify();
      });
      input.addEventListener('keydown', (e) => {
        if (e.key === 'Backspace' && !input.value && i > 0) inputs[i - 1].focus();
        if (e.key === 'ArrowLeft' && i > 0) inputs[i - 1].focus();
        if (e.key === 'ArrowRight' && i < inputs.length - 1) inputs[i + 1].focus();
        if (e.key === 'Enter') verify();
      });
      input.addEventListener('paste', (e) => {
        e.preventDefault();
        const digits = (e.clipboardData.getData('text') || '').replace(/\D/g, '').slice(0, 6);
        digits.split('').forEach((d, k) => { if (inputs[k]) inputs[k].value = d; });
        inputs[Math.min(digits.length, 5)].focus();
        if (digits.length === 6) verify();
      });
    });
  }

  async function paintGateFacts() {
    try {
      const e = await API.publicEngines();
      const L = e.layers;
      $('#gl-text').textContent =
        `${L.text.rules} manipulation techniques${L.text.bert ? ' · BERT' : ''}` +
        (L.text.statistical ? ' · trained model' : '');
      $('#gl-voice').textContent =
        L.voice.neural ? 'wav2vec2 + acoustic forensics' : 'acoustic forensics';
      $('#gl-video').textContent =
        L.video.neural ? 'neural classifier + forensics' : 'frame forensics';

      const m = e.text_metrics;
      if (m) {
        $('#gate-metrics').innerHTML = `
          <div><strong>${(m.accuracy * 100).toFixed(1)}%</strong><span>text accuracy</span></div>
          <div><strong>${m.roc_auc.toFixed(3)}</strong><span>ROC-AUC</span></div>
          <div><strong>${(m.train_samples || 0).toLocaleString()}</strong><span>real scam samples</span></div>`;
      }
    } catch (_) {}
  }

  /* ------------------------------------------------------------------ */
  async function init(signedInCallback) {
    onSignedIn = signedInCallback || (() => {});
    wireOtpInputs();

    $('#btn-send-code').addEventListener('click', sendCode);
    $('#auth-email').addEventListener('keydown', (e) => { if (e.key === 'Enter') sendCode(); });
    $('#btn-verify').addEventListener('click', verify);
    $('#btn-resend').addEventListener('click', sendCode);
    $('#auth-back').addEventListener('click', () => { step('email'); });
    $('#btn-consent-grant').addEventListener('click', grantConsent);
    $('#btn-consent-skip').addEventListener('click', skipConsent);
    $('#btn-signout').addEventListener('click', signOut);
    API.onUnauthorized(() => { showScreen('gate'); step('email'); });

    try { state.config = await API.authConfig(); } catch (_) {}
    if (state.config) {
      $('#auth-mode-note').innerHTML = state.config.smtp_configured
        ? '✉️ Codes are sent to your inbox.'
        : '⚙️ SMTP is not configured yet — your code will be shown here and printed ' +
          'to the server console, so you can try it right away.';
    }

    if (API.token) {
      try {
        const r = await API.me();
        await afterSignIn(r.user);
        return;
      } catch (_) {
        API.setToken(null);
      }
    }
    showScreen('gate');
    step('email');
    paintGateFacts();
    Scenes.gate($('#gate-canvas'));
  }

  return { init, signOut, showScreen, renderConsent, get user() { return state.user; },
           set user(u) { state.user = u; } };
})();
