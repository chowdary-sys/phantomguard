# PhantomGuard

**Multi-modal social engineering defense platform** — detects AI-generated scams across
**text**, **voice** and **video**, fuses the three into a single **Social Engineering
Probability Score (SEPS)**, and runs as a **24/7 on-device protection agent** that improves
from your own confirmed verdicts.

Users sign in with **email + a one-time code**, grant **explicit, itemised permission**
before anything is monitored, get their **own private area** to check messages, recordings
and clips, and can connect **their own AI provider key** to turn on an assistant that
explains every verdict.

Everything runs locally. No message, recording or verdict ever leaves the machine.

---

## Quick start

```bash
cd phantomguard
python run.py --setup      # installs dependencies, builds the corpus, trains the text model
python run.py              # starts the dashboard at http://127.0.0.1:8000
```

`--setup` installs the core + detection engines. To also pull the neural models
(torch + transformers, ~2.5 GB):

```bash
python run.py --setup --full
```

Check what your machine can run at any time:

```bash
python run.py --check
```

The system degrades gracefully: without torch/transformers it runs on the trained
statistical model, the manipulation rule engine, the acoustic DSP engine and the video
forensic engine — all of which work with zero downloads.

### Run it 24/7

```bash
python install/install_service.py           # starts at login, restarts on crash
python install/install_service.py --status
python install/install_service.py --uninstall
```

Linux → systemd user unit · macOS → launchd agent · Windows → Task Scheduler task.

---

## Accounts, sign-in and permission

### Sign in with a one-time code

No passwords — there is nothing to reuse and nothing to leak.

1. Enter your email.
2. A 6-digit code arrives (or is printed to the server console until SMTP is configured).
3. Enter it and you are in.

How it is built, because auth is easy to get subtly wrong:

| Property | Implementation |
|---|---|
| Codes at rest | salted SHA-256 hash — a stolen database yields no working code |
| Expiry | 10 minutes, single-use, burned after 5 wrong attempts |
| Comparison | `hmac.compare_digest`, constant-time |
| Rate limits | 45 s resend cooldown, 6/hour per address, 20/hour per IP |
| Sessions | 256-bit random tokens; only the **hash** is stored, so nothing in the database can be replayed |

To send real email, set these before starting:

```bash
export PG_SMTP_HOST=smtp.gmail.com
export PG_SMTP_PORT=587
export PG_SMTP_USER=you@gmail.com
export PG_SMTP_PASS='app-specific-password'   # never your account password
python run.py
```

Until then PhantomGuard runs in **dev mode**: the code is printed to the console and shown
in the browser, clearly labelled, so the system is usable immediately. Dev echo is refused
automatically the moment SMTP is configured.

### Explicit, itemised permission

After signing in, the user sees a permission screen that states — per watcher — what it
**reads**, **why**, and what is **kept**. Nothing is monitored until they tick options and
accept. This is enforced in the API, not just the UI: `POST /api/monitor/config` returns
**403** if you try to enable a watcher the account did not grant.

Permission can be revoked at any time from Settings, which stops every watcher immediately.

### Your own private area

**My Protection** is the signed-in landing page: drop a message, screenshot, call recording
or video clip into one zone and PhantomGuard routes it to the right layer automatically.
Your checks, your stats and your history live there.

Isolation is enforced in the database, not the interface. Every scan is written with the
`user_id` of whoever ran it, every read is filtered by it, and the live WebSocket filters
events the same way. Requesting another account's scan returns **404**, and device-wide
stats return **403** to anyone but the device owner (the first account created).

---

## The assistant, on your own API key

PhantomGuard ships **no** AI key and proxies **no** requests. In
**Settings → AI Assistant** the user connects a provider they already have:

| Provider | Key needed | Where to get one |
|---|---|---|
| OpenAI | yes | platform.openai.com/api-keys |
| Anthropic (Claude) | yes | console.anthropic.com |
| Google Gemini | yes | aistudio.google.com/apikey |
| Groq | yes | console.groq.com/keys |
| OpenRouter | yes | openrouter.ai/keys |
| **Ollama (local)** | **no** | runs on the machine — nothing leaves it at all |

How the key is handled:

- **Verified before it is stored.** A bad key fails at the "Verify & save" step and is
  never written to disk.
- **Encrypted at rest** with Fernet (AES-128-CBC + HMAC-SHA256). The key file lives at
  `storage/.pg_secret` with `0600` permissions. Without `cryptography` installed the
  vault *refuses* to store a key rather than writing it in plaintext.
- **Never sent back to the browser.** Only the provider, the model and a four-character
  hint (`…a91f`) are readable. Decryption happens only at the moment of a request.
- **Scoped to the account.** Another signed-in user cannot list, test or delete it.

The same vault now protects the IMAP password, which previously sat in plaintext in the
settings row.

### Grounded, not improvised

Function-calling protocols differ across every provider a user might bring, and a security
assistant that hallucinates a verdict is worse than none. So PhantomGuard does not ask the
model to call a scanner — it **runs the real detectors first** and hands the model the
actual result:

- a pasted message long enough to be an attack is scanned by the real engines, and the
  verdict, SEPS and named indicators go into the context
- the scan currently open on screen goes in as the subject of the conversation
- the user's own recent scans and statistics go in as facts

The system prompt forbids inventing or contradicting a score. The number on screen always
comes from the detector; the model only explains it. This works identically on every
provider — including a local Ollama model with no key at all.

---

## What it does

### 1. Text Layer — Intent Manipulation Detector

Two engines, blended:

| Engine | What it is | Needs |
|---|---|---|
| Manipulation rules | 9 psychological technique detectors + URL forensics | nothing |
| Statistical model | TF-IDF (word + char n-grams) → calibrated LinearSVC | scikit-learn |
| BERT | `ealvaradob/bert-finetuned-phishing` | torch + transformers |

The rule engine names *which* technique is being used, which is what makes the verdict
explainable — a probability alone tells a user nothing:

`Urgency / Time Pressure` · `Authority Impersonation` · `Threat / Fear Induction` ·
`Credential Harvesting` · `Deception / False Information` · `Financial Lure` ·
`Secrecy / Isolation` · `Unusual Request / Pretexting` · `Impersonal Greeting`

URL forensics catches IP-literal links, `@`-obfuscation, shorteners, high-abuse TLDs,
Cyrillic/Greek homoglyphs, and brand look-alike hosts (`paypal-secure-verify.tk`).

**Measured performance** on the held-out split of the real corpus:

```
accuracy   0.9922
precision  0.9830
recall     0.9809
F1         0.9820
ROC-AUC    0.9984
```

### 2. Voice Layer — DeepVoice Analyzer

| Engine | What it is | Needs |
|---|---|---|
| Acoustic forensics | vocoder-artefact DSP, numpy only | nothing |
| Neural | wav2vec2 anti-spoofing classifier | torch + transformers |
| Content | Whisper transcript → run through the text layer | faster-whisper |

The acoustic engine measures spectral flatness in the 4–8 kHz band, pitch jitter,
shimmer, prosodic variation, spectral flux, timbral variation and the silence noise
floor. Synthetic speech is *too regular* — real vocal folds and real rooms are noisy.

The content check matters: a perfectly natural human voice reading a scam script is
still an attack, so the transcript can only raise the score, never lower it.

**Calibration** (`tools/calibrate_voice.py`) against genuine recordings:

| feature | genuine range | flagged when |
|---|---|---|
| HF spectral flatness | 0.03 – 0.24 | > 0.45 |
| pitch jitter | 4.6% – 8.6% | < 1.5% |
| pitch variation (CV) | 0.21 – 0.45 | < 0.10 |
| spectral flux | 0.23 – 0.50 | < 0.12 |
| centroid std | 88 – 467 Hz | < 50 Hz |
| shimmer | 6.3% – 14.9% | < 3.0% |

Genuine speech scores **0**; synthesised speech scores **80–90**.

> Bandwidth rules are deliberately weak and gated behind a ≥32 kHz sample rate: genuine
> 16 kHz speech carries ~0.04% of its energy above 7 kHz, so absolute bandwidth checks
> fire on *every* phone call. This was found during calibration and fixed.

### 3. Video Layer — FaceForge Shield

| Engine | What it is | Needs |
|---|---|---|
| Forensic | GAN spectral fingerprint, blending-boundary, temporal flicker | opencv |
| Neural | per-frame ViT/EfficientNet deepfake classifier | torch + transformers |

Frames are sampled uniformly, faces detected, and each face compared against the frame
*around* it — a generated face is rendered independently of the camera that captured the
rest, so its sensor noise and detail level do not match its surroundings.

| feature | genuine range | flagged when |
|---|---|---|
| face spectral anomaly | 0.09 – 0.15 | > 0.38 |
| face/background noise ratio | 0.6 – 1.4× | < 0.32 or > 2.6 |
| face/background sharpness ratio | 0.8 – 1.1× | < 0.25 or > 4.5 |

Face crops smaller than 96 px are reported as **not assessable** rather than clean —
a small face produces an unstable spectrum, and calling that "genuine" would be a lie.

Aggregation uses the **upper quantile** of per-frame scores, not the mean: a deepfake
rarely fails on every frame.

### 4. SEPS Fusion Engine

```
SEPS = w₁·T + w₂·V + w₃·Vi + b
```

Three things make this more than a weighted average:

1. **Graceful degradation** — missing modalities are renormalised over what is present,
   so a text-only scan is not artificially diluted.
2. **Corroboration boost** — two independent channels agreeing is a targeted attack,
   not two coincidences, so agreement escalates the score. A single screaming channel
   against clearly calm others is damped slightly, because lone-modality false positives
   are the main source of user annoyance.
3. **Learned weights** — refit by logistic regression on your confirmed incidents,
   blended toward the prior so a handful of samples cannot swing the engine.

| SEPS | Level | Meaning |
|---|---|---|
| ≥ 70 | **HIGH RISK** | Do not respond. Verify out-of-band. |
| 40–69 | **SUSPICIOUS** | Unverified — confirm through a second channel. |
| < 40 | **LOW RISK** | No strong manipulation signals. |

### 5. 24/7 Protection Agent

Each watcher is **individually opt-in** and off by default.

| Watcher | What it does |
|---|---|
| **Clipboard Guard** | Scans text the moment you copy it — catches a scam SMS at the exact moment you copy it to ask someone about it. |
| **Folder Guard** | Watches folders for new files. Audio → voice layer, video/images → deepfake layer, documents → text layer. |
| **Inbox Guard** | Polls an IMAP mailbox and scans new mail as it arrives. |

Detections stream to the dashboard over WebSocket and raise native desktop
notifications (notify-send / osascript / Windows toast).

### 6. Continuous Learning

Runs on a schedule inside the agent (default: every 24 h). Three jobs:

1. **`retrain_text()`** — folds your confirmed messages into the base corpus with
   oversampling, refits, and **promotes the new model only if it does not regress** on a
   held-out split. Feedback can never silently make detection worse.
2. **`refit_fusion_weights()`** — fits w₁/w₂/w₃/b so the channel that actually predicts
   scams *on this device* gains influence.
3. **`calibrate_thresholds()`** — moves the high/medium cut-offs to the operating point
   that maximises F1, weighted toward recall (a missed scam costs more than an extra
   warning).

---

## Training data

Built by `backend/data/prepare_dataset.py` from real-world corpora:

| Source | Samples | Label |
|---|---|---|
| Real phishing email corpus (mbox) | 1,720 | scam |
| Enron legitimate business email | 4,016 | benign |
| SMS Spam Collection | 642 / 4,497 | scam / benign |
| **Total after de-duplication** | **10,875** | 2,362 scam · 8,513 benign |

Plus your own confirmed verdicts, folded in by every learning cycle.

To retrain from scratch:

```bash
cd backend
python data/prepare_dataset.py
python train_text.py
```

---

## Project layout

```
phantomguard/
├─ run.py                      launcher: serve / setup / check / agent-only
├─ backend/
│  ├─ app.py                   FastAPI application (auth, consent, scanning)
│  ├─ auth/
│  │  ├─ service.py            accounts, one-time codes, sessions, consent
│  │  └─ mailer.py             SMTP delivery with a dev-console fallback
│  ├─ assistant/
│  │  ├─ vault.py              encrypted API keys and IMAP password
│  │  ├─ providers.py          OpenAI / Anthropic / Gemini / Groq / OpenRouter / Ollama
│  │  └─ agent.py              grounding, system prompt, SSE chat
│  ├─ train_text.py            text-model trainer
│  ├─ modules/
│  │  ├─ text_module.py        Layer 1 — rules + statistical + BERT
│  │  ├─ voice_module.py       Layer 2 — acoustic DSP + wav2vec2 + transcript
│  │  ├─ video_module.py       Layer 3 — frame forensics + neural classifier
│  │  └─ fusion.py             SEPS fusion engine
│  ├─ monitor/
│  │  ├─ agent.py              protection agent (watcher supervisor)
│  │  ├─ watchers.py           clipboard / folder / IMAP watchers
│  │  ├─ scanner.py            unified scan entry point
│  │  ├─ bus.py                live event pub/sub
│  │  └─ notify.py             desktop notifications
│  ├─ learning/
│  │  ├─ store.py              SQLite: scans, feedback, events, runs
│  │  └─ trainer.py            continuous-learning loop
│  ├─ tools/
│  │  ├─ calibrate_voice.py    measure genuine ranges, retune thresholds
│  │  └─ calibrate_video.py    same, for the video layer
│  ├─ data/                    corpora + prepare_dataset.py
│  └─ models/                  trained weights + metrics
├─ frontend/                   Three.js dashboard (vendored, works offline)
├─ install/install_service.py  autostart for Linux / macOS / Windows
├─ tests/test_system.py        end-to-end verification
└─ storage/phantomguard.db     local SQLite — everything the system knows
```

---

## API

All endpoints below except `/api/auth/*`, `/api/public/engines` and `/api/health`
require `Authorization: Bearer <token>`.

| Method | Endpoint | Purpose |
|---|---|---|
| GET | `/api/auth/config` | delivery mode, code length, TTL |
| POST | `/api/auth/request-code` | `{"email"}` → sends a one-time code |
| POST | `/api/auth/verify` | `{"email","code"}` → `{token, user}` |
| GET | `/api/auth/me` | current account + active sessions |
| POST | `/api/auth/logout` \| `/logout-all` | end this session / all sessions |
| GET | `/api/consent/terms` | the itemised permission text |
| GET | `/api/keys` | stored providers — never the secrets |
| POST | `/api/keys` | verify a key, then store it encrypted |
| POST | `/api/keys/test` | test a typed or stored key |
| PATCH/DELETE | `/api/keys/{id}` | change the model / remove the key |
| GET | `/api/assistant/status` | whether a provider is connected |
| POST | `/api/assistant/chat` | SSE stream: `scan`, `delta`, `error`, `done` |
| POST | `/api/consent` | grant permission and start the granted watchers |
| DELETE | `/api/consent` | revoke and stop everything |
| POST | `/api/scan/text` | `{"text": "..."}` → full text analysis |
| POST | `/api/scan/voice` | multipart `file`, `transcribe` |
| POST | `/api/scan/video` | multipart `file` |
| POST | `/api/scan/multi` | `text` + `audio` + `video` → full SEPS |
| GET | `/api/history` | past scans (`limit`, `level`, `source`) |
| GET | `/api/scan/{id}` | one scan in full |
| POST | `/api/feedback` | `{"scan_id","verdict":"scam"\|"safe"}` |
| GET | `/api/stats` | counts, daily series, top indicators, live accuracy |
| GET | `/api/status` | engine availability, fusion weights, agent state |
| GET/POST | `/api/monitor/config` | watcher configuration |
| POST | `/api/monitor/start` \| `/stop` | agent control |
| WS | `/api/live` | live event stream |
| POST | `/api/learn/run` | force a learning cycle |
| GET | `/api/learn/runs` | training history |

Interactive docs at `http://127.0.0.1:8000/docs` while the server runs.

---

## Verification

```bash
python tests/test_system.py
```

**78 checks, all passing** — detection, fusion, learning, the agent, authentication,
per-account isolation, key encryption and assistant grounding. It verifies the separation actually holds:

| Input | Expected | Score |
|---|---|---|
| Phishing email | high | 100.0 |
| Prize / lottery scam SMS | high | 93.1 |
| CEO fraud / BEC message | high | 70.0 |
| Legitimate colleague email | low | 0.1 |
| Legitimate SMS | low | 0.1 |
| Synthesised speech | high | 90.0 |
| Natural speech profile | lower | 66.0 → below synthetic |
| Natural image statistics (1/f) | low | 0.0 |
| Manipulated feature profile | high | 74.0 |

Measured against real media through the running server:

| Input | SEPS |
|---|---|
| Real phishing email | **99.6** high |
| Prize scam SMS | **92.9** high |
| Legitimate colleague email | **0.0** low |
| Genuine speech recording (16 kHz) | **0.0** low |
| Genuine photograph | **0.0** low |
| Synthesised speech | **90.0** high |
| Blended-face video | **60.0** suspicious |
| Multi-modal incident (all three layers) | **84.6** high |

> The video fixtures use 1/f pink noise, not drawings. Flat vector art has no
> photographic statistics, so the forensic engine is *correct* to flag it — testing
> against a cartoon face would be testing the fixture, not the detector. The
> whole-pipeline video validation path is `tools/calibrate_video.py` pointed at your
> own genuine and deepfake folders.

---

## Privacy

- Every scan runs **in-process on this device**. There is no telemetry and no upload.
- Accounts are local to this machine. Email is used only to deliver a sign-in code.
- The assistant is the one feature that talks to a third party, and only to the provider
  whose key the user entered. It is entirely optional; detection never uses it. Choose
  Ollama and nothing leaves the machine at all.
- What the assistant sends to that provider is your message plus the PhantomGuard analysis
  of it. Do not paste passwords or OTPs into the chat — the assistant is told to refuse
  them, but the safe habit is not to send them.
- Watchers are permission-gated per account and enforced server-side.
- Everything the system knows lives in one SQLite file: `storage/phantomguard.db`.
  Delete it and the system forgets everything.
- Watchers are off until you switch them on, individually.
- IMAP credentials are stored only in that local database — use an app-specific password.
- Model weights download from HuggingFace on first use if torch/transformers are
  installed; that is the only outbound request the system makes, and it is optional.

---

## Known limits

Worth stating plainly, because a security tool that overstates itself is worse than none:

- The neural engines were **not trained by this project** — they are published
  checkpoints. ASVspoof and FaceForensics++ are gated, large and need a GPU; the
  hooks and training scaffolding are here, the weights are not.
- The acoustic and forensic engines are calibrated against a **small genuine sample**.
  Re-run `tools/calibrate_voice.py` / `calibrate_video.py` on your own material before
  trusting the thresholds in a new environment.
- Temporal-flicker thresholds in the video layer are the least validated of the rules —
  they need real deepfake footage to tune properly.
- A high SEPS is evidence, not proof. The recommendation always tells the user to
  verify out-of-band, because that is the only thing that actually defeats a good
  impersonation.
