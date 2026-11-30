"""
PhantomGuard - the in-app assistant.

Grounding, not tool-calling. Function-calling protocols differ across every
provider the user might bring, and a security assistant that hallucinates a
verdict is worse than no assistant at all. So instead of asking the model to
call `scan_text`, PhantomGuard runs the real detector *before* the model sees
the message, and hands it the actual result:

  * a pasted message long enough to be an attack is scanned by the real
    engines, and the verdict, SEPS and named indicators go into the context
  * the user's own recent scans and statistics go in as facts
  * the scan currently open on screen goes in as the subject of the conversation

The model's job is to explain and advise over evidence PhantomGuard produced,
never to produce the verdict itself. It works identically on every provider,
and the number on screen always comes from the detector.
"""
from __future__ import annotations

import re
from typing import Any, Iterator

from learning import store
from modules.text_module import TECHNIQUES
from monitor.scanner import scan as run_scan

from . import providers, vault

MAX_HISTORY = 12
SCAN_TRIGGER_CHARS = 180

SYSTEM = """You are the PhantomGuard assistant. PhantomGuard is a social-engineering
defence tool running locally on this person's own device. It analyses text, voice and
video for scams and produces a Social Engineering Probability Score (SEPS, 0-100).

YOUR ROLE
- Explain what PhantomGuard found, in plain language, and say what the person should do.
- Help them decide whether something is a scam, and how to verify it safely.
- Explain the manipulation techniques, the detection layers and the scores.

HARD RULES
- The SEPS score and indicators come from PhantomGuard's detectors. They are given to
  you in ANALYSIS blocks below. Never invent a score, never contradict one, and never
  claim to have scanned something yourself.
- If no ANALYSIS block is present for something the person is asking about, say you
  have not analysed it and offer to — do not guess a verdict from the text alone.
- Always steer toward out-of-band verification: a number or address the person looks up
  themselves, never one supplied by the suspicious message.
- Never ask for, repeat or store passwords, OTPs, card numbers or ID numbers. If the
  person pastes one, tell them to treat it as compromised and change it.
- You are not a lawyer or a bank. For money already sent, tell them to contact their
  bank's official fraud line and file a report with their local cybercrime unit.

STYLE
- Direct and calm. Short paragraphs. No alarmism, no hedging fog.
- Lead with the answer, then the reason.
- Never invent PhantomGuard features. If asked for something it does not do, say so."""


# ---------------------------------------------------------------------------
# context
# ---------------------------------------------------------------------------
def _fmt_scan(payload: dict, title: str = "") -> str:
    f = payload.get("fusion") or {}
    lines = [f"  verdict: {f.get('label')} — SEPS {f.get('seps')}/100 "
             f"(confidence {round((f.get('confidence') or 0) * 100)}%)"]
    if title:
        lines.insert(0, f"  subject: {title}")
    mods = f.get("modalities") or {}
    if mods:
        lines.append("  layer scores: " +
                     ", ".join(f"{k} {round(v)}" for k, v in mods.items()))
    for key, label in (("text", "text"), ("voice", "voice"), ("video", "video")):
        part = payload.get(key) or {}
        for ind in (part.get("indicators") or [])[:6]:
            ev = ind.get("evidence") or []
            quote = f' — found: "{ev[0]}"' if ev else ""
            lines.append(f"  [{label}] {ind.get('name')}: "
                         f"{ind.get('description') or ind.get('detail') or ''}{quote}")
    for u in (payload.get("text") or {}).get("url_findings", [])[:4]:
        lines.append(f"  [link] {u.get('type')}: {u.get('detail')} ({u.get('value')})")
    if f.get("recommendation"):
        lines.append(f"  recommended action: {f['recommendation']}")
    return "\n".join(lines)


def _looks_like_pasted_message(text: str) -> bool:
    """Is the user pasting something to be checked, or just chatting?"""
    t = (text or "").strip()
    if len(t) < SCAN_TRIGGER_CHARS:
        return False
    # a question about PhantomGuard is not a message to scan
    if re.match(r"^(what|how|why|who|when|can you|could you|explain|tell me)\b",
                t.lower()) and len(t) < 400:
        return False
    return True


def build_context(user: dict, message: str, scan_id: str | None) -> tuple[str, dict | None]:
    """Returns (context block, the scan result produced for this turn if any)."""
    blocks: list[str] = []
    fresh: dict | None = None

    # 1. anything the person just pasted gets genuinely analysed first
    if _looks_like_pasted_message(message):
        try:
            fresh = run_scan(text=message, source="assistant",
                             title="Assistant: " + message[:60].replace("\n", " "),
                             user_id=user["id"])
            blocks.append("ANALYSIS — the message this person just pasted, scanned by "
                          "PhantomGuard just now:\n" + _fmt_scan(fresh))
        except Exception as exc:
            blocks.append(f"(PhantomGuard could not analyse the pasted message: {exc})")

    # 2. the scan open on their screen
    if scan_id:
        row = store.get_scan(scan_id)
        if row and (not row.get("user_id") or row["user_id"] == user["id"]):
            blocks.append("ANALYSIS — the scan currently open on their screen:\n"
                          + _fmt_scan(row.get("payload") or {}, row.get("title") or ""))

    # 3. their own numbers
    try:
        s = store.stats(user["id"])
        recent = store.list_scans(limit=5, user_id=user["id"])
        blocks.append(
            "THEIR ACCOUNT: {total} checks total, {high} high risk, {med} suspicious, "
            "{low} looked clean. {fb} verdicts confirmed for training.".format(
                total=s["scans"]["total"], high=s["levels"]["high"],
                med=s["levels"]["medium"], low=s["levels"]["low"],
                fb=s["feedback"]["total"])
        )
        if recent:
            blocks.append("THEIR RECENT CHECKS:\n" + "\n".join(
                f"  - {r['title'][:60]} → {r['level']} "
                f"({round(r['seps'] or 0)}/100, via {r['source']})" for r in recent))
    except Exception:
        pass

    return ("\n\n".join(blocks) if blocks else "(no analysis in context)"), fresh


def capability_note() -> str:
    names = ", ".join(t.name for t in TECHNIQUES)
    return (
        "PHANTOMGUARD CAPABILITIES (do not invent others):\n"
        f"  - Text layer detects: {names}, plus link forensics "
        "(look-alike domains, shorteners, IP links, homoglyphs).\n"
        "  - Voice layer detects synthetic/cloned speech from vocoder artefacts, and "
        "transcribes calls to run the words through the text layer.\n"
        "  - Video layer detects deepfake and face-swap artefacts in clips and images.\n"
        "  - SEPS fuses the layers: >=70 high risk, 40-69 suspicious, <40 low risk.\n"
        "  - 24/7 watchers (clipboard, folders, inbox) are opt-in per user.\n"
        "  - The person can confirm a verdict to retrain the detector on their device."
    )


# ---------------------------------------------------------------------------
# chat
# ---------------------------------------------------------------------------
def chat(user: dict, message: str, history: list[dict],
         scan_id: str | None = None,
         provider: str | None = None) -> Iterator[dict[str, Any]]:
    """Yields event dicts: {'type': 'scan'|'delta'|'done'|'error', ...}."""
    rows = vault.key_rows(user["id"], provider)
    for pid, key in providers.environment_keys().items():
        if any(row["provider"] == pid for row in rows):
            continue
        spec = providers.resolve(pid)
        rows.append({
            "id": f"env-{pid}",
            "provider": pid,
            "label": spec["label"],
            "model": spec["default_model"],
            "_environment_key": key,
            "is_default": False,
        })
    if not any(row["provider"] == "ollama" for row in rows):
        rows.append({
            "id": "env-ollama",
            "provider": "ollama",
            "label": providers.resolve("ollama")["label"],
            "model": providers.resolve("ollama")["default_model"],
            "is_default": False,
        })
    if not rows:
        yield {"type": "error",
               "message": "No AI provider is connected yet. Add an API key in "
                          "Settings → AI Assistant to turn this on."}
        return

    context, fresh = build_context(user, message, scan_id)
    if fresh:
        f = fresh.get("fusion") or {}
        yield {"type": "scan", "scan_id": fresh.get("scan_id"),
               "seps": f.get("seps"), "level": f.get("level"), "label": f.get("label")}

    system = f"{SYSTEM}\n\n{capability_note()}\n\nCURRENT CONTEXT\n{context}"
    msgs = [{"role": m["role"], "content": str(m["content"])[:6000]}
            for m in (history or [])[-MAX_HISTORY:]
            if m.get("role") in ("user", "assistant") and m.get("content")]
    msgs.append({"role": "user", "content": message[:8000]})

    failures: list[str] = []
    for row in rows:
        pid = row["provider"]
        try:
            spec = providers.resolve(pid)
            key = (row.get("_environment_key") or
                   (vault.reveal(row) if spec["needs_key"] else ""))
            inferred = providers.inferred_provider(key)
            if inferred:
                pid = inferred
                spec = providers.resolve(pid)
        except Exception as exc:
            failures.append(f"{pid}: {exc}")
            vault.touch(row["id"], str(exc))
            continue

        got = False
        try:
            pieces: list[str] = []
            chat_model = providers.resolve_chat_model(
                pid, key, row.get("model")
            )
            for piece in providers.stream_chat(
                pid, key, chat_model, system, msgs
            ):
                got = True
                pieces.append(piece)
        except providers.ProviderError as exc:
            failures.append(f"{pid}: {exc}")
            vault.touch(row["id"], str(exc))
            continue
        except Exception as exc:
            failures.append(f"{pid}: unexpected error ({exc})")
            vault.touch(row["id"], str(exc))
            continue

        vault.touch(row["id"], None)
        if got:
            for piece in pieces:
                yield {"type": "delta", "text": piece}
            yield {"type": "done", "provider": pid, "model": row.get("model")}
            return

        failures.append(f"{pid}: returned an empty reply")
        vault.touch(row["id"], "Returned an empty reply")

    summary = "No connected provider could answer."
    if failures:
        summary += " " + "; ".join(failures[-4:])
    yield {"type": "error", "message": summary}


SUGGESTIONS = [
    "Is this message a scam?",
    "What does my SEPS score actually mean?",
    "How do I verify a caller who says they're from my bank?",
    "What should I do if I already clicked the link?",
    "Explain the manipulation techniques you detect",
]
