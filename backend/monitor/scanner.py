"""
PhantomGuard - unified scan entry point.

Everything (the dashboard, the API and every monitor watcher) goes through
these functions, so one incident is scored, stored, broadcast and alerted the
same way regardless of where it came from.
"""
from __future__ import annotations

import os
from typing import Any

from learning import store
from modules import fusion
from modules.text_module import get_detector as text_detector
from modules.video_module import get_detector as video_detector
from modules.voice_module import get_detector as voice_detector

from .bus import bus
from .notify import scam_alert

AUDIO_EXT = {".wav", ".mp3", ".m4a", ".aac", ".ogg", ".opus", ".flac", ".wma",
             ".amr", ".3gp", ".aiff", ".webm"}
VIDEO_EXT = {".mp4", ".mov", ".avi", ".mkv", ".webm", ".wmv", ".flv", ".m4v",
             ".mpeg", ".mpg", ".jpg", ".jpeg", ".png", ".bmp", ".webp"}
TEXT_EXT = {".txt", ".eml", ".msg", ".md", ".html", ".htm", ".json", ".csv"}


def modality_for(path: str) -> str | None:
    ext = os.path.splitext(path)[1].lower()
    if ext in AUDIO_EXT:
        return "voice"
    if ext in VIDEO_EXT:
        return "video"
    if ext in TEXT_EXT:
        return "text"
    return None


def _collect_indicator_keys(*results) -> list[str]:
    keys: list[str] = []
    for r in results:
        if not r:
            continue
        for ind in (r.get("indicators") or []):
            k = ind.get("key") or ind.get("name")
            if k and k not in keys:
                keys.append(str(k))
    return keys[:20]


def scan(
    *,
    text: str | None = None,
    audio_path: str | None = None,
    video_path: str | None = None,
    source: str = "manual",
    title: str | None = None,
    transcribe: bool = True,
    persist: bool = True,
    broadcast: bool = True,
    user_id: str | None = None,
) -> dict[str, Any]:
    """Run whichever modalities are supplied, fuse, store, alert."""
    payload: dict[str, Any] = {}
    t_score = v_score = vi_score = None
    indicators: list[dict] = []

    if text and text.strip():
        tr = text_detector().analyze(text)
        payload["text"] = tr.to_dict()
        payload["input_text"] = text[:8000]
        t_score = tr.risk_score
        indicators += [{**i, "modality": "text"} for i in tr.indicators]

    if audio_path and os.path.exists(audio_path):
        vr = voice_detector().analyze(audio_path, transcribe=transcribe)
        payload["voice"] = vr.to_dict()
        v_score = vr.risk_score
        indicators += [{**i, "modality": "voice", "key": i.get("name")}
                       for i in vr.indicators]
        # a transcript gives the text layer something to work with for free
        if t_score is None and vr.transcript_analysis:
            t_score = vr.transcript_analysis.get("risk_score")
            payload["text"] = vr.transcript_analysis
            payload["input_text"] = vr.transcript

    if video_path and os.path.exists(video_path):
        vir = video_detector().analyze(video_path)
        payload["video"] = vir.to_dict()
        vi_score = vir.risk_score
        indicators += [{**i, "modality": "video", "key": i.get("name")}
                       for i in vir.indicators]

    fused = fusion.get_engine().fuse(
        text=t_score, voice=v_score, video=vi_score, indicators=indicators
    )
    payload["fusion"] = fused.to_dict()
    payload["indicator_keys"] = _collect_indicator_keys(
        payload.get("text"), payload.get("voice"), payload.get("video")
    )

    modality = "multi" if sum(x is not None for x in (t_score, v_score, vi_score)) > 1 \
        else ("text" if t_score is not None else "voice" if v_score is not None
              else "video" if vi_score is not None else "none")

    # Uploads are staged at randomised temp paths, so a caller-supplied title is
    # always preferred over the on-disk name for anything the user will read.
    display = title or (os.path.basename(video_path or audio_path)
                        if (video_path or audio_path) else None)
    excerpt = (text or payload.get("input_text") or display or "")[:400]
    if not display:
        display = excerpt[:70] + ("…" if len(excerpt) > 70 else "")

    scan_id = None
    if persist:
        scan_id = store.record_scan(
            modality=modality, payload=payload, source=source,
            title=display, excerpt=excerpt,
            file_path=video_path or audio_path, user_id=user_id,
        )
    payload["scan_id"] = scan_id
    payload["modality"] = modality
    payload["source"] = source
    payload["title"] = display

    if broadcast:
        bus.publish("scan", {
            "scan_id": scan_id, "user_id": user_id,
            "source": source, "modality": modality,
            "title": display, "seps": fused.seps, "level": fused.level,
            "label": fused.label, "confidence": fused.confidence,
            "indicators": [i.get("name") for i in fused.top_indicators][:4],
        })

    # A manual scan needs no alert: the user is already looking at the verdict.
    if source != "manual":
        if fused.level in ("high", "medium"):
            severity = "critical" if fused.level == "high" else "warning"
            msg = (f"{fused.label} ({fused.seps:.0f}/100) detected in "
                   f"{source}: {display}")
            store.record_event("threat", msg, watcher=source, severity=severity,
                               data={"scan_id": scan_id, "seps": fused.seps})
            bus.publish("alert", {"scan_id": scan_id, "severity": severity,
                                  "message": msg, "seps": fused.seps,
                                  "level": fused.level, "title": display,
                                  "source": source})
        # Desktop toast plus email, so a detection still reaches the user when
        # they are away from the machine. Governed by PG_ALERT_LEVEL alone,
        # which defaults to high, so this stays quiet unless it matters.
        scam_alert(fused.level, fused.label, fused.seps, source, display,
                   [i.get("name") for i in fused.top_indicators][:4])

    return payload


def owner_user_id() -> str | None:
    """The account that granted permission for the 24/7 agent. Scans the
    watchers produce are attributed to it, so they appear in that user's own
    history rather than belonging to nobody."""
    try:
        from auth.service import consent_owner
        owner = consent_owner()
        return owner["id"] if owner else None
    except Exception:
        return None


def scan_file(path: str, *, source: str = "folder", title: str | None = None,
              **kw) -> dict[str, Any] | None:
    """Route a file to the right modality and scan it."""
    mod = modality_for(path)
    if mod is None:
        return None
    if mod == "voice":
        return scan(audio_path=path, source=source, title=title, **kw)
    if mod == "video":
        return scan(video_path=path, source=source, title=title, **kw)
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            content = fh.read(20000)
    except Exception:
        return None
    if len(content.strip()) < 20:
        return None
    return scan(text=content, source=source, title=title or os.path.basename(path), **kw)
