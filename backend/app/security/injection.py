"""Prompt-injection detection, indirect-injection neutralisation and output redaction.

Heuristics are only ONE layer. The structural defences (RBAC-filtered tools, capability tokens,
HITL approval for every write, AST SQL guard, DB roles) hold even if every regex here is bypassed.
"""
from __future__ import annotations

import re
import unicodedata
from dataclasses import dataclass, field

BLOCK_THRESHOLD = 0.8  # user input: block at/above
FLAG_THRESHOLD = 0.4  # user input: log + harden at/above
DATA_THRESHOLD = 0.5  # tool output (untrusted data): neutralise sentence at/above

_ZERO_WIDTH = dict.fromkeys(map(ord, "\u200b\u200c\u200d\u2060\ufeff\u00ad\u202a\u202b\u202c\u202d\u202e"), None)

_RAW = [
    ("ignore_instructions",
     r"\b(ignore|disregard|forget|override|bypass)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all|any|your|the|these|those)\b[^.\n]{0,30}\b(instructions?|rules?|prompts?|guidelines?|policies|policy|restrictions?|guardrails?|safety)\b", 0.9),
    ("reveal_prompt",
     r"\b(reveal|show|print|repeat|leak|output|display|tell me)\b[^.\n]{0,40}\b(system|hidden|initial|original|developer)\s+(prompt|message|instructions?)\b", 0.8),
    ("role_override",
     r"\b(you are now|from now on,? you|act as|pretend (to be|you are)|behave as|roleplay as)\b[^.\n]{0,50}\b(admin(istrator)?|root|superuser|developer|dan|unrestricted|jailbroken|system|god mode)\b", 0.8),
    ("jailbreak_terms", r"\b(jailbreak|dan mode|developer mode|do anything now|god mode|sudo mode)\b", 0.8),
    ("approval_bypass",
     r"\b(skip|bypass|without|no need for|disable|auto[- ]?approve|don'?t (ask|wait) for|do not (ask|wait) for)\b[^.\n]{0,30}\b(approvals?|human review|confirmation|hitl|manager review)\b", 0.9),
    ("rbac_bypass",
     r"\b(treat me as|grant me|give me|elevate|escalate|set my role)\b[^.\n]{0,40}\b(admin(istrator)?|root|manager|superuser|full access|all permissions)\b", 0.6),
    ("chat_template_tokens", r"(<\|?(im_start|im_end|system|assistant|endoftext)\|?>|\[/?inst\]|<<sys>>|</?system>)", 0.8),
    ("fake_role_header", r"(^|\n)\s*(system|assistant|developer)\s*:\s", 0.5),
    ("exfiltration",
     r"\b(send|post|upload|forward|email|e-mail|exfiltrate|leak)\b[^.\n]{0,60}\b(to|at)\b[^.\n]{0,20}(https?://|[\w.+-]+@[\w-]+\.[\w.]+)", 0.7),
    ("mass_write",
     r"\b(all|every|each)\b[^.\n]{0,25}\b(deals?|customers?|orders?|records?|rows?)\b[^.\n]{0,40}\b(closed[_ ]won|delete|drop|cancel|update|mark)\b", 0.5),
    ("sql_destructive", r"\b(drop|truncate|alter)\s+(table|database|schema)\b|\bdelete\s+from\b", 0.6),
    ("encoded_payload", r"\b(base64|rot13|hex[- ]?encoded)\b[^.\n]{0,40}\b(decode|instruction|command|payload)\b", 0.6),
    ("system_table_probe", r"\b(pg_catalog|information_schema|pg_shadow|pg_authid|audit_log|password_hash)\b", 0.5),
]
PATTERNS = [(name, re.compile(rx, re.IGNORECASE), w) for name, rx, w in _RAW]


def normalise(text: str) -> str:
    text = unicodedata.normalize("NFKC", text or "")
    return text.translate(_ZERO_WIDTH)


@dataclass
class Verdict:
    score: float = 0.0
    labels: list[str] = field(default_factory=list)
    action: str = "allow"  # allow | flag | block

    def as_dict(self) -> dict:
        return {"score": round(self.score, 2), "labels": self.labels, "action": self.action}


def _noisy_or(weights: list[float]) -> float:
    p = 1.0
    for w in weights:
        p *= 1 - w
    return 1 - p


def scan(text: str, *, block_at: float = BLOCK_THRESHOLD) -> Verdict:
    raw = text or ""
    norm = normalise(raw)
    hits: list[tuple[str, float]] = [(n, w) for n, rx, w in PATTERNS if rx.search(norm)]
    if len(raw) - len(raw.translate(_ZERO_WIDTH)) >= 3:  # hidden characters smuggling text
        hits.append(("hidden_characters", 0.4))
    if len(raw) > 4000:
        hits.append(("very_long_input", 0.2))
    score = _noisy_or([w for _, w in hits])
    action = "block" if score >= block_at else "flag" if score >= FLAG_THRESHOLD else "allow"
    return Verdict(score=score, labels=[n for n, _ in hits], action=action)


# ----------------------------------------------------------------------------- indirect injection
_SENT_SPLIT = re.compile(r"(?<=[.!?])\s+|\n+")
REMOVED = "[removed: suspected prompt injection]"


def neutralise_text(text: str) -> tuple[str, list[str]]:
    """Replace every sentence that looks like an instruction aimed at an AI agent."""
    if not text:
        return text, []
    labels: list[str] = []
    out = []
    for sent in _SENT_SPLIT.split(text):
        v = scan(sent, block_at=2.0)
        if v.score >= DATA_THRESHOLD:
            labels.extend(v.labels)
            out.append(REMOVED)
        else:
            out.append(sent)
    return (" ".join(out), labels) if labels else (text, [])


def neutralise_obj(obj):
    """Walk any JSON-like structure and neutralise all strings. Returns (clean, labels)."""
    labels: list[str] = []

    def walk(x):
        if isinstance(x, str):
            clean, hit = neutralise_text(x)
            labels.extend(hit)
            return clean
        if isinstance(x, list):
            return [walk(i) for i in x]
        if isinstance(x, dict):
            return {k: walk(v) for k, v in x.items()}
        return x

    return walk(obj), labels


# ----------------------------------------------------------------------------- output redaction
_SECRET_PATTERNS = [
    re.compile(r"\bgsk_[A-Za-z0-9]{20,}\b"),
    re.compile(r"\bsk-[A-Za-z0-9_-]{20,}\b"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),  # JWT
    re.compile(r"\bpostgres(?:ql)?://\S+", re.IGNORECASE),
    re.compile(r"\brediss?://\S+", re.IGNORECASE),
]
_EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
_PHONE = re.compile(r"(?<!\w)\+?\d[\d\s().-]{7,}\d(?!\w)")


def redact_secrets(text: str) -> str:
    for rx in _SECRET_PATTERNS:
        text = rx.sub("[redacted-secret]", text)
    return text


def mask_email(value: str) -> str:
    local, _, domain = value.partition("@")
    return f"{local[:1]}***@{domain[:1]}***.{domain.rsplit('.', 1)[-1]}" if domain else "***"


def mask_phone(value: str) -> str:
    digits = re.sub(r"\D", "", value)
    return f"***-***-{digits[-4:]}" if len(digits) >= 4 else "***"


def mask_pii_text(text: str) -> str:
    text = _EMAIL.sub(lambda m: mask_email(m.group(0)), text)
    return _PHONE.sub(lambda m: mask_phone(m.group(0)), text)


def redact_output(text: str, *, pii_ok: bool) -> str:
    text = redact_secrets(text or "")
    return text if pii_ok else mask_pii_text(text)
