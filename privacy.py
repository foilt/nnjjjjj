"""Masks credentials and financial identifiers in text before it leaves the server.

The client already lets the user redact the screenshot; this is a second layer for the OCR text
and anything the user typed or pasted. Images cannot be masked here (that is done on-device).
"""
from __future__ import annotations

import re

_CARD = re.compile(r"\b(?:\d[ -]?){13,19}\b")
_IBAN = re.compile(r"\b[A-Z]{2}\d{2}(?:[ ]?[A-Z0-9]{4}){2,7}(?:[ ]?[A-Z0-9]{1,4})?\b")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_SECRET = re.compile(
    r"(?i)\b(password|passcode|passwd|pin|cvv|cvc|security code|one[- ]time (?:code|password)|otp|"
    r"verification code)\b(\s*(?:is|:|=)\s*)(\S{3,})"
)
_OTP_SENTENCE = re.compile(r"(?i)\b(code|otp)\b([^\d\n]{0,20})(\d{4,8})\b")


def _luhn(digits: str) -> bool:
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d *= 2
            if d > 9:
                d -= 9
        total += d
        alt = not alt
    return total % 10 == 0


def _mask_card(m: re.Match) -> str:
    digits = re.sub(r"\D", "", m.group(0))
    if 13 <= len(digits) <= 19 and _luhn(digits):
        return f"[card number ending {digits[-4:]}]"
    return m.group(0)


def mask_sensitive(text: str | None) -> tuple[str | None, int]:
    """Returns (masked_text, number_of_items_masked)."""
    if not text:
        return text, 0
    count = 0

    def sub(pattern, repl, s):
        nonlocal count
        new, n = pattern.subn(repl, s)
        if pattern is _CARD:
            n = sum(1 for m in pattern.finditer(s) if _mask_card(m) != m.group(0))
        count += n
        return new

    text = sub(_CARD, _mask_card, text)
    text = sub(_IBAN, "[bank account number]", text)
    text = sub(_SSN, "[ID number]", text)
    text = sub(_SECRET, lambda m: f"{m.group(1)}{m.group(2)}[hidden]", text)
    text = sub(_OTP_SENTENCE, lambda m: f"{m.group(1)}{m.group(2)}[hidden code]", text)
    return text, count
