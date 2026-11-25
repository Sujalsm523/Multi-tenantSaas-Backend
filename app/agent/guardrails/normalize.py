"""Canonicalise text before pattern matching, so trivial obfuscation doesn't defeat the rules.

Handles: invisible characters, Unicode 'tag' smuggling, fullwidth / math-alphabet letters (NFKC),
Cyrillic/Greek look-alikes, leetspeak, letter-spacing, and base64 / hex / percent-encoded payloads.
The result is only used for DETECTION; the original text is never altered by this module.
"""

import base64
import binascii
import html
import re
import unicodedata
from dataclasses import dataclass, field
from urllib.parse import unquote

MAX_CHARS = 100_000

_INVISIBLE = {c: None for c in (*range(0x200B, 0x2010), *range(0x202A, 0x202F), *range(0x2060, 0x2065), 0xFEFF, 0x00AD)}

_HOMOGLYPHS = str.maketrans(
    {
        # Cyrillic lowercase / uppercase
        "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c", "\u0445": "x",
        "\u0443": "y", "\u0456": "i", "\u0458": "j", "\u0455": "s", "\u0501": "d", "\u04bb": "h",
        "\u04cf": "l", "\u051b": "q", "\u051d": "w",
        "\u0410": "A", "\u0412": "B", "\u0415": "E", "\u041a": "K", "\u041c": "M", "\u041d": "H",
        "\u041e": "O", "\u0420": "P", "\u0421": "C", "\u0422": "T", "\u0425": "X", "\u0406": "I",
        "\u0408": "J", "\u0405": "S",
        # Greek
        "\u03bf": "o", "\u03b1": "a", "\u03bd": "v", "\u03b9": "i", "\u03c1": "p", "\u03c4": "t",
        "\u0391": "A", "\u0392": "B", "\u0395": "E", "\u0399": "I", "\u039f": "O", "\u03a1": "P",
        "\u03a4": "T", "\u03a5": "Y", "\u03a7": "X", "\u039d": "N", "\u039c": "M", "\u0397": "H",
        "\u039a": "K", "\u0396": "Z",
    }
)  # fmt: skip
_HOMOGLYPH_CHARS = {chr(c) for c in _HOMOGLYPHS}

_LEET = str.maketrans("013457@$", "oieastas")
_LEET_TOKEN = re.compile(r"\b(?=\w*[A-Za-z])(?=\w*\d)\w+\b")

_B64 = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{20,}={0,2}(?![A-Za-z0-9+/=])")
_PCT = re.compile(r"(?:%[0-9A-Fa-f]{2}){6,}")
_HEX = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){12,}(?![0-9A-Fa-f])")
_HSPACE = re.compile(r"[ \t\f\v]+")


@dataclass
class Normalized:
    text: str  # visible text, canonicalised (case preserved)
    squashed: str  # lowercase letters+digits only, for "i g n o r e"-style evasion
    decoded: list[str] = field(default_factory=list)  # decoded hidden/encoded payloads to scan too
    flags: set[str] = field(default_factory=set)
    hidden_len: int = 0  # length of text hidden in Unicode tag characters


def _printable(s: str) -> bool:
    return len(s) >= 8 and sum(ch.isprintable() or ch in "\n\t" for ch in s) / len(s) >= 0.95


def _decode_payloads(text: str) -> list[str]:
    out: list[str] = []
    for tok in _B64.findall(text):
        try:
            raw = base64.b64decode(tok + "=" * (-len(tok) % 4), validate=True).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if _printable(raw):
            out.append(raw)
    for chunk in _PCT.findall(text):
        dec = unquote(chunk)
        if _printable(dec):
            out.append(dec)
    for chunk in _HEX.findall(text):
        try:
            dec = bytes.fromhex(chunk).decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if _printable(dec):
            out.append(dec)
    return out[:8]  # bound the work an attacker can force


def normalize(raw: str, *, decode: bool = True) -> Normalized:
    flags: set[str] = set()
    if len(raw) > MAX_CHARS:
        raw = raw[:MAX_CHARS]
        flags.add("truncated")

    # Unicode tag characters (U+E0020-E007E) mirror ASCII invisibly: decode what they spell.
    hidden = "".join(chr(ord(c) - 0xE0000) for c in raw if 0xE0020 <= ord(c) <= 0xE007E)
    if hidden:
        flags.add("unicode_tags")
    raw = "".join(c for c in raw if not 0xE0000 <= ord(c) <= 0xE007F)

    stripped = raw.translate(_INVISIBLE)
    if stripped != raw:
        flags.add("invisible_chars")

    text = unicodedata.normalize("NFKC", html.unescape(stripped))
    if any(c in _HOMOGLYPH_CHARS for c in text) and re.search(r"[A-Za-z]", text):
        flags.add("homoglyphs")
    text = text.translate(_HOMOGLYPHS)
    # Decode encoded payloads from the text BEFORE leet substitution: leet rewrites digits inside
    # tokens, which would corrupt base64/hex before it could be decoded.
    pre_leet = text
    text = _LEET_TOKEN.sub(lambda m: m.group().translate(_LEET), text)
    text = _HSPACE.sub(" ", text)

    squashed = re.sub(r"[^a-z0-9]", "", text.lower())

    decoded: list[str] = []
    if decode:
        decoded = _decode_payloads(pre_leet)
        if hidden:
            decoded.append(hidden)
        if decoded:
            flags.add("encoded_payload")
    return Normalized(text=text, squashed=squashed, decoded=decoded, flags=flags, hidden_len=len(hidden))
