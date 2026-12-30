"""Small shared helpers."""
import difflib
import re


def hx(v, width: int = 3) -> str:
    """Format an int as hex: 0x607 (width = minimum number of hex digits)."""
    return "–" if v is None else f"0x{v:0{width}X}"


def hexbytes(b: bytes, limit: int | None = None) -> str:
    s = b if limit is None else b[:limit]
    out = " ".join(f"{x:02x}" for x in s)
    if limit is not None and len(b) > limit:
        out += " ..."
    return out


def ascii_preview(b: bytes, limit: int = 40) -> str:
    """Printable ASCII run of a payload (used for part numbers etc.); '' if not mostly printable."""
    s = b[:limit]
    if not s:
        return ""
    printable = sum(32 <= c < 127 for c in s)
    if printable < max(4, len(s) * 0.8):
        return ""
    return "".join(chr(c) if 32 <= c < 127 else "." for c in s) + ("..." if len(b) > limit else "")


def norm_name(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", s.lower())


def match_ecu(label: str, names: list[str], aliases: dict[str, str] | None = None) -> str | None:
    """Map a free-text label (screenshot caption, docx text) to a known ECU name."""
    if not label:
        return None
    aliases = aliases or {}
    for k, v in aliases.items():
        if norm_name(k) == norm_name(label):
            return v
    n = norm_name(re.sub(r"[-_ ]*(可读|readable|ok|nok)$", "", label, flags=re.I))
    if not n:
        return None
    by_norm = {norm_name(x): x for x in names}
    if n in by_norm:
        return by_norm[n]
    pref = [x for k, x in by_norm.items() if k.startswith(n) or n.startswith(k)]
    if len(pref) == 1:
        return pref[0]
    close = difflib.get_close_matches(n, list(by_norm), n=1, cutoff=0.6)
    return by_norm[close[0]] if close else None


def esc(s) -> str:
    return (str(s).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;"))
