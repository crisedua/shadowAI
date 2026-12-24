"""Tolerant timestamp parsing. All results are naive datetimes in the report timezone."""
from __future__ import annotations

import re
from datetime import datetime, timedelta, timezone

try:
    from zoneinfo import ZoneInfo
except Exception:  # pragma: no cover
    ZoneInfo = None

_TZ = timezone.utc
_DAY_FIRST = False
_SLASH_PROBE = re.compile(r"(?<![\d/])(\d{1,2})/(\d{1,2})/(\d{4})\b")
_MON = {m: i + 1 for i, m in enumerate("jan feb mar apr may jun jul aug sep oct nov dec".split())}
_MON.update({"ene": 1, "abr": 4, "ago": 8, "dic": 12, "set": 9})

_ISO = re.compile(r"(\d{4})[-/](\d{1,2})[-/](\d{1,2})[T _](\d{1,2}):(\d{2}):(\d{2})(?:[.,](\d{1,9}))?\s*(Z|UTC|GMT|[+-]\d{2}:?\d{2})?")
_APACHE = re.compile(r"(\d{1,2})/([A-Za-z]{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?:\s*([+-]\d{4}))?")
_DMY_TXT = re.compile(r"(\d{1,2})[-\s]([A-Za-z]{3})[-\s](\d{4})[\s,:T]+(\d{1,2}):(\d{2}):(\d{2})")
_SYSLOG = re.compile(r"\b([A-Z][a-z]{2})\s+(\d{1,2})(?:,?\s+(\d{4}))?[\s,]+(\d{2}):(\d{2}):(\d{2})(?:\s+(\d{4})\b)?")
_SLASH = re.compile(r"\b(\d{1,2})/(\d{1,2})/(\d{4})[\s,]+(\d{1,2}):(\d{2})(?::(\d{2}))?\s*([AaPp][Mm])?")
_COMPACT = re.compile(r"\b(20\d{2})(\d{2})(\d{2})[T_-]?(\d{2})(\d{2})(\d{2})\b")
_EPOCH = re.compile(r"^\s*(\d{9,19})(?:\.(\d+))?\s*$")
_DATE_ONLY = re.compile(r"^\s*(\d{4})[-/](\d{1,2})[-/](\d{1,2})\s*$")


def set_timezone(name: str | None):
    """Report timezone: IANA name ('America/Santiago'), 'UTC' or an offset like '-03:00'."""
    global _TZ
    if not name or name.upper() == "UTC":
        _TZ = timezone.utc
        return
    m = re.fullmatch(r"([+-])(\d{1,2}):?(\d{2})?", name)
    if m:
        delta = timedelta(hours=int(m.group(2)), minutes=int(m.group(3) or 0))
        _TZ = timezone(delta if m.group(1) == "+" else -delta)
        return
    if ZoneInfo is None:
        raise ValueError("zoneinfo not available; use a numeric offset such as -03:00")
    _TZ = ZoneInfo(name)


def set_day_first(flag: bool):
    global _DAY_FIRST
    _DAY_FIRST = bool(flag)


def sniff_day_first(lines, default=False):
    """Decide dd/mm vs mm/dd for a file from a sample of its lines."""
    for line in lines:
        for a, b, _ in _SLASH_PROBE.findall(line[:300]):
            if int(a) > 12:
                return True
            if int(b) > 12:
                return False
    return default


def _offset(s):
    if not s:
        return None
    if s in ("Z", "UTC", "GMT"):
        return timezone.utc
    sign = 1 if s[0] == "+" else -1
    digits = s[1:].replace(":", "")
    return timezone(sign * timedelta(hours=int(digits[:2]), minutes=int(digits[2:4] or 0)))


def _mk(y, mo, d, h, mi, s, tz=None):
    try:
        dt = datetime(int(y), int(mo), int(d), int(h), int(mi), int(s))
    except ValueError:
        return None
    if tz is not None:
        dt = dt.replace(tzinfo=tz).astimezone(_TZ).replace(tzinfo=None)
    return dt


def from_epoch(value: float):
    try:
        while value > 1e11:          # ms / us / ns
            value /= 1000.0
        if value < 3e8:              # before 1979: not a timestamp
            return None
        return datetime.fromtimestamp(value, _TZ).replace(tzinfo=None)
    except (OverflowError, OSError, ValueError):
        return None


def find_ts(text: str, default_year: int | None = None):
    """Find the first recognisable timestamp inside free text."""
    if not text:
        return None
    m = _ISO.search(text)
    if m:
        return _mk(*m.group(1, 2, 3, 4, 5, 6), tz=_offset(m.group(8)))
    m = _APACHE.search(text)
    if m and m.group(2).lower() in _MON:
        return _mk(m.group(3), _MON[m.group(2).lower()], m.group(1), *m.group(4, 5, 6), tz=_offset(m.group(7)))
    m = _DMY_TXT.search(text)
    if m and m.group(2).lower() in _MON:
        return _mk(m.group(3), _MON[m.group(2).lower()], m.group(1), *m.group(4, 5, 6))
    m = _SYSLOG.search(text)
    if m and m.group(1).lower() in _MON:
        year = m.group(3) or m.group(7)
        now = datetime.now()
        dt = _mk(year or default_year or now.year, _MON[m.group(1).lower()], m.group(2), *m.group(4, 5, 6))
        if dt and not year and dt > now + timedelta(days=2):
            dt = dt.replace(year=dt.year - 1)
        return dt
    m = _SLASH.search(text)
    if m:
        a, b, y, h, mi, s, ap = m.groups()
        a, b, h = int(a), int(b), int(h)
        if ap:
            h = h % 12 + (12 if ap.lower() == "pm" else 0)
        mo, d = (b, a) if (a > 12 or (_DAY_FIRST and b <= 12)) else (a, b)
        return _mk(y, mo, d, h, mi, s or 0)
    m = _COMPACT.search(text)
    if m:
        return _mk(*m.groups())
    return None


def parse_ts(value, default_year: int | None = None):
    """Parse a field value that is expected to be a timestamp."""
    if value is None:
        return None
    if isinstance(value, (int, float)):
        return from_epoch(float(value))
    value = str(value)
    m = _EPOCH.match(value)
    if m:
        return from_epoch(float(m.group(1) + ("." + m.group(2) if m.group(2) else "")))
    dt = find_ts(value, default_year)
    if dt is None:
        m = _DATE_ONLY.match(value)
        if m:
            return _mk(*m.groups(), 0, 0, 0)
    return dt
