"""Open anything that might contain logs: plain text, gz/bz2/xz, zip, tar, xlsx, folders."""
from __future__ import annotations

import bz2
import codecs
import gzip
import io
import lzma
import os
import re
import tarfile
import zipfile
from xml.etree import ElementTree as ET

SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".pdf", ".exe", ".dll", ".so", ".pcap", ".pcapng", ".evtx",
            ".docx", ".pptx", ".mp4", ".iso", ".7z", ".rar", ".db", ".sqlite", ".pyc"}


class Source:
    def __init__(self, name, lines, mtime=None):
        self.name, self.lines, self.mtime = name, lines, mtime


def _text_lines(raw: io.BufferedIOBase, warn, name):
    """Decode a binary stream into text lines, sniffing BOMs and rejecting binary data."""
    head = raw.read(4096)
    enc = "utf-8"
    if head.startswith(codecs.BOM_UTF16_LE) or head.startswith(codecs.BOM_UTF16_BE):
        enc = "utf-16"
    elif head.startswith(codecs.BOM_UTF8):
        head = head[3:]
    elif len(head) > 64 and head[1::2].count(0) > len(head) // 3:
        enc = "utf-16-le"
    elif len(head) > 64 and head[::2].count(0) > len(head) // 3:
        enc = "utf-16-be"
    elif head.count(0) > max(4, len(head) // 50):
        warn(f"{name}: binary file skipped (not a text log)")
        return
    dec = codecs.getincrementaldecoder(enc)(errors="replace")
    buf = dec.decode(head)
    while True:
        parts = buf.split("\n")
        buf = parts.pop()
        for p in parts:
            yield p.rstrip("\r")
        if len(buf) > 4_000_000:       # pathological single line
            yield buf
            buf = ""
        chunk = raw.read(1 << 20)
        if not chunk:
            break
        buf += dec.decode(chunk)
    buf += dec.decode(b"", final=True)
    if buf:
        yield buf.rstrip("\r")


def _xlsx_lines(zf: zipfile.ZipFile):
    """Minimal XLSX reader: every sheet becomes tab-separated lines."""
    ns = {"m": "http://schemas.openxmlformats.org/spreadsheetml/2006/main"}
    shared = []
    if "xl/sharedStrings.xml" in zf.namelist():
        for si in ET.parse(zf.open("xl/sharedStrings.xml")).getroot().findall("m:si", ns):
            shared.append("".join(t.text or "" for t in si.iter("{%s}t" % ns["m"])))
    sheets = sorted(n for n in zf.namelist() if re.match(r"xl/worksheets/sheet\d+\.xml$", n))
    for sheet in sheets:
        for _, row in ET.iterparse(zf.open(sheet)):
            if not row.tag.endswith("}row"):
                continue
            cells = []
            for c in row:
                ref = c.get("r", "")
                col = 0
                for ch in ref:
                    if ch.isalpha():
                        col = col * 26 + (ord(ch.upper()) - 64)
                while col and len(cells) < col - 1:
                    cells.append("")
                v = c.find("m:v", ns)
                t = c.get("t")
                if t == "s" and v is not None:
                    val = shared[int(v.text)]
                elif t == "inlineStr":
                    val = "".join(x.text or "" for x in c.iter("{%s}t" % ns["m"]))
                else:
                    val = v.text if v is not None and v.text else ""
                cells.append(val.replace("\t", " ").replace("\n", " "))
            row.clear()
            if any(cells):
                yield "\t".join(cells)


def _open_stream(name, raw, warn, mtime, depth=0):
    """Yield Source objects for a binary stream, unwrapping compression/archives."""
    if depth > 4:
        return
    if not raw.seekable():
        raw = io.BytesIO(raw.read())
    magic = raw.read(264)
    raw.seek(0)
    try:
        if magic[:2] == b"\x1f\x8b":
            yield from _open_stream(name, io.BufferedReader(gzip.GzipFile(fileobj=raw)), warn, mtime, depth + 1)
        elif magic[:3] == b"BZh":
            yield from _open_stream(name, io.BufferedReader(bz2.BZ2File(raw)), warn, mtime, depth + 1)
        elif magic[:6] == b"\xfd7zXZ\x00":
            yield from _open_stream(name, io.BufferedReader(lzma.LZMAFile(raw)), warn, mtime, depth + 1)
        elif magic[:4] == b"PK\x03\x04":
            zf = zipfile.ZipFile(raw)
            if "xl/workbook.xml" in zf.namelist():
                yield Source(name, _xlsx_lines(zf), mtime)
            else:
                for info in zf.infolist():
                    if info.is_dir() or os.path.splitext(info.filename)[1].lower() in SKIP_EXT:
                        continue
                    yield from _open_stream(f"{name}!{info.filename}", zf.open(info), warn, mtime, depth + 1)
        elif magic[257:262] == b"ustar":
            tf = tarfile.open(fileobj=raw, mode="r:")
            for member in tf:
                if member.isfile() and os.path.splitext(member.name)[1].lower() not in SKIP_EXT:
                    fh = tf.extractfile(member)
                    if fh:
                        yield from _open_stream(f"{name}!{member.name}", fh, warn, member.mtime or mtime, depth + 1)
        else:
            yield Source(name, _text_lines(raw, warn, name), mtime)
    except (OSError, EOFError, zipfile.BadZipFile, tarfile.TarError, lzma.LZMAError) as exc:
        warn(f"{name}: could not be opened ({exc.__class__.__name__}: {exc})")


def iter_sources(paths, warn=lambda m: None):
    """Yield a Source for every log-like file under the given files / folders."""
    for path in paths:
        if os.path.isdir(path):
            files = []
            for root, dirs, names in os.walk(path):
                dirs[:] = sorted(d for d in dirs if not d.startswith("."))
                files += [os.path.join(root, n) for n in sorted(names) if not n.startswith(".")]
        elif os.path.exists(path):
            files = [path]
        else:
            warn(f"{path}: not found")
            continue
        for f in files:
            if os.path.splitext(f)[1].lower() in SKIP_EXT:
                warn(f"{f}: unsupported file type skipped")
                continue
            try:
                fh = open(f, "rb")
            except OSError as exc:
                warn(f"{f}: {exc}")
                continue
            with fh:
                yield from _open_stream(os.path.relpath(f) if not os.path.isabs(f) else f, fh, warn, os.path.getmtime(f))
