"""
StegoForge — Advanced Steganography Extraction & Analysis Tool
A CTF/Hackathon-ready GUI utility built with CustomTkinter + Pillow.
v3 Final — Hidden Message Finder & Intelligent Attack Engine.
"""

import os
import sys
import io
import re
import math
import string
import base64
import codecs
import struct
import zipfile
import threading
import tkinter as tk
from tkinter import filedialog, messagebox
import wave
import array
from datetime import datetime

try:
    import customtkinter as ctk # False positive: handled by dynamic install below
except ImportError:
    os.system(f"{sys.executable} -m pip install customtkinter")
    import customtkinter as ctk

try:
    from PIL import Image, ImageTk, ExifTags
except ImportError:
    os.system(f"{sys.executable} -m pip install Pillow")
    from PIL import Image, ImageTk, ExifTags

# ─────────────────────────────────────────────
# APPEARANCE
# ─────────────────────────────────────────────
ctk.set_appearance_mode("dark")
ctk.set_default_color_theme("blue")

PALETTE = {
    "bg":      "#0d0f17",
    "panel":   "#12151f",
    "card":    "#1a1e2e",
    "border":  "#252a40",
    "accent":  "#5865f2",
    "accent2": "#eb459e",
    "success": "#57f287",
    "warn":    "#fee75c",
    "danger":  "#ed4245",
    "text":    "#e8eaf6",
    "muted":   "#8892b0",
}

FONT_MONO  = ("Cascadia Code", 11)
FONT_MONO_SM = ("Cascadia Code", 9)
FONT_UI    = ("Segoe UI", 11)
FONT_TITLE = ("Segoe UI", 20, "bold")
FONT_LABEL = ("Segoe UI", 10)


# ─────────────────────────────────────────────
# ANALYSIS ENGINE (pure functions, no GUI refs)
# ─────────────────────────────────────────────

def extract_metadata(image_path: str) -> dict:
    results = {}
    try:
        img = Image.open(image_path)
        results["Format"]   = img.format or "Unknown"
        results["Mode"]     = img.mode
        results["Size"]     = f"{img.size[0]} × {img.size[1]} px"
        results["File size"] = f"{os.path.getsize(image_path):,} bytes"

        raw_exif = img._getexif() if hasattr(img, "_getexif") else None
        if raw_exif:
            for tag_id, value in raw_exif.items():
                tag = ExifTags.TAGS.get(tag_id, str(tag_id))
                if isinstance(value, bytes):
                    try:
                        value = value.decode("utf-8", errors="replace")
                    except Exception:
                        value = value.hex()
                results[f"EXIF:{tag}"] = str(value)[:200]
        else:
            results["EXIF"] = "No EXIF data found"
    except Exception as e:
        results["Error"] = str(e)
    return results


def extract_strings(file_path: str, min_len: int = 4) -> list[str]:
    found = []
    try:
        with open(file_path, "rb") as f:
            data = f.read()
        pattern = re.compile(rb"[ -~]{" + str(min_len).encode() + rb",}")
        found = [m.group().decode("ascii", errors="ignore") for m in pattern.finditer(data)]
    except Exception:
        pass
    return found


def detect_patterns(strings: list[str]) -> dict:
    results = {
        "base64_candidates": [],
        "zip_headers":       [],
        "urls":              [],
        "hex_strings":       [],
        "suspicious":        [],
    }
    b64_re  = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
    hex_re  = re.compile(r"^[0-9a-fA-F]{16,}$")
    url_re  = re.compile(r"https?://[^\s]+")

    for s in strings:
        s = s.strip()
        if not s:
            continue
        if b64_re.match(s):
            results["base64_candidates"].append(s)
        if hex_re.match(s):
            results["hex_strings"].append(s)
        for url in url_re.findall(s):
            results["urls"].append(url)
        if "PK" in s:
            results["zip_headers"].append(s)
        if any(kw in s.lower() for kw in ["flag", "ctf", "secret", "hidden", "pass", "key"]):
            results["suspicious"].append(s)
    return results


def extract_lsb(image_path: str, channel: str = "R", n_bits: int = 1) -> str:
    channel_map = {"R": 0, "G": 1, "B": 2}
    idx = channel_map.get(channel.upper(), 0)
    try:
        img  = Image.open(image_path).convert("RGB")
        pixels = list(img.getdata())
        bits = ""
        for px in pixels:
            bits += bin(px[idx])[-n_bits:]
        chars = []
        for i in range(0, len(bits) - 7, 8):
            byte = bits[i:i+8]
            val  = int(byte, 2)
            if val == 0:
                break
            if 32 <= val <= 126 or val in (9, 10, 13):
                chars.append(chr(val))
            else:
                chars.append(".")
        result = "".join(chars)
        printable = sum(1 for c in result if c in string.printable)
        ratio = printable / max(len(result), 1)
        if ratio < 0.3:
            return ""
        return result
    except Exception:
        return ""


def lsb_raw_bits(image_path: str, channel: str = "R", n_bits: int = 1) -> str:
    channel_map = {"R": 0, "G": 1, "B": 2}
    idx = channel_map.get(channel.upper(), 0)
    try:
        img    = Image.open(image_path).convert("RGB")
        pixels = list(img.getdata())
        bits   = "".join(bin(px[idx])[-n_bits:] for px in pixels)
        return bits
    except Exception:
        return ""


def calculate_entropy(file_path: str) -> float:
    try:
        with open(file_path, "rb") as f:
            data = f.read()
        if not data:
            return 0.0
        freq = [0] * 256
        for b in data:
            freq[b] += 1
        n = len(data)
        ent = 0.0
        for c in freq:
            if c:
                p = c / n
                ent -= p * math.log2(p)
        return round(ent, 4)
    except Exception:
        return 0.0


def lsb_randomness(image_path: str) -> float:
    bits = lsb_raw_bits(image_path, "R")
    if not bits:
        return 0.0
    ones = bits.count("1")
    return round(ones / len(bits) * 100, 2)


def steganalysis_verdict(entropy: float, lsb_rand: float) -> tuple[str, str]:
    return smart_verdict(entropy, lsb_rand, lsb_hits=0)


def smart_verdict(entropy: float, lsb_rand: float, lsb_hits: int = 0) -> tuple[str, str]:
    score = 0
    reasons = []

    if entropy > 7.8:
        score += 3
        reasons.append(f"Very high entropy ({entropy}/8.0) — likely encrypted payload")
    elif entropy > 7.2:
        score += 2
        reasons.append(f"Elevated entropy ({entropy}/8.0) — possible compressed/encoded data")
    elif entropy > 6.5:
        score += 1
        reasons.append(f"Moderate entropy ({entropy}/8.0)")

    if 47 < lsb_rand < 53:
        score += 3
        reasons.append(f"LSB randomness {lsb_rand}% ≈ 50% — strong LSB embedding signature")
    elif 44 < lsb_rand < 56:
        score += 1
        reasons.append(f"LSB randomness {lsb_rand}% — mildly suspicious")

    if lsb_hits > 0:
        score += 1
        reasons.append(f"{lsb_hits} LSB channel(s) yielded printable data")

    if score >= 5:
        level = "🔴 HIGHLY SUSPICIOUS"
    elif score >= 3:
        level = "🟠 MEDIUM SUSPICION"
    elif score >= 1:
        level = "🟡 LOW SUSPICION"
    else:
        level = "🟢 CLEAN"

    detail = ("  " + "\n  ".join(reasons)) if reasons else "  No steganographic indicators detected"
    return level, detail


def try_base64(data: str) -> str:
    try:
        padded = data + "=" * (-len(data) % 4)
        decoded = base64.b64decode(padded)
        text = decoded.decode("utf-8", errors="replace")
        if any(c in text for c in string.printable):
            return text
    except Exception:
        pass
    return ""


def try_hex(data: str) -> str:
    clean = re.sub(r"[^0-9a-fA-F]", "", data)
    if len(clean) % 2 != 0 or len(clean) < 8:
        return ""
    try:
        decoded = bytes.fromhex(clean).decode("utf-8", errors="replace")
        printable = sum(1 for c in decoded if c in string.printable)
        if printable / max(len(decoded), 1) > 0.6:
            return decoded
    except Exception:
        pass
    return ""


def try_rot13(data: str) -> str:
    return codecs.encode(data, "rot_13")


_COMMON_WORDS = {
    "the", "be", "to", "of", "and", "a", "in", "that", "have", "it",
    "for", "not", "on", "with", "he", "as", "you", "do", "at", "this",
    "but", "his", "by", "from", "they", "we", "say", "her", "she", "or",
    "an", "will", "my", "one", "all", "would", "there", "their", "what",
    "so", "up", "out", "if", "about", "who", "get", "which", "go", "me",
    "flag", "key", "password", "secret", "hidden", "ctf", "hack", "admin", "user",
    "root", "pass", "login", "auth", "token", "secure", "cipher", "crypto",
}


def _xor_score(text: str) -> int:
    score = 0
    words = re.findall(r"[a-zA-Z]+", text.lower())
    word_hits = sum(1 for w in words if w in _COMMON_WORDS)
    score += word_hits * 5
    printable = sum(1 for c in text if c in string.printable)
    ratio = printable / max(len(text), 1)
    score += int(ratio * 30)
    kw_hits = sum(text.lower().count(kw) for kw in ["flag", "key", "pass", "ctf", "secret"])
    score += kw_hits * 20
    return score


def try_xor_bruteforce(data: bytes, max_key: int = 256) -> list[tuple[int, str]]:
    candidates = []
    for key in range(1, max_key):
        decoded = bytes(b ^ key for b in data)
        try:
            text = decoded.decode("utf-8", errors="replace")
        except Exception:
            continue
        printable = sum(1 for c in text if c in string.printable)
        ratio = printable / max(len(text), 1)
        if ratio < 0.65:
            continue
        sc = _xor_score(text)
        if sc > 0:
            candidates.append((sc, key, text[:300]))
    candidates.sort(key=lambda x: x[0], reverse=True)
    return [(key, text) for _, key, text in candidates[:5]]


def auto_decode(candidates: list[str], raw_bytes: bytes) -> list[tuple[str, str]]:
    results = []
    seen = set()

    for raw in candidates[:20]:
        b64 = try_base64(raw)
        if b64 and b64 not in seen:
            seen.add(b64)
            results.append(("Base64 → UTF-8", b64[:500]))

        hx = try_hex(raw)
        if hx and hx not in seen:
            seen.add(hx)
            results.append(("Hex → UTF-8", hx[:500]))

        rot = try_rot13(raw)
        if rot != raw and rot not in seen:
            seen.add(rot)
            results.append(("ROT-13", rot[:500]))

    sample = raw_bytes[:2048]
    xor_hits = try_xor_bruteforce(sample)
    for key, text in xor_hits[:5]:
        label = f"XOR key=0x{key:02X}"
        if text not in seen:
            seen.add(text)
            results.append((label, text[:300]))

    return results


def carve_embedded_files(file_path: str, output_dir: str) -> list[str]:
    signatures = {
        b"PK\x03\x04":        ("zip",  ".zip"),
        b"\x89PNG\r\n\x1a\n": ("PNG",  ".png"),
        b"\xff\xd8\xff":      ("JPEG", ".jpg"),
        b"GIF87a":            ("GIF",  ".gif"),
        b"GIF89a":            ("GIF",  ".gif"),
        b"%PDF":              ("PDF",  ".pdf"),
        b"\x1f\x8b\x08":     ("GZIP", ".gz"),
        b"BM":                ("BMP",  ".bmp"),
    }
    found_files = []
    try:
        with open(file_path, "rb") as f:
            data = f.read()

        os.makedirs(output_dir, exist_ok=True)
        for sig, (name, ext) in signatures.items():
            offset = 0
            while True:
                pos = data.find(sig, offset)
                if pos == -1:
                    break
                if pos == 0 and ext in (".png", ".jpg", ".gif", ".bmp"):
                    offset = pos + 1
                    continue
                chunk = data[pos:]
                ts    = datetime.now().strftime("%H%M%S%f")
                fname = os.path.join(output_dir, f"carved_{name}_{ts}{ext}")
                with open(fname, "wb") as out:
                    out.write(chunk)
                found_files.append(fname)
                offset = pos + 1
    except Exception:
        pass
    return found_files


def lsb_with_transforms(image_path: str) -> list[tuple[str, str]]:
    results = []
    try:
        img = Image.open(image_path).convert("RGB")
        transforms = {
            "Original":    img,
            "Flipped-H":  img.transpose(Image.FLIP_LEFT_RIGHT),
            "Flipped-V":  img.transpose(Image.FLIP_TOP_BOTTOM),
            "Rotated-90": img.transpose(Image.ROTATE_90),
            "Rotated-180":img.transpose(Image.ROTATE_180),
        }
        for t_name, t_img in transforms.items():
            tmp = io.BytesIO()
            t_img.save(tmp, format="PNG")
            tmp.seek(0)
            t_path = f"/tmp/__stegoforge_transform.png"
            if sys.platform == "win32":
                t_path = os.path.join(os.environ.get("TEMP", "."), "__stegoforge_transform.png")
            with open(t_path, "wb") as f:
                f.write(tmp.read())
            for ch in ("R", "G", "B"):
                text = extract_lsb(t_path, ch)
                if text and len(text) > 3:
                    results.append((f"{t_name}/{ch}", text[:400]))
            try:
                os.remove(t_path)
            except Exception:
                pass
    except Exception:
        pass
    return results


def extract_zero_width(text: str) -> str:
    """Finds invisible Unicode markers and attempts sequence decoding."""
    # Common ZW characters: ZWSP, ZWNJ, ZWJ, ZW-NoBreak, LTRm, RTLm
    zw_chars = ["\u200b", "\u200c", "\u200d", "\ufeff", "\u200e", "\u200f"]
    found = "".join([c for c in text if c in zw_chars])
    if not found:
        return ""
    
    # Try common binary mappings: ZWSP=0, ZWNJ=1
    try:
        bits = "".join(["0" if c == "\u200b" else "1" for c in found])
        chars = []
        for i in range(0, len(bits) - 7, 8):
            chars.append(chr(int(bits[i:i+8], 2)))
        decoded = "".join(chars).strip()
        if any(c in decoded for c in string.printable) and len(decoded) > 1:
            return f"Decoded Binary (Best-Guess): {decoded}"
    except Exception:
        pass
    
    return f"Raw Sequence ({len(found)} chars): {found.encode('unicode_escape').decode()}"


def extract_audio_lsb(path: str, n_bits: int = 1) -> list[tuple[str, str]]:
    """Extracts LSB data from uncompressed WAV samples."""
    results = []
    try:
        with wave.open(path, 'rb') as w:
            n_channels = w.getnchannels()
            samp_width = w.getsampwidth()
            frames = w.readframes(w.getnframes())
            
            # Convert frames to sample array
            if samp_width == 1: # 8-bit is unsigned
                samples = array.array('B', frames)
            elif samp_width == 2: # 16-bit is signed little-endian
                samples = array.array('h', frames)
            else:
                return []

            for ch in range(n_channels):
                ch_samples = samples[ch::n_channels]
                bits = "".join([bin(int(s))[-n_bits:] for s in ch_samples])
                chars = []
                for i in range(0, len(bits) - 7, 8):
                    val = int(bits[i:i+8], 2)
                    if val == 0: break
                    chars.append(chr(val)) if 32 <= val <= 126 or val in (9,10,13) else chars.append(".")
                
                txt = "".join(chars)
                if len(txt) > 4 and sum(1 for c in txt if c in string.printable)/len(txt) > 0.4:
                    results.append((f"WAV Channel-{ch}", txt[:500]))
    except Exception:
        pass
    return results


def lsb_color_space(image_path: str, space: str = 'YCbCr') -> list[tuple[str, str]]:
    """Runs LSB extraction on secondary color space channels."""
    results = []
    try:
        img = Image.open(image_path).convert(space)
        bands = img.split()
        band_names = list(space)
        for i, band in enumerate(bands):
            tmp = io.BytesIO()
            # Save single band as grayscale PNG to reuse extract_lsb
            band.save(tmp, format="PNG")
            tmp.seek(0)
            t_path = os.path.join(os.environ.get("TEMP", "."), f"__stego_space_{band_names[i]}.png")
            with open(t_path, "wb") as f:
                f.write(tmp.read())
            
            # Since it's grayscale, extract from 'R' (mapped to single channel)
            txt = extract_lsb(t_path, "R")
            if txt and len(txt) > 4:
                results.append((f"{space}-{band_names[i]}", txt[:400]))
            try: os.remove(t_path)
            except Exception: pass
    except Exception:
        pass
    return results


def extract_deep_metadata(image_path: str) -> list[tuple[str, str]]:
    """Harvests raw XMP, ICC, and IPTC blocks from PIL info."""
    results = []
    try:
        img = Image.open(image_path)
        for key, val in img.info.items():
            if isinstance(val, (bytes, str)):
                raw_str = val if isinstance(val, str) else val.decode(errors='replace')
                # Run standard string extraction on raw data
                if len(raw_str) > 10:
                    results.append((f"InfoBlock/{key}", raw_str[:1000]))
    except Exception:
        pass
    return results


# ─────────────────────────────────────────────
# INTELLIGENCE ENGINE
# ─────────────────────────────────────────────

_FLAG_PATTERNS = [
    re.compile(r"flag\{[^}]+\}", re.IGNORECASE),
    re.compile(r"ctf\{[^}]+\}", re.IGNORECASE),
    re.compile(r"hack\{[^}]+\}", re.IGNORECASE),
    re.compile(r"key\{[^}]+\}", re.IGNORECASE),
    re.compile(r"[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}"),
    re.compile(r"https?://[^\s]{6,}"),
    re.compile(r"password[\s:=]+\S+", re.IGNORECASE),
    re.compile(r"passwd[\s:=]+\S+", re.IGNORECASE),
]


def detect_flags(data: str) -> list[str]:
    hits = []
    seen = set()
    for pat in _FLAG_PATTERNS:
        for m in pat.finditer(data):
            match = m.group()
            if match not in seen:
                seen.add(match)
                hits.append(match)
    return hits


def score_text(text: str) -> int:
    sc = 0
    if not text or len(text) < 2:
        return 0

    # +50: flag pattern match
    for pat in _FLAG_PATTERNS[:4]:
        if pat.search(text):
            sc += 50

    # +30: structured word format (word_word or word-word)
    if re.search(r"^[a-zA-Z0-9]{2,}([_\-][a-zA-Z0-9]{2,})+$", text):
        sc += 30

    # +20: readable English words
    words = re.findall(r"[a-zA-Z]{3,}", text.lower())
    word_hits = sum(1 for w in words if w in _COMMON_WORDS)
    sc += min(word_hits * 4, 20)

    # +15: high printable ratio
    printable = sum(1 for c in text if c in string.printable)
    ratio = printable / max(len(text), 1)
    if ratio > 0.90:
        sc += 15

    # +10: length in sweet spot 8–60
    if 8 <= len(text) <= 60:
        sc += 10

    # -20: too many random/special chars
    noise = sum(1 for c in text if c not in string.ascii_letters + string.digits + string.punctuation + " \t\n")
    if noise / max(len(text), 1) > 0.25:
        sc -= 20

    # keep score non-negative
    return max(sc, 0)


def score_result(data: str) -> int:
    return score_text(data)


def extract_meaningful_messages(all_outputs: list[tuple[str, str]]) -> list[dict]:
    seen: set[str] = set()
    ranked: list[dict] = []
    for source, text in all_outputs:
        text = text.strip()
        if not text:
            continue
        key = text[:80]
        if key in seen:
            continue
        seen.add(key)
        sc = score_text(text)
        if sc < 20:
            continue
        ranked.append({"text": text, "score": sc, "source": source})
    ranked.sort(key=lambda d: d["score"], reverse=True)
    return ranked


def signal_verdict(messages: list[dict], flag_count: int) -> str:
    if flag_count > 0 or any(d["score"] >= 50 for d in messages):
        return "🔥 HIGH CONFIDENCE — Strong message detected"
    if messages and messages[0]["score"] >= 30:
        return "🟠 MEDIUM SIGNAL — Possible hidden data"
    if messages:
        return "🟡 LOW SIGNAL — Weak findings"
    return "🟢 CLEAN — No meaningful messages"


def generate_lsb_image(image_path: str, bit_level: int = 0) -> "Image.Image | None":
    try:
        img = Image.open(image_path).convert("RGB")
        pixels = list(img.getdata())
        w, h   = img.size
        plane  = []
        for px in pixels:
            r = 255 if (px[0] >> bit_level) & 1 else 0
            g = 255 if (px[1] >> bit_level) & 1 else 0
            b = 255 if (px[2] >> bit_level) & 1 else 0
            plane.append((r, g, b))
        out = Image.new("RGB", (w, h))
        out.putdata(plane)
        return out
    except Exception:
        return None


# ─────────────────────────────────────────────
# GUI APPLICATION
# ─────────────────────────────────────────────

class StegoForge(ctk.CTk):
    def __init__(self):
        super().__init__()
        self.title("StegoForge  ⚙  Steganography Analysis Suite")
        self.geometry("1280x780")
        self.minsize(1100, 680)
        self.configure(fg_color=PALETTE["bg"])

        self.file_path     = None
        self.raw_strings   = []
        self.raw_bytes     = b""
        self._scan_running = False

        self._build_ui()

    # ── UI Construction ────────────────────────

    def _build_ui(self):
        self._build_title_bar()

        content = ctk.CTkFrame(self, fg_color="transparent")
        content.pack(fill="both", expand=True, padx=14, pady=(0, 14))
        content.columnconfigure(0, weight=0)
        content.columnconfigure(1, weight=1)
        content.rowconfigure(0, weight=1)

        self._build_left_panel(content)
        self._build_right_panel(content)

    def _build_title_bar(self):
        bar = ctk.CTkFrame(self, fg_color=PALETTE["panel"], height=56,
                           corner_radius=0)
        bar.pack(fill="x")
        bar.pack_propagate(False)

        ctk.CTkLabel(bar, text="⚙  StegoForge",
                     font=FONT_TITLE,
                     text_color=PALETTE["accent"]).pack(side="left", padx=20, pady=10)
        ctk.CTkLabel(bar, text="Steganography Extraction & Analysis · CTF Ready",
                     font=FONT_LABEL, text_color=PALETTE["muted"]).pack(side="left", padx=6)

        self.status_lbl = ctk.CTkLabel(bar, text="● Idle",
                                       font=FONT_LABEL,
                                       text_color=PALETTE["muted"])
        self.status_lbl.pack(side="right", padx=20)

    def _build_left_panel(self, parent):
        panel = ctk.CTkFrame(parent, fg_color=PALETTE["panel"],
                             corner_radius=12, width=230)
        panel.grid(row=0, column=0, sticky="nsew", padx=(0, 10), pady=0)
        panel.grid_propagate(False)

        # ── Logo / Preview ──────────────────────
        ctk.CTkLabel(panel, text="TARGET FILE",
                     font=("Segoe UI", 9, "bold"),
                     text_color=PALETTE["muted"]).pack(anchor="w", padx=16, pady=(18, 4))

        self.preview_frame = ctk.CTkFrame(panel, fg_color=PALETTE["card"],
                                          corner_radius=10, width=198, height=160)
        self.preview_frame.pack(padx=16, pady=(0, 10))
        self.preview_frame.pack_propagate(False)

        self.preview_label = ctk.CTkLabel(self.preview_frame, text="No file\nloaded",
                                          font=FONT_LABEL, text_color=PALETTE["muted"])
        self.preview_label.place(relx=0.5, rely=0.5, anchor="center")

        # ── File info ───────────────────────────
        self.info_box = ctk.CTkTextbox(panel, font=FONT_MONO_SM,
                                       fg_color=PALETTE["card"],
                                       text_color=PALETTE["muted"],
                                       height=90, corner_radius=8,
                                       state="disabled", wrap="none")
        self.info_box.pack(fill="x", padx=16, pady=(0, 12))

        sep = ctk.CTkFrame(panel, fg_color=PALETTE["border"], height=1)
        sep.pack(fill="x", padx=16, pady=6)

        ctk.CTkLabel(panel, text="ACTIONS",
                     font=("Segoe UI", 9, "bold"),
                     text_color=PALETTE["muted"]).pack(anchor="w", padx=16, pady=(8, 6))

        self.btn_upload = ctk.CTkButton(
            panel, text="  📂  Upload File",
            font=FONT_UI, height=40, corner_radius=8,
            fg_color=PALETTE["card"], hover_color=PALETTE["border"],
            text_color=PALETTE["text"], border_color=PALETTE["accent"],
            border_width=1, command=self._upload_file)
        self.btn_upload.pack(fill="x", padx=16, pady=(0, 8))

        self.btn_scan = ctk.CTkButton(
            panel, text="  ⚡  Run Full Scan",
            font=("Segoe UI", 11, "bold"), height=44, corner_radius=8,
            fg_color=PALETTE["accent"], hover_color="#4752c4",
            text_color="#ffffff", command=self._start_scan)
        self.btn_scan.pack(fill="x", padx=16, pady=(0, 8))

        self.btn_carve = ctk.CTkButton(
            panel, text="  🗂  File Carving",
            font=FONT_UI, height=40, corner_radius=8,
            fg_color=PALETTE["card"], hover_color=PALETTE["border"],
            text_color=PALETTE["text"], border_color=PALETTE["accent2"],
            border_width=1, command=self._run_carving)
        self.btn_carve.pack(fill="x", padx=16, pady=(0, 8))

        self.btn_clear = ctk.CTkButton(
            panel, text="  🗑  Clear",
            font=FONT_UI, height=36, corner_radius=8,
            fg_color=PALETTE["card"], hover_color=PALETTE["border"],
            text_color=PALETTE["muted"], command=self._clear_all)
        self.btn_clear.pack(fill="x", padx=16, pady=(0, 12))

        sep2 = ctk.CTkFrame(panel, fg_color=PALETTE["border"], height=1)
        sep2.pack(fill="x", padx=16, pady=4)

        ctk.CTkLabel(panel, text="OPTIONS",
                     font=("Segoe UI", 9, "bold"),
                     text_color=PALETTE["muted"]).pack(anchor="w", padx=16, pady=(10, 4))

        ctk.CTkLabel(panel, text="LSB Bits",
                     font=FONT_LABEL, text_color=PALETTE["muted"]).pack(anchor="w", padx=16)
        self.lsb_bits_var = ctk.StringVar(value="1")
        self.lsb_bits_seg = ctk.CTkSegmentedButton(
            panel, values=["1", "2", "3"],
            variable=self.lsb_bits_var,
            font=FONT_LABEL, height=30)
        self.lsb_bits_seg.pack(fill="x", padx=16, pady=(2, 10))

        self.use_transforms = ctk.CTkCheckBox(
            panel, text="Transform variants",
            font=FONT_LABEL, text_color=PALETTE["muted"],
            checkbox_width=18, checkbox_height=18)
        self.use_transforms.pack(anchor="w", padx=16, pady=(0, 6))

        ctk.CTkLabel(panel, text="Bit Plane",
                     font=FONT_LABEL, text_color=PALETTE["muted"]).pack(anchor="w", padx=16)
        self.bit_plane_var = ctk.StringVar(value="0")
        self.bit_plane_seg = ctk.CTkSegmentedButton(
            panel, values=["0", "1", "2", "3"],
            variable=self.bit_plane_var,
            font=FONT_LABEL, height=28)
        self.bit_plane_seg.pack(fill="x", padx=16, pady=(2, 8))

        ctk.CTkLabel(panel, text="BIT-PLANE PREVIEW",
                     font=("Segoe UI", 9, "bold"),
                     text_color=PALETTE["muted"]).pack(anchor="w", padx=16, pady=(4, 2))

        self.lsb_plane_frame = ctk.CTkFrame(panel, fg_color=PALETTE["card"],
                                            corner_radius=8, width=198, height=120)
        self.lsb_plane_frame.pack(padx=16, pady=(0, 8))
        self.lsb_plane_frame.pack_propagate(False)

        self.lsb_plane_label = ctk.CTkLabel(self.lsb_plane_frame, text="—",
                                            font=FONT_LABEL, text_color=PALETTE["muted"])
        self.lsb_plane_label.place(relx=0.5, rely=0.5, anchor="center")

        self.btn_bitplane = ctk.CTkButton(
            panel, text="  🔬  Show Bit-Plane",
            font=FONT_LABEL, height=30, corner_radius=6,
            fg_color=PALETTE["card"], hover_color=PALETTE["border"],
            text_color=PALETTE["muted"], border_color=PALETTE["accent2"],
            border_width=1, command=self._show_bitplane)
        self.btn_bitplane.pack(fill="x", padx=16, pady=(0, 6))

        # push remaining space
        ctk.CTkLabel(panel, text="").pack(expand=True)

        # Progress bar at bottom
        self.progress = ctk.CTkProgressBar(panel, height=5,
                                           fg_color=PALETTE["border"],
                                           progress_color=PALETTE["accent"],
                                           corner_radius=4)
        self.progress.set(0)
        self.progress.pack(fill="x", padx=16, pady=(0, 16))

    def _build_right_panel(self, parent):
        panel = ctk.CTkFrame(parent, fg_color=PALETTE["panel"], corner_radius=12)
        panel.grid(row=0, column=1, sticky="nsew")

        self.tab = ctk.CTkTabview(panel, fg_color=PALETTE["card"],
                                  segmented_button_fg_color=PALETTE["panel"],
                                  segmented_button_selected_color=PALETTE["accent"],
                                  segmented_button_selected_hover_color="#4752c4",
                                  segmented_button_unselected_color=PALETTE["panel"],
                                  segmented_button_unselected_hover_color=PALETTE["border"],
                                  text_color=PALETTE["text"],
                                  corner_radius=10)
        self.tab.pack(fill="both", expand=True, padx=12, pady=12)

        tabs = ["🔥 Top Findings", "Analysis", "Extracted Data", "Decoded Output", "Logs"]
        self.textboxes = {}
        for name in tabs:
            t = self.tab.add(name)
            t.columnconfigure(0, weight=1)
            t.rowconfigure(0, weight=1)
            tb = ctk.CTkTextbox(t, font=FONT_MONO,
                                fg_color=PALETTE["bg"],
                                text_color=PALETTE["text"],
                                corner_radius=8, wrap="none",
                                state="disabled")
            tb.grid(row=0, column=0, sticky="nsew", padx=4, pady=4)
            self.textboxes[name] = tb

        self.tab.set("Logs")

    # ── Helpers ───────────────────────────────

    def _write(self, tab: str, text: str, clear: bool = False):
        tb = self.textboxes[tab]
        tb.configure(state="normal")
        if clear:
            tb.delete("1.0", "end")
        tb.insert("end", text + "\n")
        tb.see("end")
        tb.configure(state="disabled")

    def _log(self, msg: str, clear: bool = False):
        ts = datetime.now().strftime("%H:%M:%S")
        self._write("Logs", f"[{ts}]  {msg}", clear)

    def _set_status(self, text: str, color: str = PALETTE["muted"]):
        self.status_lbl.configure(text=f"● {text}", text_color=color)

    def _update_progress(self, val: float):
        self.progress.set(val)
        self.update_idletasks()

    def _write_box(self, tb: ctk.CTkTextbox, text: str, clear: bool = False):
        tb.configure(state="normal")
        if clear:
            tb.delete("1.0", "end")
        tb.insert("end", text + "\n")
        tb.see("end")
        tb.configure(state="disabled")

    def _section(self, tab: str, title: str):
        border = "═" * 60
        self._write(tab, f"\n{border}")
        self._write(tab, f"  {title}")
        self._write(tab, border)

    # ── Upload ────────────────────────────────

    def _upload_file(self):
        path = filedialog.askopenfilename(
            title="Select Image / Audio / File",
            filetypes=[
                ("Supported", "*.png *.jpg *.jpeg *.bmp *.gif *.wav"),
                ("Images", "*.png *.jpg *.jpeg *.bmp *.gif *.tif *.tiff *.webp"),
                ("Audio", "*.wav"),
                ("All files", "*.*"),
            ])
        if not path:
            return
        self.file_path = path
        self._load_preview(path)
        self._load_file_info(path)
        self._log(f"[*] File loaded: {os.path.basename(path)}", clear=True)
        self._set_status("File loaded", PALETTE["success"])

    def _load_preview(self, path: str):
        try:
            img  = Image.open(path)
            img.thumbnail((190, 150))
            tk_img = ImageTk.PhotoImage(img)
            self.preview_label.configure(image=tk_img, text="")
            self.preview_label.image = tk_img
        except Exception:
            self.preview_label.configure(text="Preview\nnot available", image=None)

    def _load_file_info(self, path: str):
        try:
            size  = os.path.getsize(path)
            fname = os.path.basename(path)
            ext   = fname.lower().split('.')[-1]
            
            if ext == 'wav':
                with wave.open(path, 'rb') as w:
                    p = w.getparams()
                    dims = f"{p.framerate}Hz | {p.nchannels}ch"
                    fmt = f"WAV ({p.sampwidth*8}-bit)"
            else:
                try:
                    img   = Image.open(path)
                    dims  = f"{img.size[0]}×{img.size[1]}"
                    fmt   = img.format or "?"
                except Exception:
                    dims, fmt = "N/A", "Binary"
            info  = f"Name: {fname[:22]}\nSize: {size:,} B\nDims: {dims}\nFmt:  {fmt}"
        except Exception as e:
            info = str(e)
        self.info_box.configure(state="normal")
        self.info_box.delete("1.0", "end")
        self.info_box.insert("end", info)
        self.info_box.configure(state="disabled")

    # ── Scan Orchestrator ─────────────────────

    def _start_scan(self):
        if not self.file_path:
            messagebox.showwarning("No File", "Please upload a file first.")
            return
        if self._scan_running:
            return
        self._scan_running = True
        self.btn_scan.configure(state="disabled", text="  ⏳  Scanning...")
        threading.Thread(target=self._run_scan, daemon=True).start()

    def _run_scan(self):
        try:
            self._scan_impl()
        finally:
            self._scan_running = False
            self.after(0, lambda: self.btn_scan.configure(
                state="normal", text="  ⚡  Run Full Scan"))
            self.after(0, lambda: self._update_progress(1.0))
            self.after(0, lambda: self._set_status("Scan complete", PALETTE["success"]))

    def _scan_impl(self):
        fp    = self.file_path
        nbits = int(self.lsb_bits_var.get())

        for tb in self.textboxes.values():
            tb.configure(state="normal")
            tb.delete("1.0", "end")
            tb.configure(state="disabled")

        # collector for scoring
        all_results: list[tuple[str, str, int]] = []  # (method, text, score)
        all_flags:   list[str] = []
        is_audio = fp.lower().endswith('.wav')

        self.after(0, lambda: self._set_status("Scanning…", PALETTE["warn"]))
        self.after(0, lambda: self._log(f"[Stage 1] ── {'Audio' if is_audio else 'File'} Analysis", clear=True))

        # ── Stage 1: Info & Metadata ─────────
        self.after(0, lambda: self._update_progress(0.05))
        if is_audio:
            with wave.open(fp, 'rb') as w:
                p = w.getparams()
                meta = {"Channels": p.nchannels, "SampleRate": p.framerate, "Width": p.sampwidth, "Frames": p.nframes}
        else:
            meta = extract_metadata(fp)
            
        self.after(0, lambda: self._section("Analysis", "METADATA & FILE INFO"))
        for k, v in meta.items():
            self.after(0, lambda k=k, v=v: self._write("Analysis", f"  {k:<22}: {v}"))
            all_flags.extend(detect_flags(str(v)))
        self.after(0, lambda: self._log(f"[✓] { 'Audio' if is_audio else 'Image' } info extracted"))

        # ── Stage 2: Deep Metadata & Strings ──
        self.after(0, lambda: self._update_progress(0.12))
        self.after(0, lambda: self._log("[Stage 2] ── Deep Metadata & Strings"))
        try:
            with open(fp, "rb") as f: self.raw_bytes = f.read()
        except: self.raw_bytes = b""

        self.raw_strings = extract_strings(fp)
        patterns = detect_patterns(self.raw_strings)
        
        if not is_audio:
            d_meta = extract_deep_metadata(fp)
            for m_key, m_val in d_meta:
                all_results.append((m_key, m_val, score_text(m_val)))
                all_flags.extend(detect_flags(m_val))

        # Route raw strings: flag-hits go to main view, rest to Low Confidence
        self.after(0, lambda: self._section("Extracted Data", "LOW CONFIDENCE DATA  (raw strings)"))
        low_conf_count = 0
        for s in self.raw_strings[:120]:
            flags_s = detect_flags(s)
            sc_s = score_text(s)
            if flags_s:
                all_flags.extend(flags_s)
                self.after(0, lambda s=s: self._write("Extracted Data", f"  🚩 {s[:100]}"))
            elif sc_s >= 20:
                self.after(0, lambda s=s, sc_s=sc_s: self._write("Extracted Data", f"  [+{sc_s:2d}] {s[:100]}"))
            else:
                low_conf_count += 1
                if low_conf_count <= 40:
                    self.after(0, lambda s=s: self._write("Extracted Data", f"  ···  {s[:80]}"))

        self.after(0, lambda: self._section("Extracted Data", "DETECTED PATTERNS"))
        for cat, items in patterns.items():
            if items:
                self.after(0, lambda cat=cat: self._write("Extracted Data", f"\n  [{cat.upper()}]"))
                for item in items[:10]:
                    all_results.append((f"Pattern/{cat}", item, score_result(item)))
                    all_flags.extend(detect_flags(item))
                    self.after(0, lambda item=item: self._write("Extracted Data", f"    → {item[:120]}"))

        # ── Stage 3: LSB Extraction (Image/Audio)
        self.after(0, lambda: self._update_progress(0.30))
        self.after(0, lambda: self._log(f"[Stage 3] ── LSB Extraction (bits={nbits})"))
        self.after(0, lambda: self._section("Extracted Data", "LSB STEGANOGRAPHY"))

        if is_audio:
            a_hits = extract_audio_lsb(fp, nbits)
            for label, txt in a_hits:
                all_results.append((label, txt, score_result(txt)))
                all_flags.extend(detect_flags(txt))
                self.after(0, lambda label=label, txt=txt: self._write("Extracted Data", f"\n  [{label}]\n  {txt[:300]}"))
        else:
            lsb_hits = []
            for ch in ("R", "G", "B"):
                txt = extract_lsb(fp, ch, nbits)
                if txt:
                    lsb_hits.append((ch, txt))
                    all_results.append((f"LSB-{ch}", txt, score_result(txt)))
                    all_flags.extend(detect_flags(txt))
                    self.after(0, lambda ch=ch, txt=txt: self._write("Extracted Data", f"\n  [LSB-{ch}]\n  {txt[:300]}"))
            
            # Sub-Stage: Color Space LSB
            self.after(0, lambda: self._log("[*] Checking Color Spaces (YCbCr, HSV)..."))
            for space in ('YCbCr', 'HSV'):
                cs_hits = lsb_color_space(fp, space)
                for label, txt in cs_hits:
                    all_results.append((label, txt, score_result(txt)))
                    all_flags.extend(detect_flags(txt))
                    self.after(0, lambda label=label, txt=txt: self._write("Extracted Data", f"\n  [{label}]\n  {txt[:300]}"))

        if not is_audio and self.use_transforms.get():
            self.after(0, lambda: self._update_progress(0.45))
            self.after(0, lambda: self._log("[*] Transform variants (flip/rotate)…"))
            t_results = lsb_with_transforms(fp)
            for label, txt in t_results:
                all_results.append((f"Transform/{label}", txt, score_result(txt)))
                all_flags.extend(detect_flags(txt))
                self.after(0, lambda label=label, txt=txt: self._write("Extracted Data", f"\n  [{label}]\n  {txt[:300]}"))

        # ── Stage 4: Auto Decode Engine ─────
        self.after(0, lambda: self._update_progress(0.60))
        self.after(0, lambda: self._log("[Stage 4] ── Auto Decode Engine"))
        
        if not is_audio:
            entropy, lsb_rand = calculate_entropy(fp), lsb_randomness(fp)
            verdict, reason = smart_verdict(entropy, lsb_rand, len(lsb_hits) if 'lsb_hits' in locals() else 0)
            self.after(0, lambda: self._section("Analysis", "STEGANALYSIS"))
            self.after(0, lambda: self._write("Analysis", f"  Entropy        : {entropy} / 8.0\n  LSB Rand (R)   : {lsb_rand}%\n\n  VERDICT        : {verdict}\n{reason}"))

        pool_for_decode = [r[1] for r in all_results] + patterns["base64_candidates"] + patterns["hex_strings"]
        decoded = auto_decode(pool_for_decode, self.raw_bytes)
        self.after(0, lambda: self._section("Decoded Output", "AUTO-DECODER RESULTS"))
        for method, result in decoded:
            all_results.append((method, result, score_result(result)))
            all_flags.extend(detect_flags(result))
            self.after(0, lambda m=method, r=result: self._write("Decoded Output", f"\n  ┌─[ {m} ]\n  │  {r[:400]}\n  └──────"))

        # ── Stage 5: File Carving ────────────
        self.after(0, lambda: self._update_progress(0.85))
        self.after(0, lambda: self._log("[Stage 5] ── File Carving & Invisible Strings"))
        
        # Zero-Width Pass
        for res_idx, (method, text, _) in enumerate(list(all_results)):
            zw_hit = extract_zero_width(text)
            if zw_hit:
                all_results.append((f"ZeroWidth/{method}", zw_hit, 60))
                self.after(0, lambda method=method, zw_hit=zw_hit: self._write("Decoded Output", f"\n  🚩 [ZeroWidth in {method}]\n  {zw_hit}"))

        # ── Stage 6: Scoring & Ranking ───────
        self.after(0, lambda: self._update_progress(0.92))
        self.after(0, lambda: self._log("[Stage 6] ── Scoring & Ranking"))

        raw_pool = [(r[0], r[1]) for r in all_results] + [("Strings", s) for s in self.raw_strings]
        messages = extract_meaningful_messages(raw_pool)
        unique_flags = list(dict.fromkeys(all_flags))
        sig_level = signal_verdict(messages, len(unique_flags))

        self.after(0, lambda: self._section("🔥 Top Findings", "🔥 TOP FINDING"))
        if messages:
            best = messages[0]
            bbar = "█" * min(best["score"] // 5, 30)
            self.after(0, lambda best=best, bbar=bbar: self._write("🔥 Top Findings", f"  Text   : {best['text'][:300]}\n  Score  : {best['score']}  [{bbar}] 🚩\n  Source : {best['source']}"))
        
        self.after(0, lambda sig_level=sig_level: self._write("🔥 Top Findings", f"\n  Signal: {sig_level}"))
        self.after(0, lambda: self._section("🔥 Top Findings", "📋 LIKELY MESSAGES (top 5)"))
        for i, msg in enumerate(messages[:5], 1):
            self.after(0, lambda i=i, msg=msg: self._write("🔥 Top Findings", f"  {i}. {msg['text'][:160]} (Score: {msg['score']}) [{msg['source']}]"))

        self.after(0, lambda: self._log("[✓] ── Full scan complete ──"))
        self.after(0, lambda: self.tab.set("🔥 Top Findings"))

    # ── File Carving ──────────────────────────

    def _run_carving(self):
        if not self.file_path:
            messagebox.showwarning("No File", "Please upload a file first.")
            return
        out_dir = filedialog.askdirectory(title="Select output directory for carved files")
        if not out_dir:
            return
        self._log("[*] Starting file carving…")
        self._set_status("Carving…", PALETTE["warn"])

        def _carve():
            found = carve_embedded_files(self.file_path, out_dir)
            if found:
                self.after(0, lambda: self._section("Extracted Data", "FILE CARVING RESULTS"))
                for f in found:
                    self.after(0, lambda f=f: self._write("Extracted Data",
                        f"  [CARVED] {os.path.basename(f)}"))
                self.after(0, lambda: self._log(
                    f"[✓] File carving: {len(found)} file(s) extracted to {out_dir}"))
                self.after(0, lambda: messagebox.showinfo(
                    "File Carving", f"Extracted {len(found)} file(s) to:\n{out_dir}"))
            else:
                self.after(0, lambda: self._log("[-] File carving: no embedded files found"))
                self.after(0, lambda: messagebox.showinfo(
                    "File Carving", "No embedded files detected."))
            self.after(0, lambda: self._set_status("Idle", PALETTE["muted"]))

        threading.Thread(target=_carve, daemon=True).start()

    # ── Bit-Plane Visualization ───────────────

    def _show_bitplane(self):
        if not self.file_path:
            messagebox.showwarning("No File", "Please upload a file first.")
            return
        bit = int(self.bit_plane_var.get())
        plane_img = generate_lsb_image(self.file_path, bit)
        if plane_img is None:
            self.lsb_plane_label.configure(text="Error")
            return
        plane_img.thumbnail((190, 112))
        tk_plane = ImageTk.PhotoImage(plane_img)
        self.lsb_plane_label.configure(image=tk_plane, text="")
        self.lsb_plane_label.image = tk_plane
        self._log(f"[🔬] Bit-plane {bit} rendered")

    # ── Clear ─────────────────────────────────

    def _clear_all(self):
        self.file_path   = None
        self.raw_strings = []
        self.raw_bytes   = b""
        for tb in self.textboxes.values():
            tb.configure(state="normal")
            tb.delete("1.0", "end")
            tb.configure(state="disabled")
        self.preview_label.configure(image=None, text="No file\nloaded")
        self.lsb_plane_label.configure(image=None, text="—")
        self.info_box.configure(state="normal")
        self.info_box.delete("1.0", "end")
        self.info_box.configure(state="disabled")
        self.progress.set(0)
        self._set_status("Idle", PALETTE["muted"])
        self._log("[*] Cleared. Ready.", clear=True)


# ─────────────────────────────────────────────
# ENTRY POINT
# ─────────────────────────────────────────────

if __name__ == "__main__":
    app = StegoForge()
    app.mainloop()
