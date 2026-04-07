# ⚙️ StegoForge — Advanced Steganography Attack Engine

**StegoForge** is a pro-grade, hackathon-ready steganography extraction and analysis utility. Designed for CTFs and cybersecurity forensics, it acts as an intelligent "Hidden Message Finder" by automatically applying multiple extraction techniques and ranking the results based on signal-to-noise probability.

![Version](https://img.shields.io/badge/Version-4.0%20Ultimate%20Edition-5865f2?style=for-the-badge)
![Python](https://img.shields.io/badge/Python-3.10+-eb459e?style=for-the-badge)
![UI](https://img.shields.io/badge/UI-CustomTkinter-57f287?style=for-the-badge)

---

## 🔥 Key Technical Features

### 1. 🧠 Intelligent Scoring Engine
Unlike standard tools that just dump raw data, StegoForge uses a **Weighted Scoring Engine** to analyze every extracted string. 
- **Flag Detection**: Instant identification of `flag{...}`, `ctf{...}`, and `hack{...}` patterns.
- **Structure Analysis**: Rewards data formatted as `snake_case`, `kebab-case`, or valid base64/hex candidates.
- **Entropy & Noise Penalties**: Penalizes high-entropy, non-printable junk and rewards English readability.

### 2. 🎵 Audio Steganography (WAV)
New in v4, the engine can deep-scan uncompressed **WAV** files.
- Extracts LSB data from individual audio channels (8-bit and 16-bit PCM).
- Orchestrated scan to find hidden messages within audio samples.

### 3. 🕵️ Zero-Width "Invisible" Detection
Automatically detects and decodes **Unicode Zero-Width** characters (`ZWSP`, `ZWNJ`, `ZWJ`, etc.).
- Scans every string found in metadata, strings, and LSB results.
- Attempts binary "Best-Guess" decoding to reveal messages hidden in plain text.

### 4. 🎨 Advanced Image Analysis
- **Color Space Swapping**: Runs LSB scans on `YCbCr` (Luminance/Chroma) and `HSV` channels.
- **Deep Metadata Extraction**: Harvests raw `XMP`, `IPTC`, and `ICC` profile blocks.
- **Bit-Plane Visualization**: Real-time rendering of individual bit planes (0-3) for visual steganography detection.
- **Transform Variants**: Automatically checks flipped, rotated, and mirrored versions of the target image.

### 5. 🗂 Robust File Carving
Integrated signature-based carving for embedded `ZIP`, `PNG`, `JPG`, `PDF`, and `BMP` files within a target.

---

## 🚀 How to Use

1. **Clone the repository**:
   ```bash
   git clone https://github.com/your-username/stegoforge.git
   cd stegoforge
   ```

2. **Run the tool**:
   ```bash
   python stegoforge.py
   ```
   *(Note: The tool automatically installs missing dependencies like `customtkinter` and `Pillow` on first run.)*

3. **Attack Flow**:
   - Click **📂 Upload File** to load an image or WAV.
   - Adjust **LSB Bits** if needed.
   - Hit **⚡ Run Full Scan**.
   - Check the **🔥 Top Findings** tab for the most likely messages.

---

## 🛠 Tech Stack
- **Backend**: Python 3.10+
- **GUI Framework**: CustomTkinter (Modern, dark-themed UI)
- **Image Processing**: Pillow
- **Audio Processing**: Standard `wave` & `array` libraries (Dependency-free)

---

## ⚖️ License
This tool is for educational purposes and CTF use only. Use it responsibly.
