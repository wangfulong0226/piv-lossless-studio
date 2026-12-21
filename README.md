# PIV Lossless Studio

**100% Bit-Exact Lossless Video Archiving, Instant Playback, and On-Demand TIFF Extraction for High-Speed PIV Image Sequences**

[中文说明 (README_CN.md)](README_CN.md)

PIV experiments with high-speed scientific cameras (e.g., PCO / Photron / Phantom 12-bit/16-bit uncompressed TIFFs) routinely generate hundreds of gigabytes to terabytes of raw images per run. Traditional `7-Zip` archiving is slow, achieves lower compression on 16-bit noisy scientific frames, and cannot be previewed without full extraction.

**PIV Lossless Studio** replaces `7-Zip` with a **zero-trust, bit-exact FFV1 v3 archival pipeline** paired with a zero-dependency local Web GUI:

- **100% Byte-Exact Reversibility (`SHA-256` identical)**: Parses raw uncompressed TIFF pixels directly (no black-box imaging decoders), encodes pixel payloads losslessly with `FFV1 v3` (`gray16le`, `-g 1 -slices 16 -slicecrc 1`), and stores per-frame TIFF header/footer binary diffs (`tiff_headers.bin.z`) + camera sidecars (`.tif.rec`). Every extracted `.tif` matches the original raw file down to the exact `SHA-256` digest and modification timestamp.
- **Smaller & Much Faster than 7-Zip**: On real `2560 × 2560` 16-bit (`pco.panda 26`, 12-bit right-aligned) PIV sequences, FFV1 v3 achieves **~38–40.5% of raw size** (beating 7-Zip `-mx=5` at `45.0%` and `-mx=9` at `44.7%`) while running **~6×–10× faster** per lane.
- **Smooth Decoupled Video Preview (`02_preview_proxy.mp4`)**: Generates a single-file, 65,536-entry LUT contrast-stretched 8-bit H.264 preview (`1280px`, keyframe every 5 s) in the same read pass — playable smoothly at 16× scrubbing on any laptop, tablet, or phone.
- **Zero-Trust Verification**: Automatically runs FFV1 slice-CRC decoding, per-frame pixel `SHA-256` verification, strict EOF check, sample full-TIFF byte-exact reconstruction verification, and emits a cold-storage `05_SHA256SUMS.txt` manifest.
- **Camera Timing Audit**: Auto-parses PCO private `Tag 50495` millisecond timestamps and hardware BCD frame counters to compute exact acquisition FPS and detect hardware dropped frames.
- **Zero-Dependency Local Desktop Web GUI**:
  - Strictly bound to `127.0.0.1` with per-session 256-bit CSRF token, `Host`/`Origin` enforcement, and bidirectional path guards (raw source directories are **strictly read-only**).
  - Multi-folder batch queue (`1–32` configurable parallel lanes), optional per-folder multi-process sharding with lossless `-c copy` concat, **per-task OS-level Pause / Resume (progress preserved) / Stop**, and **live mid-run folder enqueueing**.
  - Built-in Module 2 for **O(1) SHA-256-locked fast-seek TIFF extraction** (ready for MATLAB / PIVlab / DaVis) and **6-step cold-storage verification**.
  - Daylight / Darkroom dual theme, real-time 3-phase ETA (encode + verify + SHA-256 manifest), and Python streaming API (`PivArchiveReader`) for direct GPU/Python PIV without extracting to disk.

---

## Benchmark Summary (Real `2560 × 2560` 16-bit PIV Sequence)

*100-frame benchmark (`1,252.07 MiB` raw) & full 9,141-frame validation (`114,451.57 MiB` raw, `pco.panda 26`):*

| Method | Output Size | Ratio vs. Raw | Bit-Exact Original TIFF Restore | Video Preview |
| :--- | :---: | :---: | :---: | :---: |
| **PIV Lossless Studio (`FFV1 v3 gray16le` + Proxy + Headers)** | **43.5 GiB + 0.63 GiB proxy** *(9,141 frames)* | **38.0% – 40.5%** | **100% SHA-256 Byte-Exact** | Single-file H.264 MP4 (16× scrub) |
| 7-Zip LZMA2 (`-mx=5`, default) | 563.92 MiB *(100 frames)* | 45.04% | 100% | Not playable |
| 7-Zip LZMA2 (`-mx=9`, ultra) | 559.67 MiB *(100 frames)* | 44.70% | 100% | Not playable |

---

## Quick Start (Windows 10 / 11)

### 1. Prerequisites (One-Click Installer)
Only **Python 3.10+** (with `numpy` & standard `tkinter`) and **FFmpeg ≥ 5.1** (`ffmpeg` + `ffprobe` with `ffv1` & `libx264`) are required — no web frameworks, no OpenCV, no admin rights, no GPU required.

Double-click:
```text
安装_前置环境.bat
```
It automatically checks your environment and installs only what is missing (user-scope Python 3.12 via `winget`, `numpy` with mirror fallback, and `Gyan.FFmpeg`) without modifying existing packages or system services.

*(Air-gapped / offline PCs: drop `ffmpeg.exe` and `ffprobe.exe` into a `bin/` subfolder inside this repository — both scripts detect it automatically.)*

### 2. Launch the Desktop Web GUI
Double-click:
```text
启动_PIV_Lossless_Studio.bat
```
Your default browser will open `http://127.0.0.1:8765/` automatically.

---

## Command-Line & Python API Usage (Windows / Linux / macOS)

### Archive a Raw PIV Folder
```bash
python piv_archive_pack.py \
  --src "/path/to/raw_piv_tiffs" \
  --out "/path/to/archives/Exp01.piv_archive"
```
Optional flags:
- `--chunk-frames 21600 --resume`: split long multi-hour runs into resumable hourly master chunks (preview MP4 is still merged into a single file).
- `--intra-workers 4`: read-only frame-range sharding across 4 parallel FFmpeg pipelines + lossless `-c copy` merge (recommended for fast NVMe SSD targets; keep `1` for slow external HDDs).

### Cold-Storage 6-Step Integrity Audit
```bash
python piv_archive_read.py verify --archive "/path/to/archives/Exp01.piv_archive"
```

### On-Demand Byte-Exact TIFF Extraction (for MATLAB / PIVlab / DaVis)
```bash
python piv_archive_read.py extract \
  --archive "/path/to/archives/Exp01.piv_archive" \
  --start 0 --end 1000 \
  --out "/path/to/temp_tiffs"
```

### Zero-Disk-Extraction Python Streaming API
```python
from piv_archive_read import PivArchiveReader

reader = PivArchiveReader("/path/to/archives/Exp01.piv_archive")
for idx, img_u16 in reader.iter_frames(start=0, end=100):
    # img_u16 is a 2D numpy uint16/uint8 array identical to the original TIFF pixels
    ...
```

---

## Archive Directory Layout

```text
Exp01.piv_archive/
├── 01_master_lossless.ffv1.mkv     # Lossless FFV1 v3 master (gray16le, -g 1, slicecrc=1)
├── 02_preview_proxy.mp4            # Single-file 8-bit H.264 LUT-stretched preview
├── 03_metadata/
│   ├── dataset_info.json           # Geometry, FPS, PCO timing audit, checksum metadata
│   ├── frames_metadata.csv.gz      # Per-frame filename, mtime, timestamps, BCD, SHA-256
│   ├── tiff_headers.bin.z          # Compressed binary diffs for 100% byte-exact TIFF rebuild
│   └── extra_files/                # Preserved sidecars (e.g. .tif.rec)
├── 04_verify_checksums.json        # Machine-readable VERIFIED_PASS certificate
└── 05_SHA256SUMS.txt               # Standard cold-storage SHA-256 manifest
```

---

## License

Released under the [MIT License](LICENSE).
