"""
Standalone fast preview MP4 generator for uncompressed 8/16-bit PIV TIFF sequences.

Guarantees:
1. Source directory is strictly READ-ONLY (never modified or written to).
2. Zero-blackbox TIFF strip extraction (no PIL/OpenCV silently rescaling 12-bit-in-16-bit data).
3. Same 1.0% - 99.7% adaptive percentile LUT stretch and libx264 H.264 parameters as
   piv_archive_pack.py's 02_preview_proxy.mp4.
4. 3-stage bounded pipeline (sequential disk reader -> parallel LUT pool -> FFmpeg stdin)
   with atomic .tmp.mp4 commit and post-encode ffprobe frame-count verification.
"""
from __future__ import annotations

import argparse
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
import json
import math
import os
from pathlib import Path
import queue
import struct
import subprocess
import sys
import threading
import time
from typing import Any

import numpy as np

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

from piv_archive_pack import (  # noqa: E402
    StderrDrainer,
    _TIFF_TYPE_SIZES,
    abort_ffmpeg_encoder,
    build_proxy_lut,
    build_proxy_scale_filter,
    emit_progress,
    estimate_true_fps,
    finish_ffmpeg_encoder,
    is_subpath,
    natural_sort_key,
    start_ffmpeg_encoder,
)


def fast_extract_tiff_pixels(raw: bytes, file_name: str) -> tuple[int, int, int, bytes | memoryview]:
    """Fast zero-SHA uncompressed grayscale TIFF pixel extractor (zero-copy LE path)."""
    file_size = len(raw)
    if file_size < 16:
        raise ValueError(f"{file_name}: file too small ({file_size} B)")

    byte_order = raw[0:2]
    if byte_order == b"II":
        endian = "<"
    elif byte_order == b"MM":
        endian = ">"
    else:
        raise ValueError(f"{file_name}: invalid TIFF byte order {byte_order!r}")

    magic, ifd_offset = struct.unpack_from(f"{endian}HI", raw, 2)
    if magic != 42:
        raise ValueError(f"{file_name}: unsupported TIFF magic {magic}")

    num_entries = struct.unpack_from(f"{endian}H", raw, ifd_offset)[0]
    tags: dict[int, tuple[int, int, bytes]] = {}
    pos = ifd_offset + 2
    wanted_tags = {256, 257, 258, 259, 273, 277, 279, 339}
    for _ in range(num_entries):
        tag_id, typ, count = struct.unpack_from(f"{endian}HHI", raw, pos)
        if tag_id in wanted_tags:
            val_or_off = raw[pos + 8 : pos + 12]
            type_sz = _TIFF_TYPE_SIZES.get(typ)
            if type_sz is not None:
                total_bytes = type_sz * count
                if total_bytes <= 4:
                    val_bytes = val_or_off[:total_bytes]
                else:
                    off = struct.unpack_from(f"{endian}I", val_or_off, 0)[0]
                    if off + total_bytes > file_size:
                        raise ValueError(f"{file_name}: tag {tag_id} out of bounds")
                    val_bytes = raw[off : off + total_bytes]
                tags[tag_id] = (typ, count, val_bytes)
        pos += 12

    def _read_ints(tag_id: int, default: list[int] | None = None) -> list[int]:
        if tag_id not in tags:
            if default is not None:
                return default
            raise ValueError(f"{file_name}: missing required TIFF tag {tag_id}")
        typ, count, vb = tags[tag_id]
        fmt_char = {1: "B", 3: "H", 4: "I"}.get(typ)
        if fmt_char is None:
            raise ValueError(f"{file_name}: unexpected integer tag {tag_id} type {typ}")
        return list(struct.unpack_from(f"{endian}{count}{fmt_char}", vb, 0))

    width = _read_ints(256)[0]
    height = _read_ints(257)[0]
    bps_list = _read_ints(258)
    compression = _read_ints(259, [1])[0]
    samples_per_pixel = _read_ints(277, [1])[0]
    sample_format = _read_ints(339, [1])[0]
    strip_offsets = _read_ints(273)
    strip_counts = _read_ints(279)

    if compression != 1:
        raise ValueError(f"{file_name}: compressed TIFF (Compression={compression}) not supported")
    if samples_per_pixel != 1 or len(bps_list) != 1:
        raise ValueError(f"{file_name}: expected single-channel grayscale")
    bps = bps_list[0]
    if bps not in (8, 16):
        raise ValueError(f"{file_name}: unsupported BitsPerSample={bps}")
    if sample_format != 1:
        raise ValueError(f"{file_name}: unsupported SampleFormat={sample_format}")
    if len(strip_offsets) != len(strip_counts) or not strip_offsets:
        raise ValueError(f"{file_name}: invalid strip table")

    expected_pixel_bytes = width * height * (bps // 8)
    if sum(strip_counts) != expected_pixel_bytes:
        raise ValueError(f"{file_name}: strip byte count mismatch")

    first_off = strip_offsets[0]
    cursor = first_off
    for off, cnt in zip(strip_offsets, strip_counts):
        if off != cursor:
            raise ValueError(f"{file_name}: non-contiguous TIFF strips")
        cursor += cnt
    last_end = cursor
    if last_end > file_size:
        raise ValueError(f"{file_name}: pixel strips exceed file size")

    if bps == 16 and endian == ">":
        pixels: bytes | memoryview = np.frombuffer(memoryview(raw)[first_off:last_end], dtype=">u2").astype("<u2").tobytes()
    else:
        pixels = memoryview(raw)[first_off:last_end]

    return width, height, bps, pixels


def scan_tiffs_sorted(src_dir: Path) -> list[Path]:
    paths: list[Path] = []
    with os.scandir(src_dir) as it:
        for entry in it:
            if entry.is_file(follow_symlinks=False):
                low = entry.name.lower()
                if low.endswith(".tif") or low.endswith(".tiff"):
                    paths.append(Path(entry.path))
    paths.sort(key=natural_sort_key)
    return paths


def compute_lut_bounds_fast(paths: list[Path], bps: int) -> tuple[float, float]:
    dtype = "<u2" if bps == 16 else "u1"
    n = len(paths)
    picks = sorted(set([0, n // 4, n // 2, (3 * n) // 4, n - 1]))
    los: list[float] = []
    his: list[float] = []
    for idx in picks:
        raw = paths[idx].read_bytes()
        _, _, _, pixels = fast_extract_tiff_pixels(raw, paths[idx].name)
        arr = np.frombuffer(pixels, dtype=dtype)
        lo, hi = np.percentile(arr, [1.0, 99.7])
        los.append(float(lo))
        his.append(float(hi))
    lo_val = float(np.median(los))
    hi_val = float(np.median(his))
    if hi_val <= lo_val + 1.0:
        hi_val = lo_val + (4095.0 if bps == 16 else 255.0)
    return lo_val, hi_val


def probe_mp4(mp4_path: Path) -> dict[str, Any]:
    cmd = [
        "ffprobe", "-v", "error",
        "-count_frames",
        "-select_streams", "v:0",
        "-show_entries", "stream=codec_name,width,height,pix_fmt,avg_frame_rate,nb_read_frames:format=duration,size",
        "-of", "json",
        str(mp4_path),
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    return json.loads(res.stdout)


def _prepare_lut_frame(
    raw: bytes,
    file_name: str,
    width: int,
    height: int,
    bps: int,
    pixel_dtype: str,
    proxy_lut: np.ndarray,
    abort_event: threading.Event,
) -> np.ndarray:
    if abort_event.is_set():
        raise RuntimeError("Aborted")
    w, h, b, pixels = fast_extract_tiff_pixels(raw, file_name)
    if w != width or h != height or b != bps:
        raise ValueError(f"Geometry/BPS mismatch at {file_name}: {w}x{h} {b}-bit != {width}x{height} {bps}-bit")
    arr = np.frombuffer(pixels, dtype=pixel_dtype)
    return proxy_lut[arr]


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate standalone H.264 preview MP4 from uncompressed PIV TIFFs.")
    parser.add_argument("--src", required=True, help="Read-only source folder containing uncompressed .tif/.tiff files")
    parser.add_argument("--out", required=True, help="Output .mp4 file path (must NOT be inside --src)")
    parser.add_argument("--step", type=int, default=1, help="Frame sampling step (e.g., 6 = every 6th frame; default 1)")
    parser.add_argument("--fps", type=float, default=0.0, help="Output playback FPS (<=0 uses detected true FPS)")
    parser.add_argument("--max-dim", type=int, default=1280, help="Max output dimension in pixels (default 1280)")
    parser.add_argument("--crf", type=int, default=24, help="libx264 CRF quality (default 24)")
    parser.add_argument(
        "--preset",
        default="fast",
        choices=["ultrafast", "superfast", "veryfast", "faster", "fast", "medium", "slow", "slower", "veryslow"],
        help="libx264 preset (default fast)",
    )
    parser.add_argument("--gop", type=int, default=30, help="Keyframe interval GOP (default 30)")
    parser.add_argument("--prep-workers", type=int, default=4, help="Parallel TIFF->LUT worker threads (default 4)")
    parser.add_argument("--x264-threads", type=int, default=8, help="FFmpeg libx264 thread cap (default 8)")
    parser.add_argument("--progress-every", type=int, default=500, help="Progress print interval in frames")
    parser.add_argument("--overwrite", action="store_true", help="Allow overwriting an existing output .mp4 file")
    parser.add_argument("--emit-progress", action="store_true", help="Emit structured @@PROGRESS JSON lines")
    args = parser.parse_args()

    raw_src = Path(args.src)
    raw_out = Path(args.out)
    if raw_out.is_symlink() or raw_out.parent.is_symlink():
        raise SystemExit(f"Refusing to write to symlink output or symlink parent directory: {raw_out}")

    src_dir = raw_src.resolve()
    out_mp4 = raw_out.resolve()
    if not src_dir.is_dir():
        raise SystemExit(f"Source directory does not exist: {src_dir}")
    if out_mp4.suffix.lower() != ".mp4":
        raise SystemExit(f"Output path must end with .mp4: {out_mp4}")
    if is_subpath(out_mp4, src_dir) or is_subpath(src_dir, out_mp4) or is_subpath(out_mp4.parent, src_dir):
        raise SystemExit(f"Refusing to write inside source directory: out={out_mp4}, src={src_dir}")
    if out_mp4.parent == Path(out_mp4.parent.anchor):
        raise SystemExit(f"Refusing to write directly to drive root: {out_mp4}")
    if out_mp4.exists():
        if out_mp4.is_dir():
            raise SystemExit(f"Refusing to overwrite directory: {out_mp4}")
        if not args.overwrite:
            raise SystemExit(f"Output MP4 already exists (pass --overwrite to replace): {out_mp4}")
    if not (1 <= args.step <= 10000):
        raise SystemExit(f"--step must be in 1..10000, got {args.step}")
    if not math.isfinite(args.fps) or args.fps < 0 or args.fps > 240:
        raise SystemExit(f"--fps must be a finite number in 0..240 (0=auto), got {args.fps}")
    if not (128 <= args.max_dim <= 8192):
        raise SystemExit(f"--max-dim must be in 128..8192, got {args.max_dim}")
    if not (0 <= args.crf <= 51):
        raise SystemExit(f"--crf must be in 0..51, got {args.crf}")
    if not (1 <= args.gop <= 600):
        raise SystemExit(f"--gop must be in 1..600, got {args.gop}")
    prep_workers = max(1, min(16, int(args.prep_workers)))
    x264_threads = max(1, min(64, int(args.x264_threads)))

    out_mp4.parent.mkdir(parents=True, exist_ok=True)
    pid = os.getpid()
    tmp_mp4 = out_mp4.with_name(f".{out_mp4.stem}.{pid}.tmp.mp4")
    log_path = out_mp4.with_name(f".{out_mp4.stem}.{pid}.ffmpeg.log")

    t_start = time.perf_counter()
    print(f"[MP4 Preview] Scanning source (read-only): {src_dir}", flush=True)
    emit_progress(args.emit_progress, {"phase": "scanning", "done": 0, "total": 0})
    all_paths = scan_tiffs_sorted(src_dir)
    if not all_paths:
        raise SystemExit(f"No .tif/.tiff files found in {src_dir}")

    selected_paths = all_paths[:: args.step]
    total_all = len(all_paths)
    total_sel = len(selected_paths)

    emit_progress(args.emit_progress, {
        "phase": "analyzing",
        "done": 0,
        "total": total_sel,
        "source_frames": total_all,
    })
    true_fps, fps_src = estimate_true_fps(all_paths)
    out_fps = args.fps if args.fps > 0 else true_fps

    raw0 = selected_paths[0].read_bytes()
    width, height, bps, _ = fast_extract_tiff_pixels(raw0, selected_paths[0].name)
    del raw0
    pixel_dtype = "<u2" if bps == 16 else "u1"

    lo, hi = compute_lut_bounds_fast(selected_paths, bps)
    proxy_lut = build_proxy_lut(bps, lo, hi)
    scale_filter = build_proxy_scale_filter(args.max_dim)
    eff_progress_every = max(1, min(args.progress_every, max(1, total_sel // 40)))

    speedup = (out_fps / (true_fps / args.step)) if true_fps > 0 else 1.0
    print(f"  Source frames: {total_all} -> Selected: {total_sel} (step={args.step})", flush=True)
    print(f"  Geometry: {width}x{height} {bps}-bit | True FPS: {true_fps:.4f} Hz ({fps_src})", flush=True)
    print(
        f"  Output: {out_mp4} | max_dim={args.max_dim}, crf={args.crf}, preset={args.preset}, "
        f"fps={out_fps:.4f} (~{total_sel / out_fps:.1f}s video, {speedup:.1f}x real-time)",
        flush=True,
    )
    print(f"  LUT stretch [1.0%, 99.7%]: [{lo:.1f}, {hi:.1f}] -> [0, 255]", flush=True)
    emit_progress(args.emit_progress, {
        "phase": "encoding",
        "done": 0,
        "total": total_sel,
        "source_frames": total_all,
        "fps": 0.0,
        "eta_sec": 0.0,
        "true_fps": round(true_fps, 4),
        "out_fps": round(out_fps, 4),
        "lut_lo": round(lo, 1),
        "lut_hi": round(hi, 1),
    })

    cmd = [
        "ffmpeg", "-y", "-v", "error",
        "-f", "rawvideo", "-pix_fmt", "gray",
        "-s", f"{width}x{height}", "-r", f"{out_fps:.6f}",
        "-i", "pipe:0",
        "-vf", scale_filter,
        "-c:v", "libx264", "-preset", args.preset, "-crf", str(args.crf),
        "-g", str(args.gop), "-keyint_min", str(args.gop),
        "-threads", str(x264_threads),
        "-pix_fmt", "yuv420p", "-movflags", "+faststart",
        "-f", "mp4", str(tmp_mp4),
    ]

    abort_event = threading.Event()
    reader_exc: list[BaseException] = []
    raw_q: queue.Queue[tuple[int, str, bytes] | None] = queue.Queue(maxsize=4)

    def _reader() -> None:
        try:
            for idx_r, p in enumerate(selected_paths):
                if abort_event.is_set():
                    return
                with p.open("rb") as fh:
                    raw = fh.read()
                item = (idx_r, p.name, raw)
                while not abort_event.is_set():
                    try:
                        raw_q.put(item, timeout=0.15)
                        break
                    except queue.Full:
                        continue
            while not abort_event.is_set():
                try:
                    raw_q.put(None, timeout=0.15)
                    break
                except queue.Full:
                    continue
        except BaseException as exc:
            reader_exc.append(exc)
            abort_event.set()

    enc_proc, enc_drainer = start_ffmpeg_encoder(cmd, log_path)
    reader_thread = threading.Thread(target=_reader, name="tiff_reader", daemon=True)
    pool = ThreadPoolExecutor(max_workers=prep_workers)
    inflight: deque[Future[np.ndarray]] = deque()
    max_inflight = max(2, prep_workers * 2)

    t_enc = time.perf_counter()
    written = 0
    try:
        reader_thread.start()
        assert enc_proc.stdin is not None
        eof_seen = False

        def _consume_one() -> None:
            nonlocal written
            img8 = inflight.popleft().result()
            enc_proc.stdin.write(memoryview(img8))
            written += 1
            if written % eff_progress_every == 0 or written == total_sel:
                el = max(0.05, time.perf_counter() - t_enc)
                fps_now = written / el
                eta = (total_sel - written) / fps_now if fps_now > 0 else 0.0
                print(
                    f"  Encoded {written}/{total_sel} ({written / total_sel * 100:.1f}%) | "
                    f"{fps_now:.2f} fps | ETA {eta:.0f}s",
                    flush=True,
                )
                emit_progress(args.emit_progress, {
                    "phase": "encoding",
                    "done": written,
                    "total": total_sel,
                    "source_frames": total_all,
                    "fps": round(fps_now, 2),
                    "eta_sec": round(eta, 1),
                    "true_fps": round(true_fps, 4),
                    "out_fps": round(out_fps, 4),
                })

        while not eof_seen or inflight:
            if reader_exc:
                raise reader_exc[0]
            while not eof_seen and len(inflight) < max_inflight:
                try:
                    item = raw_q.get_nowait() if inflight else raw_q.get(timeout=0.15)
                except queue.Empty:
                    if reader_exc:
                        raise reader_exc[0]
                    if not reader_thread.is_alive():
                        raise RuntimeError("Reader thread terminated unexpectedly")
                    if inflight:
                        break
                    continue
                if item is None:
                    eof_seen = True
                    break
                _, fname, raw_bytes = item
                fut = pool.submit(
                    _prepare_lut_frame,
                    raw_bytes,
                    fname,
                    width,
                    height,
                    bps,
                    pixel_dtype,
                    proxy_lut,
                    abort_event,
                )
                inflight.append(fut)
            if inflight:
                _consume_one()

        if reader_exc:
            raise reader_exc[0]
        if written != total_sel:
            raise RuntimeError(f"Frame count mismatch: wrote {written} != expected {total_sel}")

        finish_ffmpeg_encoder(enc_proc, enc_drainer, "standalone_mp4")
        enc_dt = time.perf_counter() - t_enc
        print(f"  Encoding finished in {enc_dt:.1f}s ({total_sel / max(0.05, enc_dt):.2f} fps). Verifying with ffprobe...", flush=True)
        emit_progress(args.emit_progress, {
            "phase": "verifying",
            "done": total_sel,
            "total": total_sel,
            "source_frames": total_all,
            "fps": round(total_sel / max(0.05, enc_dt), 2),
            "eta_sec": 0.0,
            "true_fps": round(true_fps, 4),
            "out_fps": round(out_fps, 4),
        })
        # Verify temp file BEFORE atomic commit so corrupt/incomplete output never clobbers out_mp4
        info = probe_mp4(tmp_mp4)
        st = info["streams"][0]
        fmt = info["format"]
        nb_read = int(st.get("nb_read_frames", -1))
        if nb_read != total_sel:
            raise RuntimeError(f"ffprobe frame count mismatch: got {nb_read} != expected {total_sel}")
        if raw_out.is_symlink():
            raise RuntimeError(f"Refusing to commit to symlink path: {raw_out}")
        os.replace(tmp_mp4, out_mp4)
        log_path.unlink(missing_ok=True)
    except BaseException as exc:
        abort_event.set()
        abort_ffmpeg_encoder(enc_proc, enc_drainer)
        while True:
            try:
                raw_q.get_nowait()
            except queue.Empty:
                break
        if reader_thread.is_alive():
            reader_thread.join(timeout=5)
        pool.shutdown(wait=True, cancel_futures=True)
        tmp_mp4.unlink(missing_ok=True)
        log_path.unlink(missing_ok=True)
        if reader_exc and isinstance(exc, RuntimeError) and str(exc) == "Aborted":
            raise reader_exc[0] from exc
        raise
    else:
        if reader_thread.is_alive():
            reader_thread.join(timeout=5)
        pool.shutdown(wait=True)

    size_mib = int(fmt["size"]) / (1024 ** 2)
    dur_sec = float(fmt["duration"])
    total_dt = time.perf_counter() - t_start
    emit_progress(args.emit_progress, {
        "phase": "done",
        "done": total_sel,
        "total": total_sel,
        "source_frames": total_all,
        "fps": round(total_sel / max(0.05, enc_dt), 2),
        "eta_sec": 0.0,
        "true_fps": round(true_fps, 4),
        "out_fps": round(out_fps, 4),
        "size_mib": round(size_mib, 2),
        "duration_sec": round(dur_sec, 2),
        "out_width": int(st["width"]),
        "out_height": int(st["height"]),
        "out_file": str(out_mp4),
    })
    print(
        f"[DONE - VERIFIED] {out_mp4}\n"
        f"  Codec: {st['codec_name']} ({st['pix_fmt']}) | Resolution: {st['width']}x{st['height']} | "
        f"Frames: {nb_read}/{total_sel} | Duration: {dur_sec:.2f}s @ {out_fps:.4f} fps\n"
        f"  File size: {size_mib:.2f} MiB | Total elapsed: {total_dt:.1f}s",
        flush=True,
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
