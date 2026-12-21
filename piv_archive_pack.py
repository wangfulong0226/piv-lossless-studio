"""
Production-grade bit-exact lossless archival packer for uncompressed PIV TIFF sequences.

Key guarantees:
1. Source directory is strictly READ-ONLY (never modified or written to).
2. Bidirectional path guards refuse writing inside source, refuse source inside output, refuse drive roots,
   and --overwrite refuses wiping non-archive directories.
3. Zero-blackbox raw TIFF parser extracts uncompressed pixel bytes and non-pixel header/footer bytes directly.
4. Full file-level reversibility: saves TIFF header template + compressed per-frame binary diffs + sidecar
   files (.tif.rec, etc.), enabling 100% SHA-256 byte-exact reconstruction of every original .tif file.
5. Safe intra-folder parallel encoding (`--intra-workers K`): disjoint read-only frame slices -> independent
   FFmpeg pipelines -> lossless `-c copy` stream concat -> full zero-trust CRC + per-frame pixel SHA-256 +
   strict EOF + concat-boundary full TIFF reconstruction check before atomic commit.
6. Crash-safe finalization: preserves `03_metadata/parts/` via hard-link until `05_SHA256SUMS.txt` is written.
"""
from __future__ import annotations

import argparse
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor, as_completed
import csv
import datetime
import gzip
import hashlib
import json
import os
import platform
import queue
import re
import shutil
import struct
import subprocess
import sys
import threading
import time
import zlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any, BinaryIO

import numpy as np

_THIS_DIR = str(Path(__file__).resolve().parent)
if _THIS_DIR not in sys.path:
    sys.path.insert(0, _THIS_DIR)

_TIFF_TYPE_SIZES = {
    1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1,
    7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8,
}
_NATURAL_RE = re.compile(r"(\d+)")
_PROGRESS_LOCK = threading.Lock()


def safe_print(msg: str) -> None:
    with _PROGRESS_LOCK:
        print(msg, flush=True)


def emit_progress(enabled: bool, payload: dict[str, Any]) -> None:
    if not enabled:
        return
    with _PROGRESS_LOCK:
        print("@@PROGRESS " + json.dumps(payload, ensure_ascii=False), flush=True)


def natural_sort_key(path: Path) -> list[Any]:
    return [int(tok) if tok.isdigit() else tok.lower() for tok in _NATURAL_RE.split(path.name)]


def is_subpath(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def is_safe_archive_dir_for_overwrite(out_dir: Path) -> bool:
    """Only allow --overwrite to wipe an empty directory or a directory that strictly looks like a PIV archive."""
    if not out_dir.exists():
        return True
    entries = list(out_dir.iterdir())
    if not entries:
        return True
    allowed_names = {
        "01_master_lossless.ffv1.mkv",
        "01_master_playlist.m3u",
        "02_preview_proxy.mp4",
        "03_metadata",
        "04_verify_checksums.json",
        "05_SHA256SUMS.txt",
    }
    for e in entries:
        n = e.name
        if n in allowed_names:
            continue
        if n.startswith("01_master_part") and (n.endswith(".ffv1.mkv") or ".tmp" in n):
            continue
        if n.endswith(".tmp") or n.endswith(".tmp.mkv") or n.endswith(".tmp.mp4") or n.endswith(".concat.txt"):
            continue
        return False
    return True


def sha256_file_streaming(
    path: Path,
    chunk_size: int = 1024 * 1024,
    on_bytes: Any = None,
) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            h.update(buf)
            if on_bytes is not None:
                on_bytes(len(buf))
    return h.hexdigest()


def atomic_write_json(path: Path, payload: dict[str, Any]) -> None:
    tmp = path.with_suffix(path.suffix + ".tmp")
    tmp.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")
    os.replace(tmp, path)


def link_or_copy(src: Path, dst: Path) -> None:
    """Prefer zero-extra-space hard link so parts/ stays intact until final SHA256SUMS succeeds."""
    dst.unlink(missing_ok=True)
    try:
        os.link(src, dst)
    except OSError:
        shutil.copy2(src, dst)


def get_ffmpeg_version_line() -> str:
    try:
        res = subprocess.run(["ffmpeg", "-version"], capture_output=True, text=True, check=True)
        return res.stdout.splitlines()[0].strip() if res.stdout else "unknown"
    except Exception:
        return "unknown"


@dataclass
class RawTiffFrame:
    width: int
    height: int
    bits_per_sample: int
    endian: str
    pixel_bytes: bytes | memoryview
    pre_bytes: bytes
    post_bytes: bytes
    file_size: int
    file_mtime: float
    file_sha256: str
    pixel_sha256: str
    pco_tag_raw: bytes | None
    pco_timestamp_iso: str | None
    pco_timestamp_epoch: float | None
    pco_bcd_frame: int | None
    pco_temp_raw: int | None


def _decode_bcd_uint16(val: int) -> int | None:
    d3 = (val >> 12) & 0xF
    d2 = (val >> 8) & 0xF
    d1 = (val >> 4) & 0xF
    d0 = val & 0xF
    if max(d3, d2, d1, d0) > 9:
        return None
    return d3 * 1000 + d2 * 100 + d1 * 10 + d0


def parse_pco_tag_50495(raw: bytes | None) -> tuple[str | None, float | None, int | None, int | None]:
    if not raw or len(raw) < 340:
        return None, None, None, None
    try:
        u16 = struct.unpack_from(f"<{len(raw) // 2}H", raw, 0)
        year, month, _dow, day, hour, minute, sec, ms = u16[1:9]
        ts_iso: str | None = None
        ts_epoch: float | None = None
        if 1990 <= year <= 2100 and 1 <= month <= 12 and 1 <= day <= 31 and hour < 24 and minute < 60 and sec < 60 and ms < 1000:
            dt = datetime.datetime(year, month, day, hour, minute, sec, ms * 1000, tzinfo=datetime.timezone.utc)
            ts_iso = dt.strftime("%Y-%m-%d %H:%M:%S.") + f"{ms:03d}"
            ts_epoch = dt.timestamp()
        bcd_frame: int | None = None
        temp_raw: int | None = None
        if len(u16) > 166:
            lo = _decode_bcd_uint16(u16[161])
            hi = _decode_bcd_uint16(u16[162])
            if lo is not None and hi is not None:
                bcd_frame = hi * 10000 + lo
            temp_raw = int(u16[166])
        return ts_iso, ts_epoch, bcd_frame, temp_raw
    except Exception:
        return None, None, None, None


def parse_uncompressed_tiff_bytes(raw: bytes, file_name: str, file_mtime: float) -> RawTiffFrame:
    """Strictly parse a single-page uncompressed grayscale TIFF directly from raw bytes (zero-copy LE path)."""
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
        raise ValueError(f"{file_name}: unsupported TIFF magic {magic} (BigTIFF 43 not supported)")

    num_entries = struct.unpack_from(f"{endian}H", raw, ifd_offset)[0]
    tags: dict[int, tuple[int, int, bytes]] = {}
    pos = ifd_offset + 2
    for _ in range(num_entries):
        tag_id, typ, count = struct.unpack_from(f"{endian}HHI", raw, pos)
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

    next_ifd = struct.unpack_from(f"{endian}I", raw, pos)[0]
    if next_ifd != 0:
        raise ValueError(f"{file_name}: multi-page TIFF (next_ifd={next_ifd}) not supported")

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
        raise ValueError(f"{file_name}: compressed TIFF (Compression={compression}) not supported; expected uncompressed (1)")
    if samples_per_pixel != 1 or len(bps_list) != 1:
        raise ValueError(f"{file_name}: expected single-channel grayscale, got SamplesPerPixel={samples_per_pixel}, BPS={bps_list}")
    bps = bps_list[0]
    if bps not in (8, 16):
        raise ValueError(f"{file_name}: unsupported BitsPerSample={bps} (supported: 8, 16)")
    if sample_format != 1:
        raise ValueError(f"{file_name}: unsupported SampleFormat={sample_format} (expected unsigned int = 1)")
    if len(strip_offsets) != len(strip_counts) or not strip_offsets:
        raise ValueError(f"{file_name}: invalid strip table")

    expected_pixel_bytes = width * height * (bps // 8)
    if sum(strip_counts) != expected_pixel_bytes:
        raise ValueError(f"{file_name}: strip byte count sum {sum(strip_counts)} != expected {expected_pixel_bytes}")

    first_off = strip_offsets[0]
    cursor = first_off
    for off, cnt in zip(strip_offsets, strip_counts):
        if off != cursor:
            raise ValueError(f"{file_name}: non-contiguous TIFF strips (expected offset {cursor}, got {off})")
        cursor += cnt
    last_end = cursor
    if last_end > file_size:
        raise ValueError(f"{file_name}: pixel strips exceed file size")

    file_sha256 = hashlib.sha256(raw).hexdigest()
    pre_bytes = raw[:first_off]
    post_bytes = raw[last_end:]

    pco_raw = tags[50495][2] if 50495 in tags else None
    ts_iso, ts_epoch, bcd_frame, temp_raw = parse_pco_tag_50495(pco_raw)

    if bps == 16 and endian == ">":
        pixel_bytes: bytes | memoryview = np.frombuffer(memoryview(raw)[first_off:last_end], dtype=">u2").astype("<u2").tobytes()
        del raw
    else:
        # Zero-copy memoryview eliminates 13.1 MiB per-frame RAM duplication on little-endian TIFFs
        pixel_bytes = memoryview(raw)[first_off:last_end]

    pixel_sha256 = hashlib.sha256(pixel_bytes).hexdigest()

    return RawTiffFrame(
        width=width,
        height=height,
        bits_per_sample=bps,
        endian=endian,
        pixel_bytes=pixel_bytes,
        pre_bytes=pre_bytes,
        post_bytes=post_bytes,
        file_size=file_size,
        file_mtime=file_mtime,
        file_sha256=file_sha256,
        pixel_sha256=pixel_sha256,
        pco_tag_raw=pco_raw,
        pco_timestamp_iso=ts_iso,
        pco_timestamp_epoch=ts_epoch,
        pco_bcd_frame=bcd_frame,
        pco_temp_raw=temp_raw,
    )


def parse_uncompressed_tiff(path: Path) -> RawTiffFrame:
    """Strictly parse a single-page uncompressed grayscale TIFF directly from raw bytes."""
    # Use fstat on the open handle to avoid a second O(N) filename lookup on exFAT/FAT32 directories.
    with path.open("rb") as fh:
        st = os.fstat(fh.fileno())
        raw = fh.read()
    return parse_uncompressed_tiff_bytes(raw, path.name, st.st_mtime)


class HeaderPatchStore:
    """Compact 100% lossless binary storage for per-frame TIFF header/footer bytes."""

    def __init__(self, out_path: Path, template_pre: bytes, template_post: bytes) -> None:
        self.out_path = out_path
        self.tmp_path = out_path.with_suffix(out_path.suffix + ".tmp")
        self.template_pre = template_pre
        self.template_post = template_post
        self._t_pre_np = np.frombuffer(template_pre, dtype=np.uint8)
        self._t_post_np = np.frombuffer(template_post, dtype=np.uint8)
        self._comp = zlib.compressobj(level=6)
        self._fh: BinaryIO | None = self.tmp_path.open("wb")
        self._closed = False
        self._write_raw(b"PIVH0001")
        self._write_raw(struct.pack("<I", len(template_pre)))
        self._write_raw(template_pre)
        self._write_raw(struct.pack("<I", len(template_post)))
        self._write_raw(template_post)

    def _write_raw(self, data: bytes) -> None:
        assert self._fh is not None
        chunk = self._comp.compress(data)
        if chunk:
            self._fh.write(chunk)

    def add_frame(self, pre: bytes, post: bytes) -> None:
        if len(pre) == len(self.template_pre) and len(post) == len(self.template_post):
            pre_np = np.frombuffer(pre, dtype=np.uint8)
            post_np = np.frombuffer(post, dtype=np.uint8)
            pre_idx = np.flatnonzero(pre_np != self._t_pre_np)
            post_idx = np.flatnonzero(post_np != self._t_post_np)
            if (len(pre_idx) + len(post_idx)) * 5 < len(pre) + len(post):
                buf = bytearray()
                buf.append(0)
                buf.extend(struct.pack("<I", len(pre_idx)))
                for idx in pre_idx.tolist():
                    buf.extend(struct.pack("<IB", idx, int(pre_np[idx])))
                buf.extend(struct.pack("<I", len(post_idx)))
                for idx in post_idx.tolist():
                    buf.extend(struct.pack("<IB", idx, int(post_np[idx])))
                self._write_raw(bytes(buf))
                return
        self._write_raw(b"\x01" + struct.pack("<I", len(pre)) + pre + struct.pack("<I", len(post)) + post)

    def commit(self) -> None:
        if self._closed:
            return
        self._closed = True
        assert self._fh is not None
        tail = self._comp.flush()
        if tail:
            self._fh.write(tail)
        self._fh.close()
        self._fh = None
        os.replace(self.tmp_path, self.out_path)

    def abort(self) -> None:
        if self._closed:
            return
        self._closed = True
        if self._fh is not None:
            try:
                self._fh.close()
            except OSError:
                pass
            self._fh = None
        self.tmp_path.unlink(missing_ok=True)


def merge_header_patch_stores(part_paths: list[Path], final_path: Path) -> None:
    from piv_archive_read import HeaderPatchReader

    readers = [HeaderPatchReader(p) for p in part_paths]
    if not readers:
        raise ValueError("No header patch stores to merge")
    merged = HeaderPatchStore(final_path, readers[0].template_pre, readers[0].template_post)
    try:
        for r in readers:
            for i in range(len(r)):
                pre, post = r.get_pre_post(i)
                merged.add_frame(pre, post)
        merged.commit()
    except BaseException:
        merged.abort()
        raise


class StderrDrainer:
    def __init__(self, stream: BinaryIO, log_path: Path | None = None, max_keep_bytes: int = 65536) -> None:
        self._stream = stream
        self._log_path = log_path
        self._max_keep = max_keep_bytes
        self._chunks: list[bytes] = []
        self._kept = 0
        self._thread = threading.Thread(target=self._run, daemon=True)
        self._thread.start()

    def _run(self) -> None:
        log_fh = self._log_path.open("wb") if self._log_path else None
        try:
            while True:
                data = self._stream.read(4096)
                if not data:
                    break
                if log_fh is not None:
                    log_fh.write(data)
                if self._kept < self._max_keep:
                    take = data[: self._max_keep - self._kept]
                    self._chunks.append(take)
                    self._kept += len(take)
        finally:
            if log_fh is not None:
                log_fh.close()

    def join_and_get_text(self) -> str:
        self._thread.join()
        return b"".join(self._chunks).decode("utf-8", errors="replace").strip()


def probe_video_stream(video_path: Path, count_frames: bool = False) -> dict[str, Any]:
    cmd = [
        "ffprobe", "-v", "error",
        "-select_streams", "v:0",
        "-show_entries", "stream=codec_name,pix_fmt,width,height,r_frame_rate,avg_frame_rate,nb_frames,nb_read_frames",
        "-of", "json",
    ]
    if count_frames:
        cmd.append("-count_frames")
    cmd.append(str(video_path))
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    info = json.loads(res.stdout)
    streams = info.get("streams", [])
    if not streams:
        raise RuntimeError(f"ffprobe found no video stream in {video_path}")
    return streams[0]


def estimate_true_fps(tif_paths: list[Path], first_frame: RawTiffFrame | None = None) -> tuple[float, str]:
    n = len(tif_paths)
    if n < 2:
        return 1.0, "single_frame_default"

    cache: dict[int, RawTiffFrame] = {}
    if first_frame is not None:
        cache[0] = first_frame

    def _get(idx: int) -> RawTiffFrame:
        if idx not in cache:
            cache[idx] = parse_uncompressed_tiff(tif_paths[idx])
        return cache[idx]

    pair_starts = sorted(set([0, max(0, n // 2 - 1), max(0, n - 2)]))
    dts = []
    for idx in pair_starts:
        if idx + 1 < n:
            fa = _get(idx)
            fb = _get(idx + 1)
            if fa.pco_timestamp_epoch is not None and fb.pco_timestamp_epoch is not None:
                dt = fb.pco_timestamp_epoch - fa.pco_timestamp_epoch
                if dt > 0:
                    dts.append(dt)

    if dts:
        med_dt = float(np.median(dts))
        med_fps = 1.0 / med_dt
        f0 = _get(0)
        f1 = _get(n - 1)
        if f0.pco_timestamp_epoch is not None and f1.pco_timestamp_epoch is not None:
            span = f1.pco_timestamp_epoch - f0.pco_timestamp_epoch
            if span > 0:
                span_fps = (n - 1) / span
                if abs(span_fps - med_fps) / med_fps < 0.05:
                    return round(span_fps, 4), "pco_tag_50495_span_verified"
        return round(med_fps, 4), "pco_tag_50495_median_dt"

    t0 = tif_paths[0].stat().st_mtime
    t1 = tif_paths[-1].stat().st_mtime
    if t1 > t0:
        return round((n - 1) / (t1 - t0), 4), "file_mtime_span"

    return 10.0, "fallback_default_10fps"


def _verify_frame_sha256(idx: int, buf: bytes, exp_sha: str, mkv_name: str) -> None:
    got_sha = hashlib.sha256(buf).hexdigest()
    if got_sha != exp_sha:
        raise RuntimeError(f"Pixel SHA-256 mismatch in {mkv_name} frame {idx}: {got_sha} != {exp_sha}")


def verify_chunk_bit_exact(
    mkv_path: Path,
    expected_hashes: list[str],
    width: int,
    height: int,
    pix_fmt: str,
    bytes_per_pixel: int,
    progress_every: int = 500,
    emit_prog: bool = False,
    global_done_offset: int = 0,
    global_total: int = 0,
    chunk_index: int = 0,
    num_chunks: int = 1,
    ffmpeg_threads: int = 0,
    verify_workers: int = 4,
) -> dict[str, Any]:
    stream_info = probe_video_stream(mkv_path)
    if stream_info.get("codec_name") != "ffv1":
        raise RuntimeError(f"Unexpected codec in {mkv_path.name}: {stream_info.get('codec_name')}")
    if stream_info.get("pix_fmt") != pix_fmt:
        raise RuntimeError(f"Unexpected pix_fmt in {mkv_path.name}: {stream_info.get('pix_fmt')} != {pix_fmt}")
    if int(stream_info.get("width", -1)) != width or int(stream_info.get("height", -1)) != height:
        raise RuntimeError(f"Resolution mismatch in {mkv_path.name}: {stream_info}")

    frame_bytes = width * height * bytes_per_pixel
    total = len(expected_hashes)
    g_total = global_total if global_total > 0 else total
    eff_vworkers = max(1, min(16, int(verify_workers)))
    max_inflight = max(2, eff_vworkers * 2)

    cmd = ["ffmpeg", "-v", "error", "-err_detect", "+crccheck+explode"]
    if ffmpeg_threads > 0:
        cmd.extend(["-threads", str(ffmpeg_threads)])
    cmd.extend([
        "-i", str(mkv_path),
        "-fps_mode", "passthrough",
        "-f", "rawvideo", "-pix_fmt", pix_fmt,
        "pipe:1",
    ])
    t0 = time.perf_counter()
    proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stdout is not None and proc.stderr is not None
    drainer = StderrDrainer(proc.stderr)

    decoded = 0

    def _report_verified() -> None:
        nonlocal decoded
        decoded += 1
        if decoded % max(1, progress_every) == 0 or decoded == total:
            elapsed = time.perf_counter() - t0
            fps_now = decoded / elapsed if elapsed > 0 else 0.0
            g_verified = global_done_offset + decoded
            chunk_eta = (total - decoded) / fps_now if fps_now > 0 else 0.0
            global_eta = (g_total - g_verified) / fps_now if fps_now > 0 else 0.0
            safe_print(
                f"    Verified {decoded}/{total} frames ({decoded/total*100:.1f}%) | "
                f"{fps_now:.1f} fps | ETA {chunk_eta:.0f}s"
            )
            emit_progress(emit_prog, {
                "phase": "verifying",
                "chunk_index": chunk_index,
                "num_chunks": num_chunks,
                "chunk_done": decoded,
                "chunk_total": total,
                "done": g_verified,
                "total": g_total,
                "fps": round(fps_now, 2),
                "eta_sec": round(global_eta, 1),
            })

    pool: ThreadPoolExecutor | None = ThreadPoolExecutor(max_workers=eff_vworkers) if eff_vworkers > 1 else None
    inflight: deque[Future[None]] = deque()
    try:
        for idx, exp_sha in enumerate(expected_hashes):
            buf = proc.stdout.read(frame_bytes)
            if len(buf) != frame_bytes:
                raise RuntimeError(
                    f"Truncated decode in {mkv_path.name} at frame {idx}: got {len(buf)}/{frame_bytes} bytes"
                )
            if pool is None:
                _verify_frame_sha256(idx, buf, exp_sha, mkv_path.name)
                _report_verified()
            else:
                inflight.append(pool.submit(_verify_frame_sha256, idx, buf, exp_sha, mkv_path.name))
                if len(inflight) >= max_inflight:
                    inflight.popleft().result()
                    _report_verified()

        # Check strict EOF immediately after reading all frames so FFmpeg finishes cleanly
        extra = proc.stdout.read(1)
        if extra:
            raise RuntimeError(f"Extra trailing frame data detected in {mkv_path.name} after {total} frames!")

        # Drain all remaining in-flight hashes strictly in frame order
        while inflight:
            inflight.popleft().result()
            _report_verified()

        if decoded != total:
            raise RuntimeError(f"Verification count mismatch in {mkv_path.name}: {decoded} != {total}")
    except BaseException:
        if pool is not None:
            pool.shutdown(wait=True, cancel_futures=True)
            pool = None
        if proc.poll() is None:
            proc.terminate()
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        raise
    finally:
        if pool is not None:
            pool.shutdown(wait=True, cancel_futures=True)
        try:
            proc.stdout.close()
        except OSError:
            pass
        stderr_text = drainer.join_and_get_text()
        rc = proc.wait()

    dt = time.perf_counter() - t0
    if rc != 0 or stderr_text:
        raise RuntimeError(f"FFmpeg decode/CRC error for {mkv_path.name} (rc={rc}): {stderr_text}")

    return {
        "file": mkv_path.name,
        "frames_verified": decoded,
        "mismatches": 0,
        "eof_clean": True,
        "crc_errors": 0,
        "verify_sec": round(dt, 2),
        "verify_fps": round(decoded / dt, 2) if dt > 0 else 0.0,
        "ffprobe": stream_info,
    }


def compute_proxy_stretch(sample_paths: list[Path], bits_per_sample: int) -> tuple[float, float]:
    dtype = "<u2" if bits_per_sample == 16 else "u1"
    picks = sorted(set([0, len(sample_paths) // 2, len(sample_paths) - 1]))
    los, his = [], []
    for idx in picks:
        f = parse_uncompressed_tiff(sample_paths[idx])
        arr = np.frombuffer(f.pixel_bytes, dtype=dtype)
        lo, hi = np.percentile(arr, [1.0, 99.7])
        los.append(float(lo))
        his.append(float(hi))
    lo_val = float(np.median(los))
    hi_val = float(np.median(his))
    if hi_val <= lo_val + 1.0:
        hi_val = lo_val + (4095.0 if bits_per_sample == 16 else 255.0)
    return lo_val, hi_val


def build_proxy_lut(bits_per_sample: int, lo: float, hi: float) -> np.ndarray:
    n = 65536 if bits_per_sample == 16 else 256
    vals = np.arange(n, dtype=np.float32)
    scale = 255.0 / (hi - lo)
    return np.clip((vals - lo) * scale, 0.0, 255.0).astype(np.uint8)


def start_ffmpeg_encoder(cmd: list[str], log_path: Path) -> tuple[subprocess.Popen[bytes], StderrDrainer]:
    proc = subprocess.Popen(cmd, stdin=subprocess.PIPE, stderr=subprocess.PIPE)
    assert proc.stdin is not None and proc.stderr is not None
    drainer = StderrDrainer(proc.stderr, log_path=log_path)
    return proc, drainer


def abort_ffmpeg_encoder(proc: subprocess.Popen[bytes] | None, drainer: StderrDrainer | None) -> str:
    if proc is None:
        return ""
    if proc.poll() is None:
        proc.terminate()
    try:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()
    return drainer.join_and_get_text() if drainer is not None else ""


def finish_ffmpeg_encoder(proc: subprocess.Popen[bytes], drainer: StderrDrainer, label: str) -> None:
    try:
        if proc.stdin and not proc.stdin.closed:
            proc.stdin.close()
    finally:
        stderr_text = drainer.join_and_get_text()
        rc = proc.wait()
    if rc != 0:
        raise RuntimeError(f"FFmpeg encode failed [{label}] (rc={rc}): {stderr_text}")


def build_proxy_scale_filter(max_dim: int) -> str:
    return (
        f"scale='if(gte(iw,ih),min({max_dim},iw),-2)':'if(gte(iw,ih),-2,min({max_dim},ih))',"
        f"scale=trunc(iw/2)*2:trunc(ih/2)*2"
    )


def concat_media_lossless(part_files: list[Path], out_file: Path, fmt: str, log_path: Path, extra_args: list[str] | None = None) -> None:
    tmp_out = out_file.with_suffix(".tmp" + out_file.suffix)
    list_file = out_file.with_suffix(".concat.txt")
    lines = []
    for p in part_files:
        escaped = str(p.resolve()).replace("'", "'\\''")
        lines.append(f"file '{escaped}'")
    list_file.write_text("\n".join(lines) + "\n", encoding="utf-8")
    cmd = [
        "ffmpeg", "-y", "-v", "error",
        "-f", "concat", "-safe", "0", "-i", str(list_file),
        "-c", "copy",
        *(extra_args or []),
        "-f", fmt, str(tmp_out),
    ]
    try:
        res = subprocess.run(cmd, capture_output=True, text=True)
        log_path.write_text(res.stderr or "", encoding="utf-8")
        if res.returncode != 0:
            raise RuntimeError(f"Lossless concat failed ({out_file.name}, rc={res.returncode}): {res.stderr}")
        os.replace(tmp_out, out_file)
    except BaseException:
        tmp_out.unlink(missing_ok=True)
        raise
    finally:
        list_file.unlink(missing_ok=True)


def write_sha256sums(out_dir: Path, emit_prog: bool = False) -> tuple[Path, float]:
    sums_path = out_dir / "05_SHA256SUMS.txt"
    tmp_path = out_dir / "05_SHA256SUMS.txt.tmp"
    files = sorted(
        [
            p for p in out_dir.rglob("*")
            if p.is_file()
            and p.name not in ("05_SHA256SUMS.txt", "05_SHA256SUMS.txt.tmp")
            and "03_metadata\\parts" not in str(p)
            and "03_metadata/parts" not in str(p)
        ],
        key=lambda p: p.relative_to(out_dir).as_posix(),
    )
    total_bytes = max(1, sum(p.stat().st_size for p in files))
    done_bytes = 0
    t0 = time.perf_counter()
    last_report_t = t0
    last_print_bytes = 0
    lines = []

    for i, p in enumerate(files):
        rel = p.relative_to(out_dir).as_posix()
        sz = p.stat().st_size
        sz_mb = sz / 1024**2
        if sz_mb >= 50.0:
            safe_print(f"  [SHA256SUMS] Hashing {rel} ({sz_mb:.1f} MiB)...")

        def _on_chunk(n_bytes: int, _rel: str = rel, _i: int = i) -> None:
            nonlocal done_bytes, last_report_t, last_print_bytes
            done_bytes += n_bytes
            now = time.perf_counter()
            if (now - last_report_t) >= 0.8 or done_bytes >= total_bytes:
                el = max(0.05, now - t0)
                bps_now = done_bytes / el
                mib_s = bps_now / (1024 ** 2)
                eta = max(0.0, (total_bytes - done_bytes) / max(1.0, bps_now))
                pct = min(100.0, done_bytes / total_bytes * 100.0)
                emit_progress(emit_prog, {
                    "phase": "hashing",
                    "done": _i,
                    "total": len(files),
                    "bytes_done": done_bytes,
                    "bytes_total": total_bytes,
                    "pct": round(pct, 1),
                    "mib_s": round(mib_s, 1),
                    "eta_sec": round(eta, 1),
                    "detail": _rel,
                })
                if (done_bytes - last_print_bytes) >= 512 * 1024 * 1024 or (sz_mb >= 500.0 and (now - last_report_t) >= 10.0):
                    safe_print(
                        f"    [SHA256SUMS] {done_bytes / 1024**2:.0f}/{total_bytes / 1024**2:.0f} MiB "
                        f"({pct:.1f}%) | {mib_s:.1f} MiB/s | ETA {eta:.0f}s"
                    )
                    last_print_bytes = done_bytes
                last_report_t = now

        digest = sha256_file_streaming(p, on_bytes=_on_chunk)
        lines.append(f"{digest}  {rel}")

    tmp_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    os.replace(tmp_path, sums_path)
    sha_dt = round(time.perf_counter() - t0, 2)
    safe_print(
        f"  [SHA256SUMS] Done ({total_bytes / 1024**2:.1f} MiB in {sha_dt:.1f}s, "
        f"{(total_bytes / 1024**2) / max(0.05, sha_dt):.1f} MiB/s)"
    )
    return sums_path, sha_dt


@dataclass
class _PreparedFrame:
    frame: RawTiffFrame
    f_min: int
    f_max: int
    proxy_arr: np.ndarray | None


def _prepare_frame_worker(
    raw: bytes,
    file_name: str,
    file_mtime: float,
    width: int,
    height: int,
    bps: int,
    pix_fmt: str,
    pixel_dtype: str,
    proxy_lut: np.ndarray | None,
    abort_event: threading.Event,
) -> _PreparedFrame:
    if abort_event.is_set():
        raise RuntimeError("Aborted")
    frame = parse_uncompressed_tiff_bytes(raw, file_name, file_mtime)
    if frame.width != width or frame.height != height or frame.bits_per_sample != bps:
        raise ValueError(
            f"Geometry/BPS mismatch at {file_name}: "
            f"{frame.width}x{frame.height} {frame.bits_per_sample}-bit != {width}x{height} {bps}-bit"
        )
    if abort_event.is_set():
        raise RuntimeError("Aborted")
    arr = np.frombuffer(frame.pixel_bytes, dtype=pixel_dtype)
    f_min = int(arr.min())
    f_max = int(arr.max())
    if pix_fmt == "gray12le" and f_max > 4095:
        raise ValueError(
            f"Bit-depth overflow at {file_name}: max pixel {f_max} > 4095! "
            f"Refusing silent truncation; re-run with --pix-fmt gray16le."
        )
    proxy_arr: np.ndarray | None = None
    if proxy_lut is not None:
        if abort_event.is_set():
            raise RuntimeError("Aborted")
        # proxy_lut[arr] already returns a C-contiguous uint8 ndarray; pass directly without .tobytes()
        proxy_arr = proxy_lut[arr]
    return _PreparedFrame(frame=frame, f_min=f_min, f_max=f_max, proxy_arr=proxy_arr)


def _drain_queue_nowait(q: queue.Queue[Any]) -> None:
    while True:
        try:
            q.get_nowait()
        except queue.Empty:
            break


def _encode_segment_to_files(
    *,
    seg_label: str,
    seg_paths: list[Path],
    global_start: int,
    chunk_index_for_csv: int,
    local_offset_for_csv: int,
    width: int,
    height: int,
    bps: int,
    pix_fmt: str,
    fps: float,
    slices: int,
    ffv1_threads: int,
    proxy_threads: int,
    prep_workers: int,
    mkv_out_tmp: Path,
    header_out_path: Path,
    csv_out_path: Path,
    proxy_out_path: Path | None,
    proxy_lut: np.ndarray | None,
    proxy_scale_filter: str,
    proxy_fps: float,
    proxy_crf: int,
    proxy_gop: int,
    logs_dir: Path,
    abort_event: threading.Event,
    on_frame_done: Any,
) -> dict[str, Any]:
    pixel_dtype = "<u2" if bps == 16 else "u1"
    eff_prep = max(1, min(16, int(prep_workers)))
    max_inflight = max(2, eff_prep + 2)
    csv_tmp = csv_out_path.with_suffix(csv_out_path.suffix + ".tmp")
    proxy_tmp = proxy_out_path.with_suffix(".tmp.mp4") if proxy_out_path is not None else None
    for stale in (mkv_out_tmp, csv_tmp, *([proxy_tmp] if proxy_tmp else [])):
        stale.unlink(missing_ok=True)

    enc_proc: subprocess.Popen[bytes] | None = None
    enc_drainer: StderrDrainer | None = None
    proxy_proc: subprocess.Popen[bytes] | None = None
    proxy_drainer: StderrDrainer | None = None
    header_store: HeaderPatchStore | None = None
    raw_q: queue.Queue[tuple[int, Path, bytes, float] | None] = queue.Queue(maxsize=3)
    proxy_q: queue.Queue[np.ndarray | None] | None = None
    reader_thread: threading.Thread | None = None
    proxy_thread: threading.Thread | None = None
    prep_pool: ThreadPoolExecutor | None = None
    reader_exc: list[BaseException] = []
    proxy_write_exc: list[BaseException] = []

    try:
        ffv1_cmd = [
            "ffmpeg", "-y", "-v", "error",
            "-f", "rawvideo", "-pix_fmt", pix_fmt,
            "-s", f"{width}x{height}", "-r", f"{fps:.6f}",
            "-i", "pipe:0",
            "-c:v", "ffv1", "-level", "3",
            "-coder", "1", "-context", "1",
            "-g", "1", "-slices", str(slices), "-slicecrc", "1",
        ]
        if ffv1_threads > 0:
            ffv1_cmd.extend(["-threads", str(ffv1_threads)])
        ffv1_cmd.extend(["-pix_fmt", pix_fmt, "-color_range", "pc", "-f", "matroska", str(mkv_out_tmp)])
        enc_proc, enc_drainer = start_ffmpeg_encoder(ffv1_cmd, logs_dir / f"{seg_label}_encode.log")

        if proxy_tmp is not None and proxy_lut is not None:
            proxy_cmd = [
                "ffmpeg", "-y", "-v", "error",
                "-f", "rawvideo", "-pix_fmt", "gray",
                "-s", f"{width}x{height}", "-r", f"{proxy_fps:.6f}",
                "-i", "pipe:0",
                "-vf", proxy_scale_filter,
                "-c:v", "libx264", "-preset", "fast", "-crf", str(proxy_crf),
                "-g", str(proxy_gop), "-keyint_min", str(proxy_gop),
            ]
            if proxy_threads > 0:
                proxy_cmd.extend(["-threads", str(proxy_threads)])
            proxy_cmd.extend(["-pix_fmt", "yuv420p", "-movflags", "+faststart", "-f", "mp4", str(proxy_tmp)])
            proxy_proc, proxy_drainer = start_ffmpeg_encoder(proxy_cmd, logs_dir / f"{seg_label}_proxy.log")

            proxy_q = queue.Queue(maxsize=3)
            _pq = proxy_q
            _pproc = proxy_proc

            def _proxy_writer_loop() -> None:
                try:
                    assert _pproc.stdin is not None
                    while True:
                        try:
                            item = _pq.get(timeout=0.15)
                        except queue.Empty:
                            if abort_event.is_set():
                                return
                            continue
                        if item is None:
                            return
                        if abort_event.is_set():
                            return
                        _pproc.stdin.write(memoryview(item))
                except BaseException as exc:
                    if not abort_event.is_set():
                        proxy_write_exc.append(exc)
                        abort_event.set()

            proxy_thread = threading.Thread(target=_proxy_writer_loop, name=f"proxy_w_{seg_label}", daemon=True)
            proxy_thread.start()

        # Stage 1: Dedicated sequential reader thread (100% sequential I/O on HDD/exFAT/SSD)
        def _reader_loop() -> None:
            try:
                for idx_r, tif_p in enumerate(seg_paths):
                    if abort_event.is_set():
                        return
                    with tif_p.open("rb") as fh:
                        st = os.fstat(fh.fileno())
                        raw = fh.read()
                    payload = (idx_r, tif_p, raw, st.st_mtime)
                    while not abort_event.is_set():
                        try:
                            raw_q.put(payload, timeout=0.15)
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

        reader_thread = threading.Thread(target=_reader_loop, name=f"reader_{seg_label}", daemon=True)
        reader_thread.start()

        # Stage 2: Bounded CPU prep pool (GIL-releasing dual SHA-256 + TIFF parse + min/max + LUT)
        prep_pool = ThreadPoolExecutor(max_workers=eff_prep)
        inflight: deque[tuple[int, Path, Future[_PreparedFrame]]] = deque()
        reader_eof = False

        pixel_hashes: list[str] = []
        src_bytes = 0
        s_min, s_max = 65535, 0

        # Stage 3: Main strictly in-order consumer
        with gzip.open(csv_tmp, "wt", newline="", encoding="utf-8") as csv_fh:
            writer = csv.writer(csv_fh)
            assert enc_proc.stdin is not None
            while not reader_eof or inflight:
                if reader_exc:
                    raise reader_exc[0]
                if proxy_write_exc:
                    raise proxy_write_exc[0]
                if abort_event.is_set():
                    raise RuntimeError(f"Aborted during {seg_label}")

                # Non-stalling refill: block only when inflight is empty; otherwise drain ready reads non-blockingly
                while not reader_eof and len(inflight) < max_inflight:
                    if inflight:
                        try:
                            raw_item = raw_q.get_nowait()
                        except queue.Empty:
                            break
                    else:
                        raw_item = None
                        got_item = False
                        while not got_item:
                            if reader_exc:
                                raise reader_exc[0]
                            if proxy_write_exc:
                                raise proxy_write_exc[0]
                            if abort_event.is_set():
                                raise RuntimeError(f"Aborted during {seg_label}")
                            try:
                                raw_item = raw_q.get(timeout=0.15)
                                got_item = True
                            except queue.Empty:
                                continue
                    if raw_item is None:
                        reader_eof = True
                        break
                    idx_f, tif_p, raw_buf, f_mtime = raw_item
                    fut = prep_pool.submit(
                        _prepare_frame_worker,
                        raw_buf,
                        tif_p.name,
                        f_mtime,
                        width,
                        height,
                        bps,
                        pix_fmt,
                        pixel_dtype,
                        proxy_lut if proxy_proc is not None else None,
                        abort_event,
                    )
                    inflight.append((idx_f, tif_p, fut))

                if not inflight:
                    continue

                i, tif_p, fut = inflight.popleft()
                prep = fut.result()
                if reader_exc:
                    raise reader_exc[0]
                if proxy_write_exc:
                    raise proxy_write_exc[0]
                if abort_event.is_set():
                    raise RuntimeError(f"Aborted during {seg_label}")

                g_idx = global_start + i
                frame = prep.frame
                if header_store is None:
                    header_store = HeaderPatchStore(header_out_path, frame.pre_bytes, frame.post_bytes)

                if prep.f_min < s_min:
                    s_min = prep.f_min
                if prep.f_max > s_max:
                    s_max = prep.f_max

                enc_proc.stdin.write(frame.pixel_bytes)
                if proxy_q is not None and prep.proxy_arr is not None:
                    while True:
                        if proxy_write_exc:
                            raise proxy_write_exc[0]
                        if abort_event.is_set():
                            raise RuntimeError(f"Aborted during {seg_label}")
                        try:
                            proxy_q.put(prep.proxy_arr, timeout=0.15)
                            break
                        except queue.Full:
                            continue

                header_store.add_frame(frame.pre_bytes, frame.post_bytes)
                pixel_hashes.append(frame.pixel_sha256)
                src_bytes += frame.file_size
                writer.writerow([
                    g_idx, chunk_index_for_csv, local_offset_for_csv + i,
                    tif_p.name, frame.file_size, f"{frame.file_mtime:.6f}",
                    frame.endian, frame.pco_timestamp_iso or "",
                    f"{frame.pco_timestamp_epoch:.6f}" if frame.pco_timestamp_epoch is not None else "",
                    frame.pco_bcd_frame if frame.pco_bcd_frame is not None else "",
                    frame.pco_temp_raw if frame.pco_temp_raw is not None else "",
                    frame.file_sha256, frame.pixel_sha256,
                ])
                on_frame_done()

        # Normal teardown: join reader -> shutdown prep pool -> flush proxy writer -> finalize encoders
        reader_thread.join(timeout=5)
        reader_thread = None
        if reader_exc:
            raise reader_exc[0]

        prep_pool.shutdown(wait=True)
        prep_pool = None

        if proxy_q is not None and proxy_thread is not None:
            while True:
                if proxy_write_exc:
                    raise proxy_write_exc[0]
                if abort_event.is_set():
                    raise RuntimeError(f"Aborted during {seg_label}")
                try:
                    proxy_q.put(None, timeout=0.15)
                    break
                except queue.Full:
                    continue
            proxy_thread.join()
            proxy_thread = None
            if proxy_write_exc:
                raise proxy_write_exc[0]

        assert enc_drainer is not None
        finish_ffmpeg_encoder(enc_proc, enc_drainer, f"{seg_label} master")
        enc_proc, enc_drainer = None, None

        if proxy_proc is not None and proxy_drainer is not None and proxy_tmp is not None and proxy_out_path is not None:
            finish_ffmpeg_encoder(proxy_proc, proxy_drainer, f"{seg_label} proxy")
            proxy_proc, proxy_drainer = None, None
            os.replace(proxy_tmp, proxy_out_path)

        assert header_store is not None
        header_store.commit()
        header_store = None
        os.replace(csv_tmp, csv_out_path)

        return {
            "pixel_hashes": pixel_hashes,
            "source_bytes": src_bytes,
            "pixel_min": s_min,
            "pixel_max": s_max,
        }
    except BaseException as exc:
        abort_event.set()
        # Deadlock-proof abort order:
        # 1. Terminate FFmpeg child processes FIRST to unblock any stuck stdin.write() in proxy_writer
        for p_live in (enc_proc, proxy_proc):
            if p_live is not None and p_live.poll() is None:
                try:
                    p_live.terminate()
                except OSError:
                    pass
        # 2. Drain bounded queues and join worker threads + cancel unstarted futures
        _drain_queue_nowait(raw_q)
        if proxy_q is not None:
            _drain_queue_nowait(proxy_q)
        if reader_thread is not None:
            reader_thread.join(timeout=5)
        if proxy_thread is not None:
            proxy_thread.join(timeout=5)
        if prep_pool is not None:
            prep_pool.shutdown(wait=True, cancel_futures=True)
        # 3. Close pipes, reap processes, and collect stderr logs
        enc_err = abort_ffmpeg_encoder(enc_proc, enc_drainer)
        proxy_err = abort_ffmpeg_encoder(proxy_proc, proxy_drainer)
        if header_store is not None:
            header_store.abort()
        for tmp_f in (mkv_out_tmp, csv_tmp, *([proxy_tmp] if proxy_tmp else [])):
            tmp_f.unlink(missing_ok=True)
        root_exc = exc
        if isinstance(exc, RuntimeError) and str(exc).startswith("Aborted"):
            if reader_exc:
                root_exc = reader_exc[0]
            elif proxy_write_exc:
                root_exc = proxy_write_exc[0]
        if isinstance(root_exc, OSError) and (enc_err or proxy_err):
            raise RuntimeError(
                f"FFmpeg pipe error in {seg_label} ({root_exc}). Master stderr: {enc_err!r} | Proxy stderr: {proxy_err!r}"
            ) from root_exc
        if root_exc is not exc:
            raise root_exc from exc
        raise


def pack_archive(args: argparse.Namespace) -> None:
    t_wall0 = time.perf_counter()
    src_dir = Path(args.src).resolve()
    out_dir = Path(args.out).resolve()
    emit_prog = bool(args.emit_progress)

    if not src_dir.is_dir():
        raise FileNotFoundError(f"Source directory not found: {src_dir}")
    # Bidirectional path containment & drive-root guard
    if is_subpath(out_dir, src_dir):
        raise ValueError(f"Refusing to write archive inside read-only source directory: {out_dir}")
    if is_subpath(src_dir, out_dir):
        raise ValueError(f"Refusing output directory that contains source directory: {out_dir}")
    if out_dir == Path(out_dir.anchor):
        raise ValueError(f"Refusing to use drive/filesystem root as archive output directory: {out_dir}")

    cert_path = out_dir / "04_verify_checksums.json"
    sums_check_path = out_dir / "05_SHA256SUMS.txt"
    if cert_path.exists() and sums_check_path.exists() and not args.overwrite:
        raise FileExistsError(
            f"Completed archive already exists at {out_dir} ({cert_path.name} + {sums_check_path.name}). "
            f"Pass --overwrite to rebuild from scratch."
        )
    if out_dir.exists() and any(out_dir.iterdir()) and not args.overwrite and not args.resume:
        raise FileExistsError(
            f"Target directory is non-empty: {out_dir}. Pass --resume (for chunked resume) or --overwrite."
        )
    if args.overwrite and out_dir.exists():
        if not is_safe_archive_dir_for_overwrite(out_dir):
            raise ValueError(
                f"Safety guard: refusing --overwrite on non-archive directory containing unrelated files: {out_dir}"
            )
        shutil.rmtree(out_dir)

    safe_print(f"[PIV Archive] Scanning source directory: {src_dir}")
    subdirs: list[str] = []
    tif_names: list[str] = []
    extra_names: list[str] = []
    # Single-pass os.scandir() avoids O(N^2) per-file stat() linear scans on exFAT with 60k+ files.
    with os.scandir(src_dir) as it:
        for entry in it:
            if entry.is_dir(follow_symlinks=True):
                subdirs.append(entry.name)
            elif entry.is_file(follow_symlinks=True):
                low = entry.name.lower()
                if low.endswith(".tif") or low.endswith(".tiff"):
                    tif_names.append(entry.name)
                else:
                    extra_names.append(entry.name)
    if subdirs:
        subdirs.sort()
        safe_print(f"  [WARN] Ignoring {len(subdirs)} subdirectory(ies) in source: {subdirs[:10]}")

    tif_names.sort(key=lambda n: natural_sort_key(Path(n)))
    extra_names.sort(key=lambda n: natural_sort_key(Path(n)))
    all_tifs = [src_dir / n for n in tif_names]
    extra_src_paths = [src_dir / n for n in extra_names]
    if not all_tifs:
        raise FileNotFoundError(f"No .tif/.tiff files found in {src_dir}")

    start_idx = args.start
    end_idx = len(all_tifs) if args.max_frames <= 0 else min(len(all_tifs), start_idx + args.max_frames)
    tif_paths = all_tifs[start_idx:end_idx]
    total_frames = len(tif_paths)
    if total_frames == 0:
        raise ValueError("Selected frame range is empty.")

    first_frame = parse_uncompressed_tiff(tif_paths[0])
    width, height, bps = first_frame.width, first_frame.height, first_frame.bits_per_sample
    bytes_per_pixel = bps // 8
    est_src_bytes = first_frame.file_size * total_frames

    intra_workers = max(1, min(32, int(args.intra_workers)))
    chunk_frames = args.chunk_frames if args.chunk_frames > 0 else total_frames
    num_chunks = (total_frames + chunk_frames - 1) // chunk_frames

    # Accurate peak disk space preflight (accounts for multi-chunk concat headroom and --resume existing bytes)
    needs_concat_headroom = (intra_workers > 1 and chunk_frames >= 2)
    space_factor = 0.45 * (1.0 + (1.0 / num_chunks if needs_concat_headroom else 0.0)) + 0.05
    out_dir.mkdir(parents=True, exist_ok=True)
    if not args.skip_space_check:
        free_bytes = shutil.disk_usage(out_dir).free
        existing_bytes = (
            sum(p.stat().st_size for p in out_dir.rglob("*") if p.is_file())
            if args.resume
            else 0
        )
        needed_bytes = max(0, int(est_src_bytes * space_factor) - existing_bytes)
        if free_bytes < needed_bytes:
            raise RuntimeError(
                f"Insufficient disk space at {out_dir}: free={free_bytes / 1024**3:.1f} GiB, "
                f"estimated additional needed>={needed_bytes / 1024**3:.1f} GiB "
                f"(peak factor {space_factor:.2f}x of {est_src_bytes / 1024**3:.1f} GiB raw). "
                f"Use --skip-space-check to override."
            )

    if args.pix_fmt == "auto":
        pix_fmt = "gray16le" if bps == 16 else "gray"
    else:
        pix_fmt = args.pix_fmt
        if bps == 8 and pix_fmt != "gray":
            raise ValueError(f"8-bit TIFF requires pix_fmt=gray, got {pix_fmt}")
        if bps == 16 and pix_fmt not in ("gray16le", "gray12le"):
            raise ValueError(f"16-bit TIFF requires pix_fmt in (gray16le, gray12le), got {pix_fmt}")

    if args.fps is not None and args.fps > 0:
        fps = float(args.fps)
        fps_source = "user_cli_override"
    else:
        fps, fps_source = estimate_true_fps(tif_paths, first_frame=first_frame)

    meta_dir = out_dir / "03_metadata"
    extra_dir = meta_dir / "extra_files"
    logs_dir = meta_dir / "logs"
    parts_dir = meta_dir / "parts"
    for d in (meta_dir, extra_dir, logs_dir, parts_dir):
        d.mkdir(parents=True, exist_ok=True)

    extra_files_meta = []
    for p in extra_src_paths:
        dst = extra_dir / p.name
        if not (args.resume and dst.exists() and dst.stat().st_size == p.stat().st_size):
            shutil.copy2(p, dst)
        sha = sha256_file_streaming(dst)
        extra_files_meta.append({"name": p.name, "size_bytes": dst.stat().st_size, "sha256": sha})

    proxy_cfg_path = parts_dir / "proxy_stretch.json"
    proxy_lo, proxy_hi = 0.0, 255.0
    proxy_lut: np.ndarray | None = None
    proxy_fps = args.proxy_fps if args.proxy_fps > 0 else fps
    if not args.no_proxy:
        if args.resume and proxy_cfg_path.exists():
            pcfg = json.loads(proxy_cfg_path.read_text(encoding="utf-8"))
            proxy_lo, proxy_hi = float(pcfg["lo"]), float(pcfg["hi"])
        else:
            proxy_lo, proxy_hi = compute_proxy_stretch(tif_paths, bps)
            atomic_write_json(proxy_cfg_path, {"lo": proxy_lo, "hi": proxy_hi})
        proxy_lut = build_proxy_lut(bps, proxy_lo, proxy_hi)

    cpu_count = os.cpu_count() or 8
    global_ffmpeg_threads = max(0, int(args.ffmpeg_threads))
    cli_prep_workers = int(getattr(args, "prep_workers", 0))
    cli_verify_workers = int(getattr(args, "verify_workers", 0))
    verify_workers = (
        max(1, min(16, cli_verify_workers))
        if cli_verify_workers > 0
        else (4 if global_ffmpeg_threads == 0 else max(2, min(4, global_ffmpeg_threads // 2)))
    )

    safe_print(
        f"[PIV Archive] Source: {src_dir}\n"
        f"  Frames: {total_frames} (slice [{start_idx}:{end_idx}] of {len(all_tifs)})\n"
        f"  Geometry: {width}x{height} {bps}-bit -> master FFV1 pix_fmt={pix_fmt}, slices={args.slices}, slicecrc=1\n"
        f"  True FPS: {fps:.4f} Hz (source: {fps_source})\n"
        f"  Layout: {num_chunks} master chunk(s) (chunk_frames={chunk_frames}, intra_workers={intra_workers}, "
        f"ffmpeg_threads={global_ffmpeg_threads}, verify_workers={verify_workers}, resume={args.resume}) | "
        f"Proxy MP4: {'ON' if not args.no_proxy else 'OFF'}"
    )

    t_all0 = t_wall0
    chunk_records = []
    part_header_paths: list[Path] = []
    part_csv_paths: list[Path] = []
    part_proxy_paths: list[Path] = []
    boundary_check_indices: set[int] = {0, total_frames // 2, total_frames - 1}
    proxy_scale_filter = build_proxy_scale_filter(args.proxy_max_dim)

    global_encoded_done = 0
    done_lock = threading.Lock()

    for c_idx in range(num_chunks):
        c_start = c_idx * chunk_frames
        c_end = min(total_frames, c_start + chunk_frames)
        c_paths = tif_paths[c_start:c_end]
        c_len = len(c_paths)
        if num_chunks == 1:
            mkv_name = "01_master_lossless.ffv1.mkv"
        else:
            mkv_name = f"01_master_part{c_idx + 1:03d}_of_{num_chunks:03d}.ffv1.mkv"

        mkv_path = out_dir / mkv_name
        mkv_tmp = out_dir / (Path(mkv_name).stem + ".tmp.mkv")
        part_state_path = parts_dir / f"chunk_{c_idx + 1:03d}.done.json"
        part_header_path = parts_dir / f"chunk_{c_idx + 1:03d}.headers.bin.z"
        part_csv_path = parts_dir / f"chunk_{c_idx + 1:03d}.meta.csv.gz"
        part_proxy_path = parts_dir / f"chunk_{c_idx + 1:03d}.proxy.mp4"

        part_header_paths.append(part_header_path)
        part_csv_paths.append(part_csv_path)
        if not args.no_proxy:
            part_proxy_paths.append(part_proxy_path)

        if (
            args.resume
            and part_state_path.exists()
            and mkv_path.exists()
            and part_header_path.exists()
            and part_csv_path.exists()
            and (args.no_proxy or part_proxy_path.exists())
        ):
            rec = json.loads(part_state_path.read_text(encoding="utf-8"))
            if (
                rec.get("num_frames") == c_len
                and rec.get("start_frame") == c_start
                and rec.get("pix_fmt") == pix_fmt
            ):
                safe_print(f"  [RESUME] Skipping already-verified chunk {c_idx + 1}/{num_chunks}: {mkv_name}")
                boundary_check_indices.update(rec.get("segment_boundaries", []))
                chunk_records.append(rec)
                global_encoded_done += c_len
                continue

        mkv_tmp.unlink(missing_ok=True)
        t_c0 = time.perf_counter()
        eff_workers = min(intra_workers, max(1, c_len // 2)) if intra_workers > 1 else 1
        if cli_prep_workers > 0:
            prep_workers_per_seg = max(1, min(16, cli_prep_workers))
        elif eff_workers == 1 and global_ffmpeg_threads == 0:
            prep_workers_per_seg = 4
        elif global_ffmpeg_threads > 0:
            prep_workers_per_seg = max(1, min(2, max(1, global_ffmpeg_threads // 2)))
        else:
            prep_workers_per_seg = 2

        if global_ffmpeg_threads > 0:
            ffv1_threads_per_seg = max(1, global_ffmpeg_threads)
            proxy_threads_per_seg = min(2, max(1, global_ffmpeg_threads))
        elif eff_workers == 1:
            # Explicit caps avoid x264 auto-spawning ~66 threads on 44-core hosts and match slices cleanly
            ffv1_threads_per_seg = min(16, max(4, cpu_count - prep_workers_per_seg - 4))
            proxy_threads_per_seg = 4
        else:
            ffv1_threads_per_seg = max(2, cpu_count // eff_workers)
            proxy_threads_per_seg = 2

        chunk_done_counter = 0
        abort_event = threading.Event()
        chunk_seg_boundaries: list[int] = []

        def _on_frame_done() -> None:
            nonlocal chunk_done_counter, global_encoded_done
            with done_lock:
                chunk_done_counter += 1
                global_encoded_done += 1
                c_now = chunk_done_counter
                g_now = global_encoded_done
            if c_now % max(1, args.progress_every) == 0 or c_now == c_len:
                el = time.perf_counter() - t_c0
                fps_now = c_now / el if el > 0 else 0.0
                eta_c = (c_len - c_now) / fps_now if fps_now > 0 else 0.0
                safe_print(
                    f"  [Chunk {c_idx + 1}/{num_chunks}] Encoded {c_now}/{c_len} "
                    f"(global {g_now}/{total_frames}, workers={eff_workers}) | {fps_now:.2f} fps | chunk ETA {eta_c:.0f}s"
                )
                emit_progress(emit_prog, {
                    "phase": "encoding",
                    "chunk_index": c_idx,
                    "num_chunks": num_chunks,
                    "chunk_done": c_now,
                    "chunk_total": c_len,
                    "done": g_now,
                    "total": total_frames,
                    "fps": round(fps_now, 2),
                    "eta_sec": round((total_frames - g_now) / max(0.1, fps_now), 1),
                    "active_workers": eff_workers,
                })

        if eff_workers == 1:
            seg_res = _encode_segment_to_files(
                seg_label=f"chunk_{c_idx + 1:03d}",
                seg_paths=c_paths,
                global_start=c_start,
                chunk_index_for_csv=c_idx,
                local_offset_for_csv=0,
                width=width,
                height=height,
                bps=bps,
                pix_fmt=pix_fmt,
                fps=fps,
                slices=args.slices,
                ffv1_threads=ffv1_threads_per_seg,
                proxy_threads=proxy_threads_per_seg,
                prep_workers=prep_workers_per_seg,
                mkv_out_tmp=mkv_tmp,
                header_out_path=part_header_path,
                csv_out_path=part_csv_path,
                proxy_out_path=part_proxy_path if not args.no_proxy else None,
                proxy_lut=proxy_lut,
                proxy_scale_filter=proxy_scale_filter,
                proxy_fps=proxy_fps,
                proxy_crf=args.proxy_crf,
                proxy_gop=args.proxy_gop,
                logs_dir=logs_dir,
                abort_event=abort_event,
                on_frame_done=_on_frame_done,
            )
            chunk_pixel_hashes = seg_res["pixel_hashes"]
            chunk_src_bytes = seg_res["source_bytes"]
            c_min, c_max = seg_res["pixel_min"], seg_res["pixel_max"]
        else:
            base_sz, rem = divmod(c_len, eff_workers)
            seg_specs = []
            offset = 0
            for s_idx in range(eff_workers):
                sz = base_sz + (1 if s_idx < rem else 0)
                if sz <= 0:
                    continue
                seg_specs.append((s_idx, offset, offset + sz))
                if offset > 0:
                    chunk_seg_boundaries.extend([c_start + offset - 1, c_start + offset])
                    boundary_check_indices.add(c_start + offset - 1)
                    boundary_check_indices.add(c_start + offset)
                offset += sz

            seg_mkv_paths = [parts_dir / f"chunk_{c_idx + 1:03d}_seg{s_i + 1:02d}.ffv1.mkv" for s_i, _, _ in seg_specs]
            seg_hdr_paths = [parts_dir / f"chunk_{c_idx + 1:03d}_seg{s_i + 1:02d}.headers.bin.z" for s_i, _, _ in seg_specs]
            seg_csv_paths = [parts_dir / f"chunk_{c_idx + 1:03d}_seg{s_i + 1:02d}.meta.csv.gz" for s_i, _, _ in seg_specs]
            seg_pxy_paths = [parts_dir / f"chunk_{c_idx + 1:03d}_seg{s_i + 1:02d}.proxy.mp4" for s_i, _, _ in seg_specs]
            csv_merge_tmp = part_csv_path.with_suffix(part_csv_path.suffix + ".tmp")

            seg_results: dict[int, dict[str, Any]] = {}
            try:
                with ThreadPoolExecutor(max_workers=len(seg_specs)) as pool:
                    fut_map = {}
                    for k, (s_i, lo, hi) in enumerate(seg_specs):
                        fut = pool.submit(
                            _encode_segment_to_files,
                            seg_label=f"chunk_{c_idx + 1:03d}_seg{s_i + 1:02d}",
                            seg_paths=c_paths[lo:hi],
                            global_start=c_start + lo,
                            chunk_index_for_csv=c_idx,
                            local_offset_for_csv=lo,
                            width=width,
                            height=height,
                            bps=bps,
                            pix_fmt=pix_fmt,
                            fps=fps,
                            slices=args.slices,
                            ffv1_threads=ffv1_threads_per_seg,
                            proxy_threads=proxy_threads_per_seg,
                            prep_workers=prep_workers_per_seg,
                            mkv_out_tmp=seg_mkv_paths[k],
                            header_out_path=seg_hdr_paths[k],
                            csv_out_path=seg_csv_paths[k],
                            proxy_out_path=seg_pxy_paths[k] if not args.no_proxy else None,
                            proxy_lut=proxy_lut,
                            proxy_scale_filter=proxy_scale_filter,
                            proxy_fps=proxy_fps,
                            proxy_crf=args.proxy_crf,
                            proxy_gop=args.proxy_gop,
                            logs_dir=logs_dir,
                            abort_event=abort_event,
                            on_frame_done=_on_frame_done,
                        )
                        fut_map[fut] = k
                    # Catch main-thread interrupts BEFORE pool.__exit__ waits on workers
                    try:
                        for fut in as_completed(fut_map):
                            k = fut_map[fut]
                            seg_results[k] = fut.result()
                    except BaseException:
                        abort_event.set()
                        raise

                safe_print(
                    f"  [Chunk {c_idx + 1}/{num_chunks}] Lossless stream concat of {len(seg_specs)} FFV1 segments (-c copy)..."
                )
                emit_progress(emit_prog, {
                    "phase": "concat",
                    "chunk_index": c_idx,
                    "num_chunks": num_chunks,
                    "done": global_encoded_done,
                    "total": total_frames,
                    "active_workers": 1,
                })
                concat_media_lossless(seg_mkv_paths, mkv_tmp, "matroska", logs_dir / f"chunk_{c_idx + 1:03d}_concat_mkv.log")
                if not args.no_proxy:
                    concat_media_lossless(
                        seg_pxy_paths, part_proxy_path, "mp4",
                        logs_dir / f"chunk_{c_idx + 1:03d}_concat_proxy.log",
                        extra_args=["-movflags", "+faststart"],
                    )
                merge_header_patch_stores(seg_hdr_paths, part_header_path)

                with gzip.open(csv_merge_tmp, "wt", newline="", encoding="utf-8") as out_c:
                    w = csv.writer(out_c)
                    for p_c in seg_csv_paths:
                        with gzip.open(p_c, "rt", newline="", encoding="utf-8") as in_c:
                            for row in csv.reader(in_c):
                                w.writerow(row)
                os.replace(csv_merge_tmp, part_csv_path)

                chunk_pixel_hashes = []
                chunk_src_bytes = 0
                c_min, c_max = 65535, 0
                for k in range(len(seg_specs)):
                    r = seg_results[k]
                    chunk_pixel_hashes.extend(r["pixel_hashes"])
                    chunk_src_bytes += r["source_bytes"]
                    c_min = min(c_min, r["pixel_min"])
                    c_max = max(c_max, r["pixel_max"])
            except BaseException:
                mkv_tmp.unlink(missing_ok=True)
                raise
            finally:
                for p in (*seg_mkv_paths, *seg_hdr_paths, *seg_csv_paths, *seg_pxy_paths, csv_merge_tmp):
                    p.unlink(missing_ok=True)

        enc_dt = time.perf_counter() - t_c0

        safe_print(f"  [Chunk {c_idx + 1}/{num_chunks}] Verifying {c_len} frames (FFV1 CRC + SHA-256 + EOF)...")
        try:
            verify_res = verify_chunk_bit_exact(
                mkv_tmp, chunk_pixel_hashes, width, height, pix_fmt, bytes_per_pixel,
                progress_every=max(1, args.progress_every),
                emit_prog=emit_prog,
                global_done_offset=c_start,
                global_total=total_frames,
                chunk_index=c_idx,
                num_chunks=num_chunks,
                ffmpeg_threads=global_ffmpeg_threads,
                verify_workers=verify_workers,
            )
            os.replace(mkv_tmp, mkv_path)
        except BaseException:
            mkv_tmp.unlink(missing_ok=True)
            raise

        verify_res["file"] = mkv_path.name
        rec = {
            "chunk_index": c_idx,
            "file": mkv_path.name,
            "pix_fmt": pix_fmt,
            "intra_workers_used": eff_workers,
            "segment_boundaries": chunk_seg_boundaries,
            "start_frame": c_start,
            "end_frame_exclusive": c_end,
            "num_frames": c_len,
            "source_bytes": chunk_src_bytes,
            "size_bytes": mkv_path.stat().st_size,
            "pixel_min": c_min,
            "pixel_max": c_max,
            "encode_end_to_end_sec": round(enc_dt, 2),
            "encode_end_to_end_fps": round(c_len / enc_dt, 2) if enc_dt > 0 else 0.0,
            "verification": verify_res,
        }
        atomic_write_json(part_state_path, rec)
        chunk_records.append(rec)

    # Merge per-chunk metadata CSVs + global timing/drop audit
    csv_path = meta_dir / "frames_metadata.csv.gz"
    csv_tmp = meta_dir / "frames_metadata.csv.gz.tmp"
    dropped_bcd_events = []
    prev_bcd: int | None = None
    prev_epoch: float | None = None
    dt_ms_list: list[float] = []

    with gzip.open(csv_tmp, "wt", newline="", encoding="utf-8") as out_csv:
        writer = csv.writer(out_csv)
        writer.writerow([
            "global_index", "chunk_index", "chunk_frame_index",
            "original_filename", "file_size_bytes", "file_mtime",
            "endian", "pco_timestamp_iso", "pco_timestamp_epoch",
            "pco_bcd_frame", "pco_temp_raw",
            "orig_file_sha256", "orig_pixel_sha256",
        ])
        for p_csv in part_csv_paths:
            with gzip.open(p_csv, "rt", newline="", encoding="utf-8") as in_csv:
                for row in csv.reader(in_csv):
                    writer.writerow(row)
                    bcd_s = row[9]
                    if bcd_s:
                        bcd_v = int(bcd_s)
                        if prev_bcd is not None and bcd_v != prev_bcd + 1:
                            dropped_bcd_events.append({
                                "global_index": int(row[0]),
                                "filename": row[3],
                                "prev_bcd": prev_bcd,
                                "curr_bcd": bcd_v,
                                "gap": bcd_v - prev_bcd - 1,
                            })
                        prev_bcd = bcd_v
                    ep_s = row[8]
                    if ep_s:
                        ep_v = float(ep_s)
                        if prev_epoch is not None:
                            dt_ms_list.append((ep_v - prev_epoch) * 1000.0)
                        prev_epoch = ep_v
    os.replace(csv_tmp, csv_path)

    # Use hard link (or copy fallback) so parts/ remains intact for --resume if interrupted during final hashing
    header_store_path = meta_dir / "tiff_headers.bin.z"
    if len(part_header_paths) == 1:
        link_or_copy(part_header_paths[0], header_store_path)
    else:
        merge_header_patch_stores(part_header_paths, header_store_path)

    proxy_info = None
    proxy_path = out_dir / "02_preview_proxy.mp4"
    if not args.no_proxy:
        if len(part_proxy_paths) == 1:
            link_or_copy(part_proxy_paths[0], proxy_path)
        else:
            concat_media_lossless(
                part_proxy_paths, proxy_path, "mp4",
                logs_dir / "proxy_concat.log",
                extra_args=["-movflags", "+faststart"],
            )
        proxy_probe = probe_video_stream(proxy_path, count_frames=True)
        proxy_nb = int(proxy_probe.get("nb_read_frames") or proxy_probe.get("nb_frames") or -1)
        if proxy_nb != total_frames:
            raise RuntimeError(f"Preview proxy frame count mismatch: {proxy_nb} != {total_frames}")
        proxy_info = {
            "file": proxy_path.name,
            "size_bytes": proxy_path.stat().st_size,
            "stretch_lo": proxy_lo,
            "stretch_hi": proxy_hi,
            "max_dim": args.proxy_max_dim,
            "crf": args.proxy_crf,
            "gop": args.proxy_gop,
            "fps": proxy_fps,
            "nb_frames_verified": proxy_nb,
            "ffprobe": proxy_probe,
        }

    if num_chunks > 1:
        playlist_path = out_dir / "01_master_playlist.m3u"
        playlist_path.write_text("\n".join(r["file"] for r in chunk_records) + "\n", encoding="utf-8")

    total_src_bytes = sum(int(r["source_bytes"]) for r in chunk_records)
    total_master_bytes = sum(int(r["size_bytes"]) for r in chunk_records)
    global_min = min(int(r["pixel_min"]) for r in chunk_records)
    global_max = max(int(r["pixel_max"]) for r in chunk_records)

    dt_stats = {}
    if dt_ms_list:
        dt_arr = np.array(dt_ms_list, dtype=np.float64)
        dt_stats = {
            "count": int(len(dt_arr)),
            "mean_ms": round(float(dt_arr.mean()), 4),
            "std_ms": round(float(dt_arr.std()), 4),
            "min_ms": round(float(dt_arr.min()), 4),
            "max_ms": round(float(dt_arr.max()), 4),
        }

    dataset_info = {
        "schema_version": "1.3",
        "created_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "environment": {
            "python": platform.python_version(),
            "numpy": np.__version__,
            "ffmpeg": get_ffmpeg_version_line(),
            "cli_args": vars(args),
        },
        "source_dir": str(src_dir),
        "source_slice": {"start": start_idx, "end_exclusive": end_idx, "source_total_tifs": len(all_tifs)},
        "first_filename": tif_paths[0].name,
        "last_filename": tif_paths[-1].name,
        "num_frames": total_frames,
        "width": width,
        "height": height,
        "bits_per_sample": bps,
        "master_codec": "ffv1_v3",
        "master_pix_fmt": pix_fmt,
        "master_slices": args.slices,
        "master_slicecrc": 1,
        "intra_workers": intra_workers,
        "fps": fps,
        "fps_source": fps_source,
        "pixel_value_range": {"min": global_min, "max": global_max},
        "source_total_bytes": total_src_bytes,
        "master_total_bytes": total_master_bytes,
        "header_patch_store_bytes": header_store_path.stat().st_size,
        "compression_ratio_pct": round(total_master_bytes / total_src_bytes * 100.0, 2),
        "chunks": chunk_records,
        "preview_proxy": proxy_info,
        "extra_files": extra_files_meta,
        "pco_timing_audit": {
            "dt_ms_stats": dt_stats,
            "dropped_bcd_count": len(dropped_bcd_events),
            "dropped_bcd_events_sample": dropped_bcd_events[:50],
        },
        "total_elapsed_sec": round(time.perf_counter() - t_all0, 2),
    }
    atomic_write_json(meta_dir / "dataset_info.json", dataset_info)

    # Sample + every concat boundary byte-exact full TIFF reconstruction verification
    from piv_archive_read import PivArchiveReader

    reader = PivArchiveReader(out_dir)
    sample_check_indices = sorted(i for i in boundary_check_indices if 0 <= i < total_frames)
    reconstruct_checks = []
    for idx in sample_check_indices:
        rebuilt_bytes = reader.reconstruct_tiff_bytes(idx)
        rebuilt_sha = hashlib.sha256(rebuilt_bytes).hexdigest()
        orig_sha = sha256_file_streaming(tif_paths[idx])
        if rebuilt_sha != orig_sha:
            raise RuntimeError(f"Reconstructed TIFF SHA-256 mismatch at frame {idx}: {rebuilt_sha} != {orig_sha}")
        reconstruct_checks.append({
            "global_index": idx,
            "filename": tif_paths[idx].name,
            "orig_sha256": orig_sha,
            "reconstructed_sha256": rebuilt_sha,
            "byte_exact_match": True,
        })

    verify_cert = {
        "status": "VERIFIED_PASS",
        "verified_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(),
        "all_frames_pixel_sha256_verified": total_frames,
        "chunks": [r["verification"] for r in chunk_records],
        "sample_and_boundary_tiff_reconstruction_sha256": reconstruct_checks,
        "safe_to_archive_note": (
            "All master frames passed FFV1 CRC + per-frame pixel SHA-256 + strict EOF checks, "
            "preview proxy frame count verified, and sample + concat-boundary full TIFF reconstructions "
            "matched original disk SHA-256 byte-for-byte."
        ),
    }
    atomic_write_json(cert_path, verify_cert)
    sums_path, sha_elapsed_sec = write_sha256sums(out_dir, emit_prog=emit_prog)

    # Only remove staging parts/ AFTER 05_SHA256SUMS.txt succeeds completely
    shutil.rmtree(parts_dir, ignore_errors=True)

    final_total_sec = round(time.perf_counter() - t_wall0, 2)
    total_enc_sec = round(sum(float(r.get("encode_end_to_end_sec", 0.0)) for r in chunk_records), 2)
    total_ver_sec = round(sum(float(r.get("verification", {}).get("verify_sec", 0.0)) for r in chunk_records), 2)

    emit_progress(emit_prog, {
        "phase": "done",
        "done": total_frames,
        "total": total_frames,
        "fps": round(total_frames / max(0.1, final_total_sec), 2),
        "eta_sec": 0.0,
    })

    proxy_str = f"{proxy_info['size_bytes'] / 1024**2:.2f} MiB" if proxy_info else "OFF"
    safe_print(
        f"\n[DONE - VERIFIED_PASS] Archive created at: {out_dir}\n"
        f"  Source TIFFs: {total_src_bytes / 1024**2:.2f} MiB -> Master FFV1 ({pix_fmt}): "
        f"{total_master_bytes / 1024**2:.2f} MiB ({dataset_info['compression_ratio_pct']:.2f}%)\n"
        f"  Preview proxy MP4: {proxy_str} | Header patch store: {header_store_path.stat().st_size / 1024:.1f} KiB\n"
        f"  Sample+boundary byte-exact TIFF SHA-256 verified: frames {sample_check_indices} | Cold manifest: {sums_path.name}\n"
        f"  Hardware BCD drops: {len(dropped_bcd_events)} | "
        f"Total elapsed: {final_total_sec:.2f}s "
        f"(encode {total_enc_sec:.1f}s + verify {total_ver_sec:.1f}s + sha256sums {sha_elapsed_sec:.1f}s)"
    )


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Bit-exact lossless PIV TIFF -> FFV1 MKV archival packer.")
    p.add_argument("--src", required=True, help="Read-only source directory containing uncompressed PIV TIFF files.")
    p.add_argument("--out", required=True, help="Target archive directory (must NOT overlap with --src).")
    p.add_argument("--pix-fmt", default="auto", choices=["auto", "gray16le", "gray12le", "gray"])
    p.add_argument("--fps", type=float, default=None)
    p.add_argument("--slices", type=int, default=16, choices=[4, 6, 9, 12, 16, 24, 30])
    p.add_argument("--chunk-frames", type=int, default=0)
    p.add_argument("--intra-workers", type=int, default=1)
    p.add_argument("--ffmpeg-threads", type=int, default=0,
                   help="Explicit FFmpeg thread cap per worker pipeline (0 = auto).")
    p.add_argument("--prep-workers", type=int, default=0,
                   help="Parallel CPU preprocessing threads per segment for SHA-256/LUT (0 = auto, 1..16).")
    p.add_argument("--verify-workers", type=int, default=0,
                   help="Parallel SHA-256 verification threads during decode verify (0 = auto, 1..16).")
    p.add_argument("--resume", action="store_true")
    p.add_argument("--overwrite", action="store_true")
    p.add_argument("--skip-space-check", action="store_true")
    p.add_argument("--start", type=int, default=0)
    p.add_argument("--max-frames", type=int, default=0)
    p.add_argument("--no-proxy", action="store_true")
    p.add_argument("--proxy-max-dim", type=int, default=1280)
    p.add_argument("--proxy-crf", type=int, default=24)
    p.add_argument("--proxy-gop", type=int, default=30)
    p.add_argument("--proxy-fps", type=float, default=0.0)
    p.add_argument("--progress-every", type=int, default=200)
    p.add_argument("--emit-progress", action="store_true")
    return p


if __name__ == "__main__":
    pack_archive(build_parser().parse_args())
