r"""
Companion reader, verifier, and byte-exact TIFF extractor for PIV FFV1 archives created by piv_archive_pack.py.

Note on scaling:
  In-memory metadata (`frame_rows` + `HeaderPatchReader`) uses ~150 MiB for 64,800 PCO frames (~100k–300k
  frames comfortable on typical workstations; million-frame datasets would warrant indexed SQLite/seekable storage).

Usage:
  1. Python streaming API (zero disk extraction for Python/GPU PIV):
       from piv_archive_read import PivArchiveReader
       reader = PivArchiveReader(r"D:\PIV_Archives\MyExp.piv_archive")
       for idx, img_u16 in reader.iter_frames(start=0, end=100):
           ...
  2. CLI inspection / cold-storage verification / on-demand TIFF extraction (for MATLAB / PIVlab / DaVis):
       python piv_archive_read.py info    --archive <dir>
       python piv_archive_read.py verify  --archive <dir>
       python piv_archive_read.py extract --archive <dir> --start 0 --end 100 --out <dir>
"""
from __future__ import annotations

import argparse
from collections import deque
from concurrent.futures import Future, ThreadPoolExecutor
import csv
import gzip
import hashlib
import json
import os
import shutil
import struct
import subprocess
import threading
import time
from pathlib import Path
from typing import Any, BinaryIO, Iterator
import zlib

import numpy as np


def _is_subpath(child: Path, parent: Path) -> bool:
    try:
        child.resolve().relative_to(parent.resolve())
        return True
    except ValueError:
        return False


def _validate_single_filename(name: str, label: str) -> str:
    if not name or name in (".", "..") or Path(name).name != name or "/" in name or "\\" in name or ":" in name:
        raise ValueError(f"Unsafe {label} in archive metadata: {name!r}")
    return name


def _sha256_file_streaming(path: Path, chunk_size: int = 1024 * 1024) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            buf = fh.read(chunk_size)
            if not buf:
                break
            h.update(buf)
    return h.hexdigest()


class _StderrDrainer:
    def __init__(self, stream: BinaryIO, max_keep: int = 65536) -> None:
        self._stream = stream
        self._max_keep = max_keep
        self._chunks: list[bytes] = []
        self._kept = 0
        self._t = threading.Thread(target=self._run, daemon=True)
        self._t.start()

    def _run(self) -> None:
        while True:
            data = self._stream.read(4096)
            if not data:
                break
            if self._kept < self._max_keep:
                take = data[: self._max_keep - self._kept]
                self._chunks.append(take)
                self._kept += len(take)

    def join_text(self) -> str:
        self._t.join()
        return b"".join(self._chunks).decode("utf-8", errors="replace").strip()


def _terminate_ffmpeg_cleanly(proc: subprocess.Popen[bytes], drainer: _StderrDrainer) -> tuple[int, str]:
    """Terminate FFmpeg BEFORE closing stdout to avoid Windows Broken pipe race conditions."""
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait()
    if proc.stdout is not None:
        try:
            proc.stdout.close()
        except OSError:
            pass
    stderr_text = drainer.join_text()
    rc = proc.wait()
    return rc, stderr_text


class HeaderPatchReader:
    """Loads compressed TIFF header/footer template + per-frame patches for byte-exact reconstruction."""

    def __init__(self, store_path: Path) -> None:
        raw = zlib.decompress(store_path.read_bytes())
        if raw[:8] != b"PIVH0001":
            raise ValueError(f"Invalid header patch store magic in {store_path}")
        pos = 8
        t_pre_len = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
        self.template_pre = raw[pos : pos + t_pre_len]
        pos += t_pre_len
        t_post_len = struct.unpack_from("<I", raw, pos)[0]
        pos += 4
        self.template_post = raw[pos : pos + t_post_len]
        pos += t_post_len

        self._raw = raw
        self._frame_offsets: list[int] = []
        n_raw = len(raw)
        while pos < n_raw:
            self._frame_offsets.append(pos)
            mode = raw[pos]
            pos += 1
            if mode == 0:
                n_pre = struct.unpack_from("<I", raw, pos)[0]
                pos += 4 + n_pre * 5
                n_post = struct.unpack_from("<I", raw, pos)[0]
                pos += 4 + n_post * 5
            elif mode == 1:
                pre_len = struct.unpack_from("<I", raw, pos)[0]
                pos += 4 + pre_len
                post_len = struct.unpack_from("<I", raw, pos)[0]
                pos += 4 + post_len
            else:
                raise ValueError(f"Unknown header patch record mode {mode} at offset {pos - 1}")
        if pos != n_raw:
            raise ValueError(f"Corrupt/truncated header patch store {store_path}: pos={pos} != len={n_raw}")

    def __len__(self) -> int:
        return len(self._frame_offsets)

    def get_pre_post(self, frame_idx: int) -> tuple[bytes, bytes]:
        pos = self._frame_offsets[frame_idx]
        raw = self._raw
        mode = raw[pos]
        pos += 1
        if mode == 0:
            pre = bytearray(self.template_pre)
            n_pre = struct.unpack_from("<I", raw, pos)[0]
            pos += 4
            for _ in range(n_pre):
                off, bval = struct.unpack_from("<IB", raw, pos)
                pre[off] = bval
                pos += 5
            post = bytearray(self.template_post)
            n_post = struct.unpack_from("<I", raw, pos)[0]
            pos += 4
            for _ in range(n_post):
                off, bval = struct.unpack_from("<IB", raw, pos)
                post[off] = bval
                pos += 5
            return bytes(pre), bytes(post)
        elif mode == 1:
            pre_len = struct.unpack_from("<I", raw, pos)[0]
            pos += 4
            pre_b = raw[pos : pos + pre_len]
            pos += pre_len
            post_len = struct.unpack_from("<I", raw, pos)[0]
            pos += 4
            post_b = raw[pos : pos + post_len]
            return pre_b, post_b
        raise ValueError(f"Unknown mode {mode}")


class PivArchiveReader:
    def __init__(self, archive_dir: str | Path) -> None:
        self.archive_dir = Path(archive_dir).resolve()
        self.meta_dir = self.archive_dir / "03_metadata"
        info_path = self.meta_dir / "dataset_info.json"
        if not info_path.exists():
            raise FileNotFoundError(f"Not a valid PIV archive (missing {info_path})")
        self.info: dict[str, Any] = json.loads(info_path.read_text(encoding="utf-8"))
        self.width: int = int(self.info["width"])
        self.height: int = int(self.info["height"])
        self.bps: int = int(self.info["bits_per_sample"])
        self.pix_fmt: str = str(self.info["master_pix_fmt"])
        self.num_frames: int = int(self.info["num_frames"])
        self.fps: float = float(self.info["fps"])
        self.bytes_per_pixel: int = self.bps // 8
        self.frame_bytes: int = self.width * self.height * self.bytes_per_pixel
        self.dtype = np.dtype("<u2") if self.bps == 16 else np.dtype("u1")
        self._rows_cache: list[dict[str, str]] | None = None
        self._header_reader: HeaderPatchReader | None = None

    @property
    def frame_rows(self) -> list[dict[str, str]]:
        if self._rows_cache is None:
            csv_path = self.meta_dir / "frames_metadata.csv.gz"
            with gzip.open(csv_path, "rt", encoding="utf-8", newline="") as fh:
                self._rows_cache = list(csv.DictReader(fh))
        return self._rows_cache

    @property
    def header_reader(self) -> HeaderPatchReader:
        if self._header_reader is None:
            self._header_reader = HeaderPatchReader(self.meta_dir / "tiff_headers.bin.z")
        return self._header_reader

    def _is_hash_unique_in_window(self, c_start: int, c_num: int, local_start: int, radius: int = 24) -> bool:
        """Prevent false lock on duplicate/identical frames (e.g., dark/saturated frames) during fast seek."""
        rows = self.frame_rows
        target_sha = rows[c_start + local_start]["orig_pixel_sha256"]
        w_lo = max(0, local_start - radius)
        w_hi = min(c_num, local_start + radius + 1)
        matches = sum(1 for k in range(w_lo, w_hi) if rows[c_start + k]["orig_pixel_sha256"] == target_sha)
        return matches == 1

    def _iter_chunk_raw_bytes(self, chunk: dict[str, Any], local_start: int, local_end: int) -> Iterator[bytes]:
        """
        Stream raw pixel bytes for [local_start, local_end) inside a single all-intra FFV1 MKV chunk.
        For large local_start offsets (>= 16) with locally unique target SHA-256, uses O(1) keyframe `-ss`
        seek locked by cryptographic per-frame SHA-256 verification, with automatic exact `trim` fallback.
        """
        mkv_path = (self.archive_dir / chunk["file"]).resolve()
        if not _is_subpath(mkv_path, self.archive_dir):
            raise ValueError(f"Unsafe chunk file path outside archive: {chunk['file']!r}")
        count = local_end - local_start
        if count <= 0:
            return

        c_start = int(chunk["start_frame"])
        c_num = int(chunk["num_frames"])

        # Fast O(1) keyframe seek path (only when target frame hash is unique in seek window)
        if local_start >= 16 and self.fps > 0 and self._is_hash_unique_in_window(c_start, c_num, local_start, radius=24):
            rows = self.frame_rows
            target_sha = rows[c_start + local_start]["orig_pixel_sha256"]
            seek_sec = max(0.0, (local_start - 4) / self.fps)
            max_probe = 24
            fast_cmd = [
                "ffmpeg", "-v", "error",
                "-err_detect", "+crccheck+explode",
                "-ss", f"{seek_sec:.6f}",
                "-i", str(mkv_path),
                "-frames:v", str(count + max_probe),
                "-fps_mode", "passthrough",
                "-f", "rawvideo", "-pix_fmt", self.pix_fmt,
                "pipe:1",
            ]
            proc = subprocess.Popen(fast_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            assert proc.stdout is not None and proc.stderr is not None
            drainer = _StderrDrainer(proc.stderr)
            locked = False
            yielded = 0
            try:
                for _ in range(max_probe):
                    buf = proc.stdout.read(self.frame_bytes)
                    if len(buf) != self.frame_bytes:
                        break
                    if hashlib.sha256(buf).hexdigest() == target_sha:
                        locked = True
                        yielded = 1
                        yield buf
                        break
                if locked:
                    for offset in range(1, count):
                        buf = proc.stdout.read(self.frame_bytes)
                        if len(buf) != self.frame_bytes:
                            raise RuntimeError(f"Short read during fast seek on {mkv_path.name} after {yielded}/{count}")
                        exp_sha = rows[c_start + local_start + offset]["orig_pixel_sha256"]
                        if hashlib.sha256(buf).hexdigest() != exp_sha:
                            raise RuntimeError(
                                f"SHA-256 mismatch during fast seek on {mkv_path.name} at global frame {c_start + local_start + offset}"
                            )
                        yielded += 1
                        yield buf
                    return
            finally:
                # Terminate BEFORE closing stdout; all yielded frames are already cryptographically SHA-256 locked.
                _terminate_ffmpeg_cleanly(proc, drainer)

        # Exact frame-indexed decode path (full chunk or exact trim)
        if local_start == 0 and local_end == c_num:
            cmd = [
                "ffmpeg", "-v", "error",
                "-err_detect", "+crccheck+explode",
                "-i", str(mkv_path),
                "-fps_mode", "passthrough",
                "-f", "rawvideo", "-pix_fmt", self.pix_fmt,
                "pipe:1",
            ]
        else:
            cmd = [
                "ffmpeg", "-v", "error",
                "-err_detect", "+crccheck+explode",
                "-i", str(mkv_path),
                "-vf", f"trim=start_frame={local_start}:end_frame={local_end},setpts=PTS-STARTPTS",
                "-fps_mode", "passthrough",
                "-f", "rawvideo", "-pix_fmt", self.pix_fmt,
                "pipe:1",
            ]

        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        assert proc.stdout is not None and proc.stderr is not None
        drainer = _StderrDrainer(proc.stderr)
        got = 0
        read_err: str | None = None
        completed_normally = False
        try:
            for _ in range(count):
                buf = proc.stdout.read(self.frame_bytes)
                if len(buf) != self.frame_bytes:
                    read_err = f"Short read from {mkv_path.name} after {got}/{count} frames"
                    break
                got += 1
                yield buf
            if read_err is None:
                extra = proc.stdout.read(1)
                if extra:
                    read_err = f"Unexpected trailing bytes in {mkv_path.name} after {count} frames"
                else:
                    completed_normally = True
        finally:
            if completed_normally:
                try:
                    proc.stdout.close()
                except OSError:
                    pass
                stderr_text = drainer.join_text()
                rc = proc.wait()
            else:
                # Caller broke out early or short read occurred: terminate cleanly to avoid hang
                rc, stderr_text = _terminate_ffmpeg_cleanly(proc, drainer)

        if read_err is not None or (completed_normally and (rc != 0 or stderr_text)):
            raise RuntimeError(
                f"FFmpeg decode error on {mkv_path.name} (rc={rc}): {read_err or ''} | stderr={stderr_text!r}"
            )

    def iter_raw_bytes(self, start: int = 0, end: int | None = None) -> Iterator[tuple[int, bytes]]:
        if end is None:
            end = self.num_frames
        if not (0 <= start <= end <= self.num_frames):
            raise ValueError(f"Invalid slice [{start}:{end}] for archive with {self.num_frames} frames")
        for chunk in self.info["chunks"]:
            c_start = int(chunk["start_frame"])
            c_end = int(chunk["end_frame_exclusive"])
            lo = max(start, c_start)
            hi = min(end, c_end)
            if lo >= hi:
                continue
            for offset, raw_b in enumerate(self._iter_chunk_raw_bytes(chunk, lo - c_start, hi - c_start)):
                yield lo + offset, raw_b

    def iter_frames(self, start: int = 0, end: int | None = None) -> Iterator[tuple[int, np.ndarray]]:
        for idx, raw_b in self.iter_raw_bytes(start=start, end=end):
            arr = np.frombuffer(raw_b, dtype=self.dtype).reshape(self.height, self.width).copy()
            yield idx, arr

    def get_frame(self, index: int) -> np.ndarray:
        for _, arr in self.iter_frames(start=index, end=index + 1):
            return arr
        raise IndexError(f"Frame {index} out of range")

    def reconstruct_tiff_bytes(self, index: int, raw_pixel_bytes: bytes | None = None) -> bytes:
        """Reconstruct 100% byte-exact original TIFF bytes (including original PCO header/Tag 50495)."""
        if raw_pixel_bytes is None:
            raw_pixel_bytes = next(self.iter_raw_bytes(index, index + 1))[1]
        pre, post = self.header_reader.get_pre_post(index)
        endian = self.frame_rows[index]["endian"]
        if self.bps == 16 and endian == ">":
            disk_pixels = np.frombuffer(raw_pixel_bytes, dtype="<u2").astype(">u2").tobytes()
        else:
            disk_pixels = raw_pixel_bytes
        return pre + disk_pixels + post

    def _probe_chunk(self, mkv_path: Path) -> None:
        res = subprocess.run(
            [
                "ffprobe", "-v", "error", "-select_streams", "v:0",
                "-show_entries", "stream=codec_name,pix_fmt,width,height",
                "-of", "json", str(mkv_path),
            ],
            capture_output=True, text=True, check=True,
        )
        s = json.loads(res.stdout)["streams"][0]
        if s.get("codec_name") != "ffv1" or s.get("pix_fmt") != self.pix_fmt:
            raise RuntimeError(f"Stream mismatch in {mkv_path.name}: {s}")
        if int(s.get("width", -1)) != self.width or int(s.get("height", -1)) != self.height:
            raise RuntimeError(f"Resolution mismatch in {mkv_path.name}: {s}")

    def verify_all(
        self,
        progress_every: int = 500,
        emit_progress: bool = False,
        verify_workers: int = 4,
    ) -> dict[str, Any]:
        """
        Comprehensive cold-storage audit:
          1. Verify 05_SHA256SUMS.txt (if present) across all archive files.
          2. Verify ffprobe stream properties for all master chunks.
          3. Verify header patch store integrity & frame count.
          4. Verify extra_files (.tif.rec, etc.) SHA-256.
          5. Full FFV1 CRC-exploding decode & per-frame pixel SHA-256 verification.
          6. Sample full TIFF reconstruction SHA-256 check (first/mid/last frames).
        """
        def _emit(step: int, status: str, detail: str = "", done: int = 0, total: int = 0, fps: float = 0.0) -> None:
            if emit_progress:
                print(
                    "@@PROGRESS "
                    + json.dumps({"phase": "verify", "step": step, "status": status, "detail": detail, "done": done, "total": total, "fps": round(fps, 2)}, ensure_ascii=False),
                    flush=True,
                )

        t0 = time.perf_counter()
        rows = self.frame_rows
        if len(rows) != self.num_frames:
            raise RuntimeError(f"Manifest row count {len(rows)} != info num_frames {self.num_frames}")

        # 1. Check 05_SHA256SUMS.txt if present
        _emit(0, "running")
        sums_checked = 0
        sums_path = self.archive_dir / "05_SHA256SUMS.txt"
        if sums_path.exists():
            sum_lines = [ln.strip() for ln in sums_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            total_sum_lines = len(sum_lines)
            for line in sum_lines:
                exp_sha, rel = line.split("  ", 1)
                fp = (self.archive_dir / rel).resolve()
                if not _is_subpath(fp, self.archive_dir):
                    raise ValueError(f"Unsafe path in 05_SHA256SUMS.txt: {rel!r}")
                if not fp.exists():
                    raise RuntimeError(f"Missing file listed in 05_SHA256SUMS.txt: {rel}")
                _emit(0, "running", rel, sums_checked, total_sum_lines)
                got_sha = _sha256_file_streaming(fp)
                if got_sha != exp_sha:
                    raise RuntimeError(f"Cold-storage bit-rot detected in {rel}: {got_sha} != {exp_sha}")
                sums_checked += 1
        _emit(0, "pass", f"{sums_checked} files")

        # 2. ffprobe all chunks
        _emit(1, "running")
        for chunk in self.info["chunks"]:
            cp = (self.archive_dir / chunk["file"]).resolve()
            if not _is_subpath(cp, self.archive_dir):
                raise ValueError(f"Unsafe chunk path in dataset_info.json: {chunk['file']!r}")
            self._probe_chunk(cp)
        _emit(1, "pass")

        # 3. Header patch store integrity
        _emit(2, "running")
        hr = self.header_reader
        if len(hr) != self.num_frames:
            raise RuntimeError(f"HeaderPatchReader frame count {len(hr)} != {self.num_frames}")
        _emit(2, "pass", f"{len(hr)} frames")

        # 4. Extra sidecar files SHA-256
        _emit(3, "running")
        extra_checked = 0
        for ef in self.info.get("extra_files", []):
            safe_ef = _validate_single_filename(str(ef["name"]), "extra_file")
            fp = (self.meta_dir / "extra_files" / safe_ef).resolve()
            if not _is_subpath(fp, self.meta_dir / "extra_files"):
                raise ValueError(f"Unsafe extra_file path: {ef['name']!r}")
            if not fp.exists():
                raise RuntimeError(f"Missing extra metadata file: {fp}")
            got = _sha256_file_streaming(fp)
            if got != ef["sha256"]:
                raise RuntimeError(f"Extra file SHA-256 mismatch for {ef['name']}: {got} != {ef['sha256']}")
            extra_checked += 1
        _emit(3, "pass", f"{extra_checked} files")

        # 5. Full stream FFV1 decode + pipelined per-frame pixel SHA-256 + main-thread sample TIFF rebuild
        _emit(4, "running", "", 0, self.num_frames, 0.0)
        sample_rebuild_ids = set([0, self.num_frames // 2, self.num_frames - 1])
        rebuilt_checked = 0
        verified = 0
        t_dec0 = time.perf_counter()
        eff_vworkers = max(1, min(16, int(verify_workers)))
        max_inflight = max(2, eff_vworkers * 2)

        def _check_pixel_sha(f_idx: int, raw_buf: bytes, exp_sha: str) -> None:
            got_sha = hashlib.sha256(raw_buf).hexdigest()
            if got_sha != exp_sha:
                raise RuntimeError(f"VERIFY FAILED at frame {f_idx}: {got_sha} != {exp_sha}")

        def _report_step5() -> None:
            nonlocal verified
            verified += 1
            if verified % max(1, progress_every) == 0 or verified == self.num_frames:
                el = time.perf_counter() - t_dec0
                fps_now = verified / max(1e-6, el)
                print(
                    f"  Verified {verified}/{self.num_frames} frames ({verified/self.num_frames*100:.1f}%) | "
                    f"{fps_now:.1f} fps",
                    flush=True,
                )
                _emit(4, "running", "", verified, self.num_frames, fps_now)

        pool: ThreadPoolExecutor | None = ThreadPoolExecutor(max_workers=eff_vworkers) if eff_vworkers > 1 else None
        inflight: deque[Future[None]] = deque()
        gen = self.iter_raw_bytes(0, self.num_frames)
        try:
            for idx, raw_b in gen:
                if idx in sample_rebuild_ids:
                    tiff_b = self.reconstruct_tiff_bytes(idx, raw_pixel_bytes=raw_b)
                    if hashlib.sha256(tiff_b).hexdigest() != rows[idx]["orig_file_sha256"]:
                        raise RuntimeError(f"Sample full TIFF reconstruction SHA-256 failed at frame {idx}")
                    rebuilt_checked += 1
                exp_sha = rows[idx]["orig_pixel_sha256"]
                if pool is None:
                    _check_pixel_sha(idx, raw_b, exp_sha)
                    _report_step5()
                else:
                    inflight.append(pool.submit(_check_pixel_sha, idx, raw_b, exp_sha))
                    if len(inflight) >= max_inflight:
                        inflight.popleft().result()
                        _report_step5()
            while inflight:
                inflight.popleft().result()
                _report_step5()
            if verified != self.num_frames:
                raise RuntimeError(f"VERIFY FAILED: verified {verified} != expected {self.num_frames}")
        finally:
            gen.close()
            if pool is not None:
                pool.shutdown(wait=True, cancel_futures=True)

        _emit(4, "pass", f"{verified} frames", verified, self.num_frames, verified / max(1e-6, time.perf_counter() - t_dec0))
        _emit(5, "pass", f"{rebuilt_checked} samples")

        dt = time.perf_counter() - t0
        return {
            "status": "VERIFIED_PASS",
            "frames_verified": verified,
            "sha256sums_files_checked": sums_checked,
            "header_patch_frames_checked": len(hr),
            "extra_files_checked": extra_checked,
            "sample_full_tiff_rebuilds_verified": rebuilt_checked,
            "elapsed_sec": round(dt, 2),
            "decode_fps": round(verified / max(1e-6, time.perf_counter() - t_dec0), 2),
        }

    def extract_tiffs(
        self,
        out_dir: str | Path,
        start: int = 0,
        end: int | None = None,
        verify_sha: bool = True,
        copy_extra: bool = True,
        progress_every: int = 200,
        emit_progress: bool = False,
    ) -> tuple[int, str, str]:
        """Extract [start, end) back to byte-exact original TIFF files (preserving mtime & optional extra files)."""
        out_p = Path(out_dir).resolve()
        if _is_subpath(out_p, self.archive_dir):
            raise ValueError(f"Refusing to extract inside archive directory: {out_p}")
        orig_src = self.info.get("source_dir")
        if orig_src:
            orig_src_p = Path(str(orig_src)).resolve()
            if _is_subpath(out_p, orig_src_p):
                raise ValueError(f"Refusing to extract back into read-only original source directory: {out_p}")
        out_p.mkdir(parents=True, exist_ok=True)
        rows = self.frame_rows
        end_eff = self.num_frames if end is None else end
        if not (0 <= start < end_eff <= self.num_frames):
            raise ValueError(f"Invalid extract slice [{start}:{end_eff}] for {self.num_frames} frames")
        total = end_eff - start
        count = 0
        first_name = ""
        last_name = ""
        t0 = time.perf_counter()

        for idx, raw_b in self.iter_raw_bytes(start=start, end=end_eff):
            row = rows[idx]
            safe_name = _validate_single_filename(str(row["original_filename"]), "original_filename")
            tiff_bytes = self.reconstruct_tiff_bytes(idx, raw_pixel_bytes=raw_b)
            if verify_sha:
                got_sha = hashlib.sha256(tiff_bytes).hexdigest()
                if got_sha != row["orig_file_sha256"]:
                    raise RuntimeError(
                        f"Extracted TIFF SHA-256 mismatch at frame {idx} ({safe_name}): "
                        f"{got_sha} != {row['orig_file_sha256']}"
                    )
            dst = out_p / safe_name
            dst.write_bytes(tiff_bytes)
            if row.get("file_mtime"):
                try:
                    mt = float(row["file_mtime"])
                    os.utime(dst, (mt, mt))
                except OSError:
                    pass
            if count == 0:
                first_name = row["original_filename"]
            last_name = row["original_filename"]
            count += 1
            if count % max(1, progress_every) == 0 or count == total:
                el = time.perf_counter() - t0
                fps_now = count / max(1e-6, el)
                eta = (total - count) / max(0.1, fps_now)
                print(f"  Extracted {count}/{total} TIFFs ({fps_now:.1f} fps)...", flush=True)
                if emit_progress:
                    print(
                        "@@PROGRESS "
                        + json.dumps({"phase": "extracting", "done": count, "total": total, "fps": round(fps_now, 2), "eta_sec": round(eta, 1)}, ensure_ascii=False),
                        flush=True,
                    )

        if copy_extra:
            extra_src = self.meta_dir / "extra_files"
            if extra_src.is_dir():
                for p in extra_src.iterdir():
                    if p.is_file():
                        shutil.copy2(p, out_p / p.name)

        return count, first_name, last_name


def main() -> None:
    parser = argparse.ArgumentParser(description="Read, verify, or extract byte-exact TIFFs from a PIV FFV1 archive.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_info = sub.add_parser("info", help="Show archive summary metadata.")
    p_info.add_argument("--archive", required=True)

    p_ver = sub.add_parser("verify", help="Run full cold-storage audit (SHA256SUMS, FFV1 CRC, pixel SHA-256, metadata).")
    p_ver.add_argument("--archive", required=True)
    p_ver.add_argument("--progress-every", type=int, default=500)
    p_ver.add_argument("--emit-progress", action="store_true")
    p_ver.add_argument("--verify-workers", type=int, default=4, help="Parallel pixel SHA-256 workers (1..16).")

    p_ext = sub.add_parser("extract", help="Extract [start, end) frames (0-based) back to byte-exact original TIFFs.")
    p_ext.add_argument("--archive", required=True)
    p_ext.add_argument("--out", required=True)
    p_ext.add_argument("--start", type=int, default=0, help="0-based start frame index (inclusive).")
    p_ext.add_argument("--end", type=int, default=None, help="0-based end frame index (exclusive).")
    p_ext.add_argument("--no-verify-sha", action="store_true")
    p_ext.add_argument("--no-copy-extra", action="store_true", help="Do not copy .tif.rec sidecar files.")
    p_ext.add_argument("--progress-every", type=int, default=200)
    p_ext.add_argument("--emit-progress", action="store_true")

    args = parser.parse_args()
    reader = PivArchiveReader(args.archive)

    if args.cmd == "info":
        print(json.dumps(reader.info, indent=2, ensure_ascii=False))
    elif args.cmd == "verify":
        res = reader.verify_all(
            progress_every=args.progress_every,
            emit_progress=args.emit_progress,
            verify_workers=args.verify_workers,
        )
        print(json.dumps(res, indent=2, ensure_ascii=False))
    elif args.cmd == "extract":
        n, fn0, fn1 = reader.extract_tiffs(
            args.out,
            start=args.start,
            end=args.end,
            verify_sha=not args.no_verify_sha,
            copy_extra=not args.no_copy_extra,
            progress_every=args.progress_every,
            emit_progress=args.emit_progress,
        )
        print(
            f"Extracted {n} byte-exact TIFF frames ({fn0} .. {fn1}) to {Path(args.out).resolve()} "
            f"(SHA-256 verified={not args.no_verify_sha})"
        )


if __name__ == "__main__":
    main()
