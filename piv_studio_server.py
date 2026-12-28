"""
PIV Lossless Studio — Local Zero-Dependency Desktop Web Server & Multi-Process Orchestrator.

Security & reliability guarantees:
- Strictly bound to 127.0.0.1 (loopback only; never exposed to LAN).
- Per-session random 256-bit CSRF token (`X-PIV-Token`, constant-time compared via `hmac.compare_digest`)
  plus strict `Host` & `Origin` loopback checks on POST requests.
- Bidirectional path containment guards, strict single-segment target folder name validation, drive-root
  and script-dir protection, global per-drive free-space preflight, and safe overwrite gating.
- Symlink-resistant `/api/open-proxy` restricted exclusively to `02_preview_proxy.mp4` inside verified archives.
- Generation-numbered (`run_id`) + `threading.Event` cancellation across Pack / Extract / Verify pipelines,
  preventing orphan processes, stop-to-failed overwrites, lock-held disk I/O, or `--resume` checkpoint deletion.
- Global FFmpeg thread budgeting across parallel workers to prevent CPU thread oversubscription.
"""
from __future__ import annotations

import argparse
from collections import deque
import csv
import ctypes
import ctypes.wintypes as wt
import datetime
import gzip
import hmac
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import threading
import time
from typing import Any
from urllib.parse import urlparse
import webbrowser

SCRIPT_DIR = Path(__file__).resolve().parent
PACK_SCRIPT = SCRIPT_DIR / "piv_archive_pack.py"
READ_SCRIPT = SCRIPT_DIR / "piv_archive_read.py"
PREVIEW_SCRIPT = SCRIPT_DIR / "piv_make_preview_mp4.py"
UI_HTML_PATH = SCRIPT_DIR / "piv_studio_ui.html"
STUDIO_LOG_DIR = SCRIPT_DIR / "studio_logs"
STUDIO_HISTORY_LOG = STUDIO_LOG_DIR / "run_history.log"
_HISTORY_LOG_MAX_BYTES = 10 * 1024 * 1024
_HISTORY_LOG_LOCK = threading.Lock()

if str(SCRIPT_DIR) not in sys.path:
    sys.path.insert(0, str(SCRIPT_DIR))

from piv_archive_pack import (  # noqa: E402
    is_safe_archive_dir_for_overwrite,
    is_subpath,
    natural_sort_key,
)

_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_WIN_INVALID_CHARS_RE = re.compile(r'[<>:"/\\|?*\x00-\x1f]')
_WIN_RESERVED_NAMES = {
    "CON", "PRN", "AUX", "NUL",
    *(f"COM{i}" for i in range(1, 10)),
    *(f"LPT{i}" for i in range(1, 10)),
}
_BROWSE_LOCK = threading.Lock()


class BatchNotRunningError(RuntimeError):
    """Raised when attempting to enqueue a task into a pack batch that is no longer running."""


if os.name == "nt":
    _TH32CS_SNAPPROCESS = 0x00000002
    _PROCESS_SUSPEND_RESUME = 0x0800
    _PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
    _INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

    class _PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [
            ("dwSize", wt.DWORD),
            ("cntUsage", wt.DWORD),
            ("th32ProcessID", wt.DWORD),
            ("th32DefaultHeapID", ctypes.c_size_t),
            ("th32ModuleID", wt.DWORD),
            ("cntThreads", wt.DWORD),
            ("th32ParentProcessID", wt.DWORD),
            ("pcPriClassBase", wt.LONG),
            ("dwFlags", wt.DWORD),
            ("szExeFile", wt.WCHAR * 260),
        ]

    class _PROCESS_BASIC_INFORMATION(ctypes.Structure):
        _fields_ = [
            ("ExitStatus", wt.LONG),
            ("PebBaseAddress", ctypes.c_void_p),
            ("AffinityMask", ctypes.c_size_t),
            ("BasePriority", wt.LONG),
            ("UniqueProcessId", ctypes.c_size_t),
            ("InheritedFromUniqueProcessId", ctypes.c_size_t),
        ]

    _k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    _ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
    _k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
    _k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
    _k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _k32.Process32FirstW.restype = wt.BOOL
    _k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(_PROCESSENTRY32W)]
    _k32.Process32NextW.restype = wt.BOOL
    _k32.OpenProcess.argtypes = [wt.DWORD, wt.BOOL, wt.DWORD]
    _k32.OpenProcess.restype = wt.HANDLE
    _k32.CloseHandle.argtypes = [wt.HANDLE]
    _k32.CloseHandle.restype = wt.BOOL
    _k32.GetProcessTimes.argtypes = [
        wt.HANDLE,
        ctypes.POINTER(wt.FILETIME),
        ctypes.POINTER(wt.FILETIME),
        ctypes.POINTER(wt.FILETIME),
        ctypes.POINTER(wt.FILETIME),
    ]
    _k32.GetProcessTimes.restype = wt.BOOL
    _ntdll.NtSuspendProcess.argtypes = [wt.HANDLE]
    _ntdll.NtSuspendProcess.restype = wt.LONG
    _ntdll.NtResumeProcess.argtypes = [wt.HANDLE]
    _ntdll.NtResumeProcess.restype = wt.LONG
    _ntdll.NtQueryInformationProcess.argtypes = [
        wt.HANDLE,
        wt.ULONG,
        ctypes.c_void_p,
        wt.ULONG,
        ctypes.POINTER(wt.ULONG),
    ]
    _ntdll.NtQueryInformationProcess.restype = wt.LONG


def _get_win_process_parent_pid(handle: int) -> int | None:
    pbi = _PROCESS_BASIC_INFORMATION()
    ret_len = wt.ULONG(0)
    status = _ntdll.NtQueryInformationProcess(
        handle, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), ctypes.byref(ret_len)
    )
    if status != 0:
        return None
    return int(pbi.InheritedFromUniqueProcessId)


def _get_win_process_ctime(handle: int) -> int | None:
    ct = wt.FILETIME()
    et = wt.FILETIME()
    kt = wt.FILETIME()
    ut = wt.FILETIME()
    if not _k32.GetProcessTimes(handle, ctypes.byref(ct), ctypes.byref(et), ctypes.byref(kt), ctypes.byref(ut)):
        return None
    return (ct.dwHighDateTime << 32) | ct.dwLowDateTime


def _get_win_tree_pids(root_pid: int) -> list[int]:
    snap = _k32.CreateToolhelp32Snapshot(_TH32CS_SNAPPROCESS, 0)
    if snap == _INVALID_HANDLE_VALUE:
        return [root_pid]
    try:
        children: dict[int, list[int]] = {}
        pe = _PROCESSENTRY32W()
        pe.dwSize = ctypes.sizeof(_PROCESSENTRY32W)
        ok = _k32.Process32FirstW(snap, ctypes.byref(pe))
        while ok:
            children.setdefault(int(pe.th32ParentProcessID), []).append(int(pe.th32ProcessID))
            ok = _k32.Process32NextW(snap, ctypes.byref(pe))
        out: list[int] = []
        queue: list[int] = [root_pid]
        seen: set[int] = set()
        while queue:
            pid = queue.pop(0)
            if pid in seen:
                continue
            seen.add(pid)
            out.append(pid)
            queue.extend(children.get(pid, []))
        return out
    finally:
        _k32.CloseHandle(snap)


def _close_suspended_handles(handles: list[int]) -> None:
    if os.name != "nt":
        return
    for h in handles:
        if h:
            try:
                _k32.CloseHandle(h)
            except OSError:
                pass


def _resume_and_close_handles(handles: list[int]) -> None:
    if not handles:
        return
    if os.name == "nt":
        for h in reversed(handles):
            if h:
                try:
                    _ntdll.NtResumeProcess(h)
                finally:
                    try:
                        _k32.CloseHandle(h)
                    except OSError:
                        pass
    else:
        for pid in reversed(handles):
            try:
                os.kill(pid, signal.SIGCONT)
            except OSError:
                pass


def _suspend_process_tree(proc: subprocess.Popen[Any] | None) -> list[int]:
    """
    Freeze root process + verified descendants without losing encoding progress.
    Returns open OS handles (Windows) or PIDs (POSIX) pinned to the exact suspended processes.
    """
    if proc is None or proc.poll() is not None:
        return []
    if os.name != "nt":
        try:
            os.kill(proc.pid, signal.SIGSTOP)
            return [proc.pid]
        except OSError:
            return []

    access = _PROCESS_SUSPEND_RESUME | _PROCESS_QUERY_LIMITED_INFORMATION
    root_pid = int(proc.pid)
    root_h = _k32.OpenProcess(access, False, root_pid)
    if not root_h:
        return []
    handles: list[int] = []
    suspended_pids: set[int] = set()
    try:
        if proc.poll() is not None:
            _k32.CloseHandle(root_h)
            return []
        root_ctime = _get_win_process_ctime(root_h)
        if _ntdll.NtSuspendProcess(root_h) != 0:
            _k32.CloseHandle(root_h)
            return []
        handles.append(root_h)
        suspended_pids.add(root_pid)

        # Loop snapshot passes until converged (cap 5): catches grandchildren/great-grandchildren spawned mid-freeze.
        for _ in range(5):
            added_in_pass = 0
            for pid in _get_win_tree_pids(root_pid):
                if pid in suspended_pids:
                    continue
                h = _k32.OpenProcess(access, False, pid)
                if not h:
                    continue
                child_ctime = _get_win_process_ctime(h)
                parent_pid = _get_win_process_parent_pid(h)
                # Double PID-reuse guard: must be created >= root_ctime AND its live kernel parent must be in our tree.
                if (
                    (root_ctime is not None and child_ctime is not None and child_ctime < root_ctime)
                    or (parent_pid is not None and parent_pid not in suspended_pids)
                ):
                    _k32.CloseHandle(h)
                    continue
                if _ntdll.NtSuspendProcess(h) == 0:
                    handles.append(h)
                    suspended_pids.add(pid)
                    added_in_pass += 1
                else:
                    _k32.CloseHandle(h)
            if added_in_pass == 0:
                break
        return handles
    except BaseException:
        _resume_and_close_handles(handles)
        raise


def _kill_process_tree(proc: subprocess.Popen[Any] | None) -> None:
    if proc is None or proc.poll() is not None:
        return
    if os.name == "nt":
        subprocess.run(
            ["taskkill", "/T", "/F", "/PID", str(proc.pid)],
            capture_output=True,
        )
    else:
        proc.terminate()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait()


def _harvest_ffmpeg_logs(
    out_dir: Path,
    max_per_file: int = 4096,
    max_files: int = 24,
    max_total_bytes: int = 65536,
) -> dict[str, str]:
    """Read non-empty FFmpeg stderr logs from out_dir/03_metadata/logs before temp cleanup removes them."""
    meta_dir = out_dir / "03_metadata"
    logs_dir = meta_dir / "logs"
    collected: dict[str, str] = {}
    if (
        out_dir.is_symlink()
        or meta_dir.is_symlink()
        or logs_dir.is_symlink()
        or not logs_dir.is_dir()
    ):
        return collected
    try:
        out_root = out_dir.resolve()
        logs_root = logs_dir.resolve()
        if not is_subpath(logs_root, out_root):
            return collected
        total_kept = 0
        for p in sorted(logs_dir.glob("*.log")):
            if len(collected) >= max_files or total_kept >= max_total_bytes:
                break
            if not p.is_file() or p.is_symlink():
                continue
            try:
                rp = p.resolve()
                if not is_subpath(rp, logs_root):
                    continue
                sz = rp.stat().st_size
                if sz <= 0:
                    continue
                cap = min(max_per_file, max_total_bytes - total_kept)
                with rp.open("rb") as fh:
                    if sz > cap:
                        fh.seek(max(0, sz - cap))
                        raw = b"...(truncated)...\n" + fh.read(cap)
                    else:
                        raw = fh.read(cap)
                txt = raw.decode("utf-8", errors="replace").strip()
                if txt:
                    collected[p.name] = txt
                    total_kept += len(raw)
            except OSError:
                continue
    except OSError:
        return collected
    return collected


def _append_run_history(
    event: str,
    fields: dict[str, Any],
    log_tail: list[str] | None = None,
    ffmpeg_logs: dict[str, str] | None = None,
) -> None:
    """
    Thread-safe, lock-isolated persistent run & error log under SCRIPT_DIR/studio_logs/run_history.log.
    Never called while holding StudioOrchestrator._lock; guaranteed never to raise into active pipelines.
    """
    try:
        ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        lines = [
            "================================================================================",
            f"[{ts}] EVENT: {event}",
        ]
        for k, v in fields.items():
            if isinstance(v, (dict, list)):
                v_str = json.dumps(v, ensure_ascii=False, default=str)
            else:
                v_str = str(v)
            lines.append(f"  {k}: {v_str}")
        if log_tail:
            lines.append(f"  --- stdout/stderr tail (last {len(log_tail)} lines) ---")
            for ln in log_tail:
                lines.append(f"    {ln}")
        if ffmpeg_logs:
            for fname, content in ffmpeg_logs.items():
                lines.append(f"  --- ffmpeg stderr ({fname}) ---")
                for ln in content.splitlines():
                    lines.append(f"    {ln}")
        entry = "\n".join(lines) + "\n"

        with _HISTORY_LOG_LOCK:
            STUDIO_LOG_DIR.mkdir(parents=True, exist_ok=True)
            if STUDIO_HISTORY_LOG.exists():
                try:
                    if STUDIO_HISTORY_LOG.stat().st_size >= _HISTORY_LOG_MAX_BYTES:
                        prev_log = STUDIO_LOG_DIR / "run_history.prev.log"
                        os.replace(STUDIO_HISTORY_LOG, prev_log)
                except OSError:
                    pass
            with STUDIO_HISTORY_LOG.open("a", encoding="utf-8", errors="replace", newline="\n") as fh:
                fh.write(entry)
    except Exception as exc:
        try:
            print(f"[WARN] Failed to write studio history log: {exc}", file=sys.stderr, flush=True)
        except OSError:
            pass


def _is_completed_archive(out_dir: Path) -> bool:
    return (out_dir / "04_verify_checksums.json").is_file() and (out_dir / "05_SHA256SUMS.txt").is_file()


def _safe_dir_size_bytes(root: Path) -> int:
    """Sum file sizes under root tolerating concurrent temp renames/deletes."""
    if not root.exists():
        return 0
    total = 0
    try:
        for p in root.rglob("*"):
            try:
                if p.is_file():
                    total += p.stat().st_size
            except OSError:
                continue
    except OSError:
        return total
    return total


def _cleanup_incomplete_archive_temps(out_dir: Path, preserve_resume: bool) -> None:
    """
    Remove uncommitted temp files outside locks.
    When preserve_resume is True or verified chunks exist, preserve chunk_*.done.json and their verified assets.
    When no chunks or master were committed (single-file stopped task), remove the empty/skeleton archive dir
    safely so the user can re-enqueue or restart without FileExistsError.
    """
    if not out_dir.exists():
        return
    if _is_completed_archive(out_dir):
        return
    for pat in ("*.tmp", "*.tmp.mkv", "*.tmp.mp4", "*.concat.txt"):
        for p in out_dir.glob(pat):
            if p.is_file():
                p.unlink(missing_ok=True)
    parts_dir = out_dir / "03_metadata" / "parts"
    has_done_chunks = parts_dir.is_dir() and any(parts_dir.glob("chunk_*.done.json"))
    if parts_dir.is_dir():
        if preserve_resume or has_done_chunks:
            # Only remove uncommitted temp & segment intermediates; keep verified chunk_* artifacts for --resume
            for p in list(parts_dir.iterdir()):
                if not p.is_file():
                    continue
                if ".tmp" in p.name or "_seg" in p.name or p.name.endswith(".concat.txt"):
                    p.unlink(missing_ok=True)
        else:
            shutil.rmtree(parts_dir, ignore_errors=True)
    if (
        not preserve_resume
        and not has_done_chunks
        and not any(out_dir.glob("01_master*.ffv1.mkv"))
        and not (out_dir / "04_verify_checksums.json").exists()
        and is_safe_archive_dir_for_overwrite(out_dir)
    ):
        shutil.rmtree(out_dir, ignore_errors=True)


def _require_nonempty_path(raw: Any, label: str) -> Path:
    s = str(raw or "").strip()
    if not s:
        raise ValueError(f"{label}不能为空。")
    return Path(s).resolve()


def _validate_target_folder_name(name: str) -> str:
    clean = name.strip()
    if not clean or clean in (".", ".."):
        raise ValueError("目标文件夹名称不能为空或 '.' / '..'")
    if _WIN_INVALID_CHARS_RE.search(clean) or clean.endswith("."):
        raise ValueError(f"目标文件夹名称包含非法字符或路径分隔符: {clean!r}")
    if clean.split(".")[0].upper() in _WIN_RESERVED_NAMES:
        raise ValueError(f"目标文件夹名称不可使用 Windows 系统保留名: {clean!r}")
    return clean


def _validate_mp4_filename(name: str) -> str:
    clean = name.strip()
    if not clean or clean in (".", ".."):
        raise ValueError("预览 MP4 文件名不能为空或 '.' / '..'")
    if len(clean) > 200:
        raise ValueError("预览 MP4 文件名过长（上限 200 字符）")
    if _WIN_INVALID_CHARS_RE.search(clean) or clean.endswith("."):
        raise ValueError(f"预览 MP4 文件名包含非法字符或路径分隔符: {clean!r}")
    if not clean.lower().endswith(".mp4"):
        clean = clean + ".mp4"
    stem = clean[:-4]
    if not stem or stem in (".", "..") or stem.endswith("."):
        raise ValueError(f"预览 MP4 文件名主干非法: {clean!r}")
    if stem.split(".")[0].upper() in _WIN_RESERVED_NAMES:
        raise ValueError(f"预览 MP4 文件名不可使用 Windows 系统保留名: {clean!r}")
    return clean


def _pick_folder_native(title: str = "选择文件夹", initial_dir: str = "") -> str | None:
    """Thread-serialized UTF-8 safe top-most Windows folder picker."""
    if not _BROWSE_LOCK.acquire(blocking=False):
        raise RuntimeError("已有一个文件夹选择窗口正在打开，请先完成选择或关闭它。")
    try:
        helper = (
            "import sys, tkinter as tk; from tkinter import filedialog; "
            "r = tk.Tk(); r.withdraw(); r.attributes('-topmost', True); "
            "p = filedialog.askdirectory(title=sys.argv[1], initialdir=sys.argv[2] or None); "
            "r.destroy(); sys.stdout.write(p or '')"
        )
        init_clean = initial_dir.strip() if (initial_dir and initial_dir.strip() and Path(initial_dir.strip()).is_dir()) else ""
        env = {**os.environ, "PYTHONIOENCODING": "utf-8", "PYTHONUTF8": "1"}
        res = subprocess.run(
            [sys.executable, "-X", "utf8", "-c", helper, title, init_clean],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            env=env,
            timeout=300,
        )
        if res.returncode != 0:
            raise RuntimeError(res.stderr.strip() or "Folder picker failed")
        picked = res.stdout.strip()
        return picked or None
    finally:
        _BROWSE_LOCK.release()


def scan_source_folder(src_path: str) -> dict[str, Any]:
    p = _require_nonempty_path(src_path, "源文件夹路径")
    if not p.is_dir():
        raise FileNotFoundError(f"目录不存在: {p}")
    tifs_entries: list[os.DirEntry[str]] = []
    with os.scandir(p) as it:
        for entry in it:
            name_low = entry.name.lower()
            if (name_low.endswith(".tif") or name_low.endswith(".tiff")) and entry.is_file(follow_symlinks=True):
                tifs_entries.append(entry)
    if not tifs_entries:
        raise ValueError(f"该目录下未找到 .tif/.tiff 图像文件: {p}")
    tifs_entries.sort(key=lambda e: natural_sort_key(Path(e.name)))
    sample_entries = [tifs_entries[0], tifs_entries[len(tifs_entries) // 2], tifs_entries[-1]]
    sample_sizes = [e.stat().st_size for e in sample_entries]
    avg_sz = sum(sample_sizes) / len(sample_sizes)
    est_bytes = int(avg_sz * len(tifs_entries))
    return {
        "path": str(p),
        "name": p.name,
        "drive": p.drive.upper() or "LOCAL",
        "num_frames": len(tifs_entries),
        "first_file": tifs_entries[0].name,
        "last_file": tifs_entries[-1].name,
        "est_size_bytes": est_bytes,
        "est_size_gib": round(est_bytes / (1024 ** 3), 2),
    }


def read_archive_summary(archive_path: str) -> dict[str, Any]:
    arch = _require_nonempty_path(archive_path, "归档目录路径")
    info_path = arch / "03_metadata" / "dataset_info.json"
    if not info_path.is_file():
        raise FileNotFoundError(f"未找到有效归档元数据: {info_path}")
    info = json.loads(info_path.read_text(encoding="utf-8"))
    cert_path = arch / "04_verify_checksums.json"
    cert = json.loads(cert_path.read_text(encoding="utf-8")) if cert_path.is_file() else None
    proxy_path = arch / "02_preview_proxy.mp4"

    first_name = str(info.get("first_filename") or "")
    last_name = str(info.get("last_filename") or "")
    if not first_name or not last_name:
        csv_path = arch / "03_metadata" / "frames_metadata.csv.gz"
        if csv_path.is_file():
            with gzip.open(csv_path, "rt", encoding="utf-8", newline="") as fh:
                reader = csv.DictReader(fh)
                for idx, row in enumerate(reader):
                    if idx == 0:
                        first_name = row.get("original_filename", "")
                    last_name = row.get("original_filename", "")

    avg_bytes_per_frame = (
        int(info["source_total_bytes"]) // max(1, int(info["num_frames"]))
        if info.get("source_total_bytes")
        else int(info["width"]) * int(info["height"]) * (int(info["bits_per_sample"]) // 8) + 21688
    )
    return {
        "archive_dir": str(arch),
        "source_dir": str(info.get("source_dir", "")),
        "num_frames": int(info["num_frames"]),
        "width": int(info["width"]),
        "height": int(info["height"]),
        "bits_per_sample": int(info["bits_per_sample"]),
        "master_pix_fmt": info.get("master_pix_fmt", "gray16le"),
        "fps": float(info.get("fps", 6.0)),
        "dropped_bcd_count": int(info.get("pco_timing_audit", {}).get("dropped_bcd_count", 0)),
        "verified_status": cert.get("status", "UNKNOWN") if cert else "UNVERIFIED",
        "has_proxy": proxy_path.is_file() and not proxy_path.is_symlink(),
        "bytes_per_frame": avg_bytes_per_frame,
        "first_filename": first_name,
        "last_filename": last_name,
        "source_total_bytes": int(info.get("source_total_bytes", 0)),
        "master_total_bytes": int(info.get("master_total_bytes", 0)),
        "compression_ratio_pct": float(info.get("compression_ratio_pct", 0.0)),
    }


class StudioOrchestrator:
    """Thread-safe generation-tracked coordinator for archival, extraction, and cold-storage verification."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._task_ctrl_lock = threading.Lock()
        self._enqueue_lock = threading.Lock()

        # Pack pipeline state
        self.pack_run_id = 0
        self.pack_running = False
        self._pack_cancel_event = threading.Event()
        self.pack_workers_budget = 2
        self.pack_options: dict[str, Any] = {}
        self.pack_tasks: list[dict[str, Any]] = []
        self._pack_procs: dict[str, subprocess.Popen[str]] = {}
        self._pack_task_threads: dict[str, threading.Thread] = {}
        self._pack_thread: threading.Thread | None = None

        # Extract pipeline state
        self.extract_run_id = 0
        self._extract_cancel_event = threading.Event()
        self.extract_state: dict[str, Any] = {
            "archive": "",
            "running": False,
            "status": "idle",
            "done": 0,
            "total": 0,
            "fps": 0.0,
            "eta_sec": 0.0,
            "error": "",
            "message": "",
            "logs": deque(maxlen=80),
        }
        self._extract_proc: subprocess.Popen[str] | None = None
        self._extract_thread: threading.Thread | None = None

        # Verify pipeline state
        self.verify_run_id = 0
        self._verify_cancel_event = threading.Event()
        self.verify_state: dict[str, Any] = {
            "archive": "",
            "running": False,
            "status": "idle",
            "steps": ["idle"] * 6,
            "step_details": [""] * 6,
            "done": 0,
            "total": 0,
            "fps": 0.0,
            "error": "",
            "logs": deque(maxlen=80),
        }
        self._verify_proc: subprocess.Popen[str] | None = None
        self._verify_thread: threading.Thread | None = None

        # Standalone preview MP4 pipeline state (completely independent from pack/extract/verify)
        self.preview_run_id = 0
        self._preview_cancel_event = threading.Event()
        self.preview_state: dict[str, Any] = {
            "src": "",
            "out_dir": "",
            "filename": "",
            "out_file": "",
            "running": False,
            "status": "idle",
            "phase": "idle",
            "done": 0,
            "total": 0,
            "source_frames": 0,
            "fps": 0.0,
            "eta_sec": 0.0,
            "true_fps": 0.0,
            "requested_fps": 30.0,
            "out_fps": 0.0,
            "size_mib": 0.0,
            "duration_sec": 0.0,
            "step": 6,
            "max_dim": 1280,
            "crf": 24,
            "error": "",
            "message": "",
            "logs": deque(maxlen=120),
        }
        self._preview_proc: subprocess.Popen[str] | None = None
        self._preview_thread: threading.Thread | None = None

    @staticmethod
    def _public_task_view(t: dict[str, Any]) -> dict[str, Any]:
        return {
            "id": t["id"],
            "src": t["src"],
            "out": t["out"],
            "target_name": t["target_name"],
            "dest_root": t["dest_root"],
            "intra_parallel": t["intra_parallel"],
            "frames": t["frames"],
            "size_gib": t["size_gib"],
            "status": t["status"],
            "phase": t["phase"],
            "done_frames": t["done_frames"],
            "progress": t["progress"],
            "fps": t["fps"],
            "eta_sec": t["eta_sec"],
            "assigned_workers": t["assigned_workers"],
            "error": t["error"],
            "logs": list(t["logs"]),
        }

    def get_snapshot(self) -> dict[str, Any]:
        with self._lock:
            tasks_pub = [self._public_task_view(t) for t in self.pack_tasks]
            return {
                "cpu_count": os.cpu_count() or 8,
                "pack": {
                    "run_id": self.pack_run_id,
                    "running": self.pack_running,
                    "workers_budget": self.pack_workers_budget,
                    "tasks": tasks_pub,
                },
                "extract": {
                    "archive": self.extract_state["archive"],
                    "running": self.extract_state["running"],
                    "status": self.extract_state["status"],
                    "done": self.extract_state["done"],
                    "total": self.extract_state["total"],
                    "fps": self.extract_state["fps"],
                    "eta_sec": self.extract_state["eta_sec"],
                    "error": self.extract_state["error"],
                    "message": self.extract_state["message"],
                    "logs": list(self.extract_state["logs"]),
                },
                "verify": {
                    "archive": self.verify_state["archive"],
                    "running": self.verify_state["running"],
                    "status": self.verify_state["status"],
                    "steps": list(self.verify_state["steps"]),
                    "step_details": list(self.verify_state["step_details"]),
                    "done": self.verify_state["done"],
                    "total": self.verify_state["total"],
                    "fps": self.verify_state["fps"],
                    "error": self.verify_state["error"],
                    "logs": list(self.verify_state["logs"]),
                },
                "preview": {
                    "src": self.preview_state["src"],
                    "out_dir": self.preview_state["out_dir"],
                    "filename": self.preview_state["filename"],
                    "out_file": self.preview_state["out_file"],
                    "running": self.preview_state["running"],
                    "status": self.preview_state["status"],
                    "phase": self.preview_state["phase"],
                    "done": self.preview_state["done"],
                    "total": self.preview_state["total"],
                    "source_frames": self.preview_state["source_frames"],
                    "fps": self.preview_state["fps"],
                    "eta_sec": self.preview_state["eta_sec"],
                    "true_fps": self.preview_state["true_fps"],
                    "requested_fps": self.preview_state["requested_fps"],
                    "out_fps": self.preview_state["out_fps"],
                    "size_mib": self.preview_state["size_mib"],
                    "duration_sec": self.preview_state["duration_sec"],
                    "step": self.preview_state["step"],
                    "max_dim": self.preview_state["max_dim"],
                    "crf": self.preview_state["crf"],
                    "error": self.preview_state["error"],
                    "message": self.preview_state["message"],
                    "logs": list(self.preview_state["logs"]),
                },
            }

    @staticmethod
    def _estimate_task_need_bytes(
        est_raw_b: int,
        eff_frames: int,
        out_p: Path,
        intra_p: bool,
        workers_budget: int,
        chunk_frames: int,
        include_existing_offset: bool,
    ) -> int:
        num_chunks = (eff_frames + chunk_frames - 1) // chunk_frames if chunk_frames > 0 else 1
        needs_concat = intra_p and workers_budget > 1 and (chunk_frames == 0 or chunk_frames >= 2)
        factor = 0.45 * (1.0 + (1.0 / num_chunks if needs_concat else 0.0)) + 0.05
        existing_b = _safe_dir_size_bytes(out_p) if include_existing_offset else 0
        return max(0, int(est_raw_b * factor) - existing_b)

    @staticmethod
    def _validate_single_pack_task(
        rt: Any,
        idx_label: str,
        default_dest_root_str: str,
        max_frames: int,
        overwrite: bool,
        resume: bool,
        chunk_frames: int,
        workers_budget: int,
        seen_ids: set[str],
    ) -> tuple[dict[str, Any], Path, Path, int, str]:
        if not isinstance(rt, dict):
            raise ValueError(f"{idx_label}格式非法。")
        src_p = _require_nonempty_path(rt.get("src"), f"{idx_label}源文件夹")
        if not src_p.is_dir():
            raise FileNotFoundError(f"{idx_label}源目录不存在: {src_p}")

        # Prefer explicit dest_root + target_name; fallback safely to `out` for CLI/test clients
        if rt.get("target_name") is not None or default_dest_root_str:
            root_raw = rt.get("dest_root") or default_dest_root_str
            dest_root_p = _require_nonempty_path(root_raw, f"{idx_label}目标根目录")
            t_name = _validate_target_folder_name(str(rt.get("target_name") or ""))
            out_p = (dest_root_p / t_name).resolve()
            if out_p.parent != dest_root_p:
                raise ValueError(f"安全拦截：目标路径越界 ({out_p})")
        else:
            out_p = _require_nonempty_path(rt.get("out"), f"{idx_label}目标路径")
            dest_root_p = out_p.parent
            t_name = _validate_target_folder_name(out_p.name)

        if out_p == Path(out_p.anchor):
            raise ValueError(f"安全拦截：禁止使用盘符根目录作为输出路径 ({out_p})")
        if is_subpath(out_p, SCRIPT_DIR) or is_subpath(SCRIPT_DIR, out_p):
            raise ValueError(f"安全拦截：输出路径不可与程序目录重叠 ({out_p})")
        if overwrite and out_p.exists() and not is_safe_archive_dir_for_overwrite(out_p):
            raise ValueError(f"安全拦截：目录 {out_p} 含非归档文件，拒绝 --overwrite 清空。")

        scan = scan_source_folder(str(src_p))
        eff_frames = min(scan["num_frames"], max_frames) if max_frames > 0 else scan["num_frames"]
        est_raw_b = int(scan["est_size_bytes"] * (eff_frames / max(1, scan["num_frames"])))
        intra_p = bool(rt.get("intra_parallel", False))

        raw_id = str(rt.get("id", "")).strip()
        if not raw_id or raw_id in seen_ids or len(raw_id) > 64:
            raw_id = f"task_{secrets.token_hex(4)}"
        seen_ids.add(raw_id)

        need_b = StudioOrchestrator._estimate_task_need_bytes(
            est_raw_b=est_raw_b,
            eff_frames=eff_frames,
            out_p=out_p,
            intra_p=intra_p,
            workers_budget=workers_budget,
            chunk_frames=chunk_frames,
            include_existing_offset=resume,
        )
        drv_key = str(Path(out_p.anchor)).upper()

        task_dict: dict[str, Any] = {
            "id": raw_id,
            "src": str(src_p),
            "out": str(out_p),
            "dest_root": str(dest_root_p),
            "target_name": t_name,
            "intra_parallel": intra_p,
            "frames": eff_frames,
            "size_gib": round(est_raw_b / (1024 ** 3), 2),
            "est_raw_bytes": est_raw_b,
            "status": "queued",
            "phase": "queued",
            "done_frames": 0,
            "progress": 0.0,
            "fps": 0.0,
            "eta_sec": 0.0,
            "assigned_workers": 0,
            "error": "",
            "logs": deque(maxlen=120),
            "_cancel_event": threading.Event(),
            "_suspended_handles": [],
            "_pre_pause_status": "",
            "_pre_pause_phase": "",
            "_pre_pause_fps": 0.0,
            "_pause_started_at": 0.0,
            "_phase_paused_sec": 0.0,
            "_last_phase_key": ("", -1),
            "_pausing": False,
        }
        return task_dict, src_p, out_p, need_b, drv_key

    def start_pack_batch(self, payload: dict[str, Any]) -> None:
        raw_tasks = payload.get("tasks", [])
        if not isinstance(raw_tasks, list) or not raw_tasks:
            raise ValueError("任务队列为空，请先添加源文件夹。")

        workers = int(payload.get("workers", 2))
        if not (1 <= workers <= 32):
            raise ValueError("并行路线数必须在 1~32 之间。")

        pix_fmt = str(payload.get("pix_fmt", "gray16le"))
        if pix_fmt not in ("auto", "gray16le", "gray12le", "gray"):
            raise ValueError(f"不支持的像素格式: {pix_fmt}")

        chunk_mode = str(payload.get("chunk_mode", "single"))
        chunk_map = {"single": 0, "1h": 21600, "10k": 10000}
        if chunk_mode not in chunk_map:
            raise ValueError(f"不支持的分卷模式: {chunk_mode}")
        chunk_frames = chunk_map[chunk_mode]

        proxy_mode = str(payload.get("proxy_mode", "crf24"))
        if proxy_mode not in ("crf24", "crf20", "off"):
            raise ValueError(f"不支持的预览配置: {proxy_mode}")

        max_frames = int(payload.get("max_frames", 0))
        if max_frames < 0:
            raise ValueError("max_frames 不能为负数")
        overwrite = bool(payload.get("overwrite", False))
        resume = bool(payload.get("resume", False))
        default_dest_root_str = str(payload.get("dest_root", "")).strip()

        validated_tasks = []
        seen_ids: set[str] = set()
        src_paths: list[Path] = []
        out_paths: list[Path] = []
        drive_needed_bytes: dict[str, int] = {}

        for idx, rt in enumerate(raw_tasks):
            task_dict, src_p, out_p, need_b, drv_key = self._validate_single_pack_task(
                rt=rt,
                idx_label=f"第 {idx + 1} 个任务",
                default_dest_root_str=default_dest_root_str,
                max_frames=max_frames,
                overwrite=overwrite,
                resume=resume,
                chunk_frames=chunk_frames,
                workers_budget=workers,
                seen_ids=seen_ids,
            )
            src_paths.append(src_p)
            out_paths.append(out_p)
            drive_needed_bytes[drv_key] = drive_needed_bytes.get(drv_key, 0) + need_b
            validated_tasks.append(task_dict)

        # All-pairs bidirectional containment guard (src <-> out, and out <-> out)
        for i, out_a in enumerate(out_paths):
            for src_b in src_paths:
                if is_subpath(out_a, src_b):
                    raise ValueError(f"安全拦截：输出路径 {out_a} 位于只读源目录 {src_b} 内部。")
                if is_subpath(src_b, out_a):
                    raise ValueError(f"安全拦截：输出路径 {out_a} 包含只读源目录 {src_b}，存在误删风险！")
            for j in range(i + 1, len(out_paths)):
                out_b = out_paths[j]
                if is_subpath(out_a, out_b) or is_subpath(out_b, out_a):
                    raise ValueError(f"安全拦截：任务输出路径互相重叠/包含：{out_a} 与 {out_b}")

        # Global per-drive free space preflight check across the entire batch
        for drv, need_b in drive_needed_bytes.items():
            check_anchor = Path(drv)
            if check_anchor.exists():
                free_b = shutil.disk_usage(check_anchor).free
                if free_b < need_b:
                    raise RuntimeError(
                        f"目标磁盘 {drv} 空间不足：当前可用 {free_b / 1024**3:.1f} GiB，"
                        f"本批次任务共需预留至少 {need_b / 1024**3:.1f} GiB。"
                    )

        with self._lock:
            if self.pack_running:
                raise RuntimeError("归档队列正在运行中，请使用「追加新文件夹」功能动态加入队列。")
            self.pack_run_id += 1
            run_id = self.pack_run_id
            cancel_ev = threading.Event()
            self._pack_cancel_event = cancel_ev
            self.pack_running = True
            self.pack_workers_budget = workers
            opts_snapshot = {
                "pix_fmt": pix_fmt,
                "chunk_frames": chunk_frames,
                "proxy_mode": proxy_mode,
                "max_frames": max_frames,
                "overwrite": overwrite,
                "resume": resume,
                "workers_budget": workers,
                "dest_root": default_dest_root_str,
            }
            self.pack_options = opts_snapshot
            self.pack_tasks = validated_tasks
            self._pack_procs.clear()
            self._pack_task_threads.clear()
            th = threading.Thread(
                target=self._run_pack_scheduler,
                args=(run_id, cancel_ev, opts_snapshot, validated_tasks),
                daemon=True,
            )
            self._pack_thread = th
            th.start()

        _append_run_history(
            "PACK_BATCH_START",
            {
                "run_id": run_id,
                "workers_budget": workers,
                "options": opts_snapshot,
                "task_count": len(validated_tasks),
                "tasks": [
                    {
                        "id": t["id"],
                        "src": t["src"],
                        "out": t["out"],
                        "frames": t["frames"],
                        "intra_parallel": t["intra_parallel"],
                    }
                    for t in validated_tasks
                ],
            },
        )

    def add_pack_task(self, payload: dict[str, Any]) -> dict[str, Any]:
        """Dynamically validate and enqueue a new archival task into the live running pack batch."""
        with self._enqueue_lock:
            with self._lock:
                if not self.pack_running or self._pack_cancel_event.is_set():
                    raise BatchNotRunningError("当前归档批次已结束，请直接点击底部「开始归档压缩」启动新批次。")
                run_id = self.pack_run_id
                opts = dict(self.pack_options)
                existing_ids = {t["id"] for t in self.pack_tasks}
                existing_for_space = [
                    (
                        Path(t["out"]),
                        int(t.get("est_raw_bytes", int(t["size_gib"] * (1024 ** 3)))),
                        int(t["frames"]),
                        bool(t["intra_parallel"]),
                        str(t["status"]),
                    )
                    for t in self.pack_tasks
                ]

            task_dict, src_p, out_p, need_b, drv_key = self._validate_single_pack_task(
                rt=payload,
                idx_label="追加任务",
                default_dest_root_str=str(payload.get("dest_root") or opts.get("dest_root", "")),
                max_frames=int(opts["max_frames"]),
                overwrite=bool(opts["overwrite"]),
                resume=bool(opts["resume"]),
                chunk_frames=int(opts["chunk_frames"]),
                workers_budget=int(opts["workers_budget"]),
                seen_ids=existing_ids,
            )

            # Free-space preflight considering all active/queued/paused tasks targeting the same drive
            total_need_drv = need_b
            for ex_out, ex_raw_b, ex_frames, ex_intra, ex_status in existing_for_space:
                if ex_status not in ("queued", "running", "verifying", "paused"):
                    continue
                if str(Path(ex_out.anchor)).upper() != drv_key:
                    continue
                total_need_drv += self._estimate_task_need_bytes(
                    est_raw_b=ex_raw_b,
                    eff_frames=ex_frames,
                    out_p=ex_out,
                    intra_p=ex_intra,
                    workers_budget=int(opts["workers_budget"]),
                    chunk_frames=int(opts["chunk_frames"]),
                    include_existing_offset=(ex_status in ("running", "verifying", "paused") or bool(opts["resume"])),
                )
            check_anchor = Path(drv_key)
            if check_anchor.exists():
                free_b = shutil.disk_usage(check_anchor).free
                if free_b < total_need_drv:
                    raise RuntimeError(
                        f"目标磁盘 {drv_key} 空间不足：当前可用 {free_b / 1024**3:.1f} GiB，"
                        f"包含追加任务在内仍需预留至少 {total_need_drv / 1024**3:.1f} GiB。"
                    )

            # Atomic TOCTOU-safe re-check & append under self._lock
            with self._lock:
                if not self.pack_running or self.pack_run_id != run_id or self._pack_cancel_event.is_set():
                    raise BatchNotRunningError("当前归档批次已结束，请直接点击底部「开始归档压缩」启动新批次。")
                live_ids = {t["id"] for t in self.pack_tasks}
                if task_dict["id"] in live_ids:
                    task_dict["id"] = f"task_{secrets.token_hex(4)}"

                # Bidirectional containment against all tasks in the live batch (including itself)
                if is_subpath(out_p, src_p):
                    raise ValueError(f"安全拦截：输出路径 {out_p} 位于只读源目录 {src_p} 内部。")
                if is_subpath(src_p, out_p):
                    raise ValueError(f"安全拦截：输出路径 {out_p} 包含只读源目录 {src_p}，存在误删风险！")
                for ex in self.pack_tasks:
                    ex_src = Path(ex["src"]).resolve()
                    ex_out = Path(ex["out"]).resolve()
                    if is_subpath(out_p, ex_src):
                        raise ValueError(f"安全拦截：追加任务输出路径 {out_p} 位于只读源目录 {ex_src} 内部。")
                    if is_subpath(ex_src, out_p):
                        raise ValueError(f"安全拦截：追加任务输出路径 {out_p} 包含只读源目录 {ex_src}，存在误删风险！")
                    if is_subpath(ex_out, src_p) or is_subpath(src_p, ex_out):
                        raise ValueError(f"安全拦截：追加任务源目录 {src_p} 与现有任务输出路径 {ex_out} 重叠。")
                    if ex["status"] not in ("cancelled", "failed"):
                        if is_subpath(out_p, ex_out) or is_subpath(ex_out, out_p):
                            raise ValueError(f"安全拦截：追加任务输出路径与现有任务重叠：{out_p} 与 {ex_out}")

                task_dict["logs"].append("[Studio] 运行中动态追加至归档队列")
                self.pack_tasks.append(task_dict)
                pub_view = self._public_task_view(task_dict)

        _append_run_history(
            "PACK_TASK_ADDED",
            {
                "run_id": run_id,
                "task_id": pub_view["id"],
                "src": pub_view["src"],
                "out": pub_view["out"],
                "frames": pub_view["frames"],
                "intra_parallel": pub_view["intra_parallel"],
            },
        )
        return pub_view

    def pause_pack_task(self, task_id: str) -> str:
        tid = str(task_id or "").strip()
        if not tid:
            raise ValueError("缺少 task_id 参数。")
        with self._task_ctrl_lock:
            with self._lock:
                task = next((t for t in self.pack_tasks if t["id"] == tid), None)
                if task is None:
                    raise ValueError(f"未找到任务: {tid}")
                st = task["status"]
                if st == "paused":
                    return "paused"
                if st == "queued":
                    task["_pre_pause_status"] = "queued"
                    task["_pre_pause_phase"] = "queued"
                    task["status"] = "paused"
                    task["phase"] = "paused"
                    task["logs"].append("[Studio] 排队任务已暂缓（点击「继续」可重新排队）")
                    return "paused"
                if st not in ("running", "verifying"):
                    raise ValueError(f"当前状态 ({st}) 不可暂停。")
                run_id = self.pack_run_id
                proc = self._pack_procs.get(tid)
                if proc is None or proc.poll() is not None:
                    raise RuntimeError("任务进程正在启动或已结束，请稍后重试。")
                prev_status = st
                prev_phase = task["phase"]
                task_cancel_ev = task["_cancel_event"]
                batch_cancel_ev = self._pack_cancel_event
                task["_pausing"] = True

            handles = _suspend_process_tree(proc)
            should_resume_and_abort = False
            with self._lock:
                task["_pausing"] = False
                if (
                    self.pack_run_id != run_id
                    or batch_cancel_ev.is_set()
                    or task_cancel_ev.is_set()
                    or proc.poll() is not None
                    or task["status"] not in ("running", "verifying")
                ):
                    should_resume_and_abort = True
                elif not handles:
                    raise RuntimeError("无法冻结任务进程（可能已结束）。")
                else:
                    task["_suspended_handles"] = handles
                    task["_pre_pause_status"] = prev_status
                    task["_pre_pause_phase"] = prev_phase
                    task["_pre_pause_fps"] = float(task.get("fps", 0.0))
                    task["_pause_started_at"] = time.monotonic()
                    task["status"] = "paused"
                    task["phase"] = "paused"
                    task["fps"] = 0.0
                    task["logs"].append("[Studio] 任务已暂停（进程树已冻结，CPU/磁盘 I/O 归零，进度完整保留）")
                    return "paused"

            if should_resume_and_abort:
                if task_cancel_ev.is_set() or batch_cancel_ev.is_set():
                    _close_suspended_handles(handles)
                else:
                    _resume_and_close_handles(handles)
                raise RuntimeError("任务状态在暂停瞬间已变更，请重试。")
            return "paused"

    def resume_pack_task(self, task_id: str) -> str:
        tid = str(task_id or "").strip()
        if not tid:
            raise ValueError("缺少 task_id 参数。")
        with self._task_ctrl_lock:
            with self._lock:
                task = next((t for t in self.pack_tasks if t["id"] == tid), None)
                if task is None:
                    raise ValueError(f"未找到任务: {tid}")
                if task["status"] != "paused":
                    raise ValueError(f"任务当前未处于暂停状态 ({task['status']})。")
                prev_status = task["_pre_pause_status"] or "queued"
                prev_phase = task["_pre_pause_phase"] or "queued"
                if prev_status == "queued":
                    task["status"] = "queued"
                    task["phase"] = "queued"
                    task["_pre_pause_status"] = ""
                    task["_pre_pause_phase"] = ""
                    task["logs"].append("[Studio] 已恢复排队，等待空闲通道调度")
                    return "queued"
                handles = list(task["_suspended_handles"])
                task["_suspended_handles"].clear()
                pause_start = float(task["_pause_started_at"] or 0.0)
                paused_dt = max(0.0, time.monotonic() - pause_start) if pause_start > 0 else 0.0
                task["_pause_started_at"] = 0.0
                task["_phase_paused_sec"] = float(task.get("_phase_paused_sec", 0.0)) + paused_dt
                run_id = self.pack_run_id

            _resume_and_close_handles(handles)
            with self._lock:
                if (
                    self.pack_run_id == run_id
                    and task["status"] == "paused"
                    and not task["_cancel_event"].is_set()
                    and not self._pack_cancel_event.is_set()
                ):
                    task["status"] = prev_status
                    task["phase"] = prev_phase
                    task["fps"] = float(task.get("_pre_pause_fps", 0.0))
                    task["_pre_pause_status"] = ""
                    task["_pre_pause_phase"] = ""
                    task["logs"].append(f"[Studio] 任务已恢复执行（本次暂停 {paused_dt:.1f}s）")
                return str(task["status"])

    def stop_pack_task(self, task_id: str) -> str:
        tid = str(task_id or "").strip()
        if not tid:
            raise ValueError("缺少 task_id 参数。")
        with self._task_ctrl_lock:
            with self._lock:
                task = next((t for t in self.pack_tasks if t["id"] == tid), None)
                if task is None:
                    raise ValueError(f"未找到任务: {tid}")
                st = task["status"]
                if st in ("done", "failed", "cancelled"):
                    return st
                task["_cancel_event"].set()
                pre_pause = task["_pre_pause_status"]
                handles = list(task["_suspended_handles"])
                task["_suspended_handles"].clear()
                task["_pause_started_at"] = 0.0
                proc = self._pack_procs.get(tid)
                worker_th = self._pack_task_threads.get(tid)
                out_dir = Path(task["out"])
                preserve_resume = bool(self.pack_options.get("resume", False))
                if st == "queued" or (st == "paused" and pre_pause == "queued"):
                    task["status"] = "cancelled"
                    task["phase"] = "cancelled"
                    task["eta_sec"] = 0.0
                    task["fps"] = 0.0
                    task["assigned_workers"] = 0
                    task["_pre_pause_status"] = ""
                    task["_pre_pause_phase"] = ""
                    task["logs"].append("[Studio] 已将该排队任务移出执行队列")
                    return "cancelled"

            _close_suspended_handles(handles)
            _kill_process_tree(proc)
            worker_still_alive = False
            if worker_th is not None and worker_th.is_alive() and worker_th is not threading.current_thread():
                worker_th.join(timeout=8)
                worker_still_alive = worker_th.is_alive()
            if not worker_still_alive and not _is_completed_archive(out_dir):
                _cleanup_incomplete_archive_temps(out_dir, preserve_resume=preserve_resume)

            with self._lock:
                self._pack_procs.pop(tid, None)
                # Preserve naturally finished VERIFIED_PASS archive if it crossed the finish line before kill
                if task["status"] == "done" or _is_completed_archive(out_dir):
                    task["status"] = "done"
                    task["phase"] = "done"
                    task["progress"] = 100.0
                    task["done_frames"] = task["frames"]
                    task["eta_sec"] = 0.0
                    task["assigned_workers"] = 0
                    return "done"
                task["status"] = "cancelled"
                task["phase"] = "cancelled"
                task["eta_sec"] = 0.0
                task["fps"] = 0.0
                task["assigned_workers"] = 0
                task["_pre_pause_status"] = ""
                task["_pre_pause_phase"] = ""
                task["logs"].append("[Studio] 该单任务已停止并清理未提交临时文件")
            return "cancelled"

    def _run_pack_scheduler(
        self,
        run_id: int,
        cancel_ev: threading.Event,
        opts: dict[str, Any],
        tasks_ref: list[dict[str, Any]],
    ) -> None:
        active_threads: dict[str, threading.Thread] = {}
        try:
            workers_budget = int(opts["workers_budget"])
            while not cancel_ev.is_set():
                with self._lock:
                    if self.pack_run_id != run_id or cancel_ev.is_set():
                        break
                    for tid in list(active_threads.keys()):
                        if not active_threads[tid].is_alive():
                            active_threads.pop(tid, None)

                    used_lanes = sum(
                        t["assigned_workers"]
                        for t in tasks_ref
                        if t["status"] in ("running", "verifying", "paused")
                    )
                    free_lanes = workers_budget - used_lanes
                    queued = [t for t in tasks_ref if t["status"] == "queued"]
                    has_paused = any(t["status"] == "paused" for t in tasks_ref)

                    # Atomic termination check: set pack_running=False under self._lock before exiting
                    # so add_pack_task() can never append into an exiting scheduler.
                    if not queued and not active_threads and not has_paused:
                        if self.pack_run_id == run_id:
                            self.pack_running = False
                        break

                    if free_lanes > 0 and queued:
                        if len(queued) == 1 and queued[0]["intra_parallel"]:
                            batch = [queued[0]]
                            alloc = {queued[0]["id"]: free_lanes}
                        else:
                            batch = queued[:free_lanes]
                            alloc = {t["id"]: 1 for t in batch}
                            surplus = free_lanes - len(batch)
                            intra_candidates = [t for t in batch if t["intra_parallel"]]
                            k = 0
                            while surplus > 0 and intra_candidates:
                                cid = intra_candidates[k % len(intra_candidates)]["id"]
                                alloc[cid] += 1
                                surplus -= 1
                                k += 1
                        for t in batch:
                            lanes = alloc[t["id"]]
                            t["status"] = "running"
                            t["phase"] = "starting"
                            t["assigned_workers"] = lanes
                            th = threading.Thread(
                                target=self._run_single_pack_task,
                                args=(run_id, cancel_ev, opts, t, lanes),
                                daemon=True,
                            )
                            active_threads[t["id"]] = th
                            self._pack_task_threads[t["id"]] = th
                            th.start()
                time.sleep(0.25)

            for th in list(active_threads.values()):
                th.join(timeout=15)
        finally:
            with self._lock:
                if self.pack_run_id == run_id:
                    self.pack_running = False

    def _run_single_pack_task(
        self,
        run_id: int,
        cancel_ev: threading.Event,
        opts: dict[str, Any],
        task: dict[str, Any],
        lanes: int,
    ) -> None:
        cpu_count = os.cpu_count() or 8
        workers_budget = max(1, int(opts["workers_budget"]))
        # Global thread budget per worker lane avoids 100-200+ FFmpeg thread oversubscription
        ffmpeg_threads = 0 if workers_budget == 1 else max(2, cpu_count // workers_budget)

        cmd = [
            sys.executable, "-u", str(PACK_SCRIPT),
            "--src", task["src"],
            "--out", task["out"],
            "--pix-fmt", opts["pix_fmt"],
            "--chunk-frames", str(opts["chunk_frames"]),
            "--intra-workers", str(lanes if task["intra_parallel"] else 1),
            "--ffmpeg-threads", str(ffmpeg_threads),
            "--progress-every", str(max(10, min(100, task["frames"] // 20 or 10))),
            "--emit-progress",
        ]
        if opts["proxy_mode"] == "off":
            cmd.append("--no-proxy")
        elif opts["proxy_mode"] == "crf20":
            cmd.extend(["--proxy-crf", "20"])
        if opts["max_frames"] > 0:
            cmd.extend(["--max-frames", str(opts["max_frames"])])
        if opts["overwrite"]:
            cmd.append("--overwrite")
        if opts["resume"]:
            cmd.append("--resume")

        task_cancel_ev: threading.Event = task["_cancel_event"]
        t_task0 = time.perf_counter()
        started_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        proc: subprocess.Popen[str] | None = None
        try:
            if cancel_ev.is_set() or task_cancel_ev.is_set():
                return
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                bufsize=1,
            )
            kill_after_lock = False
            with self._lock:
                if self.pack_run_id != run_id or cancel_ev.is_set() or task_cancel_ev.is_set():
                    kill_after_lock = True
                else:
                    self._pack_procs[task["id"]] = proc
            if kill_after_lock:
                _kill_process_tree(proc)
                return

            assert proc.stdout is not None
            try:
                for line in proc.stdout:
                    line = line.rstrip("\r\n")
                    if not line:
                        continue
                    if line.startswith("@@PROGRESS "):
                        try:
                            ev = json.loads(line[len("@@PROGRESS "):])
                            with self._lock:
                                if self.pack_run_id != run_id or task["status"] == "paused" or task_cancel_ev.is_set():
                                    continue
                                phase = str(ev.get("phase", ""))
                                c_idx = max(0, int(ev.get("chunk_index", 0)))
                                phase_key = (phase, c_idx)
                                prev_phase_key = task.get("_last_phase_key", ("", -1))
                                if prev_phase_key != phase_key:
                                    # Preserve pause duration accrued during 'starting' before first encoding tick
                                    if prev_phase_key[0] not in ("", "starting"):
                                        task["_phase_paused_sec"] = 0.0
                                    task["_last_phase_key"] = phase_key
                                phase_paused_sec = float(task.get("_phase_paused_sec", 0.0))

                                task["phase"] = phase
                                total = max(1, int(ev.get("total", task["frames"])))
                                num_chunks = max(1, int(ev.get("num_chunks", 1)))
                                c_done = int(ev.get("chunk_done", ev.get("done", 0)))
                                c_total = max(1, int(ev.get("chunk_total", total)))
                                done_g = int(ev.get("done", task["done_frames"]))
                                fps = float(ev.get("fps", 0.0))
                                eta = float(ev.get("eta_sec", 0.0))

                                # Exclude OS-suspend pause duration from effective FPS & ETA
                                if phase_paused_sec > 0.5 and phase in ("encoding", "verifying") and fps > 0 and c_done > 0:
                                    raw_el = c_done / fps
                                    if raw_el > phase_paused_sec + 0.5:
                                        act_el = raw_el - phase_paused_sec
                                        fps = round(c_done / act_el, 2)
                                        if phase == "encoding":
                                            # Global remaining frames across all chunks so multi-chunk ETA never collapses
                                            eta = round(max(0, total - done_g) / max(0.1, fps), 1)
                                        else:
                                            rem_cur_chunk = max(0, c_total - c_done)
                                            rem_later_chunks = max(0, num_chunks - 1 - c_idx) * (total / num_chunks)
                                            eta = round(rem_cur_chunk / max(0.1, fps) + rem_later_chunks / 8.5, 1)

                                # Calibrated end-to-end linear progress & ETA (includes encode + verify + final 05_SHA256SUMS)
                                # Benchmarked on 9,141 frames: encode ~38%, verify ~32%, sha256sums ~26%, misc ~4%
                                est_sha_total_sec = max(2.0, (task["size_gib"] * 1024.0 * 0.40) / 55.0)
                                chunk_base_pct = (c_idx / num_chunks) * 80.0
                                chunk_span_pct = (1.0 / num_chunks) * 80.0
                                if phase == "encoding":
                                    task["status"] = "running"
                                    task["done_frames"] = max(task["done_frames"], done_g)
                                    pct = chunk_base_pct + (c_done / c_total) * chunk_span_pct * 0.56
                                    task["progress"] = round(max(task["progress"], min(80.0, pct)), 1)
                                    task["fps"] = fps
                                    rem_verify = max(0, total - int((c_idx / num_chunks) * total))
                                    # Add realistic verify (@8.5 fps) + final cold SHA-256 hashing time
                                    task["eta_sec"] = round(eta + rem_verify / 8.5 + est_sha_total_sec, 1)
                                elif phase == "concat":
                                    task["status"] = "verifying"
                                    pct = chunk_base_pct + chunk_span_pct * 0.58
                                    task["progress"] = round(max(task["progress"], min(80.0, pct)), 1)
                                    rem_verify = max(0, total - int((c_idx / num_chunks) * total))
                                    task["eta_sec"] = round(rem_verify / 8.5 + est_sha_total_sec, 1)
                                elif phase == "verifying":
                                    task["status"] = "verifying"
                                    pct = chunk_base_pct + chunk_span_pct * (0.58 + 0.42 * (c_done / c_total))
                                    task["progress"] = round(max(task["progress"], min(80.0, pct)), 1)
                                    task["fps"] = fps
                                    # Include remaining verify ETA + full final 05_SHA256SUMS hashing time
                                    task["eta_sec"] = round(eta + est_sha_total_sec, 1)
                                elif phase == "hashing":
                                    task["status"] = "verifying"
                                    hash_pct = float(ev.get("pct", 0.0))
                                    pct = 80.0 + (hash_pct / 100.0) * 19.5
                                    task["progress"] = round(max(task["progress"], min(99.5, pct)), 1)
                                    mib_s = float(ev.get("mib_s", 0.0))
                                    if phase_paused_sec > 0.5 and mib_s > 0:
                                        b_done = float(ev.get("bytes_done", 0))
                                        b_tot = float(ev.get("bytes_total", 0))
                                        if b_done > 0 and b_tot >= b_done:
                                            raw_el = (b_done / (1024.0 ** 2)) / mib_s
                                            if raw_el > phase_paused_sec + 0.5:
                                                act_el = raw_el - phase_paused_sec
                                                mib_s = (b_done / (1024.0 ** 2)) / act_el
                                                eta = max(0.0, ((b_tot - b_done) / (1024.0 ** 2)) / max(0.1, mib_s))
                                    if mib_s > 0 and task["size_gib"] > 0 and total > 0:
                                        avg_mib_f = (task["size_gib"] * 1024.0 * 0.40) / total
                                        task["fps"] = round(mib_s / max(0.1, avg_mib_f), 1)
                                    task["eta_sec"] = round(eta, 1)
                                elif phase == "done":
                                    task["done_frames"] = total
                                    task["progress"] = 100.0
                                    task["eta_sec"] = 0.0
                        except (json.JSONDecodeError, ValueError, TypeError):
                            pass
                    else:
                        with self._lock:
                            if self.pack_run_id == run_id:
                                task["logs"].append(line[:1000])
            finally:
                try:
                    proc.stdout.close()
                except OSError:
                    pass

            rc = proc.wait()
            elapsed_sec = round(time.perf_counter() - t_task0, 2)
            cleanup_needed = False
            out_dir_p = Path(task["out"])
            archive_complete = rc == 0 and _is_completed_archive(out_dir_p)
            matched_run = False
            final_status = "unknown"
            final_error = ""
            final_done_frames = 0
            final_progress = 0.0
            log_tail: list[str] = []
            with self._lock:
                if self.pack_run_id == run_id:
                    matched_run = True
                    self._pack_procs.pop(task["id"], None)
                    task["assigned_workers"] = 0
                    if archive_complete:
                        task["status"] = "done"
                        task["phase"] = "done"
                        task["progress"] = 100.0
                        task["done_frames"] = task["frames"]
                        task["eta_sec"] = 0.0
                    elif cancel_ev.is_set() or task_cancel_ev.is_set():
                        task["status"] = "cancelled"
                        task["phase"] = "cancelled"
                        task["fps"] = 0.0
                        task["eta_sec"] = 0.0
                        cleanup_needed = True
                    elif rc == 0:
                        task["status"] = "done"
                        task["phase"] = "done"
                        task["progress"] = 100.0
                        task["done_frames"] = task["frames"]
                        task["eta_sec"] = 0.0
                    else:
                        task["status"] = "failed"
                        task["phase"] = "failed"
                        task["fps"] = 0.0
                        task["eta_sec"] = 0.0
                        tail = list(task["logs"])[-5:]
                        task["error"] = " | ".join(tail) if tail else f"退出码 {rc}"
                        cleanup_needed = True
                    final_status = str(task["status"])
                    final_error = str(task["error"])
                    final_done_frames = int(task["done_frames"])
                    final_progress = float(task["progress"])
                    log_tail = list(task["logs"])[-40:]
            if matched_run:
                # Harvest FFmpeg stderr logs BEFORE _cleanup_incomplete_archive_temps removes failed dirs
                ff_logs = _harvest_ffmpeg_logs(out_dir_p) if final_status != "done" else {}
                _append_run_history(
                    f"PACK_TASK_{final_status.upper()}",
                    {
                        "run_id": run_id,
                        "task_id": task["id"],
                        "status": final_status,
                        "exit_code": rc,
                        "started_at": started_str,
                        "elapsed_sec": elapsed_sec,
                        "src": task["src"],
                        "out": task["out"],
                        "frames": f"{final_done_frames}/{task['frames']} ({final_progress:.1f}%)",
                        "cmd": " ".join(cmd),
                        "error": final_error,
                    },
                    log_tail=log_tail if final_status != "done" else (log_tail[-6:] if log_tail else None),
                    ffmpeg_logs=ff_logs or None,
                )
            if cleanup_needed:
                _cleanup_incomplete_archive_temps(out_dir_p, preserve_resume=bool(opts["resume"]))
        except Exception as exc:
            elapsed_sec = round(time.perf_counter() - t_task0, 2)
            out_dir_p = Path(task["out"])
            matched_run_exc = False
            log_tail_exc: list[str] = []
            with self._lock:
                if self.pack_run_id == run_id:
                    matched_run_exc = True
                    self._pack_procs.pop(task["id"], None)
                    task["assigned_workers"] = 0
                    task["status"] = "failed"
                    task["phase"] = "failed"
                    task["error"] = str(exc)
                    log_tail_exc = list(task["logs"])[-40:]
            if matched_run_exc:
                ff_logs_exc = _harvest_ffmpeg_logs(out_dir_p)
                _append_run_history(
                    "PACK_TASK_EXCEPTION",
                    {
                        "run_id": run_id,
                        "task_id": task["id"],
                        "status": "failed",
                        "started_at": started_str,
                        "elapsed_sec": elapsed_sec,
                        "src": task["src"],
                        "out": task["out"],
                        "cmd": " ".join(cmd),
                        "error": repr(exc),
                    },
                    log_tail=log_tail_exc or None,
                    ffmpeg_logs=ff_logs_exc or None,
                )
        finally:
            leftover_handles: list[int] = []
            with self._lock:
                if self.pack_run_id == run_id:
                    self._pack_task_threads.pop(task["id"], None)
                    self._pack_procs.pop(task["id"], None)
                leftover_handles = list(task.get("_suspended_handles", []))
                if "_suspended_handles" in task:
                    task["_suspended_handles"].clear()
            _close_suspended_handles(leftover_handles)
            if proc is not None and proc.poll() is None:
                _kill_process_tree(proc)

    def stop_pack_batch(self) -> None:
        # First signal cancellation so any in-flight pause_pack_task aborts immediately without holding _task_ctrl_lock
        with self._lock:
            self._pack_cancel_event.set()
            for t in self.pack_tasks:
                if t["status"] in ("queued", "running", "verifying", "paused"):
                    t["_cancel_event"].set()

        # Acquire _task_ctrl_lock -> _lock in canonical order to prevent concurrent handle/proc/cleanup races
        with self._task_ctrl_lock:
            with self._lock:
                handles: list[int] = []
                for t in self.pack_tasks:
                    if t.get("_suspended_handles"):
                        handles.extend(t["_suspended_handles"])
                        t["_suspended_handles"].clear()
                procs = list(self._pack_procs.values())
                th = self._pack_thread
                preserve_resume = bool(self.pack_options.get("resume", False))
                out_dirs_to_clean = [
                    Path(t["out"])
                    for t in self.pack_tasks
                    if t["status"] in ("running", "verifying")
                    or (t["status"] == "paused" and t.get("_pre_pause_status") in ("running", "verifying"))
                ]
            _close_suspended_handles(handles)
            for p in procs:
                _kill_process_tree(p)
            scheduler_alive = False
            if th is not None and th.is_alive() and th is not threading.current_thread():
                th.join(timeout=15)
                scheduler_alive = th.is_alive()
            if not scheduler_alive:
                for od in out_dirs_to_clean:
                    if not _is_completed_archive(od):
                        _cleanup_incomplete_archive_temps(od, preserve_resume=preserve_resume)
            stopped_run_id = 0
            stopped_ids: list[str] = []
            with self._lock:
                stopped_run_id = self.pack_run_id
                for t in self.pack_tasks:
                    if t["status"] in ("queued", "running", "verifying", "paused"):
                        if _is_completed_archive(Path(t["out"])):
                            t["status"] = "done"
                            t["phase"] = "done"
                            t["progress"] = 100.0
                            t["done_frames"] = t["frames"]
                        else:
                            t["status"] = "cancelled"
                            t["phase"] = "cancelled"
                            stopped_ids.append(t["id"])
                        t["fps"] = 0.0
                        t["eta_sec"] = 0.0
                        t["assigned_workers"] = 0
                self._pack_procs.clear()
                self._pack_task_threads.clear()
                self.pack_running = False
        if stopped_ids:
            _append_run_history(
                "PACK_BATCH_STOP",
                {"run_id": stopped_run_id, "cancelled_task_ids": stopped_ids},
            )

    def start_extract(self, payload: dict[str, Any]) -> None:
        arch = _require_nonempty_path(payload.get("archive"), "归档目录")
        out_dir = _require_nonempty_path(payload.get("out"), "提取输出目录")
        start = int(payload.get("start", 0))
        end = int(payload.get("end", 1))
        verify_sha = bool(payload.get("verify_sha", True))
        copy_extra = bool(payload.get("copy_extra", True))

        summary = read_archive_summary(str(arch))
        num_frames = summary["num_frames"]
        if is_subpath(out_dir, arch) or is_subpath(arch, out_dir):
            raise ValueError("安全拦截：提取输出目录不可与归档目录重叠。")
        orig_src = summary.get("source_dir", "")
        if orig_src and is_subpath(out_dir, Path(orig_src).resolve()):
            raise ValueError(f"安全拦截：禁止将提取的 TIFF 写回只读原始实验目录 ({orig_src})。")
        if out_dir == Path(out_dir.anchor):
            raise ValueError("安全拦截：提取输出目录不可为盘符根目录。")
        if start < 0 or end <= start or end > num_frames:
            raise ValueError(f"无效帧区间 [{start}, {end})，有效范围 0..{num_frames}")

        with self._lock:
            if self.extract_state["running"]:
                raise RuntimeError("提取任务正在运行中。")
            self.extract_run_id += 1
            run_id = self.extract_run_id
            cancel_ev = threading.Event()
            self._extract_cancel_event = cancel_ev
            self.extract_state.update({
                "archive": str(arch),
                "running": True,
                "status": "running",
                "done": 0,
                "total": end - start,
                "fps": 0.0,
                "eta_sec": 0.0,
                "error": "",
                "message": "",
            })
            self.extract_state["logs"].clear()

        def _worker() -> None:
            cmd = [
                sys.executable, "-u", str(READ_SCRIPT), "extract",
                "--archive", str(arch),
                "--out", str(out_dir),
                "--start", str(start),
                "--end", str(end),
                "--progress-every", str(max(5, min(50, (end - start) // 20 or 5))),
                "--emit-progress",
            ]
            if not verify_sha:
                cmd.append("--no-verify-sha")
            if not copy_extra:
                cmd.append("--no-copy-extra")
            t_ext0 = time.perf_counter()
            proc: subprocess.Popen[str] | None = None
            try:
                if cancel_ev.is_set():
                    return
                proc = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace", bufsize=1,
                )
                kill_after_lock = False
                with self._lock:
                    if self.extract_run_id != run_id or cancel_ev.is_set():
                        kill_after_lock = True
                    else:
                        self._extract_proc = proc
                if kill_after_lock:
                    _kill_process_tree(proc)
                    return

                assert proc.stdout is not None
                last_msg = ""
                try:
                    for line in proc.stdout:
                        line = line.rstrip("\r\n")
                        if not line:
                            continue
                        if line.startswith("@@PROGRESS "):
                            try:
                                ev = json.loads(line[len("@@PROGRESS "):])
                                with self._lock:
                                    if self.extract_run_id == run_id:
                                        self.extract_state["done"] = int(ev.get("done", 0))
                                        self.extract_state["total"] = int(ev.get("total", end - start))
                                        self.extract_state["fps"] = float(ev.get("fps", 0.0))
                                        self.extract_state["eta_sec"] = float(ev.get("eta_sec", 0.0))
                            except (json.JSONDecodeError, ValueError, TypeError):
                                pass
                        else:
                            last_msg = line[:1000]
                            with self._lock:
                                if self.extract_run_id == run_id:
                                    self.extract_state["logs"].append(last_msg)
                finally:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass

                rc = proc.wait()
                matched_ext = False
                ext_status = "unknown"
                ext_err = ""
                ext_tail: list[str] = []
                with self._lock:
                    if self.extract_run_id == run_id:
                        matched_ext = True
                        self._extract_proc = None
                        self.extract_state["running"] = False
                        if cancel_ev.is_set():
                            self.extract_state["status"] = "cancelled"
                            self.extract_state["eta_sec"] = 0.0
                        elif rc == 0:
                            self.extract_state["status"] = "done"
                            self.extract_state["done"] = end - start
                            self.extract_state["eta_sec"] = 0.0
                            self.extract_state["message"] = last_msg
                        else:
                            self.extract_state["status"] = "failed"
                            self.extract_state["error"] = " | ".join(list(self.extract_state["logs"])[-4:]) or f"退出码 {rc}"
                        ext_status = str(self.extract_state["status"])
                        ext_err = str(self.extract_state["error"])
                        ext_tail = list(self.extract_state["logs"])[-40:]
                if matched_ext:
                    _append_run_history(
                        f"EXTRACT_{ext_status.upper()}",
                        {
                            "run_id": run_id,
                            "archive": str(arch),
                            "out": str(out_dir),
                            "range": f"[{start}, {end})",
                            "exit_code": rc,
                            "elapsed_sec": round(time.perf_counter() - t_ext0, 2),
                            "error": ext_err,
                        },
                        log_tail=ext_tail if ext_status != "done" else None,
                    )
            except Exception as exc:
                matched_ext_exc = False
                ext_tail_exc: list[str] = []
                with self._lock:
                    if self.extract_run_id == run_id:
                        matched_ext_exc = True
                        self._extract_proc = None
                        self.extract_state["running"] = False
                        self.extract_state["status"] = "failed"
                        self.extract_state["error"] = str(exc)
                        ext_tail_exc = list(self.extract_state["logs"])[-40:]
                if matched_ext_exc:
                    _append_run_history(
                        "EXTRACT_EXCEPTION",
                        {
                            "run_id": run_id,
                            "archive": str(arch),
                            "out": str(out_dir),
                            "range": f"[{start}, {end})",
                            "elapsed_sec": round(time.perf_counter() - t_ext0, 2),
                            "error": repr(exc),
                        },
                        log_tail=ext_tail_exc or None,
                    )
            finally:
                if proc is not None and proc.poll() is None:
                    _kill_process_tree(proc)
                with self._lock:
                    if self.extract_run_id == run_id:
                        self.extract_state["running"] = False

        th = threading.Thread(target=_worker, daemon=True)
        self._extract_thread = th
        th.start()

    def stop_extract(self) -> None:
        with self._lock:
            self._extract_cancel_event.set()
            p = self._extract_proc
            th = self._extract_thread
        _kill_process_tree(p)
        if th is not None and th.is_alive() and th is not threading.current_thread():
            th.join(timeout=5)
        with self._lock:
            self._extract_proc = None
            self.extract_state["running"] = False
            self.extract_state["status"] = "cancelled"
            self.extract_state["eta_sec"] = 0.0

    def start_verify(self, payload: dict[str, Any]) -> None:
        arch = _require_nonempty_path(payload.get("archive"), "归档目录")
        if not (arch / "03_metadata" / "dataset_info.json").is_file():
            raise FileNotFoundError(f"无效归档目录: {arch}")

        with self._lock:
            if self.verify_state["running"]:
                raise RuntimeError("冷存储校验正在运行中。")
            self.verify_run_id += 1
            run_id = self.verify_run_id
            cancel_ev = threading.Event()
            self._verify_cancel_event = cancel_ev
            self.verify_state.update({
                "archive": str(arch),
                "running": True,
                "status": "running",
                "steps": ["pending"] * 6,
                "step_details": [""] * 6,
                "done": 0,
                "total": 0,
                "fps": 0.0,
                "error": "",
            })
            self.verify_state["logs"].clear()

        def _worker() -> None:
            cmd = [
                sys.executable, "-u", str(READ_SCRIPT), "verify",
                "--archive", str(arch),
                "--progress-every", "100",
                "--emit-progress",
            ]
            t_ver0 = time.perf_counter()
            proc: subprocess.Popen[str] | None = None
            try:
                if cancel_ev.is_set():
                    return
                proc = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace", bufsize=1,
                )
                kill_after_lock = False
                with self._lock:
                    if self.verify_run_id != run_id or cancel_ev.is_set():
                        kill_after_lock = True
                    else:
                        self._verify_proc = proc
                if kill_after_lock:
                    _kill_process_tree(proc)
                    return

                assert proc.stdout is not None
                try:
                    for line in proc.stdout:
                        line = line.rstrip("\r\n")
                        if not line:
                            continue
                        if line.startswith("@@PROGRESS "):
                            try:
                                ev = json.loads(line[len("@@PROGRESS "):])
                                step = int(ev.get("step", -1))
                                with self._lock:
                                    if self.verify_run_id != run_id:
                                        continue
                                    if 0 <= step < 6:
                                        self.verify_state["steps"][step] = str(ev.get("status", "running"))
                                        if ev.get("detail"):
                                            self.verify_state["step_details"][step] = str(ev["detail"])[:120]
                                    if ev.get("total"):
                                        self.verify_state["done"] = int(ev.get("done", 0))
                                        self.verify_state["total"] = int(ev.get("total", 0))
                                        self.verify_state["fps"] = float(ev.get("fps", 0.0))
                            except (json.JSONDecodeError, ValueError, TypeError):
                                pass
                        else:
                            with self._lock:
                                if self.verify_run_id == run_id:
                                    self.verify_state["logs"].append(line[:1000])
                finally:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass

                rc = proc.wait()
                matched_ver = False
                ver_status = "unknown"
                ver_err = ""
                ver_tail: list[str] = []
                with self._lock:
                    if self.verify_run_id == run_id:
                        matched_ver = True
                        self._verify_proc = None
                        self.verify_state["running"] = False
                        if cancel_ev.is_set():
                            self.verify_state["status"] = "cancelled"
                        elif rc == 0:
                            self.verify_state["status"] = "pass"
                            self.verify_state["steps"] = ["pass"] * 6
                        else:
                            self.verify_state["status"] = "failed"
                            for i, st in enumerate(self.verify_state["steps"]):
                                if st == "running":
                                    self.verify_state["steps"][i] = "failed"
                            self.verify_state["error"] = " | ".join(list(self.verify_state["logs"])[-4:]) or f"退出码 {rc}"
                        ver_status = str(self.verify_state["status"])
                        ver_err = str(self.verify_state["error"])
                        ver_tail = list(self.verify_state["logs"])[-40:]
                if matched_ver:
                    _append_run_history(
                        f"VERIFY_{ver_status.upper()}",
                        {
                            "run_id": run_id,
                            "archive": str(arch),
                            "exit_code": rc,
                            "elapsed_sec": round(time.perf_counter() - t_ver0, 2),
                            "error": ver_err,
                        },
                        log_tail=ver_tail if ver_status != "pass" else None,
                    )
            except Exception as exc:
                matched_ver_exc = False
                ver_tail_exc: list[str] = []
                with self._lock:
                    if self.verify_run_id == run_id:
                        matched_ver_exc = True
                        self._verify_proc = None
                        self.verify_state["running"] = False
                        self.verify_state["status"] = "failed"
                        self.verify_state["error"] = str(exc)
                        ver_tail_exc = list(self.verify_state["logs"])[-40:]
                if matched_ver_exc:
                    _append_run_history(
                        "VERIFY_EXCEPTION",
                        {
                            "run_id": run_id,
                            "archive": str(arch),
                            "elapsed_sec": round(time.perf_counter() - t_ver0, 2),
                            "error": repr(exc),
                        },
                        log_tail=ver_tail_exc or None,
                    )
            finally:
                if proc is not None and proc.poll() is None:
                    _kill_process_tree(proc)
                with self._lock:
                    if self.verify_run_id == run_id:
                        self.verify_state["running"] = False

        th = threading.Thread(target=_worker, daemon=True)
        self._verify_thread = th
        th.start()

    def stop_verify(self) -> None:
        with self._lock:
            self._verify_cancel_event.set()
            p = self._verify_proc
            th = self._verify_thread
        _kill_process_tree(p)
        if th is not None and th.is_alive() and th is not threading.current_thread():
            th.join(timeout=5)
        with self._lock:
            self._verify_proc = None
            self.verify_state["running"] = False
            self.verify_state["status"] = "cancelled"

    def start_preview(self, payload: dict[str, Any]) -> None:
        if not PREVIEW_SCRIPT.is_file():
            raise FileNotFoundError(f"缺少独立预览脚本: {PREVIEW_SCRIPT.name}")
        src_dir = _require_nonempty_path(payload.get("src"), "预览源文件夹")
        if not src_dir.is_dir():
            raise FileNotFoundError(f"源文件夹不存在: {src_dir}")

        raw_out_dir_str = str(payload.get("out_dir") or "").strip()
        if not raw_out_dir_str:
            raise ValueError("MP4 输出目录不能为空。")
        raw_out_dir_p = Path(raw_out_dir_str)
        if raw_out_dir_p.is_symlink():
            raise ValueError(f"安全拦截：禁止使用符号链接作为 MP4 输出目录 ({raw_out_dir_p})")
        out_dir = raw_out_dir_p.resolve()
        if out_dir == Path(out_dir.anchor):
            raise ValueError(f"安全拦截：禁止直接输出到盘符根目录 ({out_dir})")
        if is_subpath(out_dir, src_dir) or is_subpath(src_dir, out_dir):
            raise ValueError("安全拦截：MP4 输出目录不可位于原始数据文件夹内部或包含原始数据文件夹（原始目录严格只读）。")
        if is_subpath(out_dir, SCRIPT_DIR) or is_subpath(SCRIPT_DIR, out_dir):
            raise ValueError(f"安全拦截：MP4 输出目录不可与程序目录重叠 ({out_dir})")

        raw_fname = str(payload.get("filename") or "").strip()
        if not raw_fname:
            raw_fname = f"{src_dir.name}_preview.mp4"
        fname = _validate_mp4_filename(raw_fname)
        raw_out_file = out_dir / fname
        if raw_out_file.is_symlink():
            raise ValueError(f"安全拦截：目标文件为符号链接 ({raw_out_file})")
        out_file = raw_out_file.resolve()
        if out_file.parent != out_dir or out_file.suffix.lower() != ".mp4":
            raise ValueError(f"安全拦截：目标文件路径越界 ({out_file})")
        if out_file.is_dir():
            raise ValueError(f"安全拦截：目标路径已存在同名目录 ({out_file})")

        overwrite = bool(payload.get("overwrite", False))
        if out_file.exists() and not overwrite:
            raise FileExistsError(f"目标文件已存在：{out_file.name}（请改名或勾选「允许覆写同名 MP4」）")

        step = int(payload.get("step", 6))
        if not (1 <= step <= 1000):
            raise ValueError("抽帧步长 (step) 必须在 1~1000 之间。")
        fps = float(payload.get("fps", 30.0))
        if not math.isfinite(fps) or fps < 0 or fps > 240:
            raise ValueError("输出帧率 (fps) 必须为 0~240 之间的有限数值（0 表示自动读取原速）。")
        max_dim = int(payload.get("max_dim", 1280))
        if not (320 <= max_dim <= 4096):
            raise ValueError("输出分辨率 (max_dim) 必须在 320~4096 之间。")
        crf = int(payload.get("crf", 24))
        if not (12 <= crf <= 35):
            raise ValueError("编码画质 (CRF) 必须在 12~35 之间。")

        scan = scan_source_folder(str(src_dir))
        total_src = int(scan["num_frames"])
        total_sel = (total_src + step - 1) // step

        cancel_ev = threading.Event()
        run_id = 0

        def _worker(_run_id: int, _cancel_ev: threading.Event) -> None:
            cmd = [
                sys.executable, "-u", str(PREVIEW_SCRIPT),
                "--src", str(src_dir),
                "--out", str(out_file),
                "--step", str(step),
                "--fps", f"{fps:.4f}",
                "--max-dim", str(max_dim),
                "--crf", str(crf),
                "--prep-workers", "4",
                "--x264-threads", "8",
                "--progress-every", "50",
                "--emit-progress",
            ]
            if overwrite:
                cmd.append("--overwrite")
            t_prev0 = time.perf_counter()
            proc: subprocess.Popen[str] | None = None
            child_pid: int | None = None
            try:
                if _cancel_ev.is_set():
                    return
                proc = subprocess.Popen(
                    cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                    text=True, encoding="utf-8", errors="replace", bufsize=1,
                )
                child_pid = proc.pid
                kill_after_lock = False
                with self._lock:
                    if self.preview_run_id != _run_id or _cancel_ev.is_set():
                        kill_after_lock = True
                    else:
                        self._preview_proc = proc
                if kill_after_lock:
                    _kill_process_tree(proc)
                    return

                assert proc.stdout is not None
                try:
                    for line in proc.stdout:
                        line = line.rstrip("\r\n")
                        if not line:
                            continue
                        if line.startswith("@@PROGRESS "):
                            try:
                                ev = json.loads(line[len("@@PROGRESS "):])
                                with self._lock:
                                    if self.preview_run_id != _run_id:
                                        continue
                                    ph = str(ev.get("phase", self.preview_state["phase"]))
                                    self.preview_state["phase"] = ph
                                    if "done" in ev:
                                        self.preview_state["done"] = int(ev["done"])
                                    if "total" in ev and int(ev["total"]) > 0:
                                        self.preview_state["total"] = int(ev["total"])
                                    if "source_frames" in ev:
                                        self.preview_state["source_frames"] = int(ev["source_frames"])
                                    if "fps" in ev:
                                        self.preview_state["fps"] = float(ev["fps"])
                                    if "eta_sec" in ev:
                                        self.preview_state["eta_sec"] = float(ev["eta_sec"])
                                    if "true_fps" in ev:
                                        self.preview_state["true_fps"] = float(ev["true_fps"])
                                    if "out_fps" in ev:
                                        self.preview_state["out_fps"] = float(ev["out_fps"])
                                    if "size_mib" in ev:
                                        self.preview_state["size_mib"] = float(ev["size_mib"])
                                    if "duration_sec" in ev:
                                        self.preview_state["duration_sec"] = float(ev["duration_sec"])
                            except (json.JSONDecodeError, ValueError, TypeError):
                                pass
                        else:
                            with self._lock:
                                if self.preview_run_id == _run_id:
                                    self.preview_state["logs"].append(line[:1000])
                finally:
                    try:
                        proc.stdout.close()
                    except OSError:
                        pass

                rc = proc.wait()
                # Perform disk stat OUTSIDE self._lock to avoid blocking polling/other pipelines
                out_exists = False
                disk_size_mib = 0.0
                if rc == 0 and not _cancel_ev.is_set():
                    try:
                        if out_file.is_file() and not out_file.is_symlink():
                            out_exists = True
                            disk_size_mib = round(out_file.stat().st_size / (1024 ** 2), 2)
                    except OSError:
                        out_exists = False

                matched_prev = False
                prev_status = "unknown"
                prev_err = ""
                prev_size_mib = 0.0
                prev_tail: list[str] = []
                with self._lock:
                    if self.preview_run_id == _run_id:
                        matched_prev = True
                        self._preview_proc = None
                        self.preview_state["running"] = False
                        self.preview_state["eta_sec"] = 0.0
                        if _cancel_ev.is_set():
                            self.preview_state["status"] = "cancelled"
                            self.preview_state["phase"] = "cancelled"
                        elif rc == 0 and out_exists:
                            self.preview_state["status"] = "done"
                            self.preview_state["phase"] = "done"
                            self.preview_state["done"] = self.preview_state["total"]
                            sz_mb = self.preview_state["size_mib"] or disk_size_mib
                            self.preview_state["size_mib"] = sz_mb
                            dur_s = self.preview_state["duration_sec"]
                            ofps = self.preview_state["out_fps"]
                            self.preview_state["message"] = (
                                f"已完成并经 ffprobe 全帧核验：{out_file.name}（{sz_mb:.1f} MiB · {dur_s:.1f}s @ {ofps:.2f} fps）"
                            )
                        else:
                            self.preview_state["status"] = "failed"
                            self.preview_state["phase"] = "failed"
                            self.preview_state["error"] = " | ".join(list(self.preview_state["logs"])[-4:]) or f"退出码 {rc}"
                        prev_status = str(self.preview_state["status"])
                        prev_err = str(self.preview_state["error"])
                        prev_size_mib = float(self.preview_state["size_mib"]) if prev_status == "done" else 0.0
                        prev_tail = list(self.preview_state["logs"])[-40:]

                if matched_prev:
                    _append_run_history(
                        f"PREVIEW_{prev_status.upper()}",
                        {
                            "run_id": _run_id,
                            "src": str(src_dir),
                            "out_file": str(out_file),
                            "exit_code": rc,
                            "elapsed_sec": round(time.perf_counter() - t_prev0, 2),
                            "size_mib": prev_size_mib,
                            "error": prev_err,
                        },
                        log_tail=prev_tail if prev_status != "done" else None,
                    )
            except Exception as exc:
                matched_exc = False
                prev_tail_exc: list[str] = []
                with self._lock:
                    if self.preview_run_id == _run_id:
                        matched_exc = True
                        self._preview_proc = None
                        self.preview_state["running"] = False
                        self.preview_state["status"] = "failed"
                        self.preview_state["phase"] = "failed"
                        self.preview_state["error"] = str(exc)
                        prev_tail_exc = list(self.preview_state["logs"])[-40:]
                if matched_exc:
                    _append_run_history(
                        "PREVIEW_EXCEPTION",
                        {
                            "run_id": _run_id,
                            "src": str(src_dir),
                            "out_file": str(out_file),
                            "elapsed_sec": round(time.perf_counter() - t_prev0, 2),
                            "error": repr(exc),
                        },
                        log_tail=prev_tail_exc or None,
                    )
            finally:
                if proc is not None and proc.poll() is None:
                    _kill_process_tree(proc)
                if child_pid is not None:
                    for suffix in (f".{out_file.stem}.{child_pid}.tmp.mp4", f".{out_file.stem}.{child_pid}.ffmpeg.log"):
                        try:
                            (out_file.parent / suffix).unlink(missing_ok=True)
                        except OSError:
                            pass
                with self._lock:
                    if self.preview_run_id == _run_id:
                        self.preview_state["running"] = False

        with self._lock:
            if self.preview_state["running"]:
                raise RuntimeError("已有独立预览 MP4 导出任务正在运行，请等待完成或先点击停止。")
            self.preview_run_id += 1
            run_id = self.preview_run_id
            self._preview_cancel_event = cancel_ev
            self.preview_state.update({
                "src": str(src_dir),
                "out_dir": str(out_dir),
                "filename": fname,
                "out_file": str(out_file),
                "running": True,
                "status": "running",
                "phase": "scanning",
                "done": 0,
                "total": total_sel,
                "source_frames": total_src,
                "fps": 0.0,
                "eta_sec": 0.0,
                "true_fps": 0.0,
                "requested_fps": fps,
                "out_fps": fps,
                "size_mib": 0.0,
                "duration_sec": 0.0,
                "step": step,
                "max_dim": max_dim,
                "crf": crf,
                "error": "",
                "message": "",
            })
            self.preview_state["logs"].clear()
            th = threading.Thread(target=_worker, args=(run_id, cancel_ev), daemon=True)
            self._preview_thread = th
            th.start()

        _append_run_history(
            "PREVIEW_START",
            {
                "run_id": run_id,
                "src": str(src_dir),
                "out_file": str(out_file),
                "source_frames": total_src,
                "selected_frames": total_sel,
                "step": step,
                "fps": fps,
                "max_dim": max_dim,
                "crf": crf,
                "overwrite": overwrite,
            },
        )

    def stop_preview(self) -> None:
        with self._lock:
            self._preview_cancel_event.set()
            p = self._preview_proc
            th = self._preview_thread
            out_file_str = str(self.preview_state.get("out_file") or "")
            run_id = self.preview_run_id
            was_running = bool(self.preview_state.get("running"))
        child_pid = p.pid if p is not None else None
        _kill_process_tree(p)
        if th is not None and th.is_alive() and th is not threading.current_thread():
            th.join(timeout=5)
        if child_pid is not None and out_file_str:
            out_p = Path(out_file_str)
            for suffix in (f".{out_p.stem}.{child_pid}.tmp.mp4", f".{out_p.stem}.{child_pid}.ffmpeg.log"):
                try:
                    (out_p.parent / suffix).unlink(missing_ok=True)
                except OSError:
                    pass
        log_stop = False
        with self._lock:
            if self.preview_run_id == run_id:
                self._preview_proc = None
                self.preview_state["running"] = False
                if was_running and self.preview_state.get("status") != "done":
                    self.preview_state["status"] = "cancelled"
                    self.preview_state["phase"] = "cancelled"
                    self.preview_state["eta_sec"] = 0.0
                    log_stop = True
        if log_stop:
            _append_run_history("PREVIEW_STOP", {"run_id": run_id, "out_file": out_file_str})

    def open_last_preview(self) -> Path:
        with self._lock:
            st = str(self.preview_state.get("status") or "")
            out_dir_str = str(self.preview_state.get("out_dir") or "")
            out_str = str(self.preview_state.get("out_file") or "")
        if st != "done" or not out_str or not out_dir_str:
            raise FileNotFoundError("尚无已完成的独立预览 MP4 可打开。")
        raw_dir = Path(out_dir_str)
        raw_p = Path(out_str)
        if raw_dir.is_symlink() or raw_p.is_symlink():
            raise ValueError("安全拦截：禁止打开符号链接目录或符号链接预览文件")
        expected_dir = raw_dir.resolve()
        resolved = raw_p.resolve()
        if resolved.parent != expected_dir or resolved.suffix.lower() != ".mp4" or not resolved.is_file():
            raise FileNotFoundError(f"未找到合法预览视频文件: {raw_p}")
        if os.name == "nt":
            os.startfile(str(resolved))  # type: ignore[attr-defined]
        else:
            subprocess.Popen(["xdg-open", str(resolved)])
        return resolved

    def shutdown_all(self) -> None:
        self.stop_pack_batch()
        self.stop_extract()
        self.stop_verify()
        self.stop_preview()


def make_handler(orchestrator: StudioOrchestrator, session_token: str, bound_port: int) -> type[BaseHTTPRequestHandler]:
    allowed_hosts = {f"127.0.0.1:{bound_port}", f"localhost:{bound_port}"}
    allowed_origins = {f"http://127.0.0.1:{bound_port}", f"http://localhost:{bound_port}"}

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _send_json(self, code: int, data: dict[str, Any]) -> None:
            body = json.dumps(data, ensure_ascii=False).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _verify_security(self, require_origin: bool) -> bool:
            host = self.headers.get("Host", "")
            if host not in allowed_hosts:
                self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden host header"})
                return False
            token = self.headers.get("X-PIV-Token", "")
            if not hmac.compare_digest(token, session_token):
                self._send_json(HTTPStatus.UNAUTHORIZED, {"error": "Invalid or missing session token"})
                return False
            if require_origin:
                origin = self.headers.get("Origin", "")
                if not origin or origin not in allowed_origins:
                    self._send_json(HTTPStatus.FORBIDDEN, {"error": "Forbidden or missing Origin header"})
                    return False
            return True

        def _read_json_body(self) -> dict[str, Any]:
            raw_len = self.headers.get("Content-Length", "0")
            try:
                length = int(raw_len)
            except ValueError:
                self.close_connection = True
                raise ValueError("Invalid Content-Length header")
            if length < 0 or length > 2 * 1024 * 1024:
                self.close_connection = True
                raise ValueError("Request body exceeds 2 MiB limit")
            if length == 0:
                return {}
            raw = self.rfile.read(length)
            parsed = json.loads(raw.decode("utf-8"))
            if not isinstance(parsed, dict):
                raise ValueError("JSON request body must be an object")
            return parsed

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            if parsed.path in ("/", "/index.html"):
                if self.headers.get("Host", "") not in allowed_hosts:
                    self.send_error(HTTPStatus.FORBIDDEN, "Forbidden host")
                    return
                html = UI_HTML_PATH.read_text(encoding="utf-8")
                injected = html.replace('"__PIV_SESSION_TOKEN__"', json.dumps(session_token))
                body = injected.encode("utf-8")
                self.send_response(HTTPStatus.OK)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("X-Frame-Options", "DENY")
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header(
                    "Content-Security-Policy",
                    "default-src 'self'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'",
                )
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return

            if parsed.path == "/api/state":
                if not self._verify_security(require_origin=False):
                    return
                self._send_json(HTTPStatus.OK, orchestrator.get_snapshot())
                return

            self._send_json(HTTPStatus.NOT_FOUND, {"error": "Not found"})

        def do_POST(self) -> None:
            if not self._verify_security(require_origin=True):
                return
            parsed = urlparse(self.path)
            try:
                body = self._read_json_body()
                if parsed.path == "/api/browse-folder":
                    picked = _pick_folder_native(
                        title=str(body.get("title", "选择文件夹"))[:80],
                        initial_dir=str(body.get("initial_dir", "")),
                    )
                    self._send_json(HTTPStatus.OK, {"path": picked})
                elif parsed.path == "/api/scan-source":
                    info = scan_source_folder(str(body.get("path", "")))
                    self._send_json(HTTPStatus.OK, info)
                elif parsed.path == "/api/pack/start":
                    orchestrator.start_pack_batch(body)
                    self._send_json(HTTPStatus.OK, {"ok": True})
                elif parsed.path == "/api/pack/stop":
                    orchestrator.stop_pack_batch()
                    self._send_json(HTTPStatus.OK, {"ok": True})
                elif parsed.path == "/api/pack/add-task":
                    added = orchestrator.add_pack_task(body)
                    self._send_json(HTTPStatus.OK, {"ok": True, "task": added})
                elif parsed.path == "/api/pack/task/pause":
                    st = orchestrator.pause_pack_task(str(body.get("task_id", "")))
                    self._send_json(HTTPStatus.OK, {"ok": True, "status": st})
                elif parsed.path == "/api/pack/task/resume":
                    st = orchestrator.resume_pack_task(str(body.get("task_id", "")))
                    self._send_json(HTTPStatus.OK, {"ok": True, "status": st})
                elif parsed.path == "/api/pack/task/stop":
                    st = orchestrator.stop_pack_task(str(body.get("task_id", "")))
                    self._send_json(HTTPStatus.OK, {"ok": True, "status": st})
                elif parsed.path == "/api/archive-info":
                    info = read_archive_summary(str(body.get("archive", "")))
                    self._send_json(HTTPStatus.OK, info)
                elif parsed.path == "/api/open-proxy":
                    arch = _require_nonempty_path(body.get("archive"), "归档目录")
                    if not (arch / "03_metadata" / "dataset_info.json").is_file():
                        raise FileNotFoundError("无效归档目录")
                    raw_proxy = arch / "02_preview_proxy.mp4"
                    if raw_proxy.is_symlink():
                        raise ValueError("安全拦截：禁止打开符号链接类型的预览文件")
                    proxy = raw_proxy.resolve()
                    if (
                        proxy.parent != arch
                        or proxy.name != "02_preview_proxy.mp4"
                        or proxy.suffix.lower() != ".mp4"
                        or not proxy.is_file()
                    ):
                        raise FileNotFoundError(f"未找到合法预览视频: {raw_proxy}")
                    if os.name == "nt":
                        os.startfile(str(proxy))  # type: ignore[attr-defined]
                    else:
                        subprocess.Popen(["xdg-open", str(proxy)])
                    self._send_json(HTTPStatus.OK, {"ok": True, "opened": str(proxy)})
                elif parsed.path == "/api/extract/start":
                    orchestrator.start_extract(body)
                    self._send_json(HTTPStatus.OK, {"ok": True})
                elif parsed.path == "/api/extract/stop":
                    orchestrator.stop_extract()
                    self._send_json(HTTPStatus.OK, {"ok": True})
                elif parsed.path == "/api/verify/start":
                    orchestrator.start_verify(body)
                    self._send_json(HTTPStatus.OK, {"ok": True})
                elif parsed.path == "/api/verify/stop":
                    orchestrator.stop_verify()
                    self._send_json(HTTPStatus.OK, {"ok": True})
                elif parsed.path == "/api/preview/start":
                    orchestrator.start_preview(body)
                    self._send_json(HTTPStatus.OK, {"ok": True})
                elif parsed.path == "/api/preview/stop":
                    orchestrator.stop_preview()
                    self._send_json(HTTPStatus.OK, {"ok": True})
                elif parsed.path == "/api/preview/open":
                    opened = orchestrator.open_last_preview()
                    self._send_json(HTTPStatus.OK, {"ok": True, "opened": str(opened)})
                else:
                    self._send_json(HTTPStatus.NOT_FOUND, {"error": "Unknown API endpoint"})
            except BatchNotRunningError as exc:
                self._send_json(HTTPStatus.CONFLICT, {"error": str(exc), "code": "BATCH_NOT_RUNNING"})
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": str(exc)})

    return Handler


def find_free_port(preferred: int = 8765) -> int:
    for port in range(preferred, preferred + 50):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            try:
                s.bind(("127.0.0.1", port))
                return port
            except OSError:
                continue
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def main() -> None:
    parser = argparse.ArgumentParser(description="PIV Lossless Studio local web GUI server.")
    parser.add_argument("--port", type=int, default=8765, help="Preferred loopback port (default: 8765).")
    parser.add_argument("--no-browser", action="store_true", help="Do not auto-open browser window.")
    parser.add_argument("--token", default="", help="Optional fixed session token (16-128 URL-safe chars, for tests).")
    args = parser.parse_args()

    if not UI_HTML_PATH.is_file():
        raise FileNotFoundError(f"Missing UI HTML file: {UI_HTML_PATH}")

    if args.token:
        if not _TOKEN_RE.match(args.token):
            raise ValueError("--token must match ^[A-Za-z0-9_-]{16,128}$")
        token = args.token
    else:
        token = secrets.token_urlsafe(32)

    port = find_free_port(args.port)
    orchestrator = StudioOrchestrator()
    handler_cls = make_handler(orchestrator, token, port)
    server = ThreadingHTTPServer(("127.0.0.1", port), handler_cls)

    url = f"http://127.0.0.1:{port}/"
    print("============================================================", flush=True)
    print("  PIV Lossless Studio 已启动 (仅本机 127.0.0.1 安全回环)", flush=True)
    print(f"  访问地址: {url}", flush=True)
    print(f"  运行日志: {STUDIO_HISTORY_LOG}", flush=True)
    print("  按 Ctrl+C 安全停止服务（请勿在任务运行中直接强关窗口）", flush=True)
    print("============================================================", flush=True)

    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()

    shutdown_triggered = threading.Event()

    def _sig_handler(_sig: int, _frame: Any) -> None:
        if not shutdown_triggered.is_set():
            shutdown_triggered.set()
            threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGINT, _sig_handler)
    signal.signal(signal.SIGTERM, _sig_handler)
    if hasattr(signal, "SIGBREAK"):
        signal.signal(signal.SIGBREAK, _sig_handler)

    try:
        server.serve_forever()
    finally:
        print("\n正在安全终止后台任务并清理临时文件...", flush=True)
        orchestrator.shutdown_all()
        server.server_close()


if __name__ == "__main__":
    main()
