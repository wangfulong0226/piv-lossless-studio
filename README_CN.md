# PIV Lossless Studio（中文说明）

**面向实验室高速相机 PIV 原始 TIFF 序列的 100% 字节级无损视频归档、丝滑预览与按需还原工作台**

[English Documentation (README.md)](README.md)

高速相机（如 PCO / Photron / Phantom）采集的 12-bit / 16-bit 未压缩灰度 TIFF 序列动辄数百 GB 至数 TB。传统用 `7-Zip` 打包不仅耗时漫长、压缩率一般，而且在完全解压前无法预览画面。

**PIV Lossless Studio** 采用 **FFV1 v3 无损母带 + 差异头部补丁 + 独立预览代理视频** 架构，兼顾极致压缩率、100% 比特级可逆与随时流畅播放：

- **100% 字节级完全可逆（连原文件 `SHA-256` 也逐字节一致）**：零黑盒直接解析未压缩 TIFF 原始字节，像素部分采用 `FFV1 v3` (`gray16le`, `-g 1 -slices 16 -slicecrc 1`) 帧内无损编码，逐帧变化的 TIFF 头/尾元数据以紧凑稀疏补丁（`tiff_headers.bin.z`）无损保存，同时保留 `.tif.rec` 等相机附属文件与原始修改时间。
- **比 7-Zip 更小且快数倍**：在真实 `2560 × 2560` 16-bit（`pco.panda 26`）PIV 序列上压缩至原体积的 **~38.0%–40.5%**（优于 7-Zip 默认 `-mx=5` 的 `45.0%` 与极限 `-mx=9` 的 `44.7%`），编码速度提升 **6×–10×**。
- **单文件丝滑预览（`02_preview_proxy.mp4`）**：同遍读盘经 65,536 项 LUT 自动对比度拉伸生成唯一单文件 8-bit H.264 预览视频（1280px，每 5 秒一关键帧），任意电脑/平板/手机 16× 拖拽快进无压力。
- **零信任全量核验**：打包完成自动执行 FFV1 CRC 强检解码、逐帧像素 SHA-256 核对、严格 EOF 校验、首/中/尾抽帧完整 TIFF 重构校验，并生成标准冷存储清单 `05_SHA256SUMS.txt`。
- **零第三方 Web 框架的本机安全桌面界面**：
  - 仅监听 `127.0.0.1` 回环，内置一次性 256-bit CSRF Token、Origin 校验与双向路径防误删保护（**原始数据目录严格只读**）。
  - 支持多文件夹批量并行队列（`1–32` 路可调）、可选单目录多进程分段无损拼合、**单任务独立暂停（冻结进程树且进度零丢失）/ 恢复 / 独立停止**，以及**运行中动态追加新文件夹**。
  - 内置模块 2：**O(1) SHA-256 锁定快进按需抽帧还原原 TIFF**（供 MATLAB / PIVlab / DaVis 直接使用）与 **6 步冷存储全链路巡检**。
  - 提供零落盘 Python 流式读取 API（`PivArchiveReader`），可直接对接 Python/GPU PIV 算法。

---

## 快速开始（Windows 10 / 11）

### 1. 一键安装前置条件（仅需首次运行）
仅依赖 **Python 3.10+**（含 `numpy` 与内置 `tkinter`）和 **FFmpeg ≥ 5.1**（含 `ffmpeg` 与 `ffprobe`），无需管理员权限、无需独立显卡。

双击运行：
```text
安装_前置环境.bat
```
程序会自动检测并仅补齐缺失项（用户级 Python 3.12、`numpy` 且支持清华镜像自动兜底、`Gyan.FFmpeg`），**不升级已有 Python 库、不修改系统服务或浏览器配置**。

*（纯离线电脑可将 `ffmpeg.exe` 与 `ffprobe.exe` 放入本目录的 `bin\` 文件夹，程序会自动识别，免配环境变量。）*

### 2. 启动桌面工作台
双击运行：
```text
启动_PIV_Lossless_Studio.bat
```
浏览器会自动打开 `http://127.0.0.1:8765/`。

---

## 使用经验建议

- **写入外置 USB 机械硬盘时**：建议关闭卡片左上角“单目录多进程并发”，优先使用多文件夹并行（如 2–3 路）或单路顺序写，避免慢速机械盘产生额外的同盘 `-c copy` 拼合 I/O。
- **写入本机高速 NVMe SSD 时**：可放心开启“单目录多进程并发”并调高并行路数，充分吃满多核 CPU。
- **临时腾出电脑或硬盘时**：优先点任务卡片右上角 **`⏸ 暂停`**（进程树冻结、CPU/磁盘归零、进度完整保留），而非 **`■ 停止`**。

---

## 命令行与 Python API 示例（兼容 Windows / Linux / macOS）

```bash
# 1. 无损归档压缩
python piv_archive_pack.py --src "<只读原始TIFF目录>" --out "<目标归档目录>/Exp01.piv_archive"

# 2. 冷存储 6 步全量校验
python piv_archive_read.py verify --archive "<归档目录>/Exp01.piv_archive"

# 3. 按需秒级抽取区间还原 100% 字节级一致原 TIFF
python piv_archive_read.py extract --archive "<归档目录>/Exp01.piv_archive" --start 0 --end 1000 --out "<临时输出目录>"
```

```python
from piv_archive_read import PivArchiveReader

reader = PivArchiveReader("D:/PIV_Archives/Exp01.piv_archive")
for idx, img_u16 in reader.iter_frames(start=0, end=100):
    ...
```

---

## 开源协议

本项目基于 [MIT License](LICENSE) 开源。
