param(
    [switch]$CheckOnly,
    [switch]$NoPause
)

$ErrorActionPreference = "Continue"
[Console]::OutputEncoding = [System.Text.Encoding]::UTF8
$OutputEncoding = [System.Text.Encoding]::UTF8

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$LocalBinDir = Join-Path $ScriptDir "bin"

function Write-Ok([string]$Msg)   { Write-Host "  [OK]   $Msg" -ForegroundColor Green }
function Write-Warn([string]$Msg) { Write-Host "  [WARN] $Msg" -ForegroundColor Yellow }
function Write-Err([string]$Msg)  { Write-Host "  [FAIL] $Msg" -ForegroundColor Red }
function Write-Info([string]$Msg) { Write-Host "  [INFO] $Msg" -ForegroundColor Cyan }

function Refresh-ProcessPath {
    $machinePath = [Environment]::GetEnvironmentVariable("Path", "Machine")
    $userPath = [Environment]::GetEnvironmentVariable("Path", "User")
    $extra = @()
    if (Test-Path $LocalBinDir) { $extra += $LocalBinDir }
    $wingetLinks = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Links"
    if (Test-Path $wingetLinks) { $extra += $wingetLinks }
    $combined = @($extra + ($userPath -split ';') + ($machinePath -split ';')) |
        Where-Object { $_ -and $_.Trim() -ne "" } |
        Select-Object -Unique
    $env:Path = ($combined -join ';')
}

function Add-DirToUserPathIfMissing([string]$DirPath) {
    if (-not $DirPath -or -not (Test-Path $DirPath)) { return }
    $curUser = [Environment]::GetEnvironmentVariable("Path", "User")
    $parts = @()
    if ($curUser) { $parts = $curUser -split ';' | Where-Object { $_ -and $_.Trim() -ne "" } }
    $normTarget = $DirPath.TrimEnd('\').ToLowerInvariant()
    foreach ($p in $parts) {
        if ($p.TrimEnd('\').ToLowerInvariant() -eq $normTarget) { return }
    }
    $newPath = (($parts + $DirPath) -join ';')
    [Environment]::SetEnvironmentVariable("Path", $newPath, "User")
    Refresh-ProcessPath
}

function Test-PythonCandidate([string]$Exe, [string[]]$PrefixArgs) {
    try {
        $argsList = @()
        if ($PrefixArgs) { $argsList += $PrefixArgs }
        $argsList += @("-c", "import sys; print(f'{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}|{sys.executable}'); sys.exit(0 if sys.version_info >= (3, 10) else 2)")
        $out = & $Exe @argsList 2>$null
        if ($LASTEXITCODE -eq 0 -and $out) {
            $line = ($out | Select-Object -Last 1).ToString().Trim()
            if ($line -match '^(\d+\.\d+\.\d+)\|(.+)$') {
                return @{
                    Exe        = $Exe
                    PrefixArgs = $PrefixArgs
                    Version    = $Matches[1]
                    Resolved   = $Matches[2].Trim()
                }
            }
        }
    } catch {}
    return $null
}

function Find-ValidPython {
    # 1. Check python in PATH (skipping Microsoft Store stub cleanly via exit code)
    $pyCmd = Get-Command python -ErrorAction SilentlyContinue
    if ($pyCmd -and $pyCmd.Source -and ($pyCmd.Source -notlike "*\WindowsApps\python.exe")) {
        $hit = Test-PythonCandidate $pyCmd.Source @()
        if ($hit) { return $hit }
    }
    # 2. Check Windows py launcher
    $pyLauncher = Get-Command py -ErrorAction SilentlyContinue
    if ($pyLauncher -and $pyLauncher.Source) {
        $hit = Test-PythonCandidate $pyLauncher.Source @("-3")
        if ($hit) { return $hit }
    }
    # 3. Scan standard user / machine install directories (handles fresh winget install)
    $roots = @(
        (Join-Path $env:LOCALAPPDATA "Programs\Python"),
        (Join-Path $env:ProgramFiles "Python*"),
        "C:\Python3*"
    )
    $candidates = @()
    foreach ($r in $roots) {
        if ($r -like "*`**") {
            $dirs = Get-ChildItem -Path $r -Directory -ErrorAction SilentlyContinue
        } elseif (Test-Path $r) {
            $dirs = Get-ChildItem -Path $r -Directory -Filter "Python3*" -ErrorAction SilentlyContinue
        } else {
            $dirs = @()
        }
        foreach ($d in $dirs) {
            $pExe = Join-Path $d.FullName "python.exe"
            if (Test-Path $pExe) { $candidates += $pExe }
        }
    }
    foreach ($c in ($candidates | Sort-Object -Descending | Select-Object -Unique)) {
        $hit = Test-PythonCandidate $c @()
        if ($hit) { return $hit }
    }
    return $null
}

function Test-FfmpegReady {
    $ffCmd = Get-Command ffmpeg -ErrorAction SilentlyContinue
    $fpCmd = Get-Command ffprobe -ErrorAction SilentlyContinue
    if (-not $ffCmd -or -not $fpCmd) {
        return @{ Ready = $false; Reason = "未在 PATH 或 bin\ 目录中找到 ffmpeg / ffprobe" }
    }
    $verLine = (& $ffCmd.Source -version 2>$null | Select-Object -First 1)
    if ($LASTEXITCODE -ne 0 -or -not $verLine) {
        return @{ Ready = $false; Reason = "ffmpeg 无法正常执行" }
    }
    $null = & $fpCmd.Source -version 2>$null
    if ($LASTEXITCODE -ne 0) {
        return @{ Ready = $false; Reason = "ffprobe 无法正常执行" }
    }
    # Capability check: -fps_mode passthrough (FFmpeg >= 5.1) + ffv1 + libx264
    $helpText = (& $ffCmd.Source -hide_banner -h 2>$null | Out-String)
    if ($helpText -notmatch "fps_mode") {
        $helpFull = (& $ffCmd.Source -hide_banner -h full 2>$null | Out-String)
        if ($helpFull -notmatch "fps_mode") {
            return @{ Ready = $false; Reason = "FFmpeg 版本过旧（不支持 -fps_mode，需 >= 5.1）：$verLine" }
        }
    }
    $encText = (& $ffCmd.Source -hide_banner -encoders 2>$null | Out-String)
    if ($encText -notmatch "\bffv1\b" -or $encText -notmatch "\blibx264\b") {
        return @{ Ready = $false; Reason = "当前 FFmpeg 缺少 ffv1 或 libx264 编码器" }
    }
    return @{
        Ready       = $true
        VersionLine = $verLine.ToString().Trim()
        FfmpegPath  = $ffCmd.Source
        FfprobePath = $fpCmd.Source
    }
}

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "   PIV Lossless Studio - 前置环境一键检测与安装程序 (Windows)" -ForegroundColor Cyan
Write-Host "==================================================================" -ForegroundColor Cyan
Write-Host "  说明：仅按需补齐缺失的 Python 3.10+ / numpy / FFmpeg >= 5.1，"
Write-Host "        不升级已有库、不改动系统服务与浏览器配置，不影响现有环境。"
if ($CheckOnly) {
    Write-Host "  模式：仅检测模式 (-CheckOnly，不执行任何安装)" -ForegroundColor Yellow
}
Write-Host ""

Refresh-ProcessPath
$wingetCmd = Get-Command winget -ErrorAction SilentlyContinue
$allOk = $true
$pyInfo = $null
$tkOk = $false
$npOk = $false
$ffOk = $false

# ------------------------------------------------------------------
# Step 1/4: Python 3.10+ & tkinter
# ------------------------------------------------------------------
Write-Host "[1/4] 检查 Python 3.10+ 与 tkinter 弹窗组件..." -ForegroundColor White
$pyInfo = Find-ValidPython
if (-not $pyInfo) {
    if ($CheckOnly) {
        Write-Err "未检测到 Python 3.10+。"
        $allOk = $false
    } elseif ($wingetCmd) {
        Write-Info "未检测到 Python 3.10+，正在通过官方 winget 安装 Python 3.12（用户级，无需管理员权限）..."
        & $wingetCmd.Source install --id Python.Python.3.12 -e --scope user --accept-package-agreements --accept-source-agreements
        Refresh-ProcessPath
        $pyInfo = Find-ValidPython
        if ($pyInfo) {
            $pyDir = Split-Path -Parent $pyInfo.Resolved
            Add-DirToUserPathIfMissing $pyDir
            Add-DirToUserPathIfMissing (Join-Path $pyDir "Scripts")
        }
    } else {
        Write-Err "未检测到 Python 3.10+，且当前系统未安装 winget。"
        Write-Info "请手动下载安装官方 Python 3.12（安装时务必勾选 Add python.exe to PATH）："
        Write-Info "  https://www.python.org/downloads/windows/"
        $allOk = $false
    }
}

if ($pyInfo) {
    Write-Ok "Python $($pyInfo.Version) ($($pyInfo.Resolved))"
    $tkArgs = @()
    if ($pyInfo.PrefixArgs) { $tkArgs += $pyInfo.PrefixArgs }
    $tkArgs += @("-c", "import tkinter; print('ok')")
    $null = & $pyInfo.Exe @tkArgs 2>$null
    if ($LASTEXITCODE -eq 0) {
        $tkOk = $true
        Write-Ok "tkinter 原生文件夹选择弹窗组件就绪"
    } else {
        Write-Warn "当前 Python 缺少 tkinter（Web 界面仍可手动粘贴路径使用，但「浏览…」弹窗不可用；建议安装官方 Python 安装包并勾选 tcl/tk）"
    }
} else {
    Write-Err "Python 3.10+ 仍未就绪，请安装后重试本程序。"
    $allOk = $false
}

# ------------------------------------------------------------------
# Step 2/4: numpy (唯一第三方 Python 依赖)
# ------------------------------------------------------------------
Write-Host ""
Write-Host "[2/4] 检查 Python 数值库 numpy（唯一第三方 Python 依赖）..." -ForegroundColor White
if ($pyInfo) {
    $npArgs = @()
    if ($pyInfo.PrefixArgs) { $npArgs += $pyInfo.PrefixArgs }
    $npArgs += @("-c", "import numpy; print(numpy.__version__)")
    $npVer = & $pyInfo.Exe @npArgs 2>$null
    if ($LASTEXITCODE -eq 0 -and $npVer) {
        $npOk = $true
        Write-Ok "numpy $($npVer.ToString().Trim()) 已安装（保持现有版本，零改动）"
    } elseif ($CheckOnly) {
        Write-Err "缺少 numpy（可运行 pip install numpy 安装）。"
        $allOk = $false
    } else {
        Write-Info "正在安装 numpy（不改动其他任何已安装包）..."
        # Ensure pip exists
        $pipCheckArgs = @()
        if ($pyInfo.PrefixArgs) { $pipCheckArgs += $pyInfo.PrefixArgs }
        $pipCheckArgs += @("-m", "pip", "--version")
        $null = & $pyInfo.Exe @pipCheckArgs 2>$null
        if ($LASTEXITCODE -ne 0) {
            $ensArgs = @()
            if ($pyInfo.PrefixArgs) { $ensArgs += $pyInfo.PrefixArgs }
            $ensArgs += @("-m", "ensurepip", "--default-pip")
            & $pyInfo.Exe @ensArgs
        }

        $instArgs = @()
        if ($pyInfo.PrefixArgs) { $instArgs += $pyInfo.PrefixArgs }
        $instArgs += @("-m", "pip", "install", "numpy")
        & $pyInfo.Exe @instArgs
        if ($LASTEXITCODE -ne 0) {
            Write-Warn "默认 PyPI 源安装失败，正在自动切换清华镜像源重试..."
            $instMirrorArgs = @()
            if ($pyInfo.PrefixArgs) { $instMirrorArgs += $pyInfo.PrefixArgs }
            $instMirrorArgs += @("-m", "pip", "install", "-i", "https://pypi.tuna.tsinghua.edu.cn/simple", "numpy")
            & $pyInfo.Exe @instMirrorArgs
        }

        $npVer2 = & $pyInfo.Exe @npArgs 2>$null
        if ($LASTEXITCODE -eq 0 -and $npVer2) {
            $npOk = $true
            Write-Ok "numpy $($npVer2.ToString().Trim()) 安装并验证成功"
        } else {
            Write-Err "numpy 安装失败，请检查网络连接后重试：pip install numpy"
            $allOk = $false
        }
    }
} else {
    Write-Warn "跳过 numpy 检查（需先就绪 Python 3.10+）"
    $allOk = $false
}

# ------------------------------------------------------------------
# Step 3/4: FFmpeg >= 5.1 (ffv1 + libx264 + fps_mode) & ffprobe
# ------------------------------------------------------------------
Write-Host ""
Write-Host "[3/4] 检查 FFmpeg >= 5.1（含 ffprobe、ffv1、libx264）..." -ForegroundColor White
$ffRes = Test-FfmpegReady
if (-not $ffRes.Ready) {
    if ($CheckOnly) {
        Write-Err $ffRes.Reason
        $allOk = $false
    } elseif ($wingetCmd) {
        Write-Info "$($ffRes.Reason)，正在通过官方 winget 安装 Gyan.FFmpeg..."
        & $wingetCmd.Source install --id Gyan.FFmpeg -e --accept-package-agreements --accept-source-agreements
        Refresh-ProcessPath
        # Also search WinGet package bin directory in case Links shim isn't in PATH yet
        $wgPkgRoot = Join-Path $env:LOCALAPPDATA "Microsoft\WinGet\Packages"
        if (Test-Path $wgPkgRoot) {
            $ffExeFound = Get-ChildItem -Path $wgPkgRoot -Filter "ffmpeg.exe" -Recurse -ErrorAction SilentlyContinue | Select-Object -First 1
            if ($ffExeFound) {
                $ffBinDir = Split-Path -Parent $ffExeFound.FullName
                Add-DirToUserPathIfMissing $ffBinDir
            }
        }
        $ffRes = Test-FfmpegReady
    } else {
        Write-Err "$($ffRes.Reason)，且当前系统未安装 winget。"
        Write-Info "离线/手动方案：从 https://www.gyan.dev/ffmpeg/builds/ 下载 ffmpeg-release-essentials.zip，"
        Write-Info "将其中的 ffmpeg.exe 和 ffprobe.exe 放入本目录的 bin\ 文件夹内即可免配 PATH 直接使用。"
        $allOk = $false
    }
}

if ($ffRes.Ready) {
    $ffOk = $true
    Write-Ok "$($ffRes.VersionLine)"
    Write-Ok "路径：$($ffRes.FfmpegPath)"
} else {
    Write-Err "FFmpeg 仍未就绪：$($ffRes.Reason)"
    $allOk = $false
}

# ------------------------------------------------------------------
# Step 4/4: 核心程序文件完整性核验
# ------------------------------------------------------------------
Write-Host ""
Write-Host "[4/4] 检查 PIV Lossless Studio 核心文件完整性..." -ForegroundColor White
$requiredFiles = @(
    "piv_archive_pack.py",
    "piv_archive_read.py",
    "piv_make_preview_mp4.py",
    "piv_studio_server.py",
    "piv_studio_ui.html",
    "启动_PIV_Lossless_Studio.bat"
)
$missingFiles = @()
foreach ($f in $requiredFiles) {
    if (-not (Test-Path (Join-Path $ScriptDir $f))) {
        $missingFiles += $f
    }
}
if ($missingFiles.Count -eq 0) {
    Write-Ok "全部 6 个核心文件齐全"
} else {
    Write-Err "缺少核心文件：$($missingFiles -join ', ')（请确保完整复制整个文件夹）"
    $allOk = $false
}

Write-Host ""
Write-Host "==================================================================" -ForegroundColor Cyan
if ($allOk) {
    Write-Host "  [全部就绪] 所有前置条件均已通过验证！" -ForegroundColor Green
    if (-not $tkOk) {
        Write-Host "  提示：tkinter 不可用，界面中可直接粘贴路径使用。" -ForegroundColor Yellow
    }
    Write-Host "  现在可以直接双击「启动_PIV_Lossless_Studio.bat」开启 Web 工作台。" -ForegroundColor Green
    Write-Host "==================================================================" -ForegroundColor Cyan
    exit 0
} else {
    Write-Host "  [未完全就绪] 请根据上方红色 [FAIL] 提示补齐后重新运行本程序。" -ForegroundColor Red
    Write-Host "==================================================================" -ForegroundColor Cyan
    exit 1
}
