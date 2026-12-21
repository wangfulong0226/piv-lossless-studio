@echo off
setlocal
title PIV Lossless Studio
pushd "%~dp0" >nul 2>&1
if exist "%~dp0bin\ffmpeg.exe" set "PATH=%~dp0bin;%PATH%"
if exist "%LOCALAPPDATA%\Microsoft\WinGet\Links\ffmpeg.exe" set "PATH=%LOCALAPPDATA%\Microsoft\WinGet\Links;%PATH%"
echo [PIV Lossless Studio] Checking Python 3, numpy, tkinter, and ffmpeg...

set "PY_CMD="
python -c "import sys, numpy, tkinter; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
if not errorlevel 1 set "PY_CMD=python"
if not defined PY_CMD (
    py -3 -c "import sys, numpy, tkinter; sys.exit(0 if sys.version_info >= (3, 10) else 1)" >nul 2>&1
    if not errorlevel 1 set "PY_CMD=py -3"
)
if not defined PY_CMD (
    echo [ERROR] Python 3.10+ with numpy and tkinter was not found in PATH.
    echo [TIP]   Please double-click the prerequisite installer BAT in this folder first.
    pause
    popd >nul 2>&1
    exit /b 1
)

where ffmpeg >nul 2>&1
if errorlevel 1 (
    echo [ERROR] ffmpeg was not found in PATH or local bin\ folder.
    echo [TIP]   Please double-click the prerequisite installer BAT in this folder first.
    pause
    popd >nul 2>&1
    exit /b 1
)

where ffprobe >nul 2>&1
if errorlevel 1 (
    echo [ERROR] ffprobe was not found in PATH or local bin\ folder.
    echo [TIP]   Please double-click the prerequisite installer BAT in this folder first.
    pause
    popd >nul 2>&1
    exit /b 1
)

echo [PIV Lossless Studio] Starting local server (127.0.0.1)...
%PY_CMD% -X utf8 "%~dp0piv_studio_server.py" %*
if errorlevel 1 (
    echo.
    echo [ERROR] Server exited unexpectedly. See logs above.
    pause
)
popd >nul 2>&1
