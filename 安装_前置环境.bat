@echo off
setlocal
title PIV Lossless Studio - Prerequisite Installer
pushd "%~dp0" >nul 2>&1

set "NO_PAUSE=0"
for %%A in (%*) do (
    if /I "%%~A"=="--no-pause" set "NO_PAUSE=1"
    if /I "%%~A"=="-NoPause" set "NO_PAUSE=1"
)

powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0install_prerequisites.ps1" %*
set "RC=%ERRORLEVEL%"

if "%NO_PAUSE%"=="0" (
    echo.
    pause
)
popd >nul 2>&1
exit /b %RC%
