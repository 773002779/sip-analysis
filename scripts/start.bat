@echo off
REM SIPTrace Windows probe launcher (same dir as siptrace-win-probe.ps1).
REM 1. First run: interactive config saved to siptrace-probe.settings (reused later, re-run to change).
REM 2. Starts the probe: reports its own status once on startup (server rejects
REM    unregistered project/env - create them in Admin UI first), then keeps capturing.
REM 3. After startup the probe shows up under Admin UI -> "Environment Components"
REM    (capture type = WebRTC, capture IP = local IP).

setlocal enabledelayedexpansion
set "SCRIPT_DIR=%~dp0"
set "PS1=%SCRIPT_DIR%siptrace-win-probe.ps1"
set "CFG=%SCRIPT_DIR%siptrace-probe.settings"

if not exist "%PS1%" (
    echo [ERROR] probe script not found: %PS1%
    pause
    exit /b 1
)

REM ---------- load saved config ----------
set "SERVER_URL="
set "TOKEN="
set "CLIENT_ID="
set "PROJECT="
set "ENV_NAME="
if exist "%CFG%" (
    for /f "usebackq tokens=1,* delims==" %%a in ("%CFG%") do (
        if "%%a"=="SERVER_URL" set "SERVER_URL=%%b"
        if "%%a"=="TOKEN"      set "TOKEN=%%b"
        if "%%a"=="CLIENT_ID"  set "CLIENT_ID=%%b"
        if "%%a"=="PROJECT"    set "PROJECT=%%b"
        if "%%a"=="ENV_NAME"   set "ENV_NAME=%%b"
    )
)

:config_loop
cls
echo ==============================================================
echo  SIPTrace Windows probe setup
echo ==============================================================
if defined SERVER_URL echo   server url : %SERVER_URL%
if defined TOKEN      echo   token      : (set)
if defined CLIENT_ID  echo   clientId   : %CLIENT_ID%
if defined PROJECT    echo   project    : %PROJECT%
if defined ENV_NAME   echo   env        : %ENV_NAME%
echo --------------------------------------------------------------
echo  Press Enter to keep [current value], or type a new one.
echo  NOTE: project/env must be registered on the server first
echo  (Admin UI - Overview - "+ New Env"), otherwise the server
echo  REJECTS all reports from this probe.
echo --------------------------------------------------------------

if not defined SERVER_URL set "SERVER_URL=http://192.168.21.144:8080"
set "INPUT="
set /p "INPUT=server url [current: %SERVER_URL%]: "
if not "%INPUT%"=="" set "SERVER_URL=%INPUT%"

set "INPUT="
set /p "INPUT=token (webrtc.tokens) [current: hidden]: "
if not "%INPUT%"=="" set "TOKEN=%INPUT%"
if "%TOKEN%"=="" (
    echo [ERROR] token is required.
    pause
    goto config_loop
)

if not defined CLIENT_ID set "CLIENT_ID=win-%USERNAME%"
set "INPUT="
set /p "INPUT=clientId [current: %CLIENT_ID%]: "
if not "%INPUT%"=="" set "CLIENT_ID=%INPUT%"

set "INPUT="
set /p "INPUT=project [current: %PROJECT%]: "
if not "%INPUT%"=="" set "PROJECT=%INPUT%"

set "INPUT="
set /p "INPUT=env [current: %ENV_NAME%]: "
if not "%INPUT%"=="" set "ENV_NAME=%INPUT%"
if "%PROJECT%"=="" (
    if "%ENV_NAME%"=="" (
        echo [WARN] project/env left empty: the token must be bound to a fixed tenant on the server.
        timeout /t 3 >nul
    )
)

REM ---------- save config ----------
> "%CFG%" (
    echo SERVER_URL=%SERVER_URL%
    echo TOKEN=%TOKEN%
    echo CLIENT_ID=%CLIENT_ID%
    echo PROJECT=%PROJECT%
    echo ENV_NAME=%ENV_NAME%
)
echo.
echo config saved to %CFG%

REM ---------- start probe (status report first, then keep capturing) ----------
echo.
echo starting probe (a status report is sent first; the probe will then appear
echo under Admin UI - Environment Components)...
powershell -NoProfile -ExecutionPolicy Bypass -File "%PS1%" ^
    -ServerUrl "%SERVER_URL%" ^
    -Token "%TOKEN%" ^
    -ClientId "%CLIENT_ID%" ^
    -Project "%PROJECT%" ^
    -Env "%ENV_NAME%"

echo.
echo probe exited.
pause
endlocal
