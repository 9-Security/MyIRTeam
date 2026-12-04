@echo off
setlocal
cd /d "%~dp0"

echo ============================================================
echo  IR_Collect - Forensic USB Collection (collect only)
echo ============================================================
echo.

rem --- Administrator is required for full coverage (raw $MFT, hives, SRUM) ---
net session >nul 2>&1
if not "%errorlevel%"=="0" (
    echo [!] Administrator rights are required for full coverage.
    echo [!] Right-click COLLECT.bat and choose "Run as administrator", then re-run.
    echo.
    pause
    exit /b 1
)

rem --- The collector must sit next to this script ---
if not exist "9SEC_EvidW.exe" (
    echo [!] 9SEC_EvidW.exe not found next to COLLECT.bat. Aborting.
    pause
    exit /b 1
)

rem --- Evidence id = HOST + UTC timestamp (stable, sortable filename) ---
set "TS="
for /f %%i in ('powershell -NoProfile -Command "(Get-Date).ToUniversalTime().ToString('yyyyMMdd-HHmmss')"') do set "TS=%%i"
if "%TS%"=="" set "TS=notime"
set "EVID=%COMPUTERNAME%-%TS%"

echo [+] Host      : %COMPUTERNAME%
echo [+] Operator  : %USERNAME%
echo [+] UTC time  : %TS%
echo [+] Output    : %~dp0%EVID%.zip  (written to THIS USB, not the endpoint disk)
echo.
echo [+] Collector SHA-256 (record this for chain of custody):
certutil -hashfile "9SEC_EvidW.exe" SHA256 | findstr /v ":"
echo.

echo [+] Starting collection. This can take several minutes. Do NOT remove the USB.
echo.
"9SEC_EvidW.exe" -c "%EVID%"
set "RC=%errorlevel%"

if not exist "%EVID%.zip" (
    echo.
    echo [!] Collection did NOT produce %EVID%.zip  (exit %RC%).
    echo [!] Check privileges and free space on the USB, then retry.
    pause
    exit /b 2
)

rem --- Chain-of-custody log line, appended on the USB ---
>>"collection_log.txt" echo %TS% UTC ^| host=%COMPUTERNAME% ^| operator=%USERNAME% ^| evidence=%EVID%.zip ^| exit=%RC%

echo.
echo [+] DONE.
echo [+] Evidence  : %EVID%.zip
echo [+] Hash side : %EVID%.zip.sha256   (written by IR_Collect)
echo [+] Custody   : appended to collection_log.txt
echo [+] Verify the .zip against its .sha256 before you leave, then eject the USB safely.
echo.
pause
exit /b 0
