@echo off
REM ---------------------------------------------------------------------------
REM  build_all_sims.bat - build + run every C++20 simulator in this folder.
REM
REM  Usage:  double-click, or from cmd:  build_all_sims.bat
REM          build_all_sims.bat /quiet     (build only, do not run the exe)
REM
REM  If cl.exe is not found, set VCVARS64 to your own vcvars64.bat first, e.g.
REM      set VCVARS64=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat
REM ---------------------------------------------------------------------------
setlocal enabledelayedexpansion
cd /d "%~dp0"

where cl.exe >nul 2>&1
if %ERRORLEVEL% neq 0 (
    if not defined VCVARS64 set "VCVARS64=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
    call "%VCVARS64%" >nul 2>&1
)
where cl.exe >nul 2>&1
if %ERRORLEVEL% neq 0 (
    echo [FATAL] cl.exe not found. Install "Desktop development with C++" ^(MSVC x64^)
    echo         from the Visual Studio 2022 Build Tools installer, or set VCVARS64.
    exit /b 1
)

set /a PASS=0
set /a FAIL=0
set /a TOTAL=0

set "SIMLOG=%TEMP%\cs2r_sim_build.log"

for %%B in (build_*_sim.bat build_sdk_game_integration.bat) do (
    if exist "%%B" (
        set /a TOTAL+=1
        call "%%B" > "%SIMLOG%" 2>&1
        if errorlevel 1 (
            echo     [FAIL] %%B
            type "%SIMLOG%"
            set /a FAIL+=1
        ) else (
            echo     [ OK ] %%B
            set /a PASS+=1
        )
    )
)

if !TOTAL!==0 (
    echo [FATAL] no build_*.bat files found next to this script
    exit /b 1
)

echo.
echo ===========================================================
echo  Simulators built OK : !PASS! / !TOTAL!
echo  Failed              : !FAIL!
echo ===========================================================
if !FAIL! neq 0 exit /b 1
