@echo off
REM ===========================================================================
REM  bootstrap_windows.bat - one-shot setup for cs2-reverse on Windows 10/11
REM
REM  Usage (from an ordinary cmd.exe, no special prompt needed):
REM      tools\win\bootstrap_windows.bat              :: MSVC + build sims + detect CS2
REM      tools\win\bootstrap_windows.bat scan         :: ... and also archive + scan
REM                                                    the installed CS2 build
REM      tools\win\bootstrap_windows.bat build        :: only build the simulators
REM
REM  Self-contained: finds vcvars64.bat via vswhere (any VS 2022/2026 edition,
REM  including Build Tools), loops over docs\simulators\build_*.bat itself,
REM  then locates Steam/CS2 and prints next steps.
REM ===========================================================================
setlocal enabledelayedexpansion
cd /d "%~dp0..\.."
set "REPO=%CD%"
set "MODE=%~1"
if "%MODE%"=="" set "MODE=all"

echo ============================================================
echo  cs2-reverse :: Windows bootstrap    mode=%MODE%
echo  repo: %REPO%
echo ============================================================

echo.
echo [1/5] Checking repository layout...
if not exist "%REPO%\docs\simulators" goto :no_layout
if not exist "%REPO%\tools\win\cs2_env.py" goto :no_layout
echo        docs\simulators and tools\win = OK

echo.
echo [2/5] Locating MSVC x64 toolchain...
if not defined VCVARS64 goto :detect_vs
goto :have_vcvars

:detect_vs
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto :detect_vs_fallback
for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSINSTALL=%%I"
if not defined VSINSTALL goto :detect_vs_fallback
if not exist "!VSINSTALL!\VC\Auxiliary\Build\vcvars64.bat" goto :detect_vs_fallback
set "VCVARS64=!VSINSTALL!\VC\Auxiliary\Build\vcvars64.bat"
goto :have_vcvars

:detect_vs_fallback
for %%E in (Community Professional Enterprise BuildTools) do (
    if not defined VCVARS64 if exist "C:\Program Files\Microsoft Visual Studio\2022\%%E\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS64=C:\Program Files\Microsoft Visual Studio\2022\%%E\VC\Auxiliary\Build\vcvars64.bat"
)
if not defined VCVARS64 goto :no_vs

:have_vcvars
echo        VCVARS64 = %VCVARS64%
call "%VCVARS64%" >nul 2>&1
where cl.exe >nul 2>&1
if errorlevel 1 goto :no_vs
echo        cl.exe   = OK

echo.
echo [3/5] Python check...
python --version >nul 2>&1
if errorlevel 1 goto :no_python
for /f "delims=" %%V in ('python --version 2^>^&1') do echo        %%V

echo.
echo [4/5] Building + running all simulators (about a minute)...
pushd "%REPO%\docs\simulators"
set /a SIMOK=0
set /a SIMFAIL=0
set "SIMLOG=%TEMP%\cs2r_sim_build.log"
for %%B in (build_*_sim.bat build_sdk_game_integration.bat) do (
    if exist "%%B" (
        call "%%B" > "%SIMLOG%" 2>&1
        if errorlevel 1 (
            echo        [FAIL] %%B
            set /a SIMFAIL+=1
            type "%SIMLOG%"
        ) else (
            echo        [ OK ] %%B
            set /a SIMOK+=1
        )
    )
)
popd
echo        built OK: !SIMOK!   failed: !SIMFAIL!
if !SIMOK!==0 goto :no_sims
if !SIMFAIL! gtr 0 echo        [WARN] some simulators failed - see the messages above

if /i "%MODE%"=="build" goto :done

echo.
echo [5/5] Locating Counter-Strike 2...
python "%REPO%\tools\win\cs2_env.py" detect
if errorlevel 1 goto :no_cs2

if /i not "%MODE%"=="scan" goto :done

echo.
echo [6/6] Staging + profiling your installed CS2 build...
python "%REPO%\tools\win\cs2_env.py" archive
if errorlevel 1 goto :archive_failed
echo.
echo [6/6] Running the signature scan (read-only)...
python "%REPO%\tools\win\cs2_env.py" scan
echo.
echo [6/6] Trying to repair broken / ambiguous patterns...
python "%REPO%\tools\win\rescue_signatures.py"
goto :done

:no_layout
echo.
echo [FATAL] Repository layout incomplete. Expected:
echo           docs\simulators\build_*.bat
echo           tools\win\cs2_env.py
echo         Re-download the repo (git clone) instead of copying single files.
goto :fail

:no_vs
echo.
echo [FATAL] vcvars64.bat / cl.exe not found.
echo         Install Visual Studio 2022 Build Tools with "Desktop development with C++",
echo         or set it manually and re-run:
echo             set "VCVARS64=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
goto :fail

:no_python
echo.
echo [FATAL] python not on PATH.
goto :fail

:no_sims
echo.
echo [FATAL] no build_*.bat files were found in docs\simulators - repository copy is incomplete.
goto :fail

:no_cs2
echo.
echo [WARN] CS2 was not located automatically. Pass the folder manually:
echo        python tools\win\cs2_env.py archive --game-dir "D:\...\Counter-Strike Global Offensive"
goto :done

:archive_failed
echo.
echo [FATAL] archiving/profiling failed - see the error above.
goto :fail

:fail
echo.
pause
exit /b 1

:done
echo.
echo ============================================================
echo  Done. Useful next steps:
echo    python tools\win\cs2_env.py detect
echo    python tools\win\cs2_env.py archive        ^(stage + profile^)
echo    python tools\win\cs2_env.py scan           ^(92 signatures, read-only^)
echo    python tools\win\rescue_signatures.py        ^(repair broken patterns^)
echo    python -m http.server 8000                 ^(then /docs/ for the portal^)
echo    In IDA: File ^> Script file ^> tools\ida\apply_signatures.py
echo ============================================================
pause
exit /b 0
