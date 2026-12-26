@echo off
REM ---------------------------------------------------------------------------
REM  build_all_sims.bat - build and run every C++20 simulator in this folder.
REM ---------------------------------------------------------------------------
setlocal enabledelayedexpansion
cd /d "%~dp0"

where cl.exe >nul 2>&1
if %ERRORLEVEL% equ 0 goto :have_cl

if defined VCVARS64 (
    call "%VCVARS64%" >nul 2>&1
    where cl.exe >nul 2>&1
    if !ERRORLEVEL! equ 0 goto :have_cl
)

call :find_vcvars
if defined VCVARS64 (
    call "%VCVARS64%" >nul 2>&1
    where cl.exe >nul 2>&1
    if !ERRORLEVEL! equ 0 goto :have_cl
)

echo [FATAL] cl.exe not found: no MSVC x64 toolchain detected.
echo         Set VCVARS64 to your vcvars64.bat, or install the
echo         "Desktop development with C++" workload for Visual Studio.
exit /b 1

:have_cl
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
exit /b 0

:find_vcvars
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" goto :probe_paths
for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
    if exist "%%I\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS64=%%I\VC\Auxiliary\Build\vcvars64.bat"
)
if defined VCVARS64 goto :eof
for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -property installationPath`) do (
    if exist "%%I\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS64=%%I\VC\Auxiliary\Build\vcvars64.bat"
)
if defined VCVARS64 goto :eof

:probe_paths
for %%R in (
    "%ProgramFiles%\Microsoft Visual Studio\18\Community"
    "%ProgramFiles%\Microsoft Visual Studio\18\Professional"
    "%ProgramFiles%\Microsoft Visual Studio\18\Enterprise"
    "%ProgramFiles%\Microsoft Visual Studio\18\Insiders"
    "%ProgramFiles%\Microsoft Visual Studio\2022\Community"
    "%ProgramFiles%\Microsoft Visual Studio\2022\Professional"
    "%ProgramFiles%\Microsoft Visual Studio\2022\Enterprise"
    "%ProgramFiles(x86)%\Microsoft Visual Studio\18\BuildTools"
    "%ProgramFiles(x86)%\Microsoft Visual Studio\2022\BuildTools"
    "%ProgramFiles(x86)%\Microsoft Visual Studio\2019\BuildTools"
) do (
    if not defined VCVARS64 if exist "%%~R\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS64=%%~R\VC\Auxiliary\Build\vcvars64.bat"
)
goto :eof
