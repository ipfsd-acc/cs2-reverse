@echo off
REM ---------------------------------------------------------------------------
REM  build_interfaces.bat - compile every header in a folder on its own.
REM
REM  Usage:  tools\win\build_interfaces.bat [folder ...]
REM      tools\win\build_interfaces.bat                       (the two defaults)
REM      tools\win\build_interfaces.bat game\interfaces
REM
REM  Defaults to game\interfaces and game\shared, the two folders that hold
REM  headers but no sources. Each header becomes a one-line translation unit, so
REM  a header that only compiles when something else was included first fails
REM  here instead of in somebody's build later. Same flags as the module builds.
REM ---------------------------------------------------------------------------
setlocal enabledelayedexpansion
cd /d "%~dp0..\.."
set "REPO=%CD%"

call "%~dp0_env.bat"
if errorlevel 1 goto :no_vs

set "WX=/WX"
if defined CS2R_NO_WX set "WX="
set "OUT=%REPO%\build\interfaces"
if not exist "%OUT%" mkdir "%OUT%" >nul 2>&1
set "FOLDERS=%*"
if "%*"=="" set "FOLDERS=game\interfaces game\shared"
set "STUB=%OUT%\header_stub.cpp"
set "LOG=%TEMP%\cs2r_interfaces.log"

set /a PASS=0
set /a FAIL=0

echo ============================================================
echo  cs2-reverse :: headers, one translation unit each
echo  repo: %REPO%
echo  dirs: %FOLDERS%
echo ============================================================
echo.

for %%D in (%FOLDERS%) do (
    if not exist "%%D\*.h" (
        echo [MISS] %%D - no headers there
        set /a FAIL+=1
    ) else (
        for %%H in (%%D\*.h) do (
            > "%STUB%" echo #include "%%H"
            >> "%STUB%" echo int main^(^) { return 0; }
            cl /nologo /std:c++20 /EHsc /W4 !WX! %CS2R_EXTRA% /I"%REPO%" /Fo"%OUT%\header_stub.obj" /c "%STUB%" > "%LOG%" 2>&1
            if errorlevel 1 (
                echo     [FAIL] %%H
                type "%LOG%"
                set /a FAIL+=1
            ) else (
                echo     [ OK ] %%H
                set /a PASS+=1
            )
        )
    )
)

echo.
echo ============================================================
echo  Headers OK : %PASS%
echo  Failed     : %FAIL%
echo ============================================================
if %FAIL% neq 0 exit /b 1
exit /b 0

:no_vs
echo [FATAL] cl.exe not found - no usable vcvars64.bat. See tools\win\_env.bat
exit /b 1
