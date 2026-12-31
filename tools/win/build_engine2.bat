@echo off
REM ---------------------------------------------------------------------------
REM  build_engine2.bat - compile the reconstructed engine2 sources.
REM
REM  Usage:  double-click, or from cmd:  tools\win\build_engine2.bat
REM
REM  Compiles every game\engine2\*.cpp with /W4 /WX (so the static_asserts on the
REM  InterfaceReg layout, the 34 shims, the 1305 slots and every modelled vtable
REM  are a build gate, not a comment), then compiles each game\interfaces header
REM  on its own to prove none of them depends on include order.
REM
REM  vcvars64.bat is located through vswhere, so any Visual Studio 2019/2022/2026
REM  edition works, Build Tools included. Set VCVARS64 to skip the search:
REM      set "VCVARS64=C:\...\VC\Auxiliary\Build\vcvars64.bat"
REM ---------------------------------------------------------------------------
setlocal enabledelayedexpansion
cd /d "%~dp0..\.."
set "REPO=%CD%"
set "OUT=%REPO%\build\engine2"
set "PF86=%ProgramFiles(x86)%"
if not defined PF86 set "PF86=%ProgramFiles%"

set "VSWHERE=%PF86%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%VSWHERE%" set "VSWHERE=%ProgramFiles%\Microsoft Visual Studio\Installer\vswhere.exe"

if defined VCVARS64 if exist "%VCVARS64%" goto :have_vcvars

if exist "%VSWHERE%" (
    for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2^>nul`) do set "VSINSTALL=%%I"
    if not defined VSINSTALL (
        for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -property installationPath 2^>nul`) do set "VSINSTALL=%%I"
    )
)
if defined VSINSTALL if exist "!VSINSTALL!\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS64=!VSINSTALL!\VC\Auxiliary\Build\vcvars64.bat"
if defined VCVARS64 goto :have_vcvars

for %%Y in (2026 2022 2019) do (
    for %%E in (Enterprise Professional Community BuildTools) do (
        if not defined VCVARS64 if exist "%PF86%\Microsoft Visual Studio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS64=%PF86%\Microsoft Visual Studio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat"
        if not defined VCVARS64 if exist "%ProgramFiles%\Microsoft Visual Studio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS64=%ProgramFiles%\Microsoft Visual Studio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat"
    )
)
if not defined VCVARS64 goto :no_vs

:have_vcvars
call "%VCVARS64%" >nul 2>&1
where cl.exe >nul 2>&1
if errorlevel 1 goto :no_vs

if not exist "%OUT%" mkdir "%OUT%" >nul 2>&1

echo ============================================================
echo  cs2-reverse :: engine2 build
echo  repo: %REPO%
echo  cl:   %VCVARS64%
echo ============================================================
echo.

set /a PASS=0
set /a FAIL=0
set "LOG=%TEMP%\cs2r_engine2.log"

echo [1/2] game\engine2 sources
for %%F in (game\engine2\*.cpp) do (
    cl /nologo /std:c++20 /O2 /EHsc /W4 /WX /I"%REPO%" /Fo"%OUT%\%%~nF.obj" /c "%%F" > "%LOG%" 2>&1
    if errorlevel 1 (
        echo     [FAIL] %%F
        type "%LOG%"
        set /a FAIL+=1
    ) else (
        echo     [ OK ] %%F
        set /a PASS+=1
    )
)

echo.
echo [2/2] game\interfaces headers, one translation unit each
set "STUB=%OUT%\header_stub.cpp"
for %%H in (game\interfaces\*.h) do (
    > "%STUB%" echo #include "%%H"
    >> "%STUB%" echo int main^(^) { return 0; }
    cl /nologo /std:c++20 /EHsc /W4 /WX /I"%REPO%" /Fo"%OUT%\header_stub.obj" /c "%STUB%" > "%LOG%" 2>&1
    if errorlevel 1 (
        echo     [FAIL] %%H
        type "%LOG%"
        set /a FAIL+=1
    ) else (
        echo     [ OK ] %%H
        set /a PASS+=1
    )
)

echo.
echo ============================================================
echo  Compiled OK : !PASS!
echo  Failed      : !FAIL!
echo  Objects     : %OUT%
echo ============================================================
if !FAIL! neq 0 exit /b 1
exit /b 0

:no_vs
echo [FATAL] cl.exe not found - no usable vcvars64.bat.
echo         looked for vswhere: "%VSWHERE%"
echo         vswhere said      : "%VSINSTALL%"
echo         brute force tried : %PF86%\Microsoft Visual Studio\{2026,2022,2019}\{Enterprise,Professional,Community,BuildTools}
echo         install "Desktop development with C++" ^(MSVC x64^), or point the script at your own file:
echo             set "VCVARS64=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
exit /b 1
