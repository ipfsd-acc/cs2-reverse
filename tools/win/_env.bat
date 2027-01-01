@echo off
REM ---------------------------------------------------------------------------
REM  _env.bat - load the MSVC x64 toolchain into the current console.
REM
REM  Not meant to be run on its own. The other tools\win scripts do:
REM      call "%~dp0_env.bat"
REM      if errorlevel 1 goto :no_vs
REM  On success VCVARS64 is set and cl.exe is on PATH. There is deliberately no
REM  setlocal here - the caller needs the toolchain environment to survive.
REM
REM  Set VCVARS64 yourself to skip the search:
REM      set "VCVARS64=C:\...\VC\Auxiliary\Build\vcvars64.bat"
REM ---------------------------------------------------------------------------

REM  %ProgramFiles(x86)% cannot be expanded inside an if-block, so it is copied
REM  to a plain name first. Same trick as the original build scripts.
set "CS2R_PF86=%ProgramFiles(x86)%"
if not defined CS2R_PF86 set "CS2R_PF86=%ProgramFiles%"

set "CS2R_VSWHERE=%CS2R_PF86%\Microsoft Visual Studio\Installer\vswhere.exe"
if not exist "%CS2R_VSWHERE%" set "CS2R_VSWHERE=%ProgramFiles%\Microsoft Visual Studio\Installer\vswhere.exe"

if defined VCVARS64 if exist "%VCVARS64%" goto :have

REM  vswhere is asked for installationPath only: parsing a full path out of its
REM  other output gets cut at the first space.
if exist "%CS2R_VSWHERE%" (
    for /f "usebackq delims=" %%I in (`"%CS2R_VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2^>nul`) do set "CS2R_VSINSTALL=%%I"
    if not defined CS2R_VSINSTALL (
        for /f "usebackq delims=" %%I in (`"%CS2R_VSWHERE%" -latest -products * -property installationPath 2^>nul`) do set "CS2R_VSINSTALL=%%I"
    )
)
if defined CS2R_VSINSTALL if exist "%CS2R_VSINSTALL%\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS64=%CS2R_VSINSTALL%\VC\Auxiliary\Build\vcvars64.bat"
if defined VCVARS64 goto :have

REM  Brute force, in case vswhere is missing or silent.
for %%Y in (2026 2022 2019) do (
    for %%E in (Enterprise Professional Community BuildTools) do (
        if not defined VCVARS64 if exist "%CS2R_PF86%\Microsoft Visual Studio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS64=%CS2R_PF86%\Microsoft Visual Studio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat"
        if not defined VCVARS64 if exist "%ProgramFiles%\Microsoft Visual Studio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS64=%ProgramFiles%\Microsoft Visual Studio\%%Y\%%E\VC\Auxiliary\Build\vcvars64.bat"
    )
)

:have
if not defined VCVARS64 exit /b 1
call "%VCVARS64%" >nul 2>&1
where cl.exe >nul 2>&1
exit /b %errorlevel%
