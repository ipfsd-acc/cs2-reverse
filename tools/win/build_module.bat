@echo off
REM ---------------------------------------------------------------------------
REM  build_module.bat - compile one or more game\<module> source folders.
REM
REM  Usage:  tools\win\build_module.bat <module> [module ...]
REM      tools\win\build_module.bat engine2
REM      tools\win\build_module.bat client server soundsystem
REM
REM  Every game\<module>\*.cpp goes through
REM      cl /nologo /std:c++20 /O2 /EHsc /W4 /WX /I<repo> /Fo build\<module>\*.obj /c
REM  so the static_assert gates in the reconstructed headers are a build step and
REM  not a comment. Objects land in build\<module>\, which is already git-ignored.
REM  A module with no .cpp files is reported, not failed - it is headers only.
REM
REM  Environment:
REM      CS2R_NO_WX=1  drop /WX, warnings stay warnings
REM      CS2R_EXTRA    extra cl flags, appended as given
REM      VCVARS64      path to vcvars64.bat, skips the search
REM
REM  The per-module wrappers (build_server.bat and friends) call this script.
REM ---------------------------------------------------------------------------
setlocal enabledelayedexpansion
if "%~1"=="" goto :usage
cd /d "%~dp0..\.."
set "REPO=%CD%"
if not exist "%REPO%\game" goto :no_repo

call "%~dp0_env.bat"
if errorlevel 1 goto :no_vs

set "WX=/WX"
if defined CS2R_NO_WX set "WX="
set "OBJDIR=%REPO%\build"

set /a PASS=0
set /a FAIL=0
set /a MODULES=0

echo ============================================================
echo  cs2-reverse :: module build
echo  repo    : %REPO%
echo  cl      : %VCVARS64%
echo  modules : %*
if defined CS2R_NO_WX echo  flags   : /W4 without /WX
if defined CS2R_EXTRA echo  extra   : %CS2R_EXTRA%
echo ============================================================
echo.

for %%M in (%*) do (
    if not exist "%REPO%\game\%%M" (
        echo [MISS] game\%%M - no such folder under game\
        set /a FAIL+=1
    ) else (
        set /a MODULES+=1
        set "MOUT=%OBJDIR%\%%M"
        if not exist "!MOUT!" mkdir "!MOUT!" >nul 2>&1
        set "MLOG=%TEMP%\cs2r_build_%%M.log"
        REM  if exist with a wildcard is the reliable "any .cpp here?" test: a
        REM  for-loop over a pattern that matches nothing still runs once.
        if not exist "%REPO%\game\%%M\*.cpp" (
            echo [ -- ] game\%%M - no .cpp files, headers only
        ) else (
            set /a MPASS=0
            set /a MFAIL=0
            for %%F in ("%REPO%\game\%%M\*.cpp") do (
                cl /nologo /std:c++20 /O2 /EHsc /W4 !WX! %CS2R_EXTRA% /I"%REPO%" /Fo"!MOUT!\%%~nF.obj" /c "%%~fF" > "!MLOG!" 2>&1
                if errorlevel 1 (
                    echo     [FAIL] game\%%M\%%~nxF
                    type "!MLOG!"
                    set /a MFAIL+=1
                ) else (
                    echo     [ OK ] game\%%M\%%~nxF
                    set /a MPASS+=1
                )
            )
            set /a PASS+=!MPASS!
            set /a FAIL+=!MFAIL!
        )
    )
)

echo.
echo ============================================================
echo  Modules built : %MODULES%
echo  Compiled OK   : %PASS%
echo  Failed        : %FAIL%
echo  Objects       : %OBJDIR%
echo ============================================================
if %FAIL% neq 0 exit /b 1
exit /b 0

:usage
echo Usage: tools\win\build_module.bat ^<module^> [module ...]
echo        a module is a folder under game\, for example:
echo            engine2  server  client  soundsystem
exit /b 1

:no_repo
echo [FATAL] cannot find the repository - this script must stay in tools\win
exit /b 1

:no_vs
echo [FATAL] cl.exe not found - no usable vcvars64.bat.
echo         looked for vswhere : "%CS2R_VSWHERE%"
echo         vswhere said       : "%CS2R_VSINSTALL%"
echo         brute force tried  : %CS2R_PF86%\Microsoft Visual Studio\{2026,2022,2019}\{Enterprise,Professional,Community,BuildTools}
echo         install "Desktop development with C++" ^(MSVC x64^), or point the script at yours:
echo             set "VCVARS64=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
exit /b 1
