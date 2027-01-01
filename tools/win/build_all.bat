@echo off
REM ---------------------------------------------------------------------------
REM  build_all.bat - build every module that has sources, then the interfaces.
REM
REM  Usage:  tools\win\build_all.bat
REM
REM  One vcvars64.bat call, then every module in turn, then the header check.
REM  Pass CS2R_NO_WX=1 first to compile without /WX.
REM ---------------------------------------------------------------------------
setlocal
set "MODULES=animationsystem client engine engine2 materialsystem2 navsystem network networksystem panorama particles pulse_system resourcesystem scenesystem schemasystem server soundsystem tier0 vphysics2"
call "%~dp0build_module.bat" %MODULES%
set "RC=%errorlevel%"
call "%~dp0build_interfaces.bat"
if errorlevel 1 set "RC=1"
echo.
if "%RC%"=="0" (
    echo [OK] every module and every interface header compiled
) else (
    echo [FAIL] something above did not compile - scroll for the [FAIL] lines
)
exit /b %RC%
