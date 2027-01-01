@echo off
REM build_pulse_system.bat - compile game\pulse_system\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" pulse_system
exit /b %errorlevel%
