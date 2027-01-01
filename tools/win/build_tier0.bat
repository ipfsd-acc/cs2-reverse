@echo off
REM build_tier0.bat - compile game\tier0\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" tier0
exit /b %errorlevel%
