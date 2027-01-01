@echo off
REM build_navsystem.bat - compile game\navsystem\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" navsystem
exit /b %errorlevel%
