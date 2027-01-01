@echo off
REM build_vphysics2.bat - compile game\vphysics2\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" vphysics2
exit /b %errorlevel%
