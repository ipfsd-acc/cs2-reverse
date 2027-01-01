@echo off
REM build_panorama.bat - compile game\panorama\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" panorama
exit /b %errorlevel%
