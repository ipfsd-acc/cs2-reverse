@echo off
REM build_scenesystem.bat - compile game\scenesystem\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" scenesystem
exit /b %errorlevel%
