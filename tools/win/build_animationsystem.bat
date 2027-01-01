@echo off
REM build_animationsystem.bat - compile game\animationsystem\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" animationsystem
exit /b %errorlevel%
