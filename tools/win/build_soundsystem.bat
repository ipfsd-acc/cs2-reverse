@echo off
REM build_soundsystem.bat - compile game\soundsystem\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" soundsystem
exit /b %errorlevel%
