@echo off
REM build_resourcesystem.bat - compile game\resourcesystem\*.cpp through build_module.bat (same flags, same objects).
call "%~dp0build_module.bat" resourcesystem
exit /b %errorlevel%
